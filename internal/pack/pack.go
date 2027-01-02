// Package pack implements the compression and assembly engine for microfat binaries.
package pack

import (
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nodewright/microfat/internal/cache"
	"github.com/nodewright/microfat/internal/codec"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/microarch"
)

// Standard permissions and buffer sizes.
const (
	defaultFileMode = 0o755

	// Format v3 FastCDC average chunk size bounds and default.
	V3MinAvgChunkSize     = v3MinChunkFloor                               // 16 KiB
	V3MaxAvgChunkSize     = int(format.V3MaxBlockRawSize) / v3CDCSizeMult // 2 MiB
	V3DefaultAvgChunkSize = v3DefaultChunkSize                            // 128 KiB
)

// Common error definitions.
var (
	ErrNoVariantsSpecified    = format.ErrNoVariantsSpecified
	ErrDuplicateVariant       = format.ErrDuplicateVariant
	ErrInvalidVariant         = format.ErrInvalidVariant
	ErrStubMissing            = errors.New("stub binary path is required and must exist")
	ErrVariantNotFound        = errors.New("variant binary file not found")
	ErrChecksumMismatch       = errors.New("variant payload checksum mismatch")
	ErrSizeMismatch           = codec.ErrSizeMismatch
	ErrInvalidELF             = errors.New("invalid ELF binary")
	ErrUnsupportedArch        = errors.New("unsupported target architecture")
	ErrUnsupportedOS          = errors.New("unsupported target operating system")
	ErrConflictingDictOptions = errors.New("cannot combine forced dictionary with dictionary profitability gating")
	ErrSpoolBudgetExceeded    = errors.New("dictionary profitability staging spool budget exceeded")
)

// VariantCompressionOptions configures compression parameters for a specific variant level.
type VariantCompressionOptions struct {
	Profile             string
	Compression         string
	Level               string
	ClearInheritedLevel bool
}

// WarnFunc is a callback invoked when non-fatal diagnostic warnings occur during packaging.
type WarnFunc func(format string, args ...any)

// Options configures the packaging process.
type Options struct {
	StubPath               string
	OutputPath             string
	AppName                string
	TargetOS               string
	TargetArch             string
	Variants               map[string]string // level -> binary path
	Profile                string            // "latency", "balanced", "size"
	Compression            string            // "zstd", "lz4", "none" (or "zstd:best")
	CompressionLevel       string            // level string or numeric
	EnableDict             bool              // Train and embed a shared Zstandard dictionary across variants
	DictProfitable         bool              // Train a candidate dictionary and embed it only when strictly smaller than no-dictionary
	DictSize               int               // Target dictionary size in bytes (default: 112 KB)
	MaxSpoolBytes          int64             // Optional staging spool limit for DictProfitable (0 uses MaxDictProfitabilitySpoolBytes)
	VariantCompression     map[string]VariantCompressionOptions
	Permissions            os.FileMode
	FormatVersion          int                                       // FormatVersion2 (default) or FormatVersion3
	V3AvgChunkSize         int                                       // Optional FastCDC average chunk size for Format v3 (0 = 128 KiB)
	V3DisableELFFilter     bool                                      // Disable reversible ISA filter normalization in Format v3
	V3PruneRedundant       bool                                      // Statically alias redundant higher Format v3 tiers to predecessors
	V3PruneMinUniqueBlocks int                                       // Min unique blocks to keep a higher v3 tier (0 defaults to 1)
	V3PruneReportCallback  func(report *V3PruneReport)               // Optional callback receiving Format v3 pruning telemetry
	FsVerity               bool                                      // Compute and embed Format v3 fs-verity Merkle root digests
	CreatedUnix            *int64                                    // Optional creation epoch in Unix seconds; nil uses wall clock
	SkipELFValidation      bool                                      // Bypass ELF validation (primarily for tests)
	AllowMixedABI          bool                                      // Allow packaging variants with differing declared ABI requirements
	AllowTierMismatch      bool                                      // Allow declared microarchitecture tier mismatches with warning
	ABIReportCallback      func(report *ArtifactABIReport)           // Optional callback receiving the aggregate ABI report
	VerifyOutput           bool                                      // Atomically verify integrity and buildinfo drift before rename
	VerifyReportCallback   func(report *PostPackVerifyReport)        // Optional callback receiving post-pack verification report
	WarnFunc               WarnFunc                                  // Optional diagnostic warning callback for non-fatal assembly telemetry
	VariantValidator       func(level, snapshottedPath string) error // Optional validator on snapshotted variants
	OwnedVariantDir        string                                    // Optional private 0700 EUID-owned dir for in-place variant handoff
	VariantWorkerLimit     int                                       // Optional positive limit for outer variant workers
	VariantWorkers         func(int)                                 // Optional callback reporting the selected outer worker count
	ownedRoot              *ownedVariantRoot                         // Pinned root handle kept open across Pack when OwnedVariantDir is used
}

func (o *Options) warnf(format string, args ...any) {
	if o != nil && o.WarnFunc != nil {
		o.WarnFunc(format, args...)
	}
}

// DefaultOptions returns a new Options instance initialized with safe, recommended defaults:
// Format v2 binary table, balanced profile, standard 0755 file permissions,
// linux/amd64 target OS/architecture, and an initialized variants map.
// Compression is left empty so profile defaults or explicit overrides resolve naturally.
func DefaultOptions() Options {
	return Options{
		TargetOS:      "linux",
		TargetArch:    microarch.ArchAMD64,
		Variants:      make(map[string]string),
		Profile:       codec.ProfileBalanced,
		Compression:   "",
		Permissions:   defaultFileMode,
		FormatVersion: format.FormatVersionCurrent,
	}
}

// VerificationResult contains the result of verifying an individual embedded variant.
type VerificationResult struct {
	Level            string `json:"level"`
	CompressedSize   int64  `json:"compressed_size"`
	UncompressedSize int64  `json:"uncompressed_size"`
	ExpectedSHA256   string `json:"expected_sha256"`
	ActualSHA256     string `json:"actual_sha256"`
	Valid            bool   `json:"valid"`
	Error            error  `json:"-"`
	ErrorString      string `json:"error,omitzero"`
}

const (
	sampleChunkSize    = 4 * 1024 // 4 KB per sample chunk
	maxSamplesPerFile  = 32
	minVariantsForDict = 2
)

func sampleVariantPayloads(variantPaths map[string]string, levels []string) ([][]byte, error) {
	return sampleVariantPayloadsWithOpener(variantPaths, levels, openInput)
}

func sampleVariantPayloadsWithOpener(
	variantPaths map[string]string,
	levels []string,
	opener func(string) (*os.File, error),
) ([][]byte, error) {
	const maxSampleBytes = 4 * 1024 * 1024
	var samples [][]byte
	remaining := maxSampleBytes
	for _, lvl := range levels {
		chunks, err := sampleInputWithOpener(variantPaths[lvl], remaining, opener)
		if err != nil {
			return nil, fmt.Errorf("sampling variant %s: %w", lvl, err)
		}
		for _, chunk := range chunks {
			remaining -= len(chunk)
		}
		samples = append(samples, chunks...)
	}
	return samples, nil
}

func sampleInput(path string, budget int) ([][]byte, error) {
	return sampleInputWithOpener(path, budget, openInput)
}

func sampleInputWithOpener(path string, budget int, opener func(string) (*os.File, error)) ([][]byte, error) {
	f, err := opener(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	stat, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !stat.Mode().IsRegular() || stat.Size() <= 0 {
		return nil, ErrInvalidELF
	}
	if stat.Size() > format.MaxPayloadSize {
		return nil, format.ErrPayloadTooLarge
	}
	step := max(stat.Size()/maxSamplesPerFile, sampleChunkSize)
	var samples [][]byte
	for offset := int64(0); offset < stat.Size() && len(samples) < maxSamplesPerFile; offset += step {
		size := int(min(int64(sampleChunkSize), stat.Size()-offset))
		if size > budget {
			return nil, fmt.Errorf("%w: dictionary sample budget exceeded", format.ErrPayloadTooLarge)
		}
		chunk := make([]byte, size)
		if _, err := f.ReadAt(chunk, offset); err != nil {
			return nil, err
		}
		samples = append(samples, chunk)
		budget -= size
	}
	return samples, nil
}

func isSizeProfile(profile string) bool {
	return strings.EqualFold(strings.TrimSpace(profile), codec.ProfileSize)
}

func prepareSharedDictionary(opts *Options, levels []string) ([]byte, string, error) {
	enableDict := opts.EnableDict
	autoCandidate := opts.DictProfitable || isSizeProfile(opts.Profile)
	if !enableDict && autoCandidate && len(levels) >= minVariantsForDict {
		var err error
		enableDict, err = hasDictionaryCapableVariant(opts, levels)
		if err != nil {
			return nil, "", err
		}
	}

	if !enableDict {
		return nil, "", nil
	}

	if len(levels) < minVariantsForDict {
		return nil, "", errors.New("training shared dictionary: requires at least two variants")
	}

	samples, err := sampleVariantPayloadsWithOpener(opts.Variants, levels, opts.openVariantInput)
	if err != nil {
		if opts.EnableDict {
			return nil, "", fmt.Errorf("sampling variants for dictionary training: %w", err)
		}
		opts.warnf("shared dictionary training failed (sampling variants: %v); proceeding with independent variant compression", err)
		return nil, "", nil
	}

	if len(samples) == 0 {
		if opts.EnableDict {
			return nil, "", errors.New("training shared dictionary: no sample data")
		}
		opts.warnf("shared dictionary training failed (no sample data); proceeding with independent variant compression")
		return nil, "", nil
	}

	dictSize := opts.DictSize
	if dictSize <= 0 {
		dictSize = codec.DefaultDictSize
	}

	dict, tErr := codec.TrainDictionary(samples, dictSize, opts.CompressionLevel)
	if tErr != nil {
		if opts.EnableDict {
			return nil, "", fmt.Errorf("training shared dictionary: %w", tErr)
		}
		opts.warnf("shared dictionary training failed (%v); proceeding with independent variant compression", tErr)
		return nil, "", nil
	}

	if len(dict) == 0 {
		if opts.EnableDict {
			return nil, "", errors.New("training shared dictionary: empty dictionary produced")
		}
		opts.warnf("shared dictionary training failed (empty dictionary produced); proceeding with independent variant compression")
		return nil, "", nil
	}

	h := sha256.Sum256(dict)
	return dict, hex.EncodeToString(h[:]), nil
}

func hasDictionaryCapableVariant(opts *Options, levels []string) (bool, error) {
	for _, lvl := range levels {
		size, err := opts.statVariantSize(opts.Variants[lvl])
		if err != nil {
			return false, fmt.Errorf("stat variant %s for dictionary selection: %w", lvl, err)
		}
		c, _, err := resolveVariantCompression(opts, lvl, size)
		if err != nil {
			return false, err
		}
		if _, ok := c.(codec.DictCodec); ok {
			return true, nil
		}
	}
	return false, nil
}

// Pack stitches the stub and compressed variant binaries into a complete microfat fat executable.
func Pack(opts Options) (*format.Index, error) {
	var createdUnix int64
	if opts.CreatedUnix == nil {
		createdUnix = time.Now().Unix()
	} else {
		createdUnix = *opts.CreatedUnix
	}

	// Validate configuration first; validate ELF bytes only after pinning the inputs.
	validateELF := !opts.SkipELFValidation
	opts.SkipELFValidation = true
	if err := validateOptions(&opts); err != nil {
		return nil, err
	}
	opts.SkipELFValidation = !validateELF
	cleanup, err := snapshotInputs(&opts)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	levels := sortVariantLevels(opts.Variants, opts.TargetArch)

	if !opts.SkipELFValidation {
		if err := validateInputMicroarchTiers(&opts, levels); err != nil {
			return nil, err
		}
		if err := validateStubForFormat(&opts); err != nil {
			return nil, err
		}
	}

	var abiReport *ArtifactABIReport
	if opts.V3PruneRedundant && opts.FormatVersion == format.FormatVersion3 {
		userABICB := opts.ABIReportCallback
		opts.ABIReportCallback = func(report *ArtifactABIReport) {
			abiReport = report
			if userABICB != nil {
				userABICB(report)
			}
		}
		defer func() {
			opts.ABIReportCallback = userABICB
		}()
	}

	if err := validatePayloadABIs(&opts, levels); err != nil {
		return nil, err
	}

	if opts.FormatVersion == format.FormatVersion3 {
		return packV3(&opts, levels, createdUnix, abiReport)
	}

	dictBytes, dictSHAHex, err := prepareSharedDictionary(&opts, levels)
	if err != nil {
		return nil, err
	}

	// Create temporary file in the destination directory for atomic replacement
	outDir := filepath.Dir(opts.OutputPath)
	tmpFile, err := os.CreateTemp(outDir, ".microfat-pack-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("creating temporary output file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}()

	// 1. Stream Stub Binary into tmpFile without retaining a heap copy across variant compression
	currentOffset, err := writeStubBinaryFromPath(tmpFile, opts.StubPath)
	if err != nil {
		return nil, err
	}
	idx := &format.Index{
		Version:     opts.FormatVersion,
		AppName:     opts.AppName,
		TargetOS:    opts.TargetOS,
		TargetArch:  opts.TargetArch,
		CreatedUnix: createdUnix,
		Variants:    make([]format.VariantEntry, 0, len(levels)),
	}

	useProfitableGate := !opts.EnableDict && (opts.DictProfitable || isSizeProfile(opts.Profile))
	if useProfitableGate && len(dictBytes) > 0 {
		return assembleAndFinalizeProfitableArtifact(
			tmpFile, tmpPath, outDir, levels, &opts, currentOffset, idx, dictBytes, dictSHAHex,
		)
	}

	variantEntries, newOffset, err := writeDictionaryAndVariants(tmpFile, outDir, levels, &opts, currentOffset, idx, dictBytes, dictSHAHex)
	if err != nil {
		return nil, err
	}
	currentOffset = newOffset
	idx.Variants = append(idx.Variants, variantEntries...)

	// 4. Write Index and Trailer
	if _, err := format.WriteIndexAndTrailerWithVersion(tmpFile, idx, currentOffset, opts.FormatVersion); err != nil {
		return nil, fmt.Errorf("writing index and trailer: %w", err)
	}

	// 5. Optionally verify staged artifact, sync, chmod and atomically move
	if err := finalizeVerifiedOutputFile(tmpFile, tmpPath, &opts); err != nil {
		return nil, err
	}

	return idx, nil
}

func writeDictionaryAndVariants(
	tmpFile *os.File,
	outDir string,
	levels []string,
	opts *Options,
	currentOffset int64,
	idx *format.Index,
	dictBytes []byte,
	dictSHAHex string,
) ([]format.VariantEntry, int64, error) {
	if len(dictBytes) > 0 {
		dictOffset := currentOffset
		dictSize := int64(len(dictBytes))
		nextOffset, advErr := advanceLayoutOffset(currentOffset, dictSize)
		if advErr != nil {
			return nil, 0, fmt.Errorf("advancing dictionary layout offset: %w", advErr)
		}
		if _, err := tmpFile.Write(dictBytes); err != nil {
			return nil, 0, fmt.Errorf("writing dictionary payload: %w", err)
		}
		currentOffset = nextOffset
		idx.DictionaryOffset = dictOffset
		idx.DictionarySize = dictSize
		idx.DictionarySHA256 = dictSHAHex
		idx.DictionaryID = codec.DefaultDictionaryID
	}
	return writeAllVariantPayloads(tmpFile, outDir, levels, opts, currentOffset, dictBytes)
}

func validateOptions(opts *Options) error {
	if len(opts.Variants) == 0 {
		return ErrNoVariantsSpecified
	}
	if opts.StubPath == "" {
		return ErrStubMissing
	}
	if opts.OutputPath == "" {
		return errors.New("output path must not be empty")
	}
	if !utf8.ValidString(opts.AppName) {
		return errors.New("application name must be valid UTF-8")
	}
	targetOS, err := NormalizeTargetOS(opts.TargetOS)
	if err != nil {
		return err
	}
	opts.TargetOS = targetOS
	if opts.TargetArch == "" {
		opts.TargetArch = microarch.ArchAMD64
	}
	arch, err := NormalizeTargetArch(opts.TargetArch)
	if err != nil {
		return err
	}
	opts.TargetArch = arch
	if opts.Permissions == 0 {
		opts.Permissions = defaultFileMode
	}
	if err := validateDictionaryAndFormatOptions(opts); err != nil {
		return err
	}

	seenLevels := make(map[string]string, len(opts.Variants))
	for lvl, varPath := range opts.Variants {
		if strings.TrimSpace(lvl) == "" {
			return fmt.Errorf("%w: variant level must not be empty", ErrInvalidVariant)
		}
		normLvl := format.NormalizeVariant(lvl)
		if microarch.Rank(opts.TargetArch, lvl) < 0 {
			return fmt.Errorf("%w: unrecognized or invalid microarchitecture level %q for arch %s",
				ErrInvalidVariant, lvl, opts.TargetArch)
		}
		if prev, exists := seenLevels[normLvl]; exists {
			return fmt.Errorf("%w: variant %q conflicts with %q (both normalize to %q)",
				ErrDuplicateVariant, lvl, prev, normLvl)
		}
		seenLevels[normLvl] = lvl

		if !opts.SkipELFValidation {
			if err := ValidateELFBinary(varPath, opts.TargetOS, opts.TargetArch); err != nil {
				return fmt.Errorf("validating variant %s: %w", lvl, err)
			}
		}
	}

	normalizedCompression := make(map[string]VariantCompressionOptions, len(opts.VariantCompression))
	seenCompressionLevels := make(map[string]string, len(opts.VariantCompression))
	for lvl, comp := range opts.VariantCompression {
		if strings.TrimSpace(lvl) == "" {
			return fmt.Errorf("%w: variant compression level must not be empty", ErrInvalidVariant)
		}
		normLvl := format.NormalizeVariant(lvl)
		if microarch.Rank(opts.TargetArch, lvl) < 0 {
			return fmt.Errorf("%w: unrecognized or invalid variant compression level %q for arch %s",
				ErrInvalidVariant, lvl, opts.TargetArch)
		}
		if prev, exists := seenCompressionLevels[normLvl]; exists {
			return fmt.Errorf("%w: compression override %q conflicts with %q (both normalize to %q)",
				ErrDuplicateVariant, lvl, prev, normLvl)
		}
		seenCompressionLevels[normLvl] = lvl
		normalizedCompression[normLvl] = comp
	}
	opts.VariantCompression = normalizedCompression

	if !opts.SkipELFValidation {
		if err := ValidateELFBinary(opts.StubPath, opts.TargetOS, opts.TargetArch); err != nil {
			return fmt.Errorf("validating stub: %w", err)
		}
	}
	return nil
}

func validateStubForFormat(opts *Options) error {
	if opts.FormatVersion != format.FormatVersion3 {
		return nil
	}
	engine := format.DetectStubEngine(opts.StubPath)
	if engine == format.StubEngineGoMinimal || engine == format.StubEngineGoFull {
		return fmt.Errorf(
			"%w: legacy Go launcher stub (%s) does not support Format v3; use --format-version 2 or a v0.5.0+ Rust launcher stub",
			ErrInvalidELF, engine,
		)
	}
	return nil
}

func validateDictionaryAndFormatOptions(opts *Options) error {
	if opts.EnableDict && opts.DictProfitable {
		return ErrConflictingDictOptions
	}
	if opts.DictSize < 0 || opts.DictSize > codec.MaxDictSize {
		return fmt.Errorf("invalid dictionary size %d: must be between 1 and %d bytes", opts.DictSize, codec.MaxDictSize)
	}
	if opts.MaxSpoolBytes < 0 {
		return fmt.Errorf("%w: negative max spool bytes %d", ErrSpoolBudgetExceeded, opts.MaxSpoolBytes)
	}
	if opts.FormatVersion == format.FormatVersion1 {
		return fmt.Errorf("%w: Format v1 was removed in v0.4.0; use Format v2", format.ErrUnsupportedVersion)
	}
	if opts.FormatVersion != 0 && opts.FormatVersion != format.FormatVersion2 && opts.FormatVersion != format.FormatVersion3 {
		return fmt.Errorf("%w: got version %d, expected %d or %d",
			format.ErrUnsupportedVersion, opts.FormatVersion, format.FormatVersion2, format.FormatVersion3)
	}
	if opts.V3PruneMinUniqueBlocks < 0 {
		return fmt.Errorf("invalid --prune-min-unique-blocks %d: must be >= 1", opts.V3PruneMinUniqueBlocks)
	}
	if opts.V3PruneMinUniqueBlocks > 0 && !opts.V3PruneRedundant {
		return errors.New("--prune-min-unique-blocks requires --prune-redundant")
	}
	if opts.FormatVersion == 0 {
		opts.FormatVersion = format.FormatVersionCurrent
	}
	if opts.V3AvgChunkSize != 0 {
		if opts.FormatVersion != format.FormatVersion3 {
			return errors.New("--v3-chunk-size is only supported with Format v3 (--format-version 3)")
		}
		if opts.V3AvgChunkSize < V3MinAvgChunkSize || opts.V3AvgChunkSize > V3MaxAvgChunkSize {
			return fmt.Errorf("invalid v3 average chunk size %d: must be between %d and %d bytes",
				opts.V3AvgChunkSize, V3MinAvgChunkSize, V3MaxAvgChunkSize)
		}
	}
	if opts.V3PruneRedundant && opts.FormatVersion != format.FormatVersion3 {
		return errors.New("--prune-redundant is only supported with Format v3 (--format-version 3)")
	}
	if opts.FsVerity && opts.FormatVersion != format.FormatVersion3 {
		return errors.New("--fs-verity requires --format-version 3")
	}
	return nil
}

// NormalizeTargetArch canonicalizes supported architecture aliases and case variants.
func NormalizeTargetArch(arch string) (string, error) {
	switch strings.ToLower(arch) {
	case microarch.ArchAMD64, "x86_64", "x86-64":
		return microarch.ArchAMD64, nil
	case microarch.ArchARM64, "aarch64":
		return microarch.ArchARM64, nil
	default:
		return "", fmt.Errorf("%w: %q (expected amd64 or arm64)", ErrUnsupportedArch, arch)
	}
}

// NormalizeTargetOS applies the Linux-only producer policy shared by pack and build.
// An omitted target defaults to Linux; case variants serialize as "linux".
func NormalizeTargetOS(targetOS string) (string, error) {
	if targetOS == "" || strings.EqualFold(targetOS, "linux") {
		return "linux", nil
	}
	return "", fmt.Errorf("%w: %q (expected linux)", ErrUnsupportedOS, targetOS)
}

func sortVariantLevels(variants map[string]string, targetArch string) []string {
	levels := make([]string, 0, len(variants))
	for lvl := range variants {
		levels = append(levels, lvl)
	}
	sort.Slice(levels, func(i, j int) bool {
		return microarch.Compare(targetArch, levels[i], levels[j]) < 0
	})
	return levels
}

func writeVariantPayload(
	tmpFile *os.File,
	lvl string,
	path string,
	opts *Options,
	currentOffset int64,
	dict []byte,
) (format.VariantEntry, int64, error) {
	variantPath := filepath.Clean(path)
	variantBytes, err := opts.readVariantBoundedInput(variantPath, format.MaxPayloadSize)
	if err != nil {
		return format.VariantEntry{}, 0, fmt.Errorf("%w: %s (%w)", ErrVariantNotFound, variantPath, err)
	}

	rawHash := sha256.Sum256(variantBytes)
	rawHashHex := hex.EncodeToString(rawHash[:])
	uncompressedSize := int64(len(variantBytes))
	variantOffset := currentOffset

	c, resolvedLevel, err := resolveVariantCompression(opts, lvl, uncompressedSize)
	if err != nil {
		return format.VariantEntry{}, 0, err
	}

	if err := compressVariantIntoWriter(tmpFile, lvl, c, resolvedLevel, variantBytes, dict); err != nil {
		return format.VariantEntry{}, 0, err
	}

	newOffset, err := tmpFile.Seek(0, io.SeekCurrent)
	if err != nil {
		return format.VariantEntry{}, 0, fmt.Errorf("seeking current file offset: %w", err)
	}
	compressedSize, extErr := computeSegmentExtent(variantOffset, newOffset, format.MaxPayloadSize, uncompressedSize)
	if extErr != nil {
		return format.VariantEntry{}, 0, extErr
	}

	entry := format.VariantEntry{
		Level:            format.NormalizeVariant(lvl),
		Offset:           variantOffset,
		CompressedSize:   compressedSize,
		UncompressedSize: uncompressedSize,
		SHA256:           rawHashHex,
		Compression:      c.Name(),
	}
	return entry, newOffset, nil
}

func resolveVariantCompression(opts *Options, lvl string, uncompressedSize int64) (codec.Codec, string, error) {
	profile := opts.Profile
	compAlgo := opts.Compression
	compLevel := opts.CompressionLevel

	normLvl := format.NormalizeVariant(lvl)
	varComp, hasOverride := opts.VariantCompression[normLvl]
	if hasOverride {
		if varComp.ClearInheritedLevel {
			compLevel = ""
			if algo, inline := codec.ParseCompressionSpec(compAlgo); inline != "" {
				compAlgo = algo
			}
		}
		profile, compAlgo, compLevel = codec.MergeCompressionOverrides(
			profile, compAlgo, compLevel,
			varComp.Profile, varComp.Compression, varComp.Level,
		)
	}

	c, resolvedLevel, err := codec.ResolveCompression(profile, compAlgo, compLevel, uncompressedSize)
	if err != nil {
		return nil, "", fmt.Errorf("resolving compression for variant %s: %w", lvl, err)
	}
	return c, resolvedLevel, nil
}

func finalizeOutputFile(tmpFile *os.File, tmpPath, outputPath string, perms os.FileMode) error {
	if err := tmpFile.Sync(); err != nil {
		return fmt.Errorf("syncing output file: %w", err)
	}
	if err := tmpFile.Chmod(perms); err != nil {
		return fmt.Errorf("chmodding output file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("closing output file: %w", err)
	}
	if err := os.Rename(tmpPath, outputPath); err != nil {
		return fmt.Errorf("moving temporary file to output %s: %w", outputPath, err)
	}
	return nil
}

// TrimOptions configures optional metadata behavior for TrimBinaryWithOptions.
type TrimOptions struct {
	// CreatedUnix overrides the trimmed index creation timestamp when non-nil.
	// When nil, TrimBinaryWithOptions preserves the source container's CreatedUnix.
	CreatedUnix *int64
}

// TrimBinary extracts only the specified targetLevel variant, keeping the launcher stub intact,
// and produces a single-variant trimmed fat binary written to out.
func TrimBinary(r io.ReaderAt, totalSize int64, targetLevel string, out io.Writer) (*format.Index, error) {
	return TrimBinaryWithOptions(r, totalSize, targetLevel, out, TrimOptions{})
}

// TrimBinaryWithOptions extracts only targetLevel and produces a single-variant trimmed fat binary
// written to out, preserving source CreatedUnix unless opts.CreatedUnix overrides it.
func TrimBinaryWithOptions(
	r io.ReaderAt,
	totalSize int64,
	targetLevel string,
	out io.Writer,
	opts TrimOptions,
) (*format.Index, error) {
	idx, err := format.ReadTrailerAndIndex(r, totalSize)
	if err != nil {
		return nil, fmt.Errorf("reading index: %w", err)
	}

	if idx.Version == format.FormatVersion3 && idx.V3 != nil {
		return trimBinaryV3(r, totalSize, idx.V3, targetLevel, out, opts)
	}

	if len(idx.Variants) == 0 {
		return nil, errors.New("binary index contains no variants")
	}

	selected, found := idx.FindVariant(targetLevel)
	if !found {
		return nil, fmt.Errorf("variant level %q not found in binary manifest", targetLevel)
	}

	stubSize := idx.Variants[0].Offset
	if idx.DictionarySize > 0 {
		stubSize = idx.DictionaryOffset
	}
	if stubSize <= 0 || stubSize > totalSize {
		return nil, errors.New("invalid stub offset in binary index")
	}

	keepDict := idx.DictionarySize > 0 && strings.EqualFold(selected.Compression, codec.AlgorithmZstd)
	var dictBytes []byte
	if keepDict {
		dictBytes, err = readVerifiedDictionary(r, idx)
		if err != nil {
			return nil, fmt.Errorf("verifying dictionary before trim: %w", err)
		}
	}
	if err := extractVariantWithDict(r, idx, *selected, dictBytes, io.Discard); err != nil {
		return nil, fmt.Errorf("verifying selected variant %q before trim: %w", selected.Level, err)
	}

	// 1. Copy Stub Binary Bytes (offset 0 to stubSize)
	stubReader := io.NewSectionReader(r, 0, stubSize)
	if _, err := io.Copy(out, stubReader); err != nil {
		return nil, fmt.Errorf("copying stub binary: %w", err)
	}

	currentOffset := stubSize
	var dictOffset int64
	if keepDict {
		var dictErr error
		dictOffset, currentOffset, dictErr = copyTrimmedSegment(
			out, r, idx.DictionaryOffset, idx.DictionarySize, currentOffset, "dictionary",
		)
		if dictErr != nil {
			return nil, dictErr
		}
	}

	variantOffset, currentOffset, varErr := copyTrimmedSegment(
		out, r, selected.Offset, selected.CompressedSize, currentOffset, "variant",
	)
	if varErr != nil {
		return nil, varErr
	}

	createdUnix := idx.CreatedUnix
	if opts.CreatedUnix != nil {
		createdUnix = *opts.CreatedUnix
	}

	newIdx := &format.Index{
		Version:     idx.Version,
		AppName:     idx.AppName,
		TargetOS:    idx.TargetOS,
		TargetArch:  idx.TargetArch,
		CreatedUnix: createdUnix,
		Variants: []format.VariantEntry{
			{
				Level:            selected.Level,
				Offset:           variantOffset,
				CompressedSize:   selected.CompressedSize,
				UncompressedSize: selected.UncompressedSize,
				SHA256:           selected.SHA256,
				Compression:      selected.Compression,
			},
		},
	}
	if keepDict {
		newIdx.DictionaryOffset = dictOffset
		newIdx.DictionarySize = idx.DictionarySize
		newIdx.DictionarySHA256 = idx.DictionarySHA256
		newIdx.DictionaryID = idx.DictionaryID
	}

	// 4. Write New Index and Trailer
	if _, err := format.WriteIndexAndTrailer(out, newIdx, currentOffset); err != nil {
		return nil, fmt.Errorf("writing trimmed index and trailer: %w", err)
	}

	return newIdx, nil
}

func copyTrimmedSegment(
	out io.Writer,
	r io.ReaderAt,
	srcOffset, size, currentOffset int64,
	label string,
) (int64, int64, error) {
	nextOffset, err := advanceLayoutOffset(currentOffset, size)
	if err != nil {
		return 0, 0, fmt.Errorf("advancing %s layout offset: %w", label, err)
	}
	if _, err := io.Copy(out, io.NewSectionReader(r, srcOffset, size)); err != nil {
		return 0, 0, fmt.Errorf("copying %s frame: %w", label, err)
	}
	return currentOffset, nextOffset, nil
}

// VerifyBinary reads the index and decompresses each variant to verify SHA-256 checksums and boundaries.
func VerifyBinary(r io.ReaderAt, totalSize int64) (*format.Index, []VerificationResult, error) {
	idx, err := format.ReadTrailerAndIndex(r, totalSize)
	if err != nil {
		return nil, nil, fmt.Errorf("reading index: %w", err)
	}

	if idx.Version == format.FormatVersion3 && idx.V3 != nil {
		return verifyBinaryV3(r, idx, idx.V3)
	}

	var dictBytes []byte
	if idx.DictionarySize > 0 {
		if idx.DictionarySize > format.MaxDictionarySize || idx.DictionaryOffset < 0 {
			return nil, nil, fmt.Errorf("%w: dictionary size %d or offset %d out of bounds",
				format.ErrInvalidDictionary, idx.DictionarySize, idx.DictionaryOffset)
		}
		if idx.DictionarySHA256 == "" || !format.ValidateChecksum(idx.DictionarySHA256) {
			return nil, nil, fmt.Errorf("%w: dictionary missing or invalid sha256 checksum", format.ErrInvalidChecksum)
		}
		dictBytes = make([]byte, idx.DictionarySize)
		if _, err := r.ReadAt(dictBytes, idx.DictionaryOffset); err != nil {
			return nil, nil, fmt.Errorf("reading shared dictionary: %w", err)
		}
		h := sha256.Sum256(dictBytes)
		actualHex := hex.EncodeToString(h[:])
		if actualHex != idx.DictionarySHA256 {
			return nil, nil, fmt.Errorf("%w: expected %s, got %s", format.ErrDictionaryCorrupted, idx.DictionarySHA256, actualHex)
		}
	}

	results := make([]VerificationResult, 0, len(idx.Variants))
	for _, v := range idx.Variants {
		res := VerificationResult{
			Level:            v.Level,
			CompressedSize:   v.CompressedSize,
			UncompressedSize: v.UncompressedSize,
			ExpectedSHA256:   v.SHA256,
		}

		c, err := codec.Get(v.Compression)
		if err != nil {
			res.Error = fmt.Errorf("lookup codec %q for variant %s: %w", v.Compression, v.Level, err)
			res.ErrorString = res.Error.Error()
			results = append(results, res)
			continue
		}

		hasher := sha256.New()
		if err := codec.DecompressSectionWithOptionalDict(
			c, hasher, r, v.Offset, v.CompressedSize, v.UncompressedSize, dictBytes,
		); err != nil {
			res.Error = fmt.Errorf("decompressing variant payload: %w", err)
			res.ErrorString = res.Error.Error()
			results = append(results, res)
			continue
		}

		actualHashHex := hex.EncodeToString(hasher.Sum(nil))
		res.ActualSHA256 = actualHashHex

		if v.SHA256 == "" || !format.ValidateChecksum(v.SHA256) {
			res.Error = fmt.Errorf("%w: missing or invalid expected sha256 checksum for variant %s", format.ErrInvalidChecksum, v.Level)
			res.ErrorString = res.Error.Error()
			results = append(results, res)
			continue
		} else if actualHashHex != v.SHA256 {
			res.Error = fmt.Errorf("%w: expected %s, got %s", ErrChecksumMismatch, v.SHA256, actualHashHex)
			res.ErrorString = res.Error.Error()
			results = append(results, res)
			continue
		}

		res.Valid = true
		results = append(results, res)
	}

	return idx, results, nil
}

func validatePayloadABIs(opts *Options, levels []string) error {
	if opts.SkipELFValidation {
		if opts.ABIReportCallback != nil {
			variantReports := make([]*VariantABIReport, 0, len(levels))
			for _, lvl := range levels {
				variantReports = append(variantReports, &VariantABIReport{
					Level:        lvl,
					Path:         opts.Variants[lvl],
					Completeness: MetadataSkipped,
				})
			}
			opts.ABIReportCallback(&ArtifactABIReport{
				TargetOS:   opts.TargetOS,
				TargetArch: opts.TargetArch,
				Variants:   variantReports,
				Status:     ComparisonSkipped,
				Consistent: false,
			})
		}
		return nil
	}

	variantReports := make([]*VariantABIReport, 0, len(levels))
	sharedAcc := NewArtifactMetadataAccounting(MaxArtifactMetadataBytes)
	for _, lvl := range levels {
		rep, err := inspectVariantABIFileWithOpener(lvl, opts.Variants[lvl], sharedAcc, opts.openVariantBoundedReaderAt)
		if err != nil {
			return err
		}
		rep.Level = lvl
		rep.Path = opts.Variants[lvl]
		variantReports = append(variantReports, rep)
	}

	artifactReport, err := CompareVariantABIs(variantReports, opts.AllowMixedABI)
	if err != nil {
		return err
	}
	artifactReport.TargetOS = opts.TargetOS
	artifactReport.TargetArch = opts.TargetArch

	for _, w := range artifactReport.Warnings {
		opts.warnf("%s", w)
	}
	if opts.ABIReportCallback != nil {
		opts.ABIReportCallback(artifactReport)
	}
	return nil
}

func writeStubBinaryFromPath(tmpFile *os.File, stubPath string) (int64, error) {
	f, size, err := openBoundedReaderAt(stubPath, format.MaxPayloadSize)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrStubMissing, err)
	}
	defer func() { _ = f.Close() }()

	if err := copyBoundedInput(tmpFile, f, format.MaxPayloadSize, size); err != nil {
		return 0, fmt.Errorf("writing stub binary: %w", err)
	}
	return size, nil
}

func inspectVariantABIFile(lvl, path string, shared *ArtifactMetadataAccounting) (*VariantABIReport, error) {
	return inspectVariantABIFileWithOpener(lvl, path, shared, openBoundedReaderAt)
}

func inspectVariantABIFileWithOpener(
	lvl, path string,
	shared *ArtifactMetadataAccounting,
	opener func(string, int64) (*os.File, int64, error),
) (*VariantABIReport, error) {
	f, size, err := opener(path, format.MaxPayloadSize)
	if err != nil {
		return nil, fmt.Errorf("reading snapshotted variant %s: %w", lvl, err)
	}
	defer func() { _ = f.Close() }()

	unsignedSize := uint64(size) // #nosec G115 -- opener guarantees 0 < size <= MaxPayloadSize.
	rep, err := InspectELFABIReaderAtWithAccounting(f, unsignedSize, shared)
	if err != nil {
		return nil, fmt.Errorf("inspecting declared ABI for variant %s: %w", lvl, err)
	}
	if err := verifyBoundedReaderAtUnchanged(f, size, format.MaxPayloadSize); err != nil {
		return nil, fmt.Errorf("reading snapshotted variant %s: %w", lvl, err)
	}
	return rep, nil
}

// ValidateELFBinary checks if the file at path is a valid 64-bit ELF binary matching targetOS and targetArch.
func ValidateELFBinary(path string, targetOS, targetArch string) error {
	return validateELFBinaryWithOpener(path, targetOS, targetArch, openBoundedReaderAt)
}

func validateELFBinaryWithOpener(
	path string,
	targetOS, targetArch string,
	opener func(string, int64) (*os.File, int64, error),
) error {
	osName, err := NormalizeTargetOS(targetOS)
	if err != nil {
		return err
	}
	arch, err := NormalizeTargetArch(targetArch)
	if err != nil {
		return err
	}
	f, size, err := opener(path, format.MaxPayloadSize)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	unsignedSize := uint64(size) // #nosec G115 -- opener guarantees 0 < size <= MaxPayloadSize.
	elfFile, err := readExecutableELFReaderAt(f, unsignedSize)
	if err != nil {
		return fmt.Errorf("%w (%s): %w", ErrInvalidELF, path, err)
	}

	if elfFile.Class != elf.ELFCLASS64 {
		return fmt.Errorf("%w (%s): expected 64-bit ELF, got class %v", ErrInvalidELF, path, elfFile.Class)
	}

	switch arch {
	case microarch.ArchAMD64:
		if elfFile.Machine != elf.EM_X86_64 {
			return fmt.Errorf("%w (%s): machine type %v does not match target architecture %s (expected EM_X86_64)",
				ErrInvalidELF, path, elfFile.Machine, targetArch)
		}
	case microarch.ArchARM64:
		if elfFile.Machine != elf.EM_AARCH64 {
			return fmt.Errorf("%w (%s): machine type %v does not match target architecture %s (expected EM_AARCH64)",
				ErrInvalidELF, path, elfFile.Machine, targetArch)
		}
	}
	if err := validateExecutableELF(elfFile, unsignedSize); err != nil {
		return fmt.Errorf("%w (%s): %w", ErrInvalidELF, path, err)
	}
	if err := validateELFPlatformReaderAt(f, unsignedSize, elfFile, osName, arch); err != nil {
		return fmt.Errorf("%w (%s): %w", ErrInvalidELF, path, err)
	}
	return verifyBoundedReaderAtUnchanged(f, size, format.MaxPayloadSize)
}

// PrewarmVariant extracts and validates an embedded variant into the specified cache directory.
// If the variant payload is already cached with matching size and valid checksum, it skips extraction.
func PrewarmVariant(
	r io.ReaderAt,
	entry *format.VariantEntry,
	cacheDir string,
) (cachedPath string, alreadyCached bool, duration time.Duration, err error) {
	return PrewarmVariantWithDict(r, entry, cacheDir, nil)
}

// PrewarmVariantWithDict extracts and validates an embedded variant using an optional shared dictionary.
func PrewarmVariantWithDict(
	r io.ReaderAt,
	entry *format.VariantEntry,
	cacheDir string,
	dict []byte,
) (cachedPath string, alreadyCached bool, duration time.Duration, err error) {
	return prewarmVariantWithExtractor(entry, cacheDir, func(w io.Writer) error {
		c, lookupErr := codec.Get(entry.Compression)
		if lookupErr != nil {
			return fmt.Errorf("lookup codec %q for %s: %w", entry.Compression, entry.Level, lookupErr)
		}
		return codec.DecompressSectionWithOptionalDict(
			c, w, r, entry.Offset, entry.CompressedSize, entry.UncompressedSize, dict,
		)
	})
}

func validatePrewarmVariantEntry(entry *format.VariantEntry) error {
	if entry == nil {
		return errors.New("nil variant entry")
	}
	if entry.SHA256 == "" || !format.ValidateChecksum(entry.SHA256) {
		return fmt.Errorf("%w: invalid or missing variant checksum %q", format.ErrInvalidChecksum, entry.SHA256)
	}
	if !format.ValidateChecksum(entry.FsVeritySHA256) {
		return fmt.Errorf("%w: invalid fs-verity checksum %q", format.ErrInvalidChecksum, entry.FsVeritySHA256)
	}
	if entry.UncompressedSize <= 0 || entry.UncompressedSize > format.MaxPayloadSize {
		return fmt.Errorf("%w: invalid variant uncompressed size %d", format.ErrPayloadTooLarge, entry.UncompressedSize)
	}
	return nil
}

func prewarmVariantWithExtractor(
	entry *format.VariantEntry,
	cacheDir string,
	extract func(io.Writer) error,
) (cachedPath string, alreadyCached bool, duration time.Duration, err error) {
	if err := validatePrewarmVariantEntry(entry); err != nil {
		return "", false, 0, err
	}

	dirFD, cleanDir, err := format.ResolveCacheDirFD(cacheDir)
	if err != nil {
		return "", false, 0, fmt.Errorf("resolving cache dir %s: %w", cacheDir, err)
	}
	if dirFD >= 0 {
		defer func() { _ = cache.CloseFD(dirFD) }()
	}

	return prewarmVariantAtFD(dirFD, cleanDir, entry, extract)
}

type dirVerityProbeCache struct {
	checked   bool
	supported bool
}

func (p *dirVerityProbeCache) supportsEnable(dirFD int) bool {
	if p == nil {
		return cache.DirSupportsFsVerityEnable(dirFD)
	}
	if !p.checked {
		p.supported = cache.DirSupportsFsVerityEnable(dirFD)
		p.checked = true
	}
	return p.supported
}

func prewarmVariantAtFD(
	dirFD int,
	cleanDir string,
	entry *format.VariantEntry,
	extract func(io.Writer) error,
) (cachedPath string, alreadyCached bool, duration time.Duration, err error) {
	var verityProbe dirVerityProbeCache
	return prewarmVariantAtFDWithProbe(dirFD, cleanDir, entry, extract, &verityProbe)
}

func prewarmVariantAtFDWithProbe(
	dirFD int,
	cleanDir string,
	entry *format.VariantEntry,
	extract func(io.Writer) error,
	verityProbe *dirVerityProbeCache,
) (cachedPath string, alreadyCached bool, duration time.Duration, err error) {
	cachedName := filepath.Clean(entry.SHA256)
	cachedBinary := filepath.Join(cleanDir, cachedName)

	if dirFD >= 0 {
		vfd, openErr := cache.OpenAndValidateVariantAtFD(dirFD, cachedName, entry, false)
		if openErr == nil {
			needsUpgrade := entry.FsVeritySHA256 != "" &&
				cache.IsFsVerityMissingOnFD(vfd) &&
				verityProbe.supportsEnable(dirFD)
			_ = cache.CloseFD(vfd)
			if !needsUpgrade {
				return cachedBinary, true, 0, nil
			}
		}
		if openErr != nil && (cache.IsSymlinkErr(openErr) || errors.Is(openErr, cache.ErrNonRegularFile) ||
			errors.Is(openErr, cache.ErrUnsafeFile)) {
			return "", false, 0, fmt.Errorf("%w: refusal to prewarm over symlink or non-regular file at %s: %w",
				format.ErrCacheWrite, cachedBinary, openErr)
		}
	} else {
		// #nosec G703 -- cleanDir resolved via ResolveCacheDirFD and cachedName validated as hex SHA-256
		fi, lstatErr := os.Lstat(cachedBinary)
		if lstatErr == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				return "", false, 0, fmt.Errorf("%w: refusal to prewarm over symlink or non-regular file at %s",
					format.ErrCacheWrite, cachedBinary)
			}
			if verifyCachedBinary(cachedBinary, entry.UncompressedSize, entry.SHA256) {
				return cachedBinary, true, 0, nil
			}
		}
	}

	decompStart := time.Now()
	cachedBinary, err = cache.MaterializeVariantAtFD(dirFD, cleanDir, entry, extract)
	if err != nil {
		return "", false, 0, err
	}
	decompDuration := time.Since(decompStart)

	return cachedBinary, false, decompDuration, nil
}

// verifyCachedBinary validates that a cached binary exists, is a regular file (not a symlink),
// matches the expected size, and strictly matches the expected SHA-256 checksum over the open descriptor.
func verifyCachedBinary(path string, expectedSize int64, expectedSHA256 string) bool {
	return cache.VerifyBinary(path, expectedSize, expectedSHA256)
}

// PrewarmBinary extracts the specified variant levels (or all variants if targetLevels is empty)
// from the fat executable into the resolved cache directory.
func PrewarmBinary(
	r io.ReaderAt,
	totalSize int64,
	targetLevels []string,
	cacheDir string,
) (*format.Index, []format.PrewarmResult, error) {
	idx, results, err := PrewarmBinaryWithOptions(r, totalSize, targetLevels, cacheDir, PrewarmOptions{})
	if err != nil {
		return nil, nil, err
	}
	return idx, results, nil
}

// PrewarmBinaryWithOptions checks admission before cache discovery or writes, then materializes selected entries.
// On an operational failure it returns the successful earlier results; admission is not a multi-entry transaction.
// Cache observations from prior planning are never trusted: every reused entry is validated again on its open descriptor.
func PrewarmBinaryWithOptions(
	r io.ReaderAt,
	totalSize int64,
	targetLevels []string,
	cacheDir string,
	opts PrewarmOptions,
) (*format.Index, []format.PrewarmResult, error) {
	idx, err := format.ReadTrailerAndIndex(r, totalSize)
	if err != nil {
		return nil, nil, fmt.Errorf("reading index: %w", err)
	}
	results, err := PrewarmBinaryWithIndex(r, idx, targetLevels, cacheDir, opts)
	if err != nil && len(results) == 0 {
		return nil, nil, err
	}
	return idx, results, err
}

// PrewarmBinaryWithIndex checks admission against an already-verified index, pins one validated cache
// directory descriptor, deduplicates identical variant digests within the invocation, and materializes entries.
func PrewarmBinaryWithIndex(
	r io.ReaderAt,
	idx *format.Index,
	targetLevels []string,
	cacheDir string,
	opts PrewarmOptions,
) ([]format.PrewarmResult, error) {
	if r == nil {
		return nil, errors.New("nil binary reader")
	}
	selected, _, err := selectPrewarmVariants(idx, targetLevels, opts)
	if err != nil {
		return nil, err
	}
	dictBytes, err := readVerifiedDictionary(r, idx)
	if err != nil {
		return nil, err
	}

	dirFD, cleanDir, err := format.ResolveCacheDirFD(cacheDir)
	if err != nil {
		return nil, fmt.Errorf("resolving cache directory: %w", err)
	}
	if dirFD >= 0 {
		defer func() { _ = cache.CloseFD(dirFD) }()
	}

	return prewarmSelectedAtFD(r, idx, selected, dictBytes, dirFD, cleanDir)
}

// PrewarmBinaryAtFDWithIndex checks admission against an already-verified index, deduplicates identical
// variant digests within the invocation, and materializes entries into an already-validated cache dirFD.
func PrewarmBinaryAtFDWithIndex(
	r io.ReaderAt,
	idx *format.Index,
	targetLevels []string,
	dirFD int,
	cleanDir string,
	opts PrewarmOptions,
) ([]format.PrewarmResult, error) {
	if r == nil {
		return nil, errors.New("nil binary reader")
	}
	selected, _, err := selectPrewarmVariants(idx, targetLevels, opts)
	if err != nil {
		return nil, err
	}
	dictBytes, err := readVerifiedDictionary(r, idx)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cleanDir) == "" {
		return nil, fmt.Errorf("%w: invalid empty cache directory path", format.ErrCacheWrite)
	}
	return prewarmSelectedAtFD(r, idx, selected, dictBytes, dirFD, filepath.Clean(cleanDir))
}

func prewarmSelectedAtFD(
	r io.ReaderAt,
	idx *format.Index,
	selected []format.VariantEntry,
	dictBytes []byte,
	dirFD int,
	cleanDir string,
) ([]format.PrewarmResult, error) {
	results := make([]format.PrewarmResult, 0, len(selected))
	seenDigests := make(map[verifyCacheDigestKey]string, len(selected))
	var verityProbe dirVerityProbeCache
	for _, entry := range selected {
		key := verifyCacheDigestKey{
			sha256:         entry.SHA256,
			size:           entry.UncompressedSize,
			fsVeritySHA256: entry.FsVeritySHA256,
		}
		if cachedPath, dup := seenDigests[key]; dup {
			results = append(results, format.PrewarmResult{
				Level: entry.Level, SHA256: entry.SHA256, UncompressedSize: entry.UncompressedSize,
				CachedPath: cachedPath, AlreadyCached: true, DecompressionUs: 0,
				Valid: true, Status: format.PrewarmStatusAlreadyCached,
			})
			continue
		}

		extract := buildPrewarmExtractor(r, idx, entry, dictBytes)
		path, alreadyCached, duration, pErr := prewarmVariantAtFDWithProbe(dirFD, cleanDir, &entry, extract, &verityProbe)
		if pErr != nil {
			return results, fmt.Errorf("prewarming variant %s: %w", entry.Level, pErr)
		}
		seenDigests[key] = path
		status := format.PrewarmStatusExtracted
		if alreadyCached {
			status = format.PrewarmStatusAlreadyCached
		}
		results = append(results, format.PrewarmResult{
			Level: entry.Level, SHA256: entry.SHA256, UncompressedSize: entry.UncompressedSize,
			CachedPath: path, AlreadyCached: alreadyCached, DecompressionUs: duration.Microseconds(),
			Valid: true, Status: status,
		})
	}
	return results, nil
}

func buildPrewarmExtractor(
	r io.ReaderAt,
	idx *format.Index,
	entry format.VariantEntry,
	dictBytes []byte,
) func(io.Writer) error {
	if idx.Version == format.FormatVersion3 && idx.V3 != nil {
		level := entry.Level
		return func(w io.Writer) error {
			return format.ReconstructV3Variant(r, idx.V3, level, w, dictBytes, 0)
		}
	}
	return func(w io.Writer) error {
		c, lookupErr := codec.Get(entry.Compression)
		if lookupErr != nil {
			return fmt.Errorf("lookup codec %q for %s: %w", entry.Compression, entry.Level, lookupErr)
		}
		return codec.DecompressSectionWithOptionalDict(
			c, w, r, entry.Offset, entry.CompressedSize, entry.UncompressedSize, dictBytes,
		)
	}
}

// VerifyCacheVariant inspects the cache directory for an existing variant binary, validating
// its existence, uncompressed size, and SHA-256 checksum without modifying disk state.
func VerifyCacheVariant(
	entry *format.VariantEntry,
	cacheDir string,
) format.PrewarmResult {
	return cache.VerifyVariant(entry, cacheDir)
}

// VerifyCacheBinary inspects the cache directory for the specified variant levels (or all variants if targetLevels is empty)
// and validates their presence, size, and SHA-256 integrity without modifying disk state.
func VerifyCacheBinary(
	r io.ReaderAt,
	totalSize int64,
	targetLevels []string,
	cacheDir string,
) (*format.Index, []format.PrewarmResult, error) {
	idx, err := format.ReadTrailerAndIndex(r, totalSize)
	if err != nil {
		return nil, nil, fmt.Errorf("reading index: %w", err)
	}
	results, err := VerifyCacheBinaryWithIndex(idx, targetLevels, cacheDir)
	if err != nil {
		return nil, nil, err
	}
	return idx, results, nil
}

func selectVerifyCacheVariants(idx *format.Index, targetLevels []string) ([]format.VariantEntry, error) {
	if idx == nil {
		return nil, errors.New("nil binary index")
	}
	var targetSet map[string]struct{}
	if len(targetLevels) > 0 {
		targetSet = make(map[string]struct{}, len(targetLevels))
		for _, lvl := range targetLevels {
			entry, found := idx.FindVariant(lvl)
			if !found {
				return nil, fmt.Errorf("variant level %q not found in binary manifest", lvl)
			}
			targetSet[entry.Level] = struct{}{}
		}
	}
	selected := make([]format.VariantEntry, 0, len(idx.Variants))
	for _, v := range idx.Variants {
		if targetSet != nil {
			if _, ok := targetSet[v.Level]; !ok {
				continue
			}
		}
		selected = append(selected, v)
	}
	return selected, nil
}

// VerifyCacheBinaryWithIndex validates cache presence and integrity for selected variants in idx,
// pinning a single validated cache directory descriptor and deduplicating identical digests within the run.
func VerifyCacheBinaryWithIndex(
	idx *format.Index,
	targetLevels []string,
	cacheDir string,
) ([]format.PrewarmResult, error) {
	if idx == nil {
		return nil, errors.New("nil binary index")
	}
	dirFD, cleanDir, dirErr := cache.OpenCacheDirForVerify(cacheDir)
	if dirErr != nil {
		if cacheDir == "" {
			return nil, fmt.Errorf("resolving cache directory: %w", dirErr)
		}
		selected, selErr := selectVerifyCacheVariants(idx, targetLevels)
		if selErr != nil {
			return nil, selErr
		}
		results := make([]format.PrewarmResult, 0, len(selected))
		for i := range selected {
			results = append(results, cache.VerifyVariantDirError(&selected[i], cacheDir, dirErr))
		}
		return results, nil
	}
	if dirFD >= 0 {
		defer func() { _ = cache.CloseFD(dirFD) }()
	}
	return VerifyCacheBinaryAtFD(idx, targetLevels, dirFD, cleanDir)
}

type verifyCacheDigestKey struct {
	sha256         string
	size           int64
	fsVeritySHA256 string
}

type verifyCachePairKey struct {
	sha256 string
	size   int64
}

// VerifyCacheBinaryAtFD validates cache presence and integrity using an already-validated cache dirFD.
// Variants sharing identical validated (SHA256, UncompressedSize, FsVeritySHA256) tuples reuse the first verification result,
// and conflicting FsVeritySHA256 declarations on the same (SHA256, UncompressedSize) fail closed.
func VerifyCacheBinaryAtFD(
	idx *format.Index,
	targetLevels []string,
	dirFD int,
	cleanDir string,
) ([]format.PrewarmResult, error) {
	selected, err := selectVerifyCacheVariants(idx, targetLevels)
	if err != nil {
		return nil, err
	}

	results := make([]format.PrewarmResult, 0, len(selected))
	seen := make(map[verifyCacheDigestKey]format.PrewarmResult, len(selected))
	seenVerity := make(map[verifyCachePairKey]string, len(selected))
	for i := range selected {
		v := selected[i]
		hasKey := v.SHA256 != "" && format.ValidateChecksum(v.SHA256)
		normSHA := strings.ToLower(v.SHA256)
		normVerity := strings.ToLower(strings.TrimSpace(v.FsVeritySHA256))
		if hasKey {
			pairKey := verifyCachePairKey{sha256: normSHA, size: v.UncompressedSize}
			if prevVerity, ok := seenVerity[pairKey]; ok && prevVerity != normVerity {
				return nil, fmt.Errorf("%w: SHA-256 %s (size %d) has conflicting fs-verity digests %q and %q",
					ErrPrewarmAccounting, normSHA, v.UncompressedSize, prevVerity, normVerity)
			}
			seenVerity[pairKey] = normVerity
		}
		key := verifyCacheDigestKey{sha256: v.SHA256, size: v.UncompressedSize, fsVeritySHA256: normVerity}
		if hasKey {
			if cachedRes, dup := seen[key]; dup {
				cachedRes.Level = v.Level
				results = append(results, cachedRes)
				continue
			}
		}

		res := cache.VerifyVariantAtFD(dirFD, cleanDir, &v)
		if hasKey {
			seen[key] = res
		}
		results = append(results, res)
	}

	return results, nil
}
