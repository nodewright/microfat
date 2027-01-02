package pack

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/nodewright/microfat/internal/codec"
	"github.com/nodewright/microfat/internal/format"
)

const (
	absentModuleCoordinate        = "<absent>"
	buildInfoInlineThresholdBytes = 4 * 1024 * 1024
	buildInfoHashBufBytes         = 64 * 1024
)

// ModuleDep represents a linked Go module dependency and any replacement recorded in buildinfo.
type ModuleDep struct {
	Path        string `json:"path"`
	Version     string `json:"version"`
	Sum         string `json:"sum,omitempty"`
	ReplacePath string `json:"replace_path,omitempty"`
	ReplaceVer  string `json:"replace_version,omitempty"`
	ReplaceSum  string `json:"replace_sum,omitempty"`
}

// CrateDep represents a Rust Cargo crate dependency extracted from stub provenance or .dep-v0 metadata.
type CrateDep struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Source  string `json:"source,omitempty"`
	Kind    string `json:"kind,omitempty"`
}

// StubBuildInfo captures provenance metadata for the outer launcher stub ELF.
type StubBuildInfo struct {
	Engine       string            `json:"engine"`
	SHA256       string            `json:"sha256"`
	Impl         string            `json:"impl,omitempty"`
	Profile      string            `json:"profile,omitempty"`
	Toolchain    string            `json:"toolchain,omitempty"`
	TargetTriple string            `json:"target_triple,omitempty"`
	BaselineTier string            `json:"baseline_tier,omitempty"`
	CrateVersion string            `json:"crate_version,omitempty"`
	Commit       string            `json:"commit,omitempty"`
	MainPath     string            `json:"main_path,omitempty"`
	MainModule   string            `json:"main_module,omitempty"`
	MainVersion  string            `json:"main_version,omitempty"`
	Settings     map[string]string `json:"settings,omitempty"`
	GoDeps       []ModuleDep       `json:"go_deps,omitempty"`
	RustDeps     []CrateDep        `json:"rust_deps,omitempty"`
}

// VariantBuildInfo captures Go buildinfo, cargo-auditable Rust crate deps, and FDO packaging metadata
// extracted from a verified embedded variant payload.
type VariantBuildInfo struct {
	Level            string              `json:"level"`
	SHA256           string              `json:"sha256"`
	UncompressedSize int64               `json:"uncompressed_size"`
	HasBuildInfo     bool                `json:"has_buildinfo"`
	BuildInfoError   string              `json:"buildinfo_error,omitempty"`
	GoVersion        string              `json:"go_version,omitempty"`
	MainPath         string              `json:"main_path,omitempty"`
	MainModule       string              `json:"main_module,omitempty"`
	MainVersion      string              `json:"main_version,omitempty"`
	GOOS             string              `json:"goos,omitempty"`
	GOARCH           string              `json:"goarch,omitempty"`
	GOAMD64          string              `json:"goamd64,omitempty"`
	GOARM64          string              `json:"goarm64,omitempty"`
	Settings         map[string]string   `json:"settings,omitempty"`
	Deps             []ModuleDep         `json:"deps,omitempty"`
	HasRustDeps      bool                `json:"has_rust_deps,omitempty"`
	RustDeps         []CrateDep          `json:"rust_deps,omitempty"`
	RustDepsError    string              `json:"rust_deps_error,omitempty"`
	FDOPackage       *FDOPackageMetadata `json:"fdo_package,omitempty"`
	FDOPackageError  string              `json:"fdo_package_error,omitempty"`
}

// DependencyDrift reports a Go module or Cargo crate whose resolved coordinate differs across variants.
type DependencyDrift struct {
	Path      string            `json:"path"`
	Ecosystem string            `json:"ecosystem,omitempty"`
	Variants  map[string]string `json:"variants"`
}

// BinaryBuildInfo summarizes outer launcher provenance and per-variant Go buildinfo for a fat binary.
type BinaryBuildInfo struct {
	BinarySHA256    string             `json:"binary_sha256"`
	Stub            StubBuildInfo      `json:"stub"`
	Variants        []VariantBuildInfo `json:"variants"`
	DependencyDrift []DependencyDrift  `json:"dependency_drift,omitempty"`
	HasDrift        bool               `json:"has_drift"`
}

// InspectBuildInfo verifies and inspects every embedded variant in r, extracts outer stub
// provenance (Rust ELF PT_NOTE or legacy Go BuildInfo) and per-variant Go debug/buildinfo,
// and detects module dependency drift across embedded Go variants.
func InspectBuildInfo(r io.ReaderAt, totalSize int64) (*format.Index, *BinaryBuildInfo, error) {
	if r == nil {
		return nil, nil, errors.New("nil binary reader")
	}
	idx, err := format.ReadTrailerAndIndex(r, totalSize)
	if err != nil {
		return nil, nil, fmt.Errorf("reading binary manifest: %w", err)
	}
	info, err := InspectBuildInfoWithIndex(r, totalSize, idx)
	if err != nil {
		return nil, nil, err
	}
	return idx, info, nil
}

// InspectBuildInfoWithIndex verifies and inspects outer stub provenance and every embedded
// variant in r using an already-parsed index.
func InspectBuildInfoWithIndex(r io.ReaderAt, totalSize int64, idx *format.Index) (*BinaryBuildInfo, error) {
	if r == nil {
		return nil, errors.New("nil binary reader")
	}
	if idx == nil {
		return nil, errors.New("nil binary index")
	}
	return inspectBuildInfoFromIndex(r, totalSize, idx)
}

func inspectBuildInfoFromIndex(r io.ReaderAt, totalSize int64, idx *format.Index) (*BinaryBuildInfo, error) {
	if r == nil {
		return nil, errors.New("nil binary reader")
	}
	if idx == nil {
		return nil, errors.New("nil binary index")
	}
	stubEnd, err := stubEndOffset(idx, totalSize)
	if err != nil {
		return nil, err
	}

	binarySHA256, stubSHA256, err := hashBinaryAndStub(r, stubEnd, totalSize)
	if err != nil {
		return nil, err
	}

	dictBytes, err := readVerifiedDictionary(r, idx)
	if err != nil {
		return nil, err
	}

	stubInfo := extractStubBuildInfo(io.NewSectionReader(r, 0, stubEnd), stubSHA256)
	variants := make([]VariantBuildInfo, 0, len(idx.Variants))
	var payloadBuf bytes.Buffer
	hashBuf := make([]byte, buildInfoHashBufBytes)

	var v3Cache *format.V3VariantCache
	var seenV3 map[[format.HashLen]byte]cachedV3BuildInfo
	if idx.Version == format.FormatVersion3 && idx.V3 != nil {
		v3Cache, err = format.NewV3VariantCache(r, idx.V3, dictBytes, 0)
		if err != nil {
			return nil, err
		}
		defer v3Cache.Close()
		seenV3 = make(map[[format.HashLen]byte]cachedV3BuildInfo, len(idx.V3.Variants))
	}

	for _, entry := range idx.Variants {
		var (
			vb         VariantBuildInfo
			inspectErr error
		)
		if v3Cache != nil {
			vb, inspectErr = inspectSingleV3VariantBuildInfo(idx.V3, entry, v3Cache, seenV3, &payloadBuf)
		} else {
			vb, inspectErr = inspectSingleVariantBuildInfo(r, totalSize, idx, entry, dictBytes, &payloadBuf, hashBuf)
		}
		if inspectErr != nil {
			return nil, inspectErr
		}
		variants = append(variants, vb)
	}

	drift := computeDependencyDrift(variants)
	return &BinaryBuildInfo{
		BinarySHA256:    binarySHA256,
		Stub:            stubInfo,
		Variants:        variants,
		DependencyDrift: drift,
		HasDrift:        len(drift) > 0,
	}, nil
}

type cachedV3BuildInfo struct {
	info             VariantBuildInfo
	uncompressedSize uint64
	filtered         bool
	hasFsVerity      bool
	fsVeritySHA256   [format.HashLen]byte
	extents          []format.V3Extent
}

func inspectSingleV3VariantBuildInfo(
	v3 *format.V3Index,
	entry format.VariantEntry,
	v3Cache *format.V3VariantCache,
	seen map[[format.HashLen]byte]cachedV3BuildInfo,
	payloadBuf *bytes.Buffer,
) (VariantBuildInfo, error) {
	if !format.ValidateChecksum(entry.SHA256) {
		return VariantBuildInfo{}, fmt.Errorf("%w: invalid checksum for variant %s", format.ErrInvalidChecksum, entry.Level)
	}
	if entry.UncompressedSize <= 0 || entry.UncompressedSize > format.MaxPayloadSize {
		return VariantBuildInfo{}, fmt.Errorf("%w: invalid uncompressed size %d for variant %s",
			format.ErrPayloadTooLarge, entry.UncompressedSize, entry.Level)
	}
	v3Var, found := v3.FindVariant(entry.Level)
	if !found {
		return VariantBuildInfo{}, fmt.Errorf("%w: variant %q not found", format.ErrInvalidVariant, entry.Level)
	}
	if uint64(entry.UncompressedSize) != v3Var.UncompressedSize {
		return VariantBuildInfo{}, fmt.Errorf("%w: variant %s size %d != v3 size %d",
			ErrSizeMismatch, entry.Level, entry.UncompressedSize, v3Var.UncompressedSize)
	}
	expectedV3Hex := hex.EncodeToString(v3Var.OrigSHA256[:])
	if !strings.EqualFold(entry.SHA256, expectedV3Hex) {
		return VariantBuildInfo{}, fmt.Errorf("%w: variant %s expected %s, got %s",
			ErrChecksumMismatch, entry.Level, strings.ToLower(entry.SHA256), expectedV3Hex)
	}

	if prev, ok := seen[v3Var.OrigSHA256]; ok &&
		prev.uncompressedSize == v3Var.UncompressedSize &&
		prev.filtered == v3Var.Filtered &&
		slices.Equal(prev.extents, v3Var.Extents) {
		if prev.hasFsVerity != v3Var.HasFsVerity || prev.fsVeritySHA256 != v3Var.FsVeritySHA256 {
			return VariantBuildInfo{}, fmt.Errorf("%w: variant %s fs-verity digest mismatch across aliased payload",
				format.ErrPayloadCorrupted, entry.Level)
		}
		if err := v3Cache.SkipVariant(entry.Level); err != nil {
			return VariantBuildInfo{}, err
		}
		return cloneVariantBuildInfo(prev.info, entry.Level, strings.ToLower(entry.SHA256)), nil
	}

	var vb VariantBuildInfo
	if entry.UncompressedSize > buildInfoInlineThresholdBytes {
		var err error
		vb, err = inspectSpooledV3VariantBuildInfo(v3Cache, entry)
		if err != nil {
			return VariantBuildInfo{}, err
		}
	} else {
		payloadBuf.Reset()
		if err := v3Cache.ReconstructVariant(entry.Level, payloadBuf); err != nil {
			return VariantBuildInfo{}, err
		}
		vb = inspectVariantPayloadBuildInfoReader(entry, bytes.NewReader(payloadBuf.Bytes()))
	}

	seen[v3Var.OrigSHA256] = cachedV3BuildInfo{
		info:             vb,
		uncompressedSize: v3Var.UncompressedSize,
		filtered:         v3Var.Filtered,
		hasFsVerity:      v3Var.HasFsVerity,
		fsVeritySHA256:   v3Var.FsVeritySHA256,
		extents:          v3Var.Extents,
	}
	return vb, nil
}

func inspectSpooledV3VariantBuildInfo(v3Cache *format.V3VariantCache, entry format.VariantEntry) (VariantBuildInfo, error) {
	tmpFile, err := os.CreateTemp("", "microfat-buildinfo-*")
	if err != nil {
		return VariantBuildInfo{}, fmt.Errorf("creating buildinfo spool file for variant %s: %w", entry.Level, err)
	}
	tmpPath := tmpFile.Name()
	defer func() {
		_ = tmpFile.Truncate(0)
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}()

	if err := v3Cache.ReconstructVariant(entry.Level, tmpFile); err != nil {
		return VariantBuildInfo{}, err
	}
	return inspectVariantPayloadBuildInfoReader(entry, tmpFile), nil
}

func cloneVariantBuildInfo(src VariantBuildInfo, level, sha256Hex string) VariantBuildInfo {
	dst := src
	dst.Level = level
	dst.SHA256 = sha256Hex
	if src.Settings != nil {
		dst.Settings = maps.Clone(src.Settings)
	}
	if src.Deps != nil {
		dst.Deps = slices.Clone(src.Deps)
	}
	if src.RustDeps != nil {
		dst.RustDeps = slices.Clone(src.RustDeps)
	}
	if src.FDOPackage != nil {
		fdoCopy := *src.FDOPackage
		dst.FDOPackage = &fdoCopy
	}
	return dst
}

func inspectSingleVariantBuildInfo(
	r io.ReaderAt,
	totalSize int64,
	idx *format.Index,
	entry format.VariantEntry,
	dictBytes []byte,
	payloadBuf *bytes.Buffer,
	hashBuf []byte,
) (VariantBuildInfo, error) {
	if idx.Version == format.FormatVersion2 && strings.EqualFold(entry.Compression, codec.AlgorithmNone) {
		return inspectUncompressedV2BuildInfo(r, totalSize, entry, hashBuf)
	}
	if entry.UncompressedSize > buildInfoInlineThresholdBytes {
		return inspectSpooledVariantBuildInfo(r, idx, entry, dictBytes)
	}
	payloadBuf.Reset()
	if err := extractVariantWithDict(r, idx, entry, dictBytes, payloadBuf); err != nil {
		return VariantBuildInfo{}, err
	}
	return inspectVariantPayloadBuildInfoReader(entry, bytes.NewReader(payloadBuf.Bytes())), nil
}

func inspectUncompressedV2BuildInfo(
	r io.ReaderAt,
	totalSize int64,
	entry format.VariantEntry,
	hashBuf []byte,
) (VariantBuildInfo, error) {
	if !format.ValidateChecksum(entry.SHA256) {
		return VariantBuildInfo{}, fmt.Errorf("%w: invalid checksum for variant %s", format.ErrInvalidChecksum, entry.Level)
	}
	if entry.UncompressedSize <= 0 || entry.UncompressedSize > format.MaxPayloadSize {
		return VariantBuildInfo{}, fmt.Errorf("%w: invalid uncompressed size %d for variant %s",
			format.ErrPayloadTooLarge, entry.UncompressedSize, entry.Level)
	}
	if entry.CompressedSize != entry.UncompressedSize {
		return VariantBuildInfo{}, fmt.Errorf("%w: uncompressed variant %s compressed size %d != uncompressed size %d",
			ErrSizeMismatch, entry.Level, entry.CompressedSize, entry.UncompressedSize)
	}
	if entry.Offset < 0 || entry.UncompressedSize > totalSize || entry.Offset > totalSize-entry.UncompressedSize {
		return VariantBuildInfo{}, fmt.Errorf("%w: variant %s bounds [%d,+%d) exceed total size %d",
			ErrSizeMismatch, entry.Level, entry.Offset, entry.UncompressedSize, totalSize)
	}

	sr := io.NewSectionReader(r, entry.Offset, entry.UncompressedSize)
	hasher := sha256.New()
	n, err := io.CopyBuffer(hasher, sr, hashBuf)
	if err != nil {
		return VariantBuildInfo{}, fmt.Errorf("decompressing variant %s: %w", entry.Level, err)
	}
	if n != entry.UncompressedSize {
		return VariantBuildInfo{}, fmt.Errorf("%w: variant %s expected %d bytes, got %d",
			ErrSizeMismatch, entry.Level, entry.UncompressedSize, n)
	}
	actual := hex.EncodeToString(hasher.Sum(nil))
	expected := strings.ToLower(entry.SHA256)
	if actual != expected {
		return VariantBuildInfo{}, fmt.Errorf("%w: variant %s expected %s, got %s",
			ErrChecksumMismatch, entry.Level, expected, actual)
	}
	return inspectVariantPayloadBuildInfoReader(entry, sr), nil
}

func inspectSpooledVariantBuildInfo(
	r io.ReaderAt,
	idx *format.Index,
	entry format.VariantEntry,
	dictBytes []byte,
) (VariantBuildInfo, error) {
	tmpFile, err := os.CreateTemp("", "microfat-buildinfo-*")
	if err != nil {
		return VariantBuildInfo{}, fmt.Errorf("creating buildinfo spool file for variant %s: %w", entry.Level, err)
	}
	tmpPath := tmpFile.Name()
	defer func() {
		_ = tmpFile.Truncate(0)
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}()

	if err := extractVariantWithDict(r, idx, entry, dictBytes, tmpFile); err != nil {
		return VariantBuildInfo{}, err
	}
	return inspectVariantPayloadBuildInfoReader(entry, tmpFile), nil
}

func stubEndOffset(idx *format.Index, totalSize int64) (int64, error) {
	return idx.StubEndOffset(totalSize)
}

func hashBinaryAndStub(r io.ReaderAt, stubEnd, totalSize int64) (string, string, error) {
	binaryHasher := sha256.New()
	stubHasher := sha256.New()

	nStub, err := io.Copy(io.MultiWriter(binaryHasher, stubHasher), io.NewSectionReader(r, 0, stubEnd))
	if err != nil {
		return "", "", fmt.Errorf("hashing fat binary stub prefix: %w", err)
	}
	if nStub != stubEnd {
		return "", "", fmt.Errorf("short read hashing fat binary stub prefix: got %d of %d bytes", nStub, stubEnd)
	}

	rem := totalSize - stubEnd
	nRem, err := io.Copy(binaryHasher, io.NewSectionReader(r, stubEnd, rem))
	if err != nil {
		return "", "", fmt.Errorf("hashing fat binary body: %w", err)
	}
	if nRem != rem {
		return "", "", fmt.Errorf("short read hashing fat binary body: got %d of %d bytes", nRem, rem)
	}

	return hex.EncodeToString(binaryHasher.Sum(nil)), hex.EncodeToString(stubHasher.Sum(nil)), nil
}

func extractStubBuildInfo(r io.ReaderAt, stubSHA256 string) StubBuildInfo {
	if prov, err := format.ReadStubProvenanceFromReader(r); err == nil && prov != nil {
		if engine := prov.Engine(); engine != format.StubEngineUnknown {
			info := StubBuildInfo{
				Engine:       engine,
				SHA256:       stubSHA256,
				Impl:         prov.StubImpl,
				Profile:      prov.Profile,
				TargetTriple: prov.TargetTriple,
				BaselineTier: prov.BaselineTier,
				CrateVersion: prov.CrateVersion,
			}
			if prov.RustcVersion != "" {
				info.Toolchain = "rustc" + prov.RustcVersion
			}
			if prov.Commit != "" && prov.Commit != "unknown" {
				info.Commit = prov.Commit
			}
			if len(prov.Dependencies) > 0 {
				crates := make([]CrateDep, 0, len(prov.Dependencies))
				for name, ver := range prov.Dependencies {
					crates = append(crates, CrateDep{Name: name, Version: ver})
				}
				slices.SortFunc(crates, func(a, b CrateDep) int {
					return cmp.Compare(a.Name, b.Name)
				})
				info.RustDeps = crates
			}
			return info
		}
	}

	if bi, err := format.ReadBuildInfoBounded(r); err == nil && bi != nil {
		engine := format.DetectGoBuildInfoEngine(bi)
		settings := settingsFromBuildInfo(bi)
		return StubBuildInfo{
			Engine:      engine,
			SHA256:      stubSHA256,
			Impl:        "go",
			Profile:     goStubProfile(engine),
			Toolchain:   bi.GoVersion,
			MainPath:    bi.Path,
			MainModule:  bi.Main.Path,
			MainVersion: bi.Main.Version,
			Commit:      settings["vcs.revision"],
			Settings:    settings,
			GoDeps:      moduleDepsFromBuildInfo(bi),
		}
	}

	return StubBuildInfo{
		Engine: format.StubEngineUnknown,
		SHA256: stubSHA256,
	}
}

func goStubProfile(engine string) string {
	switch engine {
	case format.StubEngineGoMinimal:
		return "minimal"
	case format.StubEngineGoFull:
		return "full"
	default:
		return ""
	}
}

func inspectVariantPayloadBuildInfoReader(entry format.VariantEntry, r io.ReaderAt) VariantBuildInfo {
	v := VariantBuildInfo{
		Level:            entry.Level,
		SHA256:           strings.ToLower(entry.SHA256),
		UncompressedSize: entry.UncompressedSize,
	}

	bi, err := format.ReadBuildInfoBounded(r)
	if err != nil {
		v.BuildInfoError = err.Error()
	} else {
		settings := settingsFromBuildInfo(bi)
		v.HasBuildInfo = true
		v.GoVersion = bi.GoVersion
		v.MainPath = bi.Path
		v.MainModule = bi.Main.Path
		v.MainVersion = bi.Main.Version
		v.GOOS = settings["GOOS"]
		v.GOARCH = settings["GOARCH"]
		v.GOAMD64 = settings["GOAMD64"]
		v.GOARM64 = settings["GOARM64"]
		v.Settings = settings
		v.Deps = moduleDepsFromBuildInfo(bi)
	}

	rustMeta := extractVariantRustAndFDOMetadata(r, entry.UncompressedSize)
	v.HasRustDeps = rustMeta.hasRustDeps
	v.RustDeps = rustMeta.rustDeps
	if rustMeta.rustErr != nil {
		v.RustDepsError = rustMeta.rustErr.Error()
	}
	v.FDOPackage = rustMeta.fdo
	if rustMeta.fdoErr != nil {
		v.FDOPackageError = rustMeta.fdoErr.Error()
	}
	if !v.HasBuildInfo {
		if rustMeta.depRootName != "" {
			v.MainModule = rustMeta.depRootName
			v.MainVersion = rustMeta.depRootVer
		} else if rustMeta.fdo != nil {
			if rustMeta.fdo.Name != "" {
				v.MainModule = rustMeta.fdo.Name
			}
			if rustMeta.fdo.Version != "" {
				v.MainVersion = rustMeta.fdo.Version
			}
		}
	}
	return v
}

func settingsFromBuildInfo(bi *buildinfo.BuildInfo) map[string]string {
	if len(bi.Settings) == 0 {
		return nil
	}
	settings := make(map[string]string, len(bi.Settings))
	for _, s := range bi.Settings {
		settings[s.Key] = s.Value
	}
	return settings
}

func moduleDepsFromBuildInfo(bi *buildinfo.BuildInfo) []ModuleDep {
	if len(bi.Deps) == 0 {
		return nil
	}
	deps := make([]ModuleDep, 0, len(bi.Deps))
	for _, d := range bi.Deps {
		dep := ModuleDep{
			Path:    d.Path,
			Version: d.Version,
			Sum:     d.Sum,
		}
		if d.Replace != nil {
			dep.ReplacePath = d.Replace.Path
			dep.ReplaceVer = d.Replace.Version
			dep.ReplaceSum = d.Replace.Sum
		}
		deps = append(deps, dep)
	}
	slices.SortFunc(deps, func(a, b ModuleDep) int {
		if c := cmp.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Version, b.Version); c != 0 {
			return c
		}
		return cmp.Compare(a.ReplacePath, b.ReplacePath)
	})
	return deps
}

func computeDependencyDrift(variants []VariantBuildInfo) []DependencyDrift {
	type indexedDeps struct {
		level string
		deps  map[string]string
	}

	var goVariants []indexedDeps
	allPaths := make(map[string]struct{})
	for _, v := range variants {
		if !v.HasBuildInfo {
			continue
		}
		m := make(map[string]string, len(v.Deps))
		for _, dep := range v.Deps {
			m[dep.Path] = formatModuleCoordinate(dep)
			allPaths[dep.Path] = struct{}{}
		}
		goVariants = append(goVariants, indexedDeps{level: v.Level, deps: m})
	}

	const minGoVariantsForDrift = 2
	var drift []DependencyDrift
	if len(goVariants) >= minGoVariantsForDrift {
		paths := make([]string, 0, len(allPaths))
		for p := range allPaths {
			paths = append(paths, p)
		}
		slices.Sort(paths)

		for _, p := range paths {
			perVariant := make(map[string]string, len(goVariants))
			first := ""
			differs := false
			for i, gv := range goVariants {
				coord, ok := gv.deps[p]
				if !ok {
					coord = absentModuleCoordinate
				}
				perVariant[gv.level] = coord
				if i == 0 {
					first = coord
				} else if coord != first {
					differs = true
				}
			}
			if differs {
				drift = append(drift, DependencyDrift{
					Path:     p,
					Variants: perVariant,
				})
			}
		}
	}
	return append(drift, computeCargoDependencyDrift(variants)...)
}

func computeCargoDependencyDrift(variants []VariantBuildInfo) []DependencyDrift {
	type indexedCrates struct {
		level  string
		crates map[string]string
	}
	var rustVariants []indexedCrates
	allNames := make(map[string]struct{})
	for _, v := range variants {
		if !v.HasRustDeps {
			continue
		}
		grouped := make(map[string][]string, len(v.RustDeps))
		for _, c := range v.RustDeps {
			grouped[c.Name] = append(grouped[c.Name], formatCrateCoordinate(c))
			allNames[c.Name] = struct{}{}
		}
		resolved := make(map[string]string, len(grouped))
		for name, vers := range grouped {
			slices.Sort(vers)
			resolved[name] = strings.Join(slices.Compact(vers), ",")
		}
		rustVariants = append(rustVariants, indexedCrates{level: v.Level, crates: resolved})
	}
	const minRustVariantsForDrift = 2
	if len(rustVariants) < minRustVariantsForDrift {
		return nil
	}

	names := make([]string, 0, len(allNames))
	for name := range allNames {
		names = append(names, name)
	}
	slices.Sort(names)

	var drift []DependencyDrift
	for _, name := range names {
		perVariant := make(map[string]string, len(rustVariants))
		first := ""
		differs := false
		for i, rv := range rustVariants {
			coord, ok := rv.crates[name]
			if !ok {
				coord = absentModuleCoordinate
			}
			perVariant[rv.level] = coord
			if i == 0 {
				first = coord
			} else if coord != first {
				differs = true
			}
		}
		if differs {
			drift = append(drift, DependencyDrift{
				Path:      "pkg:cargo/" + name,
				Ecosystem: "cargo",
				Variants:  perVariant,
			})
		}
	}
	return drift
}

func formatCrateCoordinate(c CrateDep) string {
	coord := c.Version
	var meta []string
	if c.Source != "" {
		meta = append(meta, "source="+c.Source)
	}
	if c.Kind != "" {
		meta = append(meta, "kind="+c.Kind)
	}
	if len(meta) > 0 {
		coord += " (" + strings.Join(meta, ", ") + ")"
	}
	return coord
}

func formatModuleCoordinate(dep ModuleDep) string {
	coord := dep.Version
	if dep.Sum != "" {
		coord += " (" + dep.Sum + ")"
	}
	if dep.ReplacePath != "" {
		coord += " => " + dep.ReplacePath
		if dep.ReplaceVer != "" {
			coord += "@" + dep.ReplaceVer
		}
		if dep.ReplaceSum != "" {
			coord += " (" + dep.ReplaceSum + ")"
		}
	}
	return coord
}
