package pack

import (
	"bytes"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/inputfile"
	"github.com/nodewright/microfat/internal/microarch"
)

const (
	// VariantSourceGoBuildInfo reports that a variant tier was inferred from Go debug/buildinfo.
	VariantSourceGoBuildInfo = "go-buildinfo"
	// VariantSourceELFGNUProperty reports that a variant tier was inferred from NT_GNU_PROPERTY_TYPE_0.
	VariantSourceELFGNUProperty = "elf-gnu-property"
	// DefaultDiscoverMaxDepth bounds recursive directory descent during --variant-dir auto-discovery.
	DefaultDiscoverMaxDepth = 4
	// DefaultDiscoverMaxFiles bounds the number of regular files inspected during --variant-dir auto-discovery.
	DefaultDiscoverMaxFiles = 1024
)

// DiscoverOptions configures tool-agnostic Linux ELF variant auto-discovery.
type DiscoverOptions struct {
	Dir          string
	TargetOS     string
	TargetArch   string
	ExcludePaths []string
	MaxDepth     int
	MaxFiles     int
}

// DiscoveredVariant describes a single Linux ELF binary matched to a microarchitecture tier.
type DiscoveredVariant struct {
	Level  string `json:"level"`
	Path   string `json:"path"`
	Source string `json:"source"`
}

// DiscoveryResult holds discovered variant mappings alongside sorted metadata and skipped entries.
type DiscoveryResult struct {
	TargetOS   string              `json:"target_os"`
	TargetArch string              `json:"target_arch"`
	Variants   map[string]string   `json:"variants"`
	Entries    []DiscoveredVariant `json:"entries"`
	Skipped    []string            `json:"skipped,omitempty"`
}

type discoveryState struct {
	targetOS   string
	targetArch string
	excluded   []os.FileInfo
	variants   map[string]string
	entries    []DiscoveredVariant
	skipped    []string
}

func (s *discoveryState) isExcluded(fi os.FileInfo) bool {
	for _, ex := range s.excluded {
		if os.SameFile(ex, fi) {
			return true
		}
	}
	return false
}

// DiscoverVariants scans opts.Dir in lexical order and infers microarchitecture tiers
// from Go debug/buildinfo metadata and AMD64 NT_GNU_PROPERTY_TYPE_0 notes.
func DiscoverVariants(opts DiscoverOptions) (*DiscoveryResult, error) {
	targetOS, err := NormalizeTargetOS(opts.TargetOS)
	if err != nil {
		return nil, err
	}
	targetArch := opts.TargetArch
	if targetArch == "" {
		targetArch = microarch.ArchAMD64
	}
	targetArch, err = NormalizeTargetArch(targetArch)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.Dir) == "" {
		return nil, fmt.Errorf("%w: variant directory must not be empty", ErrVariantNotFound)
	}
	if opts.MaxDepth < 0 {
		return nil, fmt.Errorf("%w: negative max discovery depth %d", ErrInvalidVariant, opts.MaxDepth)
	}
	if opts.MaxFiles < 0 {
		return nil, fmt.Errorf("%w: negative max discovery files %d", ErrInvalidVariant, opts.MaxFiles)
	}

	maxDepth := opts.MaxDepth
	if maxDepth == 0 {
		maxDepth = DefaultDiscoverMaxDepth
	}
	maxFiles := opts.MaxFiles
	if maxFiles == 0 {
		maxFiles = DefaultDiscoverMaxFiles
	}

	cleanDir := filepath.Clean(opts.Dir)
	walkRoot, err := filepath.EvalSymlinks(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve variant dir %s: %w", ErrVariantNotFound, cleanDir, err)
	}
	dirInfo, err := os.Stat(walkRoot)
	if err != nil {
		return nil, fmt.Errorf("%w: stat variant dir %s: %w", ErrVariantNotFound, cleanDir, err)
	}
	if !dirInfo.IsDir() {
		return nil, fmt.Errorf("%w: variant dir %s is not a directory", ErrVariantNotFound, cleanDir)
	}

	state := &discoveryState{
		targetOS:   targetOS,
		targetArch: targetArch,
		excluded:   statExistingPaths(opts.ExcludePaths),
		variants:   make(map[string]string),
	}

	inspected := 0
	walkErr := filepath.WalkDir(walkRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == walkRoot {
			return nil
		}
		rel := strings.TrimPrefix(strings.TrimPrefix(path, walkRoot), string(filepath.Separator))
		depth := strings.Count(rel, string(filepath.Separator)) + 1
		if d.IsDir() {
			if depth >= maxDepth {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() && d.Type()&os.ModeSymlink == 0 {
			state.skipped = append(state.skipped, path)
			return nil
		}
		inspected++
		if inspected > maxFiles {
			return fmt.Errorf("%w: variant discovery exceeded max file limit (%d) in %s",
				ErrInvalidVariant, maxFiles, cleanDir)
		}
		return state.inspectCandidate(path)
	})
	if walkErr != nil {
		return nil, walkErr
	}
	if len(state.entries) == 0 {
		return nil, fmt.Errorf("%w: no matching %s/%s variant ELFs discovered in %s",
			ErrNoVariantsSpecified, targetOS, targetArch, cleanDir)
	}

	slices.SortFunc(state.entries, func(a, b DiscoveredVariant) int {
		return microarch.Compare(targetArch, a.Level, b.Level)
	})
	return &DiscoveryResult{
		TargetOS:   targetOS,
		TargetArch: targetArch,
		Variants:   state.variants,
		Entries:    state.entries,
		Skipped:    state.skipped,
	}, nil
}

func statExistingPaths(paths []string) []os.FileInfo {
	var infos []os.FileInfo
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		if fi, err := os.Lstat(filepath.Clean(p)); err == nil {
			infos = append(infos, fi)
		}
	}
	return infos
}

func (s *discoveryState) inspectCandidate(path string) error {
	if lfi, lerr := os.Lstat(path); lerr == nil && s.isExcluded(lfi) {
		s.skipped = append(s.skipped, path)
		return nil
	}
	preStat, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.skipped = append(s.skipped, path)
			return nil
		}
		return fmt.Errorf("stat candidate %s: %w", path, err)
	}
	if !preStat.Mode().IsRegular() || s.isExcluded(preStat) {
		s.skipped = append(s.skipped, path)
		return nil
	}
	if preStat.Size() > format.MaxPayloadSize {
		isELF, isFat, peekErr := peekOversizedCandidate(path)
		if peekErr != nil {
			return fmt.Errorf("opening candidate %s: %w", path, peekErr)
		}
		if !isELF || isFat {
			s.skipped = append(s.skipped, path)
			return nil
		}
	}

	f, size, err := openBoundedReaderAt(path, format.MaxPayloadSize)
	if err != nil {
		if errors.Is(err, ErrInvalidELF) || errors.Is(err, os.ErrNotExist) {
			s.skipped = append(s.skipped, path)
			return nil
		}
		return fmt.Errorf("opening candidate %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	if format.IsFatBinary(f, size) {
		s.skipped = append(s.skipped, path)
		return nil
	}

	unsignedSize := uint64(size) // #nosec G115 -- openBoundedReaderAt guarantees 0 < size <= MaxPayloadSize.
	elfFile, err := readExecutableELFReaderAt(f, unsignedSize)
	if err != nil || elfFile.Class != elf.ELFCLASS64 || validateExecutableELF(elfFile, unsignedSize) != nil {
		s.skipped = append(s.skipped, path)
		return nil
	}
	if !matchesDiscoveryPlatform(elfFile, s.targetArch) {
		s.skipped = append(s.skipped, path)
		return nil
	}
	if _, isStub, noteErr := extractMicrofatStubNoteReaderAt(f, unsignedSize, elfFile); noteErr == nil && isStub {
		s.skipped = append(s.skipped, path)
		return nil
	}

	level, source, skip, err := inferDiscoveredTier(f, unsignedSize, elfFile, path, s.targetOS, s.targetArch)
	if err != nil {
		return err
	}
	if skip {
		s.skipped = append(s.skipped, path)
		return nil
	}
	if prev, dup := s.variants[level]; dup {
		return fmt.Errorf("%w: discovered duplicate tier %s at %s and %s", ErrDuplicateVariant, level, prev, path)
	}
	s.variants[level] = path
	s.entries = append(s.entries, DiscoveredVariant{Level: level, Path: path, Source: source})
	return nil
}

func peekOversizedCandidate(path string) (isELF, isFat bool, err error) {
	f, err := inputfile.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, false, nil
		}
		return false, false, err
	}
	defer func() { _ = f.Close() }()

	st, err := f.Stat()
	if err != nil {
		return false, false, err
	}
	isELF, err = hasELFMagicReader(f)
	if err != nil || !isELF {
		return isELF, false, err
	}
	return true, format.IsFatBinary(f, st.Size()), nil
}

func peekHasELFMagic(path string) (bool, error) {
	isELF, _, err := peekOversizedCandidate(path)
	return isELF, err
}

func hasELFMagicReader(r io.Reader) (bool, error) {
	var magic [len(elf.ELFMAG)]byte
	_, err := io.ReadFull(r, magic[:])
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return bytes.Equal(magic[:], []byte(elf.ELFMAG)), nil
}

func matchesDiscoveryPlatform(f *elf.File, targetArch string) bool {
	if f.OSABI != elf.ELFOSABI_NONE && f.OSABI != elf.ELFOSABI_LINUX {
		return false
	}
	if targetArch == microarch.ArchAMD64 {
		return f.Machine == elf.EM_X86_64
	}
	return f.Machine == elf.EM_AARCH64
}

func inferDiscoveredTier(
	r readAtSizer,
	fileSize uint64,
	f *elf.File,
	path, targetOS, targetArch string,
) (level, source string, skip bool, err error) {
	info, err := extractGoBuildInfoReaderAt(r, fileSize, f)
	if err != nil {
		return "", "", false, fmt.Errorf("%w: inspecting %s buildinfo: %w", ErrInvalidELF, path, err)
	}
	if info != nil {
		if checkGoBuildInfoPlatform(info, targetOS, targetArch) != nil {
			return "", "", true, nil
		}
		if strings.HasSuffix(info.Path, "/cmd/microfat-stub") || strings.HasSuffix(info.Path, "/cmd/microfat-stub-minimal") {
			return "", "", true, nil
		}
		tier, extraLSE, extraCrypto, tierErr := extractGoTierFromBuildInfo(info, targetArch)
		if tierErr != nil {
			return "", "", false, fmt.Errorf("%w: %s: %w", ErrInvalidELF, path, tierErr)
		}
		if extraLSE || extraCrypto {
			return "", "", false, fmt.Errorf(
				"%w: %s has ARM64 feature suffixes (extra_lse=%t, extra_crypto=%t); specify explicit -v <level>=<path>",
				ErrInvalidELF, path, extraLSE, extraCrypto)
		}
		return tier, VariantSourceGoBuildInfo, false, nil
	}

	if targetArch != microarch.ArchAMD64 {
		return "", "", false, fmt.Errorf(
			"%w: non-Go %s ELF %s has no Go debug/buildinfo tier metadata; specify explicit -v <level>=<path>",
			ErrInvalidELF, targetArch, path)
	}
	mask, found, noteErr := extractX86ISA1NeededReaderAt(r, fileSize, f)
	if noteErr != nil {
		return "", "", false, fmt.Errorf("%w: inspecting %s NT_GNU_PROPERTY_TYPE_0: %w", ErrInvalidELF, path, noteErr)
	}
	if !found {
		return "", "", false, fmt.Errorf(
			"%w: %s has no Go debug/buildinfo or NT_GNU_PROPERTY_TYPE_0 x86 ISA note; specify explicit -v <level>=<path>",
			ErrInvalidELF, path)
	}
	if mask&^gnuPropX86ISA1KnownMask != 0 {
		return "", "", false, fmt.Errorf(
			"%w: %s has unknown NT_GNU_PROPERTY_TYPE_0 x86 ISA mask 0x%x", ErrInvalidELF, path, mask)
	}
	return highestX86ISA1Tier(mask), VariantSourceELFGNUProperty, false, nil
}
