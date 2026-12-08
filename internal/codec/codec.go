// Package codec defines the compression abstraction, registry, algorithms (zstd, lz4, none),
// and profile resolution for microfat binaries.
package codec

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Supported compression algorithms.
const (
	AlgorithmZstd = "zstd"
	AlgorithmLZ4  = "lz4"
	AlgorithmNone = "none"
)

// Supported compression profiles.
const (
	ProfileLatency  = "latency"
	ProfileBalanced = "balanced"
	ProfileSize     = "size"
)

// DefaultLatencyUncompressedThreshold is the maximum uncompressed payload size (512 KB)
// that will be automatically promoted to uncompressed (none) under the latency profile.
const (
	DefaultLatencyUncompressedThreshold       = 512 * 1024
	DefaultMaxPayloadSize               int64 = 1024 * 1024 * 1024 // 1 GiB safety ceiling for unbounded decompression
	specParts                                 = 2
)

// Standard error definitions for codec operations.
var (
	ErrUnsupportedCodec        = errors.New("unsupported compression algorithm")
	ErrUnsupportedProfile      = errors.New("unsupported compression profile")
	ErrInvalidCompressionLevel = errors.New("invalid compression level")
	ErrDecompressionFailed     = errors.New("decompression failed")
	ErrSizeMismatch            = errors.New("decompressed payload size mismatch")
)

// Codec defines the interface for payload compression and decompression.
type Codec interface {
	// Name returns the unique identifier for the compression algorithm (e.g., "zstd", "lz4", "none").
	Name() string

	// Compress compresses src bytes and writes the compressed stream to w with the specified level.
	Compress(w io.Writer, src []byte, level string) error

	// Decompress reads the compressed stream from r, decompresses it into w, and verifies uncompressedSize.
	Decompress(w io.Writer, r io.Reader, uncompressedSize int64) error
}

// DictCodec extends Codec with dictionary-aware compression and decompression capabilities.
type DictCodec interface {
	Codec

	// CompressWithDict compresses src bytes using a shared dictionary and writes to w with the specified level.
	CompressWithDict(w io.Writer, src []byte, level string, dict []byte) error

	// DecompressWithDict decompresses stream from r using a shared dictionary into w and verifies uncompressedSize.
	DecompressWithDict(w io.Writer, r io.Reader, uncompressedSize int64, dict []byte) error
}

// DecompressWithOptionalDict decompresses stream from r into w. If dict is non-empty and c implements DictCodec,
// it uses DecompressWithDict; otherwise it calls Decompress.
func DecompressWithOptionalDict(c Codec, w io.Writer, r io.Reader, uncompressedSize int64, dict []byte) error {
	return DecompressWithOptionalDictAndWindow(c, w, r, uncompressedSize, dict, 0)
}

// DecompressWithOptionalDictAndWindow decompresses stream from r into w using an optional shared
// dictionary and enforcing an inspected per-frame Zstd window cap when maxWindow > 0.
func DecompressWithOptionalDictAndWindow(
	c Codec,
	w io.Writer,
	r io.Reader,
	uncompressedSize int64,
	dict []byte,
	maxWindow uint64,
) error {
	if zc, ok := c.(*ZstdCodec); ok && maxWindow > 0 {
		return zc.DecompressWithDictAndWindow(w, r, uncompressedSize, dict, maxWindow)
	}
	if len(dict) > 0 {
		if dc, ok := c.(DictCodec); ok {
			return dc.DecompressWithDict(w, r, uncompressedSize, dict)
		}
	}
	return c.Decompress(w, r, uncompressedSize)
}

// DecompressSectionWithOptionalDict pre-inspects Zstd frame headers at [offset, offset+compressedSize)
// (rejecting excessive consecutive skippable frames and windows beyond DefaultDecoderMaxWindow)
// before streaming decompression into w with the inspected per-frame window cap.
func DecompressSectionWithOptionalDict(
	c Codec,
	w io.Writer,
	r io.ReaderAt,
	offset, compressedSize, uncompressedSize int64,
	dict []byte,
) error {
	var maxWindow uint64
	if _, ok := c.(*ZstdCodec); ok {
		win, err := InspectZstdFrameWindow(r, offset, compressedSize)
		if err != nil {
			return err
		}
		maxWindow = win
	}
	secReader := io.NewSectionReader(r, offset, compressedSize)
	return DecompressWithOptionalDictAndWindow(c, w, secReader, uncompressedSize, dict, maxWindow)
}

// boundedWriter wraps an io.Writer and enforces an upper bound on total bytes written.
// If a write operation attempts to exceed the bound, it writes up to the bound and returns ErrSizeMismatch.
type boundedWriter struct {
	w       io.Writer
	limit   int64
	written int64
}

// newBoundedWriter constructs a boundedWriter with the specified limit.
// If limit < 0 or limit > DefaultMaxPayloadSize, it falls back to DefaultMaxPayloadSize.
func newBoundedWriter(w io.Writer, limit int64) *boundedWriter {
	if limit < 0 || limit > DefaultMaxPayloadSize {
		limit = DefaultMaxPayloadSize
	}
	return &boundedWriter{
		w:     w,
		limit: limit,
	}
}

func (bw *boundedWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	remaining := bw.limit - bw.written
	if remaining <= 0 {
		return 0, fmt.Errorf("%w: payload exceeds limit of %d bytes", ErrSizeMismatch, bw.limit)
	}

	if int64(len(p)) > remaining {
		allowed := int(remaining)
		n, err := bw.w.Write(p[:allowed])
		bw.written += int64(n)
		if err != nil {
			return n, err
		}
		return n, fmt.Errorf("%w: payload exceeds limit of %d bytes", ErrSizeMismatch, bw.limit)
	}

	n, err := bw.w.Write(p)
	bw.written += int64(n)
	return n, err
}

var (
	registryMu sync.RWMutex
	registry   = make(map[string]Codec)
)

func init() {
	Register(NewZstdCodec())
	Register(NewLZ4Codec())
	Register(NewNoneCodec())
}

// Register registers a Codec instance in the global registry.
func Register(c Codec) {
	if c == nil {
		return
	}
	registryMu.Lock()
	defer registryMu.Unlock()
	registry[strings.ToLower(strings.TrimSpace(c.Name()))] = c
}

// listLocked returns an unsorted slice of registered codec names while registryMu is held for reading.
// Callers must hold registryMu.RLock() or registryMu.Lock() and must NOT acquire registryMu again.
func listLocked() []string {
	names := make([]string, 0, len(registry))
	for name := range registry {
		names = append(names, name)
	}
	return names
}

func getWithHook(name string, postLookup func()) (Codec, error) {
	cleanName := strings.ToLower(strings.TrimSpace(name))
	if cleanName == "" {
		cleanName = AlgorithmZstd
	}

	registryMu.RLock()
	c, ok := registry[cleanName]
	var supported []string
	if !ok {
		if postLookup != nil {
			postLookup()
		}
		supported = listLocked()
	}
	registryMu.RUnlock()

	if !ok {
		sort.Strings(supported)
		return nil, fmt.Errorf("%w: %q (supported: %s)", ErrUnsupportedCodec, name, strings.Join(supported, ", "))
	}
	return c, nil
}

// Get retrieves a registered Codec by name. If name is empty, it defaults to "zstd".
func Get(name string) (Codec, error) {
	return getWithHook(name, nil)
}

// List returns a sorted list of registered codec names.
func List() []string {
	registryMu.RLock()
	names := listLocked()
	registryMu.RUnlock()

	sort.Strings(names)
	return names
}

// ParseCompressionSpec parses a compression string in "algo[:level]" format (e.g. "zstd:best" or "lz4").
func ParseCompressionSpec(spec string) (string, string) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", ""
	}

	parts := strings.SplitN(spec, ":", specParts)
	algo := strings.ToLower(strings.TrimSpace(parts[0]))
	var level string
	if len(parts) == specParts {
		level = strings.TrimSpace(parts[1])
	}
	return algo, level
}

// EffectiveAlgorithm returns the codec algorithm implied by (profile, algorithm) without payload-size heuristics.
func EffectiveAlgorithm(profile, algorithm string) string {
	algo, _ := ParseCompressionSpec(algorithm)
	if algo != "" {
		return algo
	}
	if strings.EqualFold(strings.TrimSpace(profile), ProfileLatency) {
		return AlgorithmLZ4
	}
	return AlgorithmZstd
}

// MergeCompressionOverrides overlays explicit override settings onto an inherited base layer.
// When an override changes the resolved codec without supplying a new level, any inherited
// level from the previous codec is cleared so codec-specific levels (e.g. zstd "standard")
// never leak onto an incompatible codec (e.g. lz4 or none).
func MergeCompressionOverrides(
	baseProfile, baseAlgo, baseLevel string,
	overrideProfile, overrideAlgo, overrideLevel string,
) (profile, algo, level string) {
	profile = baseProfile
	algo = baseAlgo
	level = baseLevel

	prevEff := EffectiveAlgorithm(baseProfile, baseAlgo)
	if overrideProfile != "" {
		profile = overrideProfile
	}
	inlineLevel := ""
	if overrideAlgo != "" {
		algo = overrideAlgo
		_, inlineLevel = ParseCompressionSpec(overrideAlgo)
	}
	newEff := EffectiveAlgorithm(profile, algo)

	switch {
	case overrideLevel != "":
		level = overrideLevel
	case inlineLevel != "":
		level = inlineLevel
	case (overrideProfile != "" || overrideAlgo != "") && newEff != prevEff && level != "":
		if c, err := Get(newEff); err != nil || ValidateLevel(c, level) != nil {
			level = ""
		}
	}
	return profile, algo, level
}

// ResolveCompression resolves the target Codec, algorithm name, and level string based on profile,
// explicit algorithm/level flags, and payload size.
func ResolveCompression(profile, algorithm, level string, payloadSize int64) (Codec, string, error) {
	profile = strings.ToLower(strings.TrimSpace(profile))
	algo, specLevel := ParseCompressionSpec(algorithm)
	level = strings.TrimSpace(level)
	if specLevel != "" && level == "" {
		level = specLevel
	}

	// Validate profile if specified
	if profile != "" {
		switch profile {
		case ProfileLatency, ProfileBalanced, ProfileSize:
		default:
			return nil, "", fmt.Errorf("%w: %q (expected %s, %s, or %s)",
				ErrUnsupportedProfile, profile, ProfileLatency, ProfileBalanced, ProfileSize)
		}
	}

	// 1. Profile default resolution
	targetAlgo := algo
	targetLevel := level

	switch profile {
	case ProfileLatency:
		if targetAlgo == "" {
			if payloadSize > 0 && payloadSize < DefaultLatencyUncompressedThreshold {
				targetAlgo = AlgorithmNone
			} else {
				targetAlgo = AlgorithmLZ4
			}
		}
	case ProfileSize:
		if targetAlgo == "" {
			targetAlgo = AlgorithmZstd
		}
		if targetLevel == "" && targetAlgo == AlgorithmZstd {
			targetLevel = "best"
		}
	case ProfileBalanced:
		if targetAlgo == "" {
			targetAlgo = AlgorithmZstd
		}
		if targetLevel == "" && targetAlgo == AlgorithmZstd {
			targetLevel = "better"
		}
	default:
		// Default when no profile is given: balanced zstd
		if targetAlgo == "" {
			targetAlgo = AlgorithmZstd
		}
		if targetLevel == "" && targetAlgo == AlgorithmZstd {
			targetLevel = "better"
		}
	}

	c, err := Get(targetAlgo)
	if err != nil {
		return nil, "", err
	}

	return c, targetLevel, nil
}

// ValidateCompression validates profile, algorithm (including any inline ":level"), and level
// before compilation or packaging begins.
func ValidateCompression(profile, algorithm, level string) error {
	if profile != "" && strings.TrimSpace(profile) == "" {
		return fmt.Errorf("%w: %q (expected %s, %s, or %s)",
			ErrUnsupportedProfile, profile, ProfileLatency, ProfileBalanced, ProfileSize)
	}
	if algorithm != "" {
		trimmedAlgo := strings.TrimSpace(algorithm)
		if trimmedAlgo == "" {
			return fmt.Errorf("%w: %q", ErrUnsupportedCodec, algorithm)
		}
		if strings.Contains(trimmedAlgo, ":") {
			algo, specLevel := ParseCompressionSpec(trimmedAlgo)
			if algo == "" || specLevel == "" || strings.Count(trimmedAlgo, ":") > 1 {
				return fmt.Errorf("%w: %q", ErrUnsupportedCodec, algorithm)
			}
		}
	}
	if level != "" && strings.TrimSpace(level) == "" {
		return fmt.Errorf("%w: %q", ErrInvalidCompressionLevel, level)
	}
	c, resolvedLevel, err := ResolveCompression(profile, algorithm, level, 0)
	if err != nil {
		return err
	}
	if _, specLevel := ParseCompressionSpec(algorithm); specLevel != "" {
		if err := ValidateLevel(c, specLevel); err != nil {
			return err
		}
	}
	return ValidateLevel(c, resolvedLevel)
}

// ValidateLevel verifies that level is accepted by codec c.
func ValidateLevel(c Codec, level string) error {
	if c == nil {
		return ErrUnsupportedCodec
	}
	level = strings.TrimSpace(level)
	switch typed := c.(type) {
	case *ZstdCodec:
		_, err := typed.MapLevel(level)
		return err
	case *LZ4Codec:
		_, err := typed.MapLevel(level)
		return err
	case *NoneCodec:
		if level != "" {
			return fmt.Errorf("%w: codec %s does not accept compression level %q", ErrInvalidCompressionLevel, AlgorithmNone, level)
		}
		return nil
	default:
		return nil
	}
}

// ParseLevelInt parses an integer string or returns defaultVal if empty or unparseable.
func ParseLevelInt(level string, defaultVal int) (int, error) {
	trimmed := strings.TrimSpace(level)
	if trimmed == "" {
		return defaultVal, nil
	}
	val, err := strconv.Atoi(trimmed)
	if err != nil {
		return defaultVal, fmt.Errorf("%w: %q", ErrInvalidCompressionLevel, level)
	}
	return val, nil
}
