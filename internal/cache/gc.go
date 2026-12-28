package cache

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nodewright/microfat/internal/format"
)

const (
	// StaleStagingGrace is the minimum age before an orphaned `.exec-*.tmp` staging file is pruned by GC.
	StaleStagingGrace = 5 * time.Minute

	stagingPrefix    = ".exec-"
	stagingSuffix    = ".tmp"
	stagingMinLength = len(stagingPrefix) + len(stagingSuffix) + 1
	hoursPerDay      = 24
	daysPerWeek      = 7
	hoursPerWeek     = hoursPerDay * daysPerWeek
	decimalRadix     = 10
)

// GCOptions configures bounded cache garbage collection.
type GCOptions struct {
	CacheDir    string
	KeepDigests []string
	MaxAge      time.Duration
	MaxAgeSet   bool
	MaxBytes    int64
	MaxBytesSet bool
	DryRun      bool
	Now         time.Time
}

// Status inspects the resolved (or explicit) cache directory read-only and returns per-entry status.
func Status(cacheDir string) (*format.CacheStatusReport, error) {
	return statusImpl(cacheDir)
}

// StatusAtFD inspects an already-opened, validated cache directory descriptor read-only.
func StatusAtFD(dirFD int, cleanDir string) (*format.CacheStatusReport, error) {
	return statusAtFDImpl(dirFD, cleanDir)
}

// GC prunes eligible cache entries according to opts.
// If an unlink failure occurs after some entries were removed, GC returns the partial report alongside the error.
func GC(opts GCOptions) (*format.CacheGCReport, error) {
	return gcImpl(opts)
}

// GCAtFD prunes eligible cache entries inside an already-opened, validated cache directory descriptor.
// If an unlink failure occurs after some entries were removed, GCAtFD returns the partial report alongside the error.
func GCAtFD(dirFD int, cleanDir string, opts GCOptions) (*format.CacheGCReport, error) {
	return gcAtFDImpl(dirFD, cleanDir, opts)
}

// IsDigestName reports whether name is an exact 64-character lowercase ASCII hexadecimal digest.
func IsDigestName(name string) bool {
	if len(name) != verifyHexDigestLen {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// IsStagingName reports whether name is a managed staging temporary filename (`.exec-<id>.tmp`).
func IsStagingName(name string) bool {
	if len(name) < stagingMinLength {
		return false
	}
	if !strings.HasPrefix(name, stagingPrefix) || !strings.HasSuffix(name, stagingSuffix) {
		return false
	}
	return !strings.ContainsAny(name, "/\x00")
}

// NormalizeKeepDigests validates, lowercases, deduplicates, and sorts 64-hex SHA-256 digests.
func NormalizeKeepDigests(digests []string) ([]string, error) {
	if len(digests) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(digests))
	out := make([]string, 0, len(digests))
	for _, raw := range digests {
		norm := strings.ToLower(strings.TrimSpace(raw))
		if !IsDigestName(norm) {
			return nil, fmt.Errorf("%w: invalid keep digest %q", format.ErrInvalidChecksum, raw)
		}
		if _, exists := seen[norm]; exists {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	slices.Sort(out)
	return out, nil
}

// ParseMaxAge parses a non-negative duration string supporting Go time.ParseDuration units
// plus `<N>d` (24h) and `<N>w` (168h). It rejects empty, negative, or overflowing durations.
func ParseMaxAge(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("max-age duration cannot be empty")
	}
	if strings.HasPrefix(s, "-") {
		return 0, fmt.Errorf("max-age duration %q cannot be negative", raw)
	}
	if s == "0" {
		return 0, nil
	}
	if !strings.ContainsAny(s, "dw") {
		d, err := time.ParseDuration(s)
		if err != nil {
			return 0, fmt.Errorf("invalid max-age duration %q: %w", raw, err)
		}
		if d < 0 {
			return 0, fmt.Errorf("max-age duration %q cannot be negative", raw)
		}
		return d, nil
	}
	return parseExtendedDuration(s, raw)
}

func parseExtendedDuration(s, raw string) (time.Duration, error) {
	if strings.HasPrefix(s, "+") {
		s = s[1:]
		if s == "" {
			return 0, fmt.Errorf("invalid max-age duration %q", raw)
		}
	}
	var total uint64
	i := 0
	for i < len(s) {
		numStart := i
		hasDigit := false
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			hasDigit = true
			i++
		}
		dotIdx := -1
		if i < len(s) && s[i] == '.' {
			dotIdx = i
			i++
			for i < len(s) && s[i] >= '0' && s[i] <= '9' {
				hasDigit = true
				i++
			}
		}
		if !hasDigit || i >= len(s) {
			return 0, fmt.Errorf("invalid max-age duration %q", raw)
		}
		numEnd := i
		unitStart := i
		for i < len(s) && (s[i] < '0' || s[i] > '9') && s[i] != '.' {
			i++
		}
		unit := s[unitStart:i]
		segVal, err := parseDurationSegment(s[numStart:numEnd], dotIdx-numStart, unit, raw)
		if err != nil {
			return 0, err
		}
		if segVal > uint64(math.MaxInt64)-total {
			return 0, fmt.Errorf("max-age duration %q overflows int64 nanoseconds", raw)
		}
		total += segVal
	}
	return time.Duration(total), nil // #nosec G115 -- bounded by math.MaxInt64 above
}

func parseDurationSegment(numStr string, relDot int, unit, raw string) (uint64, error) {
	var unitNs uint64
	switch unit {
	case "d":
		unitNs = uint64(hoursPerDay) * uint64(time.Hour)
	case "w":
		unitNs = uint64(hoursPerWeek) * uint64(time.Hour)
	default:
		d, err := time.ParseDuration(numStr + unit)
		if err != nil || d < 0 {
			return 0, fmt.Errorf("invalid max-age duration %q", raw)
		}
		return uint64(d), nil
	}

	intStr := numStr
	fracStr := ""
	if relDot >= 0 {
		intStr = numStr[:relDot]
		fracStr = numStr[relDot+1:]
	}

	var val uint64
	if intStr != "" {
		intPart, err := strconv.ParseUint(intStr, decimalRadix, 64)
		if err != nil || intPart > uint64(math.MaxInt64)/unitNs {
			return 0, fmt.Errorf("max-age duration %q overflows int64 nanoseconds", raw)
		}
		val = intPart * unitNs
	}

	if fracStr != "" {
		var fracNum uint64
		scale := uint64(1)
		overflowScale := false
		for j := range len(fracStr) {
			if scale > math.MaxUint64/decimalRadix {
				overflowScale = true
				break
			}
			scale *= decimalRadix
			fracNum = fracNum*decimalRadix + uint64(fracStr[j]-'0')
		}
		_ = overflowScale
		hi, lo := bits.Mul64(fracNum, unitNs)
		if hi >= scale {
			return 0, fmt.Errorf("max-age duration %q overflows int64 nanoseconds", raw)
		}
		fracNs, _ := bits.Div64(hi, lo, scale)
		if fracNs > uint64(math.MaxInt64)-val {
			return 0, fmt.Errorf("max-age duration %q overflows int64 nanoseconds", raw)
		}
		val += fracNs
	}

	return val, nil
}

type validatedGCOptions struct {
	keptDigests []string
	keepSet     map[string]struct{}
	now         time.Time
}

func validateGCOptions(opts GCOptions) (validatedGCOptions, error) {
	if opts.MaxAgeSet && opts.MaxAge < 0 {
		return validatedGCOptions{}, fmt.Errorf("max-age duration %v cannot be negative", opts.MaxAge)
	}
	if opts.MaxBytesSet && opts.MaxBytes < 0 {
		return validatedGCOptions{}, fmt.Errorf("max-bytes %d cannot be negative", opts.MaxBytes)
	}
	keptDigests, err := NormalizeKeepDigests(opts.KeepDigests)
	if err != nil {
		return validatedGCOptions{}, err
	}
	if len(keptDigests) == 0 && !opts.MaxAgeSet && !opts.MaxBytesSet {
		return validatedGCOptions{}, errors.New("specify at least one of --keep-for, --max-age, or --max-bytes")
	}
	keepSet := make(map[string]struct{}, len(keptDigests))
	for _, d := range keptDigests {
		keepSet[d] = struct{}{}
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	return validatedGCOptions{
		keptDigests: keptDigests,
		keepSet:     keepSet,
		now:         now,
	}, nil
}

type gcDiskEntry struct {
	name          string
	kind          string
	sizeBytes     int64
	mtimeUnixNano int64
}

type gcPlan struct {
	planned            []format.CacheGCEntry
	keptCount          int
	keptBytes          int64
	skippedUnsafeCount int
	skippedOtherCount  int
	totalSafeCount     int
	totalSafeBytes     int64
}

func addInt64Saturating(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	if b < 0 && a < math.MinInt64-b {
		return math.MinInt64
	}
	return a + b
}

func planGC(
	entries []gcDiskEntry,
	untrackedCount int,
	unsafeCount int,
	validated validatedGCOptions,
	opts GCOptions,
) gcPlan {
	var staleStaging []gcDiskEntry
	var nonKeptDigests []gcDiskEntry
	keptCount := 0
	var keptBytes int64
	freshStagingCount := 0
	var freshStagingBytes int64
	totalSafeCount := len(entries)
	var totalSafeBytes int64

	for _, e := range entries {
		totalSafeBytes = addInt64Saturating(totalSafeBytes, e.sizeBytes)
		age := validated.now.Sub(time.Unix(0, e.mtimeUnixNano))
		if e.kind == format.CacheEntryKindStaging {
			if age >= StaleStagingGrace || (opts.MaxAgeSet && (opts.MaxAge == 0 || age >= opts.MaxAge)) {
				staleStaging = append(staleStaging, e)
			} else {
				freshStagingCount++
				freshStagingBytes = addInt64Saturating(freshStagingBytes, e.sizeBytes)
			}
			continue
		}
		if _, keep := validated.keepSet[e.name]; keep {
			keptCount++
			keptBytes = addInt64Saturating(keptBytes, e.sizeBytes)
		} else {
			nonKeptDigests = append(nonKeptDigests, e)
		}
	}

	sortByNameASC(staleStaging)
	sortByNameASC(nonKeptDigests)

	planned := make([]format.CacheGCEntry, 0, len(staleStaging)+len(nonKeptDigests))
	for _, e := range staleStaging {
		planned = appendGCEntry(planned, e, format.CacheGCReasonStaleStaging)
	}

	if len(validated.keepSet) > 0 && !opts.MaxAgeSet && !opts.MaxBytesSet {
		for _, e := range nonKeptDigests {
			planned = appendGCEntry(planned, e, format.CacheGCReasonSuperseded)
		}
		nonKeptDigests = nil
	}

	if opts.MaxAgeSet && len(nonKeptDigests) > 0 {
		surviving := make([]gcDiskEntry, 0, len(nonKeptDigests))
		for _, e := range nonKeptDigests {
			age := validated.now.Sub(time.Unix(0, e.mtimeUnixNano))
			if opts.MaxAge == 0 || age >= opts.MaxAge {
				planned = appendGCEntry(planned, e, format.CacheGCReasonMaxAge)
			} else {
				surviving = append(surviving, e)
			}
		}
		nonKeptDigests = surviving
	}

	if opts.MaxBytesSet && len(nonKeptDigests) > 0 {
		survivingBytes := addInt64Saturating(keptBytes, freshStagingBytes)
		for _, e := range nonKeptDigests {
			survivingBytes = addInt64Saturating(survivingBytes, e.sizeBytes)
		}
		slices.SortFunc(nonKeptDigests, func(a, b gcDiskEntry) int {
			if c := cmp.Compare(a.mtimeUnixNano, b.mtimeUnixNano); c != 0 {
				return c
			}
			return strings.Compare(a.name, b.name)
		})
		for i := 0; i < len(nonKeptDigests) && (opts.MaxBytes == 0 || survivingBytes > opts.MaxBytes); i++ {
			e := nonKeptDigests[i]
			planned = appendGCEntry(planned, e, format.CacheGCReasonMaxBytes)
			survivingBytes = max(survivingBytes-e.sizeBytes, 0)
		}
	}

	return gcPlan{
		planned:            planned,
		keptCount:          keptCount,
		keptBytes:          keptBytes,
		skippedUnsafeCount: unsafeCount,
		skippedOtherCount:  untrackedCount + freshStagingCount,
		totalSafeCount:     totalSafeCount,
		totalSafeBytes:     totalSafeBytes,
	}
}

func sortByNameASC(entries []gcDiskEntry) {
	slices.SortFunc(entries, func(a, b gcDiskEntry) int {
		return strings.Compare(a.name, b.name)
	})
}

func appendGCEntry(dst []format.CacheGCEntry, e gcDiskEntry, reason string) []format.CacheGCEntry {
	return append(dst, format.CacheGCEntry{
		Name:          e.name,
		Kind:          e.kind,
		SizeBytes:     e.sizeBytes,
		MtimeUnixNano: e.mtimeUnixNano,
		Reason:        reason,
	})
}
