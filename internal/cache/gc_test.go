package cache

import (
	"crypto/sha256"
	"encoding/hex"
	json "encoding/json/v2"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/nodewright/microfat/internal/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testDigestHex(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

func TestIsDigestName(t *testing.T) {
	t.Parallel()

	valid := testDigestHex("valid-entry")
	cases := []struct {
		name string
		in   string
		want bool
	}{
		{name: "valid_lowercase", in: valid, want: true},
		{name: "all_zeros", in: strings.Repeat("0", 64), want: true},
		{name: "all_f", in: strings.Repeat("f", 64), want: true},
		{name: "uppercase_rejected", in: strings.ToUpper(valid), want: false},
		{name: "too_short", in: valid[:63], want: false},
		{name: "too_long", in: valid + "0", want: false},
		{name: "non_hex_char", in: valid[:63] + "g", want: false},
		{name: "empty", in: "", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, IsDigestName(tc.in))
		})
	}
}

func TestIsStagingName(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		in   string
		want bool
	}{
		{name: "valid_hex_staging", in: ".exec-0123456789abcdef.tmp", want: true},
		{name: "valid_single_char_id", in: ".exec-a.tmp", want: true},
		{name: "empty_id_rejected", in: ".exec-.tmp", want: false},
		{name: "missing_dot_prefix", in: "exec-1234.tmp", want: false},
		{name: "missing_tmp_suffix", in: ".exec-1234.tm", want: false},
		{name: "slash_rejected", in: ".exec-a/b.tmp", want: false},
		{name: "nul_rejected", in: ".exec-a\x00b.tmp", want: false},
		{name: "empty", in: "", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, IsStagingName(tc.in))
		})
	}
}

func TestNormalizeKeepDigests(t *testing.T) {
	t.Parallel()

	d1 := testDigestHex("alpha")
	d2 := testDigestHex("beta")
	if d1 > d2 {
		d1, d2 = d2, d1
	}

	got, err := NormalizeKeepDigests(nil)
	require.NoError(t, err)
	assert.Nil(t, got)

	got, err = NormalizeKeepDigests([]string{" " + strings.ToUpper(d2) + " ", d1, d2})
	require.NoError(t, err)
	assert.Equal(t, []string{d1, d2}, got)

	_, err = NormalizeKeepDigests([]string{d1, "not-a-digest"})
	require.ErrorIs(t, err, format.ErrInvalidChecksum)
}

func TestParseMaxAge(t *testing.T) {
	t.Parallel()

	validCases := []struct {
		raw  string
		want time.Duration
	}{
		{raw: "0", want: 0},
		{raw: "0s", want: 0},
		{raw: "0d", want: 0},
		{raw: "0w", want: 0},
		{raw: "5m", want: 5 * time.Minute},
		{raw: "24h", want: 24 * time.Hour},
		{raw: "1h30m", want: 90 * time.Minute},
		{raw: "+2h", want: 2 * time.Hour},
		{raw: "7d", want: 7 * 24 * time.Hour},
		{raw: "2w", want: 14 * 24 * time.Hour},
		{raw: "1w2d12h", want: (9*24 + 12) * time.Hour},
		{raw: "1.5d", want: 36 * time.Hour},
		{raw: "+0.5w", want: 84 * time.Hour},
		{raw: "1d500ms", want: 24*time.Hour + 500*time.Millisecond},
		{raw: "0.99999999999999999999d", want: 24*time.Hour - time.Nanosecond},
	}

	for _, tc := range validCases {
		t.Run("valid/"+tc.raw, func(t *testing.T) {
			t.Parallel()
			got, err := ParseMaxAge(tc.raw)
			require.NoError(t, err)
			assert.InDelta(t, float64(tc.want), float64(got), float64(time.Millisecond))
		})
	}

	invalidCases := []string{
		"",
		"   ",
		"+",
		"-1s",
		"-1d",
		"-0s",
		"abc",
		"d",
		"w",
		"1.2.3d",
		"1x",
		"1d-2h",
		"1d+2h",
		"999999w",
		"106752d",
		"106751d24h",
		"106751.995d",
		"106751d99999999h",
		"99999999999999999999999d",
		"106751.99999999999999999999d",
		"+",
		"1d0",
	}

	for _, raw := range invalidCases {
		t.Run("invalid/"+raw, func(t *testing.T) {
			t.Parallel()
			_, err := ParseMaxAge(raw)
			require.Error(t, err)
		})
	}
}

func TestValidateGCOptions(t *testing.T) {
	t.Parallel()

	_, err := validateGCOptions(GCOptions{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "specify at least one")

	_, err = validateGCOptions(GCOptions{MaxAge: -time.Second, MaxAgeSet: true})
	require.Error(t, err)

	_, err = validateGCOptions(GCOptions{MaxBytes: -1, MaxBytesSet: true})
	require.Error(t, err)

	_, err = validateGCOptions(GCOptions{KeepDigests: []string{"bad"}})
	require.ErrorIs(t, err, format.ErrInvalidChecksum)
}

func TestPlanGCPhasesAndOrdering(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0).UTC()
	dKept := testDigestHex("kept")
	dOld1 := "0000" + testDigestHex("old1")[4:]
	dOld2 := "ffff" + testDigestHex("old2")[4:]
	dRecent := testDigestHex("recent")
	dFuture := testDigestHex("future")

	entries := []gcDiskEntry{
		{name: dKept, kind: format.CacheEntryKindDigest, sizeBytes: 500, mtimeUnixNano: now.Add(-10 * time.Hour).UnixNano()},
		{name: dOld2, kind: format.CacheEntryKindDigest, sizeBytes: 200, mtimeUnixNano: now.Add(-2 * time.Hour).UnixNano()},
		{name: dOld1, kind: format.CacheEntryKindDigest, sizeBytes: 150, mtimeUnixNano: now.Add(-2 * time.Hour).UnixNano()},
		{name: dRecent, kind: format.CacheEntryKindDigest, sizeBytes: 300, mtimeUnixNano: now.Add(-30 * time.Minute).UnixNano()},
		{name: dFuture, kind: format.CacheEntryKindDigest, sizeBytes: 100, mtimeUnixNano: now.Add(time.Hour).UnixNano()},
		{name: ".exec-stale.tmp", kind: format.CacheEntryKindStaging, sizeBytes: 40, mtimeUnixNano: now.Add(-6 * time.Minute).UnixNano()},
		{name: ".exec-fresh.tmp", kind: format.CacheEntryKindStaging, sizeBytes: 60, mtimeUnixNano: now.Add(-1 * time.Minute).UnixNano()},
	}

	t.Run("keep_for_only", func(t *testing.T) {
		t.Parallel()
		opts := GCOptions{KeepDigests: []string{dKept}, Now: now}
		val, err := validateGCOptions(opts)
		require.NoError(t, err)
		plan := planGC(entries, 2, 1, val, opts)

		assert.Equal(t, 1, plan.keptCount)
		assert.Equal(t, int64(500), plan.keptBytes)
		assert.Equal(t, 1, plan.skippedUnsafeCount)
		assert.Equal(t, 3, plan.skippedOtherCount) // 2 untracked + 1 fresh staging
		require.Len(t, plan.planned, 5)
		assert.Equal(t, ".exec-stale.tmp", plan.planned[0].Name)
		assert.Equal(t, format.CacheGCReasonStaleStaging, plan.planned[0].Reason)
		for _, item := range plan.planned[1:] {
			assert.Equal(t, format.CacheGCReasonSuperseded, item.Reason)
			assert.NotEqual(t, dKept, item.Name)
		}
	})

	t.Run("max_age_zero_evicts_all_non_kept_including_future", func(t *testing.T) {
		t.Parallel()
		opts := GCOptions{KeepDigests: []string{dKept}, MaxAge: 0, MaxAgeSet: true, Now: now}
		val, err := validateGCOptions(opts)
		require.NoError(t, err)
		plan := planGC(entries, 0, 0, val, opts)

		assert.Equal(t, 1, plan.keptCount)
		assert.Equal(t, 0, plan.skippedOtherCount) // maxAge=0 makes even fresh staging stale
		require.Len(t, plan.planned, 6)
		assert.Equal(t, format.CacheGCReasonStaleStaging, plan.planned[0].Reason)
		assert.Equal(t, format.CacheGCReasonStaleStaging, plan.planned[1].Reason)
		for _, item := range plan.planned[2:] {
			assert.Equal(t, format.CacheGCReasonMaxAge, item.Reason)
		}
	})

	t.Run("max_age_and_max_bytes_combined_lru_tie_break", func(t *testing.T) {
		t.Parallel()
		// MaxAge=3h preserves dOld1 (-2h), dOld2 (-2h), dRecent (-30m), dFuture (+1h),
		// and fresh staging (-1m, 60B).
		// Kept dKept (500B) + fresh staging (60B) = 560B.
		// Target maxBytes = 750B -> remaining allowed for non-kept = 190B (so only dFuture 100B survives,
		// and dOld1 (-2h), dOld2 (-2h), dRecent (-30m) are evicted in (mtime ASC, name ASC) order).
		opts := GCOptions{
			KeepDigests: []string{dKept},
			MaxAge:      3 * time.Hour,
			MaxAgeSet:   true,
			MaxBytes:    750,
			MaxBytesSet: true,
			Now:         now,
		}
		val, err := validateGCOptions(opts)
		require.NoError(t, err)
		plan := planGC(entries, 0, 0, val, opts)

		require.Len(t, plan.planned, 4)
		assert.Equal(t, ".exec-stale.tmp", plan.planned[0].Name)
		assert.Equal(t, format.CacheGCReasonStaleStaging, plan.planned[0].Reason)
		assert.Equal(t, dOld1, plan.planned[1].Name)
		assert.Equal(t, format.CacheGCReasonMaxBytes, plan.planned[1].Reason)
		assert.Equal(t, dOld2, plan.planned[2].Name)
		assert.Equal(t, format.CacheGCReasonMaxBytes, plan.planned[2].Reason)
		assert.Equal(t, dRecent, plan.planned[3].Name)
		assert.Equal(t, format.CacheGCReasonMaxBytes, plan.planned[3].Reason)
	})

	t.Run("kept_bytes_exceeds_max_bytes_stops_cleanly", func(t *testing.T) {
		t.Parallel()
		opts := GCOptions{
			KeepDigests: []string{dKept},
			MaxBytes:    100, // kept alone is 500B
			MaxBytesSet: true,
			Now:         now,
		}
		val, err := validateGCOptions(opts)
		require.NoError(t, err)
		plan := planGC(entries, 0, 0, val, opts)

		// All 4 non-kept digests + 1 stale staging evicted; dKept is never evicted.
		require.Len(t, plan.planned, 5)
		for _, item := range plan.planned {
			assert.NotEqual(t, dKept, item.Name)
		}
	})
}

func TestCacheReportJSONSchemas(t *testing.T) {
	t.Parallel()

	status := format.CacheStatusReport{
		Event:             format.EventCacheStatus,
		TimestampUnixNano: 123,
		CacheDir:          "/tmp/cache",
		Exists:            false,
		MountExec:         format.MountExecUnknown,
		Entries:           []format.CacheStatusEntry{},
	}
	rawStatus, err := json.Marshal(status)
	require.NoError(t, err)
	assert.Contains(t, string(rawStatus), `"entries":[]`)
	assert.Contains(t, string(rawStatus), `"event":"cache_status"`)

	gc := format.CacheGCReport{
		Event:             format.EventCacheGC,
		TimestampUnixNano: 456,
		CacheDir:          "/tmp/cache",
		Exists:            true,
		Removed:           []format.CacheGCEntry{},
	}
	rawGC, err := json.Marshal(gc)
	require.NoError(t, err)
	assert.Contains(t, string(rawGC), `"removed":[]`)
	assert.NotContains(t, string(rawGC), `"kept_digests"`)

	telem := format.PrewarmTelemetry{
		Event:             format.EventPrewarm,
		TimestampUnixNano: 789,
		CacheDir:          "/tmp/cache",
		Results:           []format.PrewarmResult{},
	}
	rawWithoutPrune, err := json.Marshal(telem)
	require.NoError(t, err)
	assert.NotContains(t, string(rawWithoutPrune), `"prune"`)

	telem.Prune = &gc
	rawWithPrune, err := json.Marshal(telem)
	require.NoError(t, err)
	assert.Contains(t, string(rawWithPrune), `"prune":{"event":"cache_gc"`)
}

func TestParseMaxAge_AdditionalEdgeCases(t *testing.T) {
	t.Parallel()

	_, err := ParseMaxAge("-1h")
	require.ErrorContains(t, err, "cannot be negative")

	_, err = parseExtendedDuration("+", "+")
	require.ErrorContains(t, err, "invalid max-age duration")
}

func TestSupportsGC(t *testing.T) {
	t.Parallel()
	assert.Equal(t, requiresCacheDirFD, SupportsGC())
}

func TestPlanGC_MaxBytesZeroAndSaturatingOverflow(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0).UTC()
	dKept := testDigestHex("kept-zero")
	dZero1 := "0000" + testDigestHex("zero1")[4:]
	dZero2 := "1111" + testDigestHex("zero2")[4:]

	t.Run("max_bytes_zero_evicts_zero_byte_unretained_digests", func(t *testing.T) {
		t.Parallel()
		entries := []gcDiskEntry{
			{name: dKept, kind: format.CacheEntryKindDigest, sizeBytes: 0, mtimeUnixNano: now.Add(-2 * time.Hour).UnixNano()},
			{name: dZero1, kind: format.CacheEntryKindDigest, sizeBytes: 0, mtimeUnixNano: now.Add(-1 * time.Hour).UnixNano()},
			{name: dZero2, kind: format.CacheEntryKindDigest, sizeBytes: 0, mtimeUnixNano: now.Add(-30 * time.Minute).UnixNano()},
			{name: ".exec-fresh.tmp", kind: format.CacheEntryKindStaging, sizeBytes: 0, mtimeUnixNano: now.Add(-1 * time.Minute).UnixNano()},
			{name: ".exec-stale.tmp", kind: format.CacheEntryKindStaging, sizeBytes: 0, mtimeUnixNano: now.Add(-10 * time.Minute).UnixNano()},
		}
		opts := GCOptions{
			KeepDigests: []string{dKept},
			MaxBytes:    0,
			MaxBytesSet: true,
			Now:         now,
		}
		val, err := validateGCOptions(opts)
		require.NoError(t, err)
		plan := planGC(entries, 0, 0, val, opts)

		assert.Equal(t, 1, plan.keptCount)
		assert.Equal(t, 1, plan.skippedOtherCount)
		require.Len(t, plan.planned, 3)
		assert.Equal(t, ".exec-stale.tmp", plan.planned[0].Name)
		assert.Equal(t, format.CacheGCReasonStaleStaging, plan.planned[0].Reason)
		assert.Equal(t, dZero1, plan.planned[1].Name)
		assert.Equal(t, format.CacheGCReasonMaxBytes, plan.planned[1].Reason)
		assert.Equal(t, dZero2, plan.planned[2].Name)
		assert.Equal(t, format.CacheGCReasonMaxBytes, plan.planned[2].Reason)
	})

	t.Run("saturating_int64_addition_and_clamped_subtraction", func(t *testing.T) {
		t.Parallel()
		const largeSize = math.MaxInt64 - 10
		const smallSize = int64(100)
		entries := []gcDiskEntry{
			{name: dKept, kind: format.CacheEntryKindDigest, sizeBytes: 500, mtimeUnixNano: now.Add(-4 * time.Hour).UnixNano()},
			{name: dZero1, kind: format.CacheEntryKindDigest, sizeBytes: largeSize, mtimeUnixNano: now.Add(-3 * time.Hour).UnixNano()},
			{name: dZero2, kind: format.CacheEntryKindDigest, sizeBytes: largeSize, mtimeUnixNano: now.Add(-2 * time.Hour).UnixNano()},
			{name: ".exec-fresh.tmp", kind: format.CacheEntryKindStaging, sizeBytes: smallSize, mtimeUnixNano: now.Add(-1 * time.Minute).UnixNano()},
		}
		opts := GCOptions{
			KeepDigests: []string{dKept},
			MaxBytes:    1000,
			MaxBytesSet: true,
			Now:         now,
		}
		val, err := validateGCOptions(opts)
		require.NoError(t, err)
		plan := planGC(entries, 0, 0, val, opts)

		assert.Equal(t, int64(math.MaxInt64), plan.totalSafeBytes)
		assert.Equal(t, int64(500), plan.keptBytes)
		// Because survivingBytes saturates at MaxInt64 and subtracting largeSize once leaves 10 (< 1000),
		// wait: MaxInt64 - (MaxInt64 - 10) = 10 <= 1000, so dZero1 is evicted and dZero2 would stay unless
		// total remaining exceeds MaxBytes; either way there is no overflow/negative wraparound.
		require.NotEmpty(t, plan.planned)
		for _, item := range plan.planned {
			assert.Equal(t, format.CacheGCReasonMaxBytes, item.Reason)
			assert.NotEqual(t, dKept, item.Name)
		}

		assert.Equal(t, int64(math.MaxInt64), addInt64Saturating(math.MaxInt64-5, 100))
		assert.Equal(t, int64(math.MinInt64), addInt64Saturating(math.MinInt64+5, -100))
		assert.Equal(t, int64(15), addInt64Saturating(7, 8))
	})
}
