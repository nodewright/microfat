package runtimeinfo

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	expectedTelemetryKeyCount = 19

	testPathEnv           = "PATH=/usr/bin"
	testExecModeCacheEnv  = "MICROFAT_EXEC_MODE=cache"
	testCgroupMemLimitEnv = "MICROFAT_CGROUP_GOMEMLIMIT=173895680B"
	testGoMemLimitEnv     = "GOMEMLIMIT=173895680B"
	testCgroupMaxProcsEnv = "MICROFAT_CGROUP_GOMAXPROCS=2"
	testCgroupGOGCEnv     = "MICROFAT_CGROUP_GOGC=75"
	testGoMaxProcsEnv     = "GOMAXPROCS=2"
	testGoGCEnv           = "GOGC=75"
)

func TestInternalTelemetryKeysContract(t *testing.T) {
	t.Parallel()

	authoritative := []string{
		envOriginalExe,
		envSelectedVariant,
		envHostArch,
		envHostLevel,
		envDispatchMode,
		envSelectedSHA256,
		envSelectedSize,
		envPolicyApplied,
		envOverrideReason,
		envCgroupVersion,
		envCgroupLimitBytes,
		envCgroupHighBytes,
		envCgroupEffectiveLimitBytes,
		envCgroupCPUs,
		envCgroupGOMEMLIMIT,
		envCgroupGOMAXPROCS,
		envCgroupGOGC,
		envCgroupGCProfile,
		envCgroupGOGCSkippedReason,
	}

	require.Len(t, authoritative, expectedTelemetryKeyCount)
	require.Len(t, internalTelemetryKeys, expectedTelemetryKeyCount)
	for _, key := range authoritative {
		_, ok := internalTelemetryKeys[key]
		assert.True(t, ok, "missing authoritative telemetry key %q", key)
	}

	for _, preserved := range []string{
		envExecMode,
		"MICROFAT_EXPORT_META",
		envAutotune,
		testCacheDirKey,
	} {
		_, ok := internalTelemetryKeys[preserved]
		assert.False(t, ok, "operator key %q must never be in internalTelemetryKeys", preserved)
	}
}

func TestCleanChildEnvNonNilAndNonMutating(t *testing.T) {
	t.Parallel()

	t.Run("nil input returns non-nil empty slice", func(t *testing.T) {
		t.Parallel()
		got := CleanChildEnv(nil)
		assert.NotNil(t, got)
		assert.Empty(t, got)
	})

	t.Run("empty input returns non-nil empty slice", func(t *testing.T) {
		t.Parallel()
		got := CleanChildEnv([]string{})
		assert.NotNil(t, got)
		assert.Empty(t, got)
	})

	t.Run("all stripped returns non-nil empty slice", func(t *testing.T) {
		t.Parallel()
		got := CleanChildEnv([]string{
			"MICROFAT_ORIGINAL_EXE=/usr/local/bin/app",
			"MICROFAT_DISPATCH_MODE=memfd",
		})
		assert.NotNil(t, got)
		assert.Empty(t, got)
	})

	t.Run("does not mutate input slice", func(t *testing.T) {
		t.Parallel()
		input := []string{
			testPathEnv,
			"MICROFAT_ORIGINAL_EXE=/usr/local/bin/app",
			testExecModeCacheEnv,
			testCgroupMemLimitEnv,
			testGoMemLimitEnv,
		}
		snapshot := slices.Clone(input)

		gotDefault := CleanChildEnv(input)
		assert.Equal(t, snapshot, input)
		assert.Equal(t, []string{
			testPathEnv,
			testExecModeCacheEnv,
			testGoMemLimitEnv,
		}, gotDefault)

		gotStripped := CleanChildEnvWithOptions(input, CleanChildEnvOptions{StripAutoTunedGoEnv: true})
		assert.Equal(t, snapshot, input)
		assert.Equal(t, []string{
			testPathEnv,
			testExecModeCacheEnv,
		}, gotStripped)
	})
}

func TestCleanChildEnvStripsAllTelemetryAndPreservesOperatorKeys(t *testing.T) {
	t.Parallel()

	input := []string{
		"PATH=/usr/bin:/bin",
		"MALFORMED_NO_EQUALS",
		"",
		"=empty-key-value",
		"=",
		"MICROFAT_ORIGINAL_EXE=/opt/app/tool",
		"MICROFAT_SELECTED_VARIANT=v3",
		"MICROFAT_HOST_ARCH=amd64",
		"MICROFAT_HOST_LEVEL=v4",
		"MICROFAT_DISPATCH_MODE=memfd",
		"MICROFAT_SELECTED_SHA256=" + testDigest,
		"MICROFAT_SELECTED_SIZE=12345",
		"MICROFAT_POLICY_APPLIED=safe_avx512",
		"MICROFAT_OVERRIDE_REASON=reason=with=equals",
		"MICROFAT_OVERRIDE_REASON=",
		"MICROFAT_CGROUP_VERSION=2",
		"MICROFAT_CGROUP_LIMIT_BYTES=268435456",
		"MICROFAT_CGROUP_HIGH_BYTES=201326592",
		"MICROFAT_CGROUP_EFFECTIVE_LIMIT_BYTES=201326592",
		"MICROFAT_CGROUP_CPUS=2.00",
		testCgroupMemLimitEnv,
		testCgroupMaxProcsEnv,
		testCgroupGOGCEnv,
		"MICROFAT_CGROUP_GC_PROFILE=memory_constrained",
		"MICROFAT_CGROUP_GOGC_SKIPPED_REASON=none",
		"microfat_original_exe=/lowercase/preserved",
		"Microfat_Host_Arch=mixed-case-preserved",
		testExecModeCacheEnv,
		"MICROFAT_EXPORT_META=0",
		"MICROFAT_AUTOTUNE=1",
		"MICROFAT_CPU_POLICY=static",
		"MICROFAT_V3_WORKERS=4",
		"MICROFAT_DRY_RUN=0",
		"MICROFAT_MEM_RATIO=0.80",
		"MICROFAT_GC_PROFILE=latency_critical",
		"MICROFAT_LIVE_HEAP_ESTIMATE=64MiB",
		"MICROFAT_FORCE_LEVEL=v3",
		"MICROFAT_MAX_LEVEL=v3",
		"MICROFAT_DISABLE_VARIANTS=v4",
		"MICROFAT_POLICY=safe_avx512",
		"MICROFAT_AVX512_DOWNCLOCK_PROTECTION=1",
		"MICROFAT_CACHE_DIR=/var/cache/microfat",
		"MICROFAT_VERIFY_CACHE=1",
		"MICROFAT_LOG=json",
		"MICROFAT_DEBUG=1",
		"MICROFAT_PPROF_CPU=cpu.pprof",
		"MICROFAT_BENCH_FORTIO=/usr/bin/fortio",
		"MICROFAT_USER_CUSTOM=keep-me",
		testGoMemLimitEnv,
		testGoMaxProcsEnv,
		testGoGCEnv,
		"HOME=/root",
	}

	want := []string{
		"PATH=/usr/bin:/bin",
		"MALFORMED_NO_EQUALS",
		"",
		"=empty-key-value",
		"=",
		"microfat_original_exe=/lowercase/preserved",
		"Microfat_Host_Arch=mixed-case-preserved",
		testExecModeCacheEnv,
		"MICROFAT_EXPORT_META=0",
		"MICROFAT_AUTOTUNE=1",
		"MICROFAT_CPU_POLICY=static",
		"MICROFAT_V3_WORKERS=4",
		"MICROFAT_DRY_RUN=0",
		"MICROFAT_MEM_RATIO=0.80",
		"MICROFAT_GC_PROFILE=latency_critical",
		"MICROFAT_LIVE_HEAP_ESTIMATE=64MiB",
		"MICROFAT_FORCE_LEVEL=v3",
		"MICROFAT_MAX_LEVEL=v3",
		"MICROFAT_DISABLE_VARIANTS=v4",
		"MICROFAT_POLICY=safe_avx512",
		"MICROFAT_AVX512_DOWNCLOCK_PROTECTION=1",
		"MICROFAT_CACHE_DIR=/var/cache/microfat",
		"MICROFAT_VERIFY_CACHE=1",
		"MICROFAT_LOG=json",
		"MICROFAT_DEBUG=1",
		"MICROFAT_PPROF_CPU=cpu.pprof",
		"MICROFAT_BENCH_FORTIO=/usr/bin/fortio",
		"MICROFAT_USER_CUSTOM=keep-me",
		testGoMemLimitEnv,
		testGoMaxProcsEnv,
		testGoGCEnv,
		"HOME=/root",
	}

	got := CleanChildEnv(input)
	assert.Equal(t, want, got)
}

func TestCleanChildEnvWithOptionsStripAutoTunedGoEnv(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		env  []string
		opts CleanChildEnvOptions
		want []string
	}{
		{
			name: "strips all three matched go vars alongside telemetry",
			env: []string{
				testPathEnv,
				"MICROFAT_ORIGINAL_EXE=/usr/bin/app",
				testCgroupMemLimitEnv,
				testCgroupMaxProcsEnv,
				testCgroupGOGCEnv,
				testGoMemLimitEnv,
				testGoMaxProcsEnv,
				testGoGCEnv,
				"MICROFAT_EXEC_MODE=memfd",
			},
			opts: CleanChildEnvOptions{StripAutoTunedGoEnv: true},
			want: []string{
				testPathEnv,
				"MICROFAT_EXEC_MODE=memfd",
			},
		},
		{
			name: "preserves explicit operator overrides that differ",
			env: []string{
				testCgroupMemLimitEnv,
				testCgroupMaxProcsEnv,
				testCgroupGOGCEnv,
				"GOMEMLIMIT=512MiB",
				"GOMAXPROCS=8",
				"GOGC=100",
			},
			opts: CleanChildEnvOptions{StripAutoTunedGoEnv: true},
			want: []string{
				"GOMEMLIMIT=512MiB",
				"GOMAXPROCS=8",
				"GOGC=100",
			},
		},
		{
			name: "preserves explicit empty or off overrides when recommendation differs",
			env: []string{
				testCgroupMemLimitEnv,
				testCgroupMaxProcsEnv,
				testCgroupGOGCEnv,
				"GOMEMLIMIT=off",
				"GOMAXPROCS=",
				"GOGC=off",
			},
			opts: CleanChildEnvOptions{StripAutoTunedGoEnv: true},
			want: []string{
				"GOMEMLIMIT=off",
				"GOMAXPROCS=",
				"GOGC=off",
			},
		},
		{
			name: "strips 0B and off when recommendation matches byte for byte",
			env: []string{
				"MICROFAT_CGROUP_GOMEMLIMIT=0B",
				"MICROFAT_CGROUP_GOGC=off",
				"GOMEMLIMIT=0B",
				"GOGC=off",
			},
			opts: CleanChildEnvOptions{StripAutoTunedGoEnv: true},
			want: []string{},
		},
		{
			name: "duplicate go vars strip only launcher matched entry",
			env: []string{
				testCgroupMemLimitEnv,
				testGoMemLimitEnv,
				"GOMEMLIMIT=512MiB",
			},
			opts: CleanChildEnvOptions{StripAutoTunedGoEnv: true},
			want: []string{
				"GOMEMLIMIT=512MiB",
			},
		},
		{
			name: "first occurrence wins for duplicate MICROFAT_CGROUP_* keys",
			env: []string{
				"MICROFAT_CGROUP_GOMEMLIMIT=100B",
				"MICROFAT_CGROUP_GOMEMLIMIT=200B",
				"GOMEMLIMIT=100B",
				"GOMEMLIMIT=200B",
			},
			opts: CleanChildEnvOptions{StripAutoTunedGoEnv: true},
			want: []string{
				"GOMEMLIMIT=200B",
			},
		},
		{
			name: "empty first occurrence recommendation prevents stripping later value",
			env: []string{
				"MICROFAT_CGROUP_GOMEMLIMIT=",
				"MICROFAT_CGROUP_GOMEMLIMIT=100B",
				"GOMEMLIMIT=100B",
			},
			opts: CleanChildEnvOptions{StripAutoTunedGoEnv: true},
			want: []string{
				"GOMEMLIMIT=100B",
			},
		},
		{
			name: "empty recommendation never strips empty go var",
			env: []string{
				"MICROFAT_CGROUP_GOMEMLIMIT=",
				"MICROFAT_CGROUP_GOMAXPROCS=",
				"MICROFAT_CGROUP_GOGC=",
				"GOMEMLIMIT=",
				"GOMAXPROCS=",
				"GOGC=",
			},
			opts: CleanChildEnvOptions{StripAutoTunedGoEnv: true},
			want: []string{
				"GOMEMLIMIT=",
				"GOMAXPROCS=",
				"GOGC=",
			},
		},
		{
			name: "absent cgroup recommendations preserve go vars",
			env: []string{
				"MICROFAT_EXPORT_META=0",
				testGoMemLimitEnv,
				testGoMaxProcsEnv,
				testGoGCEnv,
			},
			opts: CleanChildEnvOptions{StripAutoTunedGoEnv: true},
			want: []string{
				"MICROFAT_EXPORT_META=0",
				testGoMemLimitEnv,
				testGoMaxProcsEnv,
				testGoGCEnv,
			},
		},
		{
			name: "case sensitive go and cgroup keys",
			env: []string{
				"microfat_cgroup_gomemlimit=173895680B",
				testCgroupMemLimitEnv,
				"gomemlimit=173895680B",
				testGoMemLimitEnv,
			},
			opts: CleanChildEnvOptions{StripAutoTunedGoEnv: true},
			want: []string{
				"microfat_cgroup_gomemlimit=173895680B",
				"gomemlimit=173895680B",
			},
		},
		{
			name: "malformed and empty-key entries preserved alongside strip option",
			env: []string{
				"MALFORMED",
				"=val",
				"MICROFAT_CGROUP_GOMEMLIMIT=100B",
				"GOMEMLIMIT=100B",
			},
			opts: CleanChildEnvOptions{StripAutoTunedGoEnv: true},
			want: []string{
				"MALFORMED",
				"=val",
			},
		},
		{
			name: "StripAutoTunedGoEnv false preserves matching go vars",
			env: []string{
				testCgroupMemLimitEnv,
				testCgroupMaxProcsEnv,
				testCgroupGOGCEnv,
				testGoMemLimitEnv,
				testGoMaxProcsEnv,
				testGoGCEnv,
			},
			opts: CleanChildEnvOptions{StripAutoTunedGoEnv: false},
			want: []string{
				testGoMemLimitEnv,
				testGoMaxProcsEnv,
				testGoGCEnv,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := CleanChildEnvWithOptions(tc.env, tc.opts)
			assert.NotNil(t, got)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestInternalTelemetryKeysParityWithRustStubCore(t *testing.T) {
	t.Parallel()

	policyPath := filepath.Join("..", "rust", "crates", "microfat-stub-core", "src", "policy.rs")
	raw, err := os.ReadFile(policyPath)
	require.NoError(t, err, "reading Rust policy.rs")

	fnMatch := regexp.MustCompile(`(?s)pub fn is_microfat_internal_env\(k: &\[u8\]\) -> bool \{(.*?)\n\}`).FindSubmatch(raw)
	require.Len(t, fnMatch, 2, "expected is_microfat_internal_env body in policy.rs")

	keyMatches := regexp.MustCompile(`b"(MICROFAT_[A-Z0-9_]+)"`).FindAllSubmatch(fnMatch[1], -1)
	require.Len(t, keyMatches, expectedTelemetryKeyCount, "Rust is_microfat_internal_env key count mismatch")

	rustKeys := make(map[string]struct{}, len(keyMatches))
	for _, m := range keyMatches {
		rustKeys[string(m[1])] = struct{}{}
	}
	assert.Equal(t, internalTelemetryKeys, rustKeys, "Go internalTelemetryKeys must match Rust is_microfat_internal_env 1-for-1")
}
