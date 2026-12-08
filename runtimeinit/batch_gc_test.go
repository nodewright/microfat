package runtimeinit

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"github.com/nodewright/microfat/internal/cgroup"
	"github.com/nodewright/microfat/internal/format"
	"github.com/stretchr/testify/require"
)

func TestBatchGCEffectiveRuntimeCeiling(t *testing.T) {
	const memory = 64 << 20
	for _, tc := range []struct {
		name           string
		limit          int64
		retained       int64
		probeError     bool
		userLimit      string
		activeLimit    int64
		userGC         string
		explicitOption bool
		dryRun         bool
		wantOff        bool
		wantSkip       bool
	}{
		{name: "unlimited", wantSkip: true},
		{name: "retained exceeds budget", limit: memory, retained: memory + 1, wantSkip: true},
		{name: "retained probe fails", limit: memory, probeError: true, wantSkip: true},
		{name: "finite planned ceiling", limit: memory, wantOff: true},
		{name: "explicit finite ceiling", userLimit: "64MiB", activeLimit: memory, wantOff: true},
		{name: "active programmatic ceiling", activeLimit: memory, wantOff: true},
		{name: "user disabled ceiling", limit: memory, userLimit: "off", wantSkip: true},
		{name: "stale finite environment hint", limit: memory, userLimit: "64MiB", wantSkip: true},
		{name: "probe failure with active user ceiling", probeError: true, userLimit: "64MiB", activeLimit: memory, wantOff: true},
		{name: "explicit environment GC", userGC: "off"},
		{name: "explicit option GC", explicitOption: true, wantOff: true},
		{name: "dry run without ceiling", dryRun: true, wantSkip: true},
		{name: "dry run finite", limit: memory, dryRun: true, wantOff: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldProbe, oldCurrent := retainedExecutableMemoryFunc, currentMemoryLimitFunc
			t.Cleanup(func() { retainedExecutableMemoryFunc, currentMemoryLimitFunc = oldProbe, oldCurrent })
			retainedExecutableMemoryFunc = func() (int64, error) {
				if tc.probeError {
					return 0, errors.New("storage unavailable")
				}
				return tc.retained, nil
			}
			currentMemoryLimitFunc = func() int64 {
				if tc.activeLimit > 0 {
					return tc.activeLimit
				}
				return math.MaxInt64
			}
			env := map[string]string{"GOMEMLIMIT": tc.userLimit, "GOGC": tc.userGC, format.EnvGCProfile: "batch_etl"}
			limits := &cgroup.Limits{CgroupVersion: cgroup.VersionV2, MemoryLimitBytes: tc.limit, CPUs: 1}
			withIsolatedEnv(t, env, limits, nil, func(mem *int64, cpus *int, gc *int, _ *bytes.Buffer) {
				opts := []Option{WithDryRun(tc.dryRun), WithCPUPolicy(CPUPolicyStatic)}
				if tc.explicitOption {
					opts = append(opts, WithGOGC(-1))
				}
				result := AutoTune(opts...)
				require.Equal(t, tc.wantOff && !tc.dryRun, result.GOGCApplied)
				if tc.wantOff && !tc.dryRun {
					require.Equal(t, -1, *gc)
				} else {
					require.Equal(t, -999, *gc, "GC setter must not run")
				}
				if tc.wantSkip {
					require.Contains(t, result.SkippedReason, "no finite effective memory ceiling")
				} else if !tc.dryRun {
					require.Empty(t, result.SkippedReason, "explicit or applied GC must not retain stale skip reason")
				}
				if tc.dryRun {
					require.EqualValues(t, -1, *mem)
					require.Equal(t, -1, *cpus)
				} else {
					require.Equal(t, 1, *cpus, "GC skip must preserve CPU tuning")
				}
			})
		})
	}
}

func TestAdaptiveGCEffectiveRuntimeCeiling(t *testing.T) {
	const (
		oneGiB   = 1 << 30
		tightMem = 256 << 20
		midMem   = 288 << 20
		liveHeap = 192 << 20
	)
	for _, tc := range []struct {
		name        string
		cgroupLimit int64
		userLimit   string
		activeLimit int64
		wantApplied bool
		wantGOGC    int
	}{
		{
			name:        "explicit tighter GOMEMLIMIT overrides 1GiB cgroup",
			cgroupLimit: oneGiB,
			userLimit:   "256MiB",
			activeLimit: tightMem,
			wantApplied: true,
			wantGOGC:    33, // round((256/192 - 1) * 100) vs 100 from 1GiB cgroup
		},
		{
			name:        "explicit GOMEMLIMIT without cgroup limit",
			cgroupLimit: 0,
			userLimit:   "288MiB",
			activeLimit: midMem,
			wantApplied: true,
			wantGOGC:    50, // round((288/192 - 1) * 100)
		},
		{
			name:        "active programmatic SetMemoryLimit without cgroup or env",
			cgroupLimit: 0,
			userLimit:   "",
			activeLimit: midMem,
			wantApplied: true,
			wantGOGC:    50,
		},
		{
			name:        "explicit GOMEMLIMIT=off skips adaptive GOGC inside 1GiB cgroup",
			cgroupLimit: oneGiB,
			userLimit:   "off",
			activeLimit: math.MaxInt64,
			wantApplied: false,
		},
		{
			name:        "no cgroup and unlimited runtime skips adaptive GOGC",
			cgroupLimit: 0,
			userLimit:   "",
			activeLimit: math.MaxInt64,
			wantApplied: false,
		},
		{
			name:        "cgroup-derived limit without user GOMEMLIMIT",
			cgroupLimit: oneGiB,
			userLimit:   "",
			activeLimit: math.MaxInt64,
			wantApplied: true,
			wantGOGC:    cgroup.AdaptiveMaxGOGC,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldProbe, oldCurrent := retainedExecutableMemoryFunc, currentMemoryLimitFunc
			t.Cleanup(func() { retainedExecutableMemoryFunc, currentMemoryLimitFunc = oldProbe, oldCurrent })
			retainedExecutableMemoryFunc = func() (int64, error) { return 0, nil }
			currentMemoryLimitFunc = func() int64 { return tc.activeLimit }

			env := map[string]string{
				boundaryMemoryEnvironment: tc.userLimit,
				"GOGC":                    "",
			}
			limits := &cgroup.Limits{CgroupVersion: cgroup.VersionV2, MemoryLimitBytes: tc.cgroupLimit, CPUs: 2}
			withIsolatedEnv(t, env, limits, nil, func(_ *int64, _ *int, gc *int, _ *bytes.Buffer) {
				res := AutoTune(
					WithProfile(ProfileAdaptive),
					WithLiveHeapEstimate(liveHeap),
					WithCPUPolicy(CPUPolicyStatic),
				)
				require.Equal(t, tc.wantApplied, res.GOGCApplied)
				if tc.wantApplied {
					require.Equal(t, tc.wantGOGC, *gc)
				} else {
					require.Equal(t, -999, *gc, "GC setter must not run when adaptive limit is unlimited/non-positive")
				}
			})
		})
	}
}
