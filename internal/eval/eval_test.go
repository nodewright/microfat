package eval

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nodewright/microfat/internal/microarch"
	"github.com/nodewright/microfat/internal/pack"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testOSLinux   = "linux"
	testArchAMD64 = "amd64"
)

type fakeRunner struct {
	fn func(bin string, args []string, env []string) (time.Duration, error)
}

func (f fakeRunner) Run(_ context.Context, bin string, args []string, env []string) (time.Duration, error) {
	return f.fn(bin, args, env)
}

func writeEvalStubAndVariants(t *testing.T) (stubPath, v1Path, v3Path, v4Path string) {
	t.Helper()
	dir := t.TempDir()
	stubPath = filepath.Join(dir, "stub")
	v1Path = filepath.Join(dir, "v1")
	v3Path = filepath.Join(dir, "v3")
	v4Path = filepath.Join(dir, "v4")

	payload := bytes.Repeat([]byte("microfat-eval-identical-block-"), 2048)
	// v4 shares identical payload with v3 so Format v3 --prune-redundant aliases v4 -> v3.
	require.NoError(t, os.WriteFile(stubPath, []byte("stub"), 0o755))
	require.NoError(t, os.WriteFile(v1Path, payload, 0o755))
	require.NoError(t, os.WriteFile(v3Path, append(append([]byte(nil), payload...), bytes.Repeat([]byte("V3"), 1024)...), 0o755))
	require.NoError(t, os.WriteFile(v4Path, append(append([]byte(nil), payload...), bytes.Repeat([]byte("V3"), 1024)...), 0o755))
	return stubPath, v1Path, v3Path, v4Path
}

func TestSplitAndExpandCommandTemplate(t *testing.T) {
	t.Parallel()
	tokens, err := SplitCommandTemplate(`"{bin}" --msg 'hello world' --flag\=1`)
	require.NoError(t, err)
	assert.Equal(t, []string{binPlaceholder, "--msg", "hello world", "--flag=1"}, tokens)

	bin, args := ExpandCommandTemplate(tokens, "/tmp/app")
	assert.Equal(t, "/tmp/app", bin)
	assert.Equal(t, []string{"--msg", "hello world", "--flag=1"}, args)

	// POSIX double-quote backslash escape semantics.
	tokens, err = SplitCommandTemplate(`"{bin}" "a\"b\\c\$d\` + "`e\\" + "\nf\\wg\"")
	require.NoError(t, err)
	assert.Equal(t, []string{binPlaceholder, `a"b\c$d` + "`e" + `f\wg`}, tokens)

	for _, bad := range []string{
		"",
		"   ",
		`"" {bin}`,
		"echo no-placeholder",
		`"{bin}" 'unterminated`,
		`"{bin}" "unterminated`,
		`"{bin}" trailing\`,
		`"{bin}" "trailing\`,
	} {
		_, err := SplitCommandTemplate(bad)
		require.Error(t, err, bad)
	}
}

func TestComputeTimingStatsAndOverrideEnv(t *testing.T) {
	t.Parallel()
	med, minMs, maxMs := computeTimingStats(nil)
	assert.Zero(t, med)
	assert.Zero(t, minMs)
	assert.Zero(t, maxMs)

	med, minMs, maxMs = computeTimingStats([]time.Duration{
		30 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond,
	})
	assert.Equal(t, 20.0, med)
	assert.Equal(t, 10.0, minMs)
	assert.Equal(t, 30.0, maxMs)

	med, minMs, maxMs = computeTimingStats([]time.Duration{
		10 * time.Millisecond, 20 * time.Millisecond, 30 * time.Millisecond, 40 * time.Millisecond,
	})
	assert.Equal(t, 25.0, med)
	assert.Equal(t, 10.0, minMs)
	assert.Equal(t, 40.0, maxMs)

	env := overrideEnv([]string{"A=1", "B=old"}, map[string]string{"B": "new", "C": "3"})
	assert.Equal(t, []string{"A=1", "B=new", "C=3"}, env)

	// Ambient dispatch/mode/autotune overrides and internal telemetry keys are scrubbed.
	dirty := []string{
		"PATH=/usr/bin",
		"OP_KEY=keep",
		"MICROFAT_SELECTED_VARIANT=v1",
		"MICROFAT_FORCE_LEVEL=v4",
		"MICROFAT_MAX_LEVEL=v2",
		"MICROFAT_DISABLE_VARIANTS=v3",
		"MICROFAT_POLICY=legacy",
		"MICROFAT_AVX512_DOWNCLOCK_PROTECTION=0",
		"MICROFAT_DRY_RUN=1",
		"MICROFAT_EXEC_MODE=cache",
		"MICROFAT_CACHE_DIR=/tmp/bad",
		"MICROFAT_V3_WORKERS=4",
		"MICROFAT_LOG=json",
		"MICROFAT_DEBUG=1",
		"MICROFAT_AUTOTUNE=0",
		"MICROFAT_GC_PROFILE=batch",
		"MICROFAT_CPU_POLICY=static",
		"MICROFAT_MEM_RATIO=0.5",
		"MICROFAT_LIVE_HEAP_ESTIMATE=100MiB",
		"MICROFAT_EXPORT_META=0",
	}
	cleaned := baseEvalEnvFrom(dirty)
	assert.Contains(t, cleaned, "PATH=/usr/bin")
	assert.Contains(t, cleaned, "OP_KEY=keep")
	assert.Contains(t, cleaned, "MICROFAT_LOG=")
	assert.Contains(t, cleaned, "MICROFAT_DEBUG=0")
	assert.NotContains(t, cleaned, "MICROFAT_LOG=json")
	assert.NotContains(t, cleaned, "MICROFAT_DEBUG=1")
	for _, k := range append([]string{"MICROFAT_SELECTED_VARIANT"}, ambientDispatchOverrideKeys...) {
		if k == "MICROFAT_LOG" || k == "MICROFAT_DEBUG" {
			continue
		}
		assert.False(t, slices.ContainsFunc(cleaned, func(e string) bool {
			return strings.HasPrefix(e, k+"=")
		}), "expected %s to be stripped", k)
	}
	assert.NotEmpty(t, baseEvalEnv())

	// limitedBuffer truncates past limit and handles zero limit without stalling writes.
	lb := &limitedBuffer{limit: 5}
	n, err := lb.Write([]byte("hello"))
	require.NoError(t, err)
	assert.Equal(t, 5, n)
	assert.Equal(t, "hello", lb.String())
	n, err = lb.Write([]byte(" world"))
	require.NoError(t, err)
	assert.Equal(t, 6, n)
	assert.Equal(t, "hello"+truncatedStderrSuffix, lb.String())

	lbZero := &limitedBuffer{limit: 0}
	_, err = lbZero.Write([]byte("x"))
	require.NoError(t, err)
	assert.Equal(t, truncatedStderrSuffix, lbZero.String())
	lbSmall := &limitedBuffer{limit: 10}
	_, err = lbSmall.Write([]byte("0123456789abcdef"))
	require.NoError(t, err)
	assert.Equal(t, "0123456789"+truncatedStderrSuffix, lbSmall.String())
}

func TestExecCommandRunner_RelativePathAndProcessGroupTimeout(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	script := `#!/bin/sh
case "$1" in
  stderr-flood)
    i=0
    while [ "$i" -lt 400 ]; do
      printf '01234567890123456789012345678901234567890123456789\n' >&2
      i=$((i + 1))
    done
    exit 3
    ;;
  pg-sleep)
    sleep 10 &
    wait
    ;;
esac
exit 0
`
	relName := "app_v1"
	require.NoError(t, os.WriteFile(relName, []byte(script), 0o755))

	cfg, err := validateOptions(Options{
		TargetOS:          testOSLinux,
		TargetArch:        testArchAMD64,
		StubPath:          relName,
		Variants:          map[string]string{"v1": relName},
		SkipELFValidation: true,
		SkipExec:          true,
	})
	require.NoError(t, err)
	assert.True(t, filepath.IsAbs(cfg.variants["v1"]), "variant path must be normalized to absolute path")

	r := execCommandRunner{timeout: 5 * time.Second}
	_, err = r.Run(t.Context(), cfg.variants["v1"], nil, baseEvalEnv())
	require.NoError(t, err)

	_, err = r.Run(t.Context(), cfg.variants["v1"], []string{"stderr-flood"}, baseEvalEnv())
	require.ErrorContains(t, err, truncatedStderrSuffix)

	short := execCommandRunner{timeout: 150 * time.Millisecond}
	start := time.Now()
	_, err = short.Run(t.Context(), cfg.variants["v1"], []string{"pg-sleep"}, baseEvalEnv())
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(start), 4*time.Second)
}

func TestExecCommandRunner_RealBinary(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	bin := filepath.Join(dir, "tiny")
	program := `package main
import ("fmt"; "os"; "time")
func main() {
	if len(os.Args) > 1 && os.Args[1] == "fail" {
		fmt.Fprintln(os.Stderr, "boom")
		os.Exit(2)
	}
	if len(os.Args) > 1 && os.Args[1] == "sleep" {
		time.Sleep(5 * time.Second)
	}
}
`
	require.NoError(t, os.WriteFile(src, []byte(program), 0o600))
	build := exec.CommandContext(t.Context(), "go", "build", "-buildvcs=false", "-o", bin, src)
	out, err := build.CombinedOutput()
	require.NoError(t, err, "%s", out)

	r := execCommandRunner{timeout: 5 * time.Second}
	d, err := r.Run(t.Context(), bin, nil, os.Environ())
	require.NoError(t, err)
	assert.Positive(t, d)

	_, err = r.Run(t.Context(), bin, []string{"fail"}, os.Environ())
	require.ErrorContains(t, err, "boom")

	short := execCommandRunner{timeout: 100 * time.Millisecond}
	_, err = short.Run(t.Context(), bin, []string{"sleep"}, os.Environ())
	require.Error(t, err)
}

func TestRun_SizeStartupWorkloadAndRender(t *testing.T) {
	t.Parallel()
	stubPath, v1Path, v3Path, v4Path := writeEvalStubAndVariants(t)
	hostV3 := microarch.Info{OS: testOSLinux, Arch: testArchAMD64, Level: "v3"}

	var executed []string
	runner := fakeRunner{fn: func(bin string, _ []string, env []string) (time.Duration, error) {
		executed = append(executed, filepath.Base(bin))
		switch {
		case bin == v1Path:
			return 20 * time.Millisecond, nil
		case bin == v3Path:
			return 10 * time.Millisecond, nil
		case slices.Contains(env, "MICROFAT_EXEC_MODE=memfd"):
			return 30 * time.Millisecond, nil
		default:
			return 22 * time.Millisecond, nil
		}
	}}

	var logs bytes.Buffer
	rep, err := Run(t.Context(), Options{
		TargetOS:          testOSLinux,
		TargetArch:        testArchAMD64,
		StubPath:          stubPath,
		Variants:          map[string]string{"v1": v1Path, "v3": v3Path, "v4": v4Path},
		StartupRuns:       2,
		BenchCmd:          "{bin} --bench",
		BenchRuns:         2,
		SkipELFValidation: true,
		HostInfo:          &hostV3,
		Runner:            runner,
		LogWriter:         &logs,
	})
	require.NoError(t, err)
	require.Len(t, rep.Containers, 3)
	assert.Equal(t, containerIDV2, rep.Containers[0].ID)
	assert.Equal(t, containerIDV3, rep.Containers[1].ID)
	assert.Equal(t, containerIDV3Pruned, rep.Containers[2].ID)
	assert.Equal(t, 1, rep.Summary.PrunedTierCount)
	assert.NotEmpty(t, rep.Containers[2].PrunedVariants)

	// v4 exceeds host v3 so it must NEVER be executed.
	for _, name := range executed {
		assert.NotEqual(t, "v4", name)
	}
	assert.Equal(t, "v3", rep.Summary.BestTierLevel)
	assert.Equal(t, 2.0, rep.Summary.BestTierSpeedup)

	var text bytes.Buffer
	require.NoError(t, RenderText(&text, rep))
	assert.Contains(t, text.String(), "Format v3 (--prune-redundant)")
	assert.Contains(t, text.String(), "aliased v4 -> v3")
	assert.Contains(t, text.String(), "skipped (requires amd64 v4 > host v3)")
	assert.Contains(t, text.String(), "Fastest host-compatible tier: v3 (2.00x vs v1)")

	// nil report renders cleanly.
	require.NoError(t, RenderText(&text, nil))
}

func TestRun_SkipExecAndValidationErrors(t *testing.T) {
	t.Parallel()
	stubPath, v1Path, v3Path, _ := writeEvalStubAndVariants(t)
	hostARM := microarch.Info{OS: testOSLinux, Arch: "arm64", Level: "v8.0"}

	// Cross-arch fails without --skip-exec, succeeds with --skip-exec.
	_, err := Run(t.Context(), Options{
		TargetArch: testArchAMD64, StubPath: stubPath, Variants: map[string]string{"v1": v1Path},
		SkipELFValidation: true, HostInfo: &hostARM,
	})
	require.ErrorContains(t, err, "--skip-exec")

	_, err = Run(t.Context(), Options{
		TargetArch: "", StubPath: stubPath, Variants: map[string]string{"v1": v1Path, "v3": v3Path},
		SkipExec: true, SkipELFValidation: true, HostInfo: &hostARM,
	})
	require.ErrorIs(t, err, pack.ErrInvalidVariant)
	assert.Contains(t, err.Error(), "unrecognized level")
	rep, err := Run(t.Context(), Options{
		TargetArch: testArchAMD64, StubPath: stubPath, Variants: map[string]string{"v1": v1Path, "v3": v3Path},
		SkipExec: true, SkipELFValidation: true, HostInfo: &hostARM,
	})
	require.NoError(t, err)
	assert.True(t, rep.ExecSkipped)
	var text bytes.Buffer
	require.NoError(t, RenderText(&text, rep))
	assert.Contains(t, text.String(), "skipped (--skip-exec)")

	// Baseline higher than host skips raw baseline cleanly.
	hostV1 := microarch.Info{OS: testOSLinux, Arch: testArchAMD64, Level: "v1"}
	okRunner := fakeRunner{fn: func(_ string, _ []string, _ []string) (time.Duration, error) {
		return 5 * time.Millisecond, nil
	}}
	repBaseSkip, err := Run(t.Context(), Options{
		TargetArch: testArchAMD64, StubPath: stubPath, Variants: map[string]string{"v1": v1Path, "v3": v3Path},
		BaselineLevel: "v3", StartupRuns: 1, BenchCmd: binPlaceholder, BenchRuns: 1,
		SkipELFValidation: true, HostInfo: &hostV1, Runner: okRunner,
	})
	require.NoError(t, err)
	assert.NotEmpty(t, repBaseSkip.Startup[0].SkippedReason)
	require.NotEmpty(t, repBaseSkip.Workload)
	for _, row := range repBaseSkip.Workload {
		if row.SkippedReason == "" {
			assert.Nil(t, row.SpeedupVsBaseline)
		}
	}
	baseSkipJSON, err := json.Marshal(repBaseSkip)
	require.NoError(t, err)
	assert.NotContains(t, string(baseSkipJSON), `"speedup_vs_baseline"`)

	var skipBuf bytes.Buffer
	require.NoError(t, RenderText(&skipBuf, repBaseSkip))
	assert.Contains(t, skipBuf.String(), "skipped (requires amd64 v3 > host v1)")
	assert.Contains(t, skipBuf.String(), "(baseline skipped, n=1)")
	assert.NotContains(t, skipBuf.String(), "0.00x baseline")

	// Runner error propagation.
	failRunner := fakeRunner{fn: func(_ string, _ []string, _ []string) (time.Duration, error) {
		return 0, errors.New("runner failed")
	}}
	_, err = Run(t.Context(), Options{
		TargetArch: testArchAMD64, StubPath: stubPath, Variants: map[string]string{"v1": v1Path},
		StartupRuns: 1, SkipELFValidation: true, HostInfo: &hostV1, Runner: failRunner,
	})
	require.ErrorContains(t, err, "runner failed")

	// Option errors.
	cases := []struct {
		name string
		opts Options
		want error
	}{
		{"bad_os", Options{TargetOS: "windows"}, pack.ErrUnsupportedOS},
		{"bad_arch", Options{TargetArch: "riscv64"}, pack.ErrUnsupportedArch},
		{"missing_stub", Options{TargetArch: testArchAMD64, Variants: map[string]string{"v1": v1Path}}, pack.ErrStubMissing},
		{"no_variants", Options{TargetArch: testArchAMD64, StubPath: stubPath}, pack.ErrNoVariantsSpecified},
		{"bad_level", Options{TargetArch: testArchAMD64, StubPath: stubPath, Variants: map[string]string{"v9": v1Path}}, pack.ErrInvalidVariant},
		{"dup_level", Options{
			TargetArch: testArchAMD64, StubPath: stubPath, Variants: map[string]string{"v1": v1Path, "amd64_v1": v3Path},
		}, pack.ErrDuplicateVariant},
		{"bad_base", Options{
			TargetArch: testArchAMD64, StubPath: stubPath, Variants: map[string]string{"v1": v1Path}, BaselineLevel: "v3",
		}, pack.ErrInvalidVariant},
	}
	for _, tc := range cases {
		_, err := Run(t.Context(), tc.opts)
		require.ErrorIs(t, err, tc.want, tc.name)
	}
	zeroFile := filepath.Join(t.TempDir(), "empty")
	require.NoError(t, os.WriteFile(zeroFile, nil, 0o755))

	for _, tc := range []struct {
		name string
		opts Options
		sub  string
	}{
		{"empty_variant_file", Options{
			TargetArch: testArchAMD64, StubPath: stubPath, Variants: map[string]string{"v1": zeroFile}, SkipExec: true,
		}, "must be non-empty"},
		{"bad_startup_runs", Options{
			TargetArch: testArchAMD64, StubPath: stubPath, Variants: map[string]string{"v1": v1Path}, StartupRuns: MaxStartupRuns + 1,
		}, "startup-runs"},
		{"bad_bench_runs", Options{
			TargetArch: testArchAMD64, StubPath: stubPath, Variants: map[string]string{"v1": v1Path}, BenchRuns: MaxBenchRuns + 1,
		}, "bench-runs"},
		{"bad_timeout", Options{
			TargetArch: testArchAMD64, StubPath: stubPath, Variants: map[string]string{"v1": v1Path}, Timeout: -time.Second,
		}, "timeout"},
		{"bad_bench_cmd", Options{
			TargetArch: testArchAMD64, StubPath: stubPath, Variants: map[string]string{"v1": v1Path}, BenchCmd: "echo hi",
		}, binPlaceholder},
		{"bad_comp", Options{
			TargetArch: testArchAMD64, StubPath: stubPath, Variants: map[string]string{"v1": v1Path}, Compression: "brotli", SkipExec: true,
		}, "compression"},
		{"missing_var_file", Options{
			TargetArch: testArchAMD64, StubPath: stubPath, Variants: map[string]string{"v1": filepath.Join(t.TempDir(), "nope")}, SkipExec: true,
		}, "stat variant"},
		{"missing_stub_file", Options{
			TargetArch: testArchAMD64, StubPath: filepath.Join(t.TempDir(), "nostub"), Variants: map[string]string{"v1": v1Path}, SkipExec: true,
		}, "packing"},
	} {
		_, err := Run(t.Context(), tc.opts)
		require.Error(t, err, tc.name)
		assert.True(t, strings.Contains(err.Error(), tc.sub), "%s: %v", tc.name, err)
	}
}

func TestRun_ErrorPathsAndHelpers(t *testing.T) {
	t.Parallel()
	stubPath, v1Path, v3Path, _ := writeEvalStubAndVariants(t)
	hostV3 := microarch.Info{OS: testOSLinux, Arch: testArchAMD64, Level: "v3"}
	errInjected := errors.New("injected runner error")

	// With v1+v3, StartupRuns=1, BenchRuns=1:
	// 1:v1 raw, 2:v3 raw, 3..5:v2 memfd/prewarm/cache, 6..11:v3+pruned,
	// 12:v1 bench warmup, 13:v1 bench sample, 14:v3 warmup, 15:v3 sample, 16:v2 bench warmup.
	const (
		failRawHighest  = 2
		failColdMemfd   = 3
		failPrewarm     = 4
		failWarmCache   = 5
		failBenchWarmup = 12
		failBenchSample = 13
		failContBench   = 16
	)
	for _, tc := range []struct {
		name   string
		failAt int
	}{
		{"raw_highest", failRawHighest},
		{"cold_memfd", failColdMemfd},
		{"warm_prewarm", failPrewarm},
		{"warm_cache", failWarmCache},
		{"bench_warmup", failBenchWarmup},
		{"bench_sample", failBenchSample},
		{"container_bench", failContBench},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			calls := 0
			r := fakeRunner{fn: func(_ string, _ []string, _ []string) (time.Duration, error) {
				calls++
				if calls == tc.failAt {
					return 0, errInjected
				}
				return time.Millisecond, nil
			}}
			_, err := Run(t.Context(), Options{
				TargetOS:          testOSLinux,
				TargetArch:        testArchAMD64,
				StubPath:          stubPath,
				Variants:          map[string]string{"v1": v1Path, "v3": v3Path},
				StartupRuns:       1,
				BenchCmd:          binPlaceholder,
				BenchRuns:         1,
				SkipELFValidation: true,
				HostInfo:          &hostV3,
				Runner:            r,
			})
			require.ErrorIs(t, err, errInjected)
		})
	}

	// makeTempCacheDir rejects a parent path that is a regular file.
	blocker := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
	_, err := makeTempCacheDir(blocker, "cache")
	require.ErrorContains(t, err, "creating temp cache dir")

	// populateSummary ignores empty reports.
	var empty Report
	populateSummary(&empty)
	assert.Empty(t, empty.Summary.SmallestContainerID)

	// Negative zero is normalized to +0.0.
	assert.False(t, math.Signbit(normalizeZero(math.Copysign(0, -1))))

	// Separate smallest-container savings from format_v3_pruned savings.
	sep := &Report{
		Containers: []ContainerReport{
			{ID: containerIDV2, SizeBytes: 100, DeltaVsV2Pct: 0},
			{ID: containerIDV3, SizeBytes: 70, DeltaVsV2Pct: -30.0},
			{ID: containerIDV3Pruned, SizeBytes: 80, DeltaVsV2Pct: -20.0, PrunedVariants: []PrunedVariantReport{{Level: "v4"}}},
		},
	}
	populateSummary(sep)
	assert.Equal(t, containerIDV3, sep.Summary.SmallestContainerID)
	assert.Equal(t, 30.0, sep.Summary.SmallestSavingsVsV2Pct)
	assert.Equal(t, 20.0, sep.Summary.V3SavingsVsV2Pct)
	assert.Equal(t, 1, sep.Summary.PrunedTierCount)
}

type failingWriter struct {
	failAt int
	calls  int
}

func (fw *failingWriter) Write(p []byte) (int, error) {
	fw.calls++
	if fw.calls >= fw.failAt {
		return 0, errors.New("write failed")
	}
	return len(p), nil
}

func TestRun_ZeroCompatibleAndBaselineSkippedAndCanceledCtx(t *testing.T) {
	t.Parallel()
	stubPath, v1Path, v3Path, _ := writeEvalStubAndVariants(t)
	hostV1 := microarch.Info{OS: testOSLinux, Arch: testArchAMD64, Level: "v1"}
	hostARM := microarch.Info{OS: testOSLinux, Arch: "arm64", Level: "v8.0"}

	// Pre-canceled context aborts before packing.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := Run(canceledCtx, Options{
		TargetOS: testOSLinux, TargetArch: testArchAMD64, StubPath: stubPath,
		Variants: map[string]string{"v1": v1Path}, SkipELFValidation: true, SkipExec: true, HostInfo: &hostV1,
	})
	require.ErrorIs(t, err, context.Canceled)

	// Cross-arch --skip-exec reports OS/arch mismatch as incompatible.
	crossRep, err := Run(t.Context(), Options{
		TargetOS: testOSLinux, TargetArch: testArchAMD64, StubPath: stubPath,
		Variants: map[string]string{"v1": v1Path}, SkipELFValidation: true, SkipExec: true, HostInfo: &hostARM,
	})
	require.NoError(t, err)
	assert.False(t, crossRep.Variants[0].HostCompatible)
	assert.Contains(t, crossRep.Variants[0].SkippedReason, "requires linux/amd64 on linux/arm64 host")

	// Zero host-compatible variants skip container startup and workload probes without calling runner.
	runnerCalls := 0
	neverRunner := fakeRunner{fn: func(_ string, _ []string, _ []string) (time.Duration, error) {
		runnerCalls++
		return time.Millisecond, nil
	}}
	zeroRep, err := Run(t.Context(), Options{
		TargetOS: testOSLinux, TargetArch: testArchAMD64, StubPath: stubPath,
		Variants: map[string]string{"v3": v3Path}, StartupRuns: 1, BenchCmd: binPlaceholder, BenchRuns: 1,
		SkipELFValidation: true, HostInfo: &hostV1, Runner: neverRunner,
	})
	require.NoError(t, err)
	assert.Zero(t, runnerCalls)
	assert.Nil(t, zeroRep.Summary.WarmCacheOverheadMs)
	for _, s := range zeroRep.Startup {
		assert.Nil(t, s.OverheadVsBaselineMs)
		assert.NotEmpty(t, s.SkippedReason)
	}
	for _, w := range zeroRep.Workload {
		assert.NotEmpty(t, w.SkippedReason)
	}

	// Incompatible baseline leaves OverheadVsBaselineMs and WarmCacheOverheadMs nil.
	okRunner := fakeRunner{fn: func(_ string, _ []string, _ []string) (time.Duration, error) {
		return 4 * time.Millisecond, nil
	}}
	baseSkipRep, err := Run(t.Context(), Options{
		TargetOS: testOSLinux, TargetArch: testArchAMD64, StubPath: stubPath,
		Variants: map[string]string{"v1": v1Path, "v3": v3Path}, BaselineLevel: "v3",
		StartupRuns: 1, SkipELFValidation: true, HostInfo: &hostV1, Runner: okRunner,
	})
	require.NoError(t, err)
	assert.Nil(t, baseSkipRep.Summary.WarmCacheOverheadMs)
	var buf bytes.Buffer
	require.NoError(t, RenderText(&buf, baseSkipRep))
	assert.Contains(t, buf.String(), "baseline skipped")
	assert.Contains(t, buf.String(), "Warm-cache startup overhead: n/a (baseline skipped)")

	// RenderText propagates sticky write errors.
	require.ErrorContains(t, RenderText(&failingWriter{failAt: 2}, baseSkipRep), "write failed")
}

func TestRun_ZeroMedianAndZeroRawBytesGuards(t *testing.T) {
	t.Parallel()
	stubPath, v1Path, v3Path, _ := writeEvalStubAndVariants(t)
	hostV3 := microarch.Info{OS: testOSLinux, Arch: testArchAMD64, Level: "v3"}

	zeroRunner := fakeRunner{fn: func(_ string, _ []string, _ []string) (time.Duration, error) {
		return 0, nil
	}}
	rep, err := Run(t.Context(), Options{
		TargetOS:          testOSLinux,
		TargetArch:        testArchAMD64,
		StubPath:          stubPath,
		Variants:          map[string]string{"v1": v1Path, "v3": v3Path},
		StartupRuns:       1,
		BenchCmd:          binPlaceholder,
		BenchRuns:         1,
		SkipELFValidation: true,
		HostInfo:          &hostV3,
		Runner:            zeroRunner,
	})
	require.NoError(t, err)
	require.NotEmpty(t, rep.Workload)
	for _, row := range rep.Workload {
		assert.Nil(t, row.SpeedupVsBaseline)
	}
	var text bytes.Buffer
	require.NoError(t, RenderText(&text, rep))
	assert.Contains(t, text.String(), "(baseline skipped, n=1)")
	assert.NotContains(t, text.String(), "0.00x baseline")

	// Direct packEvalContainers guard when BaselineRawBytes and SumRawBytes are 0.
	cfg, err := validateOptions(Options{
		TargetOS:          testOSLinux,
		TargetArch:        testArchAMD64,
		StubPath:          stubPath,
		Variants:          map[string]string{"v1": v1Path},
		SkipELFValidation: true,
		SkipExec:          true,
		HostInfo:          &hostV3,
	})
	require.NoError(t, err)
	zeroRep := &Report{}
	_, err = packEvalContainers(t.Context(), t.TempDir(), Options{
		StubPath:          stubPath,
		SkipELFValidation: true,
	}, cfg, zeroRep)
	require.NoError(t, err)
	require.NotEmpty(t, zeroRep.Containers)
	for _, c := range zeroRep.Containers {
		assert.Zero(t, c.RatioVsBaseline)
		assert.Zero(t, c.RatioVsSumRaw)
	}
	_, err = json.Marshal(zeroRep)
	require.NoError(t, err)
}
