package eval

import (
	"bytes"
	"context"
	"errors"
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

	// Double-quoted backslash escape.
	tokens, err = SplitCommandTemplate(`"{bin}" "a\"b"`)
	require.NoError(t, err)
	assert.Equal(t, []string{binPlaceholder, `a"b`}, tokens)

	for _, bad := range []string{
		"",
		"   ",
		"echo no-placeholder",
		`"{bin}" 'unterminated`,
		`"{bin}" "unterminated`,
		`"{bin}" trailing\`,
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
	require.Error(t, err)
	assert.Contains(t, err.Error(), "v1")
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
	var skipBuf bytes.Buffer
	require.NoError(t, RenderText(&skipBuf, repBaseSkip))
	assert.Contains(t, skipBuf.String(), "skipped (requires amd64 v3 > host v1)")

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
	for _, tc := range []struct {
		name string
		opts Options
		sub  string
	}{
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
}
