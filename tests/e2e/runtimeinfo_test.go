//go:build linux

package e2e_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/runtimeinfo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	runtimeInfoReporterPkg   = "../../runtimeinfo/testdata/reporter"
	runtimeInfoARM64Base     = "GOARM64=v8.0"
	runtimeInfoMemory        = uint64(384 << 20)
	runtimeInfoMaxProcs      = uint64(2)
	runtimeInfoGCPercent     = uint64(75)
	runtimeInfoNewMemory     = uint64(128 << 20)
	runtimeInfoNewMaxProcs   = uint64(3)
	runtimeInfoTelemetryKeys = 19
	runtimeInfoTimeout       = 10 * time.Second
	runtimeInfoEnvGOMEMLIMIT = "GOMEMLIMIT"
	runtimeInfoEnvGOMAXPROCS = "GOMAXPROCS"
	runtimeInfoEnvGOGC       = "GOGC"
)

func runtimeInfoProducts(t *testing.T) (string, map[string]string) {
	t.Helper()
	dir := t.TempDir()
	reporter := filepath.Join(dir, "runtimeinfo-reporter")
	require.NoError(t, compileBinary(runtimeInfoReporterPkg, reporter, []string{envStatic, envBaselineAMD64, runtimeInfoARM64Base}))
	minimalStub := filepath.Join(dir, "microfat-stub-minimal")
	require.NoError(t, buildStubForArch(currentHostArch, launcherMinimalProfile, minimalStub))
	baseLevel, _ := hostVariantLabels()
	fat := make(map[string]string)
	for profile, stub := range map[string]string{launcherFullProfile: stubPath, launcherMinimalProfile: minimalStub} {
		fat[profile] = filepath.Join(dir, "runtimeinfo-"+profile+".fat")
		require.NoError(t, packBinary(cliPath, stub, "runtimeinfo", fat[profile], map[string]string{baseLevel: reporter}))
	}
	return reporter, fat
}

func runRuntimeInfoReporter(t *testing.T, path string, env []string, args ...string) runtimeinfo.Snapshot {
	t.Helper()
	const timeout = 10 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var stdout, stderr bytes.Buffer
	err := runFixtureCommand(func() *exec.Cmd {
		cmd := exec.CommandContext(ctx, path, args...)
		cmd.Env = env
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		return cmd
	})
	require.NoError(t, ctx.Err(), "runtimeinfo reporter blocked: %s", stderr.String())
	require.NoError(t, err, "runtimeinfo reporter failed: %s", stderr.String())
	var snapshot runtimeinfo.Snapshot
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &snapshot), "reporter output: %s", stdout.String())
	return snapshot
}

func runtimeInfoEnvironment(t *testing.T, overrides ...string) []string {
	t.Helper()
	defaults := []string{"GOMEMLIMIT=384MiB", "GOMAXPROCS=2", "GOGC=75"}
	return stubInfoProcessEnvironment(filepath.Join(t.TempDir(), "cache"), append(defaults, overrides...)...)
}

func assertRuntimeInfoField[T any](t *testing.T, field runtimeinfo.Field[T], want T) {
	t.Helper()
	assert.Equal(t, runtimeinfo.StatusPresent, field.Status)
	assert.Equal(t, want, field.Value)
	assert.NotEmpty(t, field.Source)
}

func assertRuntimeInfoObserved(t *testing.T, observed runtimeinfo.ObservedRuntime, memory, procs, gc uint64) {
	t.Helper()
	assertRuntimeInfoField(t, observed.GOMEMLIMITBytes, memory)
	assertRuntimeInfoField(t, observed.GOMAXPROCS, procs)
	assertRuntimeInfoField(t, observed.GOGCPercent, gc)
	assert.Equal(t, "runtime/metrics:/gc/gomemlimit:bytes", observed.GOMEMLIMITBytes.Source)
	assert.Equal(t, "runtime/metrics:/sched/gomaxprocs:threads", observed.GOMAXPROCS.Source)
	assert.Equal(t, "runtime/metrics:/gc/gogc:percent", observed.GOGCPercent.Source)
	assert.Empty(t, observed.GOMEMLIMITBytes.Raw)
	assert.Empty(t, observed.GOMAXPROCS.Raw)
	assert.Empty(t, observed.GOGCPercent.Raw)
}

func assertRuntimeInfoExplicitEnvironment(t *testing.T, configured runtimeinfo.ConfiguredEnvironment) {
	t.Helper()
	assertRuntimeInfoField(t, configured.GOMEMLIMIT, "384MiB")
	assertRuntimeInfoField(t, configured.GOMAXPROCS, "2")
	assertRuntimeInfoField(t, configured.GOGC, "75")
	assert.Equal(t, "384MiB", configured.GOMEMLIMIT.Raw)
	assert.Equal(t, "2", configured.GOMAXPROCS.Raw)
	assert.Equal(t, "75", configured.GOGC.Raw)
	assert.Equal(t, "GOMEMLIMIT", configured.GOMEMLIMIT.Source)
	assert.Equal(t, "GOMAXPROCS", configured.GOMAXPROCS.Source)
	assert.Equal(t, "GOGC", configured.GOGC.Source)
}

func TestRuntimeInfoNativeAndDispatchedProcesses(t *testing.T) {
	t.Parallel()
	reporter, fat := runtimeInfoProducts(t)
	payload, err := os.ReadFile(reporter)
	require.NoError(t, err)
	digest := sha256.Sum256(payload)
	baseLevel, _ := hostVariantLabels()
	nativeDefaults := runRuntimeInfoReporter(t, reporter, stubInfoProcessEnvironment(t.TempDir()))
	cases := []struct {
		name, path, mode string
	}{
		{name: execModeNative, path: reporter},
	}
	for _, profile := range []string{launcherFullProfile, launcherMinimalProfile} {
		for _, mode := range []string{execModeMemfd, execModeCache} {
			cases = append(cases, struct{ name, path, mode string }{
				name: profile + "/" + mode, path: fat[profile], mode: mode,
			})
		}
	}
	for _, tc := range cases {
		for _, tuning := range []struct{ name, key, value string }{
			{name: "AutotuneDisabled", key: "MICROFAT_AUTOTUNE", value: "0"},
			{name: "DryRun", key: "MICROFAT_DRY_RUN", value: "1"},
		} {
			t.Run(tc.name+"/"+tuning.name, func(t *testing.T) {
				t.Parallel()
				env := runtimeInfoEnvironment(t, tuning.key+"="+tuning.value)
				if tc.mode != "" {
					env = append(env, "MICROFAT_EXEC_MODE="+tc.mode)
				}
				snapshot := runRuntimeInfoReporter(t, tc.path, env)
				assertRuntimeInfoExplicitEnvironment(t, snapshot.Configured)
				assertRuntimeInfoObserved(t, snapshot.Observed, runtimeInfoMemory, runtimeInfoMaxProcs, runtimeInfoGCPercent)
				// With no explicit Go overrides, disabled tuning and dry-run must leave
				// actual runtime settings equal to a freshly started native Go process.
				unsetEnv := stubInfoProcessEnvironment(t.TempDir(), tuning.key+"="+tuning.value)
				if tc.mode != "" {
					unsetEnv = append(unsetEnv, "MICROFAT_EXEC_MODE="+tc.mode)
				}
				untuned := runRuntimeInfoReporter(t, tc.path, unsetEnv)
				assert.Equal(t, runtimeinfo.StatusMissing, untuned.Configured.GOMEMLIMIT.Status)
				assert.Equal(t, runtimeinfo.StatusMissing, untuned.Configured.GOMAXPROCS.Status)
				assert.Equal(t, runtimeinfo.StatusMissing, untuned.Configured.GOGC.Status)
				assert.Equal(t, nativeDefaults.Observed, untuned.Observed)
				if tuning.key == "MICROFAT_AUTOTUNE" {
					assertRuntimeInfoField(t, snapshot.Configured.Autotune, tuning.value)
				} else {
					assertRuntimeInfoField(t, snapshot.Configured.DryRun, tuning.value)
				}
				if tc.mode == "" {
					assert.Equal(t, runtimeinfo.StatusMissing, snapshot.Launcher.SelectedVariant.Status)
					assert.Equal(t, runtimeinfo.StatusMissing, snapshot.Launcher.HostArch.Status)
					assert.Equal(t, runtimeinfo.StatusMissing, snapshot.Launcher.ExecMode.Status)
					assert.Equal(t, runtimeinfo.StatusMissing, snapshot.Launcher.SelectedSHA256.Status)
					assert.Equal(t, runtimeinfo.StatusMissing, snapshot.Launcher.SelectedSizeBytes.Status)
					assert.Equal(t, runtimeinfo.StatusMissing, snapshot.Launcher.OriginalExecutable.Status)
					assert.Equal(t, runtimeinfo.StatusMissing, snapshot.Launcher.Cgroup.Version.Status)
					return
				}
				assertRuntimeInfoField(t, snapshot.Launcher.SelectedVariant, baseLevel)
				assertRuntimeInfoField(t, snapshot.Launcher.HostArch, currentHostArch)
				assertRuntimeInfoField(t, snapshot.Launcher.HostLevel, currentHostLevel)
				assertRuntimeInfoField(t, snapshot.Launcher.ExecMode, tc.mode)
				assertRuntimeInfoField(t, snapshot.Launcher.DispatchMode, tc.mode)
				assertRuntimeInfoField(t, snapshot.Launcher.SelectedSHA256, hex.EncodeToString(digest[:]))
				assertRuntimeInfoField(t, snapshot.Launcher.SelectedSizeBytes, int64(len(payload)))
				assertRuntimeInfoField(t, snapshot.Launcher.OriginalExecutable, tc.path)
			})
		}
	}
}

func TestRuntimeInfoConfiguredEnvironmentDiffersFromRunningRuntime(t *testing.T) {
	t.Parallel()
	reporter := filepath.Join(t.TempDir(), "runtimeinfo-reporter")
	require.NoError(t, compileBinary(runtimeInfoReporterPkg, reporter, []string{envStatic}))
	tests := []struct {
		name   string
		args   []string
		memory uint64
		procs  uint64
		gc     uint64
		config [3]string
	}{
		{name: "EnvironmentChangedAfterStartup", args: []string{
			"-set-env", "GOMEMLIMIT=768MiB", "-set-env", "GOMAXPROCS=7", "-set-env", "GOGC=25",
		}, memory: runtimeInfoMemory, procs: runtimeInfoMaxProcs, gc: runtimeInfoGCPercent,
			config: [3]string{"768MiB", "7", "25"}},
		{name: "RuntimeChangedWithoutEnvironment", args: []string{
			"-memory-limit", "134217728", "-maxprocs", "3", "-gc-percent", "-1",
		}, memory: runtimeInfoNewMemory, procs: runtimeInfoNewMaxProcs, gc: math.MaxUint64,
			config: [3]string{"384MiB", "2", "75"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			snapshot := runRuntimeInfoReporter(t, reporter, runtimeInfoEnvironment(t), tc.args...)
			assertRuntimeInfoField(t, snapshot.Configured.GOMEMLIMIT, tc.config[0])
			assertRuntimeInfoField(t, snapshot.Configured.GOMAXPROCS, tc.config[1])
			assertRuntimeInfoField(t, snapshot.Configured.GOGC, tc.config[2])
			assertRuntimeInfoObserved(t, snapshot.Observed, tc.memory, tc.procs, tc.gc)
		})
	}
}

func TestRuntimeInfoAutoModeReportsPolicyAndRealizedDispatch(t *testing.T) {
	t.Parallel()
	_, fat := runtimeInfoProducts(t)
	for _, profile := range []string{launcherFullProfile, launcherMinimalProfile} {
		t.Run(profile, func(t *testing.T) {
			t.Parallel()
			cacheDir := filepath.Join(t.TempDir(), "cache")
			unsetSnapshot := runRuntimeInfoReporter(t, fat[profile], stubInfoProcessEnvironment(cacheDir))
			assert.Equal(t, runtimeinfo.StatusMissing, unsetSnapshot.Launcher.ExecMode.Status)
			assert.Equal(t, runtimeinfo.StatusMissing, unsetSnapshot.Configured.ExecMode.Status)
			assertRuntimeInfoField(t, unsetSnapshot.Launcher.DispatchMode, execModeMemfd)

			autoEnv := stubInfoProcessEnvironment(cacheDir, "MICROFAT_EXEC_MODE=auto", "MICROFAT_DISPATCH_MODE=cache")
			autoSnapshot := runRuntimeInfoReporter(t, fat[profile], autoEnv)
			assertRuntimeInfoField(t, autoSnapshot.Launcher.ExecMode, stubInfoModeAuto)
			assertRuntimeInfoField(t, autoSnapshot.Configured.ExecMode, stubInfoModeAuto)
			assertRuntimeInfoField(t, autoSnapshot.Launcher.DispatchMode, execModeMemfd)

			// Populate cache explicitly, then confirm auto picks warm cache while keeping MICROFAT_EXEC_MODE=auto.
			_ = runRuntimeInfoReporter(t, fat[profile], stubInfoProcessEnvironment(cacheDir, envExecCache))
			warmAuto := runRuntimeInfoReporter(t, fat[profile], stubInfoProcessEnvironment(cacheDir, "MICROFAT_EXEC_MODE=auto"))
			assertRuntimeInfoField(t, warmAuto.Launcher.ExecMode, stubInfoModeAuto)
			assertRuntimeInfoField(t, warmAuto.Configured.ExecMode, stubInfoModeAuto)
			assertRuntimeInfoField(t, warmAuto.Launcher.DispatchMode, execModeCache)
		})
	}
}

type resolveExecutableResponse struct {
	Verified runtimeinfo.VerifiedExecutable `json:"verified"`
	Error    string                         `json:"error,omitempty"`
}

func runResolveExecutableReporter(t *testing.T, path string, env []string, args ...string) resolveExecutableResponse {
	t.Helper()
	const resolveTimeout = 10 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), resolveTimeout)
	defer cancel()
	var stdout, stderr bytes.Buffer
	err := runFixtureCommand(func() *exec.Cmd {
		cmd := exec.CommandContext(ctx, path, append([]string{"-resolve-executable"}, args...)...)
		cmd.Env = env
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		return cmd
	})
	require.NoError(t, ctx.Err(), "resolve-executable reporter blocked: %s", stderr.String())
	require.NoError(t, err, "resolve-executable reporter failed: %s", stderr.String())
	var resp resolveExecutableResponse
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &resp), "stdout=%s", stdout.String())
	return resp
}

func TestRuntimeInfoResolveVerifiedExecutable(t *testing.T) {
	t.Parallel()
	reporter, fat := runtimeInfoProducts(t)
	reporterPhys, err := filepath.EvalSymlinks(reporter)
	require.NoError(t, err)
	memfdEnv := "MICROFAT_EXEC_MODE=" + execModeMemfd

	for _, profile := range []string{launcherFullProfile, launcherMinimalProfile} {
		t.Run(profile, func(t *testing.T) {
			t.Parallel()
			fatPhys, evalErr := filepath.EvalSymlinks(fat[profile])
			require.NoError(t, evalErr)
			cacheDir := filepath.Join(t.TempDir(), "cache")

			memfdResp := runResolveExecutableReporter(t, fat[profile], stubInfoProcessEnvironment(cacheDir, memfdEnv))
			require.Empty(t, memfdResp.Error)
			assert.Equal(t, fatPhys, memfdResp.Verified.Path)
			assert.Equal(t, runtimeinfo.OriginMemfd, memfdResp.Verified.Origin)
			assert.NotEmpty(t, memfdResp.Verified.SelectedVariant)
			assert.Len(t, memfdResp.Verified.PayloadSHA256, 64)
			assert.Positive(t, memfdResp.Verified.PayloadSize)

			cacheResp := runResolveExecutableReporter(t, fat[profile], stubInfoProcessEnvironment(cacheDir, envExecCache))
			require.Empty(t, cacheResp.Error)
			assert.Equal(t, fatPhys, cacheResp.Verified.Path)
			assert.Equal(t, runtimeinfo.OriginCache, cacheResp.Verified.Origin)
			assert.Equal(t, memfdResp.Verified.PayloadSHA256, cacheResp.Verified.PayloadSHA256)
			assert.Equal(t, memfdResp.Verified.PayloadSize, cacheResp.Verified.PayloadSize)

			autoWarmResp := runResolveExecutableReporter(t, fat[profile], stubInfoProcessEnvironment(cacheDir, "MICROFAT_EXEC_MODE=auto"))
			require.Empty(t, autoWarmResp.Error)
			assert.Equal(t, fatPhys, autoWarmResp.Verified.Path)
			assert.Equal(t, runtimeinfo.OriginCache, autoWarmResp.Verified.Origin)
		})
	}

	t.Run("NativeIgnoresSpoofedEnvAndUnrelatedChild", func(t *testing.T) {
		t.Parallel()
		spoofedEnv := append(stubInfoProcessEnvironment(t.TempDir()),
			"MICROFAT_ORIGINAL_EXE="+fat[launcherFullProfile],
			"MICROFAT_DISPATCH_MODE=memfd",
			"MICROFAT_SELECTED_VARIANT=v1",
		)
		nativeResp := runResolveExecutableReporter(t, reporter, spoofedEnv)
		require.Empty(t, nativeResp.Error)
		assert.Equal(t, runtimeinfo.OriginNative, nativeResp.Verified.Origin)
		assert.Equal(t, reporterPhys, nativeResp.Verified.Path)

		const childTimeout = 10 * time.Second
		ctx, cancel := context.WithTimeout(context.Background(), childTimeout)
		defer cancel()
		var out bytes.Buffer
		var stderrBuf bytes.Buffer
		err := runFixtureCommand(func() *exec.Cmd {
			cmd := exec.CommandContext(ctx, fat[launcherFullProfile], "-spawn-child", reporter)
			cmd.Env = stubInfoProcessEnvironment(t.TempDir(), memfdEnv)
			cmd.Stdout, cmd.Stderr = &out, &stderrBuf
			return cmd
		})
		require.NoError(t, ctx.Err(), "spawn child timed out: %s", stderrBuf.String())
		require.NoError(t, err, "spawn child failed: %s", stderrBuf.String())
		var childResp resolveExecutableResponse
		require.NoError(t, json.Unmarshal(out.Bytes(), &childResp), "out=%s", out.String())
		require.Empty(t, childResp.Error)
		assert.Equal(t, runtimeinfo.OriginNative, childResp.Verified.Origin)
		assert.Equal(t, reporterPhys, childResp.Verified.Path)
	})

	t.Run("TamperedOuterExecutableFailsClosed", func(t *testing.T) {
		t.Parallel()
		other := filepath.Join(t.TempDir(), "other")
		require.NoError(t, os.WriteFile(other, []byte("not-a-container"), 0o600))
		resp := runResolveExecutableReporter(t, fat[launcherFullProfile],
			stubInfoProcessEnvironment(t.TempDir(), memfdEnv),
			"-set-env", "MICROFAT_ORIGINAL_EXE="+other,
		)
		require.NotEmpty(t, resp.Error)
		assert.Empty(t, resp.Verified.Path)
	})
}

func TestRuntimeInfoResolveVerifiedExecutableFormatV3(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	reporter := filepath.Join(dir, "runtimeinfo-reporter")
	require.NoError(t, compileBinary(runtimeInfoReporterPkg, reporter, []string{envStatic, envBaselineAMD64, runtimeInfoARM64Base}))
	minimalStub := filepath.Join(dir, "microfat-stub-minimal")
	require.NoError(t, buildStubForArch(currentHostArch, launcherMinimalProfile, minimalStub))

	baseLevel, _ := hostVariantLabels()
	memfdEnv := "MICROFAT_EXEC_MODE=" + execModeMemfd

	for profile, stub := range map[string]string{launcherFullProfile: stubPath, launcherMinimalProfile: minimalStub} {
		t.Run(profile, func(t *testing.T) {
			t.Parallel()
			fatPath := filepath.Join(dir, "runtimeinfo-v3-"+profile+".fat")
			require.NoError(t, packBinaryWithFormat(cliPath, stub, "runtimeinfo-v3", fatPath, 3, map[string]string{baseLevel: reporter}))
			_, idx := readTrailerAndIndex(t, fatPath)
			require.Equal(t, 3, idx.Version)

			fatPhys, evalErr := filepath.EvalSymlinks(fatPath)
			require.NoError(t, evalErr)
			cacheDir := filepath.Join(t.TempDir(), "cache")

			memfdResp := runResolveExecutableReporter(t, fatPath, stubInfoProcessEnvironment(cacheDir, memfdEnv))
			require.Empty(t, memfdResp.Error)
			assert.Equal(t, fatPhys, memfdResp.Verified.Path)
			assert.Equal(t, runtimeinfo.OriginMemfd, memfdResp.Verified.Origin)
			assert.NotEmpty(t, memfdResp.Verified.SelectedVariant)
			assert.Len(t, memfdResp.Verified.PayloadSHA256, 64)
			assert.Positive(t, memfdResp.Verified.PayloadSize)

			cacheResp := runResolveExecutableReporter(t, fatPath, stubInfoProcessEnvironment(cacheDir, envExecCache))
			require.Empty(t, cacheResp.Error)
			assert.Equal(t, fatPhys, cacheResp.Verified.Path)
			assert.Equal(t, runtimeinfo.OriginCache, cacheResp.Verified.Origin)
			assert.Equal(t, memfdResp.Verified.PayloadSHA256, cacheResp.Verified.PayloadSHA256)
			assert.Equal(t, memfdResp.Verified.PayloadSize, cacheResp.Verified.PayloadSize)

			autoWarmResp := runResolveExecutableReporter(t, fatPath, stubInfoProcessEnvironment(cacheDir, "MICROFAT_EXEC_MODE=auto"))
			require.Empty(t, autoWarmResp.Error)
			assert.Equal(t, fatPhys, autoWarmResp.Verified.Path)
			assert.Equal(t, runtimeinfo.OriginCache, autoWarmResp.Verified.Origin)
		})
	}
}

func TestRuntimeInfoCgroupHighAndMaxTelemetry(t *testing.T) {
	t.Parallel()
	reporter, fat := runtimeInfoProducts(t)

	const (
		mem512MiB = int64(512 * 1024 * 1024)
		mem256MiB = int64(256 * 1024 * 1024)
	)

	// 1. Subprocess runtimeinfo.Read() verification for all three memory.max / memory.high shapes (#683).
	t.Run("HighLessThanMax", func(t *testing.T) {
		t.Parallel()
		snap := runRuntimeInfoReporter(t, reporter, runtimeInfoEnvironment(t,
			"MICROFAT_CGROUP_VERSION=2",
			"MICROFAT_CGROUP_LIMIT_BYTES=536870912",
			"MICROFAT_CGROUP_HIGH_BYTES=268435456",
			"MICROFAT_CGROUP_EFFECTIVE_LIMIT_BYTES=268435456",
		))
		assertRuntimeInfoField(t, snap.Launcher.Cgroup.MemoryLimitBytes, mem512MiB)
		assertRuntimeInfoField(t, snap.Launcher.Cgroup.MemoryHighBytes, mem256MiB)
		assertRuntimeInfoField(t, snap.Launcher.Cgroup.EffectiveMemoryLimitBytes, mem256MiB)
	})

	t.Run("HighOnlyWhenMaxUnlimited", func(t *testing.T) {
		t.Parallel()
		snap := runRuntimeInfoReporter(t, reporter, runtimeInfoEnvironment(t,
			"MICROFAT_CGROUP_VERSION=2",
			"MICROFAT_CGROUP_HIGH_BYTES=268435456",
			"MICROFAT_CGROUP_EFFECTIVE_LIMIT_BYTES=268435456",
		))
		assert.Equal(t, runtimeinfo.StatusMissing, snap.Launcher.Cgroup.MemoryLimitBytes.Status)
		assertRuntimeInfoField(t, snap.Launcher.Cgroup.MemoryHighBytes, mem256MiB)
		assertRuntimeInfoField(t, snap.Launcher.Cgroup.EffectiveMemoryLimitBytes, mem256MiB)
	})

	t.Run("MaxOnlyWhenHighUnlimited", func(t *testing.T) {
		t.Parallel()
		snap := runRuntimeInfoReporter(t, reporter, runtimeInfoEnvironment(t,
			"MICROFAT_CGROUP_VERSION=2",
			"MICROFAT_CGROUP_LIMIT_BYTES=536870912",
			"MICROFAT_CGROUP_EFFECTIVE_LIMIT_BYTES=536870912",
		))
		assertRuntimeInfoField(t, snap.Launcher.Cgroup.MemoryLimitBytes, mem512MiB)
		assert.Equal(t, runtimeinfo.StatusMissing, snap.Launcher.Cgroup.MemoryHighBytes.Status)
		assertRuntimeInfoField(t, snap.Launcher.Cgroup.EffectiveMemoryLimitBytes, mem512MiB)
	})

	// 2. Both minimal and full Rust launchers scrub spoofed ambient MICROFAT_CGROUP_HIGH_BYTES.
	for _, profile := range []string{launcherFullProfile, launcherMinimalProfile} {
		t.Run("ScrubsSpoofedHighBytes/"+profile, func(t *testing.T) {
			t.Parallel()
			cacheDir := filepath.Join(t.TempDir(), "cache")
			env := stubInfoProcessEnvironment(cacheDir, "MICROFAT_CGROUP_HIGH_BYTES=99999")
			snap := runRuntimeInfoReporter(t, fat[profile], env)
			if snap.Launcher.Cgroup.MemoryHighBytes.Status == runtimeinfo.StatusPresent {
				assert.NotEqual(t, int64(99999), snap.Launcher.Cgroup.MemoryHighBytes.Value)
			}
		})
	}
}

func runReporterRaw(t *testing.T, path string, env []string, args ...string) (string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), runtimeInfoTimeout)
	defer cancel()
	var stdout, stderr bytes.Buffer
	err := runFixtureCommand(func() *exec.Cmd {
		cmd := exec.CommandContext(ctx, path, args...)
		cmd.Env = env
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		return cmd
	})
	require.NoError(t, ctx.Err(), "reporter blocked: %s", stderr.String())
	require.NoError(t, err, "reporter failed: %s", stderr.String())
	return stdout.String(), stderr.String()
}

func runDumpEnvReporter(t *testing.T, path string, env []string, args ...string) ([]string, map[string]string, string) {
	t.Helper()
	stdout, stderr := runReporterRaw(t, path, env, args...)
	var entries []string
	require.NoError(t, json.Unmarshal([]byte(stdout), &entries), "env dump output: %s", stdout)
	parsed := make(map[string]string, len(entries))
	for _, entry := range entries {
		key, val, ok := strings.Cut(entry, "=")
		if !ok || key == "" {
			continue
		}
		if _, exists := parsed[key]; !exists {
			parsed[key] = val
		}
	}
	return entries, parsed, stderr
}

func parseRustInternalEnvKeys(t *testing.T, policyPath string) []string {
	t.Helper()
	raw, err := os.ReadFile(policyPath)
	require.NoError(t, err, "reading %s", policyPath)
	src := string(raw)
	const fnSig = "pub fn is_microfat_internal_env("
	idx := strings.Index(src, fnSig)
	require.NotEqual(t, -1, idx, "missing %s in %s", fnSig, policyPath)
	bodyStart := strings.Index(src[idx:], "{")
	require.NotEqual(t, -1, bodyStart, "missing opening brace for is_microfat_internal_env")
	bodyStart += idx

	depth := 0
	bodyEnd := -1
	for i := bodyStart; i < len(src); i++ {
		switch src[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				bodyEnd = i
			}
		}
		if bodyEnd != -1 {
			break
		}
	}
	require.NotEqual(t, -1, bodyEnd, "unterminated is_microfat_internal_env body")
	body := src[bodyStart : bodyEnd+1]

	re := regexp.MustCompile(`b"(MICROFAT_[A-Z0-9_]+)"`)
	matches := re.FindAllStringSubmatch(body, -1)
	seen := make(map[string]struct{}, len(matches))
	keys := make([]string, 0, len(matches))
	for _, m := range matches {
		key := m[1]
		if _, dup := seen[key]; dup {
			t.Fatalf("duplicate key %q in Rust is_microfat_internal_env", key)
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func parseFormatEnvConstants(t *testing.T, formatPath string) []string {
	t.Helper()
	raw, err := os.ReadFile(formatPath)
	require.NoError(t, err, "reading %s", formatPath)
	re := regexp.MustCompile(`Env[A-Za-z0-9_]+\s*=\s*"(MICROFAT_[A-Z0-9_]+)"`)
	matches := re.FindAllStringSubmatch(string(raw), -1)
	seen := make(map[string]struct{}, len(matches))
	keys := make([]string, 0, len(matches))
	for _, m := range matches {
		key := m[1]
		if _, dup := seen[key]; !dup {
			seen[key] = struct{}{}
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	return keys
}

func assertLauncherTelemetryMissing(t *testing.T, launcher runtimeinfo.LauncherHints) {
	t.Helper()
	assert.Equal(t, runtimeinfo.StatusMissing, launcher.SelectedVariant.Status)
	assert.Equal(t, runtimeinfo.StatusMissing, launcher.HostArch.Status)
	assert.Equal(t, runtimeinfo.StatusMissing, launcher.HostLevel.Status)
	assert.Equal(t, runtimeinfo.StatusMissing, launcher.DispatchMode.Status)
	assert.Equal(t, runtimeinfo.StatusMissing, launcher.SelectedSHA256.Status)
	assert.Equal(t, runtimeinfo.StatusMissing, launcher.SelectedSizeBytes.Status)
	assert.Equal(t, runtimeinfo.StatusMissing, launcher.OriginalExecutable.Status)
	assert.Equal(t, runtimeinfo.StatusMissing, launcher.PolicyApplied.Status)
	assert.Equal(t, runtimeinfo.StatusMissing, launcher.OverrideReason.Status)
	assert.Equal(t, runtimeinfo.StatusMissing, launcher.Cgroup.Version.Status)
	assert.Equal(t, runtimeinfo.StatusMissing, launcher.Cgroup.MemoryLimitBytes.Status)
	assert.Equal(t, runtimeinfo.StatusMissing, launcher.Cgroup.MemoryHighBytes.Status)
	assert.Equal(t, runtimeinfo.StatusMissing, launcher.Cgroup.EffectiveMemoryLimitBytes.Status)
	assert.Equal(t, runtimeinfo.StatusMissing, launcher.Cgroup.CPUQuota.Status)
	assert.Equal(t, runtimeinfo.StatusMissing, launcher.Cgroup.RecommendedGOMEMLIMIT.Status)
	assert.Equal(t, runtimeinfo.StatusMissing, launcher.Cgroup.RecommendedGOMAXPROCS.Status)
	assert.Equal(t, runtimeinfo.StatusMissing, launcher.Cgroup.RecommendedGOGC.Status)
	assert.Equal(t, runtimeinfo.StatusMissing, launcher.Cgroup.GCProfile.Status)
	assert.Equal(t, runtimeinfo.StatusMissing, launcher.Cgroup.GOGCSkippedReason.Status)
}

func TestRuntimeInfoCrossLanguageEnvParity(t *testing.T) {
	t.Parallel()
	rustKeys := parseRustInternalEnvKeys(t, filepath.Join("..", "..", "rust", "crates", "microfat-stub-core", "src", "policy.rs"))
	require.Len(t, rustKeys, runtimeInfoTelemetryKeys)

	formatKeys := parseFormatEnvConstants(t, filepath.Join("..", "..", "internal", "format", "format.go"))
	require.NotEmpty(t, formatKeys)

	extraPreserved := []string{
		"MICROFAT_PPROF_CPU",
		"MICROFAT_BENCH_FORTIO",
		"MICROFAT_USER_CUSTOM",
		"PATH",
		runtimeInfoEnvGOMEMLIMIT,
		runtimeInfoEnvGOMAXPROCS,
		runtimeInfoEnvGOGC,
	}

	seen := make(map[string]struct{}, len(rustKeys)+len(formatKeys)+len(extraPreserved))
	var inputEnv []string
	addKey := func(key string) {
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		inputEnv = append(inputEnv, key+"=parity-value")
	}
	for _, k := range rustKeys {
		addKey(k)
	}
	for _, k := range formatKeys {
		addKey(k)
	}
	for _, k := range extraPreserved {
		addKey(k)
	}

	cleaned := runtimeinfo.CleanChildEnv(inputEnv)
	keptSet := make(map[string]struct{}, len(cleaned))
	for _, entry := range cleaned {
		key, _, ok := strings.Cut(entry, "=")
		require.True(t, ok)
		keptSet[key] = struct{}{}
	}

	var strippedKeys []string
	for key := range seen {
		if _, kept := keptSet[key]; !kept {
			strippedKeys = append(strippedKeys, key)
		}
	}
	slices.Sort(strippedKeys)
	require.Equal(t, rustKeys, strippedKeys, "runtimeinfo.CleanChildEnv must match Rust is_microfat_internal_env 1-for-1")

	for _, mustKeep := range []string{
		"MICROFAT_EXEC_MODE",
		"MICROFAT_EXPORT_META",
		"MICROFAT_AUTOTUNE",
		"MICROFAT_CACHE_DIR",
		"MICROFAT_USER_CUSTOM",
		runtimeInfoEnvGOMEMLIMIT,
		runtimeInfoEnvGOMAXPROCS,
		runtimeInfoEnvGOGC,
	} {
		_, ok := keptSet[mustKeep]
		assert.True(t, ok, "expected %s to be preserved by CleanChildEnv", mustKeep)
	}
}

func TestRuntimeInfoCleanChildEnvAndExportMeta(t *testing.T) {
	t.Parallel()
	reporter, fat := runtimeInfoProducts(t)
	rustTelemetryKeys := parseRustInternalEnvKeys(
		t, filepath.Join("..", "..", "rust", "crates", "microfat-stub-core", "src", "policy.rs"),
	)
	require.Len(t, rustTelemetryKeys, runtimeInfoTelemetryKeys)

	const (
		recMemLimit = "173895680B"
		opMemLimit  = "512MiB"
		recMaxProcs = "2"
		gcProfile   = "latency_critical"
		gcVal       = "75"
		customVal   = "keep-me"
		exportMeta1 = "1"
	)

	for _, profile := range []string{launcherFullProfile, launcherMinimalProfile} {
		for _, mode := range []string{execModeMemfd, execModeCache} {
			prefix := profile + "/" + mode

			t.Run(prefix+"/CleanChildEnvDefault", func(t *testing.T) {
				t.Parallel()
				cacheDir := filepath.Join(t.TempDir(), "cache")
				env := stubInfoProcessEnvironment(cacheDir,
					"MICROFAT_EXEC_MODE="+mode,
					"MICROFAT_EXPORT_META="+exportMeta1,
					"MICROFAT_GC_PROFILE="+gcProfile,
					"MICROFAT_POLICY=safe_avx512",
					"MICROFAT_USER_CUSTOM="+customVal,
				)

				// Confirm baseline parent sees stub-emitted cgroup telemetry when cgroup is active.
				parentSnap := runRuntimeInfoReporter(t, fat[profile], env)
				hasCgroupGOGC := parentSnap.Launcher.Cgroup.RecommendedGOGC.Status == runtimeinfo.StatusPresent

				_, childEnv, _ := runDumpEnvReporter(t, fat[profile], env,
					"-set-env", "MICROFAT_CGROUP_GOMEMLIMIT="+recMemLimit,
					"-set-env", "GOMEMLIMIT="+recMemLimit,
					"-set-env", "MICROFAT_CGROUP_GOMAXPROCS="+recMaxProcs,
					"-set-env", "GOMAXPROCS="+recMaxProcs,
					"-clean-child-env",
					"-spawn-child", reporter,
					"--", "-dump-env",
				)
				for _, k := range rustTelemetryKeys {
					_, exists := childEnv[k]
					assert.False(t, exists, "CleanChildEnv leaked %s into child env", k)
				}
				assert.Equal(t, mode, childEnv["MICROFAT_EXEC_MODE"])
				assert.Equal(t, exportMeta1, childEnv["MICROFAT_EXPORT_META"])
				assert.Equal(t, gcProfile, childEnv["MICROFAT_GC_PROFILE"])
				assert.Equal(t, customVal, childEnv["MICROFAT_USER_CUSTOM"])
				assert.Equal(t, recMemLimit, childEnv[runtimeInfoEnvGOMEMLIMIT])
				assert.Equal(t, recMaxProcs, childEnv[runtimeInfoEnvGOMAXPROCS])
				if hasCgroupGOGC {
					assert.Equal(t, gcVal, childEnv[runtimeInfoEnvGOGC])
				}

				snapOut, _ := runReporterRaw(t, fat[profile], env,
					"-clean-child-env", "-spawn-child", reporter, "--", "-snapshot",
				)
				var childSnap runtimeinfo.Snapshot
				require.NoError(t, json.Unmarshal([]byte(snapOut), &childSnap))
				assertLauncherTelemetryMissing(t, childSnap.Launcher)
				assertRuntimeInfoField(t, childSnap.Launcher.ExecMode, mode)
				assertRuntimeInfoField(t, childSnap.Configured.ExecMode, mode)
			})

			t.Run(prefix+"/StripAutoTunedGoEnv", func(t *testing.T) {
				t.Parallel()
				cacheDir := filepath.Join(t.TempDir(), "cache")
				env := stubInfoProcessEnvironment(cacheDir,
					"MICROFAT_EXEC_MODE="+mode,
					"MICROFAT_EXPORT_META="+exportMeta1,
					"MICROFAT_GC_PROFILE="+gcProfile,
					"MICROFAT_USER_CUSTOM="+customVal,
				)

				// Case A: launcher-matched GOMEMLIMIT, GOMAXPROCS, and stub-emitted GOGC are all stripped.
				_, matchedEnv, _ := runDumpEnvReporter(t, fat[profile], env,
					"-set-env", "MICROFAT_CGROUP_GOMEMLIMIT="+recMemLimit,
					"-set-env", "GOMEMLIMIT="+recMemLimit,
					"-set-env", "MICROFAT_CGROUP_GOMAXPROCS="+recMaxProcs,
					"-set-env", "GOMAXPROCS="+recMaxProcs,
					"-clean-child-env",
					"-strip-autotuned-go-env",
					"-spawn-child", reporter,
					"--", "-dump-env",
				)
				for _, k := range rustTelemetryKeys {
					_, exists := matchedEnv[k]
					assert.False(t, exists, "StripAutoTunedGoEnv leaked %s", k)
				}
				assert.NotContains(t, matchedEnv, runtimeInfoEnvGOMEMLIMIT)
				assert.NotContains(t, matchedEnv, runtimeInfoEnvGOMAXPROCS)
				assert.NotContains(t, matchedEnv, runtimeInfoEnvGOGC)
				assert.Equal(t, mode, matchedEnv["MICROFAT_EXEC_MODE"])
				assert.Equal(t, exportMeta1, matchedEnv["MICROFAT_EXPORT_META"])
				assert.Equal(t, customVal, matchedEnv["MICROFAT_USER_CUSTOM"])

				// Case B: explicit operator GOMEMLIMIT override survives while matched GOMAXPROCS/GOGC are stripped.
				overrideEnv := append(slices.Clone(env), "GOMEMLIMIT="+opMemLimit)
				_, preservedEnv, _ := runDumpEnvReporter(t, fat[profile], overrideEnv,
					"-set-env", "MICROFAT_CGROUP_GOMEMLIMIT="+recMemLimit,
					"-set-env", "MICROFAT_CGROUP_GOMAXPROCS="+recMaxProcs,
					"-set-env", "GOMAXPROCS="+recMaxProcs,
					"-clean-child-env",
					"-strip-autotuned-go-env",
					"-spawn-child", reporter,
					"--", "-dump-env",
				)
				for _, k := range rustTelemetryKeys {
					_, exists := preservedEnv[k]
					assert.False(t, exists, "StripAutoTunedGoEnv leaked %s", k)
				}
				assert.Equal(t, opMemLimit, preservedEnv[runtimeInfoEnvGOMEMLIMIT])
				assert.NotContains(t, preservedEnv, runtimeInfoEnvGOMAXPROCS)
				assert.NotContains(t, preservedEnv, runtimeInfoEnvGOGC)
				assert.Equal(t, mode, preservedEnv["MICROFAT_EXEC_MODE"])
				assert.Equal(t, exportMeta1, preservedEnv["MICROFAT_EXPORT_META"])
			})

			t.Run(prefix+"/ExportMetaDisabled", func(t *testing.T) {
				t.Parallel()
				cacheDir := filepath.Join(t.TempDir(), "cache")
				env := stubInfoProcessEnvironment(cacheDir,
					"MICROFAT_EXEC_MODE="+mode,
					"MICROFAT_EXPORT_META=0",
					"MICROFAT_GC_PROFILE="+gcProfile,
				)
				snap := runRuntimeInfoReporter(t, fat[profile], env)
				assertLauncherTelemetryMissing(t, snap.Launcher)
				assertRuntimeInfoField(t, snap.Launcher.ExecMode, mode)
				assertRuntimeInfoField(t, snap.Configured.ExecMode, mode)
				assertRuntimeInfoField(t, snap.Configured.ExportMeta, "0")

				resp := runResolveExecutableReporter(t, fat[profile], env)
				require.NotEmpty(t, resp.Error)
				assert.Contains(t, resp.Error, runtimeinfo.ErrInvalidExecutableHint.Error())
				assert.Empty(t, resp.Verified.Path)
			})
		}
	}
}

func clearELF64SectionHeaders(t *testing.T, src, dst string) {
	t.Helper()
	const (
		elf64HeaderBytes    = 64
		elf64ShoffOffset    = 40
		elf64ShnumOffset    = 60
		elf64ShstrndxOffset = 62
	)
	raw, err := os.ReadFile(src)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(raw), elf64HeaderBytes)
	binary.LittleEndian.PutUint64(raw[elf64ShoffOffset:elf64ShoffOffset+8], 0)
	binary.LittleEndian.PutUint16(raw[elf64ShnumOffset:elf64ShnumOffset+2], 0)
	binary.LittleEndian.PutUint16(raw[elf64ShstrndxOffset:elf64ShstrndxOffset+2], 0)
	require.NoError(t, os.WriteFile(dst, raw, defaultFilePerm))
}

func TestRuntimeInfoResolveVerifiedExecutableFormatV3FsVerity(t *testing.T) {
	t.Parallel()
	const (
		sha256HexLength = 64
		envExportMeta   = "MICROFAT_EXPORT_META"
		exportMetaOn    = "1"
	)

	dir := t.TempDir()
	reporter := filepath.Join(dir, "runtimeinfo-reporter")
	require.NoError(t, compileBinary(
		runtimeInfoReporterPkg, reporter, []string{envStatic, envBaselineAMD64, runtimeInfoARM64Base},
	))
	reporterUnfiltered := filepath.Join(dir, "runtimeinfo-reporter-nosec")
	clearELF64SectionHeaders(t, reporter, reporterUnfiltered)

	minimalStub := filepath.Join(dir, "microfat-stub-minimal")
	require.NoError(t, buildStubForArch(currentHostArch, launcherMinimalProfile, minimalStub))

	baseLevel, _ := hostVariantLabels()
	memfdEnv := "MICROFAT_EXEC_MODE=" + execModeMemfd

	cases := []struct {
		name         string
		profile      string
		stub         string
		inputBin     string
		wantFiltered bool
		wantFlags    byte
	}{
		{
			name:         launcherFullProfile + "/Unfiltered0x02",
			profile:      launcherFullProfile,
			stub:         stubPath,
			inputBin:     reporterUnfiltered,
			wantFiltered: false,
			wantFlags:    format.V3VariantFlagHasFsVerity,
		},
		{
			name:         launcherMinimalProfile + "/Unfiltered0x02",
			profile:      launcherMinimalProfile,
			stub:         minimalStub,
			inputBin:     reporterUnfiltered,
			wantFiltered: false,
			wantFlags:    format.V3VariantFlagHasFsVerity,
		},
		{
			name:         launcherFullProfile + "/Filtered0x03",
			profile:      launcherFullProfile,
			stub:         stubPath,
			inputBin:     reporter,
			wantFiltered: true,
			wantFlags:    format.V3VariantFlagFiltered | format.V3VariantFlagHasFsVerity,
		},
		{
			name:         launcherMinimalProfile + "/Filtered0x03",
			profile:      launcherMinimalProfile,
			stub:         minimalStub,
			inputBin:     reporter,
			wantFiltered: true,
			wantFlags:    format.V3VariantFlagFiltered | format.V3VariantFlagHasFsVerity,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fatDir := t.TempDir()
			fatName := "runtimeinfo-v3-fsverity-" + strings.ReplaceAll(tc.name, "/", "-") + ".fat"
			fatPath := packFsVerityBinary(
				t, tc.stub, fatDir, fatName, format.FormatVersion3,
				[]string{fsVerityFlag}, map[string]string{baseLevel: tc.inputBin},
			)
			v3Idx := readV3TrailerAndIndex(t, fatPath)
			require.Equal(t, format.FormatVersion3, v3Idx.Version)
			require.Len(t, v3Idx.Variants, 1)
			assert.True(t, v3Idx.Variants[0].HasFsVerity)
			assert.Equal(t, tc.wantFiltered, v3Idx.Variants[0].Filtered)
			var gotFlags byte
			if v3Idx.Variants[0].Filtered {
				gotFlags |= format.V3VariantFlagFiltered
			}
			if v3Idx.Variants[0].HasFsVerity {
				gotFlags |= format.V3VariantFlagHasFsVerity
			}
			assert.Equal(t, tc.wantFlags, gotFlags)

			fatPhys, evalErr := filepath.EvalSymlinks(fatPath)
			require.NoError(t, evalErr)
			cacheDir := filepath.Join(t.TempDir(), "cache")

			memfdResp := runResolveExecutableReporter(t, fatPath, stubInfoProcessEnvironment(cacheDir, memfdEnv))
			require.Empty(t, memfdResp.Error)
			assert.Equal(t, fatPhys, memfdResp.Verified.Path)
			assert.Equal(t, runtimeinfo.OriginMemfd, memfdResp.Verified.Origin)
			assert.Equal(t, baseLevel, memfdResp.Verified.SelectedVariant)
			assert.Len(t, memfdResp.Verified.PayloadSHA256, sha256HexLength)
			assert.Positive(t, memfdResp.Verified.PayloadSize)

			cacheResp := runResolveExecutableReporter(t, fatPath, stubInfoProcessEnvironment(cacheDir, envExecCache))
			require.Empty(t, cacheResp.Error)
			assert.Equal(t, fatPhys, cacheResp.Verified.Path)
			assert.Equal(t, runtimeinfo.OriginCache, cacheResp.Verified.Origin)
			assert.Equal(t, memfdResp.Verified.PayloadSHA256, cacheResp.Verified.PayloadSHA256)
			assert.Equal(t, memfdResp.Verified.PayloadSize, cacheResp.Verified.PayloadSize)

			autoWarmResp := runResolveExecutableReporter(
				t, fatPath, stubInfoProcessEnvironment(cacheDir, "MICROFAT_EXEC_MODE="+stubInfoModeAuto),
			)
			require.Empty(t, autoWarmResp.Error)
			assert.Equal(t, fatPhys, autoWarmResp.Verified.Path)
			assert.Equal(t, runtimeinfo.OriginCache, autoWarmResp.Verified.Origin)

			snapWithExport := runRuntimeInfoReporter(
				t, fatPath, stubInfoProcessEnvironment(cacheDir, memfdEnv, envExportMeta+"="+exportMetaOn),
			)
			assertRuntimeInfoField(t, snapWithExport.Configured.ExportMeta, exportMetaOn)
			assert.Equal(t, exportMetaOn, snapWithExport.Configured.ExportMeta.Raw)
			assert.Equal(t, envExportMeta, snapWithExport.Configured.ExportMeta.Source)

			snapUnset := runRuntimeInfoReporter(t, fatPath, stubInfoProcessEnvironment(cacheDir, memfdEnv))
			assert.Equal(t, runtimeinfo.StatusMissing, snapUnset.Configured.ExportMeta.Status)
			assert.Empty(t, snapUnset.Configured.ExportMeta.Value)
			assert.Empty(t, snapUnset.Configured.ExportMeta.Raw)
			assert.Equal(t, envExportMeta, snapUnset.Configured.ExportMeta.Source)
		})
	}
}

func TestRuntimeInfoConfiguredExportMeta(t *testing.T) {
	t.Parallel()
	const envExportMeta = "MICROFAT_EXPORT_META"
	reporter, fat := runtimeInfoProducts(t)

	for _, tc := range []struct {
		name       string
		value      string
		set        bool
		wantStatus runtimeinfo.Status
	}{
		{name: "Unset", set: false, wantStatus: runtimeinfo.StatusMissing},
		{name: "Enabled", value: "1", set: true, wantStatus: runtimeinfo.StatusPresent},
		{name: "Disabled", value: "0", set: true, wantStatus: runtimeinfo.StatusPresent},
		{name: "Empty", value: "", set: true, wantStatus: runtimeinfo.StatusPresent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, target := range []struct {
				name string
				path string
				mode string
			}{
				{name: execModeNative, path: reporter},
				{name: launcherFullProfile + "/" + execModeMemfd, path: fat[launcherFullProfile], mode: execModeMemfd},
				{name: launcherMinimalProfile + "/" + execModeCache, path: fat[launcherMinimalProfile], mode: execModeCache},
			} {
				t.Run(target.name, func(t *testing.T) {
					t.Parallel()
					var extra []string
					if target.mode != "" {
						extra = append(extra, "MICROFAT_EXEC_MODE="+target.mode)
					}
					if tc.set {
						extra = append(extra, envExportMeta+"="+tc.value)
					}
					snap := runRuntimeInfoReporter(t, target.path, stubInfoProcessEnvironment(t.TempDir(), extra...))
					assert.Equal(t, tc.wantStatus, snap.Configured.ExportMeta.Status)
					assert.Equal(t, tc.value, snap.Configured.ExportMeta.Value)
					assert.Equal(t, tc.value, snap.Configured.ExportMeta.Raw)
					assert.Equal(t, envExportMeta, snap.Configured.ExportMeta.Source)
				})
			}
		})
	}
}
