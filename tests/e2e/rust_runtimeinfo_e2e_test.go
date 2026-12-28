//go:build linux

package e2e_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	rustRTInfoProbeCrate    = "rust_rtinfo_probe"
	rustRTInfoStatusInvalid = "invalid"
	rustRTInfoStatusMissing = "missing"
	rustRTInfoNonUTF8Suffix = "-\xff\xfe"
)

type rustRTInfoReport struct {
	DispatchMode       string `json:"dispatch_mode"`
	DispatchStatus     string `json:"dispatch_status"`
	ExecModeStatus     string `json:"exec_mode_status"`
	SelectedVariant    string `json:"selected_variant"`
	SelectedSHA256     string `json:"selected_sha256"`
	SelectedSHAStatus  string `json:"selected_sha256_status"`
	SelectedSizeBytes  int64  `json:"selected_size_bytes"`
	SelectedSizeStatus string `json:"selected_size_status"`
	OriginalExe        string `json:"original_executable"`
	OriginalStatus     string `json:"original_status"`
	CgroupCPUsStatus   string `json:"cgroup_cpus_status"`
	CgroupGOGCStatus   string `json:"cgroup_gogc_status"`
	GoMemLimitStatus   string `json:"gomemlimit_status"`
	ResolvedOK         bool   `json:"resolved_ok"`
	ResolvedOrigin     string `json:"resolved_origin"`
	ResolvedPath       string `json:"resolved_path"`
	ResolvedPathHex    string `json:"resolved_path_hex"`
	ResolvedErr        string `json:"resolved_error"`
	ResolvedErrKind    string `json:"resolved_error_kind"`
	HasGoMemLimit      bool   `json:"has_gomemlimit"`
	HasGoMaxProcs      bool   `json:"has_gomaxprocs"`
	HasGoGC            bool   `json:"has_gogc"`
	CleanedHasInternal bool   `json:"cleaned_has_internal"`
	CleanedHasExecMode bool   `json:"cleaned_has_exec_mode"`
	CleanedHasGoMatch  bool   `json:"cleaned_has_go_match"`
	CleanedHasGoCustom bool   `json:"cleaned_has_go_custom"`
}

func writeOfflineRustRTInfoProbe(t *testing.T, dir, rtinfoPath, toolchain string) {
	t.Helper()
	srcDir := filepath.Join(dir, "src")
	require.NoError(t, os.MkdirAll(srcDir, defaultFilePerm))

	cargoToml := fmt.Sprintf(`[package]
name = %q
version = "0.1.0"
edition = "2021"

[dependencies]
microfat-runtimeinfo = { path = %q }
`, rustRTInfoProbeCrate, rtinfoPath)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte(cargoToml), privateFilePerm))

	mainRS := `use microfat_runtimeinfo::{
    clean_child_env_entries, is_internal_telemetry_key, read, resolve_verified_executable,
    CleanChildEnvOptions, ExecutableError,
};

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(unix)]
fn path_hex(path: &std::path::Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    hex_encode(path.as_os_str().as_bytes())
}

#[cfg(not(unix))]
fn path_hex(path: &std::path::Path) -> String {
    hex_encode(path.to_string_lossy().as_bytes())
}

fn main() {
    let snap = read();
    let (ok, origin, path, path_hex_str, err_msg, err_kind) = match resolve_verified_executable() {
        Ok(v) => (
            true,
            v.origin.as_str().to_string(),
            v.path.to_string_lossy().into_owned(),
            path_hex(&v.path),
            String::new(),
            String::new(),
        ),
        Err(e) => {
            let kind = match &e {
                ExecutableError::InvalidExecutableHint(_) => "invalid_hint",
                ExecutableError::PayloadMismatch(_) => "payload_mismatch",
                ExecutableError::InvalidContainer(_) => "invalid_container",
                ExecutableError::Io(_) => "io",
            };
            (false, String::new(), String::new(), String::new(), e.to_string(), kind.to_string())
        }
    };

    let entries = vec![
        "MICROFAT_ORIGINAL_EXE=/opt/fake".to_string(),
        "MICROFAT_DISPATCH_MODE=memfd".to_string(),
        "MICROFAT_CGROUP_GOMEMLIMIT=100B".to_string(),
        "MICROFAT_CGROUP_GOMAXPROCS=2".to_string(),
        "MICROFAT_CGROUP_GOGC=75".to_string(),
        "MICROFAT_EXEC_MODE=auto".to_string(),
        "GOMEMLIMIT=100B".to_string(),
        "GOMAXPROCS=4".to_string(),
        "GOGC=75".to_string(),
    ];
    let cleaned = clean_child_env_entries(
        &entries,
        CleanChildEnvOptions {
            strip_auto_tuned_go_env: true,
        },
    );
    let cleaned_has_internal = cleaned
        .iter()
        .filter_map(|e| e.split_once('=').map(|(k, _)| k))
        .any(is_internal_telemetry_key);
    let cleaned_has_exec_mode = cleaned.iter().any(|e| e == "MICROFAT_EXEC_MODE=auto");
    let cleaned_has_go_match = cleaned.iter().any(|e| e == "GOMEMLIMIT=100B" || e == "GOGC=75");
    let cleaned_has_go_custom = cleaned.iter().any(|e| e == "GOMAXPROCS=4");

    println!(
        "{{\"dispatch_mode\":\"{}\",\"dispatch_status\":\"{}\",\"exec_mode_status\":\"{}\",\
\"selected_variant\":\"{}\",\"selected_sha256\":\"{}\",\"selected_sha256_status\":\"{}\",\
\"selected_size_bytes\":{},\"selected_size_status\":\"{}\",\"original_executable\":\"{}\",\
\"original_status\":\"{}\",\"cgroup_cpus_status\":\"{}\",\"cgroup_gogc_status\":\"{}\",\
\"gomemlimit_status\":\"{}\",\"resolved_ok\":{},\"resolved_origin\":\"{}\",\"resolved_path\":\"{}\",\
\"resolved_path_hex\":\"{}\",\"resolved_error\":\"{}\",\"resolved_error_kind\":\"{}\",\
\"has_gomemlimit\":{},\"has_gomaxprocs\":{},\"has_gogc\":{},\"cleaned_has_internal\":{},\
\"cleaned_has_exec_mode\":{},\"cleaned_has_go_match\":{},\"cleaned_has_go_custom\":{}}}",
        json_escape(snap.launcher.dispatch_mode.value.as_deref().unwrap_or("")),
        snap.launcher.dispatch_mode.status.as_str(),
        snap.launcher.exec_mode.status.as_str(),
        json_escape(snap.launcher.selected_variant.value.as_deref().unwrap_or("")),
        json_escape(snap.launcher.selected_sha256.value.as_deref().unwrap_or("")),
        snap.launcher.selected_sha256.status.as_str(),
        snap.launcher.selected_size_bytes.value.unwrap_or(0),
        snap.launcher.selected_size_bytes.status.as_str(),
        json_escape(snap.launcher.original_executable.value.as_deref().unwrap_or("")),
        snap.launcher.original_executable.status.as_str(),
        snap.launcher.cgroup.cpu_quota.status.as_str(),
        snap.launcher.cgroup.recommended_gogc.status.as_str(),
        snap.configured.gomemlimit.status.as_str(),
        ok,
        json_escape(&origin),
        json_escape(&path),
        json_escape(&path_hex_str),
        json_escape(&err_msg),
        json_escape(&err_kind),
        snap.configured.gomemlimit.is_present(),
        snap.configured.gomaxprocs.is_present(),
        snap.configured.gogc.is_present(),
        cleaned_has_internal,
        cleaned_has_exec_mode,
        cleaned_has_go_match,
        cleaned_has_go_custom,
    );
}
`
	require.NoError(t, os.WriteFile(filepath.Join(srcDir, "main.rs"), []byte(mainRS), privateFilePerm))

	cmd := exec.Command("cargo", "generate-lockfile", rustFlagOff)
	cmd.Dir = dir
	if toolchain != "" {
		cmd.Env = setRustTestEnv(os.Environ(), "RUSTUP_TOOLCHAIN", toolchain)
	}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "cargo generate-lockfile %s failed: %s", rustFlagOff, string(out))
}

func buildRustRTInfoProbe(t *testing.T, crateDir, triple, targetDir, toolchain string, rustflags []string) string {
	t.Helper()
	cmd := exec.Command("cargo", "build", "--release", rustFlagLocked, rustFlagOff,
		"--manifest-path", filepath.Join(crateDir, "Cargo.toml"),
		rustFlagTarget, triple,
		rustFlagTargetDir, targetDir,
	)
	cmd.Dir = crateDir
	cmd.Env = cleanCargoEnv(toolchain, strings.Join(rustflags, rustCargoEncodedSep))
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "cargo build probe (%s) failed: %s", triple, string(out))

	binPath := filepath.Join(targetDir, triple, "release", rustRTInfoProbeCrate)
	require.FileExists(t, binPath)
	return binPath
}

func parseRTInfoReport(t *testing.T, stdout, stderr string) rustRTInfoReport {
	t.Helper()
	var rep rustRTInfoReport
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(stdout)), &rep), "stdout=%q stderr=%q", stdout, stderr)
	return rep
}

func TestRustRuntimeInfo_E2E(t *testing.T) {
	t.Parallel()
	arch, lowTier, highTier, muslTriple, _ := rustHostConfig(t)
	toolchain := requireOrSkipRustTarget(t, muslTriple)

	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	rtinfoCratePath := filepath.Join(repoRoot, "rust", "crates", "microfat-runtimeinfo")

	work := t.TempDir()
	crateDir := filepath.Join(work, "probe")
	writeOfflineRustRTInfoProbe(t, crateDir, rtinfoCratePath, toolchain)

	lowTargetDir := filepath.Join(work, "target-low")
	highTargetDir := filepath.Join(work, "target-high")
	lowBin := buildRustRTInfoProbe(t, crateDir, muslTriple, lowTargetDir, toolchain, canonicalTestRustflags(arch, lowTier))
	highBin := buildRustRTInfoProbe(t, crateDir, muslTriple, highTargetDir, toolchain, canonicalTestRustflags(arch, highTier))

	// Native execution ignores spoofed MICROFAT_* hints.
	t.Run("native_ignores_spoofed_env", func(t *testing.T) {
		nativeReal, evalErr := filepath.EvalSymlinks(lowBin)
		require.NoError(t, evalErr)
		env := append(os.Environ(),
			"MICROFAT_ORIGINAL_EXE=/nonexistent/spoofed",
			"MICROFAT_DISPATCH_MODE=memfd",
		)
		stdout, stderr, exitCode, runErr := executeFatBinary(t, lowBin, env)
		require.NoError(t, runErr, "exit=%d stderr=%s", exitCode, stderr)
		rep := parseRTInfoReport(t, stdout, stderr)
		assert.True(t, rep.ResolvedOK, "err=%s", rep.ResolvedErr)
		assert.Equal(t, "native", rep.ResolvedOrigin)
		assert.Equal(t, nativeReal, rep.ResolvedPath)
		assert.False(t, rep.CleanedHasInternal)
		assert.True(t, rep.CleanedHasExecMode)
		assert.False(t, rep.CleanedHasGoMatch)
		assert.True(t, rep.CleanedHasGoCustom)
	})

	t.Run("non_utf8_env_vars_report_invalid", func(t *testing.T) {
		nonUTF8Val := "bad" + rustRTInfoNonUTF8Suffix
		env := []string{
			"MICROFAT_ORIGINAL_EXE=" + nonUTF8Val,
			"MICROFAT_EXEC_MODE=" + nonUTF8Val,
			"MICROFAT_SELECTED_SHA256=" + nonUTF8Val,
			"MICROFAT_SELECTED_SIZE=" + nonUTF8Val,
			"MICROFAT_CGROUP_CPUS=" + nonUTF8Val,
			"MICROFAT_CGROUP_GOGC=" + nonUTF8Val,
			"GOMEMLIMIT=" + nonUTF8Val,
		}
		stdout, stderr, exitCode, runErr := executeFatBinary(t, lowBin, env)
		require.NoError(t, runErr, "exit=%d stderr=%s", exitCode, stderr)
		rep := parseRTInfoReport(t, stdout, stderr)
		assert.Equal(t, rustRTInfoStatusInvalid, rep.OriginalStatus)
		assert.Equal(t, rustRTInfoStatusInvalid, rep.ExecModeStatus)
		assert.Equal(t, rustRTInfoStatusInvalid, rep.SelectedSHAStatus)
		assert.Equal(t, rustRTInfoStatusInvalid, rep.SelectedSizeStatus)
		assert.Equal(t, rustRTInfoStatusInvalid, rep.CgroupCPUsStatus)
		assert.Equal(t, rustRTInfoStatusInvalid, rep.CgroupGOGCStatus)
		assert.Equal(t, rustRTInfoStatusInvalid, rep.GoMemLimitStatus)
		assert.True(t, rep.ResolvedOK, "err=%s", rep.ResolvedErr)
		assert.Equal(t, execModeNative, rep.ResolvedOrigin)
	})

	for _, fmtVer := range []int{rustFormatV2, rustFormatV3} {
		t.Run(fmt.Sprintf("format_v%d", fmtVer), func(t *testing.T) {
			fatPath := filepath.Join(work, fmt.Sprintf("probe-v%d", fmtVer))
			_, stderr, packErr := runCLIWithSeparateStreams(t, work, nil,
				"pack",
				"--name", rustRTInfoProbeCrate,
				"--arch", arch,
				"--format-version", strconv.Itoa(fmtVer),
				"--stub-profile", "minimal",
				"--compression", "zstd",
				"-v", lowTier+"="+lowBin,
				"-v", highTier+"="+highBin,
				"-o", fatPath,
			)
			require.NoError(t, packErr, "pack v%d failed: %s", fmtVer, stderr)
			fatReal, evalErr := filepath.EvalSymlinks(fatPath)
			require.NoError(t, evalErr)

			t.Run("memfd", func(t *testing.T) {
				cacheDir := filepath.Join(t.TempDir(), "cache")
				env := stubInfoProcessEnvironment(cacheDir, rustForceLevelPrefix+lowTier, rustExecModeMemfd)
				stdout, runStderr, exitCode, runErr := executeFatBinary(t, fatPath, env)
				require.NoError(t, runErr, "exit=%d stderr=%s", exitCode, runStderr)
				rep := parseRTInfoReport(t, stdout, runStderr)
				assert.Equal(t, "memfd", rep.DispatchMode)
				assert.Equal(t, "present", rep.DispatchStatus)
				assert.Equal(t, lowTier, rep.SelectedVariant)
				assert.Len(t, rep.SelectedSHA256, 64)
				assert.Positive(t, rep.SelectedSizeBytes)
				assert.True(t, rep.ResolvedOK, "err=%s", rep.ResolvedErr)
				assert.Equal(t, "memfd", rep.ResolvedOrigin)
				assert.Equal(t, fatReal, rep.ResolvedPath)
				assert.False(t, rep.CleanedHasInternal)
				assert.True(t, rep.CleanedHasExecMode)
				assert.False(t, rep.CleanedHasGoMatch)
				assert.True(t, rep.CleanedHasGoCustom)
			})

			t.Run("cache_cold_and_warm", func(t *testing.T) {
				cacheDir := filepath.Join(t.TempDir(), "cache")
				coldEnv := stubInfoProcessEnvironment(cacheDir, rustForceLevelPrefix+lowTier, envExecCache)
				stdoutCold, stderrCold, coldCode, coldErr := executeFatBinary(t, fatPath, coldEnv)
				require.NoError(t, coldErr, "exit=%d stderr=%s", coldCode, stderrCold)
				repCold := parseRTInfoReport(t, stdoutCold, stderrCold)
				assert.Equal(t, "cache", repCold.DispatchMode)
				assert.True(t, repCold.ResolvedOK, "err=%s", repCold.ResolvedErr)
				assert.Equal(t, "cache", repCold.ResolvedOrigin)
				assert.Equal(t, fatReal, repCold.ResolvedPath)

				warmEnv := stubInfoProcessEnvironment(cacheDir, rustForceLevelPrefix+lowTier, rustExecModeAuto)
				stdoutWarm, stderrWarm, warmCode, warmErr := executeFatBinary(t, fatPath, warmEnv)
				require.NoError(t, warmErr, "exit=%d stderr=%s", warmCode, stderrWarm)
				repWarm := parseRTInfoReport(t, stdoutWarm, stderrWarm)
				assert.Equal(t, "cache", repWarm.DispatchMode)
				assert.True(t, repWarm.ResolvedOK, "err=%s", repWarm.ResolvedErr)
				assert.Equal(t, "cache", repWarm.ResolvedOrigin)
				assert.Equal(t, fatReal, repWarm.ResolvedPath)
			})

			t.Run("autotune_disabled", func(t *testing.T) {
				cacheDir := filepath.Join(t.TempDir(), "cache")
				baseEnv := append(os.Environ(),
					stubInfoProcessEnvironment(cacheDir, rustForceLevelPrefix+lowTier, rustExecModeMemfd, "MICROFAT_AUTOTUNE=0")...)
				env := make([]string, 0, len(baseEnv))
				for _, entry := range baseEnv {
					key, _, _ := strings.Cut(entry, "=")
					if key == runtimeInfoEnvGOMEMLIMIT || key == runtimeInfoEnvGOMAXPROCS || key == runtimeInfoEnvGOGC {
						continue
					}
					env = append(env, entry)
				}
				var stdoutBuf, stderrBuf bytes.Buffer
				runErr := runFixtureCommand(func() *exec.Cmd {
					cmd := exec.Command(fatPath)
					cmd.Env = env
					cmd.Stdout, cmd.Stderr = &stdoutBuf, &stderrBuf
					return cmd
				})
				require.NoError(t, runErr, "stderr=%s", stderrBuf.String())
				rep := parseRTInfoReport(t, stdoutBuf.String(), stderrBuf.String())
				assert.True(t, rep.ResolvedOK, "err=%s", rep.ResolvedErr)
				assert.False(t, rep.HasGoMemLimit)
				assert.False(t, rep.HasGoMaxProcs)
				assert.False(t, rep.HasGoGC)
			})

			t.Run("export_meta_disabled", func(t *testing.T) {
				cacheDir := filepath.Join(t.TempDir(), "cache")
				env := stubInfoProcessEnvironment(cacheDir, rustForceLevelPrefix+lowTier, rustExecModeMemfd, "MICROFAT_EXPORT_META=0")
				stdout, runStderr, exitCode, runErr := executeFatBinary(t, fatPath, env)
				require.NoError(t, runErr, "exit=%d stderr=%s", exitCode, runStderr)
				rep := parseRTInfoReport(t, stdout, runStderr)
				assert.Equal(t, rustRTInfoStatusMissing, rep.DispatchStatus)
				assert.Equal(t, rustRTInfoStatusMissing, rep.OriginalStatus)
				assert.False(t, rep.ResolvedOK)
				assert.Equal(t, "invalid_hint", rep.ResolvedErrKind)
			})

			t.Run("non_utf8_cache_dir", func(t *testing.T) {
				nonUTF8CacheDir := filepath.Join(t.TempDir(), "cache"+rustRTInfoNonUTF8Suffix)
				require.NoError(t, os.MkdirAll(nonUTF8CacheDir, privateDirPerm))

				coldEnv := stubInfoProcessEnvironment(nonUTF8CacheDir, rustForceLevelPrefix+lowTier, envExecCache)
				stdoutCold, stderrCold, coldCode, coldErr := executeFatBinary(t, fatPath, coldEnv)
				require.NoError(t, coldErr, "exit=%d stderr=%s", coldCode, stderrCold)
				repCold := parseRTInfoReport(t, stdoutCold, stderrCold)
				assert.Equal(t, execModeCache, repCold.DispatchMode)
				assert.True(t, repCold.ResolvedOK, "err=%s", repCold.ResolvedErr)
				assert.Equal(t, execModeCache, repCold.ResolvedOrigin)
				assert.Equal(t, fatReal, repCold.ResolvedPath)
				assert.Equal(t, hex.EncodeToString([]byte(fatReal)), repCold.ResolvedPathHex)

				warmEnv := stubInfoProcessEnvironment(nonUTF8CacheDir, rustForceLevelPrefix+lowTier, rustExecModeAuto)
				stdoutWarm, stderrWarm, warmCode, warmErr := executeFatBinary(t, fatPath, warmEnv)
				require.NoError(t, warmErr, "exit=%d stderr=%s", warmCode, stderrWarm)
				repWarm := parseRTInfoReport(t, stdoutWarm, stderrWarm)
				assert.Equal(t, execModeCache, repWarm.DispatchMode)
				assert.True(t, repWarm.ResolvedOK, "err=%s", repWarm.ResolvedErr)
				assert.Equal(t, execModeCache, repWarm.ResolvedOrigin)
				assert.Equal(t, fatReal, repWarm.ResolvedPath)
			})

			t.Run("non_utf8_original_exe_memfd", func(t *testing.T) {
				nonUTF8FatPath := filepath.Join(t.TempDir(), "probe"+rustRTInfoNonUTF8Suffix+".fat")
				_ = copyFile(t, fatPath, nonUTF8FatPath)
				nonUTF8FatReal, realErr := filepath.EvalSymlinks(nonUTF8FatPath)
				require.NoError(t, realErr)

				cacheDir := filepath.Join(t.TempDir(), "cache")
				env := stubInfoProcessEnvironment(cacheDir, rustForceLevelPrefix+lowTier, rustExecModeMemfd)
				stdout, runStderr, exitCode, runErr := executeFatBinary(t, nonUTF8FatPath, env)
				require.NoError(t, runErr, "exit=%d stderr=%s", exitCode, runStderr)
				rep := parseRTInfoReport(t, stdout, runStderr)
				assert.Equal(t, execModeMemfd, rep.DispatchMode)
				assert.Equal(t, rustRTInfoStatusInvalid, rep.OriginalStatus)
				assert.True(t, rep.ResolvedOK, "err=%s", rep.ResolvedErr)
				assert.Equal(t, execModeMemfd, rep.ResolvedOrigin)
				assert.Equal(t, hex.EncodeToString([]byte(nonUTF8FatReal)), rep.ResolvedPathHex)
			})
		})
	}
}
