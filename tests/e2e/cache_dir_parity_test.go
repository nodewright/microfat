package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nodewright/microfat/internal/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type prewarmJSONReport struct {
	CacheDir string `json:"cache_dir"`
}

type dispatchLogEvent struct {
	Event    string `json:"event"`
	ExecMode string `json:"exec_mode"`
}

func runCmdInDir(t *testing.T, workDir string, env []string, bin string, args ...string) (string, string, error) {
	t.Helper()
	const cmdTimeout = 15 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = workDir
	cmd.Env = env
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf
	err := cmd.Run()
	require.NoError(t, ctx.Err(), "command timed out; stdout=%s stderr=%s", stdoutBuf.String(), stderrBuf.String())
	return stdoutBuf.String(), stderrBuf.String(), err
}

func parseDispatchExecMode(t *testing.T, stderr string) string {
	t.Helper()
	scanner := bufio.NewScanner(strings.NewReader(stderr))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		line = strings.TrimPrefix(line, "[microfat] ")
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var ev dispatchLogEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		if ev.Event == "dispatch" && ev.ExecMode != "" {
			return ev.ExecMode
		}
	}
	t.Fatalf("missing dispatch JSON event with exec_mode in stderr:\n%s", stderr)
	return ""
}

func TestPrewarmAndLauncherCacheDirParity(t *testing.T) {
	t.Parallel()

	formats := []struct {
		name    string
		version int
	}{
		{name: "FormatV2", version: format.FormatVersion2},
		{name: "FormatV3", version: format.FormatVersion3},
	}

	for _, fmtCase := range formats {
		t.Run(fmtCase.name, func(t *testing.T) {
			t.Parallel()
			bundleDir := t.TempDir()
			bundlePath := filepath.Join(bundleDir, "parity-app")
			require.NoError(t, packBinaryWithFormat(
				cliPath, minimalStubPath, "parity-app", bundlePath, fmtCase.version, goldenVariantBins,
			))

			baseEnv := func(home, tmp string, extra ...string) []string {
				env := []string{
					"PATH=" + os.Getenv("PATH"),
					"HOME=" + home,
					"TMPDIR=" + tmp,
				}
				return append(env, extra...)
			}

			t.Run("RelativeMicrofatCacheDir", func(t *testing.T) {
				t.Parallel()
				root := t.TempDir()
				home := filepath.Join(root, "home")
				tmp := filepath.Join(root, "tmp")
				work := filepath.Join(root, "work")
				require.NoError(t, os.MkdirAll(home, privateDirPerm))
				require.NoError(t, os.MkdirAll(tmp, privateDirPerm))
				require.NoError(t, os.MkdirAll(work, privateDirPerm))

				env := baseEnv(home, tmp, "MICROFAT_CACHE_DIR=project-cache")
				out, stderr, err := runCmdInDir(t, work, env, cliPath, "prewarm", bundlePath, "--json")
				require.NoError(t, err, "prewarm failed: stdout=%s stderr=%s", out, stderr)

				var report prewarmJSONReport
				require.NoError(t, json.Unmarshal([]byte(out), &report), "raw=%s", out)
				assert.Equal(t, "project-cache", report.CacheDir)

				for _, mode := range []string{"auto", execModeCache} {
					runEnv := append(append([]string{}, env...), "MICROFAT_EXEC_MODE="+mode, "MICROFAT_LOG=json")
					pOut, pErr, runErr := runCmdInDir(t, work, runEnv, bundlePath)
					require.NoError(t, runErr, "mode=%s stdout=%s stderr=%s", mode, pOut, pErr)
					assert.Equal(t, execModeCache, parseDispatchExecMode(t, pErr), "mode=%s must hit prewarmed cache", mode)
				}
			})

			t.Run("EmptyAndUnsetXDGCacheHome", func(t *testing.T) {
				t.Parallel()
				root := t.TempDir()
				home := filepath.Join(root, "home")
				tmp := filepath.Join(root, "tmp")
				work := filepath.Join(root, "work")
				require.NoError(t, os.MkdirAll(home, privateDirPerm))
				require.NoError(t, os.MkdirAll(tmp, privateDirPerm))
				require.NoError(t, os.MkdirAll(work, privateDirPerm))

				emptyXDGEnv := baseEnv(home, tmp, "XDG_CACHE_HOME=")
				out, stderr, err := runCmdInDir(t, work, emptyXDGEnv, cliPath, "prewarm", bundlePath, "--json")
				require.NoError(t, err, "prewarm failed: stdout=%s stderr=%s", out, stderr)

				var report prewarmJSONReport
				require.NoError(t, json.Unmarshal([]byte(out), &report), "raw=%s", out)
				assert.Equal(t, filepath.Join(home, ".cache", "microfat"), report.CacheDir)

				runEmptyEnv := append(append([]string{}, emptyXDGEnv...), "MICROFAT_EXEC_MODE=auto", "MICROFAT_LOG=json")
				pOut, pErr, runErr := runCmdInDir(t, work, runEmptyEnv, bundlePath)
				require.NoError(t, runErr, "empty XDG run failed: stdout=%s stderr=%s", pOut, pErr)
				assert.Equal(t, execModeCache, parseDispatchExecMode(t, pErr), "empty XDG_CACHE_HOME must hit prewarmed home cache")

				unsetXDGEnv := baseEnv(home, tmp, "MICROFAT_EXEC_MODE=auto", "MICROFAT_LOG=json")
				pOut2, pErr2, runErr2 := runCmdInDir(t, work, unsetXDGEnv, bundlePath)
				require.NoError(t, runErr2, "unset XDG run failed: stdout=%s stderr=%s", pOut2, pErr2)
				assert.Equal(t, execModeCache, parseDispatchExecMode(t, pErr2), "unset XDG_CACHE_HOME must hit prewarmed home cache")
			})

			t.Run("AbsolutePrivateCacheControl", func(t *testing.T) {
				t.Parallel()
				root := t.TempDir()
				home := filepath.Join(root, "home")
				tmp := filepath.Join(root, "tmp")
				work := filepath.Join(root, "work")
				absCache := filepath.Join(root, "abs-cache")
				require.NoError(t, os.MkdirAll(home, privateDirPerm))
				require.NoError(t, os.MkdirAll(tmp, privateDirPerm))
				require.NoError(t, os.MkdirAll(work, privateDirPerm))

				env := baseEnv(home, tmp, "MICROFAT_CACHE_DIR="+absCache)
				out, stderr, err := runCmdInDir(t, work, env, cliPath, "prewarm", bundlePath, "--json")
				require.NoError(t, err, "prewarm failed: stdout=%s stderr=%s", out, stderr)

				var report prewarmJSONReport
				require.NoError(t, json.Unmarshal([]byte(out), &report), "raw=%s", out)
				assert.Equal(t, absCache, report.CacheDir)

				runEnv := append(append([]string{}, env...), "MICROFAT_EXEC_MODE=auto", "MICROFAT_LOG=json")
				pOut, pErr, runErr := runCmdInDir(t, work, runEnv, bundlePath)
				require.NoError(t, runErr, "abs control run failed: stdout=%s stderr=%s", pOut, pErr)
				assert.Equal(t, execModeCache, parseDispatchExecMode(t, pErr), "absolute MICROFAT_CACHE_DIR control must hit cache")
			})

			t.Run("WhitespaceCacheEnvParity", func(t *testing.T) {
				t.Parallel()
				root := t.TempDir()
				home := filepath.Join(root, "home")
				tmp := filepath.Join(root, "tmp")
				work := filepath.Join(root, "work")
				require.NoError(t, os.MkdirAll(home, privateDirPerm))
				require.NoError(t, os.MkdirAll(tmp, privateDirPerm))
				require.NoError(t, os.MkdirAll(work, privateDirPerm))

				// Whitespace-padded relative MICROFAT_CACHE_DIR must trim identically in prewarm and launcher.
				paddedEnv := baseEnv(home, tmp, "MICROFAT_CACHE_DIR=  project-cache  ")
				out, stderr, err := runCmdInDir(t, work, paddedEnv, cliPath, "prewarm", bundlePath, "--json")
				require.NoError(t, err, "padded prewarm failed: stdout=%s stderr=%s", out, stderr)
				var report prewarmJSONReport
				require.NoError(t, json.Unmarshal([]byte(out), &report), "raw=%s", out)
				assert.Equal(t, "project-cache", report.CacheDir)

				runPadded := append(append([]string{}, paddedEnv...), "MICROFAT_EXEC_MODE=auto", "MICROFAT_LOG=json")
				pOut, pErr, runErr := runCmdInDir(t, work, runPadded, bundlePath)
				require.NoError(t, runErr, "padded run failed: stdout=%s stderr=%s", pOut, pErr)
				assert.Equal(t, execModeCache, parseDispatchExecMode(t, pErr), "padded relative MICROFAT_CACHE_DIR must hit cache")

				// Whitespace-only MICROFAT_CACHE_DIR and XDG_CACHE_HOME must fall back to home cache.
				wsOnlyEnv := baseEnv(home, tmp, "MICROFAT_CACHE_DIR=   ", "XDG_CACHE_HOME=   ")
				out2, stderr2, err2 := runCmdInDir(t, work, wsOnlyEnv, cliPath, "prewarm", bundlePath, "--json")
				require.NoError(t, err2, "ws-only prewarm failed: stdout=%s stderr=%s", out2, stderr2)
				var report2 prewarmJSONReport
				require.NoError(t, json.Unmarshal([]byte(out2), &report2), "raw=%s", out2)
				assert.Equal(t, filepath.Join(home, ".cache", "microfat"), report2.CacheDir)

				runWS := append(append([]string{}, wsOnlyEnv...), "MICROFAT_EXEC_MODE=auto", "MICROFAT_LOG=json")
				pOut2, pErr2, runErr2 := runCmdInDir(t, work, runWS, bundlePath)
				require.NoError(t, runErr2, "ws-only run failed: stdout=%s stderr=%s", pOut2, pErr2)
				assert.Equal(t, execModeCache, parseDispatchExecMode(t, pErr2), "whitespace-only env vars must hit home cache")
			})

			t.Run("SetgidParentCacheDirParity", func(t *testing.T) {
				t.Parallel()
				root := t.TempDir()
				home := filepath.Join(root, "home")
				tmp := filepath.Join(root, "tmp")
				work := filepath.Join(root, "work")
				setgidParent := filepath.Join(root, "setgid-parent")
				require.NoError(t, os.MkdirAll(home, privateDirPerm))
				require.NoError(t, os.MkdirAll(tmp, privateDirPerm))
				require.NoError(t, os.MkdirAll(work, privateDirPerm))
				require.NoError(t, os.MkdirAll(setgidParent, privateDirPerm))
				require.NoError(t, os.Chmod(setgidParent, os.ModeSetgid|privateDirPerm))

				cacheDir := filepath.Join(setgidParent, "cache")
				env := baseEnv(home, tmp, "MICROFAT_CACHE_DIR="+cacheDir)
				out, stderr, err := runCmdInDir(t, work, env, cliPath, "prewarm", bundlePath, "--json")
				require.NoError(t, err, "prewarm under setgid parent failed: stdout=%s stderr=%s", out, stderr)

				runEnv := append(append([]string{}, env...), "MICROFAT_EXEC_MODE=auto", "MICROFAT_LOG=json")
				pOut, pErr, runErr := runCmdInDir(t, work, runEnv, bundlePath)
				require.NoError(t, runErr, "auto dispatch under setgid parent failed: stdout=%s stderr=%s", pOut, pErr)
				assert.Equal(t, execModeCache, parseDispatchExecMode(t, pErr), "prewarmed cache under setgid parent must hit cache")

				// Pre-existing setgid directory must fail closed in both Go prewarm and Rust launcher.
				existingSetgid := filepath.Join(root, "existing-setgid")
				require.NoError(t, os.MkdirAll(existingSetgid, privateDirPerm))
				require.NoError(t, os.Chmod(existingSetgid, os.ModeSetgid|privateDirPerm))
				badEnv := baseEnv(home, tmp, "MICROFAT_CACHE_DIR="+existingSetgid)
				_, _, prewarmErr := runCmdInDir(t, work, badEnv, cliPath, "prewarm", bundlePath)
				require.Error(t, prewarmErr, "pre-existing setgid explicit cache dir must fail closed in Go prewarm")
				_, _, cacheRunErr := runCmdInDir(t, work, append(badEnv, "MICROFAT_EXEC_MODE=cache"), bundlePath)
				require.Error(t, cacheRunErr, "pre-existing setgid explicit cache dir must fail closed in Rust launcher")
			})
		})
	}
}
