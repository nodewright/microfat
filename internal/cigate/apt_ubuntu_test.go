//go:build linux

package cigate

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	aptDirMode        = 0o755
	aptFileMode       = 0o644
	aptExecBit        = 0o111
	aptUsageExitCode  = 2
	aptUbuntuRelPath  = "../../scripts/apt-ubuntu.sh"
	acquireQemuPath   = "../../scripts/acquire-qemu.sh"
	ubuntuSourcesFile = "ubuntu.sources"
	decoyRepoContent  = "deb https://packages.microsoft.com/ubuntu/26.04/prod resolute main\n"
	ubuntuDeb822Data  = "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: resolute\nComponents: main\n"
	ubuntuLegacyData  = "deb http://archive.ubuntu.com/ubuntu resolute main\n"
)

var (
	rawAptGetPattern   = regexp.MustCompile(`\bapt-get\b`)
	rawAptCachePattern = regexp.MustCompile(`\bapt-cache\b`)
)

func TestWorkflowsUseOfficialUbuntuAPTHelper(t *testing.T) {
	t.Parallel()

	info, err := os.Stat(aptUbuntuRelPath)
	require.NoError(t, err)
	assert.NotZero(t, info.Mode()&aptExecBit, "scripts/apt-ubuntu.sh must be executable")

	paths, err := filepath.Glob(filepath.Join("..", "..", ".github", "workflows", "*.yml"))
	require.NoError(t, err)
	require.NotEmpty(t, paths)

	for _, path := range paths {
		base := filepath.Base(path)
		w := readWorkflow(t, base)
		for jobName, job := range w.Jobs {
			for _, step := range job.Steps {
				assert.False(t, rawAptGetPattern.MatchString(step.Run),
					"%s/%s step %q must use scripts/apt-ubuntu.sh instead of raw apt-get", base, jobName, step.Name)
			}
		}
	}

	ciIntegration := readWorkflow(t, "ci.yml").Jobs["integration"]
	foundCIInstall := false
	for _, step := range ciIntegration.Steps {
		if strings.Contains(step.Run, "scripts/apt-ubuntu.sh install qemu-user") {
			foundCIInstall = true
		}
	}
	assert.True(t, foundCIInstall, "ci.yml integration must install qemu-user via scripts/apt-ubuntu.sh")

	kernelJob := readWorkflow(t, "benchmark-kernel.yml").Jobs["kernel"]
	foundKernelInstall := false
	for _, step := range kernelJob.Steps {
		if strings.Contains(step.Run, "scripts/apt-ubuntu.sh install qemu-system-x86 busybox-static cpio") {
			foundKernelInstall = true
		}
	}
	assert.True(t, foundKernelInstall, "benchmark-kernel.yml kernel must install guest tools via scripts/apt-ubuntu.sh")

	acquireBytes, err := os.ReadFile(acquireQemuPath)
	require.NoError(t, err)
	acquireScript := string(acquireBytes)
	assert.Contains(t, acquireScript, "apt-ubuntu.sh", "scripts/acquire-qemu.sh must delegate to apt-ubuntu.sh")
	for _, line := range strings.Split(acquireScript, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		assert.False(t, rawAptGetPattern.MatchString(trimmed),
			"scripts/acquire-qemu.sh must not invoke apt-get directly: %s", trimmed)
		withoutHelper := strings.ReplaceAll(trimmed, `bash "${apt_ubuntu}" apt-cache`, "")
		assert.False(t, rawAptCachePattern.MatchString(withoutHelper),
			"scripts/acquire-qemu.sh must not invoke apt-cache directly: %s", trimmed)
	}
}

type aptStubEnv struct {
	toolsDir string
	aptEtc   string
	logFile  string
	env      []string
}

func newAptStubEnv(t *testing.T, debDigest string) aptStubEnv {
	t.Helper()
	dir := t.TempDir()
	toolsDir := filepath.Join(dir, "tools")
	aptEtc := filepath.Join(dir, "etc-apt")
	logFile := filepath.Join(dir, "calls.log")
	require.NoError(t, os.MkdirAll(toolsDir, aptDirMode))
	require.NoError(t, os.MkdirAll(filepath.Join(aptEtc, "sources.list.d"), aptDirMode))

	writeExecutableTestStub(t, filepath.Join(toolsDir, "sudo"), fmt.Sprintf(
		"#!/usr/bin/env bash\n"+
			"set -euo pipefail\n"+
			"if [[ \"${1:-}\" != \"-n\" ]]; then\n"+
			"    printf 'expected sudo -n, got: %%s\\n' \"$*\" >&2\n"+
			"    exit 97\n"+
			"fi\n"+
			"shift\n"+
			"printf 'sudo|%%s\\n' \"$*\" >> %q\n"+
			"exec \"$@\"\n",
		logFile,
	))

	inspectHelper := fmt.Sprintf(
		"tool_name=\"$1\"\n"+
			"shift\n"+
			"sourcelist=\"\"\n"+
			"sourceparts=\"\"\n"+
			"prev=\"\"\n"+
			"for arg in \"$@\"; do\n"+
			"    if [[ \"${prev}\" == \"-o\" ]]; then\n"+
			"        case \"${arg}\" in\n"+
			"            Dir::Etc::sourcelist=*) sourcelist=\"${arg#Dir::Etc::sourcelist=}\" ;;\n"+
			"            Dir::Etc::sourceparts=*) sourceparts=\"${arg#Dir::Etc::sourceparts=}\" ;;\n"+
			"        esac\n"+
			"    fi\n"+
			"    prev=\"${arg}\"\n"+
			"done\n"+
			"if [[ -z \"${sourcelist}\" || -z \"${sourceparts}\" ]]; then\n"+
			"    printf 'missing Dir::Etc overrides for %%s\\n' \"${tool_name}\" >&2\n"+
			"    exit 98\n"+
			"fi\n"+
			"dir_mode=$(stat -c '%%a' \"$(dirname -- \"${sourcelist}\")\")\n"+
			"list_mode=$(stat -c '%%a' \"${sourcelist}\")\n"+
			"parts_mode=$(stat -c '%%a' \"${sourceparts}\")\n"+
			"list_data=$(tr '\\n' ';' < \"${sourcelist}\")\n"+
			"parts_files=$(ls -1 \"${sourceparts}\" | tr '\\n' ',')\n"+
			"parts_data=\"\"\n"+
			"for f in \"${sourceparts}\"/*; do\n"+
			"    if [[ -e \"${f}\" ]]; then\n"+
			"        parts_data+=\"$(basename -- \"${f}\"):$(stat -c '%%a' \"${f}\"):$(tr '\\n' ';' < \"${f}\")\"\n"+
			"    fi\n"+
			"done\n"+
			"args_joined=$(printf '%%s|' \"$@\")\n"+
			"printf '%%s|fe=%%s|dir=%%s|list=%%s:%%s|parts=%%s:%%s|parts_data=%%s|args=%%s\\n' \\\n"+
			"    \"${tool_name}\" \"${DEBIAN_FRONTEND:-}\" \"${dir_mode}\" \"${list_mode}\" \"${list_data}\" \\\n"+
			"    \"${parts_mode}\" \"${parts_files}\" \"${parts_data}\" \"${args_joined}\" >> %q\n",
		logFile,
	)

	writeExecutableTestStub(t, filepath.Join(toolsDir, "apt-get"),
		"#!/usr/bin/env bash\n"+
			"set -euo pipefail\n"+
			"set -- apt-get \"$@\"\n"+
			inspectHelper+
			"for arg in \"$@\"; do\n"+
			"    if [[ \"${arg}\" == \"download\" ]]; then\n"+
			"        printf 'fake-deb-content\\n' > qemu-user-static.deb\n"+
			"    fi\n"+
			"done\n",
	)

	writeExecutableTestStub(t, filepath.Join(toolsDir, "apt-cache"), fmt.Sprintf(
		"#!/usr/bin/env bash\n"+
			"set -euo pipefail\n"+
			"set -- apt-cache \"$@\"\n"+
			"%s"+
			"for arg in \"$@\"; do\n"+
			"    if [[ \"${arg}\" == \"policy\" ]]; then\n"+
			"        printf 'qemu-user-static:\\n  Candidate: 1:10.2.1\\n'\n"+
			"        exit 0\n"+
			"    fi\n"+
			"    if [[ \"${arg}\" == \"show\" ]]; then\n"+
			"        printf 'Package: qemu-user-static\\nVersion: 1:10.2.1\\nSHA256: %s\\n'\n"+
			"        exit 0\n"+
			"    fi\n"+
			"done\n",
		inspectHelper, debDigest,
	))

	writeExecutableTestStub(t, filepath.Join(toolsDir, "dpkg-deb"),
		"#!/usr/bin/env bash\n"+
			"set -euo pipefail\n"+
			"out=\"$3\"\n"+
			"mkdir -p -- \"${out}/usr/bin\"\n"+
			"cat > \"${out}/usr/bin/qemu-aarch64-static\" <<'EMU'\n"+
			"#!/usr/bin/env bash\n"+
			"printf 'qemu-aarch64 version 10.2.1\\n'\n"+
			"EMU\n"+
			"chmod 0755 \"${out}/usr/bin/qemu-aarch64-static\"\n",
	)

	return aptStubEnv{
		toolsDir: toolsDir,
		aptEtc:   aptEtc,
		logFile:  logFile,
		env: []string{
			"PATH=" + toolsDir + string(os.PathListSeparator) + os.Getenv("PATH"),
			"MICROFAT_APT_ETC_DIR=" + aptEtc,
			"TMPDIR=" + dir,
		},
	}
}

func runAptScript(t *testing.T, scriptPath string, env []string, args ...string) ([]byte, error) {
	t.Helper()
	cmdArgs := append([]string{scriptPath}, args...)
	cmd := exec.CommandContext(t.Context(), "bash", cmdArgs...)
	cmd.Env = env
	return combinedOutputSafe(cmd)
}

func TestAptUbuntuScriptContract(t *testing.T) {
	t.Parallel()

	t.Run("deb822_ubuntu_sources_isolates_third_party_repos", func(t *testing.T) {
		t.Parallel()
		stub := newAptStubEnv(t, strings.Repeat("0", hex.EncodedLen(sha256.Size)))
		require.NoError(t, os.WriteFile(filepath.Join(stub.aptEtc, "sources.list"), []byte("# comment only\n"), aptFileMode))
		require.NoError(t, os.WriteFile(
			filepath.Join(stub.aptEtc, "sources.list.d", ubuntuSourcesFile),
			[]byte(ubuntuDeb822Data),
			aptFileMode,
		))
		require.NoError(t, os.WriteFile(
			filepath.Join(stub.aptEtc, "sources.list.d", "microsoft-prod.list"),
			[]byte(decoyRepoContent),
			aptFileMode,
		))
		require.NoError(t, os.WriteFile(
			filepath.Join(stub.aptEtc, "sources.list.d", "third-party.sources"),
			[]byte("Types: deb\nURIs: https://example.invalid/ubuntu\n"),
			aptFileMode,
		))

		absAptUbuntu, err := filepath.Abs(aptUbuntuRelPath)
		require.NoError(t, err)
		workDir := t.TempDir()
		for _, tc := range []struct {
			args []string
		}{
			{args: []string{"update"}},
			{args: []string{"apt-cache", "policy", "qemu-user"}},
			{args: []string{"download", "qemu-user=1.0"}},
			{args: []string{"install", "qemu-user"}},
		} {
			cmd := exec.CommandContext(t.Context(), "bash", append([]string{absAptUbuntu}, tc.args...)...)
			cmd.Dir = workDir
			cmd.Env = stub.env
			out, err := combinedOutputSafe(cmd)
			require.NoError(t, err, "args=%v output=%s", tc.args, out)
		}

		rawLog, err := os.ReadFile(stub.logFile)
		require.NoError(t, err)
		logText := string(rawLog)
		assert.NotContains(t, logText, "packages.microsoft.com")
		assert.NotContains(t, logText, "microsoft-prod.list")
		assert.NotContains(t, logText, "third-party.sources")
		assert.NotContains(t, logText, "example.invalid")

		lines := strings.Split(strings.TrimSpace(logText), "\n")
		var aptGetLines, aptCacheLines []string
		sudoCalls := 0
		for _, line := range lines {
			switch {
			case strings.HasPrefix(line, "sudo|"):
				sudoCalls++
			case strings.HasPrefix(line, "apt-get|"):
				aptGetLines = append(aptGetLines, line)
			case strings.HasPrefix(line, "apt-cache|"):
				aptCacheLines = append(aptCacheLines, line)
			}
		}

		if os.Geteuid() != 0 {
			const expectedSudoCalls = 3
			assert.Equal(t, expectedSudoCalls, sudoCalls, "update and install (update+install) must invoke sudo -n")
		}
		const (
			expectedAptCacheCalls = 1
			expectedAptGetCalls   = 4
		)
		require.Len(t, aptCacheLines, expectedAptCacheCalls)
		require.Len(t, aptGetLines, expectedAptGetCalls)

		for _, line := range append(aptCacheLines, aptGetLines...) {
			assert.Contains(t, line, "|dir=755|list=644:|parts=755:ubuntu.sources,|")
			assert.Contains(t, line, "parts_data=ubuntu.sources:644:Types: deb;URIs: http://archive.ubuntu.com/ubuntu;")
		}
		for _, line := range aptGetLines {
			assert.Contains(t, line, "Acquire::AllowInsecureRepositories=false")
			assert.Contains(t, line, "APT::Get::AllowUnauthenticated=false")
			assert.Contains(t, line, "Acquire::Retries=3")
		}
		assert.Contains(t, aptGetLines[0], "APT::Get::List-Cleanup=false|update|")
		assert.Contains(t, aptGetLines[1], "download|qemu-user=1.0|")
		assert.Contains(t, aptGetLines[2], "APT::Get::List-Cleanup=false|update|")
		assert.Contains(t, aptGetLines[3], "|fe=noninteractive|")
		assert.Contains(t, aptGetLines[3], "install|--yes|--no-install-recommends|qemu-user|")
	})

	t.Run("legacy_sources_list_fallback_isolates_sourceparts", func(t *testing.T) {
		t.Parallel()
		stub := newAptStubEnv(t, strings.Repeat("0", hex.EncodedLen(sha256.Size)))
		require.NoError(t, os.WriteFile(filepath.Join(stub.aptEtc, "sources.list"), []byte(ubuntuLegacyData), aptFileMode))
		require.NoError(t, os.WriteFile(
			filepath.Join(stub.aptEtc, "sources.list.d", "microsoft-prod.list"),
			[]byte(decoyRepoContent),
			aptFileMode,
		))

		out, err := runAptScript(t, aptUbuntuRelPath, stub.env, "update")
		require.NoError(t, err, "%s", out)

		rawLog, err := os.ReadFile(stub.logFile)
		require.NoError(t, err)
		logText := string(rawLog)
		assert.Contains(t, logText, "|dir=755|list=644:deb http://archive.ubuntu.com/ubuntu resolute main;|parts=755:|parts_data=|")
		assert.NotContains(t, logText, "packages.microsoft.com")
		assert.NotContains(t, logText, "microsoft-prod.list")
	})

	t.Run("missing_ubuntu_sources_fails_closed", func(t *testing.T) {
		t.Parallel()
		stub := newAptStubEnv(t, strings.Repeat("0", hex.EncodedLen(sha256.Size)))

		out, err := runAptScript(t, aptUbuntuRelPath, stub.env, "update")
		require.Error(t, err)
		assert.Contains(t, string(out), "Missing official Ubuntu APT sources")
		_, statErr := os.Stat(stub.logFile)
		assert.True(t, errors.Is(statErr, os.ErrNotExist), "apt-get must not be invoked without official Ubuntu sources")
	})

	t.Run("invalid_arguments_fail_with_exit_2", func(t *testing.T) {
		t.Parallel()
		stub := newAptStubEnv(t, strings.Repeat("0", hex.EncodedLen(sha256.Size)))

		for _, args := range [][]string{
			{},
			{"bogus"},
			{"install"},
			{"download"},
			{"apt-cache"},
			{"update", "extra"},
		} {
			out, err := runAptScript(t, aptUbuntuRelPath, stub.env, args...)
			var exitErr *exec.ExitError
			require.ErrorAs(t, err, &exitErr, "args=%v output=%s", args, out)
			assert.Equal(t, aptUsageExitCode, exitErr.ExitCode(), "args=%v output=%s", args, out)
			assert.Contains(t, string(out), "usage: apt-ubuntu.sh")
		}
	})

	t.Run("acquire_qemu_uses_isolated_sources_and_verifies_sha256", func(t *testing.T) {
		t.Parallel()
		debSum := sha256.Sum256([]byte("fake-deb-content\n"))
		debDigest := hex.EncodeToString(debSum[:])
		stub := newAptStubEnv(t, debDigest)
		require.NoError(t, os.WriteFile(
			filepath.Join(stub.aptEtc, "sources.list.d", ubuntuSourcesFile),
			[]byte(ubuntuDeb822Data),
			aptFileMode,
		))
		require.NoError(t, os.WriteFile(
			filepath.Join(stub.aptEtc, "sources.list.d", "microsoft-prod.list"),
			[]byte(decoyRepoContent),
			aptFileMode,
		))

		outDir := filepath.Join(t.TempDir(), "qemu-tool")
		out, err := runAptScript(t, acquireQemuPath, stub.env, outDir)
		require.NoError(t, err, "%s", out)

		metadata, err := os.ReadFile(filepath.Join(outDir, "package-metadata.txt"))
		require.NoError(t, err)
		assert.Contains(t, string(metadata), "SHA256: "+debDigest)

		provenance, err := os.ReadFile(filepath.Join(outDir, "provenance.txt"))
		require.NoError(t, err)
		assert.Contains(t, string(provenance), "APT authenticated package qemu-user-static=1:10.2.1")
		assert.Contains(t, string(provenance), "qemu-aarch64 version 10.2.1")

		emuInfo, err := os.Stat(filepath.Join(outDir, "qemu-aarch64-static"))
		require.NoError(t, err)
		assert.NotZero(t, emuInfo.Mode()&aptExecBit)

		rawLog, err := os.ReadFile(stub.logFile)
		require.NoError(t, err)
		logText := string(rawLog)
		assert.NotContains(t, logText, "packages.microsoft.com")
		assert.NotContains(t, logText, "microsoft-prod.list")
		assert.Contains(t, logText, "|dir=755|list=644:|parts=755:ubuntu.sources,|")
	})
}
