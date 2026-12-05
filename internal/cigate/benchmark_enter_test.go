//go:build linux

package cigate

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	kvPairParts                 = 2
	smallSummaryBytes           = 256
	oversizedSummaryBytes       = 700_000
	stepSummaryCapAllowance     = 1024
	stepSummaryMaxTargetBytes   = 524_288 + stepSummaryCapAllowance
	stepSummaryStrictLimitBytes = 600_000
)

func TestBenchmarkEnterPreservesHostedAndBenchmarkEnv(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("requires non-root user to exercise sudo privilege escalation boundary")
	}

	stateDir := t.TempDir()
	toolsDir := filepath.Join(stateDir, "tools")
	require.NoError(t, os.Mkdir(toolsDir, 0o755))

	forwardedPath := filepath.Join(stateDir, "forwarded_env")
	sudoScript := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'
if [[ "${1:-}" != "env" ]]; then
	printf 'expected env as first sudo argument, got: %%s\n' "${1:-}" >&2
	exit 91
fi
shift
: > %q
while [[ "$#" -gt 0 && "$1" == *=* ]]; do
	printf '%%s\0' "$1" >> %q
	shift
done
if [[ "${1:-}" != "bash" ]]; then
	printf 'expected bash command after env args, got: %%s\n' "${1:-<eof>}" >&2
	exit 92
fi
`, forwardedPath, forwardedPath)
	writeExecutableTestStub(t, filepath.Join(toolsDir, "sudo"), sudoScript)

	expectedForwarded := map[string]string{
		"BENCHMARK_BASE":        "/tmp/base",
		"BENCHMARK_TIER":        "release",
		"BENCHMARK_REPETITION":  "1",
		"BENCHMARK_CALIBRATION": "/tmp/cal.json",
		"RUNNER_ENVIRONMENT":    "github-hosted",
		"RUNNER_OS":             "Linux",
		"RUNNER_ARCH":           "X64",
		"RUNNER_TEMP":           "/tmp/rt",
		"ImageOS":               "ubuntu26",
		"ImageVersion":          "20261129.15.1",
		"GOMAXPROCS":            "4",
		"GOMEMLIMIT":            "1GiB",
		"GOGC":                  "100",
		"GODEBUG":               "asyncpreemptoff=1",
		"GOAMD64":               "v3",
		"GOARM64":               "v8.2",
		"GITHUB_ACTIONS":        "true",
		"GITHUB_RUN_ID":         "12345",
		"GITHUB_REPOSITORY":     "nodewright/microfat",
		"MICROFAT_EXEC_MODE":    "memfd",
	}

	cmdEnv := []string{
		"PATH=" + toolsDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"UNRELATED_SECRET=must-not-forward",
	}
	for k, v := range expectedForwarded {
		cmdEnv = append(cmdEnv, k+"="+v)
	}

	cmd := exec.CommandContext(
		t.Context(),
		"bash",
		"../../scripts/benchmark-enter.sh",
		"/sys/fs/cgroup/microfat-ci-1-1-1",
		"true",
	)
	cmd.Env = cmdEnv

	output, err := combinedOutputSafe(cmd)
	require.NoError(t, err, "benchmark-enter.sh failed: %s", output)

	rawForwarded, err := os.ReadFile(forwardedPath)
	require.NoError(t, err)

	forwarded := make(map[string]string)
	for _, entry := range bytes.Split(rawForwarded, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		parts := strings.SplitN(string(entry), "=", kvPairParts)
		require.Len(t, parts, kvPairParts, "unexpected non-KEY=VALUE env arg: %q", string(entry))
		forwarded[parts[0]] = parts[1]
	}

	for k, want := range expectedForwarded {
		got, ok := forwarded[k]
		assert.True(t, ok, "expected environment variable %s to be forwarded to sudo env", k)
		if ok {
			assert.Equal(t, want, got, "unexpected forwarded value for %s", k)
		}
	}
	assert.NotContains(t, forwarded, "UNRELATED_SECRET", "sentinel secret must not be forwarded")
}

func TestBenchmarkCIStepSummaryCap(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		sizeBytes int
		oversized bool
	}{
		{
			name:      "small summary fits verbatim",
			sizeBytes: smallSummaryBytes,
			oversized: false,
		},
		{
			name:      "oversized summary is capped while summary.md stays intact",
			sizeBytes: oversizedSummaryBytes,
			oversized: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			stateDir := t.TempDir()
			bundleDir := filepath.Join(stateDir, "bundle")
			outputDir := filepath.Join(stateDir, "output")
			stepSummaryPath := filepath.Join(stateDir, "github-step-summary.md")
			payloadPath := filepath.Join(stateDir, "report-payload.md")
			fakeBinaryPath := filepath.Join(stateDir, "microfat")

			payload := buildTestMarkdownSummary(tc.sizeBytes)
			require.Len(t, payload, tc.sizeBytes)
			require.NoError(t, os.WriteFile(payloadPath, payload, 0o644))

			fakeBinaryScript := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'
if [[ "${1:-}" != "benchmark" ]]; then
	printf 'unexpected command: %%s\n' "${1:-}" >&2
	exit 93
fi
subcommand="${2:-}"
case "${subcommand}" in
	run)
		mkdir -p %q
		printf '%%s\n' %q
		;;
	verify)
		exit 0
		;;
	report)
		cat %q
		;;
	*)
		printf 'unexpected benchmark subcommand: %%s\n' "${subcommand}" >&2
		exit 94
		;;
esac
`, bundleDir, bundleDir, payloadPath)
			writeExecutableTestStub(t, fakeBinaryPath, fakeBinaryScript)

			cmd := exec.CommandContext(t.Context(), "bash", "../../scripts/benchmark-ci.sh")
			cmd.Env = []string{
				"PATH=" + os.Getenv("PATH"),
				"BENCHMARK_BINARY=" + fakeBinaryPath,
				"BENCHMARK_CONFIG=" + filepath.Join(stateDir, "smoke.json"),
				"BENCHMARK_OUTPUT=" + outputDir,
				"MICROFAT_BENCH_FORTIO=" + filepath.Join(stateDir, "fortio"),
				"GITHUB_STEP_SUMMARY=" + stepSummaryPath,
			}

			output, err := combinedOutputSafe(cmd)
			require.NoError(t, err, "benchmark-ci.sh failed: %s", output)

			writtenSummary, err := os.ReadFile(filepath.Join(outputDir, "summary.md"))
			require.NoError(t, err)
			assert.Equal(t, payload, writtenSummary, "summary.md must retain complete report output")

			stepSummary, err := os.ReadFile(stepSummaryPath)
			require.NoError(t, err)

			if !tc.oversized {
				assert.Equal(t, payload, stepSummary, "small summary must be written verbatim to GITHUB_STEP_SUMMARY")
				return
			}

			assert.Less(t, len(stepSummary), stepSummaryStrictLimitBytes, "GITHUB_STEP_SUMMARY must stay strictly under 600,000 bytes")
			assert.LessOrEqual(t, len(stepSummary), stepSummaryMaxTargetBytes, "GITHUB_STEP_SUMMARY must stay within 512 KiB cap allowance")
			assert.Contains(t, strings.ToLower(string(stepSummary)), "truncat", "GITHUB_STEP_SUMMARY must include a truncation notice")
			assert.Contains(t, string(stepSummary), "summary.md", "GITHUB_STEP_SUMMARY truncation notice must reference summary.md")
		})
	}
}

func buildTestMarkdownSummary(totalBytes int) []byte {
	const header = "# Benchmark Summary\n\n"
	const line = "| metric | value | status |\n"

	var buf bytes.Buffer
	buf.Grow(totalBytes)
	buf.WriteString(header)
	for buf.Len()+len(line) <= totalBytes {
		buf.WriteString(line)
	}
	if remaining := totalBytes - buf.Len(); remaining > 0 {
		if remaining == 1 {
			buf.WriteByte('\n')
		} else {
			buf.WriteString(strings.Repeat("x", remaining-1))
			buf.WriteByte('\n')
		}
	}
	return buf.Bytes()
}
