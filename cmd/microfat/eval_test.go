package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/nodewright/microfat/internal/eval"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCLIEval_JSONAndVariantDir(t *testing.T) {
	t.Parallel()
	work := t.TempDir()
	distDir := filepath.Join(work, "dist")
	require.NoError(t, os.MkdirAll(distDir, 0o750))

	stubPath := filepath.Join(work, "rust-stub")
	require.NoError(t, os.WriteFile(stubPath, buildCLIExecutableRustStub(t, "minimal"), 0o755))

	sameDeps := []byte(`{"packages":[{"name":"evalapp","version":"1.0.0","root":true}]}`)
	v1Path := filepath.Join(distDir, "app_v1")
	v3Path := filepath.Join(distDir, "app_v3")
	require.NoError(t, os.WriteFile(v1Path, buildCLIPropAndDepELF(t, 1, sameDeps), 0o755))
	require.NoError(t, os.WriteFile(v3Path, buildCLIPropAndDepELF(t, 4, sameDeps), 0o755))

	// Pure JSON stdout with -v and --skip-exec.
	var stdout, stderr bytes.Buffer
	cmd := newEvalCmd()
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{
		flagStub, stubPath,
		"-v", "v1=" + v1Path,
		"-v", "v3=" + v3Path,
		"--skip-exec",
		flagJSON,
	})
	require.NoError(t, cmd.Execute())
	var rep eval.Report
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &rep), "stdout must contain only valid JSON: %s", stdout.String())
	assert.Len(t, rep.Containers, 3)
	assert.True(t, rep.ExecSkipped)
	assert.Contains(t, stderr.String(), "[eval] Packing Format v2")

	// Text output with --variant-dir.
	stdout.Reset()
	stderr.Reset()
	cmd = newEvalCmd()
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{
		flagStub, stubPath,
		flagVariantDir, distDir,
		"--skip-exec",
	})
	require.NoError(t, cmd.Execute())
	assert.Contains(t, stdout.String(), "Microfat Self-Serve Evaluation")
	assert.Contains(t, stdout.String(), "Format v3 (--prune-redundant)")
}

func TestCLIEval_AutoDiscoveredStubExcludedFromVariantDir(t *testing.T) {
	// Uses t.Setenv("PATH", ...), so must run serially.
	distDir := t.TempDir()
	stubInsideDist := filepath.Join(distDir, "microfat-stub-minimal")
	require.NoError(t, os.WriteFile(stubInsideDist, buildCLIExecutableRustStub(t, "minimal"), 0o755))
	sameDeps := []byte(`{"packages":[{"name":"evalapp","version":"1.0.0","root":true}]}`)
	require.NoError(t, os.WriteFile(filepath.Join(distDir, "app_v1"), buildCLIPropAndDepELF(t, 1, sameDeps), 0o755))
	t.Setenv("PATH", distDir)

	var stdout, stderr bytes.Buffer
	cmd := newEvalCmd()
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{flagVariantDir, distDir, "--skip-exec", flagJSON})
	require.NoError(t, cmd.Execute())
	var rep eval.Report
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &rep))
	assert.Len(t, rep.Variants, 1)
	assert.Equal(t, "v1", rep.Variants[0].Level)
}

func TestCLIEval_AutoDiscoveredStubError(t *testing.T) {
	// Uses t.Setenv("PATH", ...), so must run serially.
	work := t.TempDir()
	binDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "microfat-stub-minimal"), buildCLIExecutableRustStub(t, "minimal"), 0o755))
	v1Path := filepath.Join(work, "app_v1")
	require.NoError(t, os.WriteFile(v1Path, buildCLIPropAndDepELF(t, 1, []byte(`{"packages":[]}`)), 0o755))
	t.Setenv("PATH", binDir)
	var stdout, stderr bytes.Buffer
	cmd := newEvalCmd()
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{"-v", "v1=" + v1Path, "--baseline", "v3"})
	err := cmd.Execute()
	require.ErrorContains(t, err, "baseline level")
	assert.Contains(t, stderr.String(), "Using auto-discovered launcher stub")
}

func TestCLIEval_ValidationErrors(t *testing.T) {
	t.Parallel()
	const sampleVariantArg = "v1=a"
	stubPath := filepath.Join(t.TempDir(), "stub")
	require.NoError(t, os.WriteFile(stubPath, buildCLIExecutableRustStub(t, "minimal"), 0o755))
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"bad_arch", []string{flagArch, "sparc"}, "unsupported target architecture"},
		{"empty_variant_dir", []string{flagVariantDir, "  "}, "cannot be empty"},
		{"dir_and_variant", []string{flagVariantDir, "dist", "-v", sampleVariantArg}, "cannot be combined"},
		{"missing_variants", []string{}, "required"},
		{"missing_dir", []string{flagVariantDir, filepath.Join(t.TempDir(), "nope"), flagStub, stubPath}, "auto-discovering"},
		{"missing_stub", []string{"-v", sampleVariantArg, flagStub, filepath.Join(t.TempDir(), "nostub")}, "launcher stub resolution failed"},
		{"positional_arg", []string{"extra"}, "unknown command"},
		{"zero_startup_runs", []string{"-v", sampleVariantArg, "--startup-runs=0"}, "startup-runs"},
		{"zero_bench_runs", []string{"-v", sampleVariantArg, "--bench-runs=0"}, "bench-runs"},
		{"zero_timeout", []string{"-v", sampleVariantArg, "--timeout=0s"}, "timeout"},
		{"empty_bench_cmd", []string{"-v", sampleVariantArg, "--bench-cmd="}, "bench-cmd"},
		{"blank_bench_cmd", []string{"-v", sampleVariantArg, "--bench-cmd=   "}, "bench-cmd"},
		{"empty_baseline", []string{"-v", sampleVariantArg, "--baseline="}, "baseline"},
		{"blank_baseline", []string{"-v", sampleVariantArg, "--baseline=   "}, "baseline"},
		{"empty_stub", []string{"-v", sampleVariantArg, flagStub + "="}, "flag --stub cannot be empty"},
		{"blank_stub", []string{"-v", sampleVariantArg, flagStub + "=   "}, "flag --stub cannot be empty"},
		{"empty_stub_args", []string{"-v", sampleVariantArg, flagStub, ""}, "flag --stub cannot be empty"},
		{"blank_stub_args", []string{"-v", sampleVariantArg, flagStub, " \t "}, "flag --stub cannot be empty"},
		{"empty_stub_profile", []string{"-v", sampleVariantArg, flagStubProfile + "="}, "flag --stub-profile cannot be empty"},
		{"blank_stub_profile", []string{"-v", sampleVariantArg, flagStubProfile + "=   "}, "flag --stub-profile cannot be empty"},
		{"empty_stub_profile_args", []string{"-v", sampleVariantArg, flagStubProfile, ""}, "flag --stub-profile cannot be empty"},
		{"blank_stub_profile_args", []string{"-v", sampleVariantArg, flagStubProfile, " \t "}, "flag --stub-profile cannot be empty"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cmd := newEvalCmd()
			cmd.SetArgs(tc.args)
			err := cmd.Execute()
			require.Error(t, err)
			assert.ErrorContains(t, err, tc.want)
		})
	}
}
