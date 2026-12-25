package cigate

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEnterpriseHardeningWorkflowsAndMatrix(t *testing.T) {
	t.Parallel()
	pin := regexp.MustCompile(`^[^@]+@[0-9a-f]{40}$`)

	t.Run("fips_compat_workflow", func(t *testing.T) {
		t.Parallel()
		raw, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "fips-compat.yml"))
		require.NoError(t, err)
		assert.Contains(t, string(raw), "concurrency:")
		assert.Contains(t, string(raw), "cancel-in-progress: false")

		w := readWorkflow(t, "fips-compat.yml")
		assert.Contains(t, w.On, "schedule")
		assert.Contains(t, w.On, eventWorkflowDispatch)
		assert.NotContains(t, w.On, eventPullRequest)
		assert.NotContains(t, w.On, "pull_request_target")
		assert.Equal(t, map[string]string{permissionContents: permissionRead}, w.Permissions)

		job, ok := w.Jobs["fips"]
		require.True(t, ok, "fips-compat.yml must define fips job")
		assert.Positive(t, job.Timeout)
		assert.Equal(t, "v1.0.0", job.Env["GOFIPS140"])
		assert.Equal(t, "fips140=only", job.Env["GODEBUG"])
		checkJobBoundaries(t, job, pin)

		var runsTaskFIPS bool
		for _, step := range job.Steps {
			if step.Run == "task test-fips" {
				runsTaskFIPS = true
			}
		}
		assert.True(t, runsTaskFIPS, "fips-compat.yml must execute task test-fips")
	})

	t.Run("fuzz_extended_workflow", func(t *testing.T) {
		t.Parallel()
		raw, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "fuzz-extended.yml"))
		require.NoError(t, err)
		assert.Contains(t, string(raw), "concurrency:")
		assert.Contains(t, string(raw), "cancel-in-progress: false")

		w := readWorkflow(t, "fuzz-extended.yml")
		assert.Contains(t, w.On, "schedule")
		assert.Contains(t, w.On, eventWorkflowDispatch)
		assert.NotContains(t, w.On, eventPullRequest)
		assert.NotContains(t, w.On, "pull_request_target")
		assert.Equal(t, map[string]string{permissionContents: permissionRead}, w.Permissions)

		job, ok := w.Jobs["fuzz-extended"]
		require.True(t, ok, "fuzz-extended.yml must define fuzz-extended job")
		assert.Positive(t, job.Timeout)
		checkJobBoundaries(t, job, pin)

		var runsFuzzWithRegex, uploadsCorpus bool
		for _, step := range job.Steps {
			if step.Run != "" &&
				strings.Contains(step.Run, "^[1-9][0-9]*(s|m)$") &&
				strings.Contains(step.Run, "secs > 180") &&
				strings.Contains(step.Run, "task fuzz FUZZTIME=") {
				runsFuzzWithRegex = true
			}
			if step.If == "${{ failure() }}" && step.With["path"] == "internal/**/testdata/fuzz/**" {
				uploadsCorpus = true
			}
		}
		assert.True(t, runsFuzzWithRegex, "fuzz-extended.yml must validate bounded FUZZTIME and invoke task fuzz")
		assert.True(t, uploadsCorpus, "fuzz-extended.yml must upload crash corpus on failure")
	})

	t.Run("taskfile_and_compliance_matrix", func(t *testing.T) {
		t.Parallel()
		taskfile, err := os.ReadFile(filepath.Join("..", "..", "Taskfile.yml"))
		require.NoError(t, err)
		tfText := string(taskfile)
		assert.Contains(t, tfText, "test-fips:")
		assert.Contains(t, tfText, "GOFIPS140=v1.0.0 GODEBUG=fips140=only")
		for _, pkg := range []string{"./internal/lifecycle", "./internal/installrelease", "./internal/homebrew", "./internal/eval"} {
			assert.Contains(t, tfText, pkg)
		}

		matrix, err := os.ReadFile(filepath.Join("..", "..", "docs", "security-standards-compliance.md"))
		require.NoError(t, err)
		text := string(matrix)
		for _, required := range []string{
			"fips-compat.yml",
			"fuzz-extended.yml",
			"CMVP",
			"sha256_hw",
			"cosign",
			"SELinux",
			"fapolicyd",
			"IMA/EVM",
			"ST_NOEXEC",
			"--microfat:optimize",
			"microfat extract <binary> -o <new-file>",
		} {
			assert.Contains(t, text, required)
		}
	})
}
