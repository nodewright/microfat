package cigate

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDuplicationGateContract(t *testing.T) {
	t.Parallel()

	taskfileBytes, err := os.ReadFile(filepath.Join("..", "..", "Taskfile.yml"))
	require.NoError(t, err)
	taskfile := string(taskfileBytes)
	assert.Contains(t, taskfile, "lint-dupl:")
	assert.Contains(t, taskfile, "- task: lint-dupl")
	assert.Contains(t, taskfile, "./internal/cmd/dupl-check --root .")

	const releaseGate = "gate"
	for _, tc := range []struct {
		workflow string
		job      string
		wantIf   string
	}{
		{workflow: docGateWorkflowCI, job: "lint", wantIf: "steps.changes.outputs.run-code-checks == 'true'"},
		{workflow: relWorkflowFile, job: releaseGate, wantIf: ""},
	} {
		t.Run(tc.workflow+"/"+tc.job, func(t *testing.T) {
			t.Parallel()
			job, ok := readWorkflow(t, tc.workflow).Jobs[tc.job]
			require.True(t, ok, "expected job %q in %s", tc.job, tc.workflow)

			var matched []workflowStep
			for _, step := range job.Steps {
				if step.ID == "dupl-gate" {
					matched = append(matched, step)
				}
			}
			require.Len(t, matched, 1, "%s/%s must define unique step ID dupl-gate", tc.workflow, tc.job)
			step := matched[0]
			assert.Equal(t, "task lint-dupl", step.Run)
			assert.Equal(t, tc.wantIf, step.If)
			assert.Nil(t, step.ContinueOnError)
			assert.Positive(t, step.TimeoutMinutes)
		})
	}
}
