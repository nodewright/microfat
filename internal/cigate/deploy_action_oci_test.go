package cigate

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestCompositeActionsOCIImageAndDeployRecipes(t *testing.T) {
	t.Parallel()
	repoRoot := filepath.Join("..", "..")
	pin := regexp.MustCompile(`^[^@]+@[0-9a-f]{40}$`)

	for _, name := range []string{"setup-microfat", "pack"} {
		t.Run("action/"+name, func(t *testing.T) {
			t.Parallel()
			actionPath := filepath.Join(repoRoot, ".github", "actions", name, "action.yml")
			raw, err := os.ReadFile(actionPath)
			require.NoError(t, err)
			var action struct {
				Runs struct {
					Using string         `yaml:"using"`
					Steps []workflowStep `yaml:"steps"`
				} `yaml:"runs"`
			}
			require.NoError(t, yaml.Unmarshal(raw, &action))
			assert.Equal(t, "composite", action.Runs.Using)
			require.NotEmpty(t, action.Runs.Steps)
			for _, step := range action.Runs.Steps {
				assert.NotContains(t, step.Run, "${{ inputs.",
					"action %s must bind inputs via env rather than interpolating directly into run", name)
				if name == "setup-microfat" {
					assert.Contains(t, step.Run, "scripts/install.sh")
				}
			}
		})
	}

	t.Run("oci_dockerfile", func(t *testing.T) {
		t.Parallel()
		raw, err := os.ReadFile(filepath.Join(repoRoot, "packaging", "oci", "Dockerfile"))
		require.NoError(t, err)
		text := string(raw)
		assert.Contains(t, text, "FROM scratch")
		assert.Contains(t, text, "USER 65532:65532")
		assert.Contains(t, text, `ENTRYPOINT ["/usr/local/bin/microfat"]`)
		assert.NotContains(t, text, "strip")
		assert.NotContains(t, text, "curl")
		assert.NotContains(t, text, "wget")
	})

	t.Run("oci_image_workflow", func(t *testing.T) {
		t.Parallel()
		w := readWorkflow(t, "oci-image.yml")
		assert.Contains(t, w.On, "release")
		assert.Contains(t, w.On, eventWorkflowDispatch)
		assert.NotContains(t, w.On, eventPullRequest)
		assert.NotContains(t, w.On, "pull_request_target")
		assert.Equal(t, map[string]string{permissionContents: permissionRead}, w.Permissions)

		job, ok := w.Jobs["oci-image"]
		require.True(t, ok)
		checkJobBoundaries(t, job, pin)
		raw, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "oci-image.yml"))
		require.NoError(t, err)
		text := string(raw)
		assert.Contains(t, text, "cosign verify-blob")
		assert.Contains(t, text, "cosign sign --yes")
		assert.Contains(t, text, "actions/attest@")
	})

	t.Run("deploy_recipes_and_hugo_mount", func(t *testing.T) {
		t.Parallel()
		for _, file := range []string{"Dockerfile.scratch", "Dockerfile.distroless"} {
			raw, err := os.ReadFile(filepath.Join(repoRoot, "examples", "deploy", file))
			require.NoError(t, err)
			assert.Contains(t, string(raw), "--format-version 3")
			assert.Contains(t, string(raw), "--prune-redundant")
			assert.Contains(t, string(raw), "--verify")
		}

		k8sRaw, err := os.ReadFile(filepath.Join(repoRoot, "examples", "deploy", "kubernetes-deployment.yaml"))
		require.NoError(t, err)
		var doc map[string]any
		require.NoError(t, yaml.Unmarshal(k8sRaw, &doc))
		k8sText := string(k8sRaw)
		assert.Contains(t, k8sText, "readOnlyRootFilesystem: true")
		assert.Contains(t, k8sText, "runAsNonRoot: true")
		assert.Contains(t, k8sText, "allowPrivilegeEscalation: false")
		assert.Contains(t, k8sText, "emptyDir:")

		hugoRaw, err := os.ReadFile(filepath.Join(repoRoot, "site", "hugo.toml"))
		require.NoError(t, err)
		assert.Contains(t, string(hugoRaw), "../docs/benchmarks/workload-case-studies.md")
	})
}
