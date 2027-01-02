package cigate

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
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
					assert.Contains(t, step.Run, "../../../scripts/install.sh")
					assert.Contains(t, step.Run, "--bin-dir")
					assert.Contains(t, step.Run, "--store-dir")
					assert.Contains(t, step.Run, "--system")
					assert.Regexp(t, regexp.MustCompile(`EUID\}?\s*(==|-eq)\s*0`), step.Run)
					assert.Regexp(t, regexp.MustCompile(`realpath\s+-m\s+.*install_root`), step.Run)
					assert.NotContains(t, step.Run, "mkdir -p")
					assert.NotContains(t, step.Run, "--root")
				}
				if name == "pack" {
					assert.Contains(t, step.Run, "validate_bool")
					assert.Contains(t, step.Run, "tr '[:space:]'")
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
		assert.Contains(t, w.On, "workflow_call")
		assert.Contains(t, w.On, eventWorkflowDispatch)
		assert.NotContains(t, w.On, eventPullRequest)
		assert.NotContains(t, w.On, "pull_request_target")
		assert.Equal(t, map[string]string{permissionContents: permissionRead}, w.Permissions)

		job, ok := w.Jobs["oci-image"]
		require.True(t, ok)
		assert.Contains(t, job.If, "!github.event.release.prerelease")
		assert.Contains(t, job.If, "!contains(github.event.release.tag_name, '-')")
		assert.Contains(t, job.If, "!contains(github.event.release.tag_name, '+')")
		checkJobBoundaries(t, job, pin)
		var stageStep, buildStep *workflowStep
		for i := range job.Steps {
			switch job.Steps[i].ID {
			case "stage":
				stageStep = &job.Steps[i]
			case buildJobName:
				buildStep = &job.Steps[i]
			}
		}
		require.NotNil(t, stageStep, "oci-image.yml must define stage step")
		require.NotNil(t, buildStep, "oci-image.yml must define build step")
		assert.Contains(t, stageStep.Run, "gh release view")
		assert.Contains(t, stageStep.Run, "gh api --paginate")
		assert.Contains(t, stageStep.Run, "isDraft")
		assert.Contains(t, stageStep.Run, "isImmutable")
		assert.Contains(t, stageStep.Run, "--certificate-github-workflow-sha")
		assert.NotContains(t, stageStep.Run, "n != 2")
		assert.Regexp(t, regexp.MustCompile(`(?s)awk\b.*(==\s*1.*==\s*1|!=\s*1.*!=\s*1)`), stageStep.Run)
		assert.Equal(t, "${{ steps.stage.outputs.tag_latest }}", buildStep.Env["TAG_LATEST"])
		raw, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "oci-image.yml"))
		require.NoError(t, err)
		text := string(raw)
		assert.Contains(t, text, "concurrency:")
		assert.Contains(t, text, "cosign verify-blob")
		assert.Contains(t, text, "cosign sign --yes")
		assert.Contains(t, text, "actions/attest@")
		assert.Contains(t, text, "push-to-registry: true")
		assert.Contains(t, text, `jq -er '.["containerimage.digest"]'`)
		assert.NotContains(t, text, "actions/setup-go@")
		assert.NotContains(t, text, "buildx create --use --name microfat-oci || true")
	})

	t.Run("deploy_recipes_and_hugo_mount", func(t *testing.T) {
		t.Parallel()
		bareTargetArch := regexp.MustCompile(`(?m)^\s*ARG\s+TARGETARCH\s*$`)
		for _, file := range []string{"Dockerfile.scratch", "Dockerfile.distroless"} {
			raw, err := os.ReadFile(filepath.Join(repoRoot, "examples", "deploy", file))
			require.NoError(t, err)
			text := string(raw)
			assert.Regexp(t, bareTargetArch, text, "%s must declare bare ARG TARGETARCH", file)
			assert.NotContains(t, text, "ARG TARGETARCH=", "%s must not default TARGETARCH inline", file)
			assertPinnedDockerfileBaseImages(t, file, text)
			assert.Contains(t, text, `--arch "${TARGETARCH}"`)
			assert.Contains(t, text, "--format-version 3")
			assert.Contains(t, text, "--prune-redundant")
			assert.Contains(t, text, "--verify")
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
		assert.Contains(t, k8sText, "--microfat:prewarm")
		assert.Contains(t, k8sText, "/var/cache/microfat/cache")
		assert.NotContains(t, k8sText, "--plan")
		assert.NotContains(t, k8sText, "--max-payload-bytes")

		hugoRaw, err := os.ReadFile(filepath.Join(repoRoot, "site", "hugo.toml"))
		require.NoError(t, err)
		assert.Contains(t, string(hugoRaw), "../docs/benchmarks/workload-case-studies.md")
		assert.Contains(t, string(hugoRaw), `path = "/benchmarks/workload-case-studies"`)
	})
}

func assertPinnedDockerfileBaseImages(t *testing.T, file, text string) {
	t.Helper()
	digestPin := regexp.MustCompile(`^[^@]+@sha256:[0-9a-f]{64}$`)
	stageAliases := make(map[string]bool)
	nonScratchFrom := 0

	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || !strings.EqualFold(fields[0], "FROM") {
			continue
		}
		idx := 1
		for idx < len(fields) && strings.HasPrefix(fields[idx], "--") {
			idx++
		}
		require.Less(t, idx, len(fields), "%s has malformed FROM line %q", file, line)
		imageRef := fields[idx]
		if !strings.EqualFold(imageRef, "scratch") && !stageAliases[strings.ToLower(imageRef)] {
			nonScratchFrom++
			assert.Regexp(t, digestPin, imageRef,
				"%s non-scratch FROM %q must be pinned with @sha256:<64-hex>", file, imageRef)
		}
		for pos := idx + 1; pos+1 < len(fields); pos++ {
			if strings.EqualFold(fields[pos], "AS") {
				stageAliases[strings.ToLower(fields[pos+1])] = true
				break
			}
		}
	}
	assert.Positive(t, nonScratchFrom, "%s must contain at least one non-scratch FROM stage", file)
}
