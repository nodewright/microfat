package cigate

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestWorkflowsReadGoVersionFromCheckedOutModule(t *testing.T) {
	t.Parallel()
	paths, err := filepath.Glob("../../.github/workflows/*.yml")
	require.NoError(t, err)
	require.NotEmpty(t, paths)
	for _, path := range paths {
		w := readWorkflow(t, filepath.Base(path))
		for name, job := range w.Jobs {
			modulePath := ""
			for _, step := range job.Steps {
				if strings.HasPrefix(step.Uses, "actions/checkout@") {
					root, _ := step.With["path"].(string)
					if modulePath == "" || root == "" {
						modulePath = filepath.Join(root, "go.mod")
					}
				}
				if strings.HasPrefix(step.Uses, "actions/setup-go@") {
					require.Equal(t, modulePath, fmt.Sprint(step.With["go-version-file"]), "%s/%s", path, name)
					require.NotContains(t, step.With, "go-version", "%s/%s", path, name)
				}
			}
		}
	}
}

const (
	permissionRead         = "read"
	permissionWrite        = "write"
	permissionContents     = "contents"
	relWorkflowFile        = "release.yml"
	benchmarksWorkflowFile = "benchmarks.yml"
	buildJobName           = "build"
	runAttemptExpr         = "github.run_attempt"
	nonPushCodeCondition   = "github.event_name != 'push' && needs.lint.outputs.run-code-checks == 'true'"
	prTitleTimeoutMinutes  = 5
	ciTestShardsCondition  = "!cancelled() && needs.lint.result == 'success' && " +
		"needs.lint.outputs.run-code-checks == 'true' && " +
		"((github.event_name == 'push' && needs.gitleaks.result == 'skipped') || " +
		"(github.event_name != 'push' && needs.gitleaks.result == 'success'))"
	ciTestCondition = "!cancelled() && needs.lint.result == 'success' && " +
		"needs.lint.outputs.run-code-checks == 'true' && " +
		"needs.test-shards.result == 'success' && " +
		"((github.event_name == 'push' && needs.gitleaks.result == 'skipped') || " +
		"(github.event_name != 'push' && needs.gitleaks.result == 'success'))"
	// Explicit !cancelled() is required so GitHub Actions' implicit success() does not
	// transitively skip codeql on push when upstream ancestors gitleaks/vulncheck are skipped.
	ciCodeQLCondition = "!cancelled() && needs.lint.result == 'success' && " +
		"((needs.lint.outputs.run-code-checks == 'true' && needs.test.result == 'success') || " +
		"(needs.lint.outputs.run-code-checks == 'false' && needs.test.result == 'skipped'))"
)

type pullRequestTrigger struct {
	Branches []string `yaml:"branches"`
	Types    []string `yaml:"types"`
	Paths    []string `yaml:"paths"`
}

type pushTrigger struct {
	Branches []string `yaml:"branches"`
	Paths    []string `yaml:"paths"`
}

func decodePullRequestTrigger(t *testing.T, w workflow) pullRequestTrigger {
	t.Helper()
	node, ok := w.On[eventPullRequest]
	require.True(t, ok, "expected pull_request trigger")
	var trigger pullRequestTrigger
	require.NoError(t, node.Decode(&trigger))
	return trigger
}

func decodePushTrigger(t *testing.T, w workflow) pushTrigger {
	t.Helper()
	node, ok := w.On[eventPush]
	require.True(t, ok, "expected push trigger")
	var trigger pushTrigger
	require.NoError(t, node.Decode(&trigger))
	return trigger
}

type workflow struct {
	On          map[string]yaml.Node   `yaml:"on"`
	Permissions map[string]string      `yaml:"permissions"`
	Jobs        map[string]workflowJob `yaml:"jobs"`
	Concurrency struct {
		Group            string `yaml:"group"`
		CancelInProgress any    `yaml:"cancel-in-progress"`
	} `yaml:"concurrency"`
}

type workflowJob struct {
	Permissions map[string]string `yaml:"permissions"`
	Name        string            `yaml:"name"`
	Needs       yaml.Node         `yaml:"needs"`
	If          string            `yaml:"if"`
	Uses        string            `yaml:"uses"`
	Timeout     int               `yaml:"timeout-minutes"`
	Outputs     map[string]string `yaml:"outputs"`
	With        map[string]any    `yaml:"with"`
	Environment struct {
		Name string `yaml:"name"`
		URL  string `yaml:"url"`
	} `yaml:"environment"`
	Env      map[string]string `yaml:"env"`
	Steps    []workflowStep    `yaml:"steps"`
	Strategy struct {
		FailFast *bool `yaml:"fail-fast"`
		Matrix   struct {
			Include []map[string]string `yaml:"include"`
			Arch    []string            `yaml:"arch"`
			Shard   []int               `yaml:"shard"`
		} `yaml:"matrix"`
	} `yaml:"strategy"`
}

type workflowStep struct {
	ID              string            `yaml:"id"`
	Name            string            `yaml:"name"`
	If              string            `yaml:"if"`
	Uses            string            `yaml:"uses"`
	Run             string            `yaml:"run"`
	With            map[string]any    `yaml:"with"`
	TimeoutMinutes  int               `yaml:"timeout-minutes"`
	ContinueOnError *bool             `yaml:"continue-on-error"`
	Env             map[string]string `yaml:"env"`
}

func readWorkflow(t *testing.T, name string) workflow {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", name))
	require.NoError(t, err)
	var result workflow
	require.NoError(t, yaml.Unmarshal(data, &result))
	return result
}

func needs(t *testing.T, job workflowJob) []string {
	t.Helper()
	if job.Needs.Kind == 0 {
		return nil
	}
	if job.Needs.Kind == yaml.ScalarNode {
		return []string{job.Needs.Value}
	}
	var result []string
	require.NoError(t, job.Needs.Decode(&result))
	return result
}

func TestWorkflowDependencyContract(t *testing.T) {
	t.Parallel()
	w := readWorkflow(t, "ci.yml")
	complete := w.Jobs["complete"]
	assert.Equal(t, "CI Complete", complete.Name)
	assert.Equal(t, "always()", complete.If)
	assert.ElementsMatch(t, RequiredJobs(), needs(t, complete))
	var jobs []string
	for name := range w.Jobs {
		if name != "complete" {
			jobs = append(jobs, name)
		}
	}
	assert.ElementsMatch(t, RequiredJobs(), jobs, "every job must be accounted for by the aggregate")
	assert.NotContains(t, w.Jobs, "pr-lint", "PR title validation belongs in standalone pr-title.yml")
	assert.Empty(t, w.Jobs["lint"].If)
	assert.Equal(t, "github.event_name != 'push'", w.Jobs["gitleaks"].If)
	assert.Equal(t, nonPushCodeCondition, w.Jobs["vulncheck"].If)
	assert.ElementsMatch(t, []string{handoffLintJob}, needs(t, w.Jobs["vulncheck"]))

	shardsJob := w.Jobs["test-shards"]
	assert.ElementsMatch(t, []string{handoffLintJob, "gitleaks"}, needs(t, shardsJob))
	assert.Equal(t, ciTestShardsCondition, shardsJob.If)
	require.NotNil(t, shardsJob.Strategy.FailFast)
	assert.False(t, *shardsJob.Strategy.FailFast)
	assert.Equal(t, []int{0, 1, 2}, shardsJob.Strategy.Matrix.Shard)

	assert.Equal(t, "Unit Tests & Coverage Gate (>= 95%)", w.Jobs["test"].Name)
	assert.ElementsMatch(t, []string{handoffLintJob, "gitleaks", "test-shards"}, needs(t, w.Jobs["test"]))
	assert.Equal(t, ciTestCondition, w.Jobs["test"].If)
	assert.Equal(t, ciCodeQLCondition, w.Jobs["codeql"].If)
	for _, name := range PushBaselineJobs() {
		job := w.Jobs[name]
		if len(needs(t, job)) > 0 {
			assert.Contains(t, job.If, "!cancelled()",
				"push baseline job %s with upstream needs must override implicit success() transitive skip", name)
		}
	}
	assert.ElementsMatch(t, []string{"lint", "test", "build"}, needs(t, w.Jobs["homebrew"]))
	assert.Equal(t, nonPushCodeCondition, w.Jobs["homebrew"].If)
	for _, name := range []string{"gobra", "contracts", "fuzz", "formal", "rust"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.ElementsMatch(t, []string{handoffLintJob}, needs(t, w.Jobs[name]))
			assert.Equal(t, nonPushCodeCondition, w.Jobs[name].If)
		})
	}
	assert.Equal(t, nonPushCodeCondition+" && inputs.failure_probe != 'skip'", w.Jobs["integration"].If)
	for _, name := range []string{
		"integration", "dx", "build", "benchmark-smoke", "kernel", "codeql", "installer", "mounts", "qemu", "runtime",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.ElementsMatch(t, []string{"lint", "test"}, needs(t, w.Jobs[name]))
			if name != "codeql" && name != "integration" {
				assert.Equal(t, nonPushCodeCondition, w.Jobs[name].If)
			}
		})
	}
}

func TestOnlySharedCIAndTitleWorkflowHandlePullRequests(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob(filepath.Join("..", "..", ".github", "workflows", "*.yml"))
	require.NoError(t, err)
	expectedBranches := []string{"main", "fix/**", "feat/**"}
	for _, path := range files {
		base := filepath.Base(path)
		t.Run(base, func(t *testing.T) {
			t.Parallel()
			w := readWorkflow(t, base)
			_, pr := w.On[eventPullRequest]
			wantPR := base == "ci.yml" || base == "pr-title.yml" || base == "docs-pages.yml"
			assert.Equal(t, wantPR, pr, "only shared CI, docs-pages, and standalone PR title validation may handle pull_request")
			assert.NotContains(t, w.On, "pull_request_target", "untrusted PR code must not receive privileged target events")
		})
	}

	ci := readWorkflow(t, "ci.yml")
	ciPR := decodePullRequestTrigger(t, ci)
	assert.Equal(t, expectedBranches, ciPR.Branches)
	assert.ElementsMatch(t, []string{"opened", "synchronize", "reopened"}, ciPR.Types)
	assert.NotContains(t, ciPR.Types, "edited", "PR metadata edits must not restart full CI")

	pages := readWorkflow(t, "docs-pages.yml")
	pagesPR := decodePullRequestTrigger(t, pages)
	assert.Equal(t, expectedBranches, pagesPR.Branches)
	assert.ElementsMatch(t, []string{"opened", "synchronize", "reopened"}, pagesPR.Types)
	assert.Contains(t, pagesPR.Paths, "examples/demo/README.md")
	assert.Contains(t, pagesPR.Paths, "go.mod")
	pagesPush := decodePushTrigger(t, pages)
	assert.Equal(t, []string{"main"}, pagesPush.Branches)
	assert.Contains(t, pagesPush.Paths, "examples/demo/README.md")
	assert.Contains(t, pagesPush.Paths, "go.mod")
	assert.Contains(t, pages.On, eventWorkflowDispatch)
	assert.NotContains(t, pages.On, "pull_request_target")

	title := readWorkflow(t, "pr-title.yml")
	assert.Len(t, title.On, 1, "pr-title.yml must only trigger on pull_request")
	titlePR := decodePullRequestTrigger(t, title)
	assert.Equal(t, expectedBranches, titlePR.Branches)
	assert.ElementsMatch(t, []string{"opened", "edited", "reopened", "synchronize"}, titlePR.Types)
	assert.Equal(t, map[string]string{"pull-requests": permissionRead}, title.Permissions)
	assert.Equal(t, "${{ github.workflow }}-${{ github.ref }}", title.Concurrency.Group)
	assert.Equal(t, true, title.Concurrency.CancelInProgress)
	require.Len(t, title.Jobs, 1)
	job, ok := title.Jobs["pr-lint"]
	require.True(t, ok)
	assert.Equal(t, "Validate Conventional PR Title", job.Name)
	assert.Empty(t, job.If)
	assert.Equal(t, prTitleTimeoutMinutes, job.Timeout)
	require.Len(t, job.Steps, 1)
	assert.True(t, strings.HasPrefix(job.Steps[0].Uses, "amannn/action-semantic-pull-request@"))
	assert.Empty(t, job.Steps[0].If)
	assert.Equal(t, false, job.Steps[0].With["requireScope"])
}

func TestReusableStagesCannotSilentlySkip(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, job string
		matrix    int
	}{
		{"benchmark-smoke.yml", "smoke", 0}, {"benchmark-kernel.yml", "kernel", 3}, {"codeql.yml", "analyze", 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			w := readWorkflow(t, test.name)
			assert.Contains(t, w.On, "workflow_call")
			require.Len(t, w.Jobs, 1)
			job, ok := w.Jobs[test.job]
			require.True(t, ok)
			assert.Empty(t, job.If, "only the caller may classify whether a stage is required")
			assert.Empty(t, needs(t, job))
			if test.matrix > 0 {
				require.NotNil(t, job.Strategy.FailFast)
				assert.False(t, *job.Strategy.FailFast)
				assert.Len(t, job.Strategy.Matrix.Include, test.matrix)
			}
			assert.NotEqual(t, "${{ github.workflow }}-${{ github.ref }}", w.Concurrency.Group, "callee must not cancel CI")
		})
	}
}

func TestCIExecutionBoundaries(t *testing.T) {
	t.Parallel()
	pin := regexp.MustCompile(`^[^@]+@[0-9a-f]{40}$`)
	for _, name := range []string{"ci.yml", "pr-title.yml", "docs-pages.yml", "benchmark-smoke.yml", "benchmark-kernel.yml",
		"codeql.yml", "scorecard.yml"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := readWorkflow(t, name)
			if name == "pr-title.yml" {
				assert.Equal(t, map[string]string{"pull-requests": permissionRead}, w.Permissions)
			} else {
				assert.Equal(t, permissionRead, w.Permissions["contents"])
			}
			for _, job := range w.Jobs {
				checkJobBoundaries(t, job, pin)
			}
		})
	}
}

func checkJobBoundaries(t *testing.T, job workflowJob, pin *regexp.Regexp) {
	t.Helper()
	if job.Uses != "" {
		assert.Contains(t, []string{"./.github/workflows/benchmark-smoke.yml",
			"./.github/workflows/benchmark-kernel.yml", "./.github/workflows/codeql.yml"}, job.Uses)
		return
	} // Reusable jobs are checked at their own execution boundary.
	assert.Positive(t, job.Timeout, "every executing job needs an explicit timeout")
	for _, step := range job.Steps {
		if step.Uses == "" {
			continue
		}
		if strings.HasPrefix(step.Uses, "./.github/actions/") {
			actionPath := filepath.Join("..", "..", filepath.FromSlash(strings.TrimPrefix(step.Uses, "./")), "action.yml")
			require.FileExists(t, actionPath)
			checkLocalActionPins(t, actionPath, pin)
			continue // Local code is bound to the checkout commit; nested third-party actions must still be SHA-pinned.
		}
		assert.Regexp(t, pin, step.Uses, "actions must use full commit pins")
		if strings.HasPrefix(step.Uses, "actions/checkout@") {
			assert.Equal(t, false, step.With["persist-credentials"], "untrusted subprocesses must not inherit checkout credentials")
		}
	}
}

func checkLocalActionPins(t *testing.T, actionPath string, pin *regexp.Regexp) {
	t.Helper()
	data, err := os.ReadFile(actionPath)
	require.NoError(t, err)
	var action struct {
		Runs struct {
			Steps []workflowStep `yaml:"steps"`
		} `yaml:"runs"`
	}
	require.NoError(t, yaml.Unmarshal(data, &action))
	for _, step := range action.Runs.Steps {
		if step.Uses == "" {
			continue
		}
		assert.Regexp(t, pin, step.Uses, "actions inside %s must use full commit pins", actionPath)
	}
}

func TestSharedToolchainAction(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("../../.github/actions/toolchain-config/action.yml")
	require.NoError(t, err)
	var action struct {
		Outputs map[string]struct{ Value string }
		Runs    struct {
			Using string
			Steps []workflowStep
		}
	}
	require.NoError(t, yaml.Unmarshal(data, &action))
	require.Equal(t, "composite", action.Runs.Using)
	require.Len(t, action.Runs.Steps, 1)
	step := action.Runs.Steps[0]
	require.Equal(t, "pins", step.ID)
	require.Empty(t, step.Uses)
	require.Contains(t, step.Run, "source .config/tool-versions.env")
	require.Equal(t, "${{ steps.pins.outputs.codecov }}", action.Outputs["codecov"].Value)
	require.Contains(t, step.Run, `echo "codecov=$CODECOV_VERSION"`)
}

func TestCrossArchRustTestJobsInstallBothMuslTargets(t *testing.T) {
	t.Parallel()
	const (
		setupRustAction = "./.github/actions/setup-rust"
		ciWorkflowFile  = "ci.yml"
		releaseGateJob  = "gate"
		targetAMD64Musl = "x86_64-unknown-linux-musl"
		targetARM64Musl = "aarch64-unknown-linux-musl"
	)
	expectedTargets := []string{targetAMD64Musl, targetARM64Musl}
	checks := []struct {
		workflow string
		job      string
	}{
		{ciWorkflowFile, "test-shards"},
		{ciWorkflowFile, "build"},
		{ciWorkflowFile, "installer"},
		{ciWorkflowFile, "qemu"},
		{ciWorkflowFile, "integration"},
		{relWorkflowFile, releaseGateJob},
		{relWorkflowFile, "goreleaser"},
	}

	workflows := map[string]workflow{
		ciWorkflowFile:  readWorkflow(t, ciWorkflowFile),
		relWorkflowFile: readWorkflow(t, relWorkflowFile),
	}

	for _, tc := range checks {
		t.Run(tc.workflow+"/"+tc.job, func(t *testing.T) {
			t.Parallel()
			w := workflows[tc.workflow]
			job, ok := w.Jobs[tc.job]
			require.True(t, ok, "missing job %s in %s", tc.job, tc.workflow)

			var setupStep *workflowStep
			for i := range job.Steps {
				if job.Steps[i].Uses == setupRustAction {
					setupStep = &job.Steps[i]
					break
				}
			}
			require.NotNil(t, setupStep, "job %s/%s must invoke %s", tc.workflow, tc.job, setupRustAction)
			rawTargets, hasTargets := setupStep.With["targets"]
			require.True(t, hasTargets, "job %s/%s must explicitly set setup-rust targets", tc.workflow, tc.job)
			targets := strings.Fields(fmt.Sprint(rawTargets))
			for _, want := range expectedTargets {
				assert.Contains(t, targets, want, "job %s/%s missing Rust target %s", tc.workflow, tc.job, want)
			}
		})
	}
}

func TestCodeQLCoversActionsGoAndRust(t *testing.T) {
	t.Parallel()
	const (
		codeqlWorkflow = "codeql.yml"
		setupRustStep  = "./.github/actions/setup-rust"
		codeqlInitPref = "github/codeql-action/init@"
	)
	w := readWorkflow(t, codeqlWorkflow)
	job, ok := w.Jobs["analyze"]
	require.True(t, ok, "codeql.yml must define analyze job")

	expectedModes := map[string]string{
		"actions": "none",
		"go":      "manual",
		"rust":    "none",
	}
	seen := make(map[string]string, len(job.Strategy.Matrix.Include))
	for _, entry := range job.Strategy.Matrix.Include {
		seen[entry["language"]] = entry["build-mode"]
	}
	assert.Equal(t, expectedModes, seen)

	rustSetupIdx := -1
	toolchainSelectIdx := -1
	initIdx := -1
	for i, step := range job.Steps {
		if step.Uses == setupRustStep {
			rustSetupIdx = i
			assert.Contains(t, step.If, "matrix.language == 'rust'")
			assert.Contains(t, fmt.Sprint(step.With["components"]), "rust-src")
		}
		if step.Name == "Select pinned Rust toolchain for CodeQL" {
			toolchainSelectIdx = i
			assert.Contains(t, step.If, "matrix.language == 'rust'")
			assert.Contains(t, step.Run, "RUSTUP_TOOLCHAIN=")
		}
		if strings.HasPrefix(step.Uses, codeqlInitPref) {
			initIdx = i
		}
	}
	require.NotEqual(t, -1, rustSetupIdx, "codeql.yml must install pinned Rust toolchain")
	require.NotEqual(t, -1, toolchainSelectIdx, "codeql.yml must select RUST_VERSION before CodeQL init")
	require.NotEqual(t, -1, initIdx, "codeql.yml must invoke codeql-action/init")
	assert.Less(t, rustSetupIdx, initIdx)
	assert.Less(t, toolchainSelectIdx, initIdx)
}

func TestDocsPagesWorkflowContract(t *testing.T) {
	t.Parallel()
	const (
		pagesGateCondition = "github.event_name != 'pull_request'"
		deployPagesPin     = "actions/deploy-pages@368f82528645a54fb793d4d04e342629a3f51346"
	)

	w := readWorkflow(t, "docs-pages.yml")
	assert.Equal(t, map[string]string{permissionContents: permissionRead}, w.Permissions)

	build, ok := w.Jobs[buildJobName]
	require.True(t, ok, "docs-pages.yml must define build job")
	assert.Positive(t, build.Timeout)
	assert.Equal(t, map[string]string{permissionContents: permissionRead}, build.Permissions)

	var foundBuildRun, foundConfigure, foundUpload bool
	for _, step := range build.Steps {
		if strings.Contains(step.Run, "task docs-build") {
			foundBuildRun = true
		}
		if strings.HasPrefix(step.Uses, "actions/configure-pages@") {
			foundConfigure = true
			assert.Equal(t, pagesGateCondition, step.If)
		}
		if strings.HasPrefix(step.Uses, "actions/upload-pages-artifact@") {
			foundUpload = true
			assert.Equal(t, pagesGateCondition, step.If)
		}
	}
	assert.True(t, foundBuildRun, "docs-pages.yml build job must run task docs-build")
	assert.True(t, foundConfigure, "docs-pages.yml build job must invoke actions/configure-pages")
	assert.True(t, foundUpload, "docs-pages.yml build job must invoke actions/upload-pages-artifact")

	deploy, ok := w.Jobs["deploy"]
	require.True(t, ok, "docs-pages.yml must define deploy job")
	assert.Positive(t, deploy.Timeout)
	assert.Equal(t, []string{buildJobName}, needs(t, deploy))
	assert.Equal(t, "github.event_name == 'push' || (github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main')", deploy.If)
	assert.Equal(t, map[string]string{
		"pages":    permissionWrite,
		"id-token": permissionWrite,
	}, deploy.Permissions)
	assert.Equal(t, "github-pages", deploy.Environment.Name)

	var foundDeploy bool
	for _, step := range deploy.Steps {
		if step.Uses == deployPagesPin {
			foundDeploy = true
		}
	}
	assert.True(t, foundDeploy, "docs-pages.yml deploy job must invoke %s", deployPagesPin)
}

func TestWorkflowsDoNotUseRetiredUbuntu24Runners(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob(filepath.Join("..", "..", ".github", "workflows", "*.yml"))
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, path := range files {
		base := filepath.Base(path)
		t.Run(base, func(t *testing.T) {
			t.Parallel()
			data, readErr := os.ReadFile(path)
			require.NoError(t, readErr)
			assert.NotContains(t, string(data), "ubuntu-24.04", "%s must use ubuntu-26.04 runners", base)
		})
	}
}

func TestBenchmarksAndReleaseHardeningContracts(t *testing.T) {
	t.Parallel()

	bench := readWorkflow(t, benchmarksWorkflowFile)
	pp, ok := bench.Jobs["parallel-pack"]
	require.True(t, ok, "benchmarks.yml must define parallel-pack job")
	var hasToolchain, hasRust bool
	for _, step := range pp.Steps {
		if step.Uses == "./.github/actions/toolchain-config" {
			hasToolchain = true
		}
		if step.Uses == "./.github/actions/setup-rust" {
			hasRust = true
		}
	}
	assert.True(t, hasToolchain, "benchmarks.yml parallel-pack must run ./.github/actions/toolchain-config")
	assert.True(t, hasRust, "benchmarks.yml parallel-pack must install pinned Rust toolchain")

	rel := readWorkflow(t, "release.yml")
	for jobName, job := range rel.Jobs {
		for _, step := range job.Steps {
			if strings.HasPrefix(step.Uses, "actions/checkout@") {
				assert.Equal(t, false, step.With["persist-credentials"],
					"release.yml job %s checkout must set persist-credentials: false", jobName)
			}
		}
	}
	rustJob, ok := rel.Jobs["rust"]
	require.True(t, ok, "release.yml must define rust job")
	var hasQEMUSetup, hasQEMURequired bool
	for _, step := range rustJob.Steps {
		if strings.Contains(step.Run, "scripts/acquire-qemu.sh") {
			hasQEMUSetup = true
		}
		if strings.Contains(step.Run, "MICROFAT_RUST_AARCH64_QEMU_REQUIRED=1") {
			hasQEMURequired = true
		}
	}
	assert.True(t, hasQEMUSetup, "release.yml rust job must acquire authenticated QEMU")
	assert.True(t, hasQEMURequired, "release.yml rust job must enforce MICROFAT_RUST_AARCH64_QEMU_REQUIRED=1")
}

func TestSingleProducerArtifactHandoffsSurviveFailedJobReruns(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		workflow     string
		producerJob  string
		consumerJob  string
		outputKey    string
		artifactExpr string
		downloadExpr string
	}{
		{
			workflow:     docGateWorkflowCI,
			producerJob:  buildJobName,
			consumerJob:  "homebrew",
			outputKey:    "snapshot-artifact",
			artifactExpr: "snapshot-validation-${{ github.run_id }}-${{ github.run_attempt }}",
			downloadExpr: "${{ needs.build.outputs.snapshot-artifact }}",
		},
		{
			workflow:     benchmarksWorkflowFile,
			producerJob:  "verify-release",
			consumerJob:  "publish-evidence",
			outputKey:    "evidence-artifact",
			artifactExpr: "verified-hosted-evidence-${{ github.run_id }}-${{ github.run_attempt }}",
			downloadExpr: "${{ needs.verify-release.outputs.evidence-artifact }}",
		},
	} {
		t.Run(tc.workflow+"/"+tc.producerJob+"->"+tc.consumerJob, func(t *testing.T) {
			t.Parallel()
			w := readWorkflow(t, tc.workflow)
			producer, ok := w.Jobs[tc.producerJob]
			require.True(t, ok, "missing producer job %s", tc.producerJob)
			assert.Equal(t, tc.artifactExpr, producer.Outputs[tc.outputKey])

			uploaded := false
			for _, step := range producer.Steps {
				if strings.HasPrefix(step.Uses, "actions/upload-artifact@") && step.With["name"] == tc.artifactExpr {
					uploaded = true
					break
				}
			}
			assert.True(t, uploaded, "producer job %s must upload %s", tc.producerJob, tc.artifactExpr)

			consumer, ok := w.Jobs[tc.consumerJob]
			require.True(t, ok, "missing consumer job %s", tc.consumerJob)
			downloaded := false
			for _, step := range consumer.Steps {
				if strings.HasPrefix(step.Uses, "actions/download-artifact@") {
					downloaded = true
					assert.Equal(t, tc.downloadExpr, step.With["name"])
					assert.NotContains(t, fmt.Sprint(step.With["name"]), runAttemptExpr)
				}
			}
			assert.True(t, downloaded, "consumer job %s must download producer output", tc.consumerJob)
		})
	}

	for _, wfName := range []string{docGateWorkflowCI, relWorkflowFile, "runtime-qualification.yml", benchmarksWorkflowFile} {
		t.Run(wfName+"/no_attempt_scoped_single_downloads", func(t *testing.T) {
			t.Parallel()
			w := readWorkflow(t, wfName)
			for jobName, job := range w.Jobs {
				for _, step := range job.Steps {
					if !strings.HasPrefix(step.Uses, "actions/download-artifact@") {
						continue
					}
					if nameVal, hasName := step.With["name"]; hasName {
						assert.NotContains(t, fmt.Sprint(nameVal), runAttemptExpr,
							"%s/%s single-producer download must read producer output", wfName, jobName)
					}
				}
			}
		})
	}
}

func TestReleasePublicationWiresOCIPublish(t *testing.T) {
	t.Parallel()

	expectedPermissions := map[string]string{
		permissionContents: permissionRead,
		"packages":         permissionWrite,
		"id-token":         permissionWrite,
		"attestations":     permissionWrite,
	}

	finalize := readWorkflow(t, "release-finalize.yml")
	publishJob, ok := finalize.Jobs["publish"]
	require.True(t, ok, "release-finalize.yml must define publish job")
	assert.NotEmpty(t, publishJob.Outputs["release_tag"],
		"release-finalize.yml publish job must export release_tag output")
	assert.NotEmpty(t, publishJob.Outputs["promote_latest"],
		"release-finalize.yml publish job must export promote_latest output")

	benchmarks := readWorkflow(t, benchmarksWorkflowFile)
	publishEvidenceJob, ok := benchmarks.Jobs["publish-evidence"]
	require.True(t, ok, "benchmarks.yml must define publish-evidence job")
	assert.NotEmpty(t, publishEvidenceJob.Outputs["promote_latest"],
		"benchmarks.yml publish-evidence job must export promote_latest output")
	assert.NotContains(t, publishEvidenceJob.If, "!contains(github.ref_name, '-')",
		"benchmarks.yml publish-evidence must stay enabled for prerelease tags")

	for _, tc := range []struct {
		workflow      string
		needJob       string
		stableGate    string
		plusGate      string
		requireTagRef bool
		versionExpr   string
		tagLatestExpr string
	}{
		{
			workflow:      "release-finalize.yml",
			needJob:       "publish",
			stableGate:    "!contains(needs.publish.outputs.release_tag, '-')",
			plusGate:      "!contains(needs.publish.outputs.release_tag, '+')",
			versionExpr:   "${{ needs.publish.outputs.release_tag }}",
			tagLatestExpr: "${{ needs.publish.outputs.promote_latest == 'true' }}",
		},
		{
			workflow:      benchmarksWorkflowFile,
			needJob:       "publish-evidence",
			stableGate:    "!contains(github.ref_name, '-')",
			plusGate:      "!contains(github.ref_name, '+')",
			requireTagRef: true,
			versionExpr:   "${{ github.ref_name }}",
			tagLatestExpr: "${{ needs.publish-evidence.outputs.promote_latest == 'true' }}",
		},
	} {
		t.Run(tc.workflow, func(t *testing.T) {
			t.Parallel()
			w := readWorkflow(t, tc.workflow)
			job, exists := w.Jobs["publish-oci"]
			require.True(t, exists, "%s must define publish-oci job", tc.workflow)
			assert.Equal(t, []string{tc.needJob}, needs(t, job))
			assert.Equal(t, "./.github/workflows/oci-image.yml", job.Uses)
			assert.Contains(t, job.If, tc.stableGate)
			assert.Contains(t, job.If, tc.plusGate)
			if tc.requireTagRef {
				assert.Contains(t, job.If, "startsWith(github.ref, 'refs/tags/v')")
			}
			assert.Equal(t, expectedPermissions, job.Permissions)
			assert.Equal(t, tc.versionExpr, job.With["version"])
			assert.Equal(t, true, job.With["push"])
			tagLatest, hasTagLatest := job.With["tag_latest"]
			require.True(t, hasTagLatest, "%s publish-oci must set tag_latest", tc.workflow)
			assert.Equal(t, tc.tagLatestExpr, tagLatest)
		})
	}
}
