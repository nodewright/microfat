package cigate

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/nodewright/microfat/internal/toolpins"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestDependabotConfiguration(t *testing.T) {
	t.Parallel()
	const minUpdates = 4

	data, err := os.ReadFile(filepath.Join("..", "..", ".github", "dependabot.yml"))
	require.NoError(t, err)

	var cfg struct {
		Version int `yaml:"version"`
		Updates []struct {
			Ecosystem   string   `yaml:"package-ecosystem"`
			Directory   string   `yaml:"directory"`
			Directories []string `yaml:"directories"`
			Allow       []struct {
				DependencyType string `yaml:"dependency-type"`
			} `yaml:"allow"`
		} `yaml:"updates"`
	}
	require.NoError(t, yaml.Unmarshal(data, &cfg))
	require.Equal(t, 2, cfg.Version)
	require.GreaterOrEqual(t, len(cfg.Updates), minUpdates)

	byEco := make(map[string]struct {
		dirs  []string
		allow []string
	})
	for _, u := range cfg.Updates {
		var dirs []string
		if u.Directory != "" {
			dirs = append(dirs, u.Directory)
		}
		dirs = append(dirs, u.Directories...)
		var allow []string
		for _, a := range u.Allow {
			allow = append(allow, a.DependencyType)
		}
		assert.NotContains(t, byEco, u.Ecosystem, "duplicate ecosystem entry %s", u.Ecosystem)
		byEco[u.Ecosystem] = struct {
			dirs  []string
			allow []string
		}{dirs: dirs, allow: allow}
	}

	const allDeps = "all"
	gomod := byEco["gomod"]
	assert.ElementsMatch(t, []string{"/", "/examples/runtimeinfo/*"}, gomod.dirs)
	assert.Contains(t, gomod.allow, allDeps)

	actions := byEco["github-actions"]
	assert.ElementsMatch(t, []string{"/", "/.github/actions/*"}, actions.dirs)

	dockerCfg := byEco["docker"]
	assert.ElementsMatch(t, []string{"/scripts/fixtures", "/examples/deploy"}, dockerCfg.dirs)

	cargo := byEco["cargo"]
	assert.Equal(t, []string{"/rust"}, cargo.dirs)
	assert.NotContains(t, cargo.dirs, "/rust/fuzz", "rust/fuzz uses ../ parent path dependency and belongs in Renovate")
	assert.Contains(t, cargo.allow, allDeps)
}

func TestRenovateAndToolchainPinsContract(t *testing.T) {
	t.Parallel()

	renovateRaw, err := os.ReadFile(filepath.Join("..", "..", "renovate.json5"))
	require.NoError(t, err)
	renovate := string(renovateRaw)

	assert.Regexp(t, regexp.MustCompile(`dependencyDashboard:\s*\{\s*enabled:\s*true`), renovate)
	assert.NotRegexp(t, regexp.MustCompile(`dependencyDashboard:\s*true`), renovate)

	for _, requiredFragment := range []string{
		`'/^go\\.mod$/'`,
		`'/^examples\\/runtimeinfo\\/(prometheus|opentelemetry)\\/go\\.mod$/'`,
		`'/^benchmarks\\/testdata\\/go\\.mod$/'`,
		`'/^docs\\/go\\.mod$/'`,
		`'/^rust\\/go\\.mod$/'`,
		`'/^site\\/go\\.mod$/'`,
		`minimumGroupSize: 9`,
		`'z3-linux-amd64'`,
		`'verus-linux'`,
		`'cargo-audit-linux'`,
		`'cargo-deny-linux'`,
		`depNameTemplate: 'Z3Prover/z3'`,
		`depNameTemplate: 'verus-lang/verus'`,
		`depNameTemplate: 'rustsec/rustsec'`,
		`depNameTemplate: 'EmbarkStudios/cargo-deny'`,
		`datasourceTemplate: 'custom.verus-linux'`,
		`groupName: 'verus-lang/verus'`,
		`depNameTemplate: 'model-checking/kani'`,
		`depNameTemplate: 'ghcr.io/viperproject/gobra'`,
		`depNameTemplate: 'leanprover/lean4'`,
		`depNameTemplate: 'libfuzzer-sys'`,
		`depNameTemplate: 'Homebrew/brew'`,
	} {
		assert.Contains(t, renovate, requiredFragment)
	}
	for _, excludedRepo := range toolpins.ManagedPairedDigestRepos {
		assert.NotContains(t, renovate, "depNameTemplate: '"+excludedRepo+"'",
			"paired-digest tool %s must be excluded from Renovate customManagers", excludedRepo)
	}

	pinsRaw, err := os.ReadFile(filepath.Join("..", "..", ".config", "tool-versions.env"))
	require.NoError(t, err)
	pins := parseEnvLines(string(pinsRaw))

	assert.Regexp(t, regexp.MustCompile(`^v\d+\.\d+@sha256:[0-9a-f]{64}$`), pins["GOBRA_LINUX_AMD64"])
	assert.Regexp(t, regexp.MustCompile(`^z3-\d+\.\d+\.\d+@[0-9a-f]{64}$`), pins["Z3_LINUX_AMD64"])
	assert.Regexp(t, regexp.MustCompile(`^\d+\.\d+$`), pins["Z3_LINUX_AMD64_GLIBC"])
	assert.Regexp(t, regexp.MustCompile(`^kani-\d+\.\d+\.\d+@[0-9a-f]{64}$`), pins["KANI_LINUX_AMD64"])
	assert.Regexp(t, regexp.MustCompile(`^v\d+\.\d+\.\d+\.\d+\.[0-9a-f]+@[0-9a-f]{64}$`), pins["VERUS_LINUX_AMD64"])
	assert.Regexp(t, regexp.MustCompile(`^v\d+\.\d+\.\d+\.\d+\.[0-9a-f]+@[0-9a-f]{64}$`), pins["VERUS_LINUX_ARM64"])
	assert.Regexp(t, regexp.MustCompile(`^\d+\.\d+\.\d+@[0-9a-f]{64}$`), pins["CARGO_DENY_LINUX_AMD64"])
	assert.Regexp(t, regexp.MustCompile(`^\d+\.\d+\.\d+@[0-9a-f]{64}$`), pins["CARGO_DENY_LINUX_ARM64"])
	assert.Regexp(t, regexp.MustCompile(`^v\d+\.\d+\.\d+@[0-9a-f]{64}$`), pins["HUGO_LINUX_AMD64"])
	assert.Regexp(t, regexp.MustCompile(`^v\d+\.\d+\.\d+@[0-9a-f]{64}$`), pins["HUGO_LINUX_ARM64"])
	assert.Regexp(t, regexp.MustCompile(`^v\d+\.\d+\.\d+@[0-9a-f]{40}$`), pins["HEXTRA_SOURCE"])
	assert.Regexp(t, regexp.MustCompile(`^[0-9a-f]{64}$`), pins["HEXTRA_TARBALL_SHA256"])
	assert.Regexp(t, regexp.MustCompile(`^\d+\.\d+\.\d+@[0-9a-f]{64}$`), pins["MERMAID_JS"])
	assert.Regexp(t, regexp.MustCompile(`^\d+\.\d+\.\d+@[0-9a-f]{64}$`), pins["CHARTJS_JS"])
	assert.Contains(t, string(pinsRaw), "# renovate: datasource=docker depName=ghcr.io/viperproject/gobra")
	assert.Contains(t, string(pinsRaw), "# renovate: datasource=github-release-attachments depName=gohugoio/hugo")
	assert.Contains(t, string(pinsRaw), "# renovate: datasource=custom.z3-linux-amd64 depName=Z3Prover/z3")
	assert.Contains(t, string(pinsRaw), "# renovate: datasource=custom.verus-linux depName=verus-lang/verus")
	assert.Contains(t, string(pinsRaw), "# renovate: datasource=custom.cargo-audit-linux depName=rustsec/rustsec")
	assert.Contains(t, string(pinsRaw), "# renovate: datasource=custom.cargo-deny-linux depName=EmbarkStudios/cargo-deny")
	assert.Contains(t, string(pinsRaw), "# managed-by: tool-pin-updates.yml")
	for key := range toolpins.ManagedPairedDigestKeys {
		if key == "HEXTRA_TARBALL_SHA256" {
			assert.Regexp(
				t,
				regexp.MustCompile(`(?m)^# managed-by: tool-pin-updates\.yml.*\nHEXTRA_SOURCE=.*\nHEXTRA_TARBALL_SHA256=`),
				string(pinsRaw),
			)
			continue
		}
		assert.Regexp(
			t,
			regexp.MustCompile(`(?m)^# managed-by: tool-pin-updates\.yml.*\n`+regexp.QuoteMeta(key)+`=`),
			string(pinsRaw),
			"key %s must declare # managed-by: tool-pin-updates.yml ownership", key,
		)
	}
}

func parseEnvLines(content string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		key, val, ok := strings.Cut(trimmed, "=")
		if ok {
			out[strings.TrimSpace(key)] = strings.TrimSpace(val)
		}
	}
	return out
}

func TestPairedDigestUpdateWorkflowContract(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "tool-pin-updates.yml"))
	require.NoError(t, err)

	var wf struct {
		On          map[string]any    `yaml:"on"`
		Permissions map[string]string `yaml:"permissions"`
		Jobs        map[string]struct {
			RunsOn string `yaml:"runs-on"`
			Steps  []struct {
				Run string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	require.NoError(t, yaml.Unmarshal(raw, &wf))
	assert.Contains(t, wf.On, "schedule")
	assert.Contains(t, wf.On, "workflow_dispatch")
	assert.NotContains(t, wf.On, "pull_request")
	assert.NotContains(t, wf.On, "pull_request_target")
	assert.Equal(t, map[string]string{"contents": "read"}, wf.Permissions)

	checkJob, ok := wf.Jobs["check"]
	require.True(t, ok, "tool-pin-updates.yml must define check job")
	assert.Equal(t, "ubuntu-26.04", checkJob.RunsOn)
	var runsCheckUpdates bool
	for _, step := range checkJob.Steps {
		if strings.Contains(step.Run, "--check-updates") {
			runsCheckUpdates = true
		}
	}
	assert.True(t, runsCheckUpdates, "tool-pin-updates.yml must run --check-updates")
}

func TestToolPinGateWiringAndStaticContract(t *testing.T) {
	t.Parallel()

	repoRoot := filepath.Join("..", "..")
	require.NoError(t, toolpins.CheckStatic(repoRoot))

	taskfileRaw, err := os.ReadFile(filepath.Join(repoRoot, "Taskfile.yml"))
	require.NoError(t, err)
	taskfile := string(taskfileRaw)
	assert.Contains(t, taskfile, "lint-pins:")
	assert.Contains(t, taskfile, "refresh-tool-pin:")
	assert.Contains(t, taskfile, "- task: lint-pins")
	assert.Contains(t, taskfile, "./internal/cmd/tool-pin-check")

	ci := readWorkflow(t, "ci.yml")
	var foundLintPins, foundVerifyChanged, foundIncludeCosign bool
	for _, step := range ci.Jobs[handoffLintJob].Steps {
		if strings.Contains(step.Run, "task lint-pins") {
			foundLintPins = true
		}
		if strings.Contains(step.Run, "--verify-upstream") && strings.Contains(step.Run, "--changed-from") {
			foundVerifyChanged = true
		}
		if strings.Contains(step.Run, "--include-cosign") {
			foundIncludeCosign = true
		}
	}
	assert.True(t, foundLintPins, "ci.yml lint job must run task lint-pins")
	assert.True(t, foundVerifyChanged, "ci.yml lint job must verify changed pins upstream on PRs")
	assert.True(t, foundIncludeCosign, "ci.yml lint job must pass --include-cosign when scripts/install.sh changes")
}
