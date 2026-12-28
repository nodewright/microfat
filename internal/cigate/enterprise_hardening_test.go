package cigate

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

const fuzzScriptFieldCount = 2

type fuzzTarget struct {
	pkg    string
	target string
}

func (f fuzzTarget) String() string {
	return fmt.Sprintf("%s/%s", f.pkg, f.target)
}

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

func TestFuzzTargetCoverageAndWorkflowMatrix(t *testing.T) {
	t.Parallel()
	repoRoot := filepath.Join("..", "..")
	internalRoot := filepath.Join(repoRoot, "internal")

	discovered := discoverInternalFuzzTargets(t, internalRoot)
	registered := parseFuzzScriptTargets(t, filepath.Join(repoRoot, "scripts", "fuzz.sh"))

	t.Run("scripts_fuzz_sh_exact_1_to_1_coverage", func(t *testing.T) {
		t.Parallel()
		var missing []string
		for target := range discovered {
			if !registered[target] {
				missing = append(missing, target.String())
			}
		}
		var extra []string
		for target := range registered {
			if !discovered[target] {
				extra = append(extra, target.String())
			}
		}
		slices.Sort(missing)
		slices.Sort(extra)

		assert.Empty(t, missing, "scripts/fuzz.sh is missing internal/ Fuzz targets")
		assert.Empty(t, extra, "scripts/fuzz.sh registers Fuzz targets not found under internal/")
	})

	t.Run("fuzz_extended_package_matrix_sharding", func(t *testing.T) {
		t.Parallel()
		raw, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "fuzz-extended.yml"))
		require.NoError(t, err)

		var matrixWF struct {
			Jobs map[string]struct {
				Env      map[string]string `yaml:"env"`
				Strategy struct {
					FailFast *bool `yaml:"fail-fast"`
					Matrix   struct {
						Package []string `yaml:"package"`
					} `yaml:"matrix"`
				} `yaml:"strategy"`
				Steps []workflowStep `yaml:"steps"`
			} `yaml:"jobs"`
		}
		require.NoError(t, yaml.Unmarshal(raw, &matrixWF))

		job, ok := matrixWF.Jobs["fuzz-extended"]
		require.True(t, ok, "fuzz-extended.yml must define fuzz-extended job")
		require.NotNil(t, job.Strategy.FailFast, "fuzz-extended job must configure strategy.fail-fast")
		assert.False(t, *job.Strategy.FailFast, "fuzz-extended strategy.fail-fast must be false")

		pkgSet := make(map[string]bool)
		for target := range discovered {
			pkgSet[target.pkg] = true
		}
		discoveredPackages := make([]string, 0, len(pkgSet))
		for pkg := range pkgSet {
			discoveredPackages = append(discoveredPackages, pkg)
		}
		slices.Sort(discoveredPackages)

		matrixSet := make(map[string]bool, len(job.Strategy.Matrix.Package))
		for _, pkg := range job.Strategy.Matrix.Package {
			assert.False(t, matrixSet[pkg], "duplicate package %q in fuzz-extended strategy.matrix.package", pkg)
			matrixSet[pkg] = true
		}
		assert.ElementsMatch(t, discoveredPackages, job.Strategy.Matrix.Package,
			"fuzz-extended strategy.matrix.package must cover all discovered internal fuzz packages")

		var hasMatrixFuzzPackageEnv, hasMatrixArtifactName bool
		for _, step := range job.Steps {
			if strings.Contains(step.Run, "task fuzz FUZZTIME=") {
				if job.Env["FUZZ_PACKAGE"] == "${{ matrix.package }}" ||
					step.Env["FUZZ_PACKAGE"] == "${{ matrix.package }}" {
					hasMatrixFuzzPackageEnv = true
				}
			}
			if strings.HasPrefix(step.Uses, "actions/upload-artifact@") &&
				step.With["path"] == "internal/**/testdata/fuzz/**" {
				artifactName, _ := step.With["name"].(string)
				if strings.Contains(artifactName, "${{ matrix.package }}") {
					hasMatrixArtifactName = true
				}
			}
		}
		assert.True(t, hasMatrixFuzzPackageEnv,
			"fuzz-extended.yml must pass FUZZ_PACKAGE: ${{ matrix.package }} to task fuzz")
		assert.True(t, hasMatrixArtifactName,
			"fuzz-extended.yml must include ${{ matrix.package }} in upload-artifact name")
	})
}

func discoverInternalFuzzTargets(t *testing.T, internalRoot string) map[fuzzTarget]bool {
	t.Helper()
	fset := token.NewFileSet()
	discovered := make(map[fuzzTarget]bool)

	err := filepath.WalkDir(internalRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}

		file, parseErr := parser.ParseFile(fset, path, nil, 0)
		if parseErr != nil {
			return parseErr
		}
		testingIdent, imported := resolveTestingImportIdent(file)
		if !imported {
			return nil
		}

		relDir, relErr := filepath.Rel(internalRoot, filepath.Dir(path))
		if relErr != nil {
			return relErr
		}
		pkg := filepath.ToSlash(relDir)

		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Type == nil {
				continue
			}
			if !strings.HasPrefix(fn.Name.Name, "Fuzz") || !isTestingFFunc(fn.Type, testingIdent) {
				continue
			}
			entry := fuzzTarget{pkg: pkg, target: fn.Name.Name}
			require.False(t, discovered[entry], "duplicate fuzz target %s", entry)
			discovered[entry] = true
		}
		return nil
	})
	require.NoError(t, err)
	require.NotEmpty(t, discovered, "expected at least one Fuzz*(*testing.F) target under internal/")
	return discovered
}

func resolveTestingImportIdent(file *ast.File) (string, bool) {
	for _, imp := range file.Imports {
		if imp.Path == nil || imp.Path.Value != `"testing"` {
			continue
		}
		if imp.Name == nil {
			return "testing", true
		}
		switch imp.Name.Name {
		case "_":
			return "", false
		case ".":
			return "", true
		default:
			return imp.Name.Name, true
		}
	}
	return "", false
}

func isTestingFFunc(ft *ast.FuncType, testingIdent string) bool {
	if ft.Results != nil && len(ft.Results.List) > 0 {
		return false
	}
	if ft.Params == nil || len(ft.Params.List) != 1 {
		return false
	}
	param := ft.Params.List[0]
	if len(param.Names) > 1 {
		return false
	}
	star, ok := param.Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	if testingIdent == "" {
		ident, isIdent := star.X.(*ast.Ident)
		return isIdent && ident.Name == "F"
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkgIdent, ok := sel.X.(*ast.Ident)
	return ok && pkgIdent.Name == testingIdent && sel.Sel.Name == "F"
}

func parseFuzzScriptTargets(t *testing.T, scriptPath string) map[fuzzTarget]bool {
	t.Helper()
	raw, err := os.ReadFile(scriptPath)
	require.NoError(t, err)

	lines := strings.Split(string(raw), "\n")
	inTargets := false
	foundTargetsBlock := false
	targets := make(map[fuzzTarget]bool)

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !inTargets {
			if strings.Contains(trimmed, "<<'TARGETS'") || strings.Contains(trimmed, "<<TARGETS") {
				inTargets = true
				foundTargetsBlock = true
			}
			continue
		}
		if trimmed == "TARGETS" {
			inTargets = false
			break
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		require.Len(t, fields, fuzzScriptFieldCount, "unexpected scripts/fuzz.sh target line: %q", line)
		entry := fuzzTarget{pkg: fields[0], target: fields[1]}
		require.False(t, targets[entry], "duplicate scripts/fuzz.sh target: %s", entry)
		targets[entry] = true
	}

	require.True(t, foundTargetsBlock, "scripts/fuzz.sh must define TARGETS heredoc")
	require.False(t, inTargets, "scripts/fuzz.sh TARGETS heredoc must be terminated")
	require.NotEmpty(t, targets, "scripts/fuzz.sh must register at least one fuzz target")
	return targets
}
