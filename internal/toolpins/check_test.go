package toolpins

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckStaticRepository(t *testing.T) {
	t.Parallel()
	repoRoot := filepath.Join("..", "..")
	require.NoError(t, CheckStatic(repoRoot))
}

func TestCheckStaticRejectsInvalidRoot(t *testing.T) {
	t.Parallel()
	err := CheckStatic(filepath.Join(t.TempDir(), "does-not-exist"))
	require.Error(t, err)

	filePath := filepath.Join(t.TempDir(), "file.txt")
	require.NoError(t, os.WriteFile(filePath, []byte("x"), 0o644))
	err = CheckStatic(filePath)
	require.ErrorContains(t, err, "not a directory")
}

func TestCheckStaticRejectsPinAndConfigMutations(t *testing.T) {
	t.Parallel()
	repoRoot := filepath.Join("..", "..")

	baseEnv, err := os.ReadFile(filepath.Join(repoRoot, toolVersionsRelPath))
	require.NoError(t, err)
	baseRenovate, err := os.ReadFile(filepath.Join(repoRoot, renovateRelPath))
	require.NoError(t, err)
	baseZ3Script, err := os.ReadFile(filepath.Join(repoRoot, installZ3RelPath))
	require.NoError(t, err)
	baseBootScript, err := os.ReadFile(filepath.Join(repoRoot, installBootRelPath))
	require.NoError(t, err)

	setupTree := func(t *testing.T, env, ren, z3s, boot string) string {
		t.Helper()
		dir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(dir, ".config"), 0o755))
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "scripts"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, toolVersionsRelPath), []byte(env), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(dir, renovateRelPath), []byte(ren), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(dir, installZ3RelPath), []byte(z3s), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(dir, installBootRelPath), []byte(boot), 0o644))
		return dir
	}

	cases := []struct {
		name      string
		mutate    func(env, ren, z3s, boot string) (string, string, string, string)
		wantError string
	}{
		{
			name: "cosign_using_unverified_github_release_attachments",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env = strings.Replace(
					env,
					"# renovate: datasource=github-release-attachments depName=sigstore/cosign",
					"# renovate: datasource=github-release-attachments depName=evil/sidecar",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "outside verified allowlist",
		},
		{
			name: "managed_paired_digest_key_carries_renovate_annotation",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env = strings.Replace(
					env,
					"# managed-by: tool-pin-updates.yml (paired archive SHA-256; run: task refresh-tool-pin TOOL=hextra)",
					"# renovate: datasource=github-tags depName=imfing/hextra",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "must not carry a # renovate annotation",
		},
		{
			name: "archive_pin_non_attachment_renovate_datasource",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env = strings.Replace(
					env,
					"# renovate: datasource=github-release-attachments depName=sigstore/cosign",
					"# renovate: datasource=github-releases depName=sigstore/cosign",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "digest-pinned archives require github-release-attachments or a verified custom.* datasource",
		},
		{
			name: "custom_datasource_undefined",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env = strings.Replace(
					env,
					"# renovate: datasource=custom.verus-linux depName=verus-lang/verus",
					"# renovate: datasource=custom.missing depName=verus-lang/verus",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "referenced datasource custom.missing is not defined in customDatasources",
		},
		{
			name: "custom_datasource_missing_registry_url",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				ren = strings.Replace(
					ren,
					"defaultRegistryUrlTemplate: 'https://api.github.com/repos/verus-lang/verus/releases?per_page=30',",
					"defaultRegistryUrlTemplate: '',",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: `customDatasources["verus-linux"] must define defaultRegistryUrlTemplate`,
		},
		{
			name: "custom_datasource_missing_digest_projection",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				re := regexp.MustCompile(`('verus-linux':[^[]*\[\s*\n\s*)[^\n]+`)
				ren = re.ReplaceAllString(ren, `${1}'{"releases":[{"version":"v0.1.0"}]}',`)
				return env, ren, z3s, boot
			},
			wantError: `transformTemplates must extract SHA-256 digest via "sha256:"`,
		},
		{
			name: "z3_custom_manager_missing_autoreplace_digest",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				ren = strings.Replace(ren, "@{{{newDigest}}}", "@stale", 1)
				return env, ren, z3s, boot
			},
			wantError: "must capture both currentValue and currentDigest",
		},
		{
			name: "custom_manager_missing_digest_capture",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				old := `VERUS_LINUX_(?<arch>AMD64|ARM64)=(?<currentValue>v0\\.\\d{4}\\.\\d{2}\\.\\d{2}\\.[0-9a-f]+)@(?<currentDigest>[a-f0-9]{64})`
				repl := `VERUS_LINUX_(?<arch>AMD64|ARM64)=(?<currentValue>v0\\.\\d{4}\\.\\d{2}\\.\\d{2}\\.[0-9a-f]+)@[a-f0-9]{64}`
				ren = strings.Replace(ren, old, repl, 1)
				return env, ren, z3s, boot
			},
			wantError: "must capture both currentValue and currentDigest",
		},
		{
			name: "z3_glibc_not_adjacent_to_z3_pin",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env = strings.Replace(
					env,
					"Z3_LINUX_AMD64_GLIBC=2.43",
					"# separator comment\nZ3_LINUX_AMD64_GLIBC=2.43",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "Z3_LINUX_AMD64_GLIBC must immediately follow Z3_LINUX_AMD64",
		},
		{
			name: "paired_custom_datasource_missing_group_name",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				ren = strings.Replace(ren, "groupName: 'verus-lang/verus',\n", "", 1)
				return env, ren, z3s, boot
			},
			wantError: "paired-arch custom datasource pin VERUS_LINUX_AMD64 (custom.verus-linux verus-lang/verus) lacks groupName packageRule",
		},
		{
			name: "custom_manager_datasource_template_mismatch",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				ren = strings.Replace(ren, "datasourceTemplate: 'custom.verus-linux',", "datasourceTemplate: 'github-releases',", 1)
				return env, ren, z3s, boot
			},
			wantError: "mismatched datasourceTemplate",
		},
		{
			name: "hardcoded_glibc_2_39_in_install_z3",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				z3s = strings.ReplaceAll(z3s, "${Z3_LINUX_AMD64_GLIBC}", "2.39")
				z3s += "\n# z3-5.4.2-x64-glibc-2.39.zip\n"
				return env, ren, z3s, boot
			},
			wantError: "glibc-2.39",
		},
		{
			name: "z3_glibc_missing",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env = strings.Replace(env, "Z3_LINUX_AMD64_GLIBC=2.43\n", "", 1)
				return env, ren, z3s, boot
			},
			wantError: "missing required pin Z3_LINUX_AMD64_GLIBC",
		},
		{
			name: "z3_glibc_invalid_format",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env = strings.Replace(env, "Z3_LINUX_AMD64_GLIBC=2.43", "Z3_LINUX_AMD64_GLIBC=2.43.1", 1)
				return env, ren, z3s, boot
			},
			wantError: "failed format validation",
		},
		{
			name: "z3_glibc_has_renovate_annotation",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env = strings.Replace(
					env,
					"Z3_LINUX_AMD64_GLIBC=2.43",
					"# renovate: datasource=github-releases depName=Z3Prover/z3\nZ3_LINUX_AMD64_GLIBC=2.43",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "must not carry a # renovate annotation",
		},
		{
			name: "all_zero_sha256_rejected",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env = mutateEnvPin(t, env, "Z3_LINUX_AMD64", func(v string) string {
					ver, _, _ := strings.Cut(v, "@")
					return ver + "@" + strings.Repeat("0", sha256HexLen)
				})
				return env, ren, z3s, boot
			},
			wantError: "all-zero SHA-256 digest",
		},
		{
			name: "all_zero_git_commit_rejected",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env = mutateEnvPin(t, env, "HEXTRA_SOURCE", func(v string) string {
					tag, _, _ := strings.Cut(v, "@")
					return tag + "@" + strings.Repeat("0", gitSHALen)
				})
				return env, ren, z3s, boot
			},
			wantError: "all-zero commit SHA",
		},
		{
			name: "all_zero_raw_sha256_and_oci_rejected",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env = mutateEnvPin(t, env, "HEXTRA_TARBALL_SHA256", func(_ string) string {
					return strings.Repeat("0", sha256HexLen)
				})
				env = mutateEnvPin(t, env, "GOBRA_LINUX_AMD64", func(v string) string {
					tag, _, _ := strings.Cut(v, "@sha256:")
					return tag + "@sha256:" + strings.Repeat("0", sha256HexLen)
				})
				return env, ren, z3s, boot
			},
			wantError: "all-zero OCI digest",
		},
		{
			name: "paired_arch_version_mismatch",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env = mutateEnvPin(t, env, "CARGO_DENY_LINUX_ARM64", func(v string) string {
					_, sha, _ := strings.Cut(v, "@")
					return "0.0.1@" + sha
				})
				return env, ren, z3s, boot
			},
			wantError: "paired cargo-deny pins mismatch",
		},
		{
			name: "unclassified_key_rejected",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env += "\nUNKNOWN_EXTRA_PIN=1.0.0\n"
				return env, ren, z3s, boot
			},
			wantError: "unclassified pin key UNKNOWN_EXTRA_PIN",
		},
		{
			name: "bad_pin_format_rejected",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env = mutateEnvPin(t, env, "TASK_VERSION", func(_ string) string { return "invalid" })
				return env, ren, z3s, boot
			},
			wantError: "failed format validation",
		},
		{
			name: "duplicate_key_rejected",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env += "\nTASK_VERSION=3.55.0\n"
				return env, ren, z3s, boot
			},
			wantError: "duplicate pin key TASK_VERSION",
		},
		{
			name: "blank_line_after_renovate_comment",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				env = strings.Replace(
					env,
					"# renovate: datasource=github-releases depName=go-task/task\nTASK_VERSION=",
					"# renovate: datasource=github-releases depName=go-task/task\n\nTASK_VERSION=",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "blank line after # renovate annotation",
		},
		{
			name: "bootstrap_cosign_drift",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				re := regexp.MustCompile(`(readonly cosign_amd64=')[^']+(')`)
				boot = re.ReplaceAllString(boot, "${1}v0.0.1@"+strings.Repeat("a", sha256HexLen)+"${2}")
				return env, ren, z3s, boot
			},
			wantError: "disagrees with .config/tool-versions.env COSIGN_LINUX_AMD64",
		},
		{
			name: "bootstrap_cosign_missing_annotation",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				boot = strings.Replace(
					boot,
					"    # renovate: datasource=github-release-attachments depName=sigstore/cosign\n    readonly cosign_amd64=",
					"    # plain comment\n    readonly cosign_amd64=",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "missing # renovate annotation before cosign_amd64",
		},
		{
			name: "renovate_dashboard_disabled",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				ren = strings.Replace(ren, "enabled: true", "enabled: false", 1)
				return env, ren, z3s, boot
			},
			wantError: "dependencyDashboard.enabled must be true",
		},
		{
			name: "renovate_includes_managed_paired_digest_repo",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				ren = strings.Replace(
					ren,
					"depNameTemplate: 'model-checking/kani',",
					"depNameTemplate: 'imfing/hextra',",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "must exclude paired-digest repo \"imfing/hextra\"",
		},
		{
			name: "renovate_matchstring_mentions_managed_repo",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				ren = strings.Replace(
					ren,
					"depName=model-checking/kani",
					"depName=imfing/hextra",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "matchStrings must exclude paired-digest repo \"imfing/hextra\"",
		},
		{
			name: "renovate_digest_manager_missing_currentDigest",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				ren = strings.Replace(
					ren,
					"(?<currentDigest>[a-f0-9]{40})",
					"[a-f0-9]{40}",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "without capturing both currentValue and currentDigest",
		},
		{
			name: "renovate_digest_pin_lacks_pinDigests_rule",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				ren = strings.Replace(
					ren,
					"matchPackageNames: ['Homebrew/brew'],\n      pinDigests: true,",
					"matchPackageNames: ['Homebrew/brew'],\n      pinDigests: false,",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "lacks pinDigests: true packageRule",
		},
		{
			name: "renovate_attachment_missing_digest_capture",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				ren = strings.Replace(ren, "(?<currentDigest>[a-f0-9]{64})", "[a-f0-9]{64}", 1)
				return env, ren, z3s, boot
			},
			wantError: "must capture both currentValue and currentDigest",
		},
		{
			name: "renovate_unmatched_env_entry",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				ren = strings.Replace(ren, "KANI_LINUX_AMD64", "OTHER_VAR", 1)
				return env, ren, z3s, boot
			},
			wantError: "is not matched by any customManager",
		},
		{
			name: "renovate_invalid_json5",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				return env, "{not-valid-json5", z3s, boot
			},
			wantError: "parsing renovate.json5",
		},
		{
			name: "renovate_unverified_attachment_custom_manager",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				ren = strings.Replace(
					ren,
					"depNameTemplate: 'model-checking/kani',\n      datasourceTemplate: 'github-release-attachments',",
					"depNameTemplate: 'evil/sidecar',\n      datasourceTemplate: 'github-release-attachments',",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "uses github-release-attachments for unverified repo",
		},
		{
			name: "renovate_invalid_regex_in_custom_manager",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				ren = strings.Replace(
					ren,
					"KANI_LINUX_AMD64",
					"KANI_LINUX_(((",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "invalid matchString regex",
		},
		{
			name: "bootstrap_cosign_missing_var",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				boot = strings.Replace(boot, "readonly cosign_amd64=", "readonly cosign_other=", 1)
				return env, ren, z3s, boot
			},
			wantError: "missing readonly cosign_amd64 pin",
		},
		{
			name: "bootstrap_cosign_wrong_dep_annotation",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				boot = strings.Replace(
					boot,
					"    # renovate: datasource=github-release-attachments depName=sigstore/cosign\n    readonly cosign_amd64=",
					"    # renovate: datasource=github-release-attachments depName=other/repo\n    readonly cosign_amd64=",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "unexpected renovate annotation for cosign_amd64",
		},
		{
			name: "bootstrap_cosign_bad_renovate_field",
			mutate: func(env, ren, z3s, boot string) (string, string, string, string) {
				boot = strings.Replace(
					boot,
					"    # renovate: datasource=github-release-attachments depName=sigstore/cosign\n    readonly cosign_amd64=",
					"    # renovate: broken\n    readonly cosign_amd64=",
					1,
				)
				return env, ren, z3s, boot
			},
			wantError: "invalid renovate annotation field",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			env, ren, z3s, boot := tc.mutate(string(baseEnv), string(baseRenovate), string(baseZ3Script), string(baseBootScript))
			require.True(t,
				env != string(baseEnv) || ren != string(baseRenovate) || z3s != string(baseZ3Script) || boot != string(baseBootScript),
				"mutation %s produced no change", tc.name)
			dir := setupTree(t, env, ren, z3s, boot)
			checkErr := CheckStatic(dir)
			require.Error(t, checkErr)
			assert.Contains(t, checkErr.Error(), tc.wantError)
		})
	}
}

func TestParseEnvEntriesEdgeCases(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		content string
		wantErr string
	}{
		{
			name:    "consecutive_renovate_comments",
			content: "# renovate: datasource=github-releases depName=a/b\n# renovate: datasource=github-releases depName=c/d\nFOO=1.0.0\n",
			wantErr: "consecutive # renovate annotations",
		},
		{
			name:    "comment_between_renovate_and_assignment",
			content: "# renovate: datasource=github-releases depName=a/b\n# explanatory\nFOO=1.0.0\n",
			wantErr: "comment between # renovate annotation and assignment",
		},
		{
			name:    "trailing_renovate_comment",
			content: "TASK_VERSION=3.55.0\n# renovate: datasource=github-releases depName=a/b",
			wantErr: "trailing # renovate annotation",
		},
		{
			name:    "invalid_assignment_line",
			content: "NOT_AN_ASSIGNMENT\n",
			wantErr: "invalid assignment line",
		},
		{
			name:    "empty_value",
			content: "TASK_VERSION=\n",
			wantErr: "empty key or value",
		},
		{
			name:    "invalid_renovate_field",
			content: "# renovate: brokenfield\nTASK_VERSION=3.55.0\n",
			wantErr: "invalid renovate annotation field",
		},
		{
			name:    "missing_depName",
			content: "# renovate: datasource=github-releases\nTASK_VERSION=3.55.0\n",
			wantErr: "must specify datasource and depName",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, err := parseEnvEntries(tc.content)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestCheckStaticMissingRepoFilesAndJSON5Helpers(t *testing.T) {
	t.Parallel()

	for _, missing := range []string{toolVersionsRelPath, renovateRelPath, installZ3RelPath, installBootRelPath} {
		t.Run("missing_"+missing, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(dir, ".config"), 0o755))
			require.NoError(t, os.MkdirAll(filepath.Join(dir, "scripts"), 0o755))
			for _, rel := range []string{toolVersionsRelPath, renovateRelPath, installZ3RelPath, installBootRelPath} {
				if rel == missing {
					continue
				}
				require.NoError(t, os.WriteFile(filepath.Join(dir, filepath.FromSlash(rel)), []byte("x"), 0o644))
			}
			err := CheckStatic(dir)
			require.Error(t, err)
			assert.Contains(t, err.Error(), missing)
		})
	}

	_, err := resolveWithinRoot(t.TempDir(), "../escape")
	require.ErrorContains(t, err, "escapes repository root")

	_, err = resolveWithinRoot(t.TempDir(), "/abs/escape")
	require.ErrorContains(t, err, "escapes repository root")

	norm := json5ToJSON(`{"a": "hello \"world\" // keep", 'b': true, c: [1, 2, ], d: 'x\'y', // trailing
}`)
	assert.Contains(t, norm, `"a": "hello \"world\" // keep"`)
	assert.Contains(t, norm, `"b": true`)
	assert.Contains(t, norm, `"c": [1, 2 ]`)

	// Unterminated single- and double-quoted strings should still terminate cleanly.
	assert.Equal(t, `"abc"`, json5ToJSON(`'abc`))
	assert.Equal(t, `"abc`, json5ToJSON(`"abc`))

	// validateBootstrapCosign when readonly cosign_amd64 appears on line 1 without annotation.
	errs := validateBootstrapCosign(map[string]envEntry{}, "readonly cosign_amd64='v3.1.6@"+strings.Repeat("a", sha256HexLen)+"'\n")
	require.NotEmpty(t, errs)
	assert.Contains(t, errs[0].Error(), "missing # renovate annotation before cosign_amd64")

	// readRepoFile rejects escaping paths and oversized files.
	tmpRoot := t.TempDir()
	_, err = readRepoFile(tmpRoot, "../outside")
	require.ErrorContains(t, err, "escapes repository root")

	bigPath := filepath.Join(tmpRoot, "oversized.env")
	require.NoError(t, os.WriteFile(bigPath, []byte("x"), 0o644))
	require.NoError(t, os.Truncate(bigPath, maxConfigFileBytes+1))
	_, err = readRepoFile(tmpRoot, "oversized.env")
	require.ErrorContains(t, err, "exceeds")

	renErrs := validateRenovateContract(nil, nil, "", "{dependencyDashboard:{enabled:true}}")
	require.NotEmpty(t, renErrs)
	assert.Contains(t, renErrs[len(renErrs)-1].Error(), "file is empty")
}

func mutateEnvPin(t *testing.T, env, key string, fn func(string) string) string {
	t.Helper()
	re := regexp.MustCompile(`(?m)^(` + regexp.QuoteMeta(key) + `=)([^\r\n]+)$`)
	replaced := false
	out := re.ReplaceAllStringFunc(env, func(line string) string {
		replaced = true
		k, v, _ := strings.Cut(line, "=")
		return k + "=" + fn(v)
	})
	require.True(t, replaced, "expected pin key %s in fixture", key)
	return out
}
