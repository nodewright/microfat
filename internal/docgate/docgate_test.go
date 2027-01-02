package docgate

import (
	"go/ast"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testDateLine    = "- **Date**: 2026-11-27"
	testTableSep5   = "| :--- | :--- | :--- | :--- | :--- |"
	testPkgMain     = "package main"
	testImportCobra = `import "github.com/spf13/cobra"`
	testCLIHeader   = "# CLI"
	testCLIDetect   = "### `microfat detect`"
	testCLIPrewarm  = "### `microfat prewarm <binary>`"
	testRetCmd      = "\treturn cmd"
	testSpecADRs    = "- **Related ADRs**: ADR-0012"
	testSpecVerBy   = "- **Verified By**: Tests"
	testSpecScope   = "## Scope"
	testSpecNormReq = "## Normative Requirements"
	testEnvExecMode = "`MICROFAT_EXEC_MODE`"
)

func writeFixtureFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
	require.NoError(t, os.WriteFile(full, []byte(content), 0o644))
}

func seedMinimalValidRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeFixtureFile(t, root, "README.md", strings.Join([]string{
		"# Microfat",
		"",
		"See [ADR index](docs/adr/README.md) and [Guide](#guide).",
		"",
		"## Guide",
		"",
		"## Guide",
		"",
		"Anchor to duplicate [second](#guide-1).",
	}, "\n"))
	writeFixtureFile(t, root, "docs/adr/TEMPLATE.md", "# ADR-NNNN\n")
	writeFixtureFile(t, root, "docs/adr/README.md", strings.Join([]string{
		"# ADRs",
		"",
		"- [ADR-0001](../design/adr-0001-formal-verification-and-v3-lab.md)",
		"- [ADR-0012](ADR-0012-governance.md)",
	}, "\n"))
	writeFixtureFile(t, root, "docs/design/adr-0001-formal-verification-and-v3-lab.md", strings.Join([]string{
		"# ADR-0001",
		"- **Status**: Accepted",
		"- **Date**: 2026-11-23",
		"- **Related Issues**: #378",
		"## 1. Context",
		"## 2. Decision",
		"## 3. Promotion & Rollback Criteria",
	}, "\n"))
	writeFixtureFile(t, root, "docs/adr/ADR-0012-governance.md", strings.Join([]string{
		"# ADR-0012",
		"- **Status**: Accepted",
		testDateLine,
		"- **Deciders**: Maintainer",
		"- **Related Issues**: #524",
		"## Context",
		"## Decision",
		"## Rollback",
	}, "\n"))
	writeFixtureFile(t, root, "docs/specs/TEMPLATE.md", "# SPEC-NNNN\n")
	writeFixtureFile(t, root, "docs/specs/README.md", strings.Join([]string{
		"# SPECs",
		"",
		"| Spec | Title | Status | Date | Related ADRs |",
		testTableSep5,
		"| [SPEC-0001](SPEC-0001-format-v2.md) | Format v2 | Normative | 2026-11-27 | [ADR-0012](../adr/ADR-0012-governance.md) |",
	}, "\n"))
	writeFixtureFile(t, root, "docs/specs/SPEC-0001-format-v2.md", strings.Join([]string{
		"# SPEC-0001: Format v2",
		"- **Spec ID**: SPEC-0001",
		"- **Status**: Normative",
		testDateLine,
		testSpecADRs,
		testSpecVerBy,
		testSpecScope,
		testSpecNormReq,
		"- `REQ-0001-01`: Trailer MUST be 56 bytes.",
		"- `LAW-CGROUP-01`: Bounds cannot overflow.",
		"- `LAW-DIAG-01`: Non-formal diagnostic law exempted from ledger.",
		"## Traceability Matrix",
	}, "\n"))
	writeFixtureFile(t, root, "docs/verification/README.md", strings.Join([]string{
		"# Verification Ledger",
		"",
		"| Law ID | Target | Pin | Task | Gate | Notes |",
		"| :--- | :--- | :--- | :--- | :--- | :--- |",
		"| `LAW-CGROUP-01` | [memory.go](../../internal/cgroup/memory.go) | `GOBRA_LINUX_AMD64` | " +
			"`task verify-cgroup-memory` | `ci.yml:cgroup-memory-proof`, `release.yml:cgroup-memory-proof` | Scope |",
	}, "\n"))
	writeFixtureFile(t, root, "internal/cgroup/memory.go", "package cgroup\n")
	writeFixtureFile(t, root, ".config/tool-versions.env", "# pins\nGOBRA_LINUX_AMD64=v26.09@abc\n")
	writeFixtureFile(t, root, "Taskfile.yml", "version: '3'\ntasks:\n  verify-cgroup-memory:\n    cmds: []\n")
	writeFixtureFile(t, root, ".github/workflows/ci.yml", "jobs:\n  lint:\n    steps:\n      - id: cgroup-memory-proof\n")
	writeFixtureFile(t, root, ".github/workflows/release.yml", "jobs:\n  gate:\n    steps:\n      - id: cgroup-memory-proof\n")
	writeFixtureFile(t, root, "cmd/microfat/main.go",
		"package main\nvar c = &cobra.Command{Use: \"detect\"}\nvar h = &cobra.Command{Use: \"hide\", Hidden: true}\n")
	writeFixtureFile(t, root, "internal/format/format.go", strings.Join([]string{
		"package format",
		"const (",
		"\tMagicString = \"\\x00\\xFA\\x7FMICRO\"",
		"\tTrailerSize = 56",
		"\tIndexMagicV2 = \"\\x00\\xFAM2\"",
		"\tFormatVersion2 = 2",
		"\tMaxIndexSize = 1024 * 1024",
		"\tEnvExecMode = \"MICROFAT_EXEC_MODE\"",
		")",
	}, "\n"))
	writeFixtureFile(t, root, "docs/cli-reference.md",
		"# CLI\n\n### `microfat detect`\n\n### `microfat prewarm <binary>`\n\n`MICROFAT_EXEC_MODE`\n")
	writeFixtureFile(t, root, "docs/architecture.md", strings.Join([]string{
		"# Arch",
		"",
		"56-Byte trailer `\\x00\\xFA\\x7FMICRO` and Format v2 `\\x00\\xFAM2`.",
		"",
		"See [prewarm](cli-reference.md#microfat-prewarm-binary).",
	}, "\n"))
	writeFixtureFile(t, root, "rust/crates/microfat-stub-core/src/format.rs", strings.Join([]string{
		`pub const TRAILER_MAGIC: &[u8; 8] = b"\x00\xFA\x7FMICRO";`,
		`pub const TRAILER_SIZE: usize = 56;`,
		`pub const INDEX_MAGIC_V2: &[u8; 4] = b"\x00\xFAM2";`,
		`pub const FORMAT_VERSION_2: u16 = 2;`,
		`pub const MAX_INDEX_SIZE: u64 = 1024 * 1024;`,
	}, "\n"))
	return root
}

func hasRule(findings []Finding, rule string) bool {
	for _, f := range findings {
		if f.Rule == rule {
			return true
		}
	}
	return false
}

func TestCheckLiveRepositoryPasses(t *testing.T) {
	t.Parallel()
	report, err := Check(filepath.Join("..", ".."))
	require.NoError(t, err)
	assert.True(t, report.OK(), report.Format())
	assert.Positive(t, report.FilesChecked)
	assert.Contains(t, report.Format(), "doc-gate: OK")
}

func TestCheckMinimalSeedRepoAndErrorHandling(t *testing.T) {
	t.Parallel()
	root := seedMinimalValidRepo(t)
	report, err := Check(root)
	require.NoError(t, err)
	assert.True(t, report.OK(), report.Format())

	_, err = Check(filepath.Join(root, "does-not-exist"))
	require.Error(t, err)

	notDir := filepath.Join(root, "README.md")
	_, err = Check(notDir)
	require.Error(t, err)

	_, err = resolveWithinRoot(root, "/abs/path")
	require.Error(t, err)
	_, err = resolveWithinRoot(root, "../outside")
	require.Error(t, err)
	assert.False(t, repoPathExists(root, "../outside"))
}

func TestMarkdownLinksAndAnchors(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		mutate   func(t *testing.T, root string)
		wantRule string
	}{
		{
			name: "broken_relative_link",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "README.md", "[missing](docs/missing.md)\n")
			},
			wantRule: "broken-link",
		},
		{
			name: "broken_same_file_anchor",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "README.md", "[bad](#nope)\n")
			},
			wantRule: "broken-anchor",
		},
		{
			name: "broken_cross_file_anchor",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "README.md", "[bad](docs/architecture.md#nope)\n")
			},
			wantRule: "broken-anchor",
		},
		{
			name: "path_escape_rejected",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "README.md", "[escape](../../etc/passwd)\n")
			},
			wantRule: "path-escape",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := seedMinimalValidRepo(t)
			tc.mutate(t, root)
			report, err := Check(root)
			require.NoError(t, err)
			assert.False(t, report.OK())
			assert.True(t, hasRule(report.Findings, tc.wantRule), report.Format())
			assert.Contains(t, report.Format(), "doc-gate: FAILED")
		})
	}
}

func TestMarkdownIgnoresFencesInlineCodeAndExternalLinks(t *testing.T) {
	t.Parallel()
	root := seedMinimalValidRepo(t)
	writeFixtureFile(t, root, "README.md", strings.Join([]string{
		"# Title",
		"",
		"```markdown",
		"[ignored-in-fence](docs/does-not-exist.md)",
		"```",
		"",
		"Inline code `[ignored-inline](docs/does-not-exist.md)` and " +
			"[ext](https://example.com) and [glob](docs/*.md) and [bracket](<docs/adr/README.md>).",
		"",
		"[ref]: https://example.org",
	}, "\n"))

	report, err := Check(root)
	require.NoError(t, err)
	assert.True(t, report.OK(), report.Format())
}

func TestADRAndSPECAndLedgerValidation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		mutate   func(t *testing.T, root string)
		wantRule string
	}{
		{
			name: "invalid_adr_filename",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "docs/adr/bad-name.md", "# Bad\n")
			},
			wantRule: "adr-filename",
		},
		{
			name: "duplicate_adr_number",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "docs/adr/ADR-0012-dup.md", strings.Join([]string{
					"# ADR-0012",
					"- **Status**: Accepted",
					testDateLine,
					"- **Deciders**: A",
					"- **Related Issues**: #1",
					"## Context",
					"## Decision",
					"## Rollback",
				}, "\n"))
			},
			wantRule: "adr-duplicate-number",
		},
		{
			name: "missing_adr_metadata_and_sections",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "docs/adr/ADR-0012-governance.md", "# ADR-0012\n- **Date**: bad\n## Context\n")
			},
			wantRule: "adr-metadata",
		},
		{
			name: "adr_index_out_of_sync",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "docs/adr/README.md", "# ADRs\n")
			},
			wantRule: "adr-index-sync",
		},
		{
			name: "invalid_spec_filename",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "docs/specs/bad-spec.md", "# Bad\n")
			},
			wantRule: "spec-filename",
		},
		{
			name: "duplicate_spec_number_and_req_id",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "docs/specs/SPEC-0001-dup.md", strings.Join([]string{
					"# SPEC",
					"- **Spec ID**: SPEC-0001",
					"- **Status**: Draft",
					testDateLine,
					testSpecADRs,
					testSpecVerBy,
					testSpecScope,
					testSpecNormReq,
					"- `REQ-0001-01`: dup",
					"## Traceability",
				}, "\n"))
			},
			wantRule: "spec-duplicate-id",
		},
		{
			name: "spec_index_out_of_sync",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "docs/specs/README.md", "# SPECs\n")
			},
			wantRule: "spec-index-sync",
		},
		{
			name: "ledger_unknown_pin_task_and_step",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "docs/verification/README.md",
					"# Ledger\n\n| `LAW-BAD-01` | [memory.go](../../internal/cgroup/memory.go) | "+
						"`MISSING_AMD64` | `task missing-task` | `ci.yml:missing-step` | x |\n")
			},
			wantRule: "ledger-unknown-pin",
		},
		{
			name: "ledger_duplicate_law",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "docs/verification/README.md",
					"# Ledger\n\n| `LAW-DUP-01` | a | b | c | d | e |\n| `LAW-DUP-01` | a | b | c | d | e |\n")
			},
			wantRule: "ledger-duplicate-law",
		},
		{
			name: "ledger_empty",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "docs/verification/README.md", "# Ledger\n\nNo entries.\n")
			},
			wantRule: "ledger-empty",
		},
		{
			name: "ledger_missing",
			mutate: func(t *testing.T, root string) {
				require.NoError(t, os.Remove(filepath.Join(root, "docs/verification/README.md")))
			},
			wantRule: "ledger-missing",
		},
		{
			name: "adr_missing_structure",
			mutate: func(t *testing.T, root string) {
				require.NoError(t, os.Remove(filepath.Join(root, "docs/adr/TEMPLATE.md")))
			},
			wantRule: "adr-structure",
		},
		{
			name: "adr_missing_rollback_section",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "docs/adr/ADR-0012-governance.md", strings.Join([]string{
					"# ADR-0012",
					"- **Status**: Accepted",
					testDateLine,
					"- **Deciders**: A",
					"- **Related Issues**: #1",
					"## Context",
					"## Decision",
				}, "\n"))
			},
			wantRule: "adr-section",
		},
		{
			name: "spec_missing_structure",
			mutate: func(t *testing.T, root string) {
				require.NoError(t, os.Remove(filepath.Join(root, "docs/specs/TEMPLATE.md")))
			},
			wantRule: "spec-structure",
		},
		{
			name: "spec_missing_metadata_section_and_reqs",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "docs/specs/SPEC-0001-format-v2.md", "# SPEC\n- **Date**: bad\n## Scope\n")
			},
			wantRule: "spec-requirements",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := seedMinimalValidRepo(t)
			tc.mutate(t, root)
			report, err := Check(root)
			require.NoError(t, err)
			assert.False(t, report.OK())
			assert.True(t, hasRule(report.Findings, tc.wantRule), report.Format())
		})
	}
}

func TestCodeDocDriftChecks(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		mutate   func(t *testing.T, root string)
		wantRule string
	}{
		{
			name: "undocumented_cli_command",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "cmd/microfat/newcmd.go", "package main\nvar n = &cobra.Command{Use: \"newcmd\"}\n")
			},
			wantRule: "drift-cli-command",
		},
		{
			name: "undocumented_cache_subcommand",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "cmd/microfat/cache_subcommands.go",
					"package main\nvar s = &cobra.Command{Use: \"status\"}\nvar g = &cobra.Command{Use: \"gc\"}\n")
			},
			wantRule: "drift-cli-command",
		},
		{
			name: "undocumented_env_var",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "docs/cli-reference.md", "# CLI\n\n### `microfat detect`\n")
			},
			wantRule: "drift-env-var",
		},
		{
			name: "architecture_trailer_mismatch",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "docs/architecture.md", "# Arch\n\nNo constants here.\n")
			},
			wantRule: "drift-format-doc",
		},
		{
			name: "go_format_parse_failure",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "internal/format/format.go", "package format\n")
			},
			wantRule: "drift-format-parse",
		},
		{
			name: "rust_format_constant_drift",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "rust/crates/microfat-stub-core/src/format.rs",
					"pub const TRAILER_SIZE: usize = 64;\npub const FORMAT_VERSION_2: u16 = 2;\n")
			},
			wantRule: "drift-rust-format",
		},
		{
			name: "rust_max_index_size_drift",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "rust/crates/microfat-stub-core/src/format.rs", strings.Join([]string{
					`pub const TRAILER_MAGIC: &[u8; 8] = b"\x00\xFA\x7FMICRO";`,
					`pub const TRAILER_SIZE: usize = 56;`,
					`pub const INDEX_MAGIC_V2: &[u8; 4] = b"\x00\xFAM2";`,
					`pub const FORMAT_VERSION_2: u16 = 2;`,
					`pub const MAX_INDEX_SIZE: u64 = 512;`,
				}, "\n"))
			},
			wantRule: "drift-rust-format",
		},
		{
			name: "duplicate_env_constant_and_release_gate_ledger",
			mutate: func(t *testing.T, root string) {
				writeFixtureFile(t, root, "internal/format/format.go", strings.Join([]string{
					"package format",
					"const (",
					"\tMagicString = \"\\x00\\xFA\\x7FMICRO\"",
					"\tTrailerSize = 56",
					"\tIndexMagicV2 = \"\\x00\\xFAM2\"",
					"\tFormatVersion2 = 2",
					"\tMaxIndexSize = 1024 * 1024",
					"\tEnvExecMode = \"MICROFAT_EXEC_MODE\"",
					"\tEnvExecDup = \"MICROFAT_EXEC_MODE\"",
					"\tEnvMissing = \"MICROFAT_UNDOCUMENTED\"",
					")",
				}, "\n"))
			},
			wantRule: "drift-env-var",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := seedMinimalValidRepo(t)
			tc.mutate(t, root)
			report, err := Check(root)
			require.NoError(t, err)
			assert.False(t, report.OK())
			assert.True(t, hasRule(report.Findings, tc.wantRule), report.Format())
		})
	}
}

func TestDocGateEdgeCasesAndErrors(t *testing.T) {
	t.Parallel()

	t.Run("lazy_loaded_cross_file_anchor_outside_docs", func(t *testing.T) {
		t.Parallel()
		root := seedMinimalValidRepo(t)
		writeFixtureFile(t, root, "extra/note.md", "# Extra\n\n## Sub Section\n")
		writeFixtureFile(t, root, "README.md", strings.Join([]string{
			"# Main",
			"",
			"[ok](extra/note.md#sub-section) [skip](#) [empty]() [bad](extra/note.md#missing)",
		}, "\n"))
		report, err := Check(root)
		require.NoError(t, err)
		assert.False(t, report.OK())
		assert.True(t, hasRule(report.Findings, "broken-anchor"), report.Format())
	})

	t.Run("unclosed_backtick_and_malformed_metadata_handled", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "hello-world", gfmSlug("`hello world"))
		assert.Equal(t, "", cleanLinkTarget("   "))
		assert.True(t, shouldSkipTarget("#"))
		meta := extractMetadata("- **Valid**: ok\n- **NoColon\n## Stop\n- **After**: no\n")
		assert.Equal(t, "ok", meta["Valid"])
		assert.Empty(t, meta["After"])
	})

	t.Run("file_size_limit_and_missing_required_inputs_return_errors", func(t *testing.T) {
		t.Parallel()
		root := seedMinimalValidRepo(t)
		big := strings.Repeat("a", maxDocFileBytes+1)
		writeFixtureFile(t, root, "docs/huge.md", big)
		_, err := Check(root)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "byte limit")

		for _, drop := range []string{
			"docs/cli-reference.md",
			"internal/format/format.go",
			"docs/architecture.md",
			".config/tool-versions.env",
			"Taskfile.yml",
			".github/workflows/ci.yml",
			".github/workflows/release.yml",
		} {
			r := seedMinimalValidRepo(t)
			require.NoError(t, os.Remove(filepath.Join(r, filepath.FromSlash(drop))))
			_, checkErr := Check(r)
			require.Error(t, checkErr, "expected error when %s is missing", drop)
		}
	})

	t.Run("ledger_missing_release_step", func(t *testing.T) {
		t.Parallel()
		root := seedMinimalValidRepo(t)
		writeFixtureFile(t, root, ".github/workflows/release.yml", "jobs:\n  gate:\n    steps: []\n")
		report, err := Check(root)
		require.NoError(t, err)
		assert.True(t, hasRule(report.Findings, "ledger-unknown-ci-step"), report.Format())
	})

	t.Run("unreadable_rust_format_returns_error", func(t *testing.T) {
		t.Parallel()
		root := seedMinimalValidRepo(t)
		rustFmtPath := filepath.Join(root, "rust", "crates", "microfat-stub-core", "src", "format.rs")
		require.NoError(t, os.Remove(rustFmtPath))
		require.NoError(t, os.MkdirAll(rustFmtPath, 0o755))
		_, err := Check(root)
		require.Error(t, err)
	})

	t.Run("cache_subcommands_documented_pass", func(t *testing.T) {
		t.Parallel()
		root := seedMinimalValidRepo(t)
		writeFixtureFile(t, root, "cmd/microfat/cache.go", testPkgMain+"\nvar c = &cobra.Command{Use: \"cache\"}\n")
		writeFixtureFile(t, root, "cmd/microfat/cache_subcommands.go", strings.Join([]string{
			testPkgMain,
			`var s = &cobra.Command{Use: "status"}`,
			`var g = &cobra.Command{Use: "gc"}`,
		}, "\n"))
		writeFixtureFile(t, root, "docs/cli-reference.md", strings.Join([]string{
			testCLIHeader,
			"",
			testCLIDetect,
			"",
			testCLIPrewarm,
			"",
			"## `cache`",
			"",
			"### `microfat cache status`",
			"",
			"### `microfat cache gc`",
			"",
			testEnvExecMode,
		}, "\n"))
		report, err := Check(root)
		require.NoError(t, err)
		assert.True(t, report.OK(), report.Format())
	})
}

func TestExpandedCLIFlagsMetaEnvAndFormatV3Drift(t *testing.T) {
	t.Parallel()

	t.Run("multiline_hidden_command_and_benchmark_subcommands", func(t *testing.T) {
		t.Parallel()
		root := seedMinimalValidRepo(t)
		writeFixtureFile(t, root, "cmd/microfat/main.go", strings.Join([]string{
			testPkgMain,
			testImportCobra,
			"func newRootCmd() *cobra.Command {",
			"\tcmd := &cobra.Command{Use: \"microfat\"}",
			"\tcmd.AddCommand(newDetectCmd(), newBenchmarkCmd())",
			testRetCmd,
			"}",
			"func newDetectCmd() *cobra.Command {",
			"\tvar jsonOut bool",
			"\tcmd := &cobra.Command{Use: \"detect\"}",
			"\tcmd.Flags().BoolVar(&jsonOut, \"json\", false, \"JSON\")",
			testRetCmd,
			"}",
		}, "\n"))
		writeFixtureFile(t, root, "cmd/microfat/benchmark.go", strings.Join([]string{
			testPkgMain,
			testImportCobra,
			"func newBenchmarkCmd() *cobra.Command {",
			"\tcmd := &cobra.Command{Use: \"benchmark\"}",
			"\taddExperimentCommands(cmd)",
			testRetCmd,
			"}",
		}, "\n"))
		writeFixtureFile(t, root, "cmd/microfat/benchmark_experiment.go", strings.Join([]string{
			testPkgMain,
			testImportCobra,
			"func addExperimentCommands(parent *cobra.Command) {",
			"\tparent.AddCommand(newExperimentRunCmd())",
			"\tparent.AddCommand(&cobra.Command{",
			"\t\tUse:    \"observe <cfg>\",",
			"\t\tHidden: true,",
			"\t})",
			"}",
			"func newExperimentRunCmd() *cobra.Command {",
			"\tvar cfg string",
			"\tcmd := &cobra.Command{Use: \"run\"}",
			"\tcmd.Flags().StringVarP(&cfg, \"config\", \"c\", \"\", \"config\")",
			testRetCmd,
			"}",
		}, "\n"))
		writeFixtureFile(t, root, "docs/cli-reference.md", strings.Join([]string{
			testCLIHeader,
			testCLIDetect,
			"#### Flags",
			"| Flag | Shorthand | Type | Default | Description |",
			testTableSep5,
			"| `--json` | *(none)* | `bool` | `false` | JSON |",
			testCLIPrewarm,
			"### `microfat benchmark`",
			"#### Paired server experiments",
			"`microfat benchmark run --config -c`",
			testEnvExecMode,
		}, "\n"))

		report, err := Check(root)
		require.NoError(t, err)
		assert.True(t, report.OK(), report.Format())

		writeFixtureFile(t, root, "docs/cli-reference.md", strings.Join([]string{
			testCLIHeader,
			testCLIDetect,
			"#### Flags",
			"| Flag | Shorthand | Type | Default | Description |",
			testTableSep5,
			"| `--json` | *(none)* | `bool` | `false` | JSON |",
			"| `--extra` | *(none)* | `bool` | `false` | Extra |",
			testCLIPrewarm,
			"### `microfat benchmark`",
			testEnvExecMode,
		}, "\n"))
		failReport, err := Check(root)
		require.NoError(t, err)
		assert.True(t, hasRule(failReport.Findings, "drift-cli-command"), failReport.Format())
		assert.True(t, hasRule(failReport.Findings, ruleDriftCLIFlag), failReport.Format())
	})

	t.Run("flag_shorthand_and_default_mismatch_detected", func(t *testing.T) {
		t.Parallel()
		root := seedMinimalValidRepo(t)
		writeFixtureFile(t, root, "cmd/microfat/main.go", strings.Join([]string{
			testPkgMain,
			testImportCobra,
			"func newRootCmd() *cobra.Command {",
			"\tcmd := &cobra.Command{Use: \"microfat\"}",
			"\tcmd.AddCommand(newDetectCmd())",
			testRetCmd,
			"}",
			"func newDetectCmd() *cobra.Command {",
			"\tvar out string",
			"\tcmd := &cobra.Command{Use: \"detect\"}",
			"\tcmd.Flags().StringVarP(&out, \"output\", \"o\", \"stdout\", \"out\")",
			testRetCmd,
			"}",
		}, "\n"))
		writeFixtureFile(t, root, "docs/cli-reference.md", strings.Join([]string{
			testCLIHeader,
			testCLIDetect,
			"#### Flags",
			"| Flag | Shorthand | Type | Default | Description |",
			testTableSep5,
			"| `--output` | *(none)* | `string` | `\"wrong\"` | out |",
			testCLIPrewarm,
			testEnvExecMode,
		}, "\n"))

		report, err := Check(root)
		require.NoError(t, err)
		assert.True(t, hasRule(report.Findings, ruleDriftCLIFlag), report.Format())
	})

	t.Run("meta_commands_and_builder_pprof_fortio_env_drift", func(t *testing.T) {
		t.Parallel()
		root := seedMinimalValidRepo(t)
		writeFixtureFile(t, root, "rust/crates/microfat-stub-full/src/lib.rs", strings.Join([]string{
			`const FLAG_INFO: &[u8] = b"--microfat:info";`,
			`const FLAG_NEW: &[u8] = b"--microfat:new-meta";`,
			`#[cfg(test)]`,
			`mod tests { const IGNORED: &[u8] = b"--microfat:test-only"; }`,
		}, "\n"))
		writeFixtureFile(t, root, "cmd/microfat/extra_env.go", strings.Join([]string{
			testPkgMain,
			`var _ = "MICROFAT_PPROF_PORT"`,
			`var _ = "MICROFAT_BENCH_FORTIO"`,
		}, "\n"))
		writeFixtureFile(t, root, "internal/builder/exec.go", strings.Join([]string{
			"package builder",
			`var _ = "MICROFAT_BUILD_OUTPUT"`,
		}, "\n"))
		writeFixtureFile(t, root, "internal/other/ignored.go", strings.Join([]string{
			"package other",
			`var _ = "MICROFAT_BUILD_IGNORED_OUTSIDE_BUILDER"`,
		}, "\n"))

		report, err := Check(root)
		require.NoError(t, err)
		assert.True(t, hasRule(report.Findings, "drift-meta-command"), report.Format())
		assert.True(t, hasRule(report.Findings, "drift-env-var"), report.Format())

		writeFixtureFile(t, root, "docs/cli-reference.md", strings.Join([]string{
			testCLIHeader,
			testCLIDetect,
			testCLIPrewarm,
			"`--microfat:info` `--microfat:new-meta`",
			"`MICROFAT_EXEC_MODE` `MICROFAT_PPROF_PORT` `MICROFAT_BENCH_FORTIO` `MICROFAT_BUILD_OUTPUT`",
		}, "\n"))
		okReport, err := Check(root)
		require.NoError(t, err)
		assert.True(t, okReport.OK(), okReport.Format())
	})

	t.Run("format_v3_constants_parity_and_drift", func(t *testing.T) {
		t.Parallel()
		root := seedMinimalValidRepo(t)
		writeFixtureFile(t, root, "docs/specs/README.md", strings.Join([]string{
			"# SPECs",
			"",
			"| Spec | Title | Status | Date | Related ADRs |",
			testTableSep5,
			"| [SPEC-0001](SPEC-0001-format-v2.md) | Format v2 | Normative | 2026-11-27 | [ADR-0012](../adr/ADR-0012-governance.md) |",
			"| [SPEC-0010](SPEC-0010-format-v3-container.md) | Format v3 | Normative | 2026-11-27 | [ADR-0012](../adr/ADR-0012-governance.md) |",
		}, "\n"))
		writeFixtureFile(t, root, "internal/format/v3_bounds.go", strings.Join([]string{
			"package format",
			"const (",
			"\tFormatVersion3 = 3",
			"\tV3MaxIndexSize int64 = 16 * 1024 * 1024",
			"\tV3MaxPayloadSize int64 = 1024 * 1024 * 1024",
			"\tV3MaxDictionarySize int64 = 1024 * 1024",
			"\tV3MaxBlockRawSize int64 = 4 * 1024 * 1024",
			"\tV3MaxBlocks int64 = 65536",
			"\tV3MaxVariants int64 = 32",
			"\tV3MaxExtentsPerVariant int64 = 65536",
			"\tV3CodecNone uint8 = 0",
			"\tV3CodecZstd uint8 = 1",
			"\tV3CodecLZ4 uint8 = 2",
			"\tV3MachineNone uint16 = 0",
			"\tV3MachineX86_64 uint16 = 62",
			"\tV3MachineAArch64 uint16 = 183",
			")",
		}, "\n"))
		writeFixtureFile(t, root, "internal/format/v3.go", strings.Join([]string{
			"package format",
			"const (",
			"\tIndexMagicV3 = \"\\x00\\xFAM3\"",
			"\tV3FlagHasDict uint8 = 0x01",
			"\tV3VariantFlagFiltered uint8 = 0x01",
			"\tV3VariantFlagHasFsVerity uint8 = 0x02",
			"\tV3VariantFlagsAllowedMask uint8 = V3VariantFlagFiltered | V3VariantFlagHasFsVerity",
			"\tV3ExtentFlagFiltered uint8 = 0x01",
			"\tV3BlockMetaWireSize = 49",
			")",
		}, "\n"))
		writeFixtureFile(t, root, "rust/crates/microfat-stub-core/src/format_v3.rs", strings.Join([]string{
			`pub const INDEX_MAGIC_V3: &[u8; 4] = b"\x00\xFAM3";`,
			`pub const FORMAT_VERSION_3: u16 = 3;`,
			`pub const V3_MAX_INDEX_SIZE: u64 = 16 * 1024 * 1024;`,
			`pub const V3_MAX_DICTIONARY_SIZE: u64 = 1024 * 1024;`,
			`pub const V3_MAX_BLOCK_RAW_SIZE: u64 = 4 * 1024 * 1024;`,
			`pub const V3_MAX_PAYLOAD_SIZE: u64 = 1024 * 1024 * 1024;`,
			`pub const V3_MAX_BLOCKS: u64 = 65_536;`,
			`pub const V3_MAX_VARIANTS: usize = 32;`,
			`pub const V3_MAX_EXTENTS_PER_VARIANT: u32 = 65_536;`,
			`pub const V3_FLAG_HAS_DICT: u8 = 0x01;`,
			`pub const V3_VARIANT_FLAG_FILTERED: u8 = 0x01;`,
			`pub const V3_VARIANT_FLAG_FSVERITY: u8 = 0x02;`,
			`pub const V3_VARIANT_FLAGS_ALLOWED_MASK: u8 = V3_VARIANT_FLAG_FILTERED | V3_VARIANT_FLAG_FSVERITY;`,
			`pub const V3_EXTENT_FLAG_FILTERED: u8 = 0x01;`,
			`pub const V3_MACHINE_NONE: u16 = 0;`,
			`pub const V3_MACHINE_X86_64: u16 = 62;`,
			`pub const V3_MACHINE_AARCH64: u16 = 183;`,
			`pub const V3_BLOCK_META_WIRE_SIZE: usize = 49;`,
			"pub enum V3BlockCodec {",
			"    None = 0,",
			"    Zstd = 1,",
			"    Lz4 = 2,",
			"}",
		}, "\n"))
		writeFixtureFile(t, root, spec0010RelPath, strings.Join([]string{
			"# SPEC-0010: Format v3",
			"- **Spec ID**: SPEC-0010",
			"- **Status**: Normative",
			testDateLine,
			testSpecADRs,
			testSpecVerBy,
			testSpecScope,
			"- `IndexMagicV3 = \"\\x00\\xFAM3\"`, `FormatVersion3 = 3`",
			"- `V3MaxIndexSize = 16 MiB`, `V3MaxDictionarySize = 1 MiB`",
			"- `V3MaxBlockRawSize = 4 MiB`, `V3MaxPayloadSize = 1 GiB`",
			"- `V3MaxBlocks = 65536`, `V3MaxVariants = 32`, `V3MaxExtentsPerVariant = 65536`",
			"- `0 = none`, `1 = zstd`, `2 = lz4`",
			"- `V3FlagHasDict = 0x01`, `V3VariantFlagFiltered = 0x01`, `V3VariantFlagHasFsVerity = 0x02`, " +
				"`V3VariantFlagsAllowedMask = 0x03`",
			"- `V3ExtentFlagFiltered = 0x01`, `0=EM_NONE`, `62=EM_X86_64`, `183=EM_AARCH64`",
			testSpecNormReq,
			"- `REQ-0010-01`: Trailer.",
			"## Traceability Matrix",
		}, "\n"))

		okReport, err := Check(root)
		require.NoError(t, err)
		assert.True(t, okReport.OK(), okReport.Format())

		writeFixtureFile(t, root, "rust/crates/microfat-stub-core/src/format_v3.rs",
			`pub const INDEX_MAGIC_V3: &[u8; 4] = b"\x00\xBAD3";`+"\npub const FORMAT_VERSION_3: u16 = 99;\n")
		writeFixtureFile(t, root, spec0010RelPath, strings.Join([]string{
			"# SPEC-0010: Format v3",
			"- **Spec ID**: SPEC-0010",
			"- **Status**: Normative",
			testDateLine,
			testSpecADRs,
			testSpecVerBy,
			testSpecScope,
			"- `IndexMagicV3 = \"\\x00\\xFAM3\"`, `FormatVersion3 = 99`",
			testSpecNormReq,
			"- `REQ-0010-01`: Trailer.",
			"## Traceability Matrix",
		}, "\n"))
		badReport, err := Check(root)
		require.NoError(t, err)
		assert.True(t, hasRule(badReport.Findings, "drift-rust-format"), badReport.Format())
		assert.True(t, hasRule(badReport.Findings, ruleDriftFmtDoc), badReport.Format())
	})
}

func TestGovernanceSymmetryWorkflowsAndSpecTableParity(t *testing.T) {
	t.Parallel()

	t.Run("all_workflows_checked_for_ledger_steps", func(t *testing.T) {
		t.Parallel()
		root := seedMinimalValidRepo(t)
		writeFixtureFile(t, root, ".github/workflows/benchmarks.yml", "jobs:\n  bench:\n    steps:\n      - id: bench-proof\n")
		writeFixtureFile(t, root, "docs/verification/README.md", strings.Join([]string{
			"# Verification Ledger",
			"",
			"| `LAW-CGROUP-01` | [memory.go](../../internal/cgroup/memory.go) | `GOBRA_LINUX_AMD64` | " +
				"`task verify-cgroup-memory` | `ci.yml:cgroup-memory-proof`, `benchmarks.yml:bench-proof` | Scope |",
		}, "\n"))

		okReport, err := Check(root)
		require.NoError(t, err)
		assert.True(t, okReport.OK(), okReport.Format())

		writeFixtureFile(t, root, "docs/verification/README.md", strings.Join([]string{
			"# Verification Ledger",
			"",
			"| `LAW-CGROUP-01` | [memory.go](../../internal/cgroup/memory.go) | `GOBRA_LINUX_AMD64` | " +
				"`task verify-cgroup-memory` | `benchmarks.yml:missing-step`, `unknown.yml:step` | Scope |",
		}, "\n"))
		badReport, err := Check(root)
		require.NoError(t, err)
		assert.True(t, hasRule(badReport.Findings, "ledger-unknown-ci-step"), badReport.Format())
	})

	t.Run("formal_law_symmetry_both_directions", func(t *testing.T) {
		t.Parallel()
		root := seedMinimalValidRepo(t)
		writeFixtureFile(t, root, "docs/specs/SPEC-0001-format-v2.md", strings.Join([]string{
			"# SPEC-0001: Format v2",
			"- **Spec ID**: SPEC-0001",
			"- **Status**: Normative",
			testDateLine,
			testSpecADRs,
			testSpecVerBy,
			testSpecScope,
			testSpecNormReq,
			"- `REQ-0001-01`: Trailer MUST be 56 bytes.",
			"- `LAW-CGROUP-01`: Bounds.",
			"- `LAW-VERUS-10`: Missing from ledger.",
			"- `LAW-SUPPLY-01`: Non-formal law exempted.",
			"## Traceability Matrix",
		}, "\n"))

		specMissingLedger, err := Check(root)
		require.NoError(t, err)
		assert.True(t, hasRule(specMissingLedger.Findings, "spec-ledger-symmetry"), specMissingLedger.Format())

		root2 := seedMinimalValidRepo(t)
		writeFixtureFile(t, root2, "docs/verification/README.md", strings.Join([]string{
			"# Verification Ledger",
			"",
			"| `LAW-CGROUP-01` | [memory.go](../../internal/cgroup/memory.go) | `GOBRA_LINUX_AMD64` | " +
				"`task verify-cgroup-memory` | `ci.yml:cgroup-memory-proof` | Scope |",
			"| `LAW-VERUS-99` | [memory.go](../../internal/cgroup/memory.go) | `GOBRA_LINUX_AMD64` | " +
				"`task verify-cgroup-memory` | `ci.yml:cgroup-memory-proof` | Scope |",
		}, "\n"))
		ledgerMissingSpec, err := Check(root2)
		require.NoError(t, err)
		assert.True(t, hasRule(ledgerMissingSpec.Findings, "ledger-spec-symmetry"), ledgerMissingSpec.Format())
	})

	t.Run("spec_index_table_date_and_adr_parity", func(t *testing.T) {
		t.Parallel()
		root := seedMinimalValidRepo(t)
		writeFixtureFile(t, root, "docs/specs/README.md", strings.Join([]string{
			"# SPECs",
			"",
			"| Spec | Title | Status | Date | Related ADRs |",
			testTableSep5,
			"| [SPEC-0001](SPEC-0001-format-v2.md) | Stale Title | Draft | 2026-01-01 | " +
				"[ADR-0001](../design/adr-0001-formal-verification-and-v3-lab.md) |",
		}, "\n"))

		report, err := Check(root)
		require.NoError(t, err)
		assert.True(t, hasRule(report.Findings, ruleSpecIndexParity), report.Format())
	})
}

func TestSiteContentFrontmatterRedirectAndPortalRoutes(t *testing.T) {
	t.Parallel()

	t.Run("valid_yaml_toml_frontmatter_redirect_and_mounted_portal_routes", func(t *testing.T) {
		t.Parallel()
		root := seedMinimalValidRepo(t)
		writeFixtureFile(t, root, "site/hugo.toml", strings.Join([]string{
			`baseURL = "https://example.com/"`,
			`[module]`,
			`  [[module.mounts]]`,
			`    source = "../docs/architecture.md"`,
			`    target = "content/concepts/architecture.md"`,
			`  [[module.mounts]]`,
			`    source = "../docs/adr"`,
			`    target = "content/assurance/adr"`,
			`    files = ["! README.md", "! TEMPLATE.md", "*.md"]`,
		}, "\n"))
		writeFixtureFile(t, root, "site/content/concepts/_index.md", strings.Join([]string{
			frontmatterYAMLDelim,
			`title: "Concepts"`,
			frontmatterYAMLDelim,
			"",
			"See [Arch](architecture/#arch) and [ADR-0012](/assurance/adr/adr-0012-governance/#context).",
		}, "\n"))
		writeFixtureFile(t, root, "site/content/docs/architecture.md", strings.Join([]string{
			frontmatterYAMLDelim,
			"layout: redirect",
			"redirect_to: /concepts/architecture/#arch",
			frontmatterYAMLDelim,
		}, "\n"))
		writeFixtureFile(t, root, "site/content/toml-redirect.md", strings.Join([]string{
			frontmatterTOMLDelim,
			`redirect_to = "/assurance/adr/adr-0012-governance/"`,
			frontmatterTOMLDelim,
		}, "\n"))

		report, err := Check(root)
		require.NoError(t, err)
		assert.True(t, report.OK(), report.Format())
	})

	t.Run("broken_redirect_and_broken_portal_anchor_detected", func(t *testing.T) {
		t.Parallel()
		root := seedMinimalValidRepo(t)
		writeFixtureFile(t, root, "site/hugo.toml", strings.Join([]string{
			`[module]`,
			`  [[module.mounts]]`,
			`    source = "../docs/architecture.md"`,
			`    target = "content/concepts/architecture.md"`,
		}, "\n"))
		writeFixtureFile(t, root, "site/content/bad-redirect.md", strings.Join([]string{
			frontmatterYAMLDelim,
			"redirect_to: /does-not-exist/",
			frontmatterYAMLDelim,
		}, "\n"))
		writeFixtureFile(t, root, "site/content/bad-anchor.md", strings.Join([]string{
			frontmatterYAMLDelim,
			`title: "Bad"`,
			frontmatterYAMLDelim,
			"[Broken](/concepts/architecture/#missing-heading)",
		}, "\n"))
		writeFixtureFile(t, root, "site/content/relative-redirect.md", strings.Join([]string{
			frontmatterYAMLDelim,
			"redirect_to: relative-path/",
			frontmatterYAMLDelim,
		}, "\n"))

		report, err := Check(root)
		require.NoError(t, err)
		assert.True(t, hasRule(report.Findings, "broken-link"), report.Format())
		assert.True(t, hasRule(report.Findings, "broken-anchor"), report.Format())
	})

	t.Run("multiline_hugo_files_root_index_and_duration_helpers", func(t *testing.T) {
		t.Parallel()
		root := seedMinimalValidRepo(t)
		writeFixtureFile(t, root, "site/hugo.toml", strings.Join([]string{
			`[module]`,
			`  [[module.mounts]]`,
			`    source = "../docs/adr"`,
			`    target = "content/assurance/adr"`,
			`    files = [`,
			`      "! README.md",`,
			`      "*.md", # trailing comment`,
			`    ]`,
		}, "\n"))
		writeFixtureFile(t, root, "site/content/_index.md", strings.Join([]string{
			frontmatterYAMLDelim,
			`title: "Home"`,
			frontmatterYAMLDelim,
			"[Home](/) [ADR](/assurance/adr/adr-0012-governance/) [Relative](assurance/adr/adr-0012-governance/)",
		}, "\n"))
		writeFixtureFile(t, root, "cmd/microfat/benchmark_experiment.go", strings.Join([]string{
			testPkgMain,
			`import (`,
			"\t\"time\"",
			"\t\"github.com/spf13/cobra\"",
			`)`,
			`const baseDur = 500 * time.Millisecond`,
			`const maskVal = 3 - 1 | 4`,
			"func newRunCmd() *cobra.Command {",
			"\tvar w, z, n time.Duration",
			"\tvar m int",
			"\tcmd := &cobra.Command{Use: \"run\"}",
			"\tcmd.Flags().DurationVar(&w, \"warmup\", baseDur, \"warmup\")",
			"\tcmd.Flags().DurationVar(&z, \"zero\", 0, \"zero\")",
			"\tcmd.Flags().DurationVar(&n, \"nano\", 100, \"nano\")",
			"\tcmd.Flags().IntVar(&m, \"mask\", maskVal, \"mask\")",
			testRetCmd,
			"}",
		}, "\n"))
		writeFixtureFile(t, root, "docs/cli-reference.md", strings.Join([]string{
			testCLIHeader,
			testCLIDetect,
			testCLIPrewarm,
			"### `microfat benchmark`",
			"`microfat benchmark run --warmup --zero --nano --mask`",
			testEnvExecMode,
		}, "\n"))

		report, err := Check(root)
		require.NoError(t, err)
		assert.True(t, report.OK(), report.Format())

		const testNanoSample = 100
		const testKiBVal = 16
		assert.Equal(t, "0s", formatDurationNS(0))
		assert.Equal(t, "1m", formatDurationNS(nsPerMin))
		assert.Equal(t, "2m", formatDurationNS(2*nsPerMin))
		assert.Equal(t, "90s", formatDurationNS(90*nsPerSec))
		assert.Equal(t, "500ms", formatDurationNS(500*nsPerMS))
		assert.Equal(t, "100ns", formatDurationNS(testNanoSample))
		assert.Equal(t, "", firstWord("   "))
		assert.Equal(t, "/", normalizePortalRoute(" / "))
		assert.True(t, hugoFilesMatch("sub/a.md", "a.md", nil))
		assert.True(t, hugoFilesMatch("sub/a.md", "a.md", []string{"**"}))
		assert.False(t, hugoFilesMatch("sub/a.md", "a.md", []string{"*.txt"}))
		kibVal, kibOK := evalSpecNumericExpr("16 KiB")
		assert.True(t, kibOK)
		assert.Equal(t, testKiBVal*kibMultiplier, kibVal)
		_, _, _, fmShort := parseFrontmatter([]string{frontmatterYAMLDelim})
		assert.False(t, fmShort)
		_, hasRedirSkip := validatePortalRedirect(root, nil, &hugoPortal{}, &parsedMarkdown{redirectTo: "https://example.com"})
		assert.False(t, hasRedirSkip)
		relRoute, okRel := resolveRelativePortalRoute("site/content/a.md", "../sub")
		assert.True(t, okRel)
		assert.Equal(t, "/sub", relRoute)
	})

	t.Run("v3_parse_error_and_unclosed_frontmatter", func(t *testing.T) {
		t.Parallel()
		root := seedMinimalValidRepo(t)
		writeFixtureFile(t, root, "internal/format/v3.go", "package format\n")
		writeFixtureFile(t, root, "internal/format/v3_bounds.go", "package format\n")
		writeFixtureFile(t, root, "site/content/unclosed.md", "---\n# Heading After Unclosed\n[ok](#heading-after-unclosed)\n")

		report, err := Check(root)
		require.NoError(t, err)
		assert.True(t, hasRule(report.Findings, "drift-format-parse"), report.Format())
	})
}

func TestDocgateMarkdownAndGovernanceEdgePaths(t *testing.T) {
	t.Parallel()

	t.Run("hugo_toml_parsing_globs_and_route_helpers", func(t *testing.T) {
		t.Parallel()
		raw := strings.Join([]string{
			"[[module.mounts]]",
			"  not_a_kv_line",
			`  source = "../docs/a\"b#keep" # trailing comment`,
			`  target = "content/concepts"`,
			`  files = ["! README.md", ""]`,
			"[[module.mounts]]",
			`  source = ""`,
			`  target = "content/empty"`,
		}, "\n")
		mounts := parseHugoMounts(raw)
		require.Len(t, mounts, 2)
		assert.Equal(t, `../docs/a\"b#keep`, mounts[0].source)
		assert.Equal(t, []string{"! README.md", ""}, mounts[0].files)

		assert.Equal(t, []string{"ok"}, extractTOMLStrings(`"ok" "unterminated`))
		assert.True(t, hugoFilesMatch("sub/file.md", "file.md", []string{"", "! README.md"}))
		assert.True(t, matchHugoGlob("sub/*.md", "sub/file.md", "file.md"))
		assert.Equal(t, "/docs/foo", normalizePortalRoute("docs/foo"))

		root := seedMinimalValidRepo(t)
		portal := &hugoPortal{routes: map[string]string{}}
		require.NoError(t, applyHugoMount(root, portal, hugoMount{source: "", target: "content/x"}))
		require.NoError(t, applyHugoMount(root, portal, hugoMount{source: "../../../../outside", target: "content/x"}))
		require.NoError(t, applyHugoMount(root, portal, hugoMount{source: "../docs/missing-dir", target: "content/x"}))

		f, found := checkTargetAnchor(root, map[string]*parsedMarkdown{}, &parsedMarkdown{relPath: "README.md"}, 1, "docs/missing.md", "h")
		assert.True(t, found)
		assert.Equal(t, "broken-link", f.Rule)
		assert.Contains(t, f.Message, "unable to read anchor target")
	})

	t.Run("hugo_toml_and_markdown_read_errors", func(t *testing.T) {
		t.Parallel()
		root := seedMinimalValidRepo(t)
		require.NoError(t, os.MkdirAll(filepath.Join(root, "site", "hugo.toml"), 0o755))
		_, _, err := checkMarkdownLinks(root)
		require.ErrorContains(t, err, "reading site/hugo.toml")

		root2 := seedMinimalValidRepo(t)
		danglingTarget := filepath.Join(t.TempDir(), "nonexistent.md")
		require.NoError(t, os.Symlink(danglingTarget, filepath.Join(root2, "docs", "escape.md")))
		_, _, err = checkMarkdownLinks(root2)
		require.Error(t, err)
	})

	t.Run("governance_edge_and_error_paths", func(t *testing.T) {
		t.Parallel()
		rows := parseSpecIndexTable("| short | row |\n| [SPEC-0001](SPEC-0001-x.md) | T | Normative | 2026-01-01 | ADR-0001 |\n")
		require.Len(t, rows, 1)

		// Missing docs/specs directory returns no symmetry findings and no error.
		noSpecsRoot := t.TempDir()
		findings, err := checkSpecLedgerSymmetry(noSpecsRoot, map[string]int{"LAW-CGROUP-01": 1})
		require.NoError(t, err)
		assert.Empty(t, findings)

		// Unreadable spec file (dangling symlink) propagates error through checkVerificationLedger.
		badSpecRoot := seedMinimalValidRepo(t)
		danglingSpec := filepath.Join(t.TempDir(), "missing-spec.md")
		require.NoError(t, os.Symlink(danglingSpec, filepath.Join(badSpecRoot, "docs", "specs", "SPEC-0099-escape.md")))
		_, err = checkVerificationLedger(badSpecRoot)
		require.Error(t, err)

		// Non-YAML files in .github/workflows are skipped; dangling YAML symlink returns read error.
		wfRoot := seedMinimalValidRepo(t)
		writeFixtureFile(t, wfRoot, ".github/workflows/README.md", "# Workflows\n")
		wfs, err := loadAllWorkflowStepIDs(wfRoot)
		require.NoError(t, err)
		assert.NotContains(t, wfs, "README.md")

		danglingWF := filepath.Join(t.TempDir(), "missing-wf.yml")
		require.NoError(t, os.Symlink(danglingWF, filepath.Join(wfRoot, ".github", "workflows", "escape.yml")))
		_, err = loadAllWorkflowStepIDs(wfRoot)
		require.Error(t, err)
	})
}

func TestDocgateDriftHelpersAndErrorPaths(t *testing.T) {
	t.Parallel()

	t.Run("ast_helper_edge_cases_and_eval_branches", func(t *testing.T) {
		t.Parallel()
		cmds := map[string]struct{}{}
		flags := map[string][]cliFlagDef{}
		collectCommandTreeFromFunc(nil, "", "", nil, nil, cmds, flags)
		collectAddedCommandsFromHelper(nil, "", nil, nil, cmds, flags)
		assert.Empty(t, cmds)

		_, ok := parseSubCallExpr(&ast.CallExpr{
			Fun: &ast.SelectorExpr{X: ast.NewIdent("pkg"), Sel: ast.NewIdent("New")},
		}, nil)
		assert.False(t, ok)

		assert.False(t, isCobraCommandType(ast.NewIdent("Command")))
		assert.False(t, isFlagReceiver(&ast.BasicLit{Kind: token.INT, Value: "1"}))

		lit := &ast.CompositeLit{
			Elts: []ast.Expr{
				ast.NewIdent("positional"),
				&ast.KeyValueExpr{Key: &ast.BasicLit{Kind: token.STRING, Value: `"k"`}, Value: ast.NewIdent("v")},
			},
		}
		assert.Equal(t, "fallback", extractCobraCommandLit(lit, nil, "fallback").useExpr)

		flagVarSel := &ast.SelectorExpr{X: ast.NewIdent("flags"), Sel: ast.NewIdent("StringVar")}
		_, ok = extractFlagFromCall(flagVarSel, nil, nil)
		assert.False(t, ok)

		flagNoPSel := &ast.SelectorExpr{X: ast.NewIdent("flags"), Sel: ast.NewIdent("String")}
		_, ok = extractFlagFromCall(flagNoPSel, []ast.Expr{&ast.BasicLit{Kind: token.STRING, Value: `"only"`}}, nil)
		assert.False(t, ok)
		_, ok = extractFlagFromCall(flagNoPSel, []ast.Expr{
			&ast.BasicLit{Kind: token.STRING, Value: `""`},
			&ast.BasicLit{Kind: token.STRING, Value: `"def"`},
			&ast.BasicLit{Kind: token.STRING, Value: `"usage"`},
		}, nil)
		assert.False(t, ok)

		flagSel := &ast.SelectorExpr{X: ast.NewIdent("flags"), Sel: ast.NewIdent("StringP")}
		_, ok = extractFlagFromCall(flagSel, []ast.Expr{&ast.BasicLit{Kind: token.STRING, Value: `"only"`}}, nil)
		assert.False(t, ok)
		_, ok = extractFlagFromCall(flagSel, []ast.Expr{
			&ast.BasicLit{Kind: token.STRING, Value: `""`},
			&ast.BasicLit{Kind: token.STRING, Value: `"n"`},
			&ast.BasicLit{Kind: token.STRING, Value: `"def"`},
			&ast.BasicLit{Kind: token.STRING, Value: `"usage"`},
		}, nil)
		assert.False(t, ok)
		_, ok = extractFlagFromCall(flagSel, []ast.Expr{
			&ast.BasicLit{Kind: token.STRING, Value: `"name"`},
			ast.NewIdent("unknownShorthand"),
			&ast.BasicLit{Kind: token.STRING, Value: `"def"`},
			&ast.BasicLit{Kind: token.STRING, Value: `"usage"`},
		}, nil)
		assert.False(t, ok)

		// Unquoted fallback for malformed string literal + unresolved binary expr + unsupported AST expr.
		val, ok := evalASTExpr(&ast.BasicLit{Kind: token.STRING, Value: `"raw`}, nil, "")
		assert.True(t, ok)
		assert.Equal(t, "raw", val)
		_, ok = evalASTExpr(&ast.BinaryExpr{X: ast.NewIdent("unkA"), Op: token.ADD, Y: ast.NewIdent("unkB")}, nil, "")
		assert.False(t, ok)
		_, ok = evalASTExpr(&ast.CompositeLit{}, nil, "")
		assert.False(t, ok)

		// evalSpecialCallExpr returns ("", false) for unrecognized calls and non-literal arguments,
		// and (envVar, true) for os.Getenv("...") calls.
		gotEnv, okEnv := evalSpecialCallExpr(&ast.CallExpr{
			Fun:  &ast.SelectorExpr{X: ast.NewIdent("os"), Sel: ast.NewIdent("Getenv")},
			Args: []ast.Expr{ast.NewIdent("envKey")},
		})
		assert.False(t, okEnv)
		assert.Empty(t, gotEnv)

		gotCall, okCall := evalASTExpr(&ast.CallExpr{Fun: ast.NewIdent("unrecognized")}, nil, "")
		assert.False(t, okCall)
		assert.Empty(t, gotCall)

		gotValidEnv, okValidEnv := evalASTExpr(&ast.CallExpr{
			Fun:  &ast.SelectorExpr{X: ast.NewIdent("os"), Sel: ast.NewIdent("Getenv")},
			Args: []ast.Expr{&ast.BasicLit{Kind: token.STRING, Value: `"MICROFAT_FOO"`}},
		}, nil, "")
		assert.True(t, okValidEnv)
		assert.Equal(t, "MICROFAT_FOO", gotValidEnv)

		// flagDefaultsMatch must not accept arbitrary non-empty defaults when doc specifies MICROFAT_*.
		assert.False(t, flagDefaultsMatch(cliFlagDef{name: "fortio", defaultVal: "wrong"}, "`MICROFAT_BENCH_FORTIO`"))
		assert.True(t, flagDefaultsMatch(cliFlagDef{name: "fortio", defaultVal: "MICROFAT_BENCH_FORTIO"}, "`MICROFAT_BENCH_FORTIO`"))
		assert.True(t, flagDefaultsMatch(cliFlagDef{name: "pprof-block-rate", defaultVal: "0"}, "`MICROFAT_PPROF_BLOCK_RATE` (`0`)"))
		assert.True(t, flagDefaultsMatch(cliFlagDef{name: "pprof-port", defaultVal: ""}, "`MICROFAT_PPROF_PORT`"))

		// evalInt64Expr non-int BasicLit and binary ADD.
		_, ok = evalInt64Expr(&ast.BasicLit{Kind: token.STRING, Value: `"str"`}, nil)
		assert.False(t, ok)
		sum, ok := evalInt64Expr(&ast.BinaryExpr{
			X:  &ast.BasicLit{Kind: token.INT, Value: "2"},
			Op: token.ADD,
			Y:  &ast.BasicLit{Kind: token.INT, Value: "3"},
		}, nil)
		assert.True(t, ok)
		assert.Equal(t, int64(5), sum)

		// evalNumericLiteralExpr invalid multiplication operand.
		_, ok = evalNumericLiteralExpr("bad * 4", nil)
		assert.False(t, ok)

		// parseBenchmarkSubcommandTable short row reset.
		benchSecs := map[string]*cliDocSection{}
		parseBenchmarkSubcommandTable("| Subcommand | Flag | Default |\n| --- | --- | --- |\n| short |\n", benchSecs)
		assert.Empty(t, benchSecs)

		// checkCommandFlagsAgainstDoc fallback shorthand missing finding.
		shFindings := checkCommandFlagsAgainstDoc(
			"demo",
			[]cliFlagDef{{name: "output", shorthand: "x"}},
			map[string]*cliDocSection{"demo": {cmdKey: "demo", body: "Use --output here."}},
			"",
		)
		require.Len(t, shFindings, 1)
		assert.Contains(t, shFindings[0].Message, "shorthand -x")

		// compareGoAndSpec0010Consts magic divergence.
		v3Findings := compareGoAndSpec0010Consts(
			map[string]string{"IndexMagicV3": "\x00\xfa\x7fMFV3"},
			"IndexMagicV3 (`\\x00\\xFA\\x7FWRONG`)",
		)
		assert.NotEmpty(t, v3Findings)
	})

	t.Run("ast_command_variants_and_meta_dedup", func(t *testing.T) {
		t.Parallel()
		root := seedMinimalValidRepo(t)
		writeFixtureFile(t, root, "cmd/microfat/extra_cmds.go", strings.Join([]string{
			testPkgMain,
			testImportCobra,
			`var hiddenTop = &cobra.Command{Use: "hidden-top", Hidden: true}`,
			`var emptyTop = &cobra.Command{Use: ""}`,
			`func newRootCmd() *cobra.Command {`,
			`	cmd := &cobra.Command{Use: "microfat"}`,
			`	cmd.AddCommand(newHiddenSubCmd(), newEmptyUseCmd(), newDetectCmd(), newPrewarmCmd())`,
			`	addExtraCommands(cmd)`,
			testRetCmd,
			`}`,
			`func newHiddenSubCmd() *cobra.Command { return &cobra.Command{Use: "secret", Hidden: true} }`,
			`func newEmptyUseCmd() *cobra.Command { return &cobra.Command{Use: ""} }`,
			`func addExtraCommands(root *cobra.Command) {`,
			`	root.AddCommand(&cobra.Command{Use: "inline-cmd"}, &cobra.Command{Use: "inline-hidden", Hidden: true})`,
			`}`,
		}, "\n"))
		writeFixtureFile(t, root, "docs/cli-reference.md", strings.Join([]string{
			testCLIHeader,
			testCLIDetect,
			testCLIPrewarm,
			"### `microfat inline-cmd`",
			"`--microfat:info`",
			testEnvExecMode,
		}, "\n"))
		writeFixtureFile(t, root, "rust/crates/microfat-stub-full/src/lib.rs", strings.Join([]string{
			`const A: &[u8] = b"--microfat:info";`,
			`const B: &[u8] = b"--microfat:info";`,
		}, "\n"))

		report, err := Check(root)
		require.NoError(t, err)
		assert.True(t, report.OK(), report.Format())
	})

	t.Run("collectPkgConsts_and_drift_read_parse_errors", func(t *testing.T) {
		t.Parallel()
		root := seedMinimalValidRepo(t)

		// collectPkgConsts: escape, missing dir, unreadable file, bad Go syntax.
		assert.NotEmpty(t, collectPkgConsts(root, "../escape"))
		assert.NotEmpty(t, collectPkgConsts(root, "does/not/exist"))
		danglingGo := filepath.Join(t.TempDir(), "missing.go")
		require.NoError(t, os.MkdirAll(filepath.Join(root, "internal", "badpkg"), 0o755))
		require.NoError(t, os.Symlink(danglingGo, filepath.Join(root, "internal", "badpkg", "esc.go")))
		writeFixtureFile(t, root, "internal/badpkg/syntax.go", "package badpkg\nconst =\n")
		assert.NotEmpty(t, collectPkgConsts(root, "internal/badpkg"))

		// Bad Go syntax in cmd/microfat fails checkCodeDocDrift.
		rSyntax := seedMinimalValidRepo(t)
		writeFixtureFile(t, rSyntax, "cmd/microfat/broken.go", "package main\nfunc (\n")
		_, err := checkCodeDocDrift(rSyntax)
		require.ErrorContains(t, err, "parsing cmd/microfat/broken.go")

		// Dangling symlink in cmd/microfat fails loadAndIndexCmdASTDir.
		rCmdEsc := seedMinimalValidRepo(t)
		require.NoError(t, os.Symlink(danglingGo, filepath.Join(rCmdEsc, "cmd", "microfat", "esc.go")))
		_, err = checkCodeDocDrift(rCmdEsc)
		require.Error(t, err)

		// Directory at rust lib.rs fails checkMetaCommandDrift.
		rMeta := seedMinimalValidRepo(t)
		require.NoError(t, os.MkdirAll(filepath.Join(rMeta, filepath.FromSlash(rustFullLibRel)), 0o755))
		_, err = checkCodeDocDrift(rMeta)
		require.Error(t, err)

		// Directory at rust format.rs fails checkCodeDocDrift.
		rFmt := seedMinimalValidRepo(t)
		fmtPath := filepath.Join(rFmt, filepath.FromSlash(rustProdFmtRel))
		require.NoError(t, os.Remove(fmtPath))
		require.NoError(t, os.MkdirAll(fmtPath, 0o755))
		_, err = checkCodeDocDrift(rFmt)
		require.Error(t, err)

		// Directory at rust format_v3.rs and SPEC-0010 fail checkFormatV3ConstantDrift.
		rV3Rust := seedMinimalValidRepo(t)
		writeFixtureFile(t, rV3Rust, goV3RelPath, "package format\nconst IndexMagicV3 = \"\\x00\\xfa\\x7fMFV3\"\nconst FormatVersion3 = 3\n")
		writeFixtureFile(t, rV3Rust, goV3BoundsRelPath, "package format\n")
		require.NoError(t, os.MkdirAll(filepath.Join(rV3Rust, filepath.FromSlash(rustProdFmtV3Rel)), 0o755))
		_, err = checkCodeDocDrift(rV3Rust)
		require.Error(t, err)

		rV3Spec := seedMinimalValidRepo(t)
		writeFixtureFile(t, rV3Spec, goV3RelPath, "package format\nconst IndexMagicV3 = \"\\x00\\xfa\\x7fMFV3\"\nconst FormatVersion3 = 3\n")
		writeFixtureFile(t, rV3Spec, goV3BoundsRelPath, "package format\n")
		require.NoError(t, os.MkdirAll(filepath.Join(rV3Spec, filepath.FromSlash(spec0010RelPath)), 0o755))
		_, err = checkCodeDocDrift(rV3Spec)
		require.Error(t, err)

		// internal/builder as a regular file or containing dangling symlink fails checkAllEnvVarDrift & checkCodeDocDrift.
		rBuilderFile := seedMinimalValidRepo(t)
		writeFixtureFile(t, rBuilderFile, "internal/builder", "not-a-dir")
		_, err = checkCodeDocDrift(rBuilderFile)
		require.Error(t, err)

		rBuilderEsc := seedMinimalValidRepo(t)
		require.NoError(t, os.MkdirAll(filepath.Join(rBuilderEsc, "internal", "builder"), 0o755))
		require.NoError(t, os.Symlink(danglingGo, filepath.Join(rBuilderEsc, "internal", "builder", "esc.go")))
		_, err = checkAllEnvVarDrift(rBuilderEsc, "", "")
		require.Error(t, err)
	})
}
