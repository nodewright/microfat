package duplcheck

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testFileMode = 0o644

func rustDuplicateBlock(fnName, comment string) string {
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "fn %s(data: &[u8]) -> Vec<u8> {\n", fnName)
	_, _ = fmt.Fprintf(&b, "    // %s\n", comment)
	b.WriteString("    let mut out = Vec::new();\n")
	for i := range 26 {
		_, _ = fmt.Fprintf(&b, "    out.extend_from_slice(&(%du32).to_le_bytes());\n", i)
	}
	b.WriteString("    out\n}\n")
	return b.String()
}

func goDuplicateBlock(fnName, comment string) string {
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "func %s(in []byte) []byte {\n", fnName)
	_, _ = fmt.Fprintf(&b, "\t// %s\n", comment)
	b.WriteString("\tvar out []byte\n")
	for i := range 26 {
		_, _ = fmt.Fprintf(&b, "\tout = append(out, byte(%d))\n", i)
	}
	b.WriteString("\treturn out\n}\n")
	return b.String()
}

func writeSource(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, rel)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), testFileMode))
}

func TestParseLanguages(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		input   string
		want    []Language
		wantErr bool
	}{
		{name: "empty_defaults", input: "", want: []Language{LangRust, LangGo}},
		{name: "single_rust", input: "rust", want: []Language{LangRust}},
		{name: "dedup_and_case", input: " Go , RUST , go ", want: []Language{LangGo, LangRust}},
		{name: "unknown", input: "python", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseLanguages(tc.input)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestTokenizeRustAndGoEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("rust_lifetimes_nested_comments_raw_and_byte_literals", func(t *testing.T) {
		t.Parallel()
		src := `/* outer /* nested */ comment
*/
fn f<'a, 'static>(s: &'a str) -> (char, u8, &'static str) {
    let ch = '\n';
    let rch = 'λ';
    let bch = b'x';
    let bs = b"byte\nstr";
    let cs = c"cstr";
    let raw = r#"raw "line1"
line2"#;
    let braw = br##"braw"#end"##;
    let _not_raw = r#id;
    let _n = 1.5e-2 + 0x10_u32;
    let _range = 0..=10;
    let _d = '\'';
    let _ = (s, bs, cs, raw, braw, _not_raw, _n, _range, _d);
    (ch, bch, rch.to_string())
}
`
		intern := newTokenInterner()
		toks := tokenize(LangRust, []byte(src), intern)
		require.NotEmpty(t, toks)
		assert.Equal(t, 3, toks[0].line, "nested block comment must advance line counter")
		last := toks[len(toks)-1]
		assert.Equal(t, 18, last.line)
	})

	t.Run("rust_unterminated_raw_and_quoted_and_char_edge", func(t *testing.T) {
		t.Parallel()
		intern := newTokenInterner()
		toks := tokenize(LangRust, []byte("let x = ';\nlet y = \"abc\\\n"), intern)
		assert.NotEmpty(t, toks)
		toksRaw := tokenize(LangRust, []byte("r#\"line1\nline2"), intern)
		assert.Len(t, toksRaw, 1)
		toksQuote := tokenize(LangRust, []byte("'"), intern)
		assert.Len(t, toksQuote, 1)
		toksBang := tokenize(LangRust, []byte("'!'"), intern)
		assert.Len(t, toksBang, 1)
		toksTick := tokenize(LangRust, []byte("`"), intern)
		assert.Len(t, toksTick, 1)
		toksShortHash := tokenize(LangRust, []byte("r##\"abc\"#"), intern)
		assert.Len(t, toksShortHash, 1)
		toksEscNL := tokenize(LangGo, []byte("\"a\\\nb\"\nlet"), intern)
		require.Len(t, toksEscNL, 2)
		assert.Equal(t, 3, toksEscNL[1].line)
		toksUntermTick := tokenize(LangGo, []byte("var s = `unterminated"), intern)
		assert.Len(t, toksUntermTick, 4)
	})

	t.Run("go_comments_raw_backtick_and_operators", func(t *testing.T) {
		t.Parallel()
		src := `package p
// line comment
/* block
comment */
var s = ` + "`raw\nstring`" + `
var t = "esc\n\"str\""
var r = '\n'
var n = 1e+3 + 2.5
var f = a &^ b
var g = func() int { return 1 << 2 }
`
		intern := newTokenInterner()
		toks := tokenize(LangGo, []byte(src), intern)
		require.NotEmpty(t, toks)
		assert.Equal(t, 1, toks[0].line)
		assert.Equal(t, 11, toks[len(toks)-1].line)
	})
}

func TestCheckDetectsClonesAndRespectsFilters(t *testing.T) {
	t.Parallel()

	t.Run("same_file_and_cross_file_rust_and_go", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		body := rustDuplicateBlock("alpha", "comment one")
		body2 := rustDuplicateBlock("beta", "different comment")
		writeSource(t, root, "src/a.rs", body+"\n"+body2)
		writeSource(t, root, "src/b.rs", rustDuplicateBlock("gamma", "other file"))
		writeSource(t, root, "pkg/a.go", goDuplicateBlock("one", "first"))
		writeSource(t, root, "pkg/b.go", goDuplicateBlock("two", "second"))
		writeSource(t, root, "target/ignored.rs", body)
		writeSource(t, root, "formal/ignored.go", goDuplicateBlock("three", "ignored"))
		writeSource(t, root, "notes.txt", body)

		report, err := Check(Config{RootDir: root})
		require.NoError(t, err)
		assert.Equal(t, 4, report.FilesScanned)
		assert.False(t, report.OK())
		require.GreaterOrEqual(t, len(report.Findings), 2)

		var sawRust, sawGo bool
		for _, f := range report.Findings {
			if f.Language == LangRust {
				sawRust = true
			}
			if f.Language == LangGo {
				sawGo = true
			}
			assert.GreaterOrEqual(t, f.CodeLines, DefaultMinLines)
			assert.GreaterOrEqual(t, f.Tokens, DefaultMinTokens)
		}
		assert.True(t, sawRust)
		assert.True(t, sawGo)

		formatted := report.Format()
		assert.Contains(t, formatted, "dupl-check: FAIL")
		assert.Contains(t, formatted, "[rust]")
		assert.Contains(t, formatted, "[go]")
	})

	t.Run("go_tests_and_testdata_skipped_by_default_and_opt_in", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeSource(t, root, "pkg/a_test.go", "package p\n"+goDuplicateBlock("one", "first"))
		writeSource(t, root, "pkg/b_test.go", "package p\n"+goDuplicateBlock("two", "second"))
		writeSource(t, root, "pkg/testdata/x.go", "package p\n"+goDuplicateBlock("three", "ignored"))
		writeSource(t, root, "pkg/testdata/y.go", "package p\n"+goDuplicateBlock("four", "ignored"))

		defaultReport, err := Check(Config{RootDir: root})
		require.NoError(t, err)
		assert.Equal(t, 0, defaultReport.FilesScanned)
		assert.True(t, defaultReport.OK())

		optInReport, err := Check(Config{RootDir: root, IncludeGoTests: true})
		require.NoError(t, err)
		assert.Equal(t, 2, optInReport.FilesScanned)
		assert.False(t, optInReport.OK())
		require.Len(t, optInReport.Findings, 1)
		assert.Equal(t, "pkg/a_test.go", optInReport.Findings[0].FileA)
		assert.Equal(t, "pkg/b_test.go", optInReport.Findings[0].FileB)
	})

	t.Run("below_threshold_and_cross_language_are_clean", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeSource(t, root, "small.rs", "fn a() { let x = 1; }\nfn b() { let x = 1; }\n")
		writeSource(t, root, "same.go", "package p\nfunc a() { x := 1; _ = x }\n")
		report, err := Check(Config{RootDir: root, MinLines: 24, MinTokens: 150})
		require.NoError(t, err)
		assert.True(t, report.OK())
		assert.Equal(t, 2, report.FilesScanned)
		assert.Equal(t, "dupl-check: OK (2 files scanned, 0 duplicate blocks found)\n", report.Format())
	})

	t.Run("invalid_root_errors", func(t *testing.T) {
		t.Parallel()
		_, err := Check(Config{RootDir: filepath.Join(t.TempDir(), "missing")})
		require.Error(t, err)

		filePath := filepath.Join(t.TempDir(), "file.rs")
		require.NoError(t, os.WriteFile(filePath, []byte("fn a() {}\n"), testFileMode))
		_, err = Check(Config{RootDir: filePath})
		require.Error(t, err)
	})

	t.Run("empty_root_uses_cwd_and_normalize_and_sort", func(t *testing.T) {
		t.Parallel()
		const fileA = "a.rs"
		cfg, err := normalizeConfig(Config{})
		require.NoError(t, err)
		assert.True(t, filepath.IsAbs(cfg.RootDir))
		assert.Equal(t, DefaultMinLines, cfg.MinLines)
		assert.Equal(t, DefaultMinTokens, cfg.MinTokens)

		got := normalizeFinding(Finding{
			Language:   LangRust,
			FileA:      "b.rs",
			StartLineA: 10,
			EndLineA:   30,
			FileB:      fileA,
			StartLineB: 5,
			EndLineB:   25,
		})
		assert.Equal(t, fileA, got.FileA)
		assert.Equal(t, "b.rs", got.FileB)

		sameFile := normalizeFinding(Finding{
			Language:   LangRust,
			FileA:      fileA,
			StartLineA: 40,
			EndLineA:   60,
			FileB:      fileA,
			StartLineB: 5,
			EndLineB:   25,
		})
		assert.Equal(t, 5, sameFile.StartLineA)
		assert.Equal(t, 40, sameFile.StartLineB)

		findings := []Finding{
			{Language: LangRust, FileA: "b.rs", StartLineA: 1, FileB: "c.rs", StartLineB: 1},
			{Language: LangGo, FileA: "z.go", StartLineA: 1, FileB: "z.go", StartLineB: 20},
			{Language: LangRust, FileA: fileA, StartLineA: 10, FileB: "b.rs", StartLineB: 2},
			{Language: LangRust, FileA: fileA, StartLineA: 1, FileB: "b.rs", StartLineB: 2},
			{Language: LangRust, FileA: fileA, StartLineA: 1, FileB: fileA, StartLineB: 50},
			{Language: LangRust, FileA: fileA, StartLineA: 1, FileB: fileA, StartLineB: 25},
		}
		sortFindings(findings)
		assert.Equal(t, LangGo, findings[0].Language)
		assert.Equal(t, fileA, findings[1].FileA)
		assert.Equal(t, 25, findings[1].StartLineB)
	})

	t.Run("evaluate_pair_edge_cases", func(t *testing.T) {
		t.Parallel()
		const sampleFile = "pair.rs"
		files := []sourceFile{{relPath: sampleFile, absPath: sampleFile}}
		tokens := []flatToken{
			{id: 1, fileIdx: 0, line: 1},
			{id: 2, fileIdx: 0, line: 1},
			{id: 3, fileIdx: 0, line: 1},
			{id: 9, fileIdx: 0, line: 2},
			{id: 1, fileIdx: 0, line: 3},
			{id: 2, fileIdx: 0, line: 3},
			{id: 3, fileIdx: 0, line: 3},
			{id: 1, fileIdx: 0, line: 4},
			{id: 2, fileIdx: 0, line: 4},
			{id: 4, fileIdx: 0, line: 4},
		}

		// Swapped indices (i > j) still match when minLines is satisfied.
		f, ok := evaluatePair(LangRust, files, tokens, 4, 0, 1, 3)
		require.True(t, ok)
		assert.Equal(t, 1, f.StartLineA)
		assert.Equal(t, 3, f.StartLineB)

		// Overlapping window rejected.
		_, ok = evaluatePair(LangRust, files, tokens, 0, 2, 1, 3)
		assert.False(t, ok)

		// Hash-collision guard rejects mismatched tokens.
		_, ok = evaluatePair(LangRust, files, tokens, 0, 7, 1, 3)
		assert.False(t, ok)

		// Enough matching tokens, too few distinct source lines.
		_, ok = evaluatePair(LangRust, files, tokens, 0, 4, 2, 3)
		assert.False(t, ok)
	})

	t.Run("unreadable_dir_and_file_error", func(t *testing.T) {
		t.Parallel()
		if os.Geteuid() == 0 {
			t.Skip("root ignores chmod 0000 permissions")
		}
		dirRoot := t.TempDir()
		unreadableDir := filepath.Join(dirRoot, "locked")
		require.NoError(t, os.MkdirAll(unreadableDir, 0o700))
		writeSource(t, dirRoot, "locked/a.rs", "fn a() {}\n")
		require.NoError(t, os.Chmod(unreadableDir, 0o000))
		t.Cleanup(func() { _ = os.Chmod(unreadableDir, 0o700) })
		_, err := Check(Config{RootDir: dirRoot})
		require.Error(t, err)

		fileRoot := t.TempDir()
		unreadableFile := filepath.Join(fileRoot, "secret.rs")
		require.NoError(t, os.WriteFile(unreadableFile, []byte("fn s() {}\n"), 0o000))
		t.Cleanup(func() { _ = os.Chmod(unreadableFile, testFileMode) })
		_, err = Check(Config{RootDir: fileRoot})
		require.Error(t, err)
	})
}
