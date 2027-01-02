package duplcheck

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const (
	testFileMode     = 0o644
	testFIFOArgsMode = 0o600
	fifoCheckTimeout = 2 * time.Second
)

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

func tokenLexemes(lang Language, src []byte) []string {
	intern := newTokenInterner()
	toks := tokenize(lang, src, intern)
	byID := make(map[uint32]string, len(intern.ids))
	for lexeme, id := range intern.ids {
		byID[id] = lexeme
	}
	out := make([]string, len(toks))
	for idx, tok := range toks {
		out[idx] = byID[tok.id]
	}
	return out
}

func TestLexNumberSuffixesAndExponents(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		lang       Language
		src        string
		wantTokens []string
	}{
		{
			name:       "rust_usize_subtraction",
			lang:       LangRust,
			src:        "1usize-1",
			wantTokens: []string{"1usize", "-", "1"},
		},
		{
			name:       "rust_usize_addition",
			lang:       LangRust,
			src:        "0usize+len",
			wantTokens: []string{"0usize", "+", "len"},
		},
		{
			name:       "rust_isize_subtraction",
			lang:       LangRust,
			src:        "1isize-x",
			wantTokens: []string{"1isize", "-", "x"},
		},
		{
			name:       "rust_hex_e_subtraction",
			lang:       LangRust,
			src:        "0x1e-1",
			wantTokens: []string{"0x1e", "-", "1"},
		},
		{
			name:       "rust_binary_e_subtraction",
			lang:       LangRust,
			src:        "0b10_1e-1",
			wantTokens: []string{"0b10_1e", "-", "1"},
		},
		{
			name:       "rust_octal_e_subtraction",
			lang:       LangRust,
			src:        "0o7_7e-1",
			wantTokens: []string{"0o7_7e", "-", "1"},
		},
		{
			name:       "rust_decimal_exponent_unsigned",
			lang:       LangRust,
			src:        "1_000e2",
			wantTokens: []string{"1_000e2"},
		},
		{
			name:       "rust_suffix_followed_by_method_call",
			lang:       LangRust,
			src:        "1u32.min(2)",
			wantTokens: []string{"1u32", ".", "min", "(", "2", ")"},
		},
		{
			name:       "rust_decimal_exponent_minus",
			lang:       LangRust,
			src:        "1e-5",
			wantTokens: []string{"1e-5"},
		},
		{
			name:       "rust_decimal_exponent_plus",
			lang:       LangRust,
			src:        "1.5E+2",
			wantTokens: []string{"1.5E+2"},
		},
		{
			name:       "rust_hex_float_exponent_minus",
			lang:       LangRust,
			src:        "0x1p-2",
			wantTokens: []string{"0x1p-2"},
		},
		{
			name:       "rust_hex_float_exponent_plus",
			lang:       LangRust,
			src:        "0x1.8p+3",
			wantTokens: []string{"0x1.8p+3"},
		},
		{
			name:       "go_hex_float_exponent_plus",
			lang:       LangGo,
			src:        "0x1.8p+3",
			wantTokens: []string{"0x1.8p+3"},
		},
		{
			name:       "go_hex_float_hex_fractional",
			lang:       LangGo,
			src:        "0x1.ap+2",
			wantTokens: []string{"0x1.ap+2"},
		},
		{
			name:       "go_hex_float_upper_fractional",
			lang:       LangGo,
			src:        "0x1.Fp-3",
			wantTokens: []string{"0x1.Fp-3"},
		},
		{
			name:       "multi_dot_decimal_rejected",
			lang:       LangGo,
			src:        "1.2.3.4",
			wantTokens: []string{"1.2", ".", "3.4"},
		},
		{
			name:       "multi_dot_hex_rejected",
			lang:       LangGo,
			src:        "0x1.a.b",
			wantTokens: []string{"0x1.a", ".", "b"},
		},
		{
			name:       "binary_dot_rejected",
			lang:       LangRust,
			src:        "0b10.1",
			wantTokens: []string{"0b10", ".", "1"},
		},
		{
			name:       "octal_dot_rejected",
			lang:       LangRust,
			src:        "0o7.1",
			wantTokens: []string{"0o7", ".", "1"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := tokenLexemes(tc.lang, []byte(tc.src))
			assert.Equal(t, tc.wantTokens, got)
			assert.Equal(t, len(tc.wantTokens[0]), lexNumber([]byte(tc.src), 0))
		})
	}
}

func TestLexRustSingleQuoteUTF8(t *testing.T) {
	t.Parallel()
	const replacementCharLiteral = "'\uFFFD'"
	cases := []struct {
		name       string
		src        []byte
		wantFirst  int
		wantTokens []string
	}{
		{
			name:       "replacement_char_literal_keeps_subsequent_tokens_synced",
			src:        []byte(replacementCharLiteral + "; let x = 'a';"),
			wantFirst:  len(replacementCharLiteral),
			wantTokens: []string{replacementCharLiteral, ";", "let", "x", "=", "'a'", ";"},
		},
		{
			name:       "replacement_char_literal_before_ident",
			src:        []byte(replacementCharLiteral + "foo"),
			wantFirst:  len(replacementCharLiteral),
			wantTokens: []string{replacementCharLiteral, "foo"},
		},
		{
			name:       "invalid_raw_utf8_falls_back_cleanly",
			src:        []byte{'\'', 0xff, '\'', ';', ' ', 'x'},
			wantFirst:  1,
			wantTokens: []string{"'", "\xff", "'", ";", "x"},
		},
		{
			name:       "invalid_raw_utf8_before_ident_falls_back_cleanly",
			src:        []byte{'\'', 0xff, 'a'},
			wantFirst:  1,
			wantTokens: []string{"'", "\xff", "a"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			line := 1
			assert.Equal(t, tc.wantFirst, lexRustSingleQuote(tc.src, 0, &line))
			assert.Equal(t, tc.wantTokens, tokenLexemes(LangRust, tc.src))
		})
	}
}

func TestCheckSkipsNonRegularEntries(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		setup     func(t *testing.T, root string)
		wantFiles int
		wantRel   []string
	}{
		{
			name: "escaping_file_symlink",
			setup: func(t *testing.T, root string) {
				outside := t.TempDir()
				outsideFile := filepath.Join(outside, "outside.rs")
				require.NoError(t, os.WriteFile(outsideFile, []byte(rustDuplicateBlock("outside", "escape")), testFileMode))
				writeSource(t, root, "src/real.rs", rustDuplicateBlock("real", "local"))
				require.NoError(t, os.Symlink(outsideFile, filepath.Join(root, "src", "escape.rs")))
			},
			wantFiles: 1,
			wantRel:   []string{"src/real.rs"},
		},
		{
			name: "escaping_dir_symlink",
			setup: func(t *testing.T, root string) {
				outside := t.TempDir()
				writeSource(t, outside, "a.rs", rustDuplicateBlock("a", "one"))
				writeSource(t, outside, "b.rs", rustDuplicateBlock("b", "two"))
				require.NoError(t, os.Symlink(outside, filepath.Join(root, "linked_dir")))
			},
			wantFiles: 0,
		},
		{
			name: "in_repo_file_symlink",
			setup: func(t *testing.T, root string) {
				writeSource(t, root, "src/real.rs", rustDuplicateBlock("real", "local"))
				require.NoError(t, os.Symlink("real.rs", filepath.Join(root, "src", "alias.rs")))
			},
			wantFiles: 1,
			wantRel:   []string{"src/real.rs"},
		},
		{
			name: "dangling_symlink",
			setup: func(t *testing.T, root string) {
				writeSource(t, root, "src/real.rs", "fn real() {}\n")
				require.NoError(t, os.Symlink("missing.rs", filepath.Join(root, "src", "dangling.rs")))
			},
			wantFiles: 1,
			wantRel:   []string{"src/real.rs"},
		},
		{
			name: "fifo_named_pipe",
			setup: func(t *testing.T, root string) {
				writeSource(t, root, "src/real.rs", "fn real() {}\n")
				require.NoError(t, unix.Mkfifo(filepath.Join(root, "src", "pipe.rs"), testFIFOArgsMode))
			},
			wantFiles: 1,
			wantRel:   []string{"src/real.rs"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			tc.setup(t, root)

			discovered, err := discoverFiles(root, []Language{LangRust, LangGo}, false)
			require.NoError(t, err)
			var gotRel []string
			for _, sf := range discovered[LangRust] {
				gotRel = append(gotRel, sf.relPath)
			}
			assert.Equal(t, tc.wantRel, gotRel)

			type checkResult struct {
				report Report
				err    error
			}
			done := make(chan checkResult, 1)
			go func() {
				rep, checkErr := Check(Config{RootDir: root})
				done <- checkResult{report: rep, err: checkErr}
			}()

			timer := time.NewTimer(fifoCheckTimeout)
			defer timer.Stop()
			select {
			case res := <-done:
				require.NoError(t, res.err)
				assert.Equal(t, tc.wantFiles, res.report.FilesScanned)
				assert.True(t, res.report.OK())
			case <-timer.C:
				t.Fatalf("Check timed out after %v on non-regular entry %s", fifoCheckTimeout, tc.name)
			}
		})
	}
}

func TestAdjacentOverlapTruncatedCloneAndDeterministicTokens(t *testing.T) {
	t.Parallel()

	t.Run("evaluate_pair_adjacent_overlap_truncation", func(t *testing.T) {
		t.Parallel()
		const (
			pairFile      = "adj.rs"
			minLinesThree = 3
			minLinesFour  = 4
			idxFour       = 4
			idxFive       = 5
			idxSix        = 6
		)
		files := []sourceFile{{relPath: pairFile, absPath: pairFile}}
		cases := []struct {
			name      string
			tokens    []flatToken
			i, j      int
			minLines  int
			minTokens int
			wantOK    bool
			wantStart int
			wantEnd   int
			wantToks  int
		}{
			{
				name: "overlap_truncated_predecessor_allows_exact_min_lines_adjacent_clone",
				tokens: []flatToken{
					{id: 1, fileIdx: 0, line: 1},
					{id: 2, fileIdx: 0, line: 1},
					{id: idxFour, fileIdx: 0, line: 2},
					{id: idxFive, fileIdx: 0, line: minLinesThree},
					{id: 1, fileIdx: 0, line: minLinesFour},
					{id: 2, fileIdx: 0, line: idxFive},
					{id: idxFour, fileIdx: 0, line: idxSix},
					{id: idxFive, fileIdx: 0, line: idxSix + 1},
					{id: 1, fileIdx: 0, line: idxSix + 2},
				},
				i:         1,
				j:         idxFive,
				minLines:  minLinesFour,
				minTokens: minLinesFour,
				wantOK:    true,
				wantStart: 1,
				wantEnd:   minLinesFour,
				wantToks:  minLinesFour,
			},
			{
				name: "non_truncated_predecessor_still_suppresses_suffix",
				tokens: []flatToken{
					{id: 1, fileIdx: 0, line: 1},
					{id: 2, fileIdx: 0, line: 2},
					{id: minLinesThree, fileIdx: 0, line: minLinesThree},
					{id: idxFour, fileIdx: 0, line: minLinesFour},
					{id: idxFive, fileIdx: 0, line: idxFive},
					{id: 1, fileIdx: 0, line: idxSix},
					{id: 2, fileIdx: 0, line: idxSix + 1},
					{id: minLinesThree, fileIdx: 0, line: idxSix + 2},
					{id: idxFour, fileIdx: 0, line: idxSix + minLinesThree},
				},
				i:         1,
				j:         idxSix,
				minLines:  minLinesThree,
				minTokens: minLinesThree,
				wantOK:    false,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				got, ok := evaluatePair(LangRust, files, tc.tokens, tc.i, tc.j, tc.minLines, tc.minTokens)
				require.Equal(t, tc.wantOK, ok)
				if !tc.wantOK {
					return
				}
				assert.Equal(t, tc.wantStart, got.StartLineA)
				assert.Equal(t, tc.wantEnd, got.EndLineA)
				assert.Equal(t, tc.wantToks, got.Tokens)
				assert.Equal(t, tc.minLines, got.CodeLines)
			})
		}
	})

	t.Run("check_reports_exact_min_lines_adjacent_clone", func(t *testing.T) {
		t.Parallel()
		const (
			threshold = 4
			endLineB  = 8
		)
		root := t.TempDir()
		writeSource(t, root, "adjacent.rs", "x =\n1\n;\nx\n=\n1\n;\nx\n")

		report, err := Check(Config{
			RootDir:   root,
			MinLines:  threshold,
			MinTokens: threshold,
			Languages: []Language{LangRust},
		})
		require.NoError(t, err)
		require.Len(t, report.Findings, 1)
		f := report.Findings[0]
		assert.Equal(t, "adjacent.rs", f.FileA)
		assert.Equal(t, 1, f.StartLineA)
		assert.Equal(t, threshold, f.EndLineA)
		assert.Equal(t, "adjacent.rs", f.FileB)
		assert.Equal(t, threshold+1, f.StartLineB)
		assert.Equal(t, endLineB, f.EndLineB)
		assert.Equal(t, threshold, f.CodeLines)
		assert.Equal(t, threshold, f.Tokens)
	})

	t.Run("deterministic_maximal_tokens_retention", func(t *testing.T) {
		t.Parallel()
		const (
			minLines    = 3
			minTokens   = 3
			maxTokens   = 7
			repeatRuns  = 25
			expectedEnd = 3
		)
		root := t.TempDir()
		writeSource(t, root, "a.rs", "p x y\nx\ny x y\n")
		writeSource(t, root, "b.rs", "p x y x\ny\nx y\n")

		for run := range repeatRuns {
			report, err := Check(Config{
				RootDir:   root,
				MinLines:  minLines,
				MinTokens: minTokens,
				Languages: []Language{LangRust},
			})
			require.NoError(t, err, "run %d", run)
			require.Len(t, report.Findings, 1, "run %d", run)
			f := report.Findings[0]
			assert.Equal(t, "a.rs", f.FileA, "run %d", run)
			assert.Equal(t, 1, f.StartLineA, "run %d", run)
			assert.Equal(t, expectedEnd, f.EndLineA, "run %d", run)
			assert.Equal(t, "b.rs", f.FileB, "run %d", run)
			assert.Equal(t, 1, f.StartLineB, "run %d", run)
			assert.Equal(t, expectedEnd, f.EndLineB, "run %d", run)
			assert.Equal(t, minLines, f.CodeLines, "run %d", run)
			assert.Equal(t, maxTokens, f.Tokens, "run %d", run)
		}
	})

	t.Run("deterministic_sort_tie_breaking_on_shared_start", func(t *testing.T) {
		t.Parallel()
		const (
			minLines     = 2
			minTokens    = 3
			tieBreakRuns = 50
		)
		root := t.TempDir()
		writeSource(t, root, "a.rs", "X Y Z\nX Y Z\nX\nW\n")
		writeSource(t, root, "b.rs", "Y Z X Y Z\nX\nY Z\nK\n")

		firstReport, err := Check(Config{
			RootDir:   root,
			MinLines:  minLines,
			MinTokens: minTokens,
			Languages: []Language{LangRust},
		})
		require.NoError(t, err)
		require.GreaterOrEqual(t, len(firstReport.Findings), 2)

		var hasSharedStart bool
		for idx := 1; idx < len(firstReport.Findings); idx++ {
			prev, cur := firstReport.Findings[idx-1], firstReport.Findings[idx]
			if prev.FileA == cur.FileA && prev.StartLineA == cur.StartLineA &&
				prev.FileB == cur.FileB && prev.StartLineB == cur.StartLineB {
				hasSharedStart = true
				break
			}
		}
		require.True(t, hasSharedStart, "expected findings sharing (FileA, StartLineA, FileB, StartLineB)")
		wantFormatted := firstReport.Format()

		for run := range tieBreakRuns {
			report, runErr := Check(Config{
				RootDir:   root,
				MinLines:  minLines,
				MinTokens: minTokens,
				Languages: []Language{LangRust},
			})
			require.NoError(t, runErr, "run %d", run)
			assert.Equal(t, firstReport.Findings, report.Findings, "run %d", run)
			assert.Equal(t, wantFormatted, report.Format(), "run %d", run)
		}
	})
}
