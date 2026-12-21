package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRun(t *testing.T) {
	t.Parallel()
	const (
		flagLang = "--lang"
		flagRoot = "--root"
	)

	t.Run("clean_tree_exits_zero", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(root, "ok.rs"), []byte("fn a() {}\n"), 0o644))
		var stdout, stderr bytes.Buffer
		code := run([]string{flagRoot, root, flagLang, "rust"}, &stdout, &stderr)
		assert.Equal(t, 0, code)
		assert.Contains(t, stdout.String(), "dupl-check: OK")
		assert.Empty(t, stderr.String())
	})

	t.Run("duplicate_block_exits_one", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		var body strings.Builder
		for _, fn := range []string{"first", "second"} {
			_, _ = fmt.Fprintf(&body, "fn %s() -> Vec<u8> {\n    let mut out = Vec::new();\n", fn)
			for i := range 26 {
				_, _ = fmt.Fprintf(&body, "    out.push(%du8);\n", i)
			}
			body.WriteString("    out\n}\n")
		}
		require.NoError(t, os.WriteFile(filepath.Join(root, "dup.rs"), []byte(body.String()), 0o644))
		var stdout, stderr bytes.Buffer
		code := run([]string{flagRoot, root, flagLang, "rust"}, &stdout, &stderr)
		assert.Equal(t, 1, code)
		assert.Contains(t, stdout.String(), "dupl-check: FAIL")
		assert.Contains(t, stdout.String(), "dup.rs:")
		assert.Empty(t, stderr.String())
	})

	t.Run("include_go_tests_flag", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		var body strings.Builder
		body.WriteString("package p\n")
		for _, fn := range []string{"first", "second"} {
			_, _ = fmt.Fprintf(&body, "func %s() []byte {\n\tvar out []byte\n", fn)
			for i := range 26 {
				_, _ = fmt.Fprintf(&body, "\tout = append(out, byte(%d))\n", i)
			}
			body.WriteString("\treturn out\n}\n")
		}
		require.NoError(t, os.WriteFile(filepath.Join(root, "dup_test.go"), []byte(body.String()), 0o644))

		var stdout, stderr bytes.Buffer
		assert.Equal(t, 0, run([]string{flagRoot, root, flagLang, "go"}, &stdout, &stderr))
		assert.Contains(t, stdout.String(), "dupl-check: OK")

		stdout.Reset()
		stderr.Reset()
		assert.Equal(t, 1, run([]string{flagRoot, root, flagLang, "go", "--include-go-tests"}, &stdout, &stderr))
		assert.Contains(t, stdout.String(), "dup_test.go:")
	})

	t.Run("error_cases_exit_one", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			args []string
			want string
		}{
			{name: "bad_flag", args: []string{"--nope"}, want: "flag provided but not defined"},
			{name: "extra_arg", args: []string{"extra"}, want: "usage: dupl-check"},
			{name: "bad_lang", args: []string{flagLang, "java"}, want: "unsupported language"},
			{name: "missing_root", args: []string{flagRoot, filepath.Join(t.TempDir(), "missing")}, want: "dupl-check error:"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				var stdout, stderr bytes.Buffer
				code := run(tc.args, &stdout, &stderr)
				assert.Equal(t, 1, code)
				assert.Contains(t, stderr.String(), tc.want)
			})
		}
	})
}
