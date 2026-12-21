// Command dupl-check detects duplicated Rust and Go token sequences across the repository.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/nodewright/microfat/internal/duplcheck"
)

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dupl-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rootDir := fs.String("root", ".", "Repository root directory")
	minLines := fs.Int("min-lines", duplcheck.DefaultMinLines, "Minimum distinct code lines per duplicate block")
	minTokens := fs.Int("min-tokens", duplcheck.DefaultMinTokens, "Minimum contiguous matching tokens per duplicate block")
	langCSV := fs.String("lang", "", "Optional comma-separated language filter (rust,go)")
	includeGoTests := fs.Bool("include-go-tests", false, "Include Go *_test.go files in duplication scan")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "usage: dupl-check [--root DIR] [--min-lines N] [--min-tokens N] [--lang CSV] [--include-go-tests]")
		return 1
	}
	langs, err := duplcheck.ParseLanguages(*langCSV)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "dupl-check error: %v\n", err)
		return 1
	}
	report, err := duplcheck.Check(duplcheck.Config{
		RootDir:        *rootDir,
		MinLines:       *minLines,
		MinTokens:      *minTokens,
		Languages:      langs,
		IncludeGoTests: *includeGoTests,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "dupl-check error: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprint(stdout, report.Format())
	if !report.OK() {
		return 1
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
