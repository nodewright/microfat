package duplcheck

import (
	"cmp"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	// DefaultMinLines is the default minimum distinct token-bearing source lines per clone.
	DefaultMinLines = 24
	// DefaultMinTokens is the default minimum contiguous matching tokens per clone.
	DefaultMinTokens = 150

	hashBase      uint64 = 11400714819323198485
	minBucketSize        = 2
)

var skippedDirs = map[string]bool{
	".git":         true,
	".work":        true,
	".go":          true,
	"dist":         true,
	"bin":          true,
	"vendor":       true,
	"target":       true,
	"site":         true,
	"formal":       true,
	"experiments":  true,
	"node_modules": true,
	"testdata":     true,
}

// Config controls which files and duplication thresholds Check evaluates.
type Config struct {
	RootDir        string
	MinLines       int
	MinTokens      int
	Languages      []Language
	IncludeGoTests bool
}

// Finding describes one maximal non-overlapping duplicate token span pair.
type Finding struct {
	Language   Language
	FileA      string
	StartLineA int
	EndLineA   int
	FileB      string
	StartLineB int
	EndLineB   int
	CodeLines  int
	Tokens     int
}

// Report summarizes a completed duplication scan.
type Report struct {
	FilesScanned int
	Findings     []Finding
}

// OK reports whether zero duplicate code blocks were found.
func (r Report) OK() bool {
	return len(r.Findings) == 0
}

// Format renders the report as deterministic human-readable text.
func (r Report) Format() string {
	if r.OK() {
		return fmt.Sprintf("dupl-check: OK (%d files scanned, 0 duplicate blocks found)\n", r.FilesScanned)
	}
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "dupl-check: FAIL (%d files scanned, %d duplicate block(s) found)\n",
		r.FilesScanned, len(r.Findings))
	for _, f := range r.Findings {
		_, _ = fmt.Fprintf(&b, "  [%s] %s:%d-%d <-> %s:%d-%d (%d code lines, %d tokens)\n",
			f.Language, f.FileA, f.StartLineA, f.EndLineA, f.FileB, f.StartLineB, f.EndLineB,
			f.CodeLines, f.Tokens)
	}
	return b.String()
}

type sourceFile struct {
	relPath string
	absPath string
}

type flatToken struct {
	id      uint32
	fileIdx int
	line    int
}

type findingKey struct {
	fileA      string
	startLineA int
	endLineA   int
	fileB      string
	startLineB int
	endLineB   int
}

// Check scans eligible source files under cfg.RootDir for duplicated token blocks.
func Check(cfg Config) (Report, error) {
	resolved, err := normalizeConfig(cfg)
	if err != nil {
		return Report{}, err
	}
	filesByLang, err := discoverFiles(resolved.RootDir, resolved.Languages, resolved.IncludeGoTests)
	if err != nil {
		return Report{}, err
	}

	var report Report
	for _, lang := range resolved.Languages {
		files := filesByLang[lang]
		report.FilesScanned += len(files)
		findings, scanErr := findClones(lang, files, resolved.MinLines, resolved.MinTokens)
		if scanErr != nil {
			return Report{}, scanErr
		}
		report.Findings = append(report.Findings, findings...)
	}

	sortFindings(report.Findings)
	return report, nil
}

func normalizeConfig(cfg Config) (Config, error) {
	rootDir := cfg.RootDir
	if rootDir == "" {
		rootDir = "."
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return Config{}, fmt.Errorf("resolve root %q: %w", rootDir, err)
	}
	info, err := os.Stat(absRoot)
	if err != nil {
		return Config{}, fmt.Errorf("stat root %q: %w", rootDir, err)
	}
	if !info.IsDir() {
		return Config{}, fmt.Errorf("root %q is not a directory", rootDir)
	}
	if cfg.MinLines <= 0 {
		cfg.MinLines = DefaultMinLines
	}
	if cfg.MinTokens <= 0 {
		cfg.MinTokens = DefaultMinTokens
	}
	if len(cfg.Languages) == 0 {
		cfg.Languages = []Language{LangRust, LangGo}
	}
	cfg.RootDir = absRoot
	return cfg, nil
}

func discoverFiles(rootDir string, langs []Language, includeGoTests bool) (map[Language][]sourceFile, error) {
	enabled := make(map[Language]bool, len(langs))
	for _, lang := range langs {
		enabled[lang] = true
	}
	result := make(map[Language][]sourceFile, len(langs))
	err := filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if path != rootDir && skippedDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		lang, ok := languageForPath(path)
		if !ok || !enabled[lang] {
			return nil
		}
		if lang == LangGo && !includeGoTests && strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		rel, relErr := filepath.Rel(rootDir, path)
		if relErr != nil {
			return relErr
		}
		result[lang] = append(result[lang], sourceFile{
			relPath: filepath.ToSlash(rel),
			absPath: path,
		})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %q: %w", rootDir, err)
	}
	for _, lang := range langs {
		slices.SortFunc(result[lang], func(a, b sourceFile) int {
			return strings.Compare(a.relPath, b.relPath)
		})
	}
	return result, nil
}

func languageForPath(path string) (Language, bool) {
	switch filepath.Ext(path) {
	case ".rs":
		return LangRust, true
	case ".go":
		return LangGo, true
	default:
		return "", false
	}
}

func findClones(lang Language, files []sourceFile, minLines, minTokens int) ([]Finding, error) {
	intern := newTokenInterner()
	tokens := make([]flatToken, 0)
	for fileIdx, file := range files {
		src, err := os.ReadFile(file.absPath) // #nosec G304 -- path discovered under validated RootDir
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", file.relPath, err)
		}
		fileTokens := tokenize(lang, src, intern)
		for _, tok := range fileTokens {
			tokens = append(tokens, flatToken{
				id:      tok.id,
				fileIdx: fileIdx,
				line:    tok.line,
			})
		}
		tokens = append(tokens, flatToken{
			id:      sentinelBit | uint32(fileIdx),
			fileIdx: fileIdx,
		})
	}
	if len(tokens) < minTokens {
		return nil, nil
	}

	buckets := indexWindows(tokens, minTokens)
	bestByKey := make(map[findingKey]Finding)
	for _, positions := range buckets {
		if len(positions) < minBucketSize {
			continue
		}
		for a := range positions {
			for b := a + 1; b < len(positions); b++ {
				f, ok := evaluatePair(lang, files, tokens, positions[a], positions[b], minLines, minTokens)
				if !ok {
					continue
				}
				key := findingKey{
					fileA:      f.FileA,
					startLineA: f.StartLineA,
					endLineA:   f.EndLineA,
					fileB:      f.FileB,
					startLineB: f.StartLineB,
					endLineB:   f.EndLineB,
				}
				prev, exists := bestByKey[key]
				if !exists || f.Tokens > prev.Tokens || (f.Tokens == prev.Tokens && f.CodeLines > prev.CodeLines) {
					bestByKey[key] = f
				}
			}
		}
	}
	findings := make([]Finding, 0, len(bestByKey))
	for _, f := range bestByKey {
		findings = append(findings, f)
	}
	sortFindings(findings)
	return findings, nil
}

func indexWindows(tokens []flatToken, window int) map[uint64][]int {
	buckets := make(map[uint64][]int)
	var basePow uint64 = 1
	for range window - 1 {
		basePow *= hashBase
	}
	var h uint64
	run := 0
	for idx, tok := range tokens {
		if isSentinel(tok.id) {
			h = 0
			run = 0
			continue
		}
		if run < window {
			h = h*hashBase + uint64(tok.id)
			run++
			if run == window {
				start := idx - window + 1
				buckets[h] = append(buckets[h], start)
			}
			continue
		}
		prevID := uint64(tokens[idx-window].id)
		h = (h-prevID*basePow)*hashBase + uint64(tok.id)
		start := idx - window + 1
		buckets[h] = append(buckets[h], start)
	}
	return buckets
}

func evaluatePair(
	lang Language,
	files []sourceFile,
	tokens []flatToken,
	i, j, minLines, minTokens int,
) (Finding, bool) {
	if i > j {
		i, j = j, i
	}
	if i+minTokens > j {
		return Finding{}, false
	}
	for k := range minTokens {
		if isSentinel(tokens[i+k].id) || tokens[i+k].id != tokens[j+k].id {
			return Finding{}, false
		}
	}
	matchLen := minTokens
	for i+matchLen < j && j+matchLen < len(tokens) {
		if isSentinel(tokens[i+matchLen].id) || tokens[i+matchLen].id != tokens[j+matchLen].id {
			break
		}
		matchLen++
	}
	if i > 0 && j > 0 && !isSentinel(tokens[i-1].id) && tokens[i-1].id == tokens[j-1].id && i+matchLen < j {
		return Finding{}, false
	}
	spanA := tokens[i : i+matchLen]
	spanB := tokens[j : j+matchLen]
	codeLines := min(countDistinctLines(spanA), countDistinctLines(spanB))
	if codeLines < minLines {
		return Finding{}, false
	}
	f := Finding{
		Language:   lang,
		FileA:      files[spanA[0].fileIdx].relPath,
		StartLineA: spanA[0].line,
		EndLineA:   spanA[len(spanA)-1].line,
		FileB:      files[spanB[0].fileIdx].relPath,
		StartLineB: spanB[0].line,
		EndLineB:   spanB[len(spanB)-1].line,
		CodeLines:  codeLines,
		Tokens:     matchLen,
	}
	return normalizeFinding(f), true
}

func countDistinctLines(span []flatToken) int {
	count := 0
	prev := -1
	for _, tok := range span {
		if tok.line != prev {
			count++
			prev = tok.line
		}
	}
	return count
}

func normalizeFinding(f Finding) Finding {
	if f.FileA > f.FileB || (f.FileA == f.FileB && f.StartLineA > f.StartLineB) {
		f.FileA, f.FileB = f.FileB, f.FileA
		f.StartLineA, f.StartLineB = f.StartLineB, f.StartLineA
		f.EndLineA, f.EndLineB = f.EndLineB, f.EndLineA
	}
	return f
}

func sortFindings(findings []Finding) {
	slices.SortFunc(findings, func(a, b Finding) int {
		return cmp.Or(
			cmp.Compare(a.Language, b.Language),
			cmp.Compare(a.FileA, b.FileA),
			cmp.Compare(a.StartLineA, b.StartLineA),
			cmp.Compare(a.FileB, b.FileB),
			cmp.Compare(a.StartLineB, b.StartLineB),
			cmp.Compare(a.EndLineA, b.EndLineA),
			cmp.Compare(a.EndLineB, b.EndLineB),
			cmp.Compare(a.CodeLines, b.CodeLines),
			cmp.Compare(a.Tokens, b.Tokens),
		)
	})
}
