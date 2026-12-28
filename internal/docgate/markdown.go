package docgate

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

const (
	siteContentPrefix    = "site/content/"
	hugoConfigRelPath    = "site/hugo.toml"
	frontmatterYAMLDelim = "---"
	frontmatterTOMLDelim = "+++"
	hugoContentPrefix    = "content"
	indexMarkdownName    = "_index.md"
)

var (
	inlineLinkRe   = regexp.MustCompile(`!?\[[^\]]*\]\(([^)]+)\)`)
	refDefRe       = regexp.MustCompile(`^\s*\[([^\]]+)\]:\s*(\S+)`)
	atxHeadingRe   = regexp.MustCompile(`^\s{0,3}(#{1,6})\s+(.+?)\s*$`)
	inlineCodeRe   = regexp.MustCompile("`[^`]*`")
	linkTextRe     = regexp.MustCompile(`!?\[([^\]]*)\]\([^)]*\)`)
	trailingHash   = regexp.MustCompile(`\s+#+\s*$`)
	htmlTagRe      = regexp.MustCompile(`<[^>]+>`)
	fenceMarkerRe  = regexp.MustCompile("^\\s{0,3}(`{3,}|~{3,})")
	yamlRedirectRe = regexp.MustCompile(`^redirect_to:\s*(.+?)\s*$`)
	tomlRedirectRe = regexp.MustCompile(`^redirect_to\s*=\s*(.+?)\s*$`)
	hugoKVRe       = regexp.MustCompile(`^([a-zA-Z0-9_]+)\s*=\s*(.+?)\s*$`)
)

type parsedMarkdown struct {
	relPath      string
	slugs        map[string]struct{}
	links        []mdLink
	redirectTo   string
	redirectLine int
}

type mdLink struct {
	line   int
	target string
}

type hugoMount struct {
	source string
	target string
	files  []string
}

type hugoPortal struct {
	routes map[string]string
}

func discoverMarkdownFiles(absRoot string) ([]string, error) {
	var files []string
	entries, err := os.ReadDir(absRoot)
	if err != nil {
		return nil, fmt.Errorf("reading root directory: %w", err)
	}
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".md") {
			files = append(files, entry.Name())
		}
	}

	for _, sub := range []string{"docs", filepath.Join("site", "content")} {
		subDir := filepath.Join(absRoot, sub)
		info, statErr := os.Stat(subDir)
		if statErr != nil || !info.IsDir() {
			continue
		}
		walkErr := filepath.WalkDir(subDir, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if d.IsDir() {
				return nil
			}
			if strings.HasSuffix(d.Name(), ".md") {
				rel, relErr := filepath.Rel(absRoot, p)
				if relErr != nil {
					return relErr
				}
				files = append(files, filepath.ToSlash(rel))
			}
			return nil
		})
		if walkErr != nil {
			return nil, fmt.Errorf("walking %s directory: %w", filepath.ToSlash(sub), walkErr)
		}
	}

	sort.Strings(files)
	return files, nil
}

func checkMarkdownLinks(absRoot string) (int, []Finding, error) {
	files, err := discoverMarkdownFiles(absRoot)
	if err != nil {
		return 0, nil, err
	}

	parsed := make(map[string]*parsedMarkdown, len(files))
	for _, rel := range files {
		data, readErr := readRepoFile(absRoot, rel)
		if readErr != nil {
			return 0, nil, fmt.Errorf("reading %s: %w", rel, readErr)
		}
		parsed[rel] = parseMarkdownDocument(rel, string(data))
	}

	portal, err := loadHugoPortal(absRoot, files, parsed)
	if err != nil {
		return 0, nil, err
	}

	var findings []Finding
	for _, rel := range files {
		doc := parsed[rel]
		if doc.redirectTo != "" {
			if f, bad := validatePortalRedirect(absRoot, parsed, portal, doc); bad {
				findings = append(findings, f)
			}
		}
		for _, link := range doc.links {
			if f, bad := validateLink(absRoot, parsed, portal, doc, link); bad {
				findings = append(findings, f)
			}
		}
	}
	return len(files), findings, nil
}

func parseMarkdownDocument(relPath, content string) *parsedMarkdown {
	doc := &parsedMarkdown{
		relPath: relPath,
		slugs:   make(map[string]struct{}),
	}
	slugCounts := make(map[string]int)
	var fenceChar byte
	var fenceLen int

	lines := strings.Split(content, "\n")
	startIdx := 0
	if bodyStart, redir, redirLine, ok := parseFrontmatter(lines); ok {
		startIdx = bodyStart
		doc.redirectTo = redir
		doc.redirectLine = redirLine
	}

	for idx := startIdx; idx < len(lines); idx++ {
		rawLine := lines[idx]
		lineNum := idx + 1
		if m := fenceMarkerRe.FindStringSubmatch(rawLine); len(m) == submatchOneGroup {
			marker := m[1]
			if fenceLen == 0 {
				fenceChar = marker[0]
				fenceLen = len(marker)
				continue
			}
			if marker[0] == fenceChar && len(marker) >= fenceLen &&
				strings.TrimSpace(strings.TrimLeft(rawLine, " \t"+string(fenceChar))) == "" {
				fenceLen = 0
				fenceChar = 0
				continue
			}
		}
		if fenceLen > 0 {
			continue
		}

		if hm := atxHeadingRe.FindStringSubmatch(rawLine); len(hm) == submatchTwoGroups {
			base := gfmSlug(hm[2])
			if base != "" {
				count := slugCounts[base]
				slugCounts[base] = count + 1
				slug := base
				if count > 0 {
					slug = fmt.Sprintf("%s-%d", base, count)
				}
				doc.slugs[slug] = struct{}{}
			}
		}

		if rm := refDefRe.FindStringSubmatch(rawLine); len(rm) == submatchTwoGroups {
			doc.links = append(doc.links, mdLink{line: lineNum, target: cleanLinkTarget(rm[2])})
		}

		stripped := inlineCodeRe.ReplaceAllString(rawLine, "")
		for _, lm := range inlineLinkRe.FindAllStringSubmatch(stripped, -1) {
			if len(lm) == submatchOneGroup {
				doc.links = append(doc.links, mdLink{line: lineNum, target: cleanLinkTarget(lm[1])})
			}
		}
	}
	return doc
}

func parseFrontmatter(lines []string) (bodyStart int, redirectTo string, redirectLine int, ok bool) {
	if len(lines) < submatchTwoGroups {
		return 0, "", 0, false
	}
	first := strings.TrimSpace(lines[0])
	var delim string
	var isTOML bool
	switch first {
	case frontmatterYAMLDelim:
		delim = frontmatterYAMLDelim
	case frontmatterTOMLDelim:
		delim = frontmatterTOMLDelim
		isTOML = true
	default:
		return 0, "", 0, false
	}

	for idx := 1; idx < len(lines); idx++ {
		trimmed := strings.TrimSpace(lines[idx])
		if trimmed == delim {
			return idx + 1, redirectTo, redirectLine, true
		}
		if isTOML {
			if m := tomlRedirectRe.FindStringSubmatch(trimmed); len(m) == submatchOneGroup {
				redirectTo = unquoteFrontmatterValue(m[1])
				redirectLine = idx + 1
			}
		} else if m := yamlRedirectRe.FindStringSubmatch(trimmed); len(m) == submatchOneGroup {
			redirectTo = unquoteFrontmatterValue(m[1])
			redirectLine = idx + 1
		}
	}
	return 0, "", 0, false
}

func unquoteFrontmatterValue(raw string) string {
	val := strings.TrimSpace(raw)
	if len(val) >= submatchOneGroup {
		if (val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'') {
			return strings.TrimSpace(val[1 : len(val)-1])
		}
	}
	return val
}

func loadHugoPortal(absRoot string, files []string, parsed map[string]*parsedMarkdown) (*hugoPortal, error) {
	portal := &hugoPortal{routes: make(map[string]string)}
	for _, rel := range files {
		if !strings.HasPrefix(rel, siteContentPrefix) {
			continue
		}
		contentSub := strings.TrimPrefix(rel, "site/")
		route := contentTargetToRoute(contentSub)
		if doc := parsed[rel]; doc != nil && doc.redirectTo != "" {
			if _, exists := portal.routes[route]; !exists {
				portal.routes[route] = rel
			}
			continue
		}
		portal.routes[route] = rel
	}

	if !repoPathExists(absRoot, hugoConfigRelPath) {
		return portal, nil
	}
	cfgBytes, err := readRepoFile(absRoot, hugoConfigRelPath)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", hugoConfigRelPath, err)
	}
	mounts := parseHugoMounts(string(cfgBytes))
	for _, m := range mounts {
		if m.target != hugoContentPrefix && !strings.HasPrefix(m.target, hugoContentPrefix+"/") {
			continue
		}
		if err := applyHugoMount(absRoot, portal, m); err != nil {
			return nil, err
		}
	}
	return portal, nil
}

func parseHugoMounts(raw string) []hugoMount {
	var mounts []hugoMount
	var current *hugoMount
	var collectingFiles bool

	for line := range strings.SplitSeq(raw, "\n") {
		trimmed := strings.TrimSpace(stripTOMLHashComment(line))
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "[[") || strings.HasPrefix(trimmed, "[") {
			if current != nil {
				mounts = append(mounts, *current)
				current = nil
			}
			collectingFiles = false
			if trimmed == "[[module.mounts]]" {
				current = &hugoMount{}
			}
			continue
		}
		if current == nil {
			continue
		}
		if collectingFiles {
			current.files = append(current.files, extractTOMLStrings(trimmed)...)
			if strings.Contains(trimmed, "]") {
				collectingFiles = false
			}
			continue
		}
		m := hugoKVRe.FindStringSubmatch(trimmed)
		if len(m) != submatchTwoGroups {
			continue
		}
		key, val := m[1], m[2]
		switch key {
		case "source":
			current.source = unquoteFrontmatterValue(val)
		case "target":
			current.target = unquoteFrontmatterValue(val)
		case "files":
			current.files = append(current.files, extractTOMLStrings(val)...)
			if !strings.Contains(val, "]") {
				collectingFiles = true
			}
		}
	}
	if current != nil {
		mounts = append(mounts, *current)
	}
	return mounts
}

func stripTOMLHashComment(line string) string {
	inQuotes := false
	escaped := false
	for i := range len(line) {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && inQuotes {
			escaped = true
			continue
		}
		if ch == '"' {
			inQuotes = !inQuotes
			continue
		}
		if ch == '#' && !inQuotes {
			return line[:i]
		}
	}
	return line
}

func extractTOMLStrings(expr string) []string {
	var out []string
	for {
		start := strings.IndexByte(expr, '"')
		if start < 0 {
			break
		}
		rest := expr[start+1:]
		end := strings.IndexByte(rest, '"')
		if end < 0 {
			break
		}
		out = append(out, rest[:end])
		expr = rest[end+1:]
	}
	return out
}

func applyHugoMount(absRoot string, portal *hugoPortal, m hugoMount) error {
	if m.source == "" || m.target == "" {
		return nil
	}
	repoRelSource := filepath.ToSlash(filepath.Clean(filepath.Join("site", filepath.FromSlash(m.source))))
	absSource, err := resolveWithinRoot(absRoot, repoRelSource)
	if err != nil {
		return nil
	}
	info, err := os.Stat(absSource)
	if err != nil {
		return nil
	}
	if !info.IsDir() {
		if strings.HasSuffix(strings.ToLower(repoRelSource), ".md") && strings.HasSuffix(strings.ToLower(m.target), ".md") {
			portal.routes[contentTargetToRoute(m.target)] = repoRelSource
		}
		return nil
	}

	return filepath.WalkDir(absSource, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if d.IsDir() || !strings.HasSuffix(strings.ToLower(d.Name()), ".md") {
			return nil
		}
		relToSource, relErr := filepath.Rel(absSource, p)
		if relErr != nil {
			return relErr
		}
		slashRel := filepath.ToSlash(relToSource)
		if !hugoFilesMatch(slashRel, d.Name(), m.files) {
			return nil
		}
		repoRel, repoErr := filepath.Rel(absRoot, p)
		if repoErr != nil {
			return repoErr
		}
		targetPath := path.Join(m.target, slashRel)
		portal.routes[contentTargetToRoute(targetPath)] = filepath.ToSlash(repoRel)
		return nil
	})
}

func hugoFilesMatch(relPath, baseName string, patterns []string) bool {
	if len(patterns) == 0 {
		return true
	}
	var includes []string
	for _, raw := range patterns {
		pat := strings.TrimSpace(raw)
		if pat == "" {
			continue
		}
		if neg, isExcl := strings.CutPrefix(pat, "!"); isExcl {
			neg = strings.TrimSpace(neg)
			if matchHugoGlob(neg, relPath, baseName) {
				return false
			}
			continue
		}
		includes = append(includes, pat)
	}
	if len(includes) == 0 {
		return true
	}
	for _, inc := range includes {
		if matchHugoGlob(inc, relPath, baseName) {
			return true
		}
	}
	return false
}

func matchHugoGlob(pattern, relPath, baseName string) bool {
	if pattern == "**" || pattern == "*" {
		return true
	}
	if ok, _ := path.Match(pattern, baseName); ok {
		return true
	}
	if ok, _ := path.Match(pattern, relPath); ok {
		return true
	}
	return false
}

func contentTargetToRoute(contentPath string) string {
	cleaned := path.Clean("/" + strings.TrimPrefix(contentPath, hugoContentPrefix))
	lower := strings.ToLower(cleaned)
	if lower == "/"+indexMarkdownName {
		return "/"
	}
	if strings.HasSuffix(lower, "/"+indexMarkdownName) {
		base := strings.TrimSuffix(lower, "/"+indexMarkdownName)
		if base == "" {
			return "/"
		}
		return base
	}
	return strings.TrimSuffix(lower, ".md")
}

func normalizePortalRoute(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "/" {
		return "/"
	}
	cleaned := path.Clean(trimmed)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return strings.ToLower(cleaned)
}

func validatePortalRedirect(
	absRoot string,
	parsed map[string]*parsedMarkdown,
	portal *hugoPortal,
	doc *parsedMarkdown,
) (Finding, bool) {
	target := doc.redirectTo
	if shouldSkipTarget(target) {
		return Finding{}, false
	}
	pathPart, anchor, hasAnchor := strings.Cut(target, "#")
	if pathPart == "" || !strings.HasPrefix(pathPart, "/") {
		return Finding{
			Path:    doc.relPath,
			Line:    doc.redirectLine,
			Rule:    "broken-link",
			Message: fmt.Sprintf("redirect_to target %q must be an absolute portal route starting with '/'", target),
		}, true
	}
	return resolveAndCheckPortalRoute(absRoot, parsed, portal, doc, doc.redirectLine, target, pathPart, anchor, hasAnchor)
}

func resolveAndCheckPortalRoute(
	absRoot string,
	parsed map[string]*parsedMarkdown,
	portal *hugoPortal,
	doc *parsedMarkdown,
	line int,
	rawTarget, routePath, anchor string,
	hasAnchor bool,
) (Finding, bool) {
	route := normalizePortalRoute(routePath)
	backingRel, ok := portal.routes[route]
	if !ok {
		return Finding{
			Path:    doc.relPath,
			Line:    line,
			Rule:    "broken-link",
			Message: fmt.Sprintf("portal route %q (from %q) does not exist in site/content or site/hugo.toml mounts", route, rawTarget),
		}, true
	}
	if hasAnchor && anchor != "" && strings.HasSuffix(strings.ToLower(backingRel), ".md") {
		return checkTargetAnchor(absRoot, parsed, doc, line, backingRel, anchor)
	}
	return Finding{}, false
}

func cleanLinkTarget(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "<") {
		if end := strings.IndexByte(trimmed, '>'); end > 1 {
			return strings.TrimSpace(trimmed[1:end])
		}
	}
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func shouldSkipTarget(target string) bool {
	if target == "" || target == "#" {
		return true
	}
	lower := strings.ToLower(target)
	for _, prefix := range []string{"http://", "https://", "mailto:", "file://", "data:"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return strings.ContainsAny(target, "*{}")
}

func validateLink(
	absRoot string,
	parsed map[string]*parsedMarkdown,
	portal *hugoPortal,
	doc *parsedMarkdown,
	link mdLink,
) (Finding, bool) {
	if shouldSkipTarget(link.target) {
		return Finding{}, false
	}

	pathPart, anchor, hasAnchor := strings.Cut(link.target, "#")
	if pathPart == "" {
		if _, ok := doc.slugs[anchor]; !ok {
			return Finding{
				Path:    doc.relPath,
				Line:    link.line,
				Rule:    "broken-anchor",
				Message: fmt.Sprintf("anchor #%s does not match any heading in %s", anchor, doc.relPath),
			}, true
		}
		return Finding{}, false
	}

	if strings.HasPrefix(doc.relPath, siteContentPrefix) {
		if strings.HasPrefix(pathPart, "/") {
			return resolveAndCheckPortalRoute(absRoot, parsed, portal, doc, link.line, link.target, pathPart, anchor, hasAnchor)
		}
		if portalRoute, ok := resolveRelativePortalRoute(doc.relPath, pathPart); ok {
			if backingRel, exists := portal.routes[portalRoute]; exists {
				if hasAnchor && anchor != "" && strings.HasSuffix(strings.ToLower(backingRel), ".md") {
					return checkTargetAnchor(absRoot, parsed, doc, link.line, backingRel, anchor)
				}
				return Finding{}, false
			}
		}
	}

	baseDir := filepath.Dir(filepath.FromSlash(doc.relPath))
	joined := filepath.Clean(filepath.Join(baseDir, filepath.FromSlash(pathPart)))
	relTarget := filepath.ToSlash(joined)
	if relTarget == ".." || strings.HasPrefix(relTarget, "../") || filepath.IsAbs(pathPart) {
		return Finding{
			Path:    doc.relPath,
			Line:    link.line,
			Rule:    "path-escape",
			Message: fmt.Sprintf("link target %q escapes repository root", link.target),
		}, true
	}

	if !repoPathExists(absRoot, relTarget) {
		return Finding{
			Path:    doc.relPath,
			Line:    link.line,
			Rule:    "broken-link",
			Message: fmt.Sprintf("target %q (resolved to %s) does not exist", link.target, relTarget),
		}, true
	}

	if hasAnchor && anchor != "" && strings.HasSuffix(strings.ToLower(relTarget), ".md") {
		return checkTargetAnchor(absRoot, parsed, doc, link.line, relTarget, anchor)
	}

	return Finding{}, false
}

func resolveRelativePortalRoute(docRelPath, pathPart string) (string, bool) {
	pageRoute := contentTargetToRoute(strings.TrimPrefix(docRelPath, "site/"))
	baseDir := pageRoute
	if !strings.HasSuffix(docRelPath, "/"+indexMarkdownName) && docRelPath != siteContentPrefix+indexMarkdownName {
		baseDir = path.Dir(pageRoute)
	}
	cleaned := path.Clean(path.Join(baseDir, strings.ToLower(pathPart)))
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || !strings.HasPrefix(cleaned, "/") {
		return "", false
	}
	return strings.TrimSuffix(cleaned, ".md"), true
}

func checkTargetAnchor(
	absRoot string,
	parsed map[string]*parsedMarkdown,
	doc *parsedMarkdown,
	line int,
	relTarget, anchor string,
) (Finding, bool) {
	targetDoc, ok := parsed[relTarget]
	if !ok {
		data, err := readRepoFile(absRoot, relTarget)
		if err != nil {
			return Finding{
				Path:    doc.relPath,
				Line:    line,
				Rule:    "broken-link",
				Message: fmt.Sprintf("unable to read anchor target %s: %v", relTarget, err),
			}, true
		}
		targetDoc = parseMarkdownDocument(relTarget, string(data))
		parsed[relTarget] = targetDoc
	}
	if _, exists := targetDoc.slugs[anchor]; !exists {
		return Finding{
			Path:    doc.relPath,
			Line:    line,
			Rule:    "broken-anchor",
			Message: fmt.Sprintf("anchor #%s not found in %s", anchor, relTarget),
		}, true
	}
	return Finding{}, false
}

func gfmSlug(heading string) string {
	s := trailingHash.ReplaceAllString(strings.TrimSpace(heading), "")
	s = linkTextRe.ReplaceAllString(s, "$1")
	s = stripHTMLOutsideCode(s)
	s = strings.ToLower(strings.TrimSpace(s))

	var b strings.Builder
	for _, r := range s {
		switch {
		case unicode.IsLetter(r) || unicode.IsNumber(r):
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		case r == '-' || r == '_':
			b.WriteRune(r)
		}
	}
	return b.String()
}

func stripHTMLOutsideCode(s string) string {
	var b strings.Builder
	rest := s
	for len(rest) > 0 {
		start := strings.IndexByte(rest, '`')
		if start < 0 {
			b.WriteString(htmlTagRe.ReplaceAllString(rest, ""))
			break
		}
		b.WriteString(htmlTagRe.ReplaceAllString(rest[:start], ""))
		afterStart := rest[start+1:]
		end := strings.IndexByte(afterStart, '`')
		if end < 0 {
			b.WriteString(afterStart)
			break
		}
		b.WriteString(afterStart[:end])
		rest = afterStart[end+1:]
	}
	return b.String()
}
