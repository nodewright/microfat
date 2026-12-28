package docgate

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

const (
	adrIndexRelPath     = "docs/adr/README.md"
	adrTemplateRelPath  = "docs/adr/TEMPLATE.md"
	adrLegacy0001Path   = "docs/design/adr-0001-formal-verification-and-v3-lab.md"
	specIndexRelPath    = "docs/specs/README.md"
	specTemplateRelPath = "docs/specs/TEMPLATE.md"
	ledgerRelPath       = "docs/verification/README.md"
	toolPinsRelPath     = ".config/tool-versions.env"
	taskfileRelPath     = "Taskfile.yml"
	workflowsRelDir     = ".github/workflows"
	ciWorkflowRelPath   = ".github/workflows/ci.yml"
	relWorkflowRelPath  = ".github/workflows/release.yml"
	ruleSpecIndexParity = "spec-index-parity"
	specTableMinCols    = 5
)

var (
	adrFilenameRe   = regexp.MustCompile(`^ADR-(\d{4})-[a-z0-9]+(?:-[a-z0-9]+)*\.md$`)
	specFilenameRe  = regexp.MustCompile(`^SPEC-(\d{4})-[a-z0-9]+(?:-[a-z0-9]+)*\.md$`)
	isoDateRe       = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}`)
	reqDefRe        = regexp.MustCompile("`((?:REQ)-[A-Z0-9]+-[A-Z0-9-]+)`\\s*:")
	specLawDefRe    = regexp.MustCompile("`((?:LAW)-[A-Z0-9]+-[A-Z0-9-]+)`\\s*:")
	ledgerLawRe     = regexp.MustCompile("`(LAW-[A-Z0-9]+-[A-Z0-9-]+)`")
	backtickTokenRe = regexp.MustCompile("`([^`]+)`")
	toolPinRefRe    = regexp.MustCompile(`\b([A-Z][A-Z0-9_]*_(?:AMD64|ARM64|VERSION))\b`)
	ciGateStepRe    = regexp.MustCompile(`\b([a-zA-Z0-9_-]+\.ya?ml):([a-z0-9-]+)\b`)
	taskTargetRe    = regexp.MustCompile(`(?m)^  ([a-zA-Z0-9_-]+):`)
	workflowIDRe    = regexp.MustCompile(`(?m)^\s*(?:-\s*)?id:\s*([a-zA-Z0-9_-]+)\s*$`)
	specTableLinkRe = regexp.MustCompile(`\[(SPEC-\d{4})\]\(([^)]+)\)`)
	adrRefRe        = regexp.MustCompile(`\bADR-\d{4}\b`)

	formalLawPrefixes = []string{
		"LAW-CACHE-",
		"LAW-CGROUP-",
		"LAW-FORMAT-",
		"LAW-FORMAT-V3-",
		"LAW-INSTALL-",
		"LAW-KANI-",
		"LAW-LEAN-",
		"LAW-LIFECYCLE-",
		"LAW-MICROARCH-",
		"LAW-PACK-",
		"LAW-SMT-",
		"LAW-VERUS-",
	}
)

type specHeaderInfo struct {
	specID   string
	filename string
	relPath  string
	title    string
	status   string
	date     string
	adrs     []string
}

type specTableRow struct {
	specID   string
	filename string
	title    string
	status   string
	date     string
	adrs     []string
	line     int
}

func isFormalLawID(id string) bool {
	for _, prefix := range formalLawPrefixes {
		if strings.HasPrefix(id, prefix) {
			return true
		}
	}
	return false
}

func checkADRs(absRoot string) ([]Finding, error) {
	var findings []Finding
	for _, req := range []string{adrIndexRelPath, adrTemplateRelPath, adrLegacy0001Path} {
		if !repoPathExists(absRoot, req) {
			findings = append(findings, Finding{
				Path:    req,
				Rule:    "adr-structure",
				Message: "required ADR governance file is missing",
			})
		}
	}
	if len(findings) > 0 {
		return findings, nil
	}

	adrFiles, dirFindings, err := collectADRFiles(absRoot)
	if err != nil {
		return nil, err
	}
	findings = append(findings, dirFindings...)

	seenNumbers := map[string]string{"0001": adrLegacy0001Path}
	legacyData, err := readRepoFile(absRoot, adrLegacy0001Path)
	if err != nil {
		return nil, err
	}
	findings = append(findings, validateADRDoc(adrLegacy0001Path, string(legacyData), true)...)

	for _, entry := range adrFiles {
		if prev, dup := seenNumbers[entry.num]; dup {
			findings = append(findings, Finding{
				Path:    entry.relPath,
				Rule:    "adr-duplicate-number",
				Message: fmt.Sprintf("ADR number %s already used by %s", entry.num, prev),
			})
		} else {
			seenNumbers[entry.num] = entry.relPath
		}
		data, readErr := readRepoFile(absRoot, entry.relPath)
		if readErr != nil {
			return nil, readErr
		}
		findings = append(findings, validateADRDoc(entry.relPath, string(data), false)...)
	}

	indexData, err := readRepoFile(absRoot, adrIndexRelPath)
	if err != nil {
		return nil, err
	}
	findings = append(findings, checkADRIndexSync(adrFiles, string(indexData))...)
	return findings, nil
}

type numberedDoc struct {
	num      string
	filename string
	relPath  string
}

func collectADRFiles(absRoot string) ([]numberedDoc, []Finding, error) {
	return collectNumberedDocs(
		absRoot,
		filepath.Join("docs", "adr"),
		"docs/adr/",
		adrFilenameRe,
		"adr-filename",
		"ADR filename must match ADR-NNNN-kebab-slug.md",
	)
}

func collectNumberedDocs(
	absRoot, fsSubDir, relPrefix string,
	nameRe *regexp.Regexp,
	rule, invalidMsg string,
) ([]numberedDoc, []Finding, error) {
	entries, err := os.ReadDir(filepath.Join(absRoot, fsSubDir))
	if err != nil {
		return nil, nil, err
	}
	var docs []numberedDoc
	var findings []Finding
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || name == "README.md" || name == "TEMPLATE.md" || !strings.HasSuffix(name, ".md") {
			continue
		}
		rel := relPrefix + name
		m := nameRe.FindStringSubmatch(name)
		if len(m) != submatchOneGroup {
			findings = append(findings, Finding{
				Path:    rel,
				Rule:    rule,
				Message: invalidMsg,
			})
			continue
		}
		docs = append(docs, numberedDoc{num: m[1], filename: name, relPath: rel})
	}
	sort.Slice(docs, func(i, j int) bool { return docs[i].relPath < docs[j].relPath })
	return docs, findings, nil
}

func validateADRDoc(relPath, content string, legacy bool) []Finding {
	var findings []Finding
	meta := extractMetadata(content)
	requiredMeta := []string{"Status", "Date", "Related Issues"}
	if !legacy {
		requiredMeta = append(requiredMeta, "Deciders")
	}
	for _, key := range requiredMeta {
		val := strings.TrimSpace(meta[key])
		if val == "" {
			findings = append(findings, Finding{
				Path:    relPath,
				Rule:    "adr-metadata",
				Message: fmt.Sprintf("missing required metadata field '- **%s**:'", key),
			})
			continue
		}
		if key == "Date" && !isoDateRe.MatchString(val) {
			findings = append(findings, Finding{
				Path:    relPath,
				Rule:    "adr-metadata",
				Message: fmt.Sprintf("ADR Date %q must begin with YYYY-MM-DD", val),
			})
		}
	}

	headings := extractHeadingSet(content)
	for _, h := range []string{"context", "decision"} {
		if !hasHeadingSubstring(headings, h) {
			findings = append(findings, Finding{
				Path:    relPath,
				Rule:    "adr-section",
				Message: fmt.Sprintf("missing required section containing %q", h),
			})
		}
	}
	if !hasHeadingSubstring(headings, "rollback") {
		findings = append(findings, Finding{
			Path:    relPath,
			Rule:    "adr-section",
			Message: "missing required rollback section",
		})
	}
	return findings
}

func checkADRIndexSync(adrFiles []numberedDoc, indexContent string) []Finding {
	var findings []Finding
	doc := parseMarkdownDocument(adrIndexRelPath, indexContent)
	linked := make(map[string]struct{}, len(doc.links))
	for _, l := range doc.links {
		pathPart, _, _ := strings.Cut(l.target, "#")
		if pathPart == "" || shouldSkipTarget(l.target) {
			continue
		}
		resolved := filepath.ToSlash(filepath.Clean(filepath.Join("docs/adr", filepath.FromSlash(pathPart))))
		linked[resolved] = struct{}{}
	}
	if _, ok := linked[adrLegacy0001Path]; !ok {
		findings = append(findings, Finding{
			Path:    adrIndexRelPath,
			Rule:    "adr-index-sync",
			Message: fmt.Sprintf("ADR index must link %s", adrLegacy0001Path),
		})
	}
	for _, d := range adrFiles {
		if _, ok := linked[d.relPath]; !ok {
			findings = append(findings, Finding{
				Path:    adrIndexRelPath,
				Rule:    "adr-index-sync",
				Message: fmt.Sprintf("ADR index does not link %s", d.relPath),
			})
		}
	}
	return findings
}

func collectSpecFiles(absRoot string) ([]numberedDoc, []Finding, error) {
	return collectNumberedDocs(
		absRoot,
		filepath.Join("docs", "specs"),
		"docs/specs/",
		specFilenameRe,
		"spec-filename",
		"SPEC filename must match SPEC-NNNN-kebab-slug.md",
	)
}

func checkSPECs(absRoot string) ([]Finding, error) {
	var findings []Finding
	for _, req := range []string{specIndexRelPath, specTemplateRelPath} {
		if !repoPathExists(absRoot, req) {
			findings = append(findings, Finding{
				Path:    req,
				Rule:    "spec-structure",
				Message: "required SPEC governance file is missing",
			})
		}
	}
	if len(findings) > 0 {
		return findings, nil
	}

	specFiles, fileFindings, err := collectSpecFiles(absRoot)
	if err != nil {
		return nil, err
	}
	findings = append(findings, fileFindings...)

	seenNumbers := make(map[string]string, len(specFiles))
	seenIDs := make(map[string]string)
	headers := make([]specHeaderInfo, 0, len(specFiles))
	for _, entry := range specFiles {
		if prev, dup := seenNumbers[entry.num]; dup {
			findings = append(findings, Finding{
				Path:    entry.relPath,
				Rule:    "spec-duplicate-number",
				Message: fmt.Sprintf("SPEC number %s already used by %s", entry.num, prev),
			})
		} else {
			seenNumbers[entry.num] = entry.relPath
		}
		data, readErr := readRepoFile(absRoot, entry.relPath)
		if readErr != nil {
			return nil, readErr
		}
		content := string(data)
		findings = append(findings, validateSPECDoc(entry.relPath, content, seenIDs)...)
		headers = append(headers, extractSpecHeaderInfo(entry, content))
	}

	indexData, err := readRepoFile(absRoot, specIndexRelPath)
	if err != nil {
		return nil, err
	}
	indexContent := string(indexData)
	findings = append(findings, checkSpecIndexSyncAndParity(specFiles, headers, indexContent)...)
	return findings, nil
}

func checkSpecIndexSyncAndParity(specFiles []numberedDoc, headers []specHeaderInfo, indexContent string) []Finding {
	var findings []Finding
	doc := parseMarkdownDocument(specIndexRelPath, indexContent)
	linked := make(map[string]struct{}, len(doc.links))
	for _, l := range doc.links {
		pathPart, _, _ := strings.Cut(l.target, "#")
		if pathPart == "" || shouldSkipTarget(l.target) {
			continue
		}
		resolved := filepath.ToSlash(filepath.Clean(filepath.Join("docs/specs", filepath.FromSlash(pathPart))))
		linked[resolved] = struct{}{}
	}
	for _, d := range specFiles {
		if _, ok := linked[d.relPath]; !ok {
			findings = append(findings, Finding{
				Path:    specIndexRelPath,
				Rule:    "spec-index-sync",
				Message: fmt.Sprintf("SPEC index does not link %s", d.relPath),
			})
		}
	}

	rows := parseSpecIndexTable(indexContent)
	bySpecID := make(map[string]specTableRow, len(rows))
	for _, row := range rows {
		bySpecID[row.specID] = row
	}
	for _, hdr := range headers {
		row, ok := bySpecID[hdr.specID]
		if !ok {
			findings = append(findings, Finding{
				Path:    specIndexRelPath,
				Rule:    "spec-index-table",
				Message: fmt.Sprintf("SPEC index table is missing row for %s (%s)", hdr.specID, hdr.filename),
			})
			continue
		}
		findings = append(findings, compareSpecHeaderAndRow(hdr, row)...)
	}
	return findings
}

func compareSpecHeaderAndRow(hdr specHeaderInfo, row specTableRow) []Finding {
	var findings []Finding
	if row.filename != hdr.filename {
		findings = append(findings, Finding{
			Path:    specIndexRelPath,
			Line:    row.line,
			Rule:    ruleSpecIndexParity,
			Message: fmt.Sprintf("%s table link %q does not match file %q", hdr.specID, row.filename, hdr.filename),
		})
	}
	if row.title != hdr.title {
		findings = append(findings, Finding{
			Path:    specIndexRelPath,
			Line:    row.line,
			Rule:    ruleSpecIndexParity,
			Message: fmt.Sprintf("%s table title %q diverges from header title %q", hdr.specID, row.title, hdr.title),
		})
	}
	if row.status != hdr.status {
		findings = append(findings, Finding{
			Path:    specIndexRelPath,
			Line:    row.line,
			Rule:    ruleSpecIndexParity,
			Message: fmt.Sprintf("%s table status %q diverges from header status %q", hdr.specID, row.status, hdr.status),
		})
	}
	if row.date != hdr.date {
		findings = append(findings, Finding{
			Path:    specIndexRelPath,
			Line:    row.line,
			Rule:    ruleSpecIndexParity,
			Message: fmt.Sprintf("%s table date %q diverges from header date %q", hdr.specID, row.date, hdr.date),
		})
	}
	if !slices.Equal(row.adrs, hdr.adrs) {
		findings = append(findings, Finding{
			Path: specIndexRelPath,
			Line: row.line,
			Rule: ruleSpecIndexParity,
			Message: fmt.Sprintf("%s table Related ADRs %v diverge from header %v",
				hdr.specID, row.adrs, hdr.adrs),
		})
	}
	return findings
}

func extractSpecHeaderInfo(doc numberedDoc, content string) specHeaderInfo {
	meta := extractMetadata(content)
	specID := strings.TrimSpace(meta["Spec ID"])
	if specID == "" {
		specID = "SPEC-" + doc.num
	}
	var title string
	for line := range strings.SplitSeq(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "# ") {
			h1 := strings.TrimSpace(strings.TrimPrefix(trimmed, "# "))
			if _, after, found := strings.Cut(h1, ":"); found {
				title = strings.TrimSpace(after)
			} else {
				title = h1
			}
			break
		}
	}
	return specHeaderInfo{
		specID:   specID,
		filename: doc.filename,
		relPath:  doc.relPath,
		title:    title,
		status:   strings.TrimSpace(meta["Status"]),
		date:     strings.TrimSpace(meta["Date"]),
		adrs:     extractSortedADRs(meta["Related ADRs"]),
	}
}

func parseSpecIndexTable(indexContent string) []specTableRow {
	var rows []specTableRow
	for idx, rawLine := range strings.Split(indexContent, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(trimmed, "|") {
			continue
		}
		cells := splitMarkdownTableCells(trimmed)
		if len(cells) < specTableMinCols {
			continue
		}
		m := specTableLinkRe.FindStringSubmatch(cells[0])
		if len(m) != submatchTwoGroups {
			continue
		}
		rows = append(rows, specTableRow{
			specID:   m[1],
			filename: strings.TrimSpace(m[2]),
			title:    cells[1],
			status:   cells[2],
			date:     cells[3],
			adrs:     extractSortedADRs(cells[4]),
			line:     idx + 1,
		})
	}
	return rows
}

func splitMarkdownTableCells(line string) []string {
	trimmed := strings.TrimSpace(line)
	trimmed = strings.TrimPrefix(trimmed, "|")
	trimmed = strings.TrimSuffix(trimmed, "|")
	raw := strings.Split(trimmed, "|")
	cells := make([]string, len(raw))
	for i, c := range raw {
		cells[i] = strings.TrimSpace(c)
	}
	return cells
}

func extractSortedADRs(raw string) []string {
	matches := adrRefRe.FindAllString(raw, -1)
	if len(matches) == 0 {
		return nil
	}
	sort.Strings(matches)
	return slices.Compact(matches)
}

func validateSPECDoc(relPath, content string, seenIDs map[string]string) []Finding {
	var findings []Finding
	meta := extractMetadata(content)
	for _, key := range []string{"Spec ID", "Status", "Date", "Related ADRs", "Verified By"} {
		val := strings.TrimSpace(meta[key])
		if val == "" {
			findings = append(findings, Finding{
				Path:    relPath,
				Rule:    "spec-metadata",
				Message: fmt.Sprintf("missing required metadata field '- **%s**:'", key),
			})
		} else if key == "Date" && !isoDateRe.MatchString(val) {
			findings = append(findings, Finding{
				Path:    relPath,
				Rule:    "spec-metadata",
				Message: fmt.Sprintf("SPEC Date %q must begin with YYYY-MM-DD", val),
			})
		}
	}

	headings := extractHeadingSet(content)
	for _, h := range []string{"scope", "normative requirements", "traceability"} {
		if !hasHeadingSubstring(headings, h) {
			findings = append(findings, Finding{
				Path:    relPath,
				Rule:    "spec-section",
				Message: fmt.Sprintf("missing required section containing %q", h),
			})
		}
	}

	reqCount := 0
	for idx, line := range strings.Split(content, "\n") {
		lineNum := idx + 1
		for _, re := range []*regexp.Regexp{reqDefRe, specLawDefRe} {
			for _, m := range re.FindAllStringSubmatch(line, -1) {
				id := m[1]
				if strings.HasPrefix(id, "REQ-") {
					reqCount++
				}
				if prev, dup := seenIDs[id]; dup {
					findings = append(findings, Finding{
						Path:    relPath,
						Line:    lineNum,
						Rule:    "spec-duplicate-id",
						Message: fmt.Sprintf("identifier %s already defined in %s", id, prev),
					})
				} else {
					seenIDs[id] = relPath
				}
			}
		}
	}
	if reqCount == 0 {
		findings = append(findings, Finding{
			Path:    relPath,
			Rule:    "spec-requirements",
			Message: "SPEC must define at least one REQ-* identifier",
		})
	}
	return findings
}

func checkVerificationLedger(absRoot string) ([]Finding, error) {
	if !repoPathExists(absRoot, ledgerRelPath) {
		return []Finding{{
			Path:    ledgerRelPath,
			Rule:    "ledger-missing",
			Message: "required formal verification ledger is missing",
		}}, nil
	}

	ledgerData, err := readRepoFile(absRoot, ledgerRelPath)
	if err != nil {
		return nil, err
	}
	toolPins, err := loadToolPinKeys(absRoot)
	if err != nil {
		return nil, err
	}
	taskTargets, err := loadTaskTargets(absRoot)
	if err != nil {
		return nil, err
	}
	workflowSteps, err := loadAllWorkflowStepIDs(absRoot)
	if err != nil {
		return nil, err
	}

	var findings []Finding
	seenLaws := make(map[string]int)
	for idx, line := range strings.Split(string(ledgerData), "\n") {
		lineNum := idx + 1
		if !strings.HasPrefix(strings.TrimSpace(line), "|") {
			continue
		}
		lm := ledgerLawRe.FindStringSubmatch(line)
		if len(lm) != submatchOneGroup {
			continue
		}
		lawID := lm[1]
		if prevLine, dup := seenLaws[lawID]; dup {
			findings = append(findings, Finding{
				Path:    ledgerRelPath,
				Line:    lineNum,
				Rule:    "ledger-duplicate-law",
				Message: fmt.Sprintf("duplicate law ID %s (first defined on line %d)", lawID, prevLine),
			})
		} else {
			seenLaws[lawID] = lineNum
		}

		findings = append(findings, validateLedgerLineRefs(lineNum, line, toolPins, taskTargets, workflowSteps)...)
	}

	if len(seenLaws) == 0 {
		findings = append(findings, Finding{
			Path:    ledgerRelPath,
			Rule:    "ledger-empty",
			Message: "formal verification ledger must record at least one LAW-* entry",
		})
	}

	symFindings, err := checkSpecLedgerSymmetry(absRoot, seenLaws)
	if err != nil {
		return nil, err
	}
	findings = append(findings, symFindings...)
	return findings, nil
}

func validateLedgerLineRefs(
	lineNum int,
	line string,
	toolPins, taskTargets map[string]struct{},
	workflowSteps map[string]map[string]struct{},
) []Finding {
	var findings []Finding
	for _, pm := range toolPinRefRe.FindAllStringSubmatch(line, -1) {
		if _, ok := toolPins[pm[1]]; !ok {
			findings = append(findings, Finding{
				Path:    ledgerRelPath,
				Line:    lineNum,
				Rule:    "ledger-unknown-pin",
				Message: fmt.Sprintf("tool pin %s not found in %s", pm[1], toolPinsRelPath),
			})
		}
	}

	for _, tm := range backtickTokenRe.FindAllStringSubmatch(line, -1) {
		token := strings.TrimSpace(tm[1])
		if taskName, ok := strings.CutPrefix(token, "task "); ok {
			taskName = strings.TrimSpace(taskName)
			if _, exists := taskTargets[taskName]; !exists {
				findings = append(findings, Finding{
					Path:    ledgerRelPath,
					Line:    lineNum,
					Rule:    "ledger-unknown-task",
					Message: fmt.Sprintf("task target %q not found in %s", taskName, taskfileRelPath),
				})
			}
		}
		for _, gm := range ciGateStepRe.FindAllStringSubmatch(token, -1) {
			wf, stepID := gm[1], gm[2]
			steps, wfExists := workflowSteps[wf]
			if !wfExists {
				findings = append(findings, Finding{
					Path:    ledgerRelPath,
					Line:    lineNum,
					Rule:    "ledger-unknown-ci-step",
					Message: fmt.Sprintf("workflow file %s/%s does not exist", workflowsRelDir, wf),
				})
				continue
			}
			if _, exists := steps[stepID]; !exists {
				findings = append(findings, Finding{
					Path:    ledgerRelPath,
					Line:    lineNum,
					Rule:    "ledger-unknown-ci-step",
					Message: fmt.Sprintf("workflow step %s:%s does not exist", wf, stepID),
				})
			}
		}
	}
	return findings
}

func checkSpecLedgerSymmetry(absRoot string, ledgerLaws map[string]int) ([]Finding, error) {
	specsDir := filepath.Join(absRoot, "docs", "specs")
	info, err := os.Stat(specsDir)
	if err != nil || !info.IsDir() {
		return nil, nil
	}
	specFiles, _, err := collectSpecFiles(absRoot)
	if err != nil {
		return nil, err
	}

	specFormalLaws := make(map[string]string)
	for _, entry := range specFiles {
		data, readErr := readRepoFile(absRoot, entry.relPath)
		if readErr != nil {
			return nil, readErr
		}
		for _, m := range specLawDefRe.FindAllStringSubmatch(string(data), -1) {
			lawID := m[1]
			if isFormalLawID(lawID) {
				if _, exists := specFormalLaws[lawID]; !exists {
					specFormalLaws[lawID] = entry.relPath
				}
			}
		}
	}

	var findings []Finding
	ledgerKeys := make([]string, 0, len(ledgerLaws))
	for lawID := range ledgerLaws {
		ledgerKeys = append(ledgerKeys, lawID)
	}
	sort.Strings(ledgerKeys)
	for _, lawID := range ledgerKeys {
		if _, ok := specFormalLaws[lawID]; !ok {
			findings = append(findings, Finding{
				Path:    ledgerRelPath,
				Line:    ledgerLaws[lawID],
				Rule:    "ledger-spec-symmetry",
				Message: fmt.Sprintf("ledger law %s is not defined in any SPEC-NNNN-*.md", lawID),
			})
		}
	}

	specKeys := make([]string, 0, len(specFormalLaws))
	for lawID := range specFormalLaws {
		specKeys = append(specKeys, lawID)
	}
	sort.Strings(specKeys)
	for _, lawID := range specKeys {
		if _, ok := ledgerLaws[lawID]; !ok {
			specPath := specFormalLaws[lawID]
			findings = append(findings, Finding{
				Path:    specPath,
				Rule:    "spec-ledger-symmetry",
				Message: fmt.Sprintf("formal law %s defined in %s is missing from %s", lawID, specPath, ledgerRelPath),
			})
		}
	}
	return findings, nil
}

func extractMetadata(content string) map[string]string {
	meta := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "## ") {
			break
		}
		if !strings.HasPrefix(trimmed, "- **") {
			continue
		}
		rest := strings.TrimPrefix(trimmed, "- **")
		key, val, ok := strings.Cut(rest, "**:")
		if !ok {
			continue
		}
		meta[strings.TrimSpace(key)] = strings.TrimSpace(val)
	}
	return meta
}

func extractHeadingSet(content string) []string {
	var headings []string
	for _, line := range strings.Split(content, "\n") {
		if m := atxHeadingRe.FindStringSubmatch(line); len(m) == submatchTwoGroups {
			headings = append(headings, strings.ToLower(strings.TrimSpace(m[2])))
		}
	}
	return headings
}

func hasHeadingSubstring(headings []string, needle string) bool {
	for _, h := range headings {
		if strings.Contains(h, needle) {
			return true
		}
	}
	return false
}

func loadToolPinKeys(absRoot string) (map[string]struct{}, error) {
	data, err := readRepoFile(absRoot, toolPinsRelPath)
	if err != nil {
		return nil, err
	}
	keys := make(map[string]struct{})
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if k, _, ok := strings.Cut(trimmed, "="); ok {
			keys[strings.TrimSpace(k)] = struct{}{}
		}
	}
	return keys, nil
}

func loadTaskTargets(absRoot string) (map[string]struct{}, error) {
	data, err := readRepoFile(absRoot, taskfileRelPath)
	if err != nil {
		return nil, err
	}
	targets := make(map[string]struct{})
	for _, m := range taskTargetRe.FindAllStringSubmatch(string(data), -1) {
		targets[m[1]] = struct{}{}
	}
	return targets, nil
}

func loadAllWorkflowStepIDs(absRoot string) (map[string]map[string]struct{}, error) {
	for _, req := range []string{ciWorkflowRelPath, relWorkflowRelPath} {
		if !repoPathExists(absRoot, req) {
			return nil, fmt.Errorf("missing required workflow %s", req)
		}
	}
	wfDir := filepath.Join(absRoot, filepath.FromSlash(workflowsRelDir))
	entries, err := os.ReadDir(wfDir)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", workflowsRelDir, err)
	}
	workflows := make(map[string]map[string]struct{}, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		ids, readErr := loadWorkflowStepIDs(absRoot, workflowsRelDir+"/"+name)
		if readErr != nil {
			return nil, readErr
		}
		workflows[name] = ids
	}
	return workflows, nil
}

func loadWorkflowStepIDs(absRoot, relPath string) (map[string]struct{}, error) {
	data, err := readRepoFile(absRoot, relPath)
	if err != nil {
		return nil, err
	}
	ids := make(map[string]struct{})
	for _, m := range workflowIDRe.FindAllStringSubmatch(string(data), -1) {
		ids[m[1]] = struct{}{}
	}
	return ids, nil
}
