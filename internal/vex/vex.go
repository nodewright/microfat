package vex

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Document models an OpenVEX v0.2.0 vulnerability exploitability document.
type Document struct {
	Context     string      `json:"@context"`
	ID          string      `json:"@id"`
	Author      string      `json:"author"`
	Role        string      `json:"role,omitempty"`
	Timestamp   string      `json:"timestamp"`
	LastUpdated string      `json:"last_updated,omitempty"`
	Version     int         `json:"version"`
	Tooling     string      `json:"tooling,omitempty"`
	Statements  []Statement `json:"statements"`
}

// Statement models a single OpenVEX v0.2.0 vulnerability assertion.
type Statement struct {
	ID                       string        `json:"@id,omitempty"`
	Version                  int           `json:"version,omitempty"`
	Vulnerability            Vulnerability `json:"vulnerability"`
	Timestamp                string        `json:"timestamp,omitempty"`
	LastUpdated              string        `json:"last_updated,omitempty"`
	Products                 []Component   `json:"products,omitempty"`
	Status                   string        `json:"status"`
	Supplier                 string        `json:"supplier,omitempty"`
	StatusNotes              string        `json:"status_notes,omitempty"`
	Justification            string        `json:"justification,omitempty"`
	ImpactStatement          string        `json:"impact_statement,omitempty"`
	ActionStatement          string        `json:"action_statement,omitempty"`
	ActionStatementTimestamp string        `json:"action_statement_timestamp,omitempty"`
}

// Vulnerability identifies a tracked advisory in OpenVEX v0.2.0 format.
type Vulnerability struct {
	ID          string   `json:"@id,omitempty"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Aliases     []string `json:"aliases,omitempty"`
}

// Component identifies a software product or release artifact in OpenVEX v0.2.0 format.
type Component struct {
	ID            string            `json:"@id,omitempty"`
	Identifiers   *Identifiers      `json:"identifiers,omitempty"`
	Hashes        map[string]string `json:"hashes,omitempty"`
	Subcomponents []Subcomponent    `json:"subcomponents,omitempty"`
}

// Subcomponent identifies a transitive dependency inside a product component.
type Subcomponent struct {
	ID          string            `json:"@id,omitempty"`
	Identifiers *Identifiers      `json:"identifiers,omitempty"`
	Hashes      map[string]string `json:"hashes,omitempty"`
}

// Identifiers carries standard package or platform identifiers for an OpenVEX component.
type Identifiers struct {
	PURL  string `json:"purl,omitempty"`
	CPE22 string `json:"cpe22,omitempty"`
	CPE23 string `json:"cpe23,omitempty"`
}

// ProductSpec describes a released archive or binary product to associate with VEX statements.
type ProductSpec struct {
	ID         string
	PackageURL string
	SHA256     string
}

// GenerateOptions controls deterministic generation of an OpenVEX v0.2.0 document.
type GenerateOptions struct {
	ID             string
	Author         string
	Role           string
	Tooling        string
	Version        int
	Timestamp      time.Time
	ReleaseVersion string
	BaselineData   []byte
	Products       []ProductSpec
	Findings       []Finding
}

// ReadDocument validates raw JSON against the OpenVEX v0.2.0 schema and returns the parsed Document.
func ReadDocument(data []byte) (*Document, error) {
	if err := ValidateJSON(data); err != nil {
		return nil, err
	}
	var doc Document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("decode OpenVEX document: %w", err)
	}
	if err := validateSemantic(&doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

// MarshalDocument deterministically serializes doc and validates it against OpenVEX v0.2.0.
func MarshalDocument(doc *Document) ([]byte, error) {
	if doc == nil {
		return nil, fmt.Errorf("cannot marshal nil OpenVEX document")
	}
	if err := validateSemantic(doc); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal OpenVEX document: %w", err)
	}
	raw = append(raw, '\n')
	if err := ValidateJSON(raw); err != nil {
		return nil, fmt.Errorf("self-validating generated OpenVEX document: %w", err)
	}
	return raw, nil
}

// Generate combines checked-in baseline triage statements with live scanner findings into a valid OpenVEX v0.2.0 document.
func Generate(opts GenerateOptions) (*Document, error) {
	created := opts.Timestamp.UTC()
	if created.IsZero() {
		created = time.Now().UTC()
	}
	ts := created.Format(time.RFC3339)

	author := strings.TrimSpace(opts.Author)
	if author == "" {
		author = DefaultAuthor
	}
	role := strings.TrimSpace(opts.Role)
	if role == "" {
		role = DefaultRole
	}
	tooling := strings.TrimSpace(opts.Tooling)
	if tooling == "" {
		tooling = DefaultTooling
	}
	docVersion := opts.Version
	if docVersion < 1 {
		docVersion = 1
	}

	releaseLabel := strings.TrimPrefix(strings.TrimSpace(opts.ReleaseVersion), "v")
	docID := strings.TrimSpace(opts.ID)
	if docID == "" {
		if releaseLabel != "" {
			docID = DefaultIDPrefix + "v" + releaseLabel
		} else {
			docID = DefaultIDPrefix + "advisory-scan"
		}
	}

	var baseStatements []Statement
	if len(opts.BaselineData) > 0 {
		baseDoc, err := ReadDocument(opts.BaselineData)
		if err != nil {
			return nil, fmt.Errorf("invalid VEX baseline document: %w", err)
		}
		baseStatements = baseDoc.Statements
	}

	extraProducts := make([]Component, 0, len(opts.Products))
	for _, spec := range opts.Products {
		comp := productComponent(spec)
		if comp.ID != "" || comp.Identifiers != nil {
			extraProducts = append(extraProducts, comp)
		}
	}

	statements := make([]Statement, 0, len(baseStatements)+len(opts.Findings))
	usedStmtIDs := make(map[string]struct{}, len(baseStatements)+len(opts.Findings))
	for _, stmt := range baseStatements {
		copied := cloneStatement(stmt)
		copied.Products = mergeComponents(copied.Products, extraProducts)
		statements = append(statements, copied)
		if copied.ID != "" {
			usedStmtIDs[copied.ID] = struct{}{}
		}
	}

	mergedFindings := mergeFindingsForBaseline(opts.Findings, baseStatements)
	idCounts := make(map[string]int, len(mergedFindings))
	filteredFindings := make([]Finding, 0, len(mergedFindings))
	for _, finding := range mergedFindings {
		if baselineCoversFinding(baseStatements, finding) {
			continue
		}
		idCounts[finding.ID]++
		filteredFindings = append(filteredFindings, finding)
	}
	for _, finding := range filteredFindings {
		stmt := statementFromFinding(docID, ts, finding, extraProducts, idCounts[finding.ID] > 1, usedStmtIDs)
		usedStmtIDs[stmt.ID] = struct{}{}
		statements = append(statements, stmt)
	}

	if len(statements) == 0 {
		return nil, fmt.Errorf("cannot build OpenVEX v0.2.0 document with zero statements (provide a baseline or findings)")
	}

	slices.SortStableFunc(statements, func(a, b Statement) int {
		if n := cmp.Compare(a.Vulnerability.Name, b.Vulnerability.Name); n != 0 {
			return n
		}
		return cmp.Compare(a.ID, b.ID)
	})

	doc := &Document{
		Context:    ContextV020,
		ID:         docID,
		Author:     author,
		Role:       role,
		Timestamp:  ts,
		Version:    docVersion,
		Tooling:    tooling,
		Statements: statements,
	}
	if err := validateSemantic(doc); err != nil {
		return nil, err
	}
	return doc, nil
}

func validateSemantic(doc *Document) error {
	if doc.Context != ContextV020 {
		return fmt.Errorf("OpenVEX @context must be %q, got %q", ContextV020, doc.Context)
	}
	if strings.TrimSpace(doc.ID) == "" {
		return fmt.Errorf("OpenVEX document requires non-empty @id")
	}
	if strings.TrimSpace(doc.Author) == "" {
		return fmt.Errorf("OpenVEX document requires non-empty author")
	}
	if doc.Version < 1 {
		return fmt.Errorf("OpenVEX document requires version >= 1")
	}
	if _, err := time.Parse(time.RFC3339, doc.Timestamp); err != nil {
		return fmt.Errorf("invalid OpenVEX timestamp %q: %w", doc.Timestamp, err)
	}
	if len(doc.Statements) == 0 {
		return fmt.Errorf("OpenVEX document requires at least one statement")
	}
	for i, stmt := range doc.Statements {
		if strings.TrimSpace(stmt.Vulnerability.Name) == "" {
			return fmt.Errorf("statement[%d] requires vulnerability name", i)
		}
		if !ValidateAllowedStatus(stmt.Status) {
			return fmt.Errorf("statement[%d] has unsupported status %q", i, stmt.Status)
		}
		if stmt.Status == StatusNotAffected && strings.TrimSpace(stmt.Justification) == "" && strings.TrimSpace(stmt.ImpactStatement) == "" {
			return fmt.Errorf("statement[%d] with status not_affected requires justification or impact_statement", i)
		}
		if stmt.Status == StatusAffected && strings.TrimSpace(stmt.ActionStatement) == "" {
			return fmt.Errorf("statement[%d] with status affected requires action_statement", i)
		}
	}
	return nil
}

func productComponent(spec ProductSpec) Component {
	comp := Component{ID: strings.TrimSpace(spec.ID)}
	if purl := strings.TrimSpace(spec.PackageURL); purl != "" {
		comp.Identifiers = &Identifiers{PURL: purl}
	}
	if digest := strings.ToLower(strings.TrimSpace(spec.SHA256)); digest != "" {
		comp.Hashes = map[string]string{"sha-256": digest}
	}
	return comp
}

func cloneStatement(stmt Statement) Statement {
	out := stmt
	if stmt.Vulnerability.Aliases != nil {
		out.Vulnerability.Aliases = slices.Clone(stmt.Vulnerability.Aliases)
	}
	if stmt.Products != nil {
		out.Products = make([]Component, len(stmt.Products))
		for i, p := range stmt.Products {
			out.Products[i] = cloneComponent(p)
		}
	}
	return out
}

func cloneComponent(c Component) Component {
	out := c
	if c.Identifiers != nil {
		id := *c.Identifiers
		out.Identifiers = &id
	}
	if c.Hashes != nil {
		out.Hashes = maps.Clone(c.Hashes)
	}
	if c.Subcomponents != nil {
		out.Subcomponents = make([]Subcomponent, len(c.Subcomponents))
		for i, s := range c.Subcomponents {
			sc := s
			if s.Identifiers != nil {
				id := *s.Identifiers
				sc.Identifiers = &id
			}
			if s.Hashes != nil {
				sc.Hashes = maps.Clone(s.Hashes)
			}
			out.Subcomponents[i] = sc
		}
	}
	return out
}

func mergeComponents(existing, extra []Component) []Component {
	if len(existing) == 0 && len(extra) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(existing)+len(extra))
	merged := make([]Component, 0, len(existing)+len(extra))
	add := func(c Component) {
		key := componentKey(c)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		merged = append(merged, cloneComponent(c))
	}
	for _, c := range existing {
		add(c)
	}
	for _, c := range extra {
		add(c)
	}
	return merged
}

func componentKey(c Component) string {
	var purl string
	if c.Identifiers != nil {
		purl = c.Identifiers.PURL
	}
	return c.ID + "|" + purl + "|" + c.Hashes["sha-256"]
}

type findingKey struct {
	id   string
	purl string
}

func mergeScanTargets(existing, added string) string {
	var tokens []string
	seen := make(map[string]struct{})
	addTokens := func(raw string) {
		for tok := range strings.SplitSeq(raw, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if _, ok := seen[tok]; ok {
				continue
			}
			seen[tok] = struct{}{}
			tokens = append(tokens, tok)
		}
	}
	addTokens(existing)
	addTokens(added)
	return strings.Join(tokens, ", ")
}

func mergeFindingFields(base *Finding, extra Finding, prependTarget bool) {
	if base.Source == "" {
		base.Source = extra.Source
	}
	if base.Description == "" {
		base.Description = extra.Description
	}
	if base.Reference == "" {
		base.Reference = extra.Reference
	}
	if base.Solution == "" {
		base.Solution = extra.Solution
	}
	if base.Package == "" {
		base.Package = extra.Package
		base.Version = extra.Version
	}
	if prependTarget {
		base.ScanTarget = mergeScanTargets(extra.ScanTarget, base.ScanTarget)
	} else {
		base.ScanTarget = mergeScanTargets(base.ScanTarget, extra.ScanTarget)
	}
	base.Aliases = uniqueSortedStrings(append(base.Aliases, extra.Aliases...))
}

func mergeFindings(findings []Finding) []Finding {
	return mergeFindingsForBaseline(findings, nil)
}

func mergeFindingsForBaseline(findings []Finding, baseStatements []Statement) []Finding {
	byKey := make(map[findingKey]Finding, len(findings))
	firstSeen := make(map[findingKey]int, len(findings))
	purlsByID := make(map[string][]string, len(findings))
	for idx, f := range findings {
		id := strings.TrimSpace(f.ID)
		if id == "" {
			continue
		}
		purl := strings.TrimSpace(f.PackageURL)
		key := findingKey{id: id, purl: purl}
		prev, ok := byKey[key]
		if !ok {
			prev = f
			prev.ID = id
			prev.PackageURL = purl
			prev.ScanTarget = mergeScanTargets("", f.ScanTarget)
			prev.Aliases = uniqueSortedStrings(f.Aliases)
			byKey[key] = prev
			firstSeen[key] = idx
			if purl != "" {
				purlsByID[id] = append(purlsByID[id], purl)
			}
			continue
		}
		mergeFindingFields(&prev, f, false)
		byKey[key] = prev
	}
	// Coalesce an untyped (empty-PURL) finding into a concrete PURL finding for the same
	// advisory only when exactly one concrete PURL exists across all inputs AND that concrete
	// finding is not suppressed by the baseline (so a subcomponent-scoped baseline never drops
	// an untyped finding).
	for id, purls := range purlsByID {
		if len(purls) != 1 {
			continue
		}
		emptyKey := findingKey{id: id, purl: ""}
		emptyFinding, hasEmpty := byKey[emptyKey]
		if !hasEmpty {
			continue
		}
		concreteKey := findingKey{id: id, purl: purls[0]}
		concrete := byKey[concreteKey]
		// Check coverage on the non-aliasing post-merge candidate so merging an untyped
		// finding's aliases cannot cause a subcomponent-scoped baseline to suppress it.
		candidate := concrete
		candidate.Aliases = slices.Clone(concrete.Aliases)
		mergeFindingFields(&candidate, emptyFinding, firstSeen[emptyKey] < firstSeen[concreteKey])
		if len(baseStatements) > 0 && baselineCoversFinding(baseStatements, candidate) {
			continue
		}
		byKey[concreteKey] = candidate
		delete(byKey, emptyKey)
	}
	out := make([]Finding, 0, len(byKey))
	for _, f := range byKey {
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b Finding) int {
		if n := cmp.Compare(a.ID, b.ID); n != 0 {
			return n
		}
		return cmp.Compare(a.PackageURL, b.PackageURL)
	})
	return out
}

func baselineCoversFinding(baseline []Statement, f Finding) bool {
	for _, stmt := range baseline {
		if stmt.Status != StatusNotAffected && stmt.Status != StatusFixed {
			continue
		}
		if !statementMatchesID(stmt, f) {
			continue
		}
		if statementMatchesSubcomponent(stmt, f.PackageURL) {
			return true
		}
	}
	return false
}

func statementMatchesID(stmt Statement, f Finding) bool {
	if strings.EqualFold(stmt.Vulnerability.Name, f.ID) {
		return true
	}
	for _, alias := range stmt.Vulnerability.Aliases {
		if strings.EqualFold(alias, f.ID) || slices.ContainsFunc(f.Aliases, func(a string) bool {
			return strings.EqualFold(a, alias)
		}) {
			return true
		}
	}
	return slices.ContainsFunc(f.Aliases, func(a string) bool {
		return strings.EqualFold(a, stmt.Vulnerability.Name)
	})
}

func statementMatchesSubcomponent(stmt Statement, purl string) bool {
	hasSubcomponents := false
	productMatch := purl == ""
	for _, prod := range stmt.Products {
		if len(prod.Subcomponents) > 0 {
			hasSubcomponents = true
		}
		if purl != "" && prod.Identifiers != nil && prod.Identifiers.PURL == purl {
			productMatch = true
		}
		for _, sub := range prod.Subcomponents {
			if purl != "" && sub.Identifiers != nil && sub.Identifiers.PURL == purl {
				return true
			}
		}
	}
	if hasSubcomponents {
		return false
	}
	return productMatch
}

func uniqueStatementID(baseID, purl string, disambiguateID bool, used map[string]struct{}) string {
	_, collides := used[baseID]
	stmtID := baseID
	if disambiguateID || collides {
		if purl != "" {
			const purlHashBytes = 4
			sum := sha256.Sum256([]byte(purl))
			stmtID = baseID + "-" + hex.EncodeToString(sum[:purlHashBytes])
		} else if collides {
			stmtID = baseID + "-untyped"
		}
	}
	if _, exists := used[stmtID]; !exists {
		return stmtID
	}
	for suffix := 2; ; suffix++ {
		candidate := stmtID + "-" + strconv.Itoa(suffix)
		if _, exists := used[candidate]; !exists {
			return candidate
		}
	}
}

func statementFromFinding(
	docID, ts string,
	f Finding,
	extraProducts []Component,
	disambiguateID bool,
	usedIDs map[string]struct{},
) Statement {
	products := mergeComponents(nil, extraProducts)
	if len(products) == 0 && f.PackageURL != "" {
		products = []Component{{Identifiers: &Identifiers{PURL: f.PackageURL}}}
	} else if len(products) > 0 && f.PackageURL != "" {
		sub := Subcomponent{Identifiers: &Identifiers{PURL: f.PackageURL}}
		for i := range products {
			products[i].Subcomponents = append(products[i].Subcomponents, sub)
		}
	}

	notes := fmt.Sprintf("Detected by %s", f.Source)
	if f.ScanTarget != "" {
		notes += " during scan of " + f.ScanTarget
	}

	stmtID := uniqueStatementID(docID+"#"+f.ID, f.PackageURL, disambiguateID, usedIDs)

	stmt := Statement{
		ID: stmtID,
		Vulnerability: Vulnerability{
			ID:          f.Reference,
			Name:        f.ID,
			Description: f.Description,
			Aliases:     uniqueSortedStrings(f.Aliases),
		},
		Timestamp:   ts,
		Products:    products,
		Supplier:    DefaultAuthor,
		StatusNotes: notes,
	}
	if strings.TrimSpace(f.Solution) != "" {
		stmt.Status = StatusAffected
		if f.Package != "" {
			stmt.ActionStatement = fmt.Sprintf("Remediate %s: %s", f.Package, f.Solution)
		} else {
			stmt.ActionStatement = f.Solution
		}
		stmt.ActionStatementTimestamp = ts
	} else {
		stmt.Status = StatusUnderInvestigation
	}
	return stmt
}
