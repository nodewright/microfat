package vex

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testFooPURL = "pkg:golang/foo@v1.0.0"

func validSampleDoc() *Document {
	return &Document{
		Context:   ContextV020,
		ID:        DefaultIDPrefix + "sample",
		Author:    DefaultAuthor,
		Role:      DefaultRole,
		Timestamp: time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC).Format(time.RFC3339),
		Version:   1,
		Tooling:   DefaultTooling,
		Statements: []Statement{
			{
				ID: DefaultIDPrefix + "sample#GO-2026-0001",
				Vulnerability: Vulnerability{
					ID:          "https://pkg.go.dev/vuln/GO-2026-0001",
					Name:        "GO-2026-0001",
					Description: "Sample advisory",
					Aliases:     []string{"CVE-2026-0001"},
				},
				Status:          StatusNotAffected,
				Justification:   JustificationVulnerableCodeNotPresent,
				ImpactStatement: "Vulnerable dependency is not present in shipped builds.",
			},
		},
	}
}

func TestCheckedInBaselineValidatesAgainstOfficialSchema(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(filepath.Join("..", "..", ".config", "vex-baseline.json"))
	require.NoError(t, err)
	require.NoError(t, ValidateJSON(data))

	doc, err := ReadDocument(data)
	require.NoError(t, err)
	assert.Equal(t, ContextV020, doc.Context)
	assert.NotEmpty(t, doc.Statements)
	assert.Equal(t, "GO-2026-6865", doc.Statements[0].Vulnerability.Name)
}

func TestValidateJSONAndSemanticRejections(t *testing.T) {
	t.Parallel()

	require.ErrorContains(t, ValidateJSON(nil), "empty OpenVEX")
	oversized := make([]byte, MaxDocumentBytes+1)
	require.ErrorContains(t, ValidateJSON(oversized), "byte limit")
	require.ErrorContains(t, ValidateJSON([]byte("{not json")), "invalid OpenVEX JSON")

	_, err := (embeddedLoader{}).Load("https://evil.example/schema.json")
	require.ErrorContains(t, err, "external schema reference")

	assert.True(t, ValidateAllowedStatus(StatusNotAffected))
	assert.True(t, ValidateAllowedStatus(StatusAffected))
	assert.True(t, ValidateAllowedStatus(StatusFixed))
	assert.True(t, ValidateAllowedStatus(StatusUnderInvestigation))
	assert.False(t, ValidateAllowedStatus("unknown"))

	_, err = MarshalDocument(nil)
	require.ErrorContains(t, err, "nil OpenVEX document")

	badDocs := map[string]func(*Document){
		"wrong_context":         func(d *Document) { d.Context = "https://example.invalid/vex" },
		"empty_id":              func(d *Document) { d.ID = " " },
		"empty_author":          func(d *Document) { d.Author = " " },
		"zero_version":          func(d *Document) { d.Version = 0 },
		"bad_timestamp":         func(d *Document) { d.Timestamp = "not-a-timestamp" },
		"empty_statements":      func(d *Document) { d.Statements = nil },
		"empty_vuln_name":       func(d *Document) { d.Statements[0].Vulnerability.Name = " " },
		"unknown_status":        func(d *Document) { d.Statements[0].Status = "wontfix" },
		"not_affected_no_proof": func(d *Document) { d.Statements[0].Justification = ""; d.Statements[0].ImpactStatement = "" },
		"affected_no_action":    func(d *Document) { d.Statements[0].Status = StatusAffected; d.Statements[0].ActionStatement = "" },
	}
	for name, mutate := range badDocs {
		t.Run("semantic/"+name, func(t *testing.T) {
			t.Parallel()
			doc := validSampleDoc()
			mutate(doc)
			_, marshalErr := MarshalDocument(doc)
			require.Error(t, marshalErr)
		})
	}

	schemaInvalid := []string{
		`{"@context":"https://openvex.dev/ns/v0.2.0"}`,
		`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.org/vex",` +
			`"author":"a","timestamp":"2026-12-03T00:00:00Z","version":1,"statements":[]}`,
		`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.org/vex",` +
			`"author":"a","timestamp":"2026-12-03T00:00:00Z","version":1,"extra":true,` +
			`"statements":[{"vulnerability":{"name":"CVE-1"},"status":"fixed"}]}`,
		`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.org/vex",` +
			`"author":"a","timestamp":"2026-12-03T00:00:00Z","version":1,` +
			`"statements":[{"vulnerability":{"name":"CVE-1"},"status":"not_affected"}]}`,
		`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.org/vex",` +
			`"author":"a","timestamp":"2026-12-03T00:00:00Z","version":1,` +
			`"statements":[{"vulnerability":{"name":"CVE-1"},"status":"affected"}]}`,
	}
	for _, raw := range schemaInvalid {
		_, readErr := ReadDocument([]byte(raw))
		require.Error(t, readErr)
	}
}

func TestParseGovulncheckLog(t *testing.T) {
	t.Parallel()

	clean, err := ParseGovulncheckLog("root", []byte("No vulnerabilities found.\n"))
	require.NoError(t, err)
	assert.Empty(t, clean)

	_, err = ParseGovulncheckLog("oversized", make([]byte, MaxDocumentBytes+1))
	require.ErrorContains(t, err, "byte limit")

	sample := strings.Join([]string{
		"=== Symbol Results ===",
		"",
		"Vulnerability #1: GO-2026-6865",
		"    Panic on two-block frames in github.com/klauspost/compress",
		"    Aliases: CVE-2026-116591, GHSA-fpmh-frq8-7rj8",
		"  More info: https://pkg.go.dev/vuln/GO-2026-6865",
		"  Module: github.com/klauspost/compress",
		"    Found in: github.com/klauspost/compress@v1.20.0",
		"    Fixed in: github.com/klauspost/compress@v1.20.2",
		"",
		"Vulnerability #2: GO-2026-9999",
		"    Out-of-bounds read in archive/tar header parsing",
		"  More info: https://pkg.go.dev/vuln/GO-2026-9999",
		"    Found in: archive/tar@go1.27.4",
		"Your code is affected by 1 vulnerability.",
	}, "\n")

	findings, err := ParseGovulncheckLog("root", []byte(sample))
	require.NoError(t, err)
	require.Len(t, findings, 2)

	assert.Equal(t, "GO-2026-6865", findings[0].ID)
	assert.Equal(t, SourceGovulncheck, findings[0].Source)
	assert.Equal(t, "github.com/klauspost/compress", findings[0].Package)
	assert.Equal(t, "v1.20.0", findings[0].Version)
	assert.Equal(t, "pkg:golang/github.com/klauspost/compress@v1.20.0", findings[0].PackageURL)
	assert.Equal(t, "Fixed in github.com/klauspost/compress@v1.20.2", findings[0].Solution)
	assert.Equal(t, []string{"CVE-2026-116591", "GHSA-fpmh-frq8-7rj8"}, findings[0].Aliases)

	assert.Equal(t, "GO-2026-9999", findings[1].ID)
	assert.Equal(t, "archive/tar", findings[1].Package)
	assert.Equal(t, "pkg:golang/stdlib/archive/tar@go1.27.4", findings[1].PackageURL)
	assert.Empty(t, findings[1].Solution)

	stdlibOnly, err := ParseGovulncheckLog("stdlib", []byte(strings.Join([]string{
		"Vulnerability #1: GO-2026-7777",
		"    Panic",
		"  Found in: fmt",
		"",
		"Vulnerability #2: GO-2026-7778",
		"    HTTP request smuggling",
		"  Found in: net/http@go1.27.4",
		"",
		"Vulnerability #3: GO-2026-7779",
		"    Stdlib vulnerability",
		"  Found in: stdlib@go1.27.4",
	}, "\n")))
	require.NoError(t, err)
	require.Len(t, stdlibOnly, 3)
	assert.Equal(t, "pkg:golang/stdlib/fmt", stdlibOnly[0].PackageURL)
	assert.Equal(t, "pkg:golang/stdlib/net/http@go1.27.4", stdlibOnly[1].PackageURL)
	assert.Equal(t, "pkg:golang/stdlib@go1.27.4", stdlibOnly[2].PackageURL)
}

func TestParseCargoAuditLog(t *testing.T) {
	t.Parallel()

	clean, err := ParseCargoAuditLog("rust-source", []byte("    Fetching advisory database\n0 vulnerabilities found\n"))
	require.NoError(t, err)
	assert.Empty(t, clean)

	_, err = ParseCargoAuditLog("oversized", make([]byte, MaxDocumentBytes+1))
	require.ErrorContains(t, err, "byte limit")

	sample := strings.Join([]string{
		"Crate:     smallcrate",
		"Version:   0.1.2",
		"Title:     Buffer underflow in decoder",
		"Date:      2026-10-12",
		"ID:        RUSTSEC-2026-0042",
		"URL:       https://rustsec.org/advisories/RUSTSEC-2026-0042",
		"Solution:  Upgrade to >=0.1.3",
		"Aliases:   CVE-2026-42424, GHSA-1234-5678-9abc",
		"",
		"Crate:     othercrate",
		"Version:   1.0.0",
		"Title:     Unsound API edge case",
		"ID:        RUSTSEC-2026-0099",
		"ID:        RUSTSEC-2026-0100",
	}, "\n")

	findings, err := ParseCargoAuditLog("rust-source", []byte(sample))
	require.NoError(t, err)
	require.Len(t, findings, 3)

	assert.Equal(t, "RUSTSEC-2026-0042", findings[0].ID)
	assert.Equal(t, "pkg:cargo/smallcrate@0.1.2", findings[0].PackageURL)
	assert.Equal(t, "Upgrade to >=0.1.3", findings[0].Solution)
	assert.Equal(t, []string{"CVE-2026-42424", "GHSA-1234-5678-9abc"}, findings[0].Aliases)
	assert.Equal(t, "RUSTSEC-2026-0099", findings[1].ID)
	assert.Equal(t, "RUSTSEC-2026-0100", findings[2].ID)
}

func TestGenerateAndDeterministicMarshal(t *testing.T) {
	t.Parallel()

	baselineData, err := os.ReadFile(filepath.Join("..", "..", ".config", "vex-baseline.json"))
	require.NoError(t, err)
	ts := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

	opts := GenerateOptions{
		Timestamp:      ts,
		ReleaseVersion: "v0.5.0",
		BaselineData:   baselineData,
		Products: []ProductSpec{
			{
				ID:         "https://github.com/nodewright/microfat/releases/download/v0.5.0/microfat_0.5.0_linux_amd64.tar.gz",
				PackageURL: "pkg:generic/microfat@0.5.0?arch=amd64",
				SHA256:     strings.Repeat("a", 64),
			},
			{
				// Duplicate product should be compacted deterministically.
				ID:         "https://github.com/nodewright/microfat/releases/download/v0.5.0/microfat_0.5.0_linux_amd64.tar.gz",
				PackageURL: "pkg:generic/microfat@0.5.0?arch=amd64",
				SHA256:     strings.Repeat("a", 64),
			},
		},
		Findings: []Finding{
			// Covered by baseline via alias + matching PURL -> skipped rather than duplicating or flipping status.
			{
				ID:         "CVE-2026-116591",
				Source:     SourceGovulncheck,
				ScanTarget: "fixture",
				PackageURL: "pkg:golang/github.com/klauspost/compress@v1.20.0",
			},
			// Covered by baseline via Finding.Aliases matching Statement.Vulnerability.Name.
			{
				ID:         "GHSA-fpmh-frq8-7rj8",
				Source:     SourceGovulncheck,
				ScanTarget: "fixture-alias",
				PackageURL: "pkg:golang/github.com/klauspost/compress@v1.20.0",
				Aliases:    []string{"GO-2026-6865"},
			},
			// Covered by baseline only when PURL matches; different version triggers fresh finding.
			{
				ID:          "RUSTSEC-2026-0042",
				Source:      SourceCargoAudit,
				ScanTarget:  "rust-source",
				Package:     "smallcrate",
				Version:     "0.1.2",
				PackageURL:  "pkg:cargo/smallcrate@0.1.2",
				Description: "Buffer underflow",
				Reference:   "https://rustsec.org/advisories/RUSTSEC-2026-0042",
				Solution:    "Upgrade to >=0.1.3",
			},
			// Duplicate finding across targets merges cleanly, without solution -> under_investigation.
			{
				ID:         "GO-2026-8888",
				Source:     SourceGovulncheck,
				ScanTarget: "root",
			},
			{
				ID:          "GO-2026-8888",
				Source:      SourceGovulncheck,
				ScanTarget:  "amd64-microfat",
				Package:     "example.com/pkg",
				Version:     "v1.0.0",
				PackageURL:  "pkg:golang/example.com/pkg@v1.0.0",
				Description: "Merged finding",
				Reference:   "https://pkg.go.dev/vuln/GO-2026-8888",
				Aliases:     []string{"CVE-2026-8888"},
			},
			{ID: ""}, // Ignored empty ID
		},
	}

	doc1, err := Generate(opts)
	require.NoError(t, err)
	raw1, err := MarshalDocument(doc1)
	require.NoError(t, err)

	doc2, err := Generate(opts)
	require.NoError(t, err)
	raw2, err := MarshalDocument(doc2)
	require.NoError(t, err)
	assert.Equal(t, raw1, raw2)

	parsed, err := ReadDocument(raw1)
	require.NoError(t, err)
	require.Len(t, parsed.Statements, 3)

	// Statements sorted by Vulnerability.Name: GO-2026-6865, GO-2026-8888, RUSTSEC-2026-0042
	assert.Equal(t, "GO-2026-6865", parsed.Statements[0].Vulnerability.Name)
	assert.Equal(t, StatusNotAffected, parsed.Statements[0].Status)
	assert.Equal(t, "GO-2026-8888", parsed.Statements[1].Vulnerability.Name)
	assert.Equal(t, StatusUnderInvestigation, parsed.Statements[1].Status)
	assert.Contains(t, parsed.Statements[1].StatusNotes, "root, amd64-microfat")
	assert.Equal(t, "RUSTSEC-2026-0042", parsed.Statements[2].Vulnerability.Name)
	assert.Equal(t, StatusAffected, parsed.Statements[2].Status)
	assert.Contains(t, parsed.Statements[2].ActionStatement, "Upgrade to >=0.1.3")

	// Non-release scan with empty baseline and standalone finding works with package PURL fallback
	// and handles Solution without Package name + baseline without subcomponents.
	noProducts, err := Generate(GenerateOptions{
		BaselineData: func() []byte {
			d := validSampleDoc()
			d.Statements = []Statement{
				{
					ID: DefaultIDPrefix + "sample#GO-2026-0002",
					Vulnerability: Vulnerability{
						Name:    "GO-2026-0002",
						Aliases: []string{"CVE-2026-0002"},
					},
					Products: []Component{{
						ID: "https://example.org/prod",
						Subcomponents: []Subcomponent{{
							ID:          "https://example.org/sub",
							Identifiers: &Identifiers{PURL: "pkg:generic/other@1"},
							Hashes:      map[string]string{"sha-256": strings.Repeat("e", 64)},
						}},
					}},
					Status: StatusUnderInvestigation,
				},
				{
					ID: DefaultIDPrefix + "sample#GO-2026-0003",
					Vulnerability: Vulnerability{
						Name:    "GO-2026-0003",
						Aliases: []string{"CVE-2026-0003"},
					},
					Products: []Component{{
						Identifiers: &Identifiers{PURL: "pkg:generic/app@1"},
					}},
					Status:          StatusNotAffected,
					Justification:   JustificationComponentNotPresent,
					ImpactStatement: "Absent.",
				},
			}
			raw, marshalErr := MarshalDocument(d)
			require.NoError(t, marshalErr)
			return raw
		}(),
		Findings: []Finding{
			{
				ID:         "RUSTSEC-2026-0001",
				Source:     SourceCargoAudit,
				PackageURL: "pkg:cargo/foo@0.1.0",
				Solution:   "Upgrade to 0.2.0",
			},
			{
				// Covered by GO-2026-0003 baseline (matches alias -> alias, no subcomponents, empty finding PURL).
				ID:      "GHSA-0000-0000-0003",
				Source:  SourceGovulncheck,
				Aliases: []string{"CVE-2026-0003"},
			},
			{
				// Covered by GO-2026-0003 baseline when finding PURL matches product's own PURL.
				ID:         "GO-2026-0003",
				Source:     SourceGovulncheck,
				PackageURL: "pkg:generic/app@1",
			},
			{
				// NOT covered by GO-2026-0003 baseline when finding carries a different non-empty subcomponent PURL.
				ID:         "GHSA-0000-0000-0004",
				Source:     SourceGovulncheck,
				Package:    "net/http",
				Version:    "go1.27.4",
				PackageURL: "pkg:golang/stdlib/net/http@go1.27.4",
				Aliases:    []string{"CVE-2026-0003"},
			},
			{
				// Not covered by GO-2026-0002 because baseline status is under_investigation.
				ID:         "GO-2026-0002",
				Source:     SourceGovulncheck,
				PackageURL: "pkg:generic/other@1",
			},
		},
	})
	require.NoError(t, err)
	assert.Equal(t, DefaultIDPrefix+"advisory-scan", noProducts.ID)
	assert.GreaterOrEqual(t, len(noProducts.Statements), 5)
	var sawIsolatedSubcomponent bool
	for _, stmt := range noProducts.Statements {
		if stmt.Vulnerability.Name == "GHSA-0000-0000-0004" {
			sawIsolatedSubcomponent = true
			assert.Equal(t, StatusUnderInvestigation, stmt.Status)
		}
	}
	assert.True(t, sawIsolatedSubcomponent, "empty subcomponents in baseline must not wildcard-suppress distinct non-empty PURL")

	_, err = Generate(GenerateOptions{})
	require.ErrorContains(t, err, "zero statements")

	_, err = Generate(GenerateOptions{BaselineData: []byte("{bad")})
	require.ErrorContains(t, err, "invalid VEX baseline")
}

func TestStatementMatchesSubcomponent(t *testing.T) {
	t.Parallel()

	withSubs := Statement{
		Products: []Component{{
			Identifiers: &Identifiers{PURL: "pkg:generic/app@1"},
			Subcomponents: []Subcomponent{{
				Identifiers: &Identifiers{PURL: "pkg:golang/github.com/klauspost/compress@v1.20.0"},
			}},
		}},
	}
	assert.True(t, statementMatchesSubcomponent(withSubs, "pkg:golang/github.com/klauspost/compress@v1.20.0"))
	assert.False(t, statementMatchesSubcomponent(withSubs, "pkg:golang/github.com/klauspost/compress@v1.19.0"))
	assert.False(t, statementMatchesSubcomponent(withSubs, "pkg:generic/app@1"))
	assert.False(t, statementMatchesSubcomponent(withSubs, ""))

	withoutSubs := Statement{
		Products: []Component{{
			Identifiers: &Identifiers{PURL: "pkg:generic/app@1"},
		}},
	}
	assert.True(t, statementMatchesSubcomponent(withoutSubs, ""))
	assert.True(t, statementMatchesSubcomponent(withoutSubs, "pkg:generic/app@1"))
	assert.False(t, statementMatchesSubcomponent(withoutSubs, "pkg:golang/stdlib/net/http@go1.27.4"))
}

func TestMultiSubcomponentDeduplicationAndGovulncheckFixedInNA(t *testing.T) {
	t.Parallel()
	const sharedAdvisory = "GO-2026-0101"

	// 1. Two findings with the same advisory ID and distinct PackageURLs against a baseline
	// covering only one subcomponent must preserve the uncovered subcomponent.
	baseDoc := validSampleDoc()
	baseDoc.Statements = []Statement{{
		ID: DefaultIDPrefix + "sample#" + sharedAdvisory,
		Vulnerability: Vulnerability{
			Name: sharedAdvisory,
		},
		Products: []Component{{
			Identifiers: &Identifiers{PURL: "pkg:generic/microfat@0.5.1"},
			Subcomponents: []Subcomponent{{
				Identifiers: &Identifiers{PURL: testFooPURL},
			}},
		}},
		Status:          StatusNotAffected,
		Justification:   JustificationVulnerableCodeNotInExecutePath,
		ImpactStatement: "foo path is unreachable.",
	}}
	baseRaw, err := MarshalDocument(baseDoc)
	require.NoError(t, err)

	doc, err := Generate(GenerateOptions{
		BaselineData: baseRaw,
		Products:     []ProductSpec{{PackageURL: "pkg:generic/microfat@0.5.1"}},
		Findings: []Finding{
			{
				ID:          sharedAdvisory,
				Source:      SourceGovulncheck,
				ScanTarget:  "microfat-stub",
				Package:     "foo",
				Version:     "v1.0.0",
				PackageURL:  testFooPURL,
				Description: "shared advisory",
				Solution:    "Fixed in v1.0.1",
			},
			{
				ID:          sharedAdvisory,
				Source:      SourceGovulncheck,
				ScanTarget:  "microfat-stub",
				Package:     "bar",
				Version:     "v2.0.0",
				PackageURL:  "pkg:golang/bar@v2.0.0",
				Description: "shared advisory",
				Solution:    "Fixed in v2.0.1",
			},
			{
				ID:         sharedAdvisory,
				Source:     SourceGovulncheck,
				ScanTarget: "microfat",
				Package:    "bar",
				Version:    "v2.0.0",
				PackageURL: "pkg:golang/bar@v2.0.0",
			},
			{
				ID:         sharedAdvisory,
				Source:     SourceGovulncheck,
				ScanTarget: "microfat",
				Package:    "bar",
				Version:    "v2.0.0",
				PackageURL: "pkg:golang/bar@v2.0.0",
			},
		},
	})
	require.NoError(t, err)

	var barStmt *Statement
	for i := range doc.Statements {
		s := &doc.Statements[i]
		if s.Vulnerability.Name == sharedAdvisory && s.Status == StatusAffected {
			barStmt = s
		}
	}
	require.NotNil(t, barStmt, "uncovered subcomponent pkg:golang/bar@v2.0.0 must not be suppressed")
	require.Len(t, barStmt.Products, 1)
	require.Len(t, barStmt.Products[0].Subcomponents, 1)
	assert.Equal(t, "pkg:golang/bar@v2.0.0", barStmt.Products[0].Subcomponents[0].Identifiers.PURL)
	assert.Contains(t, barStmt.StatusNotes, "microfat-stub, microfat")
	assert.NotContains(t, barStmt.StatusNotes, "microfat, microfat")

	// 2. Two uncovered subcomponents with the same advisory ID both appear with distinct statement IDs.
	multiDoc, err := Generate(GenerateOptions{
		Findings: []Finding{
			{ID: "GO-2026-0009", Source: SourceGovulncheck, PackageURL: "pkg:golang/a@v1.0.0"},
			{ID: "GO-2026-0009", Source: SourceGovulncheck, PackageURL: "pkg:golang/b@v1.0.0"},
		},
	})
	require.NoError(t, err)
	require.Len(t, multiDoc.Statements, 2)
	assert.NotEqual(t, multiDoc.Statements[0].ID, multiDoc.Statements[1].ID)

	// 3. govulncheck 'Fixed in: N/A' (any case) maps to empty Solution and status under_investigation.
	logText := `Vulnerability #1: GO-2026-7777
    Unfixed advisory in example library
  More info: https://pkg.go.dev/vuln/GO-2026-7777
  Module: example.com/unfixed
    Found in: example.com/unfixed@v0.1.0
    Fixed in: N/A

Vulnerability #2: GO-2026-7778
    Lowercase n/a fixed field
  Module: example.com/unfixed2
    Found in: example.com/unfixed2@v0.2.0
    Fixed in: n/a
`
	parsedFindings, err := ParseGovulncheckLog("microfat", []byte(logText))
	require.NoError(t, err)
	require.Len(t, parsedFindings, 2)
	assert.Empty(t, parsedFindings[0].Solution)
	assert.Empty(t, parsedFindings[1].Solution)

	naDoc, err := Generate(GenerateOptions{Findings: parsedFindings})
	require.NoError(t, err)
	require.Len(t, naDoc.Statements, 2)
	for _, stmt := range naDoc.Statements {
		assert.Equal(t, StatusUnderInvestigation, stmt.Status)
		assert.Empty(t, stmt.ActionStatement)
	}

	// 4. Merging duplicate (ID, PURL) findings backfills empty Description, Package, and Version.
	merged := mergeFindings([]Finding{
		{
			ID:         "GO-2026-8888",
			Source:     SourceGovulncheck,
			ScanTarget: "microfat",
			PackageURL: "pkg:golang/example.com/lib@v1.2.3",
		},
		{
			ID:          "GO-2026-8888",
			Source:      SourceGovulncheck,
			ScanTarget:  "microfat-stub",
			Description: "backfilled advisory summary",
			Package:     "example.com/lib",
			Version:     "v1.2.3",
			PackageURL:  "pkg:golang/example.com/lib@v1.2.3",
		},
	})
	require.Len(t, merged, 1)
	assert.Equal(t, "backfilled advisory summary", merged[0].Description)
	assert.Equal(t, "example.com/lib", merged[0].Package)
	assert.Equal(t, "v1.2.3", merged[0].Version)
	assert.Equal(t, "microfat, microfat-stub", merged[0].ScanTarget)
}

func TestPostMergeOpenVEXHardening(t *testing.T) {
	t.Parallel()

	const (
		docID       = "https://github.com/nodewright/microfat/vex/v0.5.1"
		advID       = "GO-2026-0101"
		productPURL = "pkg:generic/microfat@v0.5.1"
	)
	marshalBaseline := func(t *testing.T, stmts []Statement) []byte {
		t.Helper()
		base := validSampleDoc()
		base.ID = docID
		base.Statements = stmts
		raw, err := MarshalDocument(base)
		require.NoError(t, err)
		return raw
	}

	// 1. Subcomponent-scoped baseline must NOT suppress an untyped finding even when a covered
	// concrete PURL finding for the same advisory ID is also present in opts.Findings.
	t.Run("untyped_finding_survives_when_concrete_purl_is_baseline_covered", func(t *testing.T) {
		t.Parallel()
		baseData := marshalBaseline(t, []Statement{{
			ID:            docID + "#" + advID,
			Vulnerability: Vulnerability{Name: advID},
			Status:        StatusNotAffected,
			Justification: JustificationVulnerableCodeNotPresent,
			Products: []Component{{
				ID: productPURL,
				Subcomponents: []Subcomponent{{
					Identifiers: &Identifiers{PURL: testFooPURL},
				}},
			}},
		}})
		doc, err := Generate(GenerateOptions{
			ID:           docID,
			BaselineData: baseData,
			Findings: []Finding{
				{ID: advID, Source: SourceGovulncheck, ScanTarget: "bin-a", PackageURL: testFooPURL},
				{ID: advID, Source: SourceGovulncheck, ScanTarget: "bin-b", PackageURL: "", Solution: "Upgrade to v2.0.0"},
			},
		})
		require.NoError(t, err)
		require.Len(t, doc.Statements, 2, "untyped bin-b finding must survive and receive a distinct statement @id")
		seenIDs := map[string]struct{}{}
		var untypedStmt *Statement
		for i := range doc.Statements {
			s := &doc.Statements[i]
			assert.NotContains(t, seenIDs, s.ID, "statement @id must be unique across baseline and generated statements")
			seenIDs[s.ID] = struct{}{}
			if s.Status == StatusAffected {
				untypedStmt = s
			}
		}
		require.NotNil(t, untypedStmt)
		assert.Contains(t, untypedStmt.StatusNotes, "bin-b")
		assert.NotContains(t, untypedStmt.StatusNotes, "bin-a")
	})

	// 2. CPE-only baseline subcomponent (Identifiers.PURL == "") must never suppress an untyped finding.
	t.Run("cpe_only_baseline_subcomponent_does_not_suppress_untyped_finding", func(t *testing.T) {
		t.Parallel()
		baseData := marshalBaseline(t, []Statement{{
			ID:            docID + "#CVE-2026-1234",
			Vulnerability: Vulnerability{Name: "CVE-2026-1234"},
			Status:        StatusNotAffected,
			Justification: JustificationVulnerableCodeNotPresent,
			Products: []Component{{
				ID: productPURL,
				Subcomponents: []Subcomponent{{
					Identifiers: &Identifiers{CPE23: "cpe:2.3:a:vendor:lib:1.0:*:*:*:*:*:*:*"},
				}},
			}},
		}})
		doc, err := Generate(GenerateOptions{
			ID:           docID,
			BaselineData: baseData,
			Findings: []Finding{
				{ID: "CVE-2026-1234", Source: SourceCargoAudit, ScanTarget: "stub", PackageURL: ""},
			},
		})
		require.NoError(t, err)
		require.Len(t, doc.Statements, 2)
		assert.NotEqual(t, doc.Statements[0].ID, doc.Statements[1].ID)
	})

	// 3. Single uncovered finding sharing docID#ID with baseline still disambiguates @id,
	// and mergeFindingFields backfills Source and preserves ScanTarget input order.
	t.Run("baseline_id_collision_disambiguates_and_backfills_source", func(t *testing.T) {
		t.Parallel()
		baseData := marshalBaseline(t, []Statement{
			{
				ID:            docID + "#" + advID,
				Vulnerability: Vulnerability{Name: advID},
				Status:        StatusNotAffected,
				Justification: JustificationVulnerableCodeNotPresent,
				Products: []Component{{
					ID: productPURL,
					Subcomponents: []Subcomponent{{
						Identifiers: &Identifiers{PURL: testFooPURL},
					}},
				}},
			},
			{
				ID:            docID + "#" + advID + "-untyped",
				Vulnerability: Vulnerability{Name: advID},
				Status:        StatusUnderInvestigation,
				Products: []Component{{
					ID: productPURL,
					Subcomponents: []Subcomponent{{
						Identifiers: &Identifiers{PURL: "pkg:golang/other@v1.0.0"},
					}},
				}},
			},
		})
		doc, err := Generate(GenerateOptions{
			ID:           docID,
			BaselineData: baseData,
			Findings: []Finding{
				{ID: advID, Source: "", ScanTarget: "first-target", PackageURL: "pkg:golang/bar@v2.0.0"},
				{ID: advID, Source: SourceGovulncheck, ScanTarget: "second-target", PackageURL: ""},
			},
		})
		require.NoError(t, err)
		seenIDs := map[string]struct{}{}
		var barStmt *Statement
		for i := range doc.Statements {
			s := &doc.Statements[i]
			assert.NotContains(t, seenIDs, s.ID)
			seenIDs[s.ID] = struct{}{}
			if s.Status == StatusUnderInvestigation && strings.Contains(s.StatusNotes, "first-target") {
				barStmt = s
			}
		}
		require.NotNil(t, barStmt)
		assert.Contains(t, barStmt.StatusNotes, "Detected by govulncheck during scan of first-target, second-target")

		// Verify numeric collision fallback when both baseID and baseID-untyped are already occupied.
		used := map[string]struct{}{
			docID + "#" + advID:              {},
			docID + "#" + advID + "-untyped": {},
		}
		assert.Equal(t, docID+"#"+advID+"-untyped-2", uniqueStatementID(docID+"#"+advID, "", false, used))
	})

	// 4. Merging an untyped finding's alias onto an uncovered concrete finding must not allow a
	// subcomponent-scoped baseline matching that alias to suppress the untyped finding.
	t.Run("untyped_finding_alias_does_not_trigger_post_merge_baseline_suppression", func(t *testing.T) {
		t.Parallel()
		baseData := marshalBaseline(t, []Statement{{
			ID:            docID + "#CVE-2026-9999",
			Vulnerability: Vulnerability{Name: "CVE-2026-9999"},
			Status:        StatusNotAffected,
			Justification: JustificationVulnerableCodeNotPresent,
			Products: []Component{{
				ID: productPURL,
				Subcomponents: []Subcomponent{{
					Identifiers: &Identifiers{PURL: testFooPURL},
				}},
			}},
		}})
		doc, err := Generate(GenerateOptions{
			ID:           docID,
			BaselineData: baseData,
			Findings: []Finding{
				{ID: advID, Source: SourceGovulncheck, ScanTarget: "bin-a", PackageURL: testFooPURL},
				{
					ID: advID, Source: SourceGovulncheck, ScanTarget: "bin-b",
					PackageURL: "", Aliases: []string{"CVE-2026-9999"}, Solution: "Upgrade to v2.0.0",
				},
			},
		})
		require.NoError(t, err)
		require.Len(t, doc.Statements, 3, "baseline + concrete bin-a + untyped bin-b must all remain distinct")
		var sawBinB bool
		for _, s := range doc.Statements {
			if s.Status == StatusAffected && strings.Contains(s.StatusNotes, "bin-b") {
				sawBinB = true
			}
		}
		assert.True(t, sawBinB, "untyped bin-b finding must survive without being suppressed via merged alias")
	})
}
