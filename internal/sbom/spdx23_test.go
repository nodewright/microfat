package sbom

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEmitSPDX23ArchiveRoundTripAndMetadata(t *testing.T) {
	t.Parallel()

	catalog, err := ReadCycloneDX(fixture(t, "archive.cdx.json"))
	require.NoError(t, err)

	data1, err := EmitSPDX23(catalog)
	require.NoError(t, err)
	data2, err := EmitSPDX23(catalog)
	require.NoError(t, err)
	assert.Equal(t, data1, data2)

	doc, err := ReadSPDX23(data1)
	require.NoError(t, err)
	assert.Equal(t, spdx23Version, doc.SPDXVersion)
	assert.Equal(t, spdx23DataLicense, doc.DataLicense)
	assert.Equal(t, spdx23DocID, doc.SPDXID)
	assert.True(t, strings.HasPrefix(doc.DocumentNamespace, spdx23NamespacePfx))
	assert.Len(t, doc.DocumentDescribes, 1)
	assert.Len(t, doc.Packages, len(catalog.Components))
	assert.NotEmpty(t, doc.Relationships)
	assert.Equal(t, "DESCRIBES", doc.Relationships[0].RelationshipType)

	// Strict policy separation: SPDX 3.0.1 reader rejects SPDX 2.3 and vice versa.
	_, err = ReadSPDX(data1)
	require.Error(t, err)
	_, err = ReadSPDX23(fixture(t, "archive.spdx.json"))
	require.Error(t, err)

	// Verify timestamp normalization strips fractional seconds / offsets to UTC Z.
	ts, err := formatSPDX23Timestamp("2026-12-25T13:30:45.123456+02:00")
	require.NoError(t, err)
	assert.Equal(t, "2026-12-25T11:30:45Z", ts)
	_, err = formatSPDX23Timestamp("not-a-timestamp")
	require.ErrorContains(t, err, "SPDX 2.3 requires RFC 3339 timestamp")

	// Sparse catalog covers fallback creators, licenses, unknown component type, and checksum algorithms.
	const (
		sparseRootRef = "sparse-root"
		customLicName = "CustomNotice"
	)
	sparse := &Catalog{
		BOM: &cdx.BOM{
			SpecVersion: cdx.SpecVersion1_7,
			Metadata: &cdx.Metadata{
				Timestamp: "2026-12-25T10:00:00Z",
				Component: &cdx.Component{BOMRef: sparseRootRef, Name: sparseRootRef},
				Tools:     &cdx.ToolsChoice{Components: &[]cdx.Component{{Name: "  "}, {Name: "tool-no-ver"}}},
			},
		},
		Root: sparseRootRef,
		Components: map[string]cdx.Component{
			sparseRootRef: {
				BOMRef: sparseRootRef,
				Type:   cdx.ComponentTypeDevice,
				Name:   sparseRootRef,
				Hashes: &[]cdx.Hash{
					{Algorithm: cdx.HashAlgoSHA1, Value: strings.Repeat("a", 40)},
					{Algorithm: cdx.HashAlgoSHA256, Value: digestFor("sha256")},
					{Algorithm: cdx.HashAlgoSHA384, Value: strings.Repeat("b", 96)},
					{Algorithm: cdx.HashAlgoSHA512, Value: strings.Repeat("c", 128)},
					{Algorithm: cdx.HashAlgoMD5, Value: strings.Repeat("d", 32)},
				},
				ExternalReferences: &[]cdx.ExternalReference{
					{Type: cdx.ERTypeWebsite, URL: " "},
					{Type: cdx.ERTypeWebsite, URL: "https://example.org"},
				},
				Licenses: &cdx.Licenses{
					{Expression: "MIT OR Apache-2.0"},
					{License: &cdx.License{ID: "BSD-3-Clause"}},
				},
				Properties: &[]cdx.Property{
					{Name: "b", Value: "2"},
					{Name: "a", Value: "2"},
					{Name: "a", Value: "1"},
				},
			},
			"text_only_id": {
				BOMRef:   "text_only_id",
				Type:     cdx.ComponentTypeLibrary,
				Name:     "text-only",
				Licenses: &cdx.Licenses{{License: &cdx.License{Name: customLicName}}},
			},
		},
		Contains: map[string][]string{sparseRootRef: {"text_only_id"}, "empty": {}},
	}
	sparseBytes, err := EmitSPDX23(sparse)
	require.NoError(t, err)
	sparseDoc, err := ReadSPDX23(sparseBytes)
	require.NoError(t, err)
	assert.Equal(t, []string{"Tool: tool-no-ver"}, sparseDoc.CreationInfo.Creators)

	var sawRoot, sawTextOnly bool
	for _, pkg := range sparseDoc.Packages {
		assert.NotContains(t, pkg.SPDXID, "_", "SPDX 2.3 identifiers must not contain underscores")
		if pkg.Name == sparseRootRef {
			sawRoot = true
			assert.Equal(t, "OTHER", pkg.PrimaryPackagePurpose)
			assert.Equal(t, "https://example.org", pkg.Homepage)
			assert.Equal(t, "(MIT OR Apache-2.0) AND BSD-3-Clause", pkg.LicenseDeclared)
			assert.Equal(t, "a=1; a=2; b=2", pkg.Comment)
			assert.Len(t, pkg.Checksums, 5)
			assert.Equal(t, "SHA1", pkg.Checksums[0].Algorithm)
			assert.Equal(t, "SHA256", pkg.Checksums[1].Algorithm)
			assert.Equal(t, "SHA384", pkg.Checksums[2].Algorithm)
			assert.Equal(t, "SHA512", pkg.Checksums[3].Algorithm)
			assert.Equal(t, "MD5", pkg.Checksums[4].Algorithm)
		}
		if pkg.Name == "text-only" {
			sawTextOnly = true
			assert.Equal(t, spdx23NoAssertion, pkg.LicenseDeclared)
		}
	}
	assert.True(t, sawRoot && sawTextOnly)

	// No tools and no supplier falls back to Tool: unspecified.
	assert.Equal(t, []string{"Tool: unspecified"}, buildSPDX23Creators(&cdx.Metadata{}))
	assert.Equal(t, "SPDXRef-component", assignSPDX23IDs([]string{""})[""])

	// Mixed SPDX ID + non-SPDX custom license returns NOASSERTION rather than dropping the custom license.
	mixed := &cdx.Licenses{
		{License: &cdx.License{ID: "BSD-3-Clause"}},
		{License: &cdx.License{Name: "Proprietary-Notice"}},
	}
	assert.Equal(t, spdx23NoAssertion, spdx23DeclaredLicense(mixed))
	assert.Equal(t, "MIT OR Apache-2.0", spdx23DeclaredLicense(&cdx.Licenses{{Expression: "MIT OR Apache-2.0"}}))
	assert.Equal(t, spdx23NoAssertion, spdx23DeclaredLicense(&cdx.Licenses{}))

	// Multiple license expressions handle outer parens and NOASSERTION/NONE safely.
	const bsd3Clause = "BSD-3-Clause"
	for _, tc := range []struct {
		name  string
		exprs []string
		want  string
	}{
		{
			name:  "grouped_subexpressions_preserve_outer_parens",
			exprs: []string{"(MIT) OR (Apache-2.0)", bsd3Clause},
			want:  "((MIT) OR (Apache-2.0)) AND " + bsd3Clause,
		},
		{
			name:  "already_wrapped_single_outer_parens_not_doubled",
			exprs: []string{"(MIT OR Apache-2.0)", bsd3Clause},
			want:  "(MIT OR Apache-2.0) AND " + bsd3Clause,
		},
		{
			name:  "nested_single_outer_parens_not_doubled",
			exprs: []string{"((MIT) OR (Apache-2.0))", bsd3Clause},
			want:  "((MIT) OR (Apache-2.0)) AND " + bsd3Clause,
		},
		{
			name:  "partial_leading_parens_wrapped",
			exprs: []string{"(MIT) OR Apache-2.0", bsd3Clause},
			want:  "((MIT) OR Apache-2.0) AND " + bsd3Clause,
		},
		{
			name:  "multiple_with_noassertion_returns_noassertion",
			exprs: []string{"MIT OR Apache-2.0", "NOASSERTION"},
			want:  spdx23NoAssertion,
		},
		{
			name:  "multiple_with_none_returns_noassertion",
			exprs: []string{"NONE", bsd3Clause},
			want:  spdx23NoAssertion,
		},
		{
			name:  "single_none_preserved",
			exprs: []string{"NONE"},
			want:  spdx23None,
		},
		{
			name:  "single_noassertion_preserved",
			exprs: []string{"NOASSERTION"},
			want:  spdx23NoAssertion,
		},
	} {
		lics := make(cdx.Licenses, 0, len(tc.exprs))
		for _, expr := range tc.exprs {
			lics = append(lics, cdx.LicenseChoice{Expression: expr})
		}
		assert.Equal(t, tc.want, spdx23DeclaredLicense(&lics), tc.name)
	}
	assert.False(t, hasSingleOuterParens("(MIT"))
	assert.False(t, hasSingleOuterParens("((MIT)"))
	assert.False(t, hasSingleOuterParens(")MIT("))
	assert.False(t, hasSingleOuterParens("(MIT) OR (Apache-2.0)"))
	assert.True(t, hasSingleOuterParens("((MIT) OR (Apache-2.0))"))

	// Collision-free IDs across reserved names, underscores, and pre-suffixed entries.
	refs := []string{"", "DOCUMENT", "DOCUMENT-1", "v8_0", "v8+0", "v8/0", "v8-0-1"}
	ids := assignSPDX23IDs(refs)
	seen := make(map[string]struct{}, len(ids))
	validIDPattern := regexp.MustCompile(`^SPDXRef-[a-zA-Z0-9.-]+$`)
	for _, id := range ids {
		assert.True(t, validIDPattern.MatchString(id), "invalid SPDX 2.3 ID %q", id)
		assert.NotEqual(t, spdx23DocID, id)
		assert.NotContains(t, seen, id)
		seen[id] = struct{}{}
	}
}

func TestGenerateBinarySPDX23DeterminismAndAttribution(t *testing.T) {
	t.Parallel()

	const (
		compatApp  = "spdx23app"
		compatTool = "microfat-cli"
	)
	fixedTime := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	artifact := BinaryArtifact{
		FileName:        compatApp,
		AppName:         compatApp,
		TargetOS:        testBinaryOS,
		TargetArch:      testBinaryArch,
		ContainerFormat: "v3",
		BinarySHA256:    digestFor("spdx23-fat"),
		Stub: StubInventory{
			Engine:       "rust-minimal",
			Impl:         "rust",
			Profile:      "minimal",
			SHA256:       digestFor("spdx23-stub"),
			CrateVersion: "0.7.0",
			RustDeps:     []CrateDep{{Name: "libc", Version: "0.2.183"}},
		},
		Variants: []VariantInventory{{
			Level:        "v1",
			SHA256:       digestFor("spdx23-v1"),
			HasBuildInfo: true,
			MainModule:   "github.com/acme/myapp",
			MainVersion:  "(devel)",
			Deps:         []ModuleDep{{Path: "golang.org/x/sys", Version: "v0.30.0"}},
		}},
	}
	meta := GeneratorMetadata{
		ToolName:     compatTool,
		Version:      "0.7.0",
		Created:      fixedTime,
		SupplierName: "Acme Corp",
		SupplierURL:  "https://acme.example",
		AppVersion:   "v1.5.0",
	}

	b1, err := GenerateBinarySPDX23(artifact, meta)
	require.NoError(t, err)
	b2, err := GenerateBinarySPDX23(artifact, meta)
	require.NoError(t, err)
	assert.Equal(t, b1, b2)

	doc, err := ReadSPDX23(b1)
	require.NoError(t, err)
	assert.Equal(t, "2026-12-25T12:00:00Z", doc.CreationInfo.Created)
	assert.Equal(t, []string{"Tool: " + compatTool + "-0.7.0", "Organization: Acme Corp"}, doc.CreationInfo.Creators)
	assert.Contains(t, string(b1), "pkg:cargo/libc@0.2.183")
	assert.Contains(t, string(b1), "pkg:golang/golang.org/x/sys@v0.30.0")
	assert.Contains(t, string(b1), "microfat:release_version=v1.5.0")

	var sawRoot, sawStub, sawVariant bool
	for _, pkg := range doc.Packages {
		switch pkg.Name {
		case compatApp:
			sawRoot = true
			assert.Equal(t, "FILE", pkg.PrimaryPackagePurpose)
			assert.Equal(t, "v1.5.0", pkg.VersionInfo)
			assert.Equal(t, "Organization: Acme Corp", pkg.Supplier)
			assert.Equal(t, "https://acme.example", pkg.Homepage)
			assert.Equal(t, "SHA256", pkg.Checksums[0].Algorithm)
		case "microfat-stub-minimal":
			sawStub = true
			assert.Equal(t, "APPLICATION", pkg.PrimaryPackagePurpose)
		case compatApp + "-variant-v1":
			sawVariant = true
			assert.Equal(t, "APPLICATION", pkg.PrimaryPackagePurpose)
			assert.Equal(t, "v1.5.0", pkg.VersionInfo)
		}
	}
	assert.True(t, sawRoot && sawStub && sawVariant)
}

func TestSPDX23ValidationAndMarshalErrors(t *testing.T) {
	t.Parallel()

	_, err := EmitSPDX23(nil)
	require.ErrorContains(t, err, "missing CycloneDX catalog")
	_, err = EmitSPDX23(&Catalog{BOM: cdx.NewBOM(), Root: "absent", Components: map[string]cdx.Component{}})
	require.Error(t, err)

	cat, err := ReadCycloneDX(fixture(t, "archive.cdx.json"))
	require.NoError(t, err)
	missingRoot := *cat
	missingRoot.Root = "missing"
	_, err = EmitSPDX23(&missingRoot)
	require.ErrorContains(t, err, "missing root component")

	badTime := *cat
	badTimeBOM := *cat.BOM
	badTimeMeta := *cat.BOM.Metadata
	badTimeMeta.Timestamp = "invalid"
	badTimeBOM.Metadata = &badTimeMeta
	badTime.BOM = &badTimeBOM
	_, err = EmitSPDX23(&badTime)
	require.ErrorContains(t, err, "RFC 3339 timestamp")

	_, err = GenerateBinarySPDX23(BinaryArtifact{}, GeneratorMetadata{})
	require.Error(t, err)

	const sampleSPDXRefApp = "SPDXRef-app"
	base := SPDX23Document{
		SPDXVersion:       spdx23Version,
		DataLicense:       spdx23DataLicense,
		SPDXID:            spdx23DocID,
		Name:              "sample",
		DocumentNamespace: spdx23NamespacePfx + "sample",
		CreationInfo:      SPDX23CreationInfo{Created: "2026-12-25T12:00:00Z", Creators: []string{"Tool: microfat"}},
		DocumentDescribes: []string{sampleSPDXRefApp},
		Packages: []SPDX23Package{{
			SPDXID:           sampleSPDXRefApp,
			Name:             "app",
			DownloadLocation: spdx23NoAssertion,
			FilesAnalyzed:    false,
		}},
		Relationships: []SPDX23Relationship{{
			SPDXElementID:      spdx23DocID,
			RelatedSPDXElement: sampleSPDXRefApp,
			RelationshipType:   "DESCRIBES",
		}},
	}
	mustJSON := func(d SPDX23Document) []byte {
		t.Helper()
		b, mErr := json.Marshal(d)
		require.NoError(t, mErr)
		return b
	}
	_, err = ReadSPDX23(mustJSON(base))
	require.NoError(t, err)

	// Valid files/snippets elements and NONE/NOASSERTION relationship targets are accepted.
	withFiles := []byte(`{
		"spdxVersion": "SPDX-2.3",
		"dataLicense": "CC0-1.0",
		"SPDXID": "SPDXRef-DOCUMENT",
		"name": "sample",
		"documentNamespace": "https://github.com/nodewright/microfat/spdx/sample",
		"creationInfo": {"created": "2026-12-25T12:00:00Z", "creators": ["Tool: microfat"]},
		"documentDescribes": ["SPDXRef-app"],
		"packages": [{"SPDXID": "SPDXRef-app", "name": "app", "downloadLocation": "NOASSERTION", "filesAnalyzed": false}],
		"files": [{
			"SPDXID": "SPDXRef-file-1",
			"fileName": "./README.md",
			"checksums": [{"algorithm": "SHA1", "checksumValue": "` + strings.Repeat("a", 40) + `"}],
			"licenseConcluded": "NOASSERTION",
			"copyrightText": "NOASSERTION"
		}],
		"snippets": [{
			"SPDXID": "SPDXRef-snippet-1",
			"snippetFromFile": "SPDXRef-file-1",
			"ranges": [{"startPointer": {"reference": "SPDXRef-file-1", "lineNumber": 1},
				"endPointer": {"reference": "SPDXRef-file-1", "lineNumber": 2}}]
		}],
		"relationships": [
			{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-app", "relationshipType": "DESCRIBES"},
			{"spdxElementId": "SPDXRef-app", "relatedSpdxElement": "SPDXRef-file-1", "relationshipType": "CONTAINS"},
			{"spdxElementId": "SPDXRef-file-1", "relatedSpdxElement": "SPDXRef-snippet-1", "relationshipType": "CONTAINS"},
			{"spdxElementId": "SPDXRef-app", "relatedSpdxElement": "NONE", "relationshipType": "DEPENDS_ON"},
			{"spdxElementId": "SPDXRef-app", "relatedSpdxElement": "NOASSERTION", "relationshipType": "OPTIONAL_DEPENDENCY_OF"}
		]
	}`)
	_, err = ReadSPDX23(withFiles)
	require.NoError(t, err)

	// DocumentDescribes may reference File and Snippet SPDXIDs (as well as Packages), but not SPDXRef-DOCUMENT.
	for _, tc := range []struct {
		name      string
		describes string
	}{
		{"describes_file", `"documentDescribes": ["SPDXRef-file-1"]`},
		{"describes_snippet", `"documentDescribes": ["SPDXRef-snippet-1"]`},
		{"describes_mixed", `"documentDescribes": ["SPDXRef-app", "SPDXRef-file-1", "SPDXRef-snippet-1"]`},
	} {
		payload := strings.Replace(string(withFiles), `"documentDescribes": ["SPDXRef-app"]`, tc.describes, 1)
		_, dErr := ReadSPDX23([]byte(payload))
		require.NoError(t, dErr, tc.name)
	}
	docSelfDescribes := strings.Replace(
		string(withFiles),
		`"documentDescribes": ["SPDXRef-app"]`,
		`"documentDescribes": ["SPDXRef-DOCUMENT"]`,
		1,
	)
	_, err = ReadSPDX23([]byte(docSelfDescribes))
	require.ErrorContains(t, err, "documentDescribes references unknown")

	// Duplicate file SPDXID is rejected.
	dupFile := base
	dupFile.Files = []spdx23ElementRef{{SPDXID: sampleSPDXRefApp}}
	err = registerSPDX23Elements(map[string]struct{}{sampleSPDXRefApp: {}}, dupFile.Files)
	require.ErrorContains(t, err, "duplicate SPDX 2.3 identifier")

	// Unsupported CycloneDX spec version is rejected explicitly.
	validArt := BinaryArtifact{
		FileName: "svc", AppName: "svc", TargetOS: testBinaryOS, TargetArch: testBinaryArch,
		ContainerFormat: "v2", BinarySHA256: digestFor("bad-ver"),
		Stub:     StubInventory{Engine: "rust-full", Impl: "native-rust", Profile: "full", SHA256: digestFor("bad-ver-stub")},
		Variants: []VariantInventory{{Level: "v1", SHA256: digestFor("bad-ver-v1")}},
	}
	_, _, err = generateBinaryCycloneDXCatalogWithVersion(validArt, GeneratorMetadata{
		ToolName: "microfat-test", Version: "0.7.0", Created: time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC),
	}, cdx.SpecVersion1_5)
	require.ErrorContains(t, err, "unsupported CycloneDX spec version")

	for _, tc := range []struct {
		name   string
		mutate func(*SPDX23Document)
		want   string
	}{
		{"wrong_version", func(d *SPDX23Document) { d.SPDXVersion = "SPDX-2.2" }, "version must be SPDX-2.3"},
		{"wrong_license", func(d *SPDX23Document) { d.DataLicense = "MIT" }, "dataLicense must be CC0-1.0"},
		{"wrong_doc_id", func(d *SPDX23Document) { d.SPDXID = "SPDXRef-OTHER" }, "document SPDXID"},
		{"empty_ns", func(d *SPDX23Document) { d.DocumentNamespace = " " }, "non-empty documentNamespace"},
		{"bad_pkg_id_prefix", func(d *SPDX23Document) { d.Packages[0].SPDXID = "bad" }, "does not match pattern"},
		{"empty_pkg_frag", func(d *SPDX23Document) { d.Packages[0].SPDXID = "SPDXRef-" }, "does not match pattern"},
		{"underscore_pkg_id", func(d *SPDX23Document) { d.Packages[0].SPDXID = "SPDXRef-a_b" }, "does not match pattern"},
		{
			"dup_pkg_id",
			func(d *SPDX23Document) { d.Packages = append(d.Packages, d.Packages[0]) },
			"duplicate SPDX 2.3 identifier",
		},
		{
			"unknown_describes",
			func(d *SPDX23Document) { d.DocumentDescribes = []string{"SPDXRef-missing"} },
			"documentDescribes references unknown",
		},
		{
			"missing_rel_src",
			func(d *SPDX23Document) { d.Relationships[0].SPDXElementID = "SPDXRef-missing" },
			"relationship source",
		},
		{
			"missing_rel_dst",
			func(d *SPDX23Document) { d.Relationships[0].RelatedSPDXElement = "SPDXRef-missing" },
			"relationship target",
		},
		{
			"self_rel",
			func(d *SPDX23Document) {
				d.Relationships[0] = SPDX23Relationship{
					SPDXElementID:      sampleSPDXRefApp,
					RelatedSPDXElement: sampleSPDXRefApp,
					RelationshipType:   "DEPENDS_ON",
				}
			},
			"self relationship",
		},
		{
			"dup_rel",
			func(d *SPDX23Document) { d.Relationships = append(d.Relationships, d.Relationships[0]) },
			"duplicate relationship",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc := base
			doc.Packages = append([]SPDX23Package(nil), base.Packages...)
			doc.Relationships = append([]SPDX23Relationship(nil), base.Relationships...)
			tc.mutate(&doc)
			_, rErr := ReadSPDX23(mustJSON(doc))
			require.ErrorContains(t, rErr, tc.want)
		})
	}
}

func TestSPDX23MarshalAndSelfValidationErrors(t *testing.T) {
	cat, err := ReadCycloneDX(fixture(t, "archive.cdx.json"))
	require.NoError(t, err)

	orig := marshalIndentJSONFunc
	t.Cleanup(func() { marshalIndentJSONFunc = orig })
	marshalIndentJSONFunc = func(any, string, string) ([]byte, error) {
		return nil, errors.New("injected spdx23 marshal error")
	}
	_, err = EmitSPDX23(cat)
	require.ErrorContains(t, err, "marshaling SPDX 2.3 document")

	marshalIndentJSONFunc = func(any, string, string) ([]byte, error) {
		return []byte(`{"spdxVersion":"SPDX-2.2"}`), nil
	}
	_, err = EmitSPDX23(cat)
	require.ErrorContains(t, err, "self-validating generated SPDX 2.3 document")
}
