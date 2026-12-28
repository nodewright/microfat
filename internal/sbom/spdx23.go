package sbom

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

const (
	spdx23Version      = "SPDX-2.3"
	spdx23DataLicense  = "CC0-1.0"
	spdx23DocID        = "SPDXRef-DOCUMENT"
	spdx23IDPrefix     = "SPDXRef-"
	spdx23NoAssertion  = "NOASSERTION"
	spdx23None         = "NONE"
	spdx23NamespacePfx = "https://github.com/nodewright/microfat/spdx/"
	spdx23TimeLayout   = "2006-01-02T15:04:05Z"
)

// spdx23ElementRef retains SPDXID values for files and snippets during referential validation.
type spdx23ElementRef struct {
	SPDXID string `json:"SPDXID"`
}

// SPDX23Document models the SPDX 2.3 JSON compatibility export emitted by microfat sbom.
type SPDX23Document struct {
	SPDXVersion       string               `json:"spdxVersion"`
	DataLicense       string               `json:"dataLicense"`
	SPDXID            string               `json:"SPDXID"`
	Name              string               `json:"name"`
	DocumentNamespace string               `json:"documentNamespace"`
	CreationInfo      SPDX23CreationInfo   `json:"creationInfo"`
	DocumentDescribes []string             `json:"documentDescribes,omitempty"`
	Packages          []SPDX23Package      `json:"packages,omitempty"`
	Files             []spdx23ElementRef   `json:"files,omitempty"`
	Snippets          []spdx23ElementRef   `json:"snippets,omitempty"`
	Relationships     []SPDX23Relationship `json:"relationships,omitempty"`
}

// SPDX23CreationInfo captures document creation timestamp and creator identities.
type SPDX23CreationInfo struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
}

// SPDX23Package represents a component in an SPDX 2.3 JSON compatibility document.
type SPDX23Package struct {
	SPDXID                string              `json:"SPDXID"`
	Name                  string              `json:"name"`
	VersionInfo           string              `json:"versionInfo,omitempty"`
	DownloadLocation      string              `json:"downloadLocation"`
	FilesAnalyzed         bool                `json:"filesAnalyzed"`
	PrimaryPackagePurpose string              `json:"primaryPackagePurpose,omitempty"`
	Supplier              string              `json:"supplier,omitempty"`
	Homepage              string              `json:"homepage,omitempty"`
	Checksums             []SPDX23Checksum    `json:"checksums,omitempty"`
	ExternalRefs          []SPDX23ExternalRef `json:"externalRefs,omitempty"`
	LicenseConcluded      string              `json:"licenseConcluded,omitempty"`
	LicenseDeclared       string              `json:"licenseDeclared,omitempty"`
	CopyrightText         string              `json:"copyrightText,omitempty"`
	Comment               string              `json:"comment,omitempty"`
}

// SPDX23Checksum represents a cryptographic digest attached to an SPDX 2.3 package.
type SPDX23Checksum struct {
	Algorithm     string `json:"algorithm"`
	ChecksumValue string `json:"checksumValue"`
}

// SPDX23ExternalRef represents a typed external reference (such as PURL) on an SPDX 2.3 package.
type SPDX23ExternalRef struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceType     string `json:"referenceType"`
	ReferenceLocator  string `json:"referenceLocator"`
}

// SPDX23Relationship links two SPDX 2.3 elements (document, package) deterministically.
type SPDX23Relationship struct {
	SPDXElementID      string `json:"spdxElementId"`
	RelatedSPDXElement string `json:"relatedSpdxElement"`
	RelationshipType   string `json:"relationshipType"`
}

// EmitSPDX23 serializes a validated CycloneDX catalog into a schema-validated
// SPDX 2.3 JSON compatibility document in pure Go without external converter binaries.
func EmitSPDX23(catalog *Catalog) ([]byte, error) {
	if catalog == nil || catalog.BOM == nil || catalog.BOM.Metadata == nil || catalog.BOM.Metadata.Component == nil {
		return nil, fmt.Errorf("missing CycloneDX catalog or metadata")
	}
	rootComp, ok := catalog.Components[catalog.Root]
	if !ok {
		return nil, fmt.Errorf("missing root component %q in catalog", catalog.Root)
	}

	created, err := formatSPDX23Timestamp(catalog.BOM.Metadata.Timestamp)
	if err != nil {
		return nil, err
	}

	refOrder := sortedMapKeys(catalog.Components)
	spdxIDs := assignSPDX23IDs(refOrder)
	rootID := spdxIDs[catalog.Root]

	packages := make([]SPDX23Package, 0, len(refOrder))
	for _, ref := range refOrder {
		packages = append(packages, buildSPDX23Package(catalog.Components[ref], spdxIDs[ref]))
	}

	relationships := make([]SPDX23Relationship, 0, 1+len(catalog.Contains)+len(catalog.Depends))
	relationships = append(relationships, SPDX23Relationship{
		SPDXElementID:      spdx23DocID,
		RelatedSPDXElement: rootID,
		RelationshipType:   "DESCRIBES",
	})
	relationships = appendSPDX23Edges(relationships, spdxIDs, catalog.Contains, "CONTAINS")
	relationships = appendSPDX23Edges(relationships, spdxIDs, catalog.Depends, "DEPENDS_ON")

	doc := SPDX23Document{
		SPDXVersion:       spdx23Version,
		DataLicense:       spdx23DataLicense,
		SPDXID:            spdx23DocID,
		Name:              rootComp.Name,
		DocumentNamespace: spdx23NamespacePfx + spdxBaseID(catalog.BOM),
		CreationInfo: SPDX23CreationInfo{
			Created:  created,
			Creators: buildSPDX23Creators(catalog.BOM.Metadata),
		},
		DocumentDescribes: []string{rootID},
		Packages:          packages,
		Relationships:     relationships,
	}

	data, err := marshalIndentJSONFunc(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshaling SPDX 2.3 document: %w", err)
	}
	if _, err := ReadSPDX23(data); err != nil {
		return nil, fmt.Errorf("self-validating generated SPDX 2.3 document: %w", err)
	}
	return data, nil
}

// ReadSPDX23 validates an SPDX 2.3 JSON document against the pinned official schema
// and checks identifier syntax, uniqueness, and relationship referential integrity.
func ReadSPDX23(data []byte) (*SPDX23Document, error) {
	if err := ValidateSchemaForFormat(data, FormatSPDX23); err != nil {
		return nil, err
	}
	var doc SPDX23Document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if doc.SPDXVersion != spdx23Version {
		return nil, fmt.Errorf("SPDX 2.3 document version must be %s", spdx23Version)
	}
	if doc.DataLicense != spdx23DataLicense {
		return nil, fmt.Errorf("SPDX 2.3 dataLicense must be %s", spdx23DataLicense)
	}
	if doc.SPDXID != spdx23DocID {
		return nil, fmt.Errorf("SPDX 2.3 document SPDXID must be %s", spdx23DocID)
	}
	if strings.TrimSpace(doc.DocumentNamespace) == "" {
		return nil, fmt.Errorf("SPDX 2.3 requires a non-empty documentNamespace")
	}

	knownIDs := map[string]struct{}{spdx23DocID: {}}
	for _, pkg := range doc.Packages {
		if _, exists := knownIDs[pkg.SPDXID]; exists {
			return nil, fmt.Errorf("duplicate SPDX 2.3 identifier %q", pkg.SPDXID)
		}
		knownIDs[pkg.SPDXID] = struct{}{}
	}
	if err := registerSPDX23Elements(knownIDs, doc.Files); err != nil {
		return nil, err
	}
	if err := registerSPDX23Elements(knownIDs, doc.Snippets); err != nil {
		return nil, err
	}
	for _, described := range doc.DocumentDescribes {
		if _, exists := knownIDs[described]; !exists || described == spdx23DocID {
			return nil, fmt.Errorf("SPDX 2.3 documentDescribes references unknown element %q", described)
		}
	}
	seenEdges := make(map[SPDX23Relationship]struct{}, len(doc.Relationships))
	for _, rel := range doc.Relationships {
		if _, ok := knownIDs[rel.SPDXElementID]; !ok {
			return nil, fmt.Errorf("SPDX 2.3 relationship source %q is absent", rel.SPDXElementID)
		}
		if rel.RelatedSPDXElement != spdx23None && rel.RelatedSPDXElement != spdx23NoAssertion {
			if _, ok := knownIDs[rel.RelatedSPDXElement]; !ok {
				return nil, fmt.Errorf("SPDX 2.3 relationship target %q is absent", rel.RelatedSPDXElement)
			}
		}
		if rel.SPDXElementID == rel.RelatedSPDXElement {
			return nil, fmt.Errorf("SPDX 2.3 self relationship %s -> %s", rel.SPDXElementID, rel.RelatedSPDXElement)
		}
		if _, dup := seenEdges[rel]; dup {
			return nil, fmt.Errorf("SPDX 2.3 duplicate relationship %s %s %s",
				rel.SPDXElementID, rel.RelationshipType, rel.RelatedSPDXElement)
		}
		seenEdges[rel] = struct{}{}
	}
	return &doc, nil
}

func registerSPDX23Elements(knownIDs map[string]struct{}, elems []spdx23ElementRef) error {
	for _, elem := range elems {
		if _, exists := knownIDs[elem.SPDXID]; exists {
			return fmt.Errorf("duplicate SPDX 2.3 identifier %q", elem.SPDXID)
		}
		knownIDs[elem.SPDXID] = struct{}{}
	}
	return nil
}

func formatSPDX23Timestamp(raw string) (string, error) {
	parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("SPDX 2.3 requires RFC 3339 timestamp: %w", err)
	}
	return parsed.UTC().Format(spdx23TimeLayout), nil
}

func buildSPDX23Creators(meta *cdx.Metadata) []string {
	var creators []string
	if meta.Tools != nil && meta.Tools.Components != nil {
		for _, tool := range *meta.Tools.Components {
			name := strings.TrimSpace(tool.Name)
			if name == "" {
				continue
			}
			ver := strings.TrimSpace(tool.Version)
			if ver != "" {
				creators = append(creators, "Tool: "+name+"-"+ver)
			} else {
				creators = append(creators, "Tool: "+name)
			}
		}
	}
	if meta.Supplier != nil && strings.TrimSpace(meta.Supplier.Name) != "" {
		creators = append(creators, "Organization: "+strings.TrimSpace(meta.Supplier.Name))
	}
	if len(creators) == 0 {
		creators = append(creators, "Tool: unspecified")
	}
	return creators
}

func assignSPDX23IDs(refs []string) map[string]string {
	ids := make(map[string]string, len(refs))
	assigned := map[string]struct{}{"DOCUMENT": {}}
	for _, ref := range refs {
		base := sanitizeSPDX23Fragment(ref)
		frag := base
		for suffix := 1; ; suffix++ {
			if _, exists := assigned[frag]; !exists {
				break
			}
			frag = fmt.Sprintf("%s-%d", base, suffix)
		}
		assigned[frag] = struct{}{}
		ids[ref] = spdx23IDPrefix + frag
	}
	return ids
}

func sanitizeSPDX23Fragment(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if isSPDX23IDChar(c) {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "component"
	}
	return b.String()
}

func isSPDX23IDChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.'
}

func buildSPDX23Package(comp cdx.Component, spdxID string) SPDX23Package {
	pkg := SPDX23Package{
		SPDXID:                spdxID,
		Name:                  comp.Name,
		VersionInfo:           comp.Version,
		DownloadLocation:      spdx23NoAssertion,
		FilesAnalyzed:         false,
		PrimaryPackagePurpose: spdx23PackagePurpose(comp.Type),
		Homepage:              spdx23Homepage(comp.ExternalReferences),
		Checksums:             spdx23Checksums(comp.Hashes),
		LicenseConcluded:      spdx23NoAssertion,
		LicenseDeclared:       spdx23DeclaredLicense(comp.Licenses),
		CopyrightText:         spdx23NoAssertion,
		Comment:               spdx23PropertiesComment(comp.Properties),
	}
	if comp.Supplier != nil && strings.TrimSpace(comp.Supplier.Name) != "" {
		pkg.Supplier = "Organization: " + strings.TrimSpace(comp.Supplier.Name)
	}
	if comp.PackageURL != "" {
		pkg.ExternalRefs = []SPDX23ExternalRef{{
			ReferenceCategory: "PACKAGE-MANAGER",
			ReferenceType:     "purl",
			ReferenceLocator:  comp.PackageURL,
		}}
	}
	return pkg
}

func spdx23PackagePurpose(kind cdx.ComponentType) string {
	switch kind {
	case cdx.ComponentTypeFile:
		return "FILE"
	case cdx.ComponentTypeApplication:
		return "APPLICATION"
	case cdx.ComponentTypeLibrary:
		return "LIBRARY"
	default:
		return "OTHER"
	}
}

func spdx23Homepage(refs *[]cdx.ExternalReference) string {
	if refs == nil {
		return ""
	}
	for _, r := range *refs {
		if r.Type == cdx.ERTypeWebsite && strings.TrimSpace(r.URL) != "" {
			return strings.TrimSpace(r.URL)
		}
	}
	return ""
}

func spdx23Checksums(hashes *[]cdx.Hash) []SPDX23Checksum {
	if hashes == nil || len(*hashes) == 0 {
		return nil
	}
	out := make([]SPDX23Checksum, 0, len(*hashes))
	for _, h := range *hashes {
		alg := spdx23ChecksumAlgorithm(string(h.Algorithm))
		out = append(out, SPDX23Checksum{
			Algorithm:     alg,
			ChecksumValue: strings.ToLower(h.Value),
		})
	}
	return out
}

func spdx23ChecksumAlgorithm(raw string) string {
	switch raw {
	case string(cdx.HashAlgoSHA1):
		return "SHA1"
	case string(cdx.HashAlgoSHA256):
		return "SHA256"
	case string(cdx.HashAlgoSHA384):
		return "SHA384"
	case string(cdx.HashAlgoSHA512):
		return "SHA512"
	default:
		return raw
	}
}

func spdx23DeclaredLicense(licenses *cdx.Licenses) string {
	if licenses == nil || len(*licenses) == 0 {
		return spdx23NoAssertion
	}
	exprs := make([]string, 0, len(*licenses))
	for _, choice := range *licenses {
		switch {
		case strings.TrimSpace(choice.Expression) != "":
			exprs = append(exprs, strings.TrimSpace(choice.Expression))
		case choice.License != nil && strings.TrimSpace(choice.License.ID) != "":
			exprs = append(exprs, strings.TrimSpace(choice.License.ID))
		default:
			// Preserve completeness: do not silently drop non-SPDX named licenses.
			return spdx23NoAssertion
		}
	}
	if len(exprs) == 1 {
		return exprs[0]
	}
	for _, expr := range exprs {
		if expr == spdx23NoAssertion || expr == spdx23None {
			return spdx23NoAssertion
		}
	}
	for i, expr := range exprs {
		if strings.ContainsAny(expr, " \t") && !hasSingleOuterParens(expr) {
			exprs[i] = "(" + expr + ")"
		}
	}
	return strings.Join(exprs, " AND ")
}

func hasSingleOuterParens(expr string) bool {
	const minWrappedExprLen = 2
	if len(expr) < minWrappedExprLen || expr[0] != '(' || expr[len(expr)-1] != ')' {
		return false
	}
	depth := 0
	for i := 0; i < len(expr); i++ {
		switch expr[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return false
			}
			if depth == 0 && i < len(expr)-1 {
				return false
			}
		}
	}
	return depth == 0
}

func spdx23PropertiesComment(props *[]cdx.Property) string {
	if props == nil || len(*props) == 0 {
		return ""
	}
	sorted := slices.Clone(*props)
	slices.SortFunc(sorted, func(a, b cdx.Property) int {
		if c := cmp.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return cmp.Compare(a.Value, b.Value)
	})
	parts := make([]string, 0, len(sorted))
	for _, p := range sorted {
		parts = append(parts, p.Name+"="+p.Value)
	}
	return strings.Join(parts, "; ")
}

func appendSPDX23Edges(
	out []SPDX23Relationship,
	spdxIDs map[string]string,
	edges map[string][]string,
	relType string,
) []SPDX23Relationship {
	for _, fromRef := range sortedMapKeys(edges) {
		targets := edges[fromRef]
		if len(targets) == 0 {
			continue
		}
		sortedTargets := slices.Clone(targets)
		slices.Sort(sortedTargets)
		for _, toRef := range sortedTargets {
			out = append(out, SPDX23Relationship{
				SPDXElementID:      spdxIDs[fromRef],
				RelatedSPDXElement: spdxIDs[toRef],
				RelationshipType:   relType,
			})
		}
	}
	return out
}
