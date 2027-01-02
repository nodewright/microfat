package sbom

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

const (
	spdxTypeAgent         = "Agent"
	spdxTypeOrganization  = "Organization"
	spdxTypePerson        = "Person"
	spdxTypeSoftwareAgent = "SoftwareAgent"
	spdxAgentUnspecified  = "unspecified"
)

// Catalog reconstructs the conversion's canonical component inventory from
// native SPDX package/hash fields and preserved CycloneDX metadata. It is used
// for independent archive verification, without requiring a companion SBOM.
func (g *SPDXGraph) Catalog() (*Catalog, error) {
	catalog := &Catalog{BOM: cdx.NewBOM(), Components: map[string]cdx.Component{},
		Contains: map[string][]string{}, Depends: map[string][]string{}}
	ids := map[string]string{}
	for ref, node := range g.Components {
		component, err := componentFromSPDX(ref, node)
		if err != nil {
			return nil, err
		}
		catalog.Components[ref] = component
		ids[text(node["spdxId"])] = ref
		if component.Type == cdx.ComponentTypeApplication {
			catalog.Depends[ref] = []string{}
		}
	}
	catalog.Root = ids[text(array(g.Document["rootElement"])[0])]
	if catalog.Root == "" {
		return nil, fmt.Errorf("SPDX archive root is not a component")
	}
	if err := g.catalogEdges(catalog.Contains, ids, "contains"); err != nil {
		return nil, err
	}
	if err := g.catalogEdges(catalog.Depends, ids, "dependsOn"); err != nil {
		return nil, err
	}
	metadata, err := g.catalogMetadata()
	if err != nil {
		return nil, err
	}
	root := catalog.Components[catalog.Root]
	metadata.Component = &root
	catalog.BOM.SerialNumber = text(g.Document["spdxId"])
	catalog.BOM.Metadata = metadata
	return catalog, nil
}

func componentFromSPDX(ref string, node Object) (cdx.Component, error) {
	ext, err := SPDXProperties(node)
	if err != nil {
		return cdx.Component{}, err
	}
	props := propertiesFromExtension(ext, "properties.")
	component := cdx.Component{BOMRef: ref, Name: text(node["name"]), Version: text(node["software_packageVersion"]),
		PackageURL: text(node["software_packageUrl"]), Description: text(node["description"]), Properties: &props,
		Type: cdx.ComponentType(ext["properties.microfat:component_type"])}
	if component.Type == cdx.ComponentTypeFile {
		component.Version = ext["properties.microfat:release_version"]
	}
	expected := spdxPackage
	if component.Type == cdx.ComponentTypeFile {
		expected = spdxFile
	}
	if text(node["type"]) != expected {
		return cdx.Component{}, fmt.Errorf("SPDX type contradicts preserved component metadata")
	}
	if encoded := ext["supplier"]; encoded != "" {
		var supplier cdx.OrganizationalEntity
		if err := json.Unmarshal([]byte(encoded), &supplier); err != nil {
			return cdx.Component{}, err
		}
		component.Supplier = &supplier
	}
	if encoded := ext["manufacturer"]; encoded != "" {
		var manufacturer cdx.OrganizationalEntity
		if err := json.Unmarshal([]byte(encoded), &manufacturer); err != nil {
			return cdx.Component{}, err
		}
		component.Manufacturer = &manufacturer
	}
	if encoded := ext["authors"]; encoded != "" {
		var authors []cdx.OrganizationalContact
		if err := json.Unmarshal([]byte(encoded), &authors); err != nil {
			return cdx.Component{}, err
		}
		component.Authors = &authors
	}
	if author := ext["author"]; author != "" {
		component.Author = author
	}
	if publisher := ext["publisher"]; publisher != "" {
		component.Publisher = publisher
	}
	if encoded := ext["licenses"]; encoded != "" {
		var licenses cdx.Licenses
		if err := json.Unmarshal([]byte(encoded), &licenses); err != nil {
			return cdx.Component{}, err
		}
		component.Licenses = &licenses
	}
	if encoded := ext["externalReferences"]; encoded != "" {
		var references []cdx.ExternalReference
		if err := json.Unmarshal([]byte(encoded), &references); err != nil {
			return cdx.Component{}, err
		}
		component.ExternalReferences = &references
		if err := checkNativeReferences(node, references); err != nil {
			return cdx.Component{}, err
		}
	}
	if raw := array(node["verifiedUsing"]); len(raw) != 0 {
		hashes := make([]cdx.Hash, 0, len(raw))
		for _, entry := range raw {
			hash := object(entry)
			if text(hash["algorithm"]) != "sha256" {
				return cdx.Component{}, fmt.Errorf("release SPDX requires SHA-256 checksums")
			}
			hashes = append(hashes, cdx.Hash{Algorithm: cdx.HashAlgoSHA256, Value: text(hash["hashValue"])})
		}
		component.Hashes = &hashes
	}
	return component, nil
}

func checkNativeReferences(node Object, references []cdx.ExternalReference) error {
	for _, ref := range references {
		var wantType string
		switch ref.Type {
		case cdx.ERTypeVCS:
			wantType = "vcs"
		case cdx.ERTypeWebsite:
			wantType = "altWebPage"
		default:
			continue
		}
		found := false
		for _, raw := range array(node["externalRef"]) {
			entry := object(raw)
			if text(entry["externalRefType"]) != wantType {
				continue
			}
			for _, locator := range array(entry["locator"]) {
				if text(locator) == ref.URL {
					found = true
				}
			}
		}
		if !found {
			return fmt.Errorf("native SPDX source reference disagrees with preserved metadata")
		}
	}
	return nil
}

func (g *SPDXGraph) catalogEdges(target map[string][]string, ids map[string]string, kind string) error {
	for from, refs := range g.Edges[kind] {
		parent := ids[from]
		if parent == "" {
			return fmt.Errorf("SPDX %s source is not a component", kind)
		}
		for _, id := range refs {
			child := ids[id]
			if child == "" {
				return fmt.Errorf("SPDX %s target is not a component", kind)
			}
			target[parent] = append(target[parent], child)
		}
	}
	return nil
}

func (g *SPDXGraph) catalogMetadata() (*cdx.Metadata, error) {
	ext, err := SPDXProperties(g.Document)
	if err != nil {
		return nil, err
	}
	var tools cdx.ToolsChoice
	if err := json.Unmarshal([]byte(ext["metadataTools"]), &tools); err != nil {
		return nil, fmt.Errorf("SPDX generator metadata: %w", err)
	}
	props := propertiesFromExtension(ext, "metadataProperties.")
	meta := &cdx.Metadata{Timestamp: text(g.Creation["created"]), Tools: &tools, Properties: &props}
	if encoded := ext["metadataSupplier"]; encoded != "" {
		var supplier cdx.OrganizationalEntity
		if err := json.Unmarshal([]byte(encoded), &supplier); err != nil {
			return nil, fmt.Errorf("SPDX supplier metadata: %w", err)
		}
		meta.Supplier = &supplier
	}
	if encoded := ext["metadataAuthors"]; encoded != "" {
		var authors []cdx.OrganizationalContact
		if err := json.Unmarshal([]byte(encoded), &authors); err != nil {
			return nil, fmt.Errorf("SPDX author metadata: %w", err)
		}
		meta.Authors = &authors
	}
	return meta, nil
}

func propertiesFromExtension(ext map[string]string, prefix string) []cdx.Property {
	props := []cdx.Property{}
	for _, key := range sortedMapKeys(ext) {
		if name, ok := strings.CutPrefix(key, prefix); ok {
			props = append(props, cdx.Property{Name: name, Value: ext[key]})
		}
	}
	return props
}

// ValidateAttribution checks that declared license and creator relationships
// agree with the metadata retained during conversion.
func (g *SPDXGraph) ValidateAttribution(c *Catalog) error {
	for kind := range g.Edges {
		if kind != "contains" && kind != "dependsOn" && kind != "hasDeclaredLicense" {
			return fmt.Errorf("unexpected SPDX relationship kind %s", kind)
		}
	}
	if err := g.checkAttributionNodes(); err != nil {
		return err
	}
	for ref, component := range c.Components {
		node := g.Components[ref]
		ids := g.Edges["hasDeclaredLicense"][text(node["spdxId"])]
		if err := g.checkLicenses(component.Licenses, ids); err != nil {
			return fmt.Errorf("component %s: %w", ref, err)
		}
	}
	return g.checkTools(c.BOM.Metadata.Tools)
}

func (g *SPDXGraph) checkAgentReference(id, role, localPrefix string, attributed map[string]bool) error {
	if id == "" {
		return fmt.Errorf("SPDX %s reference must be a non-empty string IRI", role)
	}
	if node, ok := g.Nodes[id]; ok {
		kind := text(node["type"])
		if !isSPDXAgentType(kind) {
			return fmt.Errorf("SPDX %s reference %s has non-agent type %s", role, id, kind)
		}
	} else if localPrefix != "" && strings.HasPrefix(id, localPrefix) {
		return fmt.Errorf("SPDX %s references missing local node %s", role, id)
	}
	attributed[id] = true
	return nil
}

func (g *SPDXGraph) markCustomLicenseTargets(compNode, licNode Object, used map[string]bool) error {
	if text(licNode[spdxKeyType]) != spdxTypeLicenseExpression {
		return nil
	}
	rawCustom, hasCustom := licNode["simplelicensing_customIdToUri"]
	if !hasCustom {
		return nil
	}
	entries, ok := rawCustom.([]any)
	if !ok || len(entries) != 1 {
		return fmt.Errorf("SPDX custom license mapping must contain exactly one entry")
	}
	entry := object(entries[0])
	if entry == nil {
		return fmt.Errorf("SPDX custom license mapping entry must be an object")
	}
	expr := text(licNode["simplelicensing_licenseExpression"])
	key := text(entry["key"])
	if key == "" || key != expr {
		return fmt.Errorf("SPDX custom license mapping key %q does not match expression %q", key, expr)
	}
	targetID := text(entry["value"])
	target := g.Nodes[targetID]
	if targetID == "" || text(target[spdxKeyType]) != spdxTypeSimpleLicensingText {
		return fmt.Errorf("SPDX custom license target %s is missing or has the wrong type", targetID)
	}
	customTexts, err := componentCustomLicenseTexts(compNode)
	if err != nil {
		return err
	}
	licText := text(target["simplelicensing_licenseText"])
	if licText == "" || !slices.Contains(customTexts, licText) {
		return fmt.Errorf("SPDX custom license target %s does not match preserved CycloneDX license text", targetID)
	}
	used[targetID] = true
	return nil
}

func componentCustomLicenseTexts(compNode Object) ([]string, error) {
	ext, err := SPDXProperties(compNode)
	if err != nil {
		return nil, err
	}
	encoded := ext["licenses"]
	if encoded == "" {
		return nil, nil
	}
	var licenses cdx.Licenses
	if err := json.Unmarshal([]byte(encoded), &licenses); err != nil {
		return nil, err
	}
	var texts []string
	for _, choice := range licenses {
		if choice.Expression != "" || choice.License == nil || choice.License.ID != "" {
			continue
		}
		if choice.License.Text != nil && choice.License.Text.Content != "" {
			texts = append(texts, choice.License.Text.Content)
		}
	}
	return texts, nil
}

func (g *SPDXGraph) checkComponentAgents(localPrefix string, attributed map[string]bool) error {
	for ref, comp := range g.Components {
		rawSupplied, hasSupplied := comp["suppliedBy"]
		rawOriginated, hasOriginated := comp["originatedBy"]
		if !hasSupplied && !hasOriginated {
			continue
		}
		cdxComp, err := componentFromSPDX(ref, comp)
		if err != nil {
			return err
		}
		if hasSupplied {
			suppliedID := text(rawSupplied)
			if err := g.checkAgentReference(suppliedID, "suppliedBy", localPrefix, attributed); err != nil {
				return err
			}
			if err := g.matchComponentSupplierAgent(suppliedID, cdxComp.Supplier); err != nil {
				return fmt.Errorf("component %s: %w", ref, err)
			}
		}
		if hasOriginated {
			originatedIDs, ok := rawOriginated.([]any)
			if !ok {
				return fmt.Errorf("component %s: SPDX originatedBy must be an array of string IRIs", ref)
			}
			for _, rawID := range originatedIDs {
				id := text(rawID)
				if err := g.checkAgentReference(id, "originatedBy", localPrefix, attributed); err != nil {
					return err
				}
				if err := g.matchComponentOriginatorAgent(id, cdxComp); err != nil {
					return fmt.Errorf("component %s: %w", ref, err)
				}
			}
		}
	}
	return nil
}

func (g *SPDXGraph) matchComponentSupplierAgent(id string, supplier *cdx.OrganizationalEntity) error {
	if supplier == nil {
		return fmt.Errorf("SPDX suppliedBy %s has no preserved CycloneDX supplier", id)
	}
	if !matchEntityAgent(g.Nodes[id], id, supplier) {
		return fmt.Errorf("SPDX suppliedBy %s does not match preserved CycloneDX supplier", id)
	}
	return nil
}

func (g *SPDXGraph) matchComponentOriginatorAgent(id string, comp cdx.Component) error {
	node := g.Nodes[id]
	if comp.Manufacturer != nil && matchEntityAgent(node, id, comp.Manufacturer) {
		return nil
	}
	if pub := strings.TrimSpace(comp.Publisher); pub != "" && node != nil &&
		text(node[spdxKeyType]) == spdxTypeOrganization && strings.TrimSpace(text(node[spdxKeyName])) == pub {
		return nil
	}
	if comp.Authors != nil {
		for _, author := range *comp.Authors {
			if matchContactAgent(node, author) {
				return nil
			}
		}
	}
	if author := strings.TrimSpace(comp.Author); author != "" && node != nil &&
		text(node[spdxKeyType]) == spdxTypePerson && strings.TrimSpace(text(node[spdxKeyName])) == author {
		return nil
	}
	return fmt.Errorf("SPDX originatedBy %s does not match preserved CycloneDX author or manufacturer metadata", id)
}

func matchEntityAgent(node Object, id string, entity *cdx.OrganizationalEntity) bool {
	if entity == nil {
		return false
	}
	if node == nil {
		if entity.URL == nil {
			return false
		}
		for _, rawURL := range *entity.URL {
			if trimmed := strings.TrimSpace(rawURL); trimmed != "" && trimmed == id {
				return true
			}
		}
		return false
	}
	kind := text(node[spdxKeyType])
	name := strings.TrimSpace(text(node[spdxKeyName]))
	wantName := strings.TrimSpace(entity.Name)
	if wantName != "" {
		return kind == spdxTypeOrganization && name == wantName
	}
	return kind == spdxTypeAgent && name == spdxAgentUnspecified
}

func matchContactAgent(node Object, contact cdx.OrganizationalContact) bool {
	if node == nil {
		return false
	}
	kind := text(node[spdxKeyType])
	name := strings.TrimSpace(text(node[spdxKeyName]))
	if wantName := strings.TrimSpace(contact.Name); wantName != "" {
		return kind == spdxTypePerson && name == wantName
	}
	if email := strings.TrimSpace(contact.Email); email != "" {
		return kind == spdxTypePerson && name == email
	}
	return kind == spdxTypeAgent && name == spdxAgentUnspecified
}

func (g *SPDXGraph) checkCreationAgents(localPrefix string, attributed map[string]bool) error {
	rawCreatedBy := array(g.Creation["createdBy"])
	if len(rawCreatedBy) == 0 {
		return fmt.Errorf("SPDX CreationInfo.createdBy must contain at least one creator agent")
	}
	meta, err := g.documentAttributionMetadata()
	if err != nil {
		return err
	}
	for _, rawID := range rawCreatedBy {
		id := text(rawID)
		if err := g.checkAgentReference(id, "createdBy", localPrefix, attributed); err != nil {
			return err
		}
		if err := g.matchCreationAgent(id, meta); err != nil {
			return err
		}
	}
	return nil
}

func (g *SPDXGraph) documentAttributionMetadata() (*cdx.Metadata, error) {
	ext, err := SPDXProperties(g.Document)
	if err != nil {
		return nil, err
	}
	meta := &cdx.Metadata{}
	if encoded := ext["metadataTools"]; encoded != "" {
		var tools cdx.ToolsChoice
		if err := json.Unmarshal([]byte(encoded), &tools); err != nil {
			return nil, fmt.Errorf("SPDX generator metadata: %w", err)
		}
		meta.Tools = &tools
	}
	if encoded := ext["metadataSupplier"]; encoded != "" {
		var supplier cdx.OrganizationalEntity
		if err := json.Unmarshal([]byte(encoded), &supplier); err != nil {
			return nil, fmt.Errorf("SPDX supplier metadata: %w", err)
		}
		meta.Supplier = &supplier
	}
	if encoded := ext["metadataAuthors"]; encoded != "" {
		var authors []cdx.OrganizationalContact
		if err := json.Unmarshal([]byte(encoded), &authors); err != nil {
			return nil, fmt.Errorf("SPDX author metadata: %w", err)
		}
		meta.Authors = &authors
	}
	return meta, nil
}

func (g *SPDXGraph) matchCreationAgent(id string, meta *cdx.Metadata) error {
	node := g.Nodes[id]
	if node == nil {
		if meta.Supplier != nil && matchEntityAgent(nil, id, meta.Supplier) {
			return nil
		}
		if matchToolExternalAgent(id, meta.Tools) {
			return nil
		}
		return fmt.Errorf("SPDX createdBy %s does not match preserved CycloneDX supplier or tool metadata", id)
	}
	switch text(node[spdxKeyType]) {
	case spdxTypeOrganization:
		if meta.Supplier != nil && matchEntityAgent(node, id, meta.Supplier) {
			return nil
		}
		return fmt.Errorf("SPDX createdBy %s does not match preserved CycloneDX supplier", id)
	case spdxTypePerson:
		if meta.Authors != nil {
			for _, author := range *meta.Authors {
				if matchContactAgent(node, author) {
					return nil
				}
			}
		}
		return fmt.Errorf("SPDX createdBy %s does not match preserved CycloneDX authors", id)
	case spdxTypeSoftwareAgent:
		if matchToolSoftwareAgent(node, meta.Tools) {
			return nil
		}
		return fmt.Errorf("SPDX createdBy %s does not match preserved CycloneDX tool metadata", id)
	default:
		if strings.TrimSpace(text(node[spdxKeyName])) == spdxAgentUnspecified &&
			!hasNamedSupplier(meta.Supplier) && !hasNamedAuthors(meta.Authors) {
			return nil
		}
		return fmt.Errorf("SPDX createdBy %s contradicts preserved CycloneDX creator metadata", id)
	}
}

func hasNamedSupplier(supplier *cdx.OrganizationalEntity) bool {
	if supplier == nil {
		return false
	}
	if strings.TrimSpace(supplier.Name) != "" {
		return true
	}
	if supplier.URL != nil {
		for _, rawURL := range *supplier.URL {
			if strings.TrimSpace(rawURL) != "" {
				return true
			}
		}
	}
	return false
}

func hasNamedAuthors(authors *[]cdx.OrganizationalContact) bool {
	if authors == nil {
		return false
	}
	for _, author := range *authors {
		if strings.TrimSpace(author.Name) != "" || strings.TrimSpace(author.Email) != "" {
			return true
		}
	}
	return false
}

func matchToolExternalAgent(id string, tools *cdx.ToolsChoice) bool {
	if tools == nil || tools.Components == nil {
		return false
	}
	for _, tool := range *tools.Components {
		if tool.ExternalReferences == nil {
			continue
		}
		for _, ref := range *tool.ExternalReferences {
			if ref.Type != cdx.ERTypeVCS || ref.URL == "" {
				continue
			}
			if ref.URL == id {
				return true
			}
			if repoURL, _, hasTree := strings.Cut(ref.URL, "/tree/"); hasTree && repoURL == id {
				return true
			}
		}
	}
	return false
}

func matchToolSoftwareAgent(node Object, tools *cdx.ToolsChoice) bool {
	if tools == nil || tools.Components == nil {
		return false
	}
	agentName := strings.TrimSpace(text(node[spdxKeyName]))
	if agentName == "" {
		return false
	}
	for _, tool := range *tools.Components {
		if tool.Name == agentName || slices.Contains(strings.Fields(tool.Name), agentName) {
			return true
		}
	}
	return false
}

// Every tool and license must be attributed, and licenses must describe actual
// inventoried components. Schema-valid extra nodes are not release inventory.
func (g *SPDXGraph) checkAttributionNodes() error {
	used := map[string]bool{}
	for _, id := range array(g.Creation["createdUsing"]) {
		used[text(id)] = true
	}
	docBase, _, _ := strings.Cut(text(g.Document["spdxId"]), "#")
	localPrefix := ""
	if docBase != "" {
		localPrefix = docBase + "#"
	}
	attributed := map[string]bool{}
	if err := g.checkCreationAgents(localPrefix, attributed); err != nil {
		return err
	}
	if err := g.checkComponentAgents(localPrefix, attributed); err != nil {
		return err
	}
	for from, ids := range g.Edges["hasDeclaredLicense"] {
		kind := text(g.Nodes[from]["type"])
		if kind != spdxFile && kind != spdxPackage {
			return fmt.Errorf("SPDX declared license source is not a component")
		}
		for _, id := range ids {
			used[id] = true
			if err := g.markCustomLicenseTargets(g.Nodes[from], g.Nodes[id], used); err != nil {
				return err
			}
		}
	}
	for id, node := range g.Nodes {
		switch text(node["type"]) {
		case "CreationInfo", "SpdxDocument", "Relationship", spdxFile, spdxPackage:
		case "Agent", "Organization", "Person", "SoftwareAgent":
			if !attributed[id] {
				return fmt.Errorf("unattributed SPDX creator agent %s", id)
			}
		case spdxTypeTool, spdxTypeLicenseExpression, spdxTypeSimpleLicensingText:
			if !used[id] {
				return fmt.Errorf("unattributed SPDX tool or license %s", id)
			}
		default:
			return fmt.Errorf("unexpected SPDX release node type %s", text(node["type"]))
		}
	}
	return nil
}

func (g *SPDXGraph) resolveCustomLicenseText(node Object) (string, bool) {
	entries := array(node["simplelicensing_customIdToUri"])
	if len(entries) != 1 {
		return "", false
	}
	entry := object(entries[0])
	key := text(entry["key"])
	if key == "" || key != text(node["simplelicensing_licenseExpression"]) {
		return "", false
	}
	targetID := text(entry["value"])
	target := g.Nodes[targetID]
	if targetID == "" || text(target[spdxKeyType]) != spdxTypeSimpleLicensingText {
		return "", false
	}
	return text(target["simplelicensing_licenseText"]), true
}

func (g *SPDXGraph) checkLicenses(licenses *cdx.Licenses, ids []string) error {
	if licenses == nil {
		if len(ids) != 0 {
			return fmt.Errorf("unexpected declared license")
		}
		return nil
	}
	if len(*licenses) != len(ids) {
		return fmt.Errorf("declared license relationship count differs")
	}
	expected, actual := []string{}, []string{}
	for _, choice := range *licenses {
		expression := choice.Expression
		if choice.License != nil {
			expression = choice.License.ID
		}
		if expression != "" {
			expected = append(expected, "expression:"+expression)
			continue
		}
		if choice.License == nil || choice.License.Text == nil {
			return fmt.Errorf("declared license has no expression or text")
		}
		expected = append(expected, "text:"+choice.License.Text.Content)
	}
	for _, id := range ids {
		node := g.Nodes[id]
		switch text(node["type"]) {
		case spdxTypeLicenseExpression:
			if licText, ok := g.resolveCustomLicenseText(node); ok {
				actual = append(actual, "text:"+licText)
			} else {
				actual = append(actual, "expression:"+text(node["simplelicensing_licenseExpression"]))
			}
		case spdxTypeSimpleLicensingText:
			actual = append(actual, "text:"+text(node["simplelicensing_licenseText"]))
		default:
			return fmt.Errorf("declared license target has the wrong type")
		}
	}
	slices.Sort(expected)
	slices.Sort(actual)
	if !slices.Equal(expected, actual) {
		return fmt.Errorf("declared license expression or text differs")
	}
	return nil
}

func (g *SPDXGraph) checkTools(tools *cdx.ToolsChoice) error {
	if tools == nil || tools.Components == nil {
		return fmt.Errorf("SPDX creator tools are missing")
	}
	actual := map[string]bool{}
	for _, id := range array(g.Creation["createdUsing"]) {
		name := text(g.Nodes[text(id)]["name"])
		if actual[name] {
			return fmt.Errorf("duplicate SPDX creator tool")
		}
		actual[name] = true
	}
	if len(actual) != len(*tools.Components) {
		return fmt.Errorf("SPDX creator tool count differs")
	}
	for _, tool := range *tools.Components {
		if !actual[tool.Name+" "+tool.Version] {
			return fmt.Errorf("SPDX creator tool differs")
		}
	}
	return nil
}
