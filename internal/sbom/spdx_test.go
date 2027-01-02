package sbom

import (
	"encoding/json"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const absentSPDXID = "urn:absent"

func nodeOfType(t *testing.T, value Object, kind string) Object {
	t.Helper()
	for _, raw := range array(value["@graph"]) {
		node := object(raw)
		if text(node["type"]) == kind {
			return node
		}
	}
	t.Fatalf("missing node type %s", kind)
	return nil
}

func removeNode(value Object, target Object) {
	id := text(target["spdxId"])
	graph := []any{}
	for _, raw := range array(value["@graph"]) {
		n := object(raw)
		if text(n["spdxId"]) != id {
			graph = append(graph, n)
		}
	}
	value["@graph"] = graph
}

func TestSPDXConversionPreservesInventory(t *testing.T) {
	t.Parallel()
	catalog, err := ReadCycloneDX(fixture(t, "archive.cdx.json"))
	require.NoError(t, err)
	data, err := CompleteSPDX(catalog, fixture(t, "converted.spdx.json"))
	require.NoError(t, err)
	graph, err := ReadSPDX(data)
	require.NoError(t, err)
	recovered, err := graph.Catalog()
	require.NoError(t, err)
	require.NoError(t, graph.ValidateAttribution(recovered))
	assert.Equal(t, catalog.Root, recovered.Root)
	assert.Equal(t, catalog.Depends, recovered.Depends)
	assert.Len(t, graph.Edges["contains"], 2)
	assert.Len(t, graph.Edges["hasDeclaredLicense"], 8)
	for ref, original := range catalog.Components {
		original.Components = nil
		actual := recovered.Components[ref]
		// Property order is immaterial; all values must remain present.
		wantProps, err := Properties(original)
		require.NoError(t, err)
		gotProps, err := Properties(actual)
		require.NoError(t, err)
		assert.Equal(t, wantProps, gotProps)
		original.Properties = nil
		actual.Properties = nil
		assert.Equal(t, original, actual)
	}
}

func TestSPDXRejectsReferenceFailures(t *testing.T) {
	t.Parallel()
	for name, mutate := range map[string]func(*testing.T, Object){
		"missing_component": func(t *testing.T, v Object) { removeNode(v, nodeOfType(t, v, "software_Package")) },
		"duplicate_identifier": func(t *testing.T, v Object) {
			v["@graph"] = append(array(v["@graph"]), nodeOfType(t, v, "software_Package"))
		},
		"invalid_creation_reference":  func(t *testing.T, v Object) { nodeOfType(t, v, "software_Package")["creationInfo"] = absentSPDXID },
		"missing_relationship_target": func(t *testing.T, v Object) { nodeOfType(t, v, "Relationship")["to"] = []string{absentSPDXID} },
		"self_relationship":           func(t *testing.T, v Object) { n := nodeOfType(t, v, "Relationship"); n["to"] = []any{n["from"]} },
		"duplicate_target": func(t *testing.T, v Object) {
			n := nodeOfType(t, v, "Relationship")
			a := array(n["to"])
			n["to"] = append(a, a[0])
		},
		"missing_source": func(t *testing.T, v Object) { nodeOfType(t, v, "Relationship")["from"] = absentSPDXID },
		"missing_document_element": func(t *testing.T, v Object) {
			n := nodeOfType(t, v, "SpdxDocument")
			n["element"] = array(n["element"])[1:]
		},
		"duplicate_document_element": func(t *testing.T, v Object) {
			n := nodeOfType(t, v, "SpdxDocument")
			a := array(n["element"])
			n["element"] = append(a, a[0])
		},
		"missing_root": func(t *testing.T, v Object) { nodeOfType(t, v, "SpdxDocument")["rootElement"] = []string{absentSPDXID} },
		"missing_tool": func(t *testing.T, v Object) {
			nodeOfType(t, v, "CreationInfo")["createdUsing"] = []string{absentSPDXID}
		},
		"unreferenced_tool_absent_from_elements": func(t *testing.T, v Object) {
			creationID := nodeOfType(t, v, "CreationInfo")["@id"]
			v["@graph"] = append(array(v["@graph"]), Object{
				spdxKeyType: spdxTypeTool, spdxKeySPDXID: "urn:unreferenced:tool",
				spdxKeyCreationInfo: creationID, spdxKeyName: "stray",
			})
		},
		"unreferenced_agent_absent_from_elements": func(t *testing.T, v Object) {
			creationID := nodeOfType(t, v, "CreationInfo")["@id"]
			v["@graph"] = append(array(v["@graph"]), Object{
				spdxKeyType: "SoftwareAgent", spdxKeySPDXID: "urn:unreferenced:agent",
				spdxKeyCreationInfo: creationID, spdxKeyName: "stray",
			})
		},
		"bad_context":   func(t *testing.T, v Object) { v["@context"] = "https://untrusted.invalid/context" },
		"wrong_version": func(t *testing.T, v Object) { nodeOfType(t, v, "CreationInfo")["specVersion"] = "2.3" },
		"duplicate_extension_key": func(t *testing.T, v Object) {
			n := nodeOfType(t, v, "software_Package")
			ext := object(array(n["extension"])[0])
			a := array(ext["extension_cdxProperty"])
			ext["extension_cdxProperty"] = append(a, a[0])
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := jsonObject(t, fixture(t, "archive.spdx.json"))
			mutate(t, v)
			_, err := ReadSPDX(jsonBytes(t, v))
			require.Error(t, err)
		})
	}
}

func TestConversionRejectsSemanticLoss(t *testing.T) {
	t.Parallel()
	for name, mutate := range map[string]func(*testing.T, Object){
		"name":        func(t *testing.T, v Object) { nodeOfType(t, v, "software_Package")["name"] = "changed" },
		"package_url": func(t *testing.T, v Object) { delete(nodeOfType(t, v, "software_Package"), "software_packageUrl") },
		"version": func(t *testing.T, v Object) {
			nodeOfType(t, v, "software_Package")["software_packageVersion"] = "wrong"
		},
		"hash": func(t *testing.T, v Object) {
			n := nodeOfType(t, v, "software_File")
			object(array(n["verifiedUsing"])[0])["hashValue"] = string(make([]byte, 64))
		},
		"description": func(t *testing.T, v Object) { nodeOfType(t, v, "software_Package")["description"] = "invented" },
		"timestamp":   func(t *testing.T, v Object) { nodeOfType(t, v, "CreationInfo")["created"] = "2026-01-01T00:00:00Z" },
		"properties": func(t *testing.T, v Object) {
			n := nodeOfType(t, v, "software_Package")
			ext := object(array(n["extension"])[0])
			for _, raw := range array(ext["extension_cdxProperty"]) {
				p := object(raw)
				if text(p["extension_cdxPropName"]) == "properties.microfat:target_arch" {
					p["extension_cdxPropValue"] = "wrong"
				}
			}
		},
		"license": func(t *testing.T, v Object) {
			n := nodeOfType(t, v, "software_Package")
			ext := object(array(n["extension"])[0])
			for _, raw := range array(ext["extension_cdxProperty"]) {
				p := object(raw)
				if text(p["extension_cdxPropName"]) == "licenses" {
					p["extension_cdxPropValue"] = "[]"
				}
			}
		},
		"dependency_set": func(t *testing.T, v Object) {
			n := nodeOfType(t, v, "Relationship")
			a := array(n["to"])
			n["to"] = a[1:]
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, err := ReadCycloneDX(fixture(t, "archive.cdx.json"))
			require.NoError(t, err)
			v := jsonObject(t, fixture(t, "converted.spdx.json"))
			mutate(t, v)
			_, err = CompleteSPDX(c, jsonBytes(t, v))
			require.Error(t, err)
		})
	}
}

func TestCompleteSPDXSupportsCdxgen1311Output(t *testing.T) {
	t.Parallel()
	catalog, err := ReadCycloneDX(fixture(t, "archive.cdx.json"))
	require.NoError(t, err)

	v := jsonObject(t, fixture(t, "converted.spdx.json"))
	doc := nodeOfType(t, v, "SpdxDocument")
	creation := nodeOfType(t, v, "CreationInfo")
	docID := text(doc["spdxId"])
	baseURI := docID[:len(docID)-len("#SPDXRef-DOCUMENT")]
	creationID := text(creation["@id"])

	toolID := baseURI + "#Tool-cdxgen"
	softwareAgentID := baseURI + "#SoftwareAgent-cdxgen"
	personID := baseURI + "#Person-nodewright"
	orgID := baseURI + "#Organization-nodewright"
	licExprID := baseURI + "#LicenseExpression-Apache-2.0"

	// cdxgen v13.11.0 emits #Tool-cdxgen and #SoftwareAgent-cdxgen outside SpdxDocument.element,
	// omits "extension" from profileConformance while including "simpleLicensing", and writes
	// native hasDeclaredLicense relationships plus suppliedBy/originatedBy agent references.
	graphNodes := array(v["@graph"])
	graphNodes = append(graphNodes,
		Object{
			spdxKeyType: spdxTypeTool, spdxKeySPDXID: toolID, spdxKeyCreationInfo: creationID,
			spdxKeyName: "cdxgen", "comment": "Version 13.11.0",
		},
		Object{spdxKeyType: "SoftwareAgent", spdxKeySPDXID: softwareAgentID, spdxKeyCreationInfo: creationID, spdxKeyName: "cdxgen"},
		Object{spdxKeyType: "Person", spdxKeySPDXID: personID, spdxKeyCreationInfo: creationID, spdxKeyName: DefaultSupplierName},
		Object{spdxKeyType: "Organization", spdxKeySPDXID: orgID, spdxKeyCreationInfo: creationID, spdxKeyName: DefaultSupplierName},
		Object{
			spdxKeyType: spdxTypeLicenseExpression, spdxKeySPDXID: licExprID,
			spdxKeyCreationInfo: creationID, "simplelicensing_licenseExpression": "Apache-2.0",
		},
	)
	elements := append(array(doc["element"]), personID, orgID, licExprID)
	for _, ref := range sortedMapKeys(catalog.Components) {
		component := catalog.Components[ref]
		if component.Licenses == nil {
			continue
		}
		component.Supplier = &cdx.OrganizationalEntity{Name: DefaultSupplierName}
		component.Authors = &[]cdx.OrganizationalContact{{Name: DefaultSupplierName}}
		catalog.Components[ref] = component
		if ref == catalog.Root {
			rootCopy := component
			catalog.BOM.Metadata.Component = &rootCopy
		}
		supJSON, mErr := json.Marshal(component.Supplier)
		require.NoError(t, mErr)
		authJSON, mErr := json.Marshal(component.Authors)
		require.NoError(t, mErr)

		var targetID string
		for _, raw := range graphNodes {
			node := object(raw)
			if text(node["type"]) != spdxFile && text(node["type"]) != spdxPackage {
				continue
			}
			props, propErr := SPDXProperties(node)
			require.NoError(t, propErr)
			if props["bomRef"] == ref {
				targetID = text(node["spdxId"])
				node["suppliedBy"] = orgID
				node["originatedBy"] = []any{personID}
				ext := object(array(node["extension"])[0])
				ext["extension_cdxProperty"] = append(array(ext["extension_cdxProperty"]),
					Object{
						spdxKeyType:     cdxPropEntry,
						cdxPropNameKey:  "supplier",
						cdxPropValueKey: string(supJSON),
					},
					Object{
						spdxKeyType:     cdxPropEntry,
						cdxPropNameKey:  "authors",
						cdxPropValueKey: string(authJSON),
					},
				)
				break
			}
		}
		require.NotEmpty(t, targetID)
		relID := baseURI + "#Relationship-" + ref + "-hasDeclaredLicense"
		graphNodes = append(graphNodes, Object{
			"type": "Relationship", "spdxId": relID, "creationInfo": creationID,
			"from": targetID, "to": []any{licExprID}, "relationshipType": "hasDeclaredLicense",
		})
		elements = append(elements, relID)
	}
	v["@graph"] = graphNodes
	doc["element"] = elements
	doc["profileConformance"] = []any{"core", "software", "simpleLicensing"}
	metaAuthors := []cdx.OrganizationalContact{{Name: DefaultSupplierName}}
	catalog.BOM.Metadata.Authors = &metaAuthors
	metaAuthorsJSON, mErr := json.Marshal(metaAuthors)
	require.NoError(t, mErr)
	docExt := object(array(doc[spdxKeyExtension])[0])
	docExt[cdxPropListKey] = append(array(docExt[cdxPropListKey]), Object{
		spdxKeyType:     cdxPropEntry,
		cdxPropNameKey:  cdxPropMetadataAuthors,
		cdxPropValueKey: string(metaAuthorsJSON),
	})
	creation[spdxKeyCreatedBy] = []any{softwareAgentID, personID}
	creation["createdUsing"] = []any{toolID}

	data, err := CompleteSPDX(catalog, jsonBytes(t, v))
	require.NoError(t, err)
	graph, err := ReadSPDX(data)
	require.NoError(t, err)
	recovered, err := graph.Catalog()
	require.NoError(t, err)
	require.NoError(t, graph.ValidateAttribution(recovered))

	assert.Nil(t, graph.Nodes[toolID], "converter #Tool-cdxgen must be replaced by canonical tools")
	assert.NotNil(t, graph.Nodes[softwareAgentID])
	assert.NotNil(t, graph.Nodes[personID])
	assert.NotNil(t, graph.Nodes[orgID])
	assert.Len(t, graph.Edges["contains"], 2)
	assert.Len(t, graph.Edges["hasDeclaredLicense"], 8)
	assert.Equal(t, []any{"core", "software", "simpleLicensing", spdxKeyExtension}, graph.Document["profileConformance"])
	assert.Len(t, array(graph.Creation["createdUsing"]), 2)

	// Also verify removeNodeIDs drops a pre-existing tool listed in SpdxDocument.element.
	doc["element"] = append(array(doc["element"]), toolID)
	dataWithToolElem, err := CompleteSPDX(catalog, jsonBytes(t, v))
	require.NoError(t, err)
	graphWithToolElem, err := ReadSPDX(dataWithToolElem)
	require.NoError(t, err)
	assert.Nil(t, graphWithToolElem.Nodes[toolID])
}

func TestEmitSPDXNormalizesTimestampToUTC(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "positive_offset_and_fractional",
			raw:  "2026-09-21T16:12:42.123456789+02:00",
			want: "2026-09-21T14:12:42Z",
		},
		{
			name: "negative_half_hour_offset",
			raw:  "2026-09-21T08:42:42.5-05:30",
			want: "2026-09-21T14:12:42Z",
		},
		{
			name: "utc_fractional_with_whitespace",
			raw:  "  2026-09-21T14:12:42.987Z\n",
			want: "2026-09-21T14:12:42Z",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			catalog, err := ReadCycloneDX(fixture(t, "archive.cdx.json"))
			require.NoError(t, err)
			catalog.BOM.Metadata.Timestamp = tc.raw

			spdxBytes, err := EmitSPDX(catalog)
			require.NoError(t, err)

			graph, err := ReadSPDX(spdxBytes)
			require.NoError(t, err)
			assert.Equal(t, tc.want, text(graph.Creation["created"]))
		})
	}
}

func TestSPDXRejectsAttributionMismatch(t *testing.T) {
	t.Parallel()
	for name, mutate := range map[string]func(*testing.T, Object){
		"license_expression": func(t *testing.T, v Object) {
			nodeOfType(t, v, "simplelicensing_LicenseExpression")["simplelicensing_licenseExpression"] = "MIT"
		},
		"creator_name":         func(t *testing.T, v Object) { nodeOfType(t, v, "Tool")["name"] = "unreviewed tool" },
		"missing_creator_link": func(t *testing.T, v Object) { delete(nodeOfType(t, v, "CreationInfo"), "createdUsing") },
		"unexpected_edge":      func(t *testing.T, v Object) { nodeOfType(t, v, "Relationship")["relationshipType"] = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := jsonObject(t, fixture(t, "archive.spdx.json"))
			mutate(t, v)
			g, err := ReadSPDX(jsonBytes(t, v))
			require.NoError(t, err)
			c, err := g.Catalog()
			require.NoError(t, err)
			require.Error(t, g.ValidateAttribution(c))
		})
	}
}
