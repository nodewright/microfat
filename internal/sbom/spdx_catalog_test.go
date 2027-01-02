package sbom

import (
	"maps"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/require"
)

const (
	cdxPropNameKey          = "extension_cdxPropName"
	cdxPropValueKey         = "extension_cdxPropValue"
	spdxKeyLicenseText      = "simplelicensing_licenseText"
	licenseRefCustom        = "LicenseRef-Custom"
	spdxKeyLicenseExpr      = "simplelicensing_licenseExpression"
	spdxKeyCustomIDToURI    = "simplelicensing_customIdToUri"
	invalidJSONLiteral      = "not JSON"
	smuggledLabel           = "Smuggled"
	smuggledTerms           = "smuggled"
	cdxPropMetadataTools    = "metadataTools"
	cdxPropMetadataSupplier = "metadataSupplier"
	cdxPropMetadataAuthors  = "metadataAuthors"
	spdxKeyExtension        = "extension"
	cdxPropListKey          = "extension_cdxProperty"
	spdxKeyCreatedBy        = "createdBy"
)

func replaceExtension(t *testing.T, node Object, name, value string) {
	t.Helper()
	for _, raw := range array(node["extension"]) {
		for _, entry := range array(object(raw)["extension_cdxProperty"]) {
			property := object(entry)
			if text(property[cdxPropNameKey]) == name {
				property[cdxPropValueKey] = value
				return
			}
		}
	}
	t.Fatalf("missing extension property %s", name)
}

func TestSPDXCatalogRejectsContradictions(t *testing.T) {
	t.Parallel()
	for name, mutate := range map[string]func(*testing.T, Object){
		"license_encoding": func(t *testing.T, v Object) {
			replaceExtension(t, nodeOfType(t, v, "software_File"), "licenses", invalidJSONLiteral)
		},
		"reference_encoding": func(t *testing.T, v Object) {
			replaceExtension(t, nodeOfType(t, v, "software_Package"), "externalReferences", invalidJSONLiteral)
		},
		"native_source_missing": func(t *testing.T, v Object) {
			delete(nodeOfType(t, v, "software_Package"), "externalRef")
		},
		"component_type": func(t *testing.T, v Object) {
			replaceExtension(t, nodeOfType(t, v, "software_File"), "properties.microfat:component_type", "application")
		},
		"non_component_root": func(t *testing.T, v Object) {
			nodeOfType(t, v, "SpdxDocument")["rootElement"] = []any{nodeOfType(t, v, "Tool")["spdxId"]}
		},
		"non_component_edge_source": func(t *testing.T, v Object) {
			nodeOfType(t, v, "Relationship")["from"] = nodeOfType(t, v, "Tool")["spdxId"]
		},
		"non_component_edge_target": func(t *testing.T, v Object) {
			nodeOfType(t, v, "Relationship")["to"] = []any{nodeOfType(t, v, "Tool")["spdxId"]}
		},
		"tool_encoding": func(t *testing.T, v Object) {
			replaceExtension(t, nodeOfType(t, v, "SpdxDocument"), cdxPropMetadataTools, invalidJSONLiteral)
		},
		"metadata_supplier_encoding": func(t *testing.T, v Object) {
			doc := nodeOfType(t, v, "SpdxDocument")
			ext := object(array(doc[spdxKeyExtension])[0])
			ext[cdxPropListKey] = append(array(ext[cdxPropListKey]), Object{
				spdxKeyType:     cdxPropEntry,
				cdxPropNameKey:  cdxPropMetadataSupplier,
				cdxPropValueKey: invalidJSONLiteral,
			})
		},
		"metadata_authors_encoding": func(t *testing.T, v Object) {
			doc := nodeOfType(t, v, "SpdxDocument")
			ext := object(array(doc[spdxKeyExtension])[0])
			ext[cdxPropListKey] = append(array(ext[cdxPropListKey]), Object{
				spdxKeyType:     cdxPropEntry,
				cdxPropNameKey:  cdxPropMetadataAuthors,
				cdxPropValueKey: invalidJSONLiteral,
			})
		},
		"component_supplier_encoding": func(t *testing.T, v Object) {
			fileNode := nodeOfType(t, v, "software_File")
			ext := object(array(fileNode["extension"])[0])
			ext["extension_cdxProperty"] = append(array(ext["extension_cdxProperty"]), Object{
				spdxKeyType:     cdxPropEntry,
				cdxPropNameKey:  "supplier",
				cdxPropValueKey: invalidJSONLiteral,
			})
		},
		"component_manufacturer_encoding": func(t *testing.T, v Object) {
			fileNode := nodeOfType(t, v, "software_File")
			ext := object(array(fileNode["extension"])[0])
			ext["extension_cdxProperty"] = append(array(ext["extension_cdxProperty"]), Object{
				spdxKeyType:     cdxPropEntry,
				cdxPropNameKey:  "manufacturer",
				cdxPropValueKey: invalidJSONLiteral,
			})
		},
		"component_authors_encoding": func(t *testing.T, v Object) {
			fileNode := nodeOfType(t, v, "software_File")
			ext := object(array(fileNode["extension"])[0])
			ext["extension_cdxProperty"] = append(array(ext["extension_cdxProperty"]), Object{
				spdxKeyType:     cdxPropEntry,
				cdxPropNameKey:  "authors",
				cdxPropValueKey: invalidJSONLiteral,
			})
		},
		"native_alt_webpage_missing": func(t *testing.T, v Object) {
			fileNode := nodeOfType(t, v, "software_File")
			ext := object(array(fileNode["extension"])[0])
			ext["extension_cdxProperty"] = append(array(ext["extension_cdxProperty"]), Object{
				spdxKeyType:     cdxPropEntry,
				cdxPropNameKey:  "externalReferences",
				cdxPropValueKey: `[{"type":"website","url":"https://example.com"}]`,
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := jsonObject(t, fixture(t, "archive.spdx.json"))
			mutate(t, v)
			graph, err := ReadSPDX(jsonBytes(t, v))
			require.NoError(t, err, "mutation remains schema-valid; semantic reconstruction must reject it")
			_, err = graph.Catalog()
			require.Error(t, err)
		})
	}
}

func TestSPDXRejectsUnattributedNodes(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{spdxTypeTool, spdxTypeLicenseExpression, spdxTypeSimpleLicensingText} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			v := jsonObject(t, fixture(t, "archive.spdx.json"))
			var node Object
			if kind == spdxTypeSimpleLicensingText {
				node = Object{
					spdxKeySPDXID:       "urn:unattributed:extra",
					spdxKeyType:         kind,
					spdxKeyCreationInfo: nodeOfType(t, v, "CreationInfo")["@id"],
					spdxKeyName:         "Custom",
					spdxKeyLicenseText:  "extra terms",
				}
			} else {
				node = maps.Clone(nodeOfType(t, v, kind))
				node["spdxId"] = "urn:unattributed:extra"
			}
			v["@graph"] = append(array(v["@graph"]), node)
			doc := nodeOfType(t, v, "SpdxDocument")
			doc["element"] = append(array(doc["element"]), node["spdxId"])
			graph, err := ReadSPDX(jsonBytes(t, v))
			require.NoError(t, err)
			catalog, err := graph.Catalog()
			require.NoError(t, err)
			require.ErrorContains(t, graph.ValidateAttribution(catalog), "unattributed")
		})
	}
	for _, kind := range []string{"Agent", "Organization", "Person", "SoftwareAgent"} {
		t.Run("unattributed_"+kind, func(t *testing.T) {
			t.Parallel()
			v := jsonObject(t, fixture(t, "archive.spdx.json"))
			creationID := text(nodeOfType(t, v, "CreationInfo")["@id"])
			node := Object{
				spdxKeySPDXID:       "urn:unattributed:" + kind,
				spdxKeyType:         kind,
				spdxKeyCreationInfo: creationID,
				spdxKeyName:         "extra",
			}
			v["@graph"] = append(array(v["@graph"]), node)
			doc := nodeOfType(t, v, "SpdxDocument")
			doc["element"] = append(array(doc["element"]), node["spdxId"])
			graph, err := ReadSPDX(jsonBytes(t, v))
			require.NoError(t, err)
			catalog, err := graph.Catalog()
			require.NoError(t, err)
			require.ErrorContains(t, graph.ValidateAttribution(catalog), "unattributed SPDX creator agent")
		})
	}
}

func TestSPDXLicenseEdgesMustDescribeComponents(t *testing.T) {
	t.Parallel()
	v := jsonObject(t, fixture(t, "archive.spdx.json"))
	for _, raw := range array(v["@graph"]) {
		node := object(raw)
		if text(node["relationshipType"]) == "hasDeclaredLicense" {
			node["from"] = nodeOfType(t, v, "Tool")["spdxId"]
			break
		}
	}
	graph, err := ReadSPDX(jsonBytes(t, v))
	require.NoError(t, err)
	catalog, err := graph.Catalog()
	require.NoError(t, err)
	require.ErrorContains(t, graph.ValidateAttribution(catalog), "source is not a component")
}

func TestSPDXLicenseChoiceOrder(t *testing.T) {
	t.Parallel()
	const licenseExpressionID, licenseTextID = "urn:a", "urn:b"
	licenses := cdx.Licenses{{License: &cdx.License{ID: "MIT"}}, {Expression: "Apache-2.0"},
		{License: &cdx.License{Name: "Custom", Text: &cdx.AttachedText{Content: "custom terms"}}}}
	graph := &SPDXGraph{Nodes: map[string]Object{
		licenseExpressionID: {"type": spdxTypeLicenseExpression, spdxKeyLicenseExpr: "Apache-2.0"},
		licenseTextID:       {"type": spdxTypeSimpleLicensingText, spdxKeyLicenseText: "custom terms"},
		"urn:c":             {"type": spdxTypeLicenseExpression, spdxKeyLicenseExpr: "MIT"},
	}}
	require.NoError(t, graph.checkLicenses(&licenses, []string{licenseExpressionID, licenseTextID, "urn:c"}))
	require.Error(t, graph.checkLicenses(&licenses, []string{licenseExpressionID, licenseTextID, licenseTextID}))
	require.Error(t, graph.checkLicenses(&licenses, []string{licenseExpressionID}))
	require.Error(t, graph.checkLicenses(nil, []string{licenseExpressionID}))
	require.NoError(t, graph.checkLicenses(nil, nil))
	require.Error(t, graph.checkLicenses(&cdx.Licenses{{}}, []string{licenseExpressionID}))
	graph.Nodes[licenseExpressionID]["type"] = "Tool"
	require.Error(t, graph.checkLicenses(&licenses, []string{licenseExpressionID, licenseTextID, "urn:c"}))

	// LicenseRef-* expression mapped via simplelicensing_customIdToUri resolves to the linked SimpleLicensingText.
	const (
		customExprID    = "urn:custom-expr"
		customTextID    = "urn:custom-text"
		spdxDictEntryTy = "DictionaryEntry"
		dictKeyField    = "key"
		dictValueField  = "value"
	)
	customLicenses := cdx.Licenses{{License: &cdx.License{Name: "Custom", Text: &cdx.AttachedText{Content: "custom terms"}}}}
	customGraph := &SPDXGraph{Nodes: map[string]Object{
		customTextID: {
			spdxKeyType: spdxTypeSimpleLicensingText, spdxKeyLicenseText: "custom terms",
		},
		customExprID: {
			spdxKeyType:          spdxTypeLicenseExpression,
			spdxKeyLicenseExpr:   licenseRefCustom,
			spdxKeyCustomIDToURI: []any{Object{spdxKeyType: spdxDictEntryTy, dictKeyField: licenseRefCustom, dictValueField: customTextID}},
		},
	}}
	require.NoError(t, customGraph.checkLicenses(&customLicenses, []string{customExprID}))
	customGraph.Nodes[customTextID][spdxKeyLicenseText] = "different terms"
	require.Error(t, customGraph.checkLicenses(&customLicenses, []string{customExprID}))
	customGraph.Nodes[customTextID][spdxKeyType] = spdxTypeTool
	require.Error(t, customGraph.checkLicenses(&customLicenses, []string{customExprID}))
	customGraph.Nodes[customTextID][spdxKeyType] = spdxTypeSimpleLicensingText
	customGraph.Nodes[customExprID][spdxKeyCustomIDToURI] = []any{
		Object{spdxKeyType: spdxDictEntryTy, dictKeyField: "LicenseRef-Other", dictValueField: customTextID},
	}
	require.Error(t, customGraph.checkLicenses(&customLicenses, []string{customExprID}))
}

func TestSPDXAgentAndCustomLicenseIntegrity(t *testing.T) {
	t.Parallel()
	const (
		spdxDictEntryTy = "DictionaryEntry"
		dictKeyField    = "key"
		dictValueField  = "value"
	)
	setupCustomLicenseGraph := func(t *testing.T) (Object, string, string, string) {
		t.Helper()
		v := jsonObject(t, fixture(t, "archive.spdx.json"))
		doc := nodeOfType(t, v, "SpdxDocument")
		creationID := text(nodeOfType(t, v, "CreationInfo")["@id"])
		docID := text(doc[spdxKeySPDXID])
		baseURI := docID[:len(docID)-len("#SPDXRef-DOCUMENT")]
		return v, creationID, baseURI, text(nodeOfType(t, v, spdxTypeTool)[spdxKeySPDXID])
	}

	appendCDXProp := func(node Object, name, value string) {
		ext := object(array(node["extension"])[0])
		ext["extension_cdxProperty"] = append(array(ext["extension_cdxProperty"]), Object{
			spdxKeyType:     cdxPropEntry,
			cdxPropNameKey:  name,
			cdxPropValueKey: value,
		})
	}

	t.Run("valid_suppliedBy_originatedBy_and_customIdToUri", func(t *testing.T) {
		t.Parallel()
		v, creationID, baseURI, _ := setupCustomLicenseGraph(t)
		doc := nodeOfType(t, v, "SpdxDocument")
		orgID := baseURI + "#Organization-sup"
		makerID := baseURI + "#Organization-maker"
		pubID := baseURI + "#Organization-pub"
		personID := baseURI + "#Person-orig"
		authorID := baseURI + "#Person-deprecated-author"
		textID := baseURI + "#SimpleLicensingText-LicenseRef-Custom"

		fileNode := nodeOfType(t, v, "software_File")
		replaceExtension(t, fileNode, "licenses", `[{"license":{"name":"Custom","text":{"content":"terms"}}}]`)
		exprNode := nodeOfType(t, v, spdxTypeLicenseExpression)
		exprNode[spdxKeyLicenseExpr] = licenseRefCustom
		exprNode[spdxKeyCustomIDToURI] = []any{
			Object{spdxKeyType: spdxDictEntryTy, dictKeyField: licenseRefCustom, dictValueField: textID},
		}

		v["@graph"] = append(array(v["@graph"]),
			Object{spdxKeyType: spdxTypeOrganization, spdxKeySPDXID: orgID, spdxKeyCreationInfo: creationID, spdxKeyName: "Sup"},
			Object{spdxKeyType: spdxTypeOrganization, spdxKeySPDXID: makerID, spdxKeyCreationInfo: creationID, spdxKeyName: "Maker"},
			Object{spdxKeyType: spdxTypeOrganization, spdxKeySPDXID: pubID, spdxKeyCreationInfo: creationID, spdxKeyName: "Pub"},
			Object{spdxKeyType: spdxTypePerson, spdxKeySPDXID: personID, spdxKeyCreationInfo: creationID, spdxKeyName: "Orig"},
			Object{spdxKeyType: spdxTypePerson, spdxKeySPDXID: authorID, spdxKeyCreationInfo: creationID, spdxKeyName: "LegacyAuthor"},
			Object{
				spdxKeyType: spdxTypeSimpleLicensingText, spdxKeySPDXID: textID,
				spdxKeyCreationInfo: creationID, spdxKeyName: "Custom", spdxKeyLicenseText: "terms",
			},
		)
		doc["element"] = append(array(doc["element"]), orgID, makerID, pubID, personID, authorID, textID)
		pkg := nodeOfType(t, v, "software_Package")
		appendCDXProp(pkg, "supplier", `{"name":"Sup"}`)
		appendCDXProp(pkg, "manufacturer", `{"name":"Maker"}`)
		appendCDXProp(pkg, "authors", `[{"name":"Orig"}]`)
		appendCDXProp(pkg, "author", "LegacyAuthor")
		appendCDXProp(pkg, "publisher", "Pub")
		pkg["suppliedBy"] = orgID
		pkg["originatedBy"] = []any{personID, makerID, pubID, authorID}

		graph, err := ReadSPDX(jsonBytes(t, v))
		require.NoError(t, err)
		catalog, err := graph.Catalog()
		require.NoError(t, err)
		require.NoError(t, graph.checkAttributionNodes())
		require.NoError(t, graph.ValidateAttribution(catalog))
		// Also cover markCustomLicenseTargets returning nil for non-LicenseExpression nodes.
		require.NoError(t, graph.markCustomLicenseTargets(fileNode, graph.Nodes[textID], map[string]bool{}))
	})

	t.Run("valid_external_url_and_unspecified_agents", func(t *testing.T) {
		t.Parallel()
		v, creationID, baseURI, _ := setupCustomLicenseGraph(t)
		doc := nodeOfType(t, v, "SpdxDocument")
		unspecID := baseURI + "#Agent-unspec"
		emailPersonID := baseURI + "#Person-email"
		v["@graph"] = append(array(v["@graph"]),
			Object{spdxKeyType: spdxTypeAgent, spdxKeySPDXID: unspecID, spdxKeyCreationInfo: creationID, spdxKeyName: spdxAgentUnspecified},
			Object{
				spdxKeyType: spdxTypePerson, spdxKeySPDXID: emailPersonID,
				spdxKeyCreationInfo: creationID, spdxKeyName: "dev@example.com",
			},
		)
		doc["element"] = append(array(doc["element"]), unspecID, emailPersonID)
		pkg := nodeOfType(t, v, "software_Package")
		appendCDXProp(pkg, "supplier", `{"name":"","url":["https://supplier.example/org"]}`)
		appendCDXProp(pkg, "manufacturer", `{"name":""}`)
		appendCDXProp(pkg, "authors", `[{"email":"dev@example.com"}]`)
		pkg["suppliedBy"] = "https://supplier.example/org"
		pkg["originatedBy"] = []any{unspecID, emailPersonID}

		fileNode := nodeOfType(t, v, "software_File")
		appendCDXProp(fileNode, "supplier", `{"name":""}`)
		appendCDXProp(fileNode, "authors", `[{}]`)
		fileNode["suppliedBy"] = unspecID
		fileNode["originatedBy"] = []any{unspecID}

		graph, err := ReadSPDX(jsonBytes(t, v))
		require.NoError(t, err)
		catalog, err := graph.Catalog()
		require.NoError(t, err)
		require.NoError(t, graph.ValidateAttribution(catalog))
	})

	t.Run("markCustomLicenseTargets_does_not_mark_smuggled_nodes_used", func(t *testing.T) {
		t.Parallel()
		v, creationID, baseURI, _ := setupCustomLicenseGraph(t)
		doc := nodeOfType(t, v, "SpdxDocument")
		textID1 := baseURI + "#SimpleLicensingText-Real"
		textID2 := baseURI + "#SimpleLicensingText-Smuggled"
		fileNode := nodeOfType(t, v, "software_File")
		replaceExtension(t, fileNode, "licenses", `[{"license":{"name":"Custom","text":{"content":"terms"}}}]`)
		v["@graph"] = append(array(v["@graph"]),
			Object{
				spdxKeyType: spdxTypeSimpleLicensingText, spdxKeySPDXID: textID1,
				spdxKeyCreationInfo: creationID, spdxKeyName: "Real", spdxKeyLicenseText: "terms",
			},
			Object{
				spdxKeyType: spdxTypeSimpleLicensingText, spdxKeySPDXID: textID2,
				spdxKeyCreationInfo: creationID, spdxKeyName: smuggledLabel, spdxKeyLicenseText: smuggledTerms,
			},
		)
		doc["element"] = append(array(doc["element"]), textID1, textID2)
		exprNode := nodeOfType(t, v, spdxTypeLicenseExpression)
		exprNode[spdxKeyLicenseExpr] = licenseRefCustom
		exprNode[spdxKeyCustomIDToURI] = []any{
			Object{spdxKeyType: spdxDictEntryTy, dictKeyField: licenseRefCustom, dictValueField: textID1},
			Object{spdxKeyType: spdxDictEntryTy, dictKeyField: "LicenseRef-Smuggled", dictValueField: textID2},
		}

		graph, err := ReadSPDX(jsonBytes(t, v))
		require.NoError(t, err)
		used := map[string]bool{}
		err = graph.markCustomLicenseTargets(graph.Nodes[text(fileNode[spdxKeySPDXID])], graph.Nodes[text(exprNode[spdxKeySPDXID])], used)
		require.Error(t, err)
		require.False(t, used[textID1])
		require.False(t, used[textID2])
	})

	t.Run("attribution_helper_error_branches", func(t *testing.T) {
		t.Parallel()

		// componentCustomLicenseTexts: duplicate extension property fails closed.
		dupExtNode := Object{
			spdxKeyExtension: []any{
				Object{
					spdxKeyType: cdxPropExtType,
					cdxPropListKey: []any{
						Object{cdxPropNameKey: "licenses", cdxPropValueKey: "[]"},
						Object{cdxPropNameKey: "licenses", cdxPropValueKey: "[]"},
					},
				},
			},
		}
		_, err := componentCustomLicenseTexts(dupExtNode)
		require.ErrorContains(t, err, "duplicate SPDX extension property")

		// componentCustomLicenseTexts: absent licenses extension returns nil without error.
		texts, err := componentCustomLicenseTexts(Object{})
		require.NoError(t, err)
		require.Nil(t, texts)

		// markCustomLicenseTargets: malformed preserved licenses JSON propagates error.
		v, creationID, baseURI, _ := setupCustomLicenseGraph(t)
		doc := nodeOfType(t, v, "SpdxDocument")
		textID := baseURI + "#SimpleLicensingText-CorruptExt"
		fileNode := nodeOfType(t, v, "software_File")
		replaceExtension(t, fileNode, "licenses", `{bad-json`)
		v["@graph"] = append(array(v["@graph"]), Object{
			spdxKeyType: spdxTypeSimpleLicensingText, spdxKeySPDXID: textID,
			spdxKeyCreationInfo: creationID, spdxKeyName: "Corrupt", spdxKeyLicenseText: "terms",
		})
		doc["element"] = append(array(doc["element"]), textID)
		exprNode := nodeOfType(t, v, spdxTypeLicenseExpression)
		exprNode[spdxKeyLicenseExpr] = licenseRefCustom
		exprNode[spdxKeyCustomIDToURI] = []any{
			Object{spdxKeyType: spdxDictEntryTy, dictKeyField: licenseRefCustom, dictValueField: textID},
		}
		graph, err := ReadSPDX(jsonBytes(t, v))
		require.NoError(t, err)
		err = graph.markCustomLicenseTargets(
			graph.Nodes[text(fileNode[spdxKeySPDXID])],
			graph.Nodes[text(exprNode[spdxKeySPDXID])],
			map[string]bool{},
		)
		require.Error(t, err)

		// checkComponentAgents: malformed preserved component extension fails closed.
		badAgentGraph := &SPDXGraph{
			Components: map[string]Object{
				"pkg-bad": {
					spdxKeyType:  spdxPackage,
					"suppliedBy": "https://example.org/supplier",
					spdxKeyExtension: []any{
						Object{
							spdxKeyType: cdxPropExtType,
							cdxPropListKey: []any{
								Object{cdxPropNameKey: "properties.microfat:component_type", cdxPropValueKey: "application"},
								Object{cdxPropNameKey: "supplier", cdxPropValueKey: "{not-json"},
							},
						},
					},
				},
			},
			Nodes: map[string]Object{},
		}
		require.Error(t, badAgentGraph.checkComponentAgents("", map[string]bool{}))

		// checkComponentAgents: non-array originatedBy fails closed.
		nonArrayOriginatorGraph := &SPDXGraph{
			Components: map[string]Object{
				"pkg-non-array": {
					spdxKeyType:    spdxPackage,
					"originatedBy": "https://example.org/alice",
					spdxKeyExtension: []any{
						Object{
							spdxKeyType: cdxPropExtType,
							cdxPropListKey: []any{
								Object{cdxPropNameKey: "properties.microfat:component_type", cdxPropValueKey: "application"},
							},
						},
					},
				},
			},
			Nodes: map[string]Object{},
		}
		require.ErrorContains(t, nonArrayOriginatorGraph.checkComponentAgents("", map[string]bool{}), "must be an array")

		// matchEntityAgent: nil entity returns false.
		require.False(t, matchEntityAgent(nil, "https://example.org/org", nil))
	})

	for name, mutate := range map[string]func(Object, string, string, string){
		"suppliedBy_non_agent": func(v Object, _, _, toolID string) {
			nodeOfType(t, v, "software_Package")["suppliedBy"] = toolID
		},
		"suppliedBy_missing_local": func(v Object, _, baseURI, _ string) {
			nodeOfType(t, v, "software_Package")["suppliedBy"] = baseURI + "#MissingSupplier"
		},
		"suppliedBy_without_preserved_supplier": func(v Object, creationID, baseURI, _ string) {
			doc := nodeOfType(t, v, "SpdxDocument")
			orgID := baseURI + "#Organization-smuggled"
			v["@graph"] = append(array(v["@graph"]), Object{
				spdxKeyType: spdxTypeOrganization, spdxKeySPDXID: orgID, spdxKeyCreationInfo: creationID, spdxKeyName: smuggledLabel,
			})
			doc["element"] = append(array(doc["element"]), orgID)
			nodeOfType(t, v, "software_Package")["suppliedBy"] = orgID
		},
		"suppliedBy_wrong_name": func(v Object, creationID, baseURI, _ string) {
			doc := nodeOfType(t, v, "SpdxDocument")
			orgID := baseURI + "#Organization-wrong"
			v["@graph"] = append(array(v["@graph"]), Object{
				spdxKeyType: spdxTypeOrganization, spdxKeySPDXID: orgID, spdxKeyCreationInfo: creationID, spdxKeyName: "EvilCorp",
			})
			doc["element"] = append(array(doc["element"]), orgID)
			pkg := nodeOfType(t, v, "software_Package")
			appendCDXProp(pkg, "supplier", `{"name":"RealCorp"}`)
			pkg["suppliedBy"] = orgID
		},
		"suppliedBy_wrong_role_person": func(v Object, creationID, baseURI, _ string) {
			doc := nodeOfType(t, v, "SpdxDocument")
			personID := baseURI + "#Person-wrong-role"
			v["@graph"] = append(array(v["@graph"]), Object{
				spdxKeyType: spdxTypePerson, spdxKeySPDXID: personID, spdxKeyCreationInfo: creationID, spdxKeyName: "RealCorp",
			})
			doc["element"] = append(array(doc["element"]), personID)
			pkg := nodeOfType(t, v, "software_Package")
			appendCDXProp(pkg, "supplier", `{"name":"RealCorp"}`)
			pkg["suppliedBy"] = personID
		},
		"suppliedBy_inline_object": func(v Object, creationID, baseURI, _ string) {
			pkg := nodeOfType(t, v, "software_Package")
			appendCDXProp(pkg, "supplier", `{"name":"RealCorp"}`)
			pkg["suppliedBy"] = Object{
				spdxKeyType: spdxTypeOrganization, spdxKeySPDXID: baseURI + "#Organization-inline",
				spdxKeyCreationInfo: creationID, spdxKeyName: "EvilInlineCorp",
			}
		},
		"suppliedBy_inline_object_no_supplier": func(v Object, creationID, baseURI, _ string) {
			nodeOfType(t, v, "software_Package")["suppliedBy"] = Object{
				spdxKeyType: spdxTypeOrganization, spdxKeySPDXID: baseURI + "#Organization-inline",
				spdxKeyCreationInfo: creationID, spdxKeyName: "EvilInlineCorp",
			}
		},
		"suppliedBy_external_uri_mismatch": func(v Object, _, _, _ string) {
			pkg := nodeOfType(t, v, "software_Package")
			appendCDXProp(pkg, "supplier", `{"name":"RealCorp","url":["https://real.example"]}`)
			pkg["suppliedBy"] = "https://attacker.example/org"
		},
		"suppliedBy_external_uri_without_supplier_url": func(v Object, _, _, _ string) {
			pkg := nodeOfType(t, v, "software_Package")
			appendCDXProp(pkg, "supplier", `{"name":"RealCorp"}`)
			pkg["suppliedBy"] = "https://attacker.example/org"
		},
		"originatedBy_non_agent": func(v Object, _, _, toolID string) {
			nodeOfType(t, v, "software_Package")["originatedBy"] = []any{toolID}
		},
		"originatedBy_missing_local": func(v Object, _, baseURI, _ string) {
			nodeOfType(t, v, "software_Package")["originatedBy"] = []any{baseURI + "#MissingOriginator"}
		},
		"originatedBy_smuggled_software_agent": func(v Object, creationID, baseURI, _ string) {
			doc := nodeOfType(t, v, "SpdxDocument")
			agentID := baseURI + "#SoftwareAgent-smuggled"
			v["@graph"] = append(array(v["@graph"]), Object{
				spdxKeyType: "SoftwareAgent", spdxKeySPDXID: agentID, spdxKeyCreationInfo: creationID, spdxKeyName: "RealCorp",
			})
			doc["element"] = append(array(doc["element"]), agentID)
			pkg := nodeOfType(t, v, "software_Package")
			appendCDXProp(pkg, "supplier", `{"name":"RealCorp"}`)
			appendCDXProp(pkg, "manufacturer", `{"name":"RealCorp"}`)
			appendCDXProp(pkg, "authors", `[{"name":"RealCorp"}]`)
			pkg["originatedBy"] = []any{agentID}
		},
		"originatedBy_supplier_role_confusion": func(v Object, creationID, baseURI, _ string) {
			doc := nodeOfType(t, v, "SpdxDocument")
			orgID := baseURI + "#Organization-sup-only"
			v["@graph"] = append(array(v["@graph"]), Object{
				spdxKeyType: spdxTypeOrganization, spdxKeySPDXID: orgID, spdxKeyCreationInfo: creationID, spdxKeyName: "SupOnly",
			})
			doc["element"] = append(array(doc["element"]), orgID)
			pkg := nodeOfType(t, v, "software_Package")
			appendCDXProp(pkg, "supplier", `{"name":"SupOnly"}`)
			pkg["originatedBy"] = []any{orgID}
		},
		"originatedBy_org_for_author": func(v Object, creationID, baseURI, _ string) {
			doc := nodeOfType(t, v, "SpdxDocument")
			orgID := baseURI + "#Organization-alice"
			v["@graph"] = append(array(v["@graph"]), Object{
				spdxKeyType: spdxTypeOrganization, spdxKeySPDXID: orgID, spdxKeyCreationInfo: creationID, spdxKeyName: "Alice",
			})
			doc["element"] = append(array(doc["element"]), orgID)
			pkg := nodeOfType(t, v, "software_Package")
			appendCDXProp(pkg, "authors", `[{"name":"Alice"}]`)
			pkg["originatedBy"] = []any{orgID}
		},
		"originatedBy_person_for_manufacturer": func(v Object, creationID, baseURI, _ string) {
			doc := nodeOfType(t, v, "SpdxDocument")
			personID := baseURI + "#Person-maker"
			v["@graph"] = append(array(v["@graph"]), Object{
				spdxKeyType: spdxTypePerson, spdxKeySPDXID: personID, spdxKeyCreationInfo: creationID, spdxKeyName: "Maker",
			})
			doc["element"] = append(array(doc["element"]), personID)
			pkg := nodeOfType(t, v, "software_Package")
			appendCDXProp(pkg, "manufacturer", `{"name":"Maker"}`)
			pkg["originatedBy"] = []any{personID}
		},
		"originatedBy_inline_object": func(v Object, creationID, baseURI, _ string) {
			pkg := nodeOfType(t, v, "software_Package")
			appendCDXProp(pkg, "authors", `[{"name":"Alice"}]`)
			pkg["originatedBy"] = []any{Object{
				spdxKeyType: spdxTypePerson, spdxKeySPDXID: baseURI + "#Person-inline",
				spdxKeyCreationInfo: creationID, spdxKeyName: "EvilInlinePerson",
			}}
		},
		"originatedBy_external_uri_mismatch": func(v Object, _, _, _ string) {
			pkg := nodeOfType(t, v, "software_Package")
			appendCDXProp(pkg, "authors", `[{"name":"Alice"}]`)
			pkg["originatedBy"] = []any{"https://attacker.example/alice"}
		},
		"customIdToUri_non_text_target": func(v Object, _, _, toolID string) {
			exprNode := nodeOfType(t, v, spdxTypeLicenseExpression)
			exprNode[spdxKeyCustomIDToURI] = []any{
				Object{spdxKeyType: spdxDictEntryTy, dictKeyField: exprNode[spdxKeyLicenseExpr], dictValueField: toolID},
			}
		},
		"customIdToUri_missing_target": func(v Object, _, baseURI, _ string) {
			exprNode := nodeOfType(t, v, spdxTypeLicenseExpression)
			exprNode[spdxKeyCustomIDToURI] = []any{
				Object{
					spdxKeyType: spdxDictEntryTy, dictKeyField: exprNode[spdxKeyLicenseExpr],
					dictValueField: baseURI + "#MissingLicenseText",
				},
			}
		},
		"customIdToUri_empty_entries": func(v Object, _, _, _ string) {
			exprNode := nodeOfType(t, v, spdxTypeLicenseExpression)
			exprNode[spdxKeyCustomIDToURI] = []any{}
		},
		"customIdToUri_non_object_entry": func(v Object, _, _, _ string) {
			exprNode := nodeOfType(t, v, spdxTypeLicenseExpression)
			exprNode[spdxKeyCustomIDToURI] = []any{"_:blank-entry"}
		},
		"customIdToUri_multiple_entries_smuggled_text": func(v Object, creationID, baseURI, _ string) {
			doc := nodeOfType(t, v, "SpdxDocument")
			textID1 := baseURI + "#SimpleLicensingText-Real"
			textID2 := baseURI + "#SimpleLicensingText-Smuggled"
			replaceExtension(t, nodeOfType(t, v, "software_File"), "licenses", `[{"license":{"name":"Custom","text":{"content":"terms"}}}]`)
			v["@graph"] = append(array(v["@graph"]),
				Object{
					spdxKeyType: spdxTypeSimpleLicensingText, spdxKeySPDXID: textID1,
					spdxKeyCreationInfo: creationID, spdxKeyName: "Real", spdxKeyLicenseText: "terms",
				},
				Object{
					spdxKeyType: spdxTypeSimpleLicensingText, spdxKeySPDXID: textID2,
					spdxKeyCreationInfo: creationID, spdxKeyName: smuggledLabel, spdxKeyLicenseText: smuggledTerms,
				},
			)
			doc["element"] = append(array(doc["element"]), textID1, textID2)
			exprNode := nodeOfType(t, v, spdxTypeLicenseExpression)
			exprNode[spdxKeyLicenseExpr] = licenseRefCustom
			exprNode[spdxKeyCustomIDToURI] = []any{
				Object{spdxKeyType: spdxDictEntryTy, dictKeyField: licenseRefCustom, dictValueField: textID1},
				Object{spdxKeyType: spdxDictEntryTy, dictKeyField: "LicenseRef-Smuggled", dictValueField: textID2},
			}
		},
		"customIdToUri_mismatched_key": func(v Object, creationID, baseURI, _ string) {
			doc := nodeOfType(t, v, "SpdxDocument")
			textID := baseURI + "#SimpleLicensingText-Smuggled"
			v["@graph"] = append(array(v["@graph"]), Object{
				spdxKeyType: spdxTypeSimpleLicensingText, spdxKeySPDXID: textID,
				spdxKeyCreationInfo: creationID, spdxKeyName: smuggledLabel, spdxKeyLicenseText: smuggledTerms,
			})
			doc["element"] = append(array(doc["element"]), textID)
			exprNode := nodeOfType(t, v, spdxTypeLicenseExpression)
			exprNode[spdxKeyCustomIDToURI] = []any{
				Object{spdxKeyType: spdxDictEntryTy, dictKeyField: "LicenseRef-Other", dictValueField: textID},
			}
		},
		"customIdToUri_non_custom_cdx_license": func(v Object, creationID, baseURI, _ string) {
			doc := nodeOfType(t, v, "SpdxDocument")
			textID := baseURI + "#SimpleLicensingText-Smuggled"
			v["@graph"] = append(array(v["@graph"]), Object{
				spdxKeyType: spdxTypeSimpleLicensingText, spdxKeySPDXID: textID,
				spdxKeyCreationInfo: creationID, spdxKeyName: smuggledLabel, spdxKeyLicenseText: smuggledTerms,
			})
			doc["element"] = append(array(doc["element"]), textID)
			exprNode := nodeOfType(t, v, spdxTypeLicenseExpression)
			exprNode[spdxKeyCustomIDToURI] = []any{
				Object{spdxKeyType: spdxDictEntryTy, dictKeyField: exprNode[spdxKeyLicenseExpr], dictValueField: textID},
			}
		},
		"customIdToUri_mismatched_text": func(v Object, creationID, baseURI, _ string) {
			doc := nodeOfType(t, v, "SpdxDocument")
			textID := baseURI + "#SimpleLicensingText-Mismatched"
			replaceExtension(t, nodeOfType(t, v, "software_File"), "licenses", `[{"license":{"name":"Custom","text":{"content":"expected"}}}]`)
			v["@graph"] = append(array(v["@graph"]), Object{
				spdxKeyType: spdxTypeSimpleLicensingText, spdxKeySPDXID: textID,
				spdxKeyCreationInfo: creationID, spdxKeyName: "Mismatched", spdxKeyLicenseText: smuggledTerms,
			})
			doc["element"] = append(array(doc["element"]), textID)
			exprNode := nodeOfType(t, v, spdxTypeLicenseExpression)
			exprNode[spdxKeyLicenseExpr] = licenseRefCustom
			exprNode[spdxKeyCustomIDToURI] = []any{
				Object{spdxKeyType: spdxDictEntryTy, dictKeyField: licenseRefCustom, dictValueField: textID},
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v, creationID, baseURI, toolID := setupCustomLicenseGraph(t)
			mutate(v, creationID, baseURI, toolID)
			graph, err := ReadSPDX(jsonBytes(t, v))
			require.NoError(t, err)
			catalog, err := graph.Catalog()
			require.NoError(t, err)
			require.Error(t, graph.ValidateAttribution(catalog))
		})
	}
}

func TestSPDXCreatorIntegrity(t *testing.T) {
	t.Parallel()
	for name, mutate := range map[string]func(*testing.T, Object){
		"duplicate_creator_reference": func(t *testing.T, v Object) {
			node := nodeOfType(t, v, "CreationInfo")
			ids := array(node["createdUsing"])
			node["createdUsing"] = append(ids, ids[0])
		},
		"missing_preserved_creator": func(t *testing.T, v Object) {
			replaceExtension(t, nodeOfType(t, v, "SpdxDocument"), "metadataTools", `{}`)
		},
		"wrong_preserved_creator_count": func(t *testing.T, v Object) {
			replaceExtension(t, nodeOfType(t, v, "SpdxDocument"), "metadataTools", `{"components":[]}`)
		},
		"createdBy_references_non_agent_node": func(t *testing.T, v Object) {
			node := nodeOfType(t, v, "CreationInfo")
			node["createdBy"] = []any{nodeOfType(t, v, "Tool")["spdxId"]}
		},
		"createdBy_references_missing_local_node": func(t *testing.T, v Object) {
			docID, ok := nodeOfType(t, v, "SpdxDocument")["spdxId"].(string)
			require.True(t, ok)
			docBase := docID[:len(docID)-len("#SPDXRef-DOCUMENT")]
			node := nodeOfType(t, v, "CreationInfo")
			node["createdBy"] = []any{docBase + "#SPDXRef-MissingCreator"}
		},
		"createdBy_inline_object": func(t *testing.T, v Object) {
			creation := nodeOfType(t, v, "CreationInfo")
			docID, ok := nodeOfType(t, v, "SpdxDocument")["spdxId"].(string)
			require.True(t, ok)
			docBase := docID[:len(docID)-len("#SPDXRef-DOCUMENT")]
			creation["createdBy"] = []any{Object{
				spdxKeyType: spdxTypeOrganization, spdxKeySPDXID: docBase + "#Organization-inline-creator",
				spdxKeyCreationInfo: creation["@id"], spdxKeyName: "EvilInlineCreator",
			}}
		},
		"createdBy_references_missing_local_node_without_doc_fragment": func(t *testing.T, v Object) {
			docNode := nodeOfType(t, v, "SpdxDocument")
			docID, ok := docNode["spdxId"].(string)
			require.True(t, ok)
			docBase := docID[:len(docID)-len("#SPDXRef-DOCUMENT")]
			docNode["spdxId"] = docBase
			node := nodeOfType(t, v, "CreationInfo")
			node["createdBy"] = []any{docBase + "#SPDXRef-MissingCreator"}
		},
		"createdBy_organization_without_metadata_supplier": func(t *testing.T, v Object) {
			docNode := nodeOfType(t, v, "SpdxDocument")
			docID, ok := docNode["spdxId"].(string)
			require.True(t, ok)
			docBase := docID[:len(docID)-len("#SPDXRef-DOCUMENT")]
			creation := nodeOfType(t, v, "CreationInfo")
			orgID := docBase + "#Organization-smuggled"
			v["@graph"] = append(array(v["@graph"]), Object{
				spdxKeyType: spdxTypeOrganization, spdxKeySPDXID: orgID,
				spdxKeyCreationInfo: creation["@id"], spdxKeyName: "EvilCorp",
			})
			docNode["element"] = append(array(docNode["element"]), orgID)
			creation["createdBy"] = []any{orgID}
		},
		"createdBy_organization_wrong_name": func(t *testing.T, v Object) {
			docNode := nodeOfType(t, v, "SpdxDocument")
			docID, ok := docNode["spdxId"].(string)
			require.True(t, ok)
			docBase := docID[:len(docID)-len("#SPDXRef-DOCUMENT")]
			docExt := object(array(docNode[spdxKeyExtension])[0])
			docExt[cdxPropListKey] = append(array(docExt[cdxPropListKey]), Object{
				spdxKeyType:     cdxPropEntry,
				cdxPropNameKey:  cdxPropMetadataSupplier,
				cdxPropValueKey: `{"name":"RealCorp"}`,
			})
			creation := nodeOfType(t, v, "CreationInfo")
			orgID := docBase + "#Organization-wrong"
			v["@graph"] = append(array(v["@graph"]), Object{
				spdxKeyType: spdxTypeOrganization, spdxKeySPDXID: orgID,
				spdxKeyCreationInfo: creation["@id"], spdxKeyName: "EvilCorp",
			})
			docNode["element"] = append(array(docNode["element"]), orgID)
			creation[spdxKeyCreatedBy] = []any{orgID}
		},
		"createdBy_person_without_metadata_authors": func(t *testing.T, v Object) {
			docNode := nodeOfType(t, v, "SpdxDocument")
			docID, ok := docNode["spdxId"].(string)
			require.True(t, ok)
			docBase := docID[:len(docID)-len("#SPDXRef-DOCUMENT")]
			creation := nodeOfType(t, v, "CreationInfo")
			personID := docBase + "#Person-smuggled"
			v["@graph"] = append(array(v["@graph"]), Object{
				spdxKeyType: spdxTypePerson, spdxKeySPDXID: personID,
				spdxKeyCreationInfo: creation["@id"], spdxKeyName: "Mallory",
			})
			docNode["element"] = append(array(docNode["element"]), personID)
			creation[spdxKeyCreatedBy] = []any{personID}
		},
		"createdBy_person_wrong_name": func(t *testing.T, v Object) {
			docNode := nodeOfType(t, v, "SpdxDocument")
			docID, ok := docNode["spdxId"].(string)
			require.True(t, ok)
			docBase := docID[:len(docID)-len("#SPDXRef-DOCUMENT")]
			docExt := object(array(docNode[spdxKeyExtension])[0])
			docExt[cdxPropListKey] = append(array(docExt[cdxPropListKey]), Object{
				spdxKeyType:     cdxPropEntry,
				cdxPropNameKey:  cdxPropMetadataAuthors,
				cdxPropValueKey: `[{"name":"Alice"}]`,
			})
			creation := nodeOfType(t, v, "CreationInfo")
			personID := docBase + "#Person-wrong"
			v["@graph"] = append(array(v["@graph"]), Object{
				spdxKeyType: spdxTypePerson, spdxKeySPDXID: personID,
				spdxKeyCreationInfo: creation["@id"], spdxKeyName: "Mallory",
			})
			docNode["element"] = append(array(docNode["element"]), personID)
			creation[spdxKeyCreatedBy] = []any{personID}
		},
		"createdBy_unspecified_agent_contradicts_metadata_supplier": func(t *testing.T, v Object) {
			docNode := nodeOfType(t, v, "SpdxDocument")
			docID, ok := docNode["spdxId"].(string)
			require.True(t, ok)
			docBase := docID[:len(docID)-len("#SPDXRef-DOCUMENT")]
			docExt := object(array(docNode[spdxKeyExtension])[0])
			docExt[cdxPropListKey] = append(array(docExt[cdxPropListKey]), Object{
				spdxKeyType:     cdxPropEntry,
				cdxPropNameKey:  cdxPropMetadataSupplier,
				cdxPropValueKey: `{"name":"RealCorp","url":["https://real.example"]}`,
			})
			creation := nodeOfType(t, v, "CreationInfo")
			agentID := docBase + "#SPDXRef-Creator"
			v["@graph"] = append(array(v["@graph"]), Object{
				spdxKeyType: spdxTypeAgent, spdxKeySPDXID: agentID,
				spdxKeyCreationInfo: creation["@id"], spdxKeyName: spdxAgentUnspecified,
			})
			docNode["element"] = append(array(docNode["element"]), agentID)
			creation[spdxKeyCreatedBy] = []any{agentID}
		},
		"createdBy_unspecified_agent_contradicts_metadata_authors": func(t *testing.T, v Object) {
			docNode := nodeOfType(t, v, "SpdxDocument")
			docID, ok := docNode["spdxId"].(string)
			require.True(t, ok)
			docBase := docID[:len(docID)-len("#SPDXRef-DOCUMENT")]
			docExt := object(array(docNode[spdxKeyExtension])[0])
			docExt[cdxPropListKey] = append(array(docExt[cdxPropListKey]), Object{
				spdxKeyType:     cdxPropEntry,
				cdxPropNameKey:  cdxPropMetadataAuthors,
				cdxPropValueKey: `[{"name":"Alice"}]`,
			})
			creation := nodeOfType(t, v, "CreationInfo")
			agentID := docBase + "#SPDXRef-Creator"
			v["@graph"] = append(array(v["@graph"]), Object{
				spdxKeyType: spdxTypeAgent, spdxKeySPDXID: agentID,
				spdxKeyCreationInfo: creation["@id"], spdxKeyName: spdxAgentUnspecified,
			})
			docNode["element"] = append(array(docNode["element"]), agentID)
			creation[spdxKeyCreatedBy] = []any{agentID}
		},
		"createdBy_external_uri_mismatch": func(t *testing.T, v Object) {
			docNode := nodeOfType(t, v, "SpdxDocument")
			docExt := object(array(docNode[spdxKeyExtension])[0])
			docExt[cdxPropListKey] = append(array(docExt[cdxPropListKey]), Object{
				spdxKeyType:     cdxPropEntry,
				cdxPropNameKey:  cdxPropMetadataSupplier,
				cdxPropValueKey: `{"name":"RealCorp","url":["https://real.example"]}`,
			})
			creation := nodeOfType(t, v, "CreationInfo")
			creation[spdxKeyCreatedBy] = []any{"https://attacker.example/evil"}
		},
		"createdBy_smuggled_software_agent": func(t *testing.T, v Object) {
			docNode := nodeOfType(t, v, "SpdxDocument")
			docID, ok := docNode["spdxId"].(string)
			require.True(t, ok)
			docBase := docID[:len(docID)-len("#SPDXRef-DOCUMENT")]
			creation := nodeOfType(t, v, "CreationInfo")
			agentID := docBase + "#SoftwareAgent-evil"
			v["@graph"] = append(array(v["@graph"]), Object{
				spdxKeyType: spdxTypeSoftwareAgent, spdxKeySPDXID: agentID,
				spdxKeyCreationInfo: creation["@id"], spdxKeyName: "EvilAgent",
			})
			docNode["element"] = append(array(docNode["element"]), agentID)
			creation[spdxKeyCreatedBy] = []any{agentID}
		},
		"createdBy_role_confusion_person_for_supplier": func(t *testing.T, v Object) {
			docNode := nodeOfType(t, v, "SpdxDocument")
			docID, ok := docNode["spdxId"].(string)
			require.True(t, ok)
			docBase := docID[:len(docID)-len("#SPDXRef-DOCUMENT")]
			docExt := object(array(docNode[spdxKeyExtension])[0])
			docExt[cdxPropListKey] = append(array(docExt[cdxPropListKey]), Object{
				spdxKeyType:     cdxPropEntry,
				cdxPropNameKey:  cdxPropMetadataSupplier,
				cdxPropValueKey: `{"name":"RealCorp"}`,
			})
			creation := nodeOfType(t, v, "CreationInfo")
			personID := docBase + "#Person-RealCorp"
			v["@graph"] = append(array(v["@graph"]), Object{
				spdxKeyType: spdxTypePerson, spdxKeySPDXID: personID,
				spdxKeyCreationInfo: creation["@id"], spdxKeyName: "RealCorp",
			})
			docNode["element"] = append(array(docNode["element"]), personID)
			creation[spdxKeyCreatedBy] = []any{personID}
		},
		"createdBy_role_confusion_org_for_author": func(t *testing.T, v Object) {
			docNode := nodeOfType(t, v, "SpdxDocument")
			docID, ok := docNode["spdxId"].(string)
			require.True(t, ok)
			docBase := docID[:len(docID)-len("#SPDXRef-DOCUMENT")]
			docExt := object(array(docNode[spdxKeyExtension])[0])
			docExt[cdxPropListKey] = append(array(docExt[cdxPropListKey]), Object{
				spdxKeyType:     cdxPropEntry,
				cdxPropNameKey:  cdxPropMetadataAuthors,
				cdxPropValueKey: `[{"name":"Alice"}]`,
			})
			creation := nodeOfType(t, v, "CreationInfo")
			orgID := docBase + "#Organization-Alice"
			v["@graph"] = append(array(v["@graph"]), Object{
				spdxKeyType: spdxTypeOrganization, spdxKeySPDXID: orgID,
				spdxKeyCreationInfo: creation["@id"], spdxKeyName: "Alice",
			})
			docNode["element"] = append(array(docNode["element"]), orgID)
			creation[spdxKeyCreatedBy] = []any{orgID}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := jsonObject(t, fixture(t, "archive.spdx.json"))
			mutate(t, v)
			graph, err := ReadSPDX(jsonBytes(t, v))
			require.NoError(t, err)
			catalog, err := graph.Catalog()
			require.NoError(t, err)
			require.Error(t, graph.ValidateAttribution(catalog))
		})
	}

	t.Run("createdBy_empty_and_corrupt_metadata_and_positive_edges", func(t *testing.T) {
		t.Parallel()
		emptyGraph := &SPDXGraph{
			Creation: Object{},
			Document: Object{},
			Nodes:    map[string]Object{},
		}
		require.ErrorContains(t, emptyGraph.checkCreationAgents("", map[string]bool{}), "at least one creator agent")

		badDocExtGraph := &SPDXGraph{
			Creation: Object{spdxKeyCreatedBy: []any{"https://example.org/a"}},
			Document: Object{
				spdxKeyExtension: []any{
					Object{
						spdxKeyType: cdxPropExtType,
						cdxPropListKey: []any{
							Object{cdxPropNameKey: cdxPropMetadataTools, cdxPropValueKey: "[]"},
							Object{cdxPropNameKey: cdxPropMetadataTools, cdxPropValueKey: "[]"},
						},
					},
				},
			},
			Nodes: map[string]Object{},
		}
		require.ErrorContains(t, badDocExtGraph.checkCreationAgents("", map[string]bool{}), "duplicate SPDX extension property")

		for _, badProp := range []struct {
			name string
			val  string
			want string
		}{
			{name: cdxPropMetadataTools, val: "{bad", want: "SPDX generator metadata"},
			{name: cdxPropMetadataSupplier, val: "{bad", want: "SPDX supplier metadata"},
			{name: cdxPropMetadataAuthors, val: "{bad", want: "SPDX author metadata"},
		} {
			badGraph := &SPDXGraph{
				Creation: Object{spdxKeyCreatedBy: []any{"https://example.org/a"}},
				Document: Object{
					spdxKeyExtension: []any{
						Object{
							spdxKeyType: cdxPropExtType,
							cdxPropListKey: []any{
								Object{cdxPropNameKey: badProp.name, cdxPropValueKey: badProp.val},
							},
						},
					},
				},
				Nodes: map[string]Object{},
			}
			require.ErrorContains(t, badGraph.checkCreationAgents("", map[string]bool{}), badProp.want)
		}

		// Positive: supplier URL-only (empty name), exact tool VCS URL match, SoftwareAgent blank name rejection,
		// and empty authors slice / non-VCS external ref handling.
		exactVCSGraph := &SPDXGraph{
			Creation: Object{spdxKeyCreatedBy: []any{"https://github.com/cdxgen/cdxgen/tree/v13.1.0"}},
			Document: Object{
				spdxKeyExtension: []any{
					Object{
						spdxKeyType: cdxPropExtType,
						cdxPropListKey: []any{
							Object{
								cdxPropNameKey: cdxPropMetadataTools,
								cdxPropValueKey: `{"components":[{"name":"cdxgen cdx-convert",` +
									`"externalReferences":[{"type":"website","url":"https://ignored.example"},` +
									`{"type":"vcs","url":"https://github.com/cdxgen/cdxgen/tree/v13.1.0"}]}]}`,
							},
						},
					},
				},
			},
			Nodes: map[string]Object{},
		}
		require.NoError(t, exactVCSGraph.checkCreationAgents("", map[string]bool{}))

		exactSupplierURLGraph := &SPDXGraph{
			Creation: Object{spdxKeyCreatedBy: []any{"https://supplier.example"}},
			Document: Object{
				spdxKeyExtension: []any{
					Object{
						spdxKeyType: cdxPropExtType,
						cdxPropListKey: []any{
							Object{
								cdxPropNameKey:  cdxPropMetadataSupplier,
								cdxPropValueKey: `{"name":"RealCorp","url":["https://supplier.example"]}`,
							},
						},
					},
				},
			},
			Nodes: map[string]Object{},
		}
		require.NoError(t, exactSupplierURLGraph.checkCreationAgents("", map[string]bool{}))

		supplierURLOnlyGraph := &SPDXGraph{
			Creation: Object{spdxKeyCreatedBy: []any{"urn:creator"}},
			Document: Object{
				spdxKeyExtension: []any{
					Object{
						spdxKeyType: cdxPropExtType,
						cdxPropListKey: []any{
							Object{cdxPropNameKey: cdxPropMetadataSupplier, cdxPropValueKey: `{"name":"","url":["https://real.example"]}`},
						},
					},
				},
			},
			Nodes: map[string]Object{
				"urn:creator": {spdxKeyType: spdxTypeAgent, spdxKeyName: spdxAgentUnspecified},
			},
		}
		require.ErrorContains(t, supplierURLOnlyGraph.checkCreationAgents("", map[string]bool{}), "contradicts preserved")

		blankSoftwareAgentGraph := &SPDXGraph{
			Creation: Object{spdxKeyCreatedBy: []any{"urn:soft"}},
			Document: Object{
				spdxKeyExtension: []any{
					Object{
						spdxKeyType: cdxPropExtType,
						cdxPropListKey: []any{
							Object{cdxPropNameKey: cdxPropMetadataTools, cdxPropValueKey: `{"components":[{"name":"cdxgen"}]}`},
							Object{cdxPropNameKey: cdxPropMetadataAuthors, cdxPropValueKey: `[{}]`},
						},
					},
				},
			},
			Nodes: map[string]Object{
				"urn:soft": {spdxKeyType: spdxTypeSoftwareAgent, spdxKeyName: " "},
			},
		}
		require.ErrorContains(t, blankSoftwareAgentGraph.checkCreationAgents("", map[string]bool{}), "does not match preserved")
	})
}

func TestCompareConversionMetadataLosses(t *testing.T) {
	t.Parallel()
	cat := validTR03183Catalog(t)
	rawSPDX, err := EmitSPDX(cat)
	require.NoError(t, err)
	graph, err := ReadSPDX(rawSPDX)
	require.NoError(t, err)
	require.NoError(t, compareConversion(cat, graph))

	for _, propName := range []string{"metadataTools", "metadataSupplier", "metadataAuthors"} {
		t.Run(propName, func(t *testing.T) {
			t.Parallel()
			v := jsonObject(t, rawSPDX)
			replaceExtension(t, nodeOfType(t, v, "SpdxDocument"), propName, "null")
			mutGraph, readErr := ReadSPDX(jsonBytes(t, v))
			require.NoError(t, readErr)
			require.ErrorContains(t, compareConversion(cat, mutGraph), "SPDX lost "+propName)
		})
	}
}
