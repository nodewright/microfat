package sbom

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testBinaryOS   = "linux"
	testBinaryArch = "amd64"
)

func digestFor(label string) string {
	sum := sha256.Sum256([]byte(label))
	return hex.EncodeToString(sum[:])
}

func TestEmitSPDXRoundTripWithArchiveFixture(t *testing.T) {
	t.Parallel()

	catalog, err := ReadCycloneDX(fixture(t, "archive.cdx.json"))
	require.NoError(t, err)

	spdxBytes, err := EmitSPDX(catalog)
	require.NoError(t, err)

	graph, err := ReadSPDX(spdxBytes)
	require.NoError(t, err)

	recovered, err := graph.Catalog()
	require.NoError(t, err)
	require.NoError(t, graph.ValidateAttribution(recovered))
	assert.Equal(t, catalog.Root, recovered.Root)
	assert.Equal(t, catalog.Depends, recovered.Depends)
	assert.Len(t, graph.Edges["contains"], len(catalog.Contains))
	assert.Len(t, graph.Edges["hasDeclaredLicense"], 8)

	// Text-only license node branch
	licTextCatalog, err := ReadCycloneDX(fixture(t, "archive.cdx.json"))
	require.NoError(t, err)
	root := licTextCatalog.Components[licTextCatalog.Root]
	root.Licenses = &cdx.Licenses{{
		License: &cdx.License{
			Name: "Custom Notice",
			Text: &cdx.AttachedText{Content: "Custom License Body"},
		},
	}}
	licTextCatalog.Components[licTextCatalog.Root] = root
	licTextCatalog.BOM.Metadata.Component = &root
	licTextCatalog.BOM.SerialNumber = ""
	(*licTextCatalog.BOM.Metadata.Tools.Components)[0].Version = ""
	root.Description = "custom root description"
	// Unsupported external reference type on root is cleanly ignored when emitting SPDX.
	root.ExternalReferences = &[]cdx.ExternalReference{
		{Type: cdx.ERTypeWebsite, URL: "https://example.com"},
		{Type: cdx.ERTypeDistribution, URL: "https://example.com/dist"},
	}
	licTextCatalog.Components[licTextCatalog.Root] = root
	licTextCatalog.BOM.Metadata.Component = &root
	textSPDX, err := EmitSPDX(licTextCatalog)
	require.NoError(t, err)
	textGraph, err := ReadSPDX(textSPDX)
	require.NoError(t, err)
	_, err = textGraph.Catalog()
	require.NoError(t, err)

	// No-tools catalog and invalid timestamp SPDX schema error path
	noToolsCat, err := ReadCycloneDX(fixture(t, "archive.cdx.json"))
	require.NoError(t, err)
	noToolsCat.BOM.Metadata.Tools = nil
	noToolsSPDX, err := EmitSPDX(noToolsCat)
	require.NoError(t, err)
	assert.Contains(t, string(noToolsSPDX), "spdx-context")

	badTimeCat, err := ReadCycloneDX(fixture(t, "archive.cdx.json"))
	require.NoError(t, err)
	badTimeCat.BOM.Metadata.Timestamp = "not-a-timestamp"
	_, err = EmitSPDX(badTimeCat)
	require.ErrorContains(t, err, "self-validating generated SPDX 3.0.1")
}

func TestGenerateBinaryCycloneDXAndSPDXRoundTrip(t *testing.T) {
	t.Parallel()

	fixedTime := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	artifact := BinaryArtifact{
		FileName:        "myapp",
		AppName:         "myapp",
		TargetOS:        testBinaryOS,
		TargetArch:      testBinaryArch,
		ContainerFormat: "v3",
		BinarySHA256:    digestFor("fat-binary"),
		HasDrift:        false,
		Stub: StubInventory{
			Engine:       "rust-minimal",
			Impl:         "rust",
			Profile:      "minimal",
			SHA256:       digestFor("rust-stub"),
			Toolchain:    "rustc1.101.0",
			TargetTriple: "x86_64-unknown-linux-musl",
			BaselineTier: "v1",
			CrateVersion: testTR03183Version,
			Commit:       "deadbeef",
			RustDeps: []CrateDep{
				{Name: "libc", Version: "0.2.183"},
				{Name: "zrip-core", Version: "0.14.0"},
			},
		},
		Variants: []VariantInventory{
			{
				Level:            "v1",
				SHA256:           digestFor("variant-v1"),
				UncompressedSize: 2048,
				HasBuildInfo:     true,
				GoVersion:        "go1.27.4",
				MainPath:         "example.com/myapp/cmd/myapp",
				MainModule:       "example.com/myapp",
				MainVersion:      "v1.2.3",
				GOOS:             testBinaryOS,
				GOARCH:           testBinaryArch,
				GOAMD64:          "v1",
				Settings:         map[string]string{"GOOS": testBinaryOS, "GOARCH": testBinaryArch, "GOAMD64": "v1"},
				Deps: []ModuleDep{
					{Path: "example.com/shared", Version: "v0.3.0", Sum: "h1:shared"},
					{Path: "example.com/local", Version: "v0.0.0", ReplacePath: "./local", ReplaceVer: ""},
				},
			},
			{
				Level:            "v3",
				SHA256:           digestFor("variant-v3"),
				UncompressedSize: 2048,
				HasBuildInfo:     true,
				GoVersion:        "go1.27.4",
				MainPath:         "example.com/myapp/cmd/myapp",
				MainModule:       "example.com/myapp",
				MainVersion:      "v1.2.3",
				GOOS:             testBinaryOS,
				GOARCH:           testBinaryArch,
				GOAMD64:          "v3",
				Settings:         map[string]string{"GOOS": testBinaryOS, "GOARCH": testBinaryArch, "GOAMD64": "v3"},
				Deps: []ModuleDep{
					{Path: "example.com/shared", Version: "v0.3.0", Sum: "h1:shared"},
					{Path: "example.com/replaced", Version: "v1.0.0", ReplacePath: "example.com/fork", ReplaceVer: "v1.0.1"},
				},
			},
			{
				Level:            "v4",
				SHA256:           digestFor("variant-v4"),
				UncompressedSize: 1024,
				HasBuildInfo:     false,
			},
		},
	}
	meta := GeneratorMetadata{
		ToolName: "microfat",
		Version:  testTR03183Version,
		Commit:   "cafebabe",
		Created:  fixedTime,
	}

	cdxBytes1, err := GenerateBinaryCycloneDX(artifact, meta)
	require.NoError(t, err)
	cdxBytes2, err := GenerateBinaryCycloneDX(artifact, meta)
	require.NoError(t, err)
	assert.Equal(t, cdxBytes1, cdxBytes2)

	// CycloneDX 1.6 compatibility export validates offline, stays deterministic, and is rejected by 1.7 reader.
	cdx16Bytes1, err := GenerateBinaryCycloneDX16(artifact, meta)
	require.NoError(t, err)
	cdx16Bytes2, err := GenerateBinaryCycloneDX16(artifact, meta)
	require.NoError(t, err)
	assert.Equal(t, cdx16Bytes1, cdx16Bytes2)
	cat16, err := ReadCycloneDX16(cdx16Bytes1)
	require.NoError(t, err)
	assert.Equal(t, cdx.SpecVersion1_6, cat16.BOM.SpecVersion)
	assert.Equal(t, CycloneDX16Schema, cat16.BOM.JSONSchema)
	_, err = ReadCycloneDX(cdx16Bytes1)
	require.Error(t, err)
	_, err = ReadCycloneDX16(cdxBytes1)
	require.Error(t, err)

	cat, err := ReadCycloneDX(cdxBytes1)
	require.NoError(t, err)
	assert.Equal(t, "v1.2.3", cat.Components[cat.Root].Version)
	assert.Contains(t, cat.Contains[cat.Root], "stub")
	assert.Contains(t, cat.Contains[cat.Root], "variant-v1")
	assert.Contains(t, cat.Contains[cat.Root], "variant-v3")
	assert.Contains(t, cat.Contains[cat.Root], "variant-v4")
	assert.Len(t, cat.Depends["stub"], 2)
	assert.Len(t, cat.Depends["variant-v1"], 2)
	assert.Len(t, cat.Depends["variant-v3"], 2)
	assert.Empty(t, cat.Depends["variant-v4"])

	// Local replace omits PURL, upstream replace uses replacement coord PURL, crates use pkg:cargo
	var sawCargo, sawLocal, sawReplaced bool
	for _, comp := range cat.Components {
		if comp.Type != cdx.ComponentTypeLibrary {
			continue
		}
		if strings.HasPrefix(comp.BOMRef, "crate-") {
			sawCargo = true
			assert.Contains(t, comp.PackageURL, "pkg:cargo/")
		}
		if comp.Name == "./local" {
			sawLocal = true
			assert.Empty(t, comp.PackageURL)
		}
		if comp.Name == "example.com/fork" {
			sawReplaced = true
			assert.Equal(t, "pkg:golang/example.com/fork@v1.0.1", comp.PackageURL)
		}
	}
	assert.True(t, sawCargo && sawLocal && sawReplaced)

	// Embedded Rust variant crates and FDO metadata flow through all four SBOM formats.
	rustArtifact := BinaryArtifact{
		FileName:        "rustsvc",
		AppName:         "rustsvc",
		TargetOS:        testBinaryOS,
		TargetArch:      testBinaryArch,
		ContainerFormat: "v3",
		BinarySHA256:    digestFor("rustsvc-fat"),
		Stub:            artifact.Stub,
		Variants: []VariantInventory{{
			Level:       "v1",
			SHA256:      digestFor("rustsvc-v1"),
			HasRustDeps: true,
			MainVersion: "(devel)",
			RustDeps: []CrateDep{
				{Name: "serde", Version: "1.0.219", Source: "crates.io", Kind: "runtime"},
				{Name: "local-lib", Version: "0.1.0", Source: "local", Kind: "runtime"},
				artifact.Stub.RustDeps[0],
			},
			FDOPackageType:    "deb",
			FDOPackageName:    "rustsvc",
			FDOPackageVersion: "2.1.0",
		}},
	}
	for _, tc := range []struct {
		name string
		gen  func(BinaryArtifact, GeneratorMetadata) ([]byte, error)
	}{
		{"cdx17", GenerateBinaryCycloneDX},
		{"cdx16", GenerateBinaryCycloneDX16},
		{"spdx301", GenerateBinarySPDX},
		{"spdx23", GenerateBinarySPDX23},
	} {
		out, genErr := tc.gen(rustArtifact, meta)
		require.NoError(t, genErr, tc.name)
		outStr := string(out)
		assert.Contains(t, outStr, "pkg:cargo/serde@1.0.219", tc.name)
		assert.NotContains(t, outStr, "pkg:cargo/local-lib@", tc.name)
		assert.Contains(t, outStr, "local-workspace", tc.name)
		assert.Contains(t, outStr, "not available in Rust binary provenance", tc.name)
		assert.Contains(t, outStr, "microfat:fdo_package_name", tc.name)
		assert.Contains(t, outStr, "2.1.0", tc.name)
		if tc.name == "cdx17" {
			rustCat, readErr := ReadCycloneDX(out)
			require.NoError(t, readErr)
			assert.Equal(t, "2.1.0", rustCat.Components["variant-v1"].Version)
			assert.Equal(t, "pkg:generic/rustsvc-variant-v1@2.1.0", rustCat.Components["variant-v1"].PackageURL)
			var sawLocalCrate bool
			for _, comp := range rustCat.Components {
				if comp.Name == "local-lib" {
					sawLocalCrate = true
					assert.Empty(t, comp.PackageURL)
					require.NotNil(t, comp.Supplier)
					assert.Equal(t, "local-workspace", comp.Supplier.Name)
					props, pErr := Properties(comp)
					require.NoError(t, pErr)
					assert.Equal(t, "local", props["microfat:crate_source"])
					assert.Equal(t, "runtime", props["microfat:crate_kind"])
				}
			}
			assert.True(t, sawLocalCrate)
		}
	}

	spdxBytes1, err := GenerateBinarySPDX(artifact, meta)
	require.NoError(t, err)
	spdxBytes2, err := GenerateBinarySPDX(artifact, meta)
	require.NoError(t, err)
	assert.Equal(t, spdxBytes1, spdxBytes2)

	graph, err := ReadSPDX(spdxBytes1)
	require.NoError(t, err)
	recovered, err := graph.Catalog()
	require.NoError(t, err)
	assert.Equal(t, cat.Root, recovered.Root)
	assert.Equal(t, len(cat.Components), len(recovered.Components))
	assert.Equal(t, cat.Contains[cat.Root], recovered.Contains[cat.Root])
	assert.Equal(t, cat.Depends["stub"], recovered.Depends["stub"])
	assert.Equal(t, cat.Depends["variant-v1"], recovered.Depends["variant-v1"])
	assert.Equal(t, cat.Depends["variant-v3"], recovered.Depends["variant-v3"])

	// Exercise Go stub inventory, fallback names/versions/timestamp, empty ToolName/Version,
	// mixed variant versions, and same-fragment sanitization.
	goArtifact := BinaryArtifact{
		AppName:         "fallback-app",
		TargetOS:        testBinaryOS,
		TargetArch:      "arm64",
		ContainerFormat: "v2",
		BinarySHA256:    digestFor("go-fat"),
		Stub: StubInventory{
			Engine:      "go-full",
			Impl:        "go",
			Profile:     "full",
			Toolchain:   "go1.27.4",
			MainPath:    "example.com/stub",
			MainModule:  "example.com/stub",
			MainVersion: "v0.4.1",
			GoDeps:      []ModuleDep{{Path: "golang.org/x/sys", Version: "v0.30.0"}},
		},
		Variants: []VariantInventory{
			{Level: "v8.0", SHA256: digestFor("v80"), HasBuildInfo: true, MainVersion: "v1.0.0"},
			{Level: "v8+0", SHA256: digestFor("v8plus0"), HasBuildInfo: true, MainVersion: "v2.0.0"},
		},
	}
	goCDX, err := GenerateBinaryCycloneDX(goArtifact, GeneratorMetadata{})
	require.NoError(t, err)
	goCat, err := ReadCycloneDX(goCDX)
	require.NoError(t, err)
	assert.Equal(t, "", goCat.Components[goCat.Root].Version)
	goSPDX, err := GenerateBinarySPDX(goArtifact, GeneratorMetadata{})
	require.NoError(t, err)
	_, err = ReadSPDX(goSPDX)
	require.NoError(t, err)

	// Empty FileName, empty AppName, and empty Stub.Engine fallback
	anonArtifact := goArtifact
	anonArtifact.AppName = ""
	anonArtifact.Stub.Engine = ""
	anonArtifact.Variants = []VariantInventory{{Level: "v8.0", SHA256: digestFor("v80")}}
	anonCDX, err := GenerateBinaryCycloneDX(anonArtifact, GeneratorMetadata{})
	require.NoError(t, err)
	anonCat, err := ReadCycloneDX(anonCDX)
	require.NoError(t, err)
	assert.Equal(t, "microfat-binary", anonCat.Components[anonCat.Root].Name)
	assert.Equal(t, "variant-v8.0", anonCat.Components["variant-v8.0"].Name)

	// assignSPDXIDs duplicate sanitized fragments, empty fragment, reserved DOCUMENT/Creator IDs,
	// and pre-suffixed collision pairs must emit globally unique SPDX IDs.
	refs := []string{"", "v8.0", "v8+0", "v8/0", "v8-0-1", "DOCUMENT", "DOCUMENT-1", "Creator", "Creator-1"}
	mapped := assignSPDXIDs("urn:microfat:spdx:test", refs)
	assert.Equal(t, "urn:microfat:spdx:test#SPDXRef-component", mapped[""])
	assert.NotEqual(t, "urn:microfat:spdx:test#SPDXRef-DOCUMENT", mapped["DOCUMENT"])
	assert.NotEqual(t, "urn:microfat:spdx:test#SPDXRef-Creator", mapped["Creator"])
	uniqueVals := map[string]struct{}{}
	for _, id := range mapped {
		assert.NotContains(t, uniqueVals, id, "assignSPDXIDs must never emit duplicate SPDX IDs")
		uniqueVals[id] = struct{}{}
	}
	assert.Len(t, uniqueVals, len(refs))

	// EmitSPDX avoids collisions when component bom-refs match reserved/emitted internal ID patterns.
	collisionCat, err := ReadCycloneDX(fixture(t, "archive.cdx.json"))
	require.NoError(t, err)
	for _, ref := range []string{"DOCUMENT", "DOCUMENT-1", "Creator", "Creator-1", "DOCUMENT-microfat-tool-1"} {
		collisionCat.Components[ref] = cdx.Component{BOMRef: ref, Type: cdx.ComponentTypeLibrary, Name: ref, Version: "1.0.0"}
	}
	collisionSPDX, err := EmitSPDX(collisionCat)
	require.NoError(t, err)
	_, err = ReadSPDX(collisionSPDX)
	require.NoError(t, err)

	// binarySerialUUID length-prefixes supplier fields to avoid delimiter collision.
	uuidA := binarySerialUUID(digestFor("s"), GeneratorMetadata{
		SupplierName: "a\nb", SupplierURL: "c",
	})
	uuidB := binarySerialUUID(digestFor("s"), GeneratorMetadata{
		SupplierName: "a", SupplierURL: "b\nc",
	})
	assert.NotEqual(t, uuidA, uuidB)
}

func TestBinarySBOMAndEmitSPDXErrorPaths(t *testing.T) {
	t.Parallel()

	base := BinaryArtifact{
		FileName:     "app",
		BinarySHA256: digestFor("ok"),
		Variants:     []VariantInventory{{Level: "v1", SHA256: digestFor("v1")}},
	}
	meta := GeneratorMetadata{Created: time.Now().UTC()}

	badBinary := base
	badBinary.BinarySHA256 = "not-sha256"
	_, err := GenerateBinaryCycloneDX(badBinary, meta)
	require.ErrorContains(t, err, "invalid binary sha256")
	_, err = GenerateBinarySPDX(badBinary, meta)
	require.Error(t, err)

	badHexLen := base
	badHexLen.BinarySHA256 = strings.Repeat("Z", 64)
	_, err = GenerateBinaryCycloneDX(badHexLen, meta)
	require.ErrorContains(t, err, "invalid binary sha256")

	badStub := base
	badStub.Stub.SHA256 = "bad-stub"
	_, err = GenerateBinaryCycloneDX(badStub, meta)
	require.ErrorContains(t, err, "invalid stub sha256")

	noVars := base
	noVars.Variants = nil
	_, err = GenerateBinaryCycloneDX(noVars, meta)
	require.ErrorContains(t, err, "at least one embedded variant")

	emptyLevel := base
	emptyLevel.Variants = []VariantInventory{{Level: "", SHA256: digestFor("v1")}}
	_, err = GenerateBinaryCycloneDX(emptyLevel, meta)
	require.ErrorContains(t, err, "variant level cannot be empty")

	badVarHash := base
	badVarHash.Variants = []VariantInventory{{Level: "v1", SHA256: "short"}}
	_, err = GenerateBinaryCycloneDX(badVarHash, meta)
	require.ErrorContains(t, err, "invalid variant v1 sha256")

	// EmitSPDX validation errors
	_, err = EmitSPDX(nil)
	require.Error(t, err)

	_, err = EmitSPDX(&Catalog{BOM: cdx.NewBOM(), Root: "absent", Components: map[string]cdx.Component{}})
	require.Error(t, err)

	cat, err := ReadCycloneDX(fixture(t, "archive.cdx.json"))
	require.NoError(t, err)
	cat.Root = "missing-root"
	_, err = EmitSPDX(cat)
	require.ErrorContains(t, err, "missing root component")

	badLicCat, err := ReadCycloneDX(fixture(t, "archive.cdx.json"))
	require.NoError(t, err)
	root := badLicCat.Components[badLicCat.Root]
	root.Licenses = &cdx.Licenses{{License: &cdx.License{Name: "Empty"}}}
	badLicCat.Components[badLicCat.Root] = root
	_, err = EmitSPDX(badLicCat)
	require.Error(t, err)
}

func TestBinarySBOMMarshalErrors(t *testing.T) {
	artifact := BinaryArtifact{
		FileName:     "app",
		BinarySHA256: digestFor("ok"),
		Variants: []VariantInventory{{
			Level:    "v1",
			SHA256:   digestFor("v1"),
			Settings: map[string]string{"GOOS": testBinaryOS},
		}},
	}
	meta := GeneratorMetadata{Created: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)}

	t.Run("variant_settings_marshal_error", func(t *testing.T) {
		orig := marshalJSONFunc
		t.Cleanup(func() { marshalJSONFunc = orig })
		marshalJSONFunc = func(any) ([]byte, error) {
			return nil, errors.New("injected settings marshal error")
		}

		_, err := GenerateBinaryCycloneDX(artifact, meta)
		require.ErrorContains(t, err, "marshaling variant v1 build settings")
		require.ErrorContains(t, err, "injected settings marshal error")
	})

	t.Run("cyclonedx_bom_marshal_error", func(t *testing.T) {
		orig := marshalIndentJSONFunc
		t.Cleanup(func() { marshalIndentJSONFunc = orig })
		marshalIndentJSONFunc = func(any, string, string) ([]byte, error) {
			return nil, errors.New("injected cdx marshal error")
		}

		_, err := GenerateBinaryCycloneDX(artifact, meta)
		require.ErrorContains(t, err, "marshaling CycloneDX 1.7 SBOM")
		require.ErrorContains(t, err, "injected cdx marshal error")
	})

	t.Run("spdx_document_marshal_error", func(t *testing.T) {
		cat, err := ReadCycloneDX(fixture(t, "archive.cdx.json"))
		require.NoError(t, err)

		orig := marshalIndentJSONFunc
		t.Cleanup(func() { marshalIndentJSONFunc = orig })
		marshalIndentJSONFunc = func(any, string, string) ([]byte, error) {
			return nil, errors.New("injected spdx marshal error")
		}

		_, err = EmitSPDX(cat)
		require.ErrorContains(t, err, "marshaling SPDX 3.0.1 document")
		require.ErrorContains(t, err, "injected spdx marshal error")
	})

	t.Run("cyclonedx_self_validation_error", func(t *testing.T) {
		orig := readGeneratedCycloneDX
		t.Cleanup(func() { readGeneratedCycloneDX = orig })
		readGeneratedCycloneDX = func([]byte) (*Catalog, error) {
			return nil, errors.New("injected cdx validation error")
		}

		_, err := GenerateBinaryCycloneDX(artifact, meta)
		require.ErrorContains(t, err, "self-validating generated CycloneDX 1.7 SBOM")
		require.ErrorContains(t, err, "injected cdx validation error")
	})
}

func TestBinarySBOMAttributionFirstPartyVsThirdPartyAndExplicitSupplier(t *testing.T) {
	t.Parallel()

	fixedTime := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	const (
		toolName       = "microfat"
		toolVersion    = "0.5.1"
		thirdPartyApp  = "payments"
		thirdPartyFile = "payments.fat"
		thirdPartyMod  = "github.com/acme/payments"
		thirdPartyVer  = "v2.0.0"
		acmeCorp       = "Acme Corp"
		acmeExampleURL = "https://acme.example"
	)
	baseStub := StubInventory{
		Engine:       "rust-minimal",
		Impl:         "rust",
		Profile:      "minimal",
		SHA256:       digestFor("stub"),
		CrateVersion: toolVersion,
	}

	t.Run("third_party_does_not_fabricate_nodewright_attribution", func(t *testing.T) {
		t.Parallel()
		artifact := BinaryArtifact{
			FileName:        thirdPartyFile,
			AppName:         thirdPartyApp,
			TargetOS:        testBinaryOS,
			TargetArch:      testBinaryArch,
			ContainerFormat: "v2",
			BinarySHA256:    digestFor("third-party-fat"),
			Stub:            baseStub,
			Variants: []VariantInventory{{
				Level:        "v1",
				SHA256:       digestFor("third-party-v1"),
				HasBuildInfo: true,
				MainModule:   thirdPartyMod,
				MainVersion:  thirdPartyVer,
			}},
		}
		meta := GeneratorMetadata{ToolName: toolName, Version: toolVersion, Created: fixedTime}

		cdxBytes, err := GenerateBinaryCycloneDX(artifact, meta)
		require.NoError(t, err)
		cat, err := ReadCycloneDX(cdxBytes)
		require.NoError(t, err)

		assert.Nil(t, cat.BOM.Metadata.Supplier, "third-party SBOM must not stamp nodewright as document supplier")
		assert.Nil(t, cat.BOM.Metadata.Authors, "third-party SBOM must not stamp nodewright as document author")
		root := cat.Components[cat.Root]
		assert.Nil(t, root.Supplier, "third-party root must not stamp nodewright as supplier")
		assert.Nil(t, root.ExternalReferences, "third-party root must not stamp microfat URL as website")
		assert.Nil(t, cat.Components["variant-v1"].Supplier, "third-party variant must not stamp nodewright")
		require.NotNil(t, cat.Components["stub"].Supplier)
		assert.Equal(t, DefaultSupplierName, cat.Components["stub"].Supplier.Name)

		spdxBytes, err := GenerateBinarySPDX(artifact, meta)
		require.NoError(t, err)
		graph, err := ReadSPDX(spdxBytes)
		require.NoError(t, err)
		createdBy, ok := graph.Creation["createdBy"].([]any)
		require.True(t, ok)
		require.Len(t, createdBy, 1)
		creatorID, ok := createdBy[0].(string)
		require.True(t, ok)
		assert.Contains(t, creatorID, "#SPDXRef-Creator")
		assert.NotContains(t, creatorID, DefaultSupplierURL)
		creatorNode := graph.Nodes[creatorID]
		require.NotNil(t, creatorNode, "local #SPDXRef-Creator fragment must resolve to an Agent node in @graph")
		assert.Equal(t, "Agent", creatorNode["type"])
		recovered, err := graph.Catalog()
		require.NoError(t, err)
		assert.Nil(t, recovered.Components[recovered.Root].Supplier)
		assert.Nil(t, recovered.Components["variant-v1"].Supplier)
		require.NotNil(t, recovered.Components["stub"].Supplier)
		assert.Equal(t, DefaultSupplierName, recovered.Components["stub"].Supplier.Name)
	})

	t.Run("first_party_microfat_preserves_nodewright_attribution", func(t *testing.T) {
		t.Parallel()
		artifact := BinaryArtifact{
			FileName:        toolName,
			AppName:         toolName,
			TargetOS:        testBinaryOS,
			TargetArch:      testBinaryArch,
			ContainerFormat: "v2",
			BinarySHA256:    digestFor("first-party-fat"),
			Stub:            baseStub,
			Variants: []VariantInventory{{
				Level:        "v1",
				SHA256:       digestFor("first-party-v1"),
				HasBuildInfo: true,
				MainModule:   "github.com/nodewright/microfat",
				MainVersion:  "v0.5.1",
			}},
		}
		meta := GeneratorMetadata{ToolName: toolName, Version: toolVersion, Created: fixedTime}

		cdxBytes, err := GenerateBinaryCycloneDX(artifact, meta)
		require.NoError(t, err)
		cat, err := ReadCycloneDX(cdxBytes)
		require.NoError(t, err)

		require.NotNil(t, cat.BOM.Metadata.Supplier)
		assert.Equal(t, DefaultSupplierName, cat.BOM.Metadata.Supplier.Name)
		require.NotNil(t, cat.Components[cat.Root].Supplier)
		assert.Equal(t, DefaultSupplierName, cat.Components[cat.Root].Supplier.Name)
		require.NotNil(t, cat.Components[cat.Root].ExternalReferences)
		assert.Equal(t, DefaultSupplierURL, (*cat.Components[cat.Root].ExternalReferences)[0].URL)
		require.NotNil(t, cat.Components["variant-v1"].Supplier)
		assert.Equal(t, DefaultSupplierName, cat.Components["variant-v1"].Supplier.Name)
	})

	t.Run("explicit_supplier_flags_apply_to_third_party_while_stub_stays_first_party", func(t *testing.T) {
		t.Parallel()
		artifact := BinaryArtifact{
			FileName:        thirdPartyFile,
			AppName:         thirdPartyApp,
			TargetOS:        testBinaryOS,
			TargetArch:      testBinaryArch,
			ContainerFormat: "v2",
			BinarySHA256:    digestFor("explicit-supplier-fat"),
			Stub:            baseStub,
			Variants: []VariantInventory{{
				Level:        "v1",
				SHA256:       digestFor("explicit-supplier-v1"),
				HasBuildInfo: true,
				MainModule:   thirdPartyMod,
				MainVersion:  thirdPartyVer,
			}},
		}
		meta := GeneratorMetadata{
			ToolName:     toolName,
			Version:      toolVersion,
			Created:      fixedTime,
			SupplierName: acmeCorp,
			SupplierURL:  acmeExampleURL,
		}

		cdxBytes, err := GenerateBinaryCycloneDX(artifact, meta)
		require.NoError(t, err)
		cat, err := ReadCycloneDX(cdxBytes)
		require.NoError(t, err)

		require.NotNil(t, cat.BOM.Metadata.Supplier)
		assert.Equal(t, acmeCorp, cat.BOM.Metadata.Supplier.Name)
		require.NotNil(t, cat.Components[cat.Root].Supplier)
		assert.Equal(t, acmeCorp, cat.Components[cat.Root].Supplier.Name)
		require.NotNil(t, cat.Components[cat.Root].ExternalReferences)
		assert.Equal(t, acmeExampleURL, (*cat.Components[cat.Root].ExternalReferences)[0].URL)
		require.NotNil(t, cat.Components["variant-v1"].Supplier)
		assert.Equal(t, acmeCorp, cat.Components["variant-v1"].Supplier.Name)
		require.NotNil(t, cat.Components["stub"].Supplier)
		assert.Equal(t, DefaultSupplierName, cat.Components["stub"].Supplier.Name)

		spdxBytes, err := GenerateBinarySPDX(artifact, meta)
		require.NoError(t, err)
		graph, err := ReadSPDX(spdxBytes)
		require.NoError(t, err)
		assert.Equal(t, []any{acmeExampleURL}, graph.Creation["createdBy"])
	})

	t.Run("explicit_supplier_name_only_and_url_only", func(t *testing.T) {
		t.Parallel()
		artifact := BinaryArtifact{
			FileName:        thirdPartyFile,
			AppName:         thirdPartyApp,
			TargetOS:        testBinaryOS,
			TargetArch:      testBinaryArch,
			ContainerFormat: "v2",
			BinarySHA256:    digestFor("supplier-partial-fat"),
			Stub:            baseStub,
			Variants: []VariantInventory{{
				Level:        "v1",
				SHA256:       digestFor("supplier-partial-v1"),
				HasBuildInfo: true,
				MainModule:   thirdPartyMod,
				MainVersion:  thirdPartyVer,
			}},
		}

		// Name only without URL must not fall back to nodewright/microfat in SPDX createdBy.
		nameOnlyMeta := GeneratorMetadata{ToolName: toolName, Version: toolVersion, Created: fixedTime, SupplierName: acmeCorp}
		spdxNameOnly, err := GenerateBinarySPDX(artifact, nameOnlyMeta)
		require.NoError(t, err)
		nameOnlyGraph, err := ReadSPDX(spdxNameOnly)
		require.NoError(t, err)
		createdBy, ok := nameOnlyGraph.Creation["createdBy"].([]any)
		require.True(t, ok)
		require.Len(t, createdBy, 1)
		creatorID, ok := createdBy[0].(string)
		require.True(t, ok)
		assert.Contains(t, creatorID, "#SPDXRef-Creator")
		assert.NotContains(t, creatorID, DefaultSupplierURL)
		creatorNode := nameOnlyGraph.Nodes[creatorID]
		require.NotNil(t, creatorNode, "supplier-name-only #SPDXRef-Creator must resolve to an Organization node")
		assert.Equal(t, "Organization", creatorNode["type"])
		assert.Equal(t, acmeCorp, creatorNode["name"])

		// Distinct supplier metadata must produce a distinct deterministic serialNumber.
		noSupCDX, err := GenerateBinaryCycloneDX(artifact, GeneratorMetadata{ToolName: toolName, Version: toolVersion, Created: fixedTime})
		require.NoError(t, err)
		noSupCat, err := ReadCycloneDX(noSupCDX)
		require.NoError(t, err)
		nameOnlyCDX, err := GenerateBinaryCycloneDX(artifact, nameOnlyMeta)
		require.NoError(t, err)
		nameOnlyCat, err := ReadCycloneDX(nameOnlyCDX)
		require.NoError(t, err)
		assert.NotEqual(t, noSupCat.BOM.SerialNumber, nameOnlyCat.BOM.SerialNumber)

		// URL only without Name defaults supplier Name to the trimmed URL.
		urlOnlyMeta := GeneratorMetadata{
			ToolName: toolName, Version: toolVersion, Created: fixedTime, SupplierURL: " " + acmeExampleURL + " ",
		}
		cdxURLOnly, err := GenerateBinaryCycloneDX(artifact, urlOnlyMeta)
		require.NoError(t, err)
		catURLOnly, err := ReadCycloneDX(cdxURLOnly)
		require.NoError(t, err)
		require.NotNil(t, catURLOnly.BOM.Metadata.Supplier)
		assert.Equal(t, acmeExampleURL, catURLOnly.BOM.Metadata.Supplier.Name)
		require.NotNil(t, catURLOnly.BOM.Metadata.Supplier.URL)
		assert.Equal(t, []string{acmeExampleURL}, *catURLOnly.BOM.Metadata.Supplier.URL)
	})

	t.Run("non_release_tr03183_rejects_blank_present_supplier_names", func(t *testing.T) {
		t.Parallel()
		artifact := BinaryArtifact{
			FileName:        thirdPartyFile,
			AppName:         thirdPartyApp,
			TargetOS:        testBinaryOS,
			TargetArch:      testBinaryArch,
			ContainerFormat: "v2",
			BinarySHA256:    digestFor("blank-supplier-fat"),
			Stub:            baseStub,
			Variants: []VariantInventory{{
				Level:        "v1",
				SHA256:       digestFor("blank-supplier-v1"),
				HasBuildInfo: true,
				MainModule:   thirdPartyMod,
				MainVersion:  thirdPartyVer,
			}},
		}
		meta := GeneratorMetadata{ToolName: toolName, Version: toolVersion, Created: fixedTime}
		cdxBytes, err := GenerateBinaryCycloneDX(artifact, meta)
		require.NoError(t, err)

		// 1. Blank Metadata.Supplier.Name
		catMeta, err := ReadCycloneDX(cdxBytes)
		require.NoError(t, err)
		catMeta.BOM.Metadata.Supplier = &cdx.OrganizationalEntity{Name: "   "}
		require.ErrorContains(t, ValidateTR03183(catMeta, false), "non-empty document supplier name")

		// 2. Blank Root.Supplier.Name
		catRoot, err := ReadCycloneDX(cdxBytes)
		require.NoError(t, err)
		rootComp := catRoot.Components[catRoot.Root]
		rootComp.Supplier = &cdx.OrganizationalEntity{Name: "   "}
		catRoot.Components[catRoot.Root] = rootComp
		require.ErrorContains(t, ValidateTR03183(catRoot, false), "non-empty root supplier name")

		// 3. Blank variant component Supplier.Name
		catComp, err := ReadCycloneDX(cdxBytes)
		require.NoError(t, err)
		varComp := catComp.Components["variant-v1"]
		varComp.Supplier = &cdx.OrganizationalEntity{Name: "   "}
		catComp.Components["variant-v1"] = varComp
		require.ErrorContains(t, ValidateTR03183(catComp, false), "non-empty supplier name for component variant-v1")
	})

	t.Run("mixed_first_party_and_unattributed_variant_not_stamped_first_party", func(t *testing.T) {
		t.Parallel()
		artifact := BinaryArtifact{
			FileName:        "mixed.fat",
			AppName:         "mixed",
			TargetOS:        testBinaryOS,
			TargetArch:      testBinaryArch,
			ContainerFormat: "v2",
			BinarySHA256:    digestFor("mixed-fat"),
			Stub:            baseStub,
			Variants: []VariantInventory{
				{
					Level:        "v1",
					SHA256:       digestFor("mixed-v1"),
					HasBuildInfo: true,
					MainModule:   "github.com/nodewright/microfat",
					MainVersion:  "v0.5.1",
				},
				{
					Level:        "v2",
					SHA256:       digestFor("mixed-v2"),
					HasBuildInfo: false,
					MainModule:   "",
				},
			},
		}
		meta := GeneratorMetadata{ToolName: toolName, Version: toolVersion, Created: fixedTime}
		cdxBytes, err := GenerateBinaryCycloneDX(artifact, meta)
		require.NoError(t, err)
		cat, err := ReadCycloneDX(cdxBytes)
		require.NoError(t, err)
		assert.Nil(t, cat.BOM.Metadata.Supplier, "mixed first-party + unattributed binary must not claim first-party root supplier")
		assert.Nil(t, cat.Components[cat.Root].Supplier)
		assert.False(t, isFirstPartyMicrofatArtifact(BinaryArtifact{}))
	})
}

func TestGenerateBinarySBOMAppVersionOverride(t *testing.T) {
	t.Parallel()

	fixedTime := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	const (
		cliToolName    = "microfat"
		cliAppName     = "cli"
		cliFileName    = "cli.fat"
		cliMod         = "github.com/acme/cli"
		overrideVer140 = "v1.4.0"
		overrideVer141 = "v1.4.1"
	)
	baseStub := StubInventory{
		Engine:       "rust-minimal",
		Impl:         "rust",
		Profile:      "minimal",
		SHA256:       digestFor("appver-stub"),
		CrateVersion: testTR03183Version,
	}

	t.Run("devel_and_empty_variants", func(t *testing.T) {
		t.Parallel()

		artifact := BinaryArtifact{
			FileName:        cliFileName,
			AppName:         cliAppName,
			TargetOS:        testBinaryOS,
			TargetArch:      testBinaryArch,
			ContainerFormat: "v3",
			BinarySHA256:    digestFor("appver-devel-fat"),
			Stub:            baseStub,
			Variants: []VariantInventory{
				{
					Level:        "v1",
					SHA256:       digestFor("appver-v1"),
					HasBuildInfo: true,
					MainModule:   cliMod,
					MainVersion:  "(devel)",
				},
				{
					Level:        "v3",
					SHA256:       digestFor("appver-v3"),
					HasBuildInfo: false,
				},
			},
		}

		// Baseline without override keeps root blank and Go (devel) variant raw.
		baseMeta := GeneratorMetadata{ToolName: cliToolName, Version: testTR03183Version, Created: fixedTime}
		baseBytes, err := GenerateBinaryCycloneDX(artifact, baseMeta)
		require.NoError(t, err)
		baseCat, err := ReadCycloneDX(baseBytes)
		require.NoError(t, err)
		assert.Empty(t, baseCat.Components[baseCat.Root].Version)
		assert.Equal(t, "(devel)", baseCat.Components["variant-v1"].Version)
		assert.Equal(t, "pkg:generic/cli-variant-v1@%28devel%29", baseCat.Components["variant-v1"].PackageURL)
		assert.Empty(t, baseCat.Components["variant-v3"].Version)
		assert.Empty(t, baseCat.Components["variant-v3"].PackageURL)

		overrideMeta := GeneratorMetadata{
			ToolName:   cliToolName,
			Version:    testTR03183Version,
			Created:    fixedTime,
			AppVersion: overrideVer140,
		}
		cdxBytes1, err := GenerateBinaryCycloneDX(artifact, overrideMeta)
		require.NoError(t, err)
		cdxBytes2, err := GenerateBinaryCycloneDX(artifact, overrideMeta)
		require.NoError(t, err)
		assert.Equal(t, cdxBytes1, cdxBytes2)

		cat, err := ReadCycloneDX(cdxBytes1)
		require.NoError(t, err)
		root := cat.Components[cat.Root]
		assert.Equal(t, overrideVer140, root.Version)
		rootProps, err := Properties(root)
		require.NoError(t, err)
		assert.Equal(t, overrideVer140, rootProps["microfat:release_version"])

		assert.Equal(t, overrideVer140, cat.Components["variant-v1"].Version)
		assert.Equal(t, "pkg:generic/cli-variant-v1@"+overrideVer140, cat.Components["variant-v1"].PackageURL)
		assert.Equal(t, overrideVer140, cat.Components["variant-v3"].Version)
		assert.Equal(t, "pkg:generic/cli-variant-v3@"+overrideVer140, cat.Components["variant-v3"].PackageURL)

		v1Props, err := Properties(cat.Components["variant-v1"])
		require.NoError(t, err)
		assert.Equal(t, "(devel)", v1Props["microfat:main_version"])
		assert.Equal(t, testTR03183Version, cat.Components["stub"].Version)

		// Distinct AppVersion yields distinct deterministic serialNumber.
		otherMeta := overrideMeta
		otherMeta.AppVersion = overrideVer141
		otherCDX, err := GenerateBinaryCycloneDX(artifact, otherMeta)
		require.NoError(t, err)
		otherCat, err := ReadCycloneDX(otherCDX)
		require.NoError(t, err)
		assert.NotEqual(t, baseCat.BOM.SerialNumber, cat.BOM.SerialNumber)
		assert.NotEqual(t, cat.BOM.SerialNumber, otherCat.BOM.SerialNumber)

		// SPDX 3.0.1 preserves root release_version and variant version + PackageURL.
		spdxBytes, err := GenerateBinarySPDX(artifact, overrideMeta)
		require.NoError(t, err)
		graph, err := ReadSPDX(spdxBytes)
		require.NoError(t, err)
		recovered, err := graph.Catalog()
		require.NoError(t, err)
		assert.Equal(t, overrideVer140, recovered.Components[recovered.Root].Version)
		assert.Equal(t, overrideVer140, recovered.Components["variant-v1"].Version)
		assert.Equal(t, "pkg:generic/cli-variant-v1@"+overrideVer140, recovered.Components["variant-v1"].PackageURL)
		assert.Equal(t, overrideVer140, recovered.Components["variant-v3"].Version)
		assert.Equal(t, "pkg:generic/cli-variant-v3@"+overrideVer140, recovered.Components["variant-v3"].PackageURL)
	})

	t.Run("trimmed_explicit_override_replaces_existing_version", func(t *testing.T) {
		t.Parallel()

		const wantTrimmed = "v2.0.0-rc.1"
		artifact := BinaryArtifact{
			FileName:        cliFileName,
			AppName:         cliAppName,
			TargetOS:        testBinaryOS,
			TargetArch:      testBinaryArch,
			ContainerFormat: "v2",
			BinarySHA256:    digestFor("appver-trim-fat"),
			Stub:            baseStub,
			Variants: []VariantInventory{{
				Level:        "v1",
				SHA256:       digestFor("appver-trim-v1"),
				HasBuildInfo: true,
				MainModule:   cliMod,
				MainVersion:  "v1.0.0",
			}},
		}
		meta := GeneratorMetadata{
			ToolName:   cliToolName,
			Version:    testTR03183Version,
			Created:    fixedTime,
			AppVersion: "  " + wantTrimmed + "  ",
		}
		cdxBytes, err := GenerateBinaryCycloneDX(artifact, meta)
		require.NoError(t, err)
		cat, err := ReadCycloneDX(cdxBytes)
		require.NoError(t, err)
		assert.Equal(t, wantTrimmed, cat.Components[cat.Root].Version)
		assert.Equal(t, wantTrimmed, cat.Components["variant-v1"].Version)
		assert.Equal(t, "pkg:generic/cli-variant-v1@"+wantTrimmed, cat.Components["variant-v1"].PackageURL)
		v1Props, err := Properties(cat.Components["variant-v1"])
		require.NoError(t, err)
		assert.Equal(t, "v1.0.0", v1Props["microfat:main_version"])
	})

	t.Run("rejects_invalid_app_version", func(t *testing.T) {
		t.Parallel()

		artifact := BinaryArtifact{
			FileName:        cliFileName,
			AppName:         cliAppName,
			TargetOS:        testBinaryOS,
			TargetArch:      testBinaryArch,
			ContainerFormat: "v2",
			BinarySHA256:    digestFor("appver-bad-fat"),
			Stub:            baseStub,
			Variants: []VariantInventory{{
				Level:  "v1",
				SHA256: digestFor("appver-bad-v1"),
			}},
		}
		for _, badVer := range []string{"   ", "v1.0 2.0", "v1.0\nbad", "v1.0\t1", "v1.0\x00", "\xff", "v1.0\xfe"} {
			meta := GeneratorMetadata{
				ToolName:   cliToolName,
				Version:    testTR03183Version,
				Created:    fixedTime,
				AppVersion: badVer,
			}
			_, cdxErr := GenerateBinaryCycloneDX(artifact, meta)
			require.Error(t, cdxErr, "expected CycloneDX error for %q", badVer)
			_, spdxErr := GenerateBinarySPDX(artifact, meta)
			require.Error(t, spdxErr, "expected SPDX error for %q", badVer)
		}
	})
}

func TestCargoCrateComponentSources(t *testing.T) {
	t.Parallel()

	const (
		crateVer        = "1.2.3"
		toolVer         = "0.7.0"
		toolName        = "microfat"
		stubEngine      = "rust-minimal"
		stubImpl        = "rust"
		stubProfile     = "minimal"
		crateLibc       = "libc"
		sourceCratesIO  = "crates.io"
		sourceGit       = "git"
		sourceRegistry  = "registry"
		sourceLocal     = "local"
		kindRuntime     = "runtime"
		cratesURLPrefix = "https://crates.io/crates/"
	)

	cases := []struct {
		name             string
		crate            CrateDep
		wantSupplierName string
		wantSupplierURL  string
		wantPURL         string
	}{
		{
			name:             "empty_source_defaults_to_crates_io",
			crate:            CrateDep{Name: crateLibc, Version: crateVer, Source: ""},
			wantSupplierName: sourceCratesIO + ":" + crateLibc,
			wantSupplierURL:  cratesURLPrefix + crateLibc,
			wantPURL:         "pkg:cargo/" + crateLibc + "@" + crateVer,
		},
		{
			name:             "explicit_crates_io",
			crate:            CrateDep{Name: "serde", Version: crateVer, Source: sourceCratesIO, Kind: kindRuntime},
			wantSupplierName: sourceCratesIO + ":serde",
			wantSupplierURL:  cratesURLPrefix + "serde",
			wantPURL:         "pkg:cargo/serde@" + crateVer,
		},
		{
			name:             "local_workspace",
			crate:            CrateDep{Name: "local-pkg", Version: crateVer, Source: sourceLocal, Kind: kindRuntime},
			wantSupplierName: "local-workspace",
		},
		{
			name:             "git_source",
			crate:            CrateDep{Name: "git-pkg", Version: crateVer, Source: sourceGit, Kind: kindRuntime},
			wantSupplierName: "cargo-source:" + sourceGit,
		},
		{
			name:             "private_registry_source",
			crate:            CrateDep{Name: "corp-pkg", Version: crateVer, Source: sourceRegistry, Kind: kindRuntime},
			wantSupplierName: "cargo-source:" + sourceRegistry,
		},
		{
			name:             "custom_source",
			crate:            CrateDep{Name: "custom-pkg", Version: crateVer, Source: "mirror.example/cargo", Kind: "build"},
			wantSupplierName: "cargo-source:mirror.example/cargo",
		},
		{
			name:             "crates_io_without_version_omits_purl",
			crate:            CrateDep{Name: "unversioned", Version: "", Source: sourceCratesIO},
			wantSupplierName: sourceCratesIO + ":unversioned",
			wantSupplierURL:  cratesURLPrefix + "unversioned",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			comp := cargoCrateComponent(tc.crate)
			require.NotNil(t, comp.Supplier)
			assert.Equal(t, tc.wantSupplierName, comp.Supplier.Name)
			if tc.wantSupplierURL != "" {
				require.NotNil(t, comp.Supplier.URL)
				assert.Equal(t, []string{tc.wantSupplierURL}, *comp.Supplier.URL)
			} else {
				assert.Nil(t, comp.Supplier.URL)
				assert.NotContains(t, comp.Supplier.Name, sourceCratesIO)
			}
			assert.Equal(t, tc.wantPURL, comp.PackageURL)
		})
	}

	t.Run("all_formats_roundtrip_with_mixed_cargo_sources", func(t *testing.T) {
		t.Parallel()
		fixedTime := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
		artifact := BinaryArtifact{
			FileName:        "cargomix",
			AppName:         "cargomix",
			TargetOS:        testBinaryOS,
			TargetArch:      testBinaryArch,
			ContainerFormat: "v3",
			BinarySHA256:    digestFor("cargomix-fat"),
			Stub: StubInventory{
				Engine:       stubEngine,
				Impl:         stubImpl,
				Profile:      stubProfile,
				SHA256:       digestFor("cargomix-stub"),
				CrateVersion: toolVer,
				RustDeps: []CrateDep{
					{Name: crateLibc, Version: "0.2.183", Source: ""},
					{Name: "git-stub-dep", Version: "0.1.0", Source: sourceGit},
				},
			},
			Variants: []VariantInventory{{
				Level:       "v1",
				SHA256:      digestFor("cargomix-v1"),
				HasRustDeps: true,
				RustDeps: []CrateDep{
					{Name: "serde", Version: "1.0.219", Source: sourceCratesIO, Kind: kindRuntime},
					{Name: "local-lib", Version: "0.1.0", Source: sourceLocal, Kind: kindRuntime},
					{Name: "git-lib", Version: "0.2.0", Source: sourceGit, Kind: kindRuntime},
					{Name: "corp-lib", Version: "0.3.0", Source: sourceRegistry, Kind: kindRuntime},
					{Name: "custom-lib", Version: "0.4.0", Source: "corp-index", Kind: "build"},
				},
			}},
		}
		meta := GeneratorMetadata{ToolName: toolName, Version: toolVer, Created: fixedTime}

		for _, tc := range []struct {
			name string
			gen  func(BinaryArtifact, GeneratorMetadata) ([]byte, error)
		}{
			{"cdx17", GenerateBinaryCycloneDX},
			{"cdx16", GenerateBinaryCycloneDX16},
			{"spdx301", GenerateBinarySPDX},
			{"spdx23", GenerateBinarySPDX23},
		} {
			out, err := tc.gen(artifact, meta)
			require.NoError(t, err, tc.name)
			s := string(out)
			assert.Contains(t, s, "pkg:cargo/libc@0.2.183", tc.name)
			assert.Contains(t, s, "pkg:cargo/serde@1.0.219", tc.name)
			for _, omitted := range []string{"local-lib", "git-lib", "git-stub-dep", "corp-lib", "custom-lib"} {
				assert.NotContains(t, s, "pkg:cargo/"+omitted+"@", tc.name)
			}
			assert.Contains(t, s, "local-workspace", tc.name)
			assert.Contains(t, s, "cargo-source:"+sourceGit, tc.name)
			assert.Contains(t, s, "cargo-source:"+sourceRegistry, tc.name)
			assert.Contains(t, s, "cargo-source:corp-index", tc.name)
		}
	})
}

func TestBinarySBOMZeroCreatedTimestampMatchesSerialUUID(t *testing.T) {
	t.Parallel()

	const (
		toolName    = "microfat"
		stubEngine  = "rust-minimal"
		stubImpl    = "rust"
		stubProfile = "minimal"
	)

	artifact := BinaryArtifact{
		FileName:        "zerots",
		AppName:         "zerots",
		TargetOS:        testBinaryOS,
		TargetArch:      testBinaryArch,
		ContainerFormat: "v3",
		BinarySHA256:    digestFor("zero-created-fat"),
		Stub: StubInventory{
			Engine:       stubEngine,
			Impl:         stubImpl,
			Profile:      stubProfile,
			SHA256:       digestFor("zero-created-stub"),
			CrateVersion: testTR03183Version,
		},
		Variants: []VariantInventory{{
			Level:  "v1",
			SHA256: digestFor("zero-created-v1"),
		}},
	}
	zeroMeta := GeneratorMetadata{ToolName: toolName, Version: testTR03183Version}

	before := time.Now().UTC().Truncate(time.Second)
	cdxBytes, err := GenerateBinaryCycloneDX(artifact, zeroMeta)
	require.NoError(t, err)
	after := time.Now().UTC().Truncate(time.Second)

	cat, err := ReadCycloneDX(cdxBytes)
	require.NoError(t, err)
	resolvedTS, err := time.Parse(time.RFC3339, cat.BOM.Metadata.Timestamp)
	require.NoError(t, err)
	assert.False(t, resolvedTS.IsZero())
	assert.False(t, resolvedTS.Before(before), "resolved timestamp %v should not be before %v", resolvedTS, before)
	assert.False(t, resolvedTS.After(after), "resolved timestamp %v should not be after %v", resolvedTS, after)

	expectedSerial := binarySerialUUID(artifact.BinarySHA256, GeneratorMetadata{
		ToolName: zeroMeta.ToolName,
		Version:  zeroMeta.Version,
		Created:  resolvedTS,
	})
	zeroTimeSerial := binarySerialUUID(artifact.BinarySHA256, zeroMeta)
	assert.Equal(t, expectedSerial, cat.BOM.SerialNumber)
	assert.NotEqual(t, zeroTimeSerial, cat.BOM.SerialNumber)
}
