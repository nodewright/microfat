package sbom

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

const (
	// FormatCycloneDX selects CycloneDX 1.7 JSON output.
	FormatCycloneDX = "cyclonedx-json"
	// FormatCycloneDX16 selects CycloneDX 1.6 JSON compatibility output.
	FormatCycloneDX16 = "cyclonedx-1.6-json"
	// FormatSPDX selects SPDX 3.0.1 JSON-LD output.
	FormatSPDX = "spdx-json"
	// FormatSPDX23 selects SPDX 2.3 JSON compatibility output.
	FormatSPDX23 = "spdx-2.3-json"

	binaryProjectVCSURL = "https://github.com/nodewright/microfat"
	sha256HexLen        = 64
	uuidBytesPrefix     = 16
	propPairSize        = 2
)

// ModuleDep represents a linked Go module dependency for binary SBOM generation.
type ModuleDep struct {
	Path        string
	Version     string
	Sum         string
	ReplacePath string
	ReplaceVer  string
	ReplaceSum  string
}

// CrateDep represents a Rust Cargo crate dependency for binary SBOM generation.
type CrateDep struct {
	Name    string
	Version string
	Source  string
	Kind    string
}

// StubInventory captures outer launcher provenance for a packed fat binary.
type StubInventory struct {
	Engine       string
	Impl         string
	Profile      string
	SHA256       string
	Toolchain    string
	TargetTriple string
	BaselineTier string
	CrateVersion string
	Commit       string
	MainPath     string
	MainModule   string
	MainVersion  string
	Settings     map[string]string
	GoDeps       []ModuleDep
	RustDeps     []CrateDep
}

// VariantInventory captures embedded payload metadata, Go buildinfo, Rust crate deps, and FDO packaging notes.
type VariantInventory struct {
	Level             string
	SHA256            string
	UncompressedSize  int64
	HasBuildInfo      bool
	GoVersion         string
	MainPath          string
	MainModule        string
	MainVersion       string
	GOOS              string
	GOARCH            string
	GOAMD64           string
	GOARM64           string
	Settings          map[string]string
	Deps              []ModuleDep
	HasRustDeps       bool
	RustDeps          []CrateDep
	FDOPackageType    string
	FDOPackageName    string
	FDOPackageVersion string
}

// BinaryArtifact supplies all verified inputs needed to emit a standalone fat-binary SBOM.
type BinaryArtifact struct {
	FileName        string
	AppName         string
	TargetOS        string
	TargetArch      string
	ContainerFormat string
	BinarySHA256    string
	HasDrift        bool
	Stub            StubInventory
	Variants        []VariantInventory
}

// GeneratorMetadata identifies the CLI build emitting the standalone binary SBOM.
type GeneratorMetadata struct {
	ToolName     string
	Version      string
	Commit       string
	Created      time.Time
	SupplierName string
	SupplierURL  string
	AppVersion   string
}

// ValidateAppVersion trims and validates an explicit application version override.
// It rejects empty/whitespace-only values, invalid UTF-8, embedded whitespace, and control characters.
func ValidateAppVersion(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("app version cannot be empty")
	}
	if !utf8.ValidString(trimmed) {
		return "", fmt.Errorf("invalid app version %q: must be valid UTF-8", raw)
	}
	for _, r := range trimmed {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", fmt.Errorf("invalid app version %q: whitespace and control characters are not allowed", raw)
		}
	}
	return trimmed, nil
}

// GenerateBinaryCycloneDX generates and self-validates a CycloneDX 1.7 SBOM combining
// outer Rust/Go launcher stub provenance and embedded per-variant Go BuildInfo.
func GenerateBinaryCycloneDX(artifact BinaryArtifact, meta GeneratorMetadata) ([]byte, error) {
	data, _, err := generateBinaryCycloneDXCatalogWithVersion(artifact, meta, cdx.SpecVersion1_7)
	return data, err
}

// GenerateBinaryCycloneDX16 generates and self-validates a CycloneDX 1.6 compatibility SBOM
// combining outer Rust/Go launcher stub provenance and embedded per-variant Go BuildInfo.
func GenerateBinaryCycloneDX16(artifact BinaryArtifact, meta GeneratorMetadata) ([]byte, error) {
	data, _, err := generateBinaryCycloneDXCatalogWithVersion(artifact, meta, cdx.SpecVersion1_6)
	return data, err
}

// GenerateBinarySPDX generates and self-validates a pure-Go SPDX 3.0.1 JSON-LD SBOM
// from a verified fat binary without requiring external Node/cdxgen binaries.
func GenerateBinarySPDX(artifact BinaryArtifact, meta GeneratorMetadata) ([]byte, error) {
	_, catalog, err := generateBinaryCycloneDXCatalogWithVersion(artifact, meta, cdx.SpecVersion1_7)
	if err != nil {
		return nil, err
	}
	return EmitSPDX(catalog)
}

// GenerateBinarySPDX23 generates and self-validates a pure-Go SPDX 2.3 JSON compatibility SBOM
// from a verified fat binary without requiring external Node/cdxgen binaries.
func GenerateBinarySPDX23(artifact BinaryArtifact, meta GeneratorMetadata) ([]byte, error) {
	_, catalog, err := generateBinaryCycloneDXCatalogWithVersion(artifact, meta, cdx.SpecVersion1_7)
	if err != nil {
		return nil, err
	}
	return EmitSPDX23(catalog)
}

var (
	readGeneratedCycloneDX   = ReadCycloneDX
	readGeneratedCycloneDX16 = ReadCycloneDX16
)

func generateBinaryCycloneDXCatalogWithVersion(
	artifact BinaryArtifact,
	meta GeneratorMetadata,
	specVersion cdx.SpecVersion,
) ([]byte, *Catalog, error) {
	if err := validateBinaryArtifact(artifact); err != nil {
		return nil, nil, err
	}

	var appVersionOverride string
	if meta.AppVersion != "" {
		var err error
		appVersionOverride, err = ValidateAppVersion(meta.AppVersion)
		if err != nil {
			return nil, nil, err
		}
	}

	rootName := artifact.FileName
	if rootName == "" {
		rootName = artifact.AppName
	}
	if rootName == "" {
		rootName = "microfat-binary"
	}

	rootVersion := appVersionOverride
	if rootVersion == "" {
		rootVersion = inferUniformAppVersion(artifact.Variants)
	}
	rootProps := appendKeyValueProps(nil,
		"microfat:component_type", "file",
		"microfat:app_name", artifact.AppName,
		"microfat:target_os", artifact.TargetOS,
		"microfat:target_arch", artifact.TargetArch,
		"microfat:container_format", artifact.ContainerFormat,
		"microfat:stub_engine", artifact.Stub.Engine,
		"microfat:has_dependency_drift", strconv.FormatBool(artifact.HasDrift),
	)
	if rootVersion != "" {
		rootProps = append(rootProps, cdx.Property{Name: "microfat:release_version", Value: rootVersion})
	}

	firstParty := isFirstPartyMicrofatArtifact(artifact)
	explicitSupplier := buildExplicitSupplier(meta.SupplierName, meta.SupplierURL)

	var rootSupplier *cdx.OrganizationalEntity
	var rootExtRefs *[]cdx.ExternalReference
	switch {
	case explicitSupplier != nil:
		rootSupplier = explicitSupplier
		if trimmedURL := strings.TrimSpace(meta.SupplierURL); trimmedURL != "" {
			rootExtRefs = &[]cdx.ExternalReference{{Type: cdx.ERTypeWebsite, URL: trimmedURL}}
		}
	case firstParty:
		rootSupplier = FirstPartySupplier()
		rootExtRefs = &[]cdx.ExternalReference{{Type: cdx.ERTypeWebsite, URL: DefaultSupplierURL}}
	}

	root := cdx.Component{
		BOMRef:             "fat-binary",
		Type:               cdx.ComponentTypeFile,
		Name:               rootName,
		Version:            rootVersion,
		Hashes:             sha256HashList(artifact.BinarySHA256),
		Supplier:           rootSupplier,
		ExternalReferences: rootExtRefs,
		Properties:         &rootProps,
	}

	modules := make(map[string]cdx.Component)
	dependencies := make([]cdx.Dependency, 0, len(artifact.Variants))
	children := make([]cdx.Component, 0, len(artifact.Variants))

	stubComp, stubDep := buildStubComponent(artifact.Stub, modules)
	children = append(children, stubComp)
	dependencies = append(dependencies, stubDep)

	for _, v := range artifact.Variants {
		vComp, vDep, err := buildVariantComponent(artifact, v, modules, explicitSupplier, appVersionOverride)
		if err != nil {
			return nil, nil, err
		}
		children = append(children, vComp)
		dependencies = append(dependencies, vDep)
	}
	root.Components = &children

	bom := cdx.NewBOM()
	var versionLabel string
	var readFn func([]byte) (*Catalog, error)
	switch specVersion {
	case cdx.SpecVersion1_7:
		bom.SpecVersion = cdx.SpecVersion1_7
		bom.JSONSchema = CycloneDXSchema
		versionLabel = "1.7"
		readFn = readGeneratedCycloneDX
	case cdx.SpecVersion1_6:
		bom.SpecVersion = cdx.SpecVersion1_6
		bom.JSONSchema = CycloneDX16Schema
		versionLabel = "1.6"
		readFn = readGeneratedCycloneDX16
	default:
		return nil, nil, fmt.Errorf("unsupported CycloneDX spec version %q", specVersion)
	}
	if meta.Created.IsZero() {
		meta.Created = time.Now().UTC().Truncate(time.Second)
	}
	bom.SerialNumber = binarySerialUUID(artifact.BinarySHA256, meta)
	bom.Metadata = buildBinaryMetadata(meta, root, firstParty, explicitSupplier)
	topComponents := sortedBinaryComponents(modules)
	bom.Components = &topComponents
	bom.Dependencies = &dependencies

	data, err := marshalIndentJSONFunc(bom, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("marshaling CycloneDX %s SBOM: %w", versionLabel, err)
	}
	catalog, err := readFn(data)
	if err != nil {
		return nil, nil, fmt.Errorf("self-validating generated CycloneDX %s SBOM: %w", versionLabel, err)
	}
	if trErr := ValidateTR03183(catalog, false); trErr != nil {
		return nil, nil, fmt.Errorf("self-validating BSI TR-03183-2 SBOM fields: %w", trErr)
	}
	return data, catalog, nil
}

func validateBinaryArtifact(artifact BinaryArtifact) error {
	if !isLowerSHA256Hex(artifact.BinarySHA256) {
		return fmt.Errorf("invalid binary sha256 %q", artifact.BinarySHA256)
	}
	if artifact.Stub.SHA256 != "" && !isLowerSHA256Hex(artifact.Stub.SHA256) {
		return fmt.Errorf("invalid stub sha256 %q", artifact.Stub.SHA256)
	}
	if len(artifact.Variants) == 0 {
		return fmt.Errorf("at least one embedded variant is required for binary SBOM")
	}
	for _, v := range artifact.Variants {
		if v.Level == "" {
			return fmt.Errorf("variant level cannot be empty")
		}
		if !isLowerSHA256Hex(v.SHA256) {
			return fmt.Errorf("invalid variant %s sha256 %q", v.Level, v.SHA256)
		}
	}
	return nil
}

func isLowerSHA256Hex(s string) bool {
	if len(s) != sha256HexLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func inferUniformAppVersion(variants []VariantInventory) string {
	ver := ""
	for _, v := range variants {
		if !v.HasBuildInfo && !v.HasRustDeps && v.FDOPackageVersion == "" {
			continue
		}
		candidate := v.MainVersion
		if candidate == "" || candidate == "(devel)" {
			candidate = v.FDOPackageVersion
		}
		if candidate == "" || candidate == "(devel)" {
			continue
		}
		if ver == "" {
			ver = candidate
		} else if ver != candidate {
			return ""
		}
	}
	return ver
}

func isFirstPartyMicrofatModule(mod string) bool {
	return mod == "github.com/nodewright/microfat" ||
		strings.HasPrefix(mod, "github.com/nodewright/microfat/") ||
		mod == "github.com/EpicBlackWolfZ/microfat" ||
		strings.HasPrefix(mod, "github.com/EpicBlackWolfZ/microfat/")
}

func isFirstPartyMicrofatArtifact(artifact BinaryArtifact) bool {
	if len(artifact.Variants) == 0 {
		return false
	}
	for _, v := range artifact.Variants {
		if !isFirstPartyMicrofatModule(v.MainModule) {
			return false
		}
	}
	return true
}

func buildExplicitSupplier(name, rawURL string) *cdx.OrganizationalEntity {
	trimmedName := strings.TrimSpace(name)
	trimmedURL := strings.TrimSpace(rawURL)
	if trimmedName == "" && trimmedURL == "" {
		return nil
	}
	entity := &cdx.OrganizationalEntity{Name: trimmedName}
	if trimmedURL != "" {
		urls := []string{trimmedURL}
		entity.URL = &urls
		if entity.Name == "" {
			entity.Name = trimmedURL
		}
	}
	return entity
}

func buildBinaryMetadata(
	meta GeneratorMetadata,
	root cdx.Component,
	firstParty bool,
	explicitSupplier *cdx.OrganizationalEntity,
) *cdx.Metadata {
	toolName := meta.ToolName
	if toolName == "" {
		toolName = "microfat"
	}
	toolVersion := meta.Version
	if toolVersion == "" {
		toolVersion = "dev"
	}
	tool := cdx.Component{
		Type:    cdx.ComponentTypeApplication,
		Name:    toolName,
		Version: toolVersion,
	}
	if meta.Commit != "" && meta.Commit != "none" {
		tool.ExternalReferences = &[]cdx.ExternalReference{{
			Type: cdx.ERTypeVCS,
			URL:  binaryProjectVCSURL + "/tree/" + meta.Commit,
		}}
	}
	tools := []cdx.Component{tool}
	props := appendKeyValueProps(nil,
		"microfat:inventory:source", "verified fat binary bytes, ELF stub provenance, and embedded Go buildinfo",
	)
	if firstParty && explicitSupplier == nil {
		props = append(props, cdx.Property{Name: CreatorContactProperty, Value: DefaultSecurityContactURL})
	}
	if meta.Commit != "" && meta.Commit != "none" {
		props = append(props, cdx.Property{Name: "microfat:generator:commit", Value: meta.Commit})
	}
	created := meta.Created
	if created.IsZero() {
		created = time.Now().UTC()
	}
	out := &cdx.Metadata{
		Timestamp:  created.UTC().Format(time.RFC3339),
		Component:  &root,
		Tools:      &cdx.ToolsChoice{Components: &tools},
		Properties: &props,
	}
	switch {
	case explicitSupplier != nil:
		out.Supplier = explicitSupplier
	case firstParty:
		out.Authors = MetadataAuthors()
		out.Supplier = MetadataSupplier()
	}
	return out
}

func buildStubComponent(stub StubInventory, libs map[string]cdx.Component) (cdx.Component, cdx.Dependency) {
	name := "microfat-stub"
	if stub.Profile == "minimal" {
		name = "microfat-stub-minimal"
	}
	ver := stub.CrateVersion
	if ver == "" {
		ver = stub.MainVersion
	}
	engine := stub.Engine
	if engine == "" {
		engine = "unknown"
	}
	props := appendKeyValueProps(nil,
		"microfat:component_type", "application",
		"microfat:binary_id", "stub",
		"microfat:stub_engine", engine,
		"microfat:stub_impl", stub.Impl,
		"microfat:stub_profile", stub.Profile,
		"microfat:toolchain", stub.Toolchain,
		"microfat:target_triple", stub.TargetTriple,
		"microfat:baseline_tier", stub.BaselineTier,
		"microfat:main_path", stub.MainPath,
		"microfat:main_module", stub.MainModule,
		"microfat:main_version", stub.MainVersion,
	)

	comp := cdx.Component{
		BOMRef:     "stub",
		Type:       cdx.ComponentTypeApplication,
		Name:       name,
		Version:    ver,
		Supplier:   FirstPartySupplier(),
		Hashes:     sha256HashList(stub.SHA256),
		Properties: &props,
	}
	if ver != "" {
		comp.PackageURL = "pkg:generic/" + url.PathEscape(name) + "@" + url.PathEscape(ver)
	}
	if stub.Commit != "" && (stub.Impl == "rust" ||
		stub.MainModule == "github.com/nodewright/microfat" ||
		stub.MainModule == "github.com/EpicBlackWolfZ/microfat") {
		comp.ExternalReferences = &[]cdx.ExternalReference{{
			Type: cdx.ERTypeVCS,
			URL:  binaryProjectVCSURL + "/tree/" + stub.Commit,
		}}
	}

	depSet := make(map[string]struct{}, len(stub.RustDeps))
	for _, crate := range stub.RustDeps {
		c := cargoCrateComponent(crate)
		libs[c.BOMRef] = c
		depSet[c.BOMRef] = struct{}{}
	}
	for _, mod := range stub.GoDeps {
		m := goModuleComponent(mod)
		libs[m.BOMRef] = m
		depSet[m.BOMRef] = struct{}{}
	}
	refs := sortedSetKeys(depSet)
	return comp, cdx.Dependency{Ref: comp.BOMRef, Dependencies: &refs}
}

func buildVariantComponent(
	artifact BinaryArtifact,
	v VariantInventory,
	libs map[string]cdx.Component,
	explicitSupplier *cdx.OrganizationalEntity,
	appVersionOverride string,
) (cdx.Component, cdx.Dependency, error) {
	name := "variant-" + v.Level
	if artifact.AppName != "" {
		name = artifact.AppName + "-variant-" + v.Level
	}

	props := appendKeyValueProps(nil,
		"microfat:component_type", "application",
		"microfat:binary_id", "variant:"+v.Level,
		"microfat:variant_tier", v.Level,
		"microfat:target_os", artifact.TargetOS,
		"microfat:target_arch", artifact.TargetArch,
		"microfat:has_buildinfo", strconv.FormatBool(v.HasBuildInfo),
		"microfat:go_version", v.GoVersion,
		"microfat:main_path", v.MainPath,
		"microfat:main_module", v.MainModule,
		"microfat:main_version", v.MainVersion,
		"microfat:goos", v.GOOS,
		"microfat:goarch", v.GOARCH,
		"microfat:goamd64", v.GOAMD64,
		"microfat:goarm64", v.GOARM64,
	)
	if len(v.Settings) > 0 {
		rawSettings, err := marshalJSONFunc(v.Settings)
		if err != nil {
			return cdx.Component{}, cdx.Dependency{}, fmt.Errorf("marshaling variant %s build settings: %w", v.Level, err)
		}
		props = append(props, cdx.Property{Name: "microfat:build_settings", Value: string(rawSettings)})
	}

	var supplier *cdx.OrganizationalEntity
	switch {
	case explicitSupplier != nil:
		supplier = explicitSupplier
	case isFirstPartyMicrofatModule(v.MainModule):
		supplier = FirstPartySupplier()
	}

	variantVersion := v.MainVersion
	if (variantVersion == "" || variantVersion == "(devel)") && v.FDOPackageVersion != "" {
		variantVersion = v.FDOPackageVersion
	}
	if appVersionOverride != "" {
		variantVersion = appVersionOverride
	}

	if v.HasRustDeps {
		props = append(props, cdx.Property{Name: "microfat:has_rust_deps", Value: "true"})
	}
	props = appendKeyValueProps(props,
		"microfat:fdo_package_type", v.FDOPackageType,
		"microfat:fdo_package_name", v.FDOPackageName,
		"microfat:fdo_package_version", v.FDOPackageVersion,
	)

	comp := cdx.Component{
		BOMRef:     "variant-" + sanitizeSPDXFragment(v.Level),
		Type:       cdx.ComponentTypeApplication,
		Name:       name,
		Version:    variantVersion,
		Supplier:   supplier,
		Hashes:     sha256HashList(v.SHA256),
		Properties: &props,
	}
	if variantVersion != "" {
		comp.PackageURL = "pkg:generic/" + url.PathEscape(name) + "@" + url.PathEscape(variantVersion)
	}

	depSet := make(map[string]struct{}, len(v.Deps)+len(v.RustDeps))
	for _, mod := range v.Deps {
		m := goModuleComponent(mod)
		libs[m.BOMRef] = m
		depSet[m.BOMRef] = struct{}{}
	}
	for _, crate := range v.RustDeps {
		c := cargoCrateComponent(crate)
		libs[c.BOMRef] = c
		depSet[c.BOMRef] = struct{}{}
	}
	refs := sortedSetKeys(depSet)
	return comp, cdx.Dependency{Ref: comp.BOMRef, Dependencies: &refs}, nil
}

func cargoCrateComponent(crate CrateDep) cdx.Component {
	coord := strings.Join([]string{crate.Name, crate.Version, crate.Source, crate.Kind}, "\x00")
	digest := sha256.Sum256([]byte(coord))
	props := appendKeyValueProps(nil,
		"microfat:component_type", "library",
		"microfat:ecosystem", "cargo",
		"microfat:crate:name", crate.Name,
		"microfat:crate:version", crate.Version,
		"microfat:crate_source", crate.Source,
		"microfat:crate_kind", crate.Kind,
		"microfat:license_status", "not available in Rust binary provenance",
	)
	isCratesIO := crate.Source == "" || crate.Source == "crates.io"
	var supplier *cdx.OrganizationalEntity
	switch {
	case isCratesIO:
		supplier = CargoCrateSupplier(crate.Name)
	case crate.Source == "local":
		supplier = &cdx.OrganizationalEntity{Name: "local-workspace"}
	default:
		supplier = &cdx.OrganizationalEntity{Name: "cargo-source:" + crate.Source}
	}
	comp := cdx.Component{
		BOMRef:     "crate-" + hex.EncodeToString(digest[:]),
		Type:       cdx.ComponentTypeLibrary,
		Name:       crate.Name,
		Version:    crate.Version,
		Supplier:   supplier,
		Properties: &props,
	}
	if crate.Version != "" && isCratesIO {
		comp.PackageURL = "pkg:cargo/" + url.PathEscape(crate.Name) + "@" + url.PathEscape(crate.Version)
	}
	return comp
}

func goModuleComponent(dep ModuleDep) cdx.Component {
	coord := strings.Join([]string{
		dep.Path, dep.Version, dep.Sum, dep.ReplacePath, dep.ReplaceVer, dep.ReplaceSum,
	}, "\x00")
	digest := sha256.Sum256([]byte(coord))
	path, version := dep.Path, dep.Version
	if dep.ReplacePath != "" {
		path, version = dep.ReplacePath, dep.ReplaceVer
	}
	props := []cdx.Property{
		{Name: "microfat:component_type", Value: "library"},
		{Name: "microfat:ecosystem", Value: "golang"},
		{Name: "microfat:module:path", Value: dep.Path},
		{Name: "microfat:module:version", Value: dep.Version},
		{Name: "microfat:module:sum", Value: dep.Sum},
		{Name: "microfat:module:replace_path", Value: dep.ReplacePath},
		{Name: "microfat:module:replace_version", Value: dep.ReplaceVer},
		{Name: "microfat:module:replace_sum", Value: dep.ReplaceSum},
		{Name: "microfat:license_status", Value: "not available in Go build information"},
	}
	comp := cdx.Component{
		BOMRef:     "module-" + hex.EncodeToString(digest[:]),
		Type:       cdx.ComponentTypeLibrary,
		Name:       path,
		Version:    version,
		Supplier:   GoModuleSupplier(path),
		Properties: &props,
	}
	if version != "" && !strings.HasPrefix(path, ".") && !filepath.IsAbs(path) {
		comp.PackageURL = "pkg:golang/" + escapeGolangPURLPath(path) + "@" + url.PathEscape(version)
	}
	return comp
}

func escapeGolangPURLPath(path string) string {
	parts := strings.Split(path, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

func sha256HashList(digest string) *[]cdx.Hash {
	if digest == "" {
		return nil
	}
	return &[]cdx.Hash{{Algorithm: cdx.HashAlgoSHA256, Value: digest}}
}

func appendKeyValueProps(props []cdx.Property, pairs ...string) []cdx.Property {
	for i := 0; i+1 < len(pairs); i += propPairSize {
		if pairs[i+1] == "" {
			continue
		}
		props = append(props, cdx.Property{Name: pairs[i], Value: pairs[i+1]})
	}
	return props
}

func sortedBinaryComponents(values map[string]cdx.Component) []cdx.Component {
	keys := sortedMapKeys(values)
	out := make([]cdx.Component, 0, len(keys))
	for _, k := range keys {
		out = append(out, values[k])
	}
	return out
}

func sortedSetKeys(values map[string]struct{}) []string {
	out := make([]string, 0, len(values))
	for k := range values {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func binarySerialUUID(binarySHA256 string, meta GeneratorMetadata) string {
	const versionIndex, variantIndex, versionMask, variantMask = 6, 8, 0x80, 0x80
	const versionRetainMask, variantRetainMask = 0x0f, 0x3f
	created := meta.Created.UTC().Format(time.RFC3339Nano)
	payload := binarySHA256 + "\n" + meta.ToolName + "\n" + meta.Version + "\n" + meta.Commit + "\n" + created
	if supName, supURL := strings.TrimSpace(meta.SupplierName), strings.TrimSpace(meta.SupplierURL); supName != "" || supURL != "" {
		payload += fmt.Sprintf("\n%d:%s\n%d:%s", len(supName), supName, len(supURL), supURL)
	}
	if appVer := strings.TrimSpace(meta.AppVersion); appVer != "" {
		payload += fmt.Sprintf("\nappver:%d:%s", len(appVer), appVer)
	}
	digest := sha256.Sum256([]byte(payload))
	digest[versionIndex] = digest[versionIndex]&versionRetainMask | versionMask
	digest[variantIndex] = digest[variantIndex]&variantRetainMask | variantMask
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", digest[0:4], digest[4:6], digest[6:8], digest[8:10], digest[10:uuidBytesPrefix])
}
