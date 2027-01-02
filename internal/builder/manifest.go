// Package builder implements the compiler orchestration and PGO matrix packaging engine for microfat.
package builder

import (
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nodewright/microfat/internal/codec"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/inputfile"
	"github.com/nodewright/microfat/internal/microarch"
	"github.com/nodewright/microfat/internal/pack"
	"gopkg.in/yaml.v3"
)

// Supported builder manifest toolchains.
const (
	ToolchainGo    = "go"
	ToolchainCargo = "cargo"
	ToolchainExec  = "exec"
)

// Standard error definitions for builder operations.
var (
	ErrManifestNotFound    = errors.New("manifest file not found")
	ErrEmptyManifest       = errors.New("manifest has no variants defined")
	ErrInvalidManifest     = errors.New("invalid manifest configuration")
	ErrDuplicateVariant    = errors.New("duplicate variant level in manifest")
	ErrUnsupportedArch     = errors.New("unsupported target architecture")
	ErrUnsupportedOS       = pack.ErrUnsupportedOS
	ErrInvalidVariantLevel = errors.New("invalid variant level for target architecture")
	ErrProfileNotFound     = errors.New("specified PGO profile file not found")
	ErrStubNotFound        = errors.New("microfat launcher stub binary not found")
	ErrStubProfileConflict = errors.New("conflict between stub path and stub profile")
	ErrInvalidStubProfile  = errors.New("invalid stub profile")
	ErrInvalidTargetEnv    = errors.New("invalid target environment")
)

// CompressionConfig defines declarative compression parameters.
type CompressionConfig struct {
	Profile        string `json:"profile,omitempty" yaml:"profile,omitempty"`
	Algorithm      string `json:"algorithm,omitempty" yaml:"algorithm,omitempty"`
	Level          string `json:"level,omitempty" yaml:"level,omitempty"`
	EnableDict     bool   `json:"dict,omitempty" yaml:"dict,omitempty"`
	DictProfitable bool   `json:"dict_profitable,omitempty" yaml:"dict_profitable,omitempty"`
	DictSize       int    `json:"dict_size,omitempty" yaml:"dict_size,omitempty"`
}

// CargoConfig defines declarative Cargo build parameters when toolchain is "cargo".
type CargoConfig struct {
	ManifestPath      string   `json:"manifest_path,omitempty" yaml:"manifest_path,omitempty"`
	Package           string   `json:"package,omitempty" yaml:"package,omitempty"`
	Binary            string   `json:"binary,omitempty" yaml:"binary,omitempty"`
	Target            string   `json:"target,omitempty" yaml:"target,omitempty"`
	Profile           string   `json:"profile,omitempty" yaml:"profile,omitempty"`
	Locked            *bool    `json:"locked,omitempty" yaml:"locked,omitempty"`
	Features          []string `json:"features,omitempty" yaml:"features,omitempty"`
	NoDefaultFeatures bool     `json:"no_default_features,omitempty" yaml:"no_default_features,omitempty"`
	Rustflags         []string `json:"rustflags,omitempty" yaml:"rustflags,omitempty"`
}

// ExecConfig defines declarative command-hook parameters when toolchain is "exec".
type ExecConfig struct {
	Command []string `json:"command" yaml:"command"`
	WorkDir string   `json:"work_dir,omitempty" yaml:"work_dir,omitempty"`
}

// Manifest defines the declarative configuration for compiling and packaging
// a multi-microarchitecture binary with Profile-Guided Optimization (PGO).
type Manifest struct {
	AppName              string             `json:"name,omitempty" yaml:"name,omitempty"`
	Toolchain            string             `json:"toolchain,omitempty" yaml:"toolchain,omitempty"`
	Package              string             `json:"package,omitempty" yaml:"package,omitempty"`
	Output               string             `json:"output,omitempty" yaml:"output,omitempty"`
	Stub                 string             `json:"stub,omitempty" yaml:"stub,omitempty"`
	StubProfile          string             `json:"stub_profile,omitempty" yaml:"stub_profile,omitempty"`
	TargetOS             string             `json:"target_os,omitempty" yaml:"target_os,omitempty"`
	TargetArch           string             `json:"target_arch,omitempty" yaml:"target_arch,omitempty"`
	DefaultPGO           string             `json:"default_pgo,omitempty" yaml:"default_pgo,omitempty"`
	FormatVersion        int                `json:"format_version,omitempty" yaml:"format_version,omitempty"`
	V3ChunkSize          int                `json:"v3_chunk_size,omitempty" yaml:"v3_chunk_size,omitempty"`
	PruneRedundant       bool               `json:"prune_redundant,omitempty" yaml:"prune_redundant,omitempty"`
	PruneMinUniqueBlocks int                `json:"prune_min_unique_blocks,omitempty" yaml:"prune_min_unique_blocks,omitempty"`
	FsVerity             bool               `json:"fs_verity,omitempty" yaml:"fs_verity,omitempty"`
	BuildFlags           []string           `json:"build_flags,omitempty" yaml:"build_flags,omitempty"`
	Tags                 []string           `json:"tags,omitempty" yaml:"tags,omitempty"`
	Env                  map[string]string  `json:"env,omitempty" yaml:"env,omitempty"`
	Cargo                *CargoConfig       `json:"cargo,omitempty" yaml:"cargo,omitempty"`
	Exec                 *ExecConfig        `json:"exec,omitempty" yaml:"exec,omitempty"`
	Compression          *CompressionConfig `json:"compression,omitempty" yaml:"compression,omitempty"`
	Variants             []VariantConfig    `json:"variants" yaml:"variants"`

	// Dir stores the absolute directory containing the loaded manifest for relative path resolution.
	Dir string `json:"-" yaml:"-"`
}

// VariantConfig defines compiler parameters and profile mappings for a single microarchitecture tier.
type VariantConfig struct {
	Level       string             `json:"level" yaml:"level"`
	PGO         string             `json:"pgo,omitempty" yaml:"pgo,omitempty"`
	Flags       []string           `json:"flags,omitempty" yaml:"flags,omitempty"`
	Rustflags   []string           `json:"rustflags,omitempty" yaml:"rustflags,omitempty"`
	Env         map[string]string  `json:"env,omitempty" yaml:"env,omitempty"`
	Compression *CompressionConfig `json:"compression,omitempty" yaml:"compression,omitempty"`
}

// LoadManifest reads, unmarshals, and validates a YAML or JSON build manifest from the specified file path.
func LoadManifest(manifestPath string) (*Manifest, error) {
	cleanPath, err := filepath.Abs(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("resolving manifest path: %w", err)
	}
	file, err := inputfile.Open(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %s (%w)", ErrManifestNotFound, cleanPath, err)
	}
	defer func() { _ = file.Close() }()
	const maxManifestBytes = 1024 * 1024
	data, err := io.ReadAll(io.LimitReader(file, maxManifestBytes+1))
	if len(data) > maxManifestBytes {
		return nil, fmt.Errorf("manifest exceeds %d bytes", maxManifestBytes)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %s (%w)", ErrManifestNotFound, cleanPath, err)
	}

	manifestDir := filepath.Dir(cleanPath)
	m, err := ParseManifest(data, filepath.Ext(cleanPath))
	if err != nil {
		return nil, fmt.Errorf("%w in %s: %w", ErrInvalidManifest, cleanPath, err)
	}

	m.Dir = manifestDir

	if err := ValidateManifest(m); err != nil {
		return nil, err
	}

	return m, nil
}

// ParseManifest unmarshals manifest data based on file extension (JSON or YAML).
func ParseManifest(data []byte, ext string) (*Manifest, error) {
	var m Manifest

	switch strings.ToLower(ext) {
	case ".json":
		if err := json.Unmarshal(data, &m); err != nil {
			return nil, fmt.Errorf("parsing JSON manifest: %w", err)
		}
	default:
		// Default to YAML (which also parses JSON as a valid subset)
		if err := yaml.Unmarshal(data, &m); err != nil {
			return nil, fmt.Errorf("parsing YAML manifest: %w", err)
		}
	}

	return &m, nil
}

// ValidateManifest verifies the semantic integrity and required fields of a Manifest.
func ValidateManifest(m *Manifest) error {
	if m == nil {
		return ErrInvalidManifest
	}
	if m.Package == "" {
		m.Package = "."
	}
	if m.TargetArch == "" {
		m.TargetArch = "amd64"
	}

	if err := normalizeAndValidateToolchain(m); err != nil {
		return err
	}

	targetArchLower := strings.ToLower(m.TargetArch)
	if targetArchLower != microarch.ArchAMD64 && targetArchLower != microarch.ArchARM64 {
		return fmt.Errorf("%w: %q (expected %s or %s)", ErrUnsupportedArch, m.TargetArch, microarch.ArchAMD64, microarch.ArchARM64)
	}
	m.TargetArch = targetArchLower
	targetOS, err := pack.NormalizeTargetOS(m.TargetOS)
	if err != nil {
		return err
	}
	m.TargetOS = targetOS

	if len(m.Variants) == 0 {
		return ErrEmptyManifest
	}

	if err := validateCompressionConfig(m.Compression, nil, "manifest root"); err != nil {
		return err
	}
	if err := validateManifestFormatAndV3Options(m); err != nil {
		return err
	}

	if m.StubProfile != "" {
		p := strings.ToLower(strings.TrimSpace(m.StubProfile))
		switch p {
		case StubProfileFull, StubProfileMinimal:
			m.StubProfile = p
		default:
			return fmt.Errorf("%w: %q (expected %q or %q)", ErrInvalidStubProfile, m.StubProfile, StubProfileFull, StubProfileMinimal)
		}
	}

	seenLevels := make(map[string]struct{}, len(m.Variants))
	for i, v := range m.Variants {
		levelTrimmed := strings.TrimSpace(v.Level)
		if levelTrimmed == "" {
			return fmt.Errorf("%w: variant at index %d has empty level", ErrInvalidManifest, i)
		}

		normLevel := microarch.Normalize(levelTrimmed)
		if microarch.Rank(m.TargetArch, levelTrimmed) < 0 {
			return fmt.Errorf("%w: %q is not a valid level for %s", ErrInvalidVariantLevel, v.Level, m.TargetArch)
		}

		if err := validateCompressionConfig(v.Compression, m.Compression, fmt.Sprintf("variant %s", normLevel)); err != nil {
			return err
		}
		if m.Toolchain != ToolchainCargo && len(v.Rustflags) > 0 {
			return fmt.Errorf("%w: variant %s rustflags are only supported when toolchain is %q",
				ErrInvalidManifest, normLevel, ToolchainCargo)
		}

		if _, exists := seenLevels[normLevel]; exists {
			return fmt.Errorf("%w: %q (normalized %q)", ErrDuplicateVariant, v.Level, normLevel)
		}
		seenLevels[normLevel] = struct{}{}
		m.Variants[i].Level = normLevel
	}

	if err := validateToolchainSpecifics(m); err != nil {
		return err
	}

	return validateTargetEnvironment(m)
}

func normalizeAndValidateToolchain(m *Manifest) error {
	toolchain := strings.ToLower(strings.TrimSpace(m.Toolchain))
	if toolchain == "" {
		toolchain = ToolchainGo
	}
	switch toolchain {
	case ToolchainGo, ToolchainCargo, ToolchainExec:
		m.Toolchain = toolchain
	default:
		return fmt.Errorf("%w: unsupported toolchain %q (expected %q, %q, or %q)",
			ErrInvalidManifest, m.Toolchain, ToolchainGo, ToolchainCargo, ToolchainExec)
	}
	if m.Cargo != nil && m.Toolchain != ToolchainCargo {
		return fmt.Errorf("%w: cargo configuration is only supported when toolchain is %q", ErrInvalidManifest, ToolchainCargo)
	}
	if m.Exec != nil && m.Toolchain != ToolchainExec {
		return fmt.Errorf("%w: exec configuration is only supported when toolchain is %q", ErrInvalidManifest, ToolchainExec)
	}
	if m.Toolchain != ToolchainGo && len(m.Tags) > 0 {
		return fmt.Errorf("%w: tags are only supported when toolchain is %q", ErrInvalidManifest, ToolchainGo)
	}
	return nil
}

func validateToolchainSpecifics(m *Manifest) error {
	switch m.Toolchain {
	case ToolchainCargo:
		return validateCargoManifest(m)
	case ToolchainExec:
		return validateExecManifest(m)
	default:
		return nil
	}
}

func validateCargoManifest(m *Manifest) error {
	var rootRustflags []string
	if m.Cargo != nil {
		if m.Cargo.Target != "" && !isSupportedCargoTarget(m.TargetArch, m.Cargo.Target) {
			return fmt.Errorf("%w: unsupported cargo target %q for target_arch %s",
				ErrInvalidManifest, m.Cargo.Target, m.TargetArch)
		}
		for _, field := range []struct {
			name              string
			val               string
			rejectLeadingDash bool
		}{
			{name: "cargo.manifest_path", val: m.Cargo.ManifestPath},
			{name: "cargo.package", val: m.Cargo.Package, rejectLeadingDash: true},
			{name: "cargo.binary", val: m.Cargo.Binary, rejectLeadingDash: true},
			{name: "cargo.target", val: m.Cargo.Target},
			{name: "cargo.profile", val: m.Cargo.Profile, rejectLeadingDash: true},
		} {
			if strings.Contains(field.val, "\x00") {
				return fmt.Errorf("%w: %s contains NUL", ErrInvalidManifest, field.name)
			}
			if field.rejectLeadingDash && strings.HasPrefix(strings.TrimSpace(field.val), "-") {
				return fmt.Errorf("%w: %s must not start with '-'", ErrInvalidManifest, field.name)
			}
		}
		for _, feat := range m.Cargo.Features {
			if strings.Contains(feat, "\x00") {
				return fmt.Errorf("%w: cargo.features contains NUL", ErrInvalidManifest)
			}
		}
		rootRustflags = m.Cargo.Rustflags
	}

	if err := validateCargoDisallowedFlags(m.BuildFlags, "manifest build_flags"); err != nil {
		return err
	}
	for _, v := range m.Variants {
		contextStr := fmt.Sprintf("variant %s", v.Level)
		if err := validateCargoDisallowedFlags(v.Flags, contextStr+" flags"); err != nil {
			return err
		}
		combined := make([]string, 0, len(rootRustflags)+len(v.Rustflags))
		combined = append(combined, rootRustflags...)
		combined = append(combined, v.Rustflags...)
		if err := microarch.ValidateRustflagsForTier(m.TargetArch, v.Level, combined); err != nil {
			return fmt.Errorf("%w: invalid rustflags for %s: %w", ErrInvalidManifest, contextStr, err)
		}
	}
	return nil
}

func isSupportedCargoTarget(targetArch, target string) bool {
	switch targetArch {
	case microarch.ArchAMD64:
		return target == "x86_64-unknown-linux-musl" || target == "x86_64-unknown-linux-gnu"
	case microarch.ArchARM64:
		return target == "aarch64-unknown-linux-musl" || target == "aarch64-unknown-linux-gnu"
	default:
		return false
	}
}

func validateCargoDisallowedFlags(flags []string, contextStr string) error {
	for _, flag := range flags {
		if strings.Contains(flag, "\x00") {
			return fmt.Errorf("%w: build flag %q in %s contains NUL", ErrInvalidManifest, flag, contextStr)
		}
		if isCargoControlledFlag(strings.TrimSpace(flag)) {
			return fmt.Errorf("%w: flag %q in %s is controlled by the cargo toolchain driver",
				ErrInvalidManifest, flag, contextStr)
		}
	}
	return nil
}

func isCargoControlledFlag(flag string) bool {
	if isCargoControlledShortFlag(flag) {
		return true
	}
	switch flag {
	case "--message-format",
		"--target",
		"--target-dir",
		"--manifest-path",
		"--package",
		"--bin",
		"--config",
		"--workspace",
		"--all",
		"--all-targets",
		"--bins",
		"--lib",
		"--tests",
		"--test",
		"--examples",
		"--example",
		"--benches",
		"--bench",
		"--release",
		"--profile",
		"--features",
		"--all-features",
		"--no-default-features":
		return true
	}
	for _, prefix := range []string{
		"--message-format=",
		"--target=",
		"--target-dir=",
		"--manifest-path=",
		"--package=",
		"--bin=",
		"--test=",
		"--example=",
		"--bench=",
		"--config=",
		"--profile=",
		"--features=",
	} {
		if strings.HasPrefix(flag, prefix) {
			return true
		}
	}
	return false
}

func isCargoControlledShortFlag(flag string) bool {
	if !strings.HasPrefix(flag, "-") || strings.HasPrefix(flag, "--") {
		return false
	}
	for i := 1; i < len(flag); i++ {
		switch flag[i] {
		case 'p', 'm', 'r', 'F':
			return true
		case 'v', 'q':
			continue
		default:
			return false
		}
	}
	return false
}

func validateExecManifest(m *Manifest) error {
	if m.Exec == nil || len(m.Exec.Command) == 0 || strings.TrimSpace(m.Exec.Command[0]) == "" {
		return fmt.Errorf("%w: exec.command must be a non-empty list with a non-empty executable", ErrInvalidManifest)
	}
	if strings.Contains(m.Exec.WorkDir, "\x00") {
		return fmt.Errorf("%w: exec.work_dir contains NUL", ErrInvalidManifest)
	}
	hasOutputPlaceholder := false
	for _, arg := range m.Exec.Command {
		if strings.Contains(arg, "\x00") {
			return fmt.Errorf("%w: exec.command contains NUL", ErrInvalidManifest)
		}
		if strings.Contains(arg, execOutputPlaceholder) {
			hasOutputPlaceholder = true
		}
	}
	if !hasOutputPlaceholder {
		return fmt.Errorf("%w: exec.command must include the {output} placeholder", ErrInvalidManifest)
	}
	for _, flag := range m.BuildFlags {
		if strings.Contains(flag, "\x00") {
			return fmt.Errorf("%w: manifest build_flags contains NUL", ErrInvalidManifest)
		}
	}
	for _, v := range m.Variants {
		for _, flag := range v.Flags {
			if strings.Contains(flag, "\x00") {
				return fmt.Errorf("%w: variant %s flags contains NUL", ErrInvalidManifest, v.Level)
			}
		}
	}
	return nil
}

func validateManifestFormatAndV3Options(m *Manifest) error {
	if m.FormatVersion == format.FormatVersion1 {
		return fmt.Errorf("%w: %w: Format v1 was removed in v0.4.0; use Format v2", ErrInvalidManifest, format.ErrUnsupportedVersion)
	}
	if m.FormatVersion != 0 && m.FormatVersion != format.FormatVersion2 && m.FormatVersion != format.FormatVersion3 {
		return fmt.Errorf("%w: %w: got format_version %d, expected %d or %d",
			ErrInvalidManifest, format.ErrUnsupportedVersion, m.FormatVersion, format.FormatVersion2, format.FormatVersion3)
	}
	if m.PruneMinUniqueBlocks < 0 {
		return fmt.Errorf("%w: prune_min_unique_blocks %d must be >= 1", ErrInvalidManifest, m.PruneMinUniqueBlocks)
	}
	if m.PruneMinUniqueBlocks > 0 && !m.PruneRedundant {
		return fmt.Errorf("%w: prune_min_unique_blocks requires prune_redundant: true", ErrInvalidManifest)
	}
	if m.PruneRedundant && m.FormatVersion != 0 && m.FormatVersion != format.FormatVersion3 {
		return fmt.Errorf("%w: prune_redundant is only supported with format_version 3", ErrInvalidManifest)
	}
	if m.FsVerity && m.FormatVersion != 0 && m.FormatVersion != format.FormatVersion3 {
		return fmt.Errorf("%w: fs_verity is only supported with format_version 3", ErrInvalidManifest)
	}
	if m.V3ChunkSize != 0 {
		if m.V3ChunkSize < pack.V3MinAvgChunkSize || m.V3ChunkSize > pack.V3MaxAvgChunkSize {
			return fmt.Errorf("%w: v3_chunk_size %d must be between %d and %d bytes",
				ErrInvalidManifest, m.V3ChunkSize, pack.V3MinAvgChunkSize, pack.V3MaxAvgChunkSize)
		}
		if m.FormatVersion != 0 && m.FormatVersion != format.FormatVersion3 {
			return fmt.Errorf("%w: v3_chunk_size is only supported with format_version 3", ErrInvalidManifest)
		}
	}
	return nil
}

func validateCompressionConfig(c, inherited *CompressionConfig, contextStr string) error {
	if c == nil {
		return nil
	}
	if c.EnableDict && c.DictProfitable {
		return fmt.Errorf("%w: %w in %s", ErrInvalidManifest, pack.ErrConflictingDictOptions, contextStr)
	}
	if c.DictSize < 0 || c.DictSize > codec.MaxDictSize {
		return fmt.Errorf("%w: invalid compression.dict_size %d in %s (must be between 1 and %d)",
			ErrInvalidManifest, c.DictSize, contextStr, codec.MaxDictSize)
	}
	var baseProfile, baseAlgo, baseLevel string
	if inherited != nil {
		baseProfile = inherited.Profile
		baseAlgo = inherited.Algorithm
		baseLevel = inherited.Level
	}
	effProfile, effAlgo, effLevel := codec.MergeCompressionOverrides(
		baseProfile, baseAlgo, baseLevel,
		c.Profile, c.Algorithm, c.Level,
	)
	if err := codec.ValidateCompression(effProfile, effAlgo, effLevel); err != nil {
		return fmt.Errorf("%w: invalid compression configuration in %s: %w", ErrInvalidManifest, contextStr, err)
	}
	return nil
}

func validateTargetEnvironment(m *Manifest) error {
	if err := validateEnvMap(m.Env, "manifest root"); err != nil {
		return err
	}
	if m.Toolchain == ToolchainCargo {
		if err := validateCargoEnvMap(m.Env, "manifest root"); err != nil {
			return err
		}
	}
	for _, v := range m.Variants {
		contextStr := fmt.Sprintf("variant %s", v.Level)
		if err := validateEnvMap(v.Env, contextStr); err != nil {
			return err
		}
		if m.Toolchain == ToolchainCargo {
			if err := validateCargoEnvMap(v.Env, contextStr); err != nil {
				return err
			}
		}
	}

	if m.Toolchain != ToolchainGo {
		return nil
	}

	var tierKey, inappKey string
	switch m.TargetArch {
	case microarch.ArchAMD64:
		tierKey = EnvGOAMD64
		inappKey = EnvGOARM64
	case microarch.ArchARM64:
		tierKey = EnvGOARM64
		inappKey = EnvGOAMD64
	}

	if err := validateRootTargetEnvironment(m, tierKey, inappKey); err != nil {
		return err
	}
	return validateVariantTargetEnvironment(m, tierKey, inappKey)
}

func validateCargoEnvMap(env map[string]string, contextStr string) error {
	for k := range env {
		if isForbiddenCargoRustflagsEnvKey(k) {
			return fmt.Errorf(
				"%w: %w: %q in %s is controlled by cargo.rustflags / variants[].rustflags",
				ErrInvalidManifest, ErrInvalidTargetEnv, k, contextStr,
			)
		}
	}
	return nil
}

func isForbiddenCargoRustflagsEnvKey(k string) bool {
	upper := strings.ToUpper(k)
	if upper == "RUSTFLAGS" || upper == "CARGO_ENCODED_RUSTFLAGS" || upper == "CARGO_BUILD_RUSTFLAGS" {
		return true
	}
	return strings.HasPrefix(upper, "CARGO_TARGET_") && strings.HasSuffix(upper, "_RUSTFLAGS")
}

func validateRootTargetEnvironment(m *Manifest, tierKey, inappKey string) error {
	if err := validateEnvMap(m.Env, "manifest root"); err != nil {
		return err
	}
	if _, exists := m.Env[inappKey]; exists {
		return fmt.Errorf("%w: %w: architecture-inapplicable key %q in manifest root for %s",
			ErrInvalidManifest, ErrInvalidTargetEnv, inappKey, m.TargetArch)
	}
	if val, exists := m.Env[EnvGOOS]; exists {
		if val == "" {
			return fmt.Errorf("%w: %w: empty reserved target variable %q in manifest root",
				ErrInvalidManifest, ErrInvalidTargetEnv, EnvGOOS)
		}
		if val != m.TargetOS {
			return fmt.Errorf("%w: %w: root GOOS=%q contradicts manifest target_os=%q",
				ErrInvalidManifest, ErrInvalidTargetEnv, val, m.TargetOS)
		}
	}
	if val, exists := m.Env[EnvGOARCH]; exists {
		if val == "" {
			return fmt.Errorf("%w: %w: empty reserved target variable %q in manifest root",
				ErrInvalidManifest, ErrInvalidTargetEnv, EnvGOARCH)
		}
		if val != m.TargetArch {
			return fmt.Errorf("%w: %w: root GOARCH=%q contradicts manifest target_arch=%q",
				ErrInvalidManifest, ErrInvalidTargetEnv, val, m.TargetArch)
		}
	}
	if rootTier, exists := m.Env[tierKey]; exists {
		if rootTier == "" {
			return fmt.Errorf("%w: %w: empty reserved target variable %q in manifest root",
				ErrInvalidManifest, ErrInvalidTargetEnv, tierKey)
		}
		for _, v := range m.Variants {
			if err := matchDeclaredTier(m.TargetArch, rootTier, v.Level); err != nil {
				return fmt.Errorf("%w: %w: root %s=%q contradicts variant %s: %w",
					ErrInvalidManifest, ErrInvalidTargetEnv, tierKey, rootTier, v.Level, err)
			}
		}
	}
	return nil
}

func validateVariantTargetEnvironment(m *Manifest, tierKey, inappKey string) error {
	for _, v := range m.Variants {
		contextStr := fmt.Sprintf("variant %s", v.Level)
		if err := validateEnvMap(v.Env, contextStr); err != nil {
			return err
		}
		if _, exists := v.Env[inappKey]; exists {
			return fmt.Errorf("%w: %w: architecture-inapplicable key %q in %s for %s",
				ErrInvalidManifest, ErrInvalidTargetEnv, inappKey, contextStr, m.TargetArch)
		}
		if val, exists := v.Env[EnvGOOS]; exists {
			if val == "" {
				return fmt.Errorf("%w: %w: empty reserved target variable %q in %s",
					ErrInvalidManifest, ErrInvalidTargetEnv, EnvGOOS, contextStr)
			}
			if val != m.TargetOS {
				return fmt.Errorf("%w: %w: %s GOOS=%q contradicts manifest target_os=%q",
					ErrInvalidManifest, ErrInvalidTargetEnv, contextStr, val, m.TargetOS)
			}
		}
		if val, exists := v.Env[EnvGOARCH]; exists {
			if val == "" {
				return fmt.Errorf("%w: %w: empty reserved target variable %q in %s",
					ErrInvalidManifest, ErrInvalidTargetEnv, EnvGOARCH, contextStr)
			}
			if val != m.TargetArch {
				return fmt.Errorf("%w: %w: %s GOARCH=%q contradicts manifest target_arch=%q",
					ErrInvalidManifest, ErrInvalidTargetEnv, contextStr, val, m.TargetArch)
			}
		}
		if varTier, exists := v.Env[tierKey]; exists {
			if varTier == "" {
				return fmt.Errorf("%w: %w: empty reserved target variable %q in %s",
					ErrInvalidManifest, ErrInvalidTargetEnv, tierKey, contextStr)
			}
			if err := matchDeclaredTier(m.TargetArch, varTier, v.Level); err != nil {
				return fmt.Errorf("%w: %w: %s %s=%q contradicts declared level: %w",
					ErrInvalidManifest, ErrInvalidTargetEnv, contextStr, tierKey, varTier, err)
			}
		}
	}
	return nil
}

func validateEnvMap(env map[string]string, contextStr string) error {
	for k, v := range env {
		if k == "" {
			return fmt.Errorf("%w: %w: empty environment variable name in %s",
				ErrInvalidManifest, ErrInvalidTargetEnv, contextStr)
		}
		if strings.ContainsAny(k, "=\x00") {
			return fmt.Errorf("%w: %w: environment variable name %q contains invalid characters in %s",
				ErrInvalidManifest, ErrInvalidTargetEnv, k, contextStr)
		}
		if strings.Contains(v, "\x00") {
			return fmt.Errorf("%w: %w: environment variable value for %q contains NUL in %s",
				ErrInvalidManifest, ErrInvalidTargetEnv, k, contextStr)
		}
	}
	return nil
}

func matchDeclaredTier(arch, envVal, declaredLevel string) error {
	switch arch {
	case microarch.ArchAMD64:
		if envVal != declaredLevel {
			return fmt.Errorf("expected %q, got %q", declaredLevel, envVal)
		}
	case microarch.ArchARM64:
		if err := matchARM64Setting(envVal, declaredLevel); err != nil {
			return err
		}
	}
	return nil
}

func cloneManifest(m *Manifest) *Manifest {
	if m == nil {
		return nil
	}
	clone := *m
	if m.BuildFlags != nil {
		clone.BuildFlags = slices.Clone(m.BuildFlags)
	}
	if m.Tags != nil {
		clone.Tags = slices.Clone(m.Tags)
	}
	if m.Env != nil {
		clone.Env = make(map[string]string, len(m.Env))
		for k, v := range m.Env {
			clone.Env[k] = v
		}
	}
	if m.Cargo != nil {
		cargoCopy := *m.Cargo
		if m.Cargo.Locked != nil {
			locked := *m.Cargo.Locked
			cargoCopy.Locked = &locked
		}
		if m.Cargo.Features != nil {
			cargoCopy.Features = slices.Clone(m.Cargo.Features)
		}
		if m.Cargo.Rustflags != nil {
			cargoCopy.Rustflags = slices.Clone(m.Cargo.Rustflags)
		}
		clone.Cargo = &cargoCopy
	}
	if m.Exec != nil {
		execCopy := *m.Exec
		if m.Exec.Command != nil {
			execCopy.Command = slices.Clone(m.Exec.Command)
		}
		clone.Exec = &execCopy
	}
	if m.Compression != nil {
		comp := *m.Compression
		clone.Compression = &comp
	}
	if m.Variants != nil {
		clone.Variants = make([]VariantConfig, len(m.Variants))
		for i, v := range m.Variants {
			varClone := v
			if v.Flags != nil {
				varClone.Flags = slices.Clone(v.Flags)
			}
			if v.Rustflags != nil {
				varClone.Rustflags = slices.Clone(v.Rustflags)
			}
			if v.Env != nil {
				varClone.Env = make(map[string]string, len(v.Env))
				for k, val := range v.Env {
					varClone.Env[k] = val
				}
			}
			if v.Compression != nil {
				comp := *v.Compression
				varClone.Compression = &comp
			}
			clone.Variants[i] = varClone
		}
	}
	return &clone
}
