package microarch

import (
	"fmt"
	"strings"
)

const (
	rustCodegenFlag          = "-C"
	rustCodegenLongFlag      = "--codegen"
	rustCodegenTargetCPU     = "target-cpu"
	rustCodegenTargetFeature = "target-feature"
	rustTargetCPUGeneric     = "generic"
	rustTargetCPUNative      = "native"
	rustFeatureCRTStatic     = "crt-static"
)

type arm64RustFeatureSpec struct {
	rustName       string
	microarchNames []string
	tier           string
}

// arm64RustFeatureSpecs defines the canonical ARM64 Rust target-feature order,
// mapping from arm64LevelRequirements feature names, and minimum ARM64 tier.
var arm64RustFeatureSpecs = []arm64RustFeatureSpec{
	{rustName: "neon", microarchNames: []string{"fp", "asimd"}, tier: ARM64v8_0},
	{rustName: "lse", microarchNames: []string{"atomics"}, tier: ARM64v8_1},
	{rustName: "crc", microarchNames: []string{"crc32"}, tier: ARM64v8_1},
	{rustName: "fp16", microarchNames: []string{"fphp", "asimdhp"}, tier: ARM64v8_2},
	{rustName: "jsconv", microarchNames: []string{"jscvt"}, tier: ARM64v8_3},
	{rustName: "fcma", tier: ARM64v8_3},
	{rustName: "rcpc", microarchNames: []string{"lrcpc"}, tier: ARM64v8_3},
	{rustName: "dpb", microarchNames: []string{"dcpop"}, tier: ARM64v8_4},
	{rustName: "dotprod", microarchNames: []string{"asimddp"}, tier: ARM64v8_4},
	{rustName: "dit", tier: ARM64v8_5},
	{rustName: "i8mm", tier: ARM64v8_6},
	{rustName: "bf16", tier: ARM64v8_6},
	{rustName: "wfxt", tier: ARM64v8_7},
	{rustName: "mops", tier: ARM64v8_8},
	{rustName: "hbc", tier: ARM64v8_8},
	{rustName: "gcs", tier: ARM64v8_9},
	{rustName: "the", tier: ARM64v8_9},
	{rustName: "sve", tier: ARM64v9_0},
	{rustName: "sve2", tier: ARM64v9_2},
	{rustName: "sme", tier: ARM64v9_3},
	{rustName: "sme2", tier: ARM64v9_5},
}

var arm64MicroarchToRustFeature = func() map[string]string {
	m := make(map[string]string, len(arm64RustFeatureSpecs))
	for _, spec := range arm64RustFeatureSpecs {
		if len(spec.microarchNames) == 0 {
			m[spec.rustName] = spec.rustName
			continue
		}
		for _, microName := range spec.microarchNames {
			m[microName] = spec.rustName
		}
	}
	return m
}()

var arm64ISAFeatureTiers = func() map[string]string {
	presets := map[string]string{
		"v8a":   ARM64v8_0,
		"v8.0a": ARM64v8_0,
		"v8.1a": ARM64v8_1,
		"v8.2a": ARM64v8_2,
		"v8.3a": ARM64v8_3,
		"v8.4a": ARM64v8_4,
		"v8.5a": ARM64v8_5,
		"v8.6a": ARM64v8_6,
		"v8.7a": ARM64v8_7,
		"v8.8a": ARM64v8_8,
		"v8.9a": ARM64v8_9,
		"v9a":   ARM64v9_0,
		"v9.0a": ARM64v9_0,
		"v9.1a": ARM64v9_1,
		"v9.2a": ARM64v9_2,
		"v9.3a": ARM64v9_3,
		"v9.4a": ARM64v9_4,
		"v9.5a": ARM64v9_5,
	}
	for _, spec := range arm64RustFeatureSpecs {
		presets[spec.rustName] = spec.tier
	}
	return presets
}()

var amd64CanonicalTargetCPUs = map[string]string{
	AMD64v1: "x86-64",
	AMD64v2: "x86-64-v2",
	AMD64v3: "x86-64-v3",
	AMD64v4: "x86-64-v4",
}

var amd64AllowedTargetCPUs = map[string]string{
	"x86-64":    AMD64v1,
	"x86-64-v1": AMD64v1,
	"x86-64-v2": AMD64v2,
	"x86-64-v3": AMD64v3,
	"x86-64-v4": AMD64v4,
}

var arm64RejectedNonDAGFeatures = map[string]struct{}{
	"aes":          {},
	"sha2":         {},
	"sha3":         {},
	"sm4":          {},
	"pmull":        {},
	"crypto":       {},
	"sve-aes":      {},
	"sve-aes2":     {},
	"sve-sha3":     {},
	"sve-sm4":      {},
	"sve2-aes":     {},
	"sve2-sha3":    {},
	"sve2-sm4":     {},
	"ssve-aes":     {},
	"rand":         {},
	"mte":          {},
	"paca":         {},
	"pacg":         {},
	"bti":          {},
	"lse128":       {},
	"f32mm":        {},
	"f64mm":        {},
	"sve2-bitperm": {},
	"sve-bitperm":  {},
	"fp8":          {},
	"fp8fma":       {},
	"fp8dot2":      {},
	"fp8dot4":      {},
	"ssve-fp8fma":  {},
	"ssve-fp8dot2": {},
	"ssve-fp8dot4": {},
}

var amd64ISAFeatureTiers = map[string]string{
	"sse":        AMD64v1,
	"sse2":       AMD64v1,
	"fxsr":       AMD64v1,
	"x87":        AMD64v1,
	"cmov":       AMD64v1,
	"cx8":        AMD64v1,
	"sse3":       AMD64v2,
	"ssse3":      AMD64v2,
	"sse4.1":     AMD64v2,
	"sse4.2":     AMD64v2,
	"popcnt":     AMD64v2,
	"cx16":       AMD64v2,
	"cmpxchg16b": AMD64v2,
	"lahfsahf":   AMD64v2,
	"avx":        AMD64v3,
	"avx2":       AMD64v3,
	"bmi1":       AMD64v3,
	"bmi2":       AMD64v3,
	"fma":        AMD64v3,
	"f16c":       AMD64v3,
	"lzcnt":      AMD64v3,
	"movbe":      AMD64v3,
	"osxsave":    AMD64v3,
	"xsave":      AMD64v3,
	"avx512f":    AMD64v4,
	"avx512bw":   AMD64v4,
	"avx512cd":   AMD64v4,
	"avx512dq":   AMD64v4,
	"avx512vl":   AMD64v4,
}

var amd64RejectedCryptoFeatures = map[string]struct{}{
	"aes":  {},
	"sha":  {},
	"vaes": {},
}

// ARM64RustTargetFeatures derives the canonical rustc target-feature tokens (prefixed with "+")
// for an ARM64 microarchitecture tier from the arm64LevelRequirements DAG without enabling
// optional non-DAG crypto or security extensions.
func ARM64RustTargetFeatures(tier string) ([]string, error) {
	if Rank(ArchARM64, tier) < 0 {
		return nil, fmt.Errorf("unsupported arm64 microarchitecture tier %q", tier)
	}
	normTier := Normalize(tier)

	required := make(map[string]bool)
	if !collectARM64Requirements(normTier, required) {
		return nil, fmt.Errorf("arm64 tier %q has no requirement definition", tier)
	}

	rustEnabled := make(map[string]bool, len(arm64RustFeatureSpecs))
	for feat := range required {
		if rustFeat, ok := arm64MicroarchToRustFeature[feat]; ok {
			rustEnabled[rustFeat] = true
		}
	}

	out := make([]string, 0, len(rustEnabled))
	for _, spec := range arm64RustFeatureSpecs {
		if rustEnabled[spec.rustName] {
			out = append(out, "+"+spec.rustName)
		}
	}
	return out, nil
}

// CanonicalRustflagsForTier returns the deterministic rustc flags for compiling
// a target microarchitecture tier on arch without pulling out-of-tier optional ISA extensions.
func CanonicalRustflagsForTier(arch, tier string) ([]string, error) {
	canonArch, normTier, err := validateArchAndTier(arch, tier)
	if err != nil {
		return nil, err
	}

	switch canonArch {
	case ArchAMD64:
		cpu, ok := amd64CanonicalTargetCPUs[normTier]
		if !ok {
			return nil, fmt.Errorf("unsupported amd64 microarchitecture tier %q", tier)
		}
		return []string{rustCodegenFlag, rustCodegenTargetCPU + "=" + cpu}, nil
	case ArchARM64:
		feats, err := ARM64RustTargetFeatures(normTier)
		if err != nil {
			return nil, err
		}
		return []string{rustCodegenFlag, rustCodegenTargetFeature + "=" + strings.Join(feats, ",")}, nil
	default:
		return nil, fmt.Errorf("unsupported target architecture %q for rustflags", arch)
	}
}

// ValidateRustflagsForTier validates user-supplied RUSTFLAGS elements against the declared
// target architecture and microarchitecture tier, rejecting flags that violate tier safety
// or contain Cargo encoded-rustflags control delimiters (\x1f or \x00).
func ValidateRustflagsForTier(arch, tier string, flags []string) error {
	canonArch, normTier, err := validateArchAndTier(arch, tier)
	if err != nil {
		return err
	}

	for _, flag := range flags {
		if strings.ContainsAny(flag, "\x00\x1f") {
			return fmt.Errorf("rustflag %q contains forbidden control byte (NUL or 0x1f)", flag)
		}
	}

	expectCodegenArg := false
	danglingFlag := ""
	for _, flag := range flags {
		trimmed := strings.TrimSpace(flag)
		var codegenArg string
		switch {
		case expectCodegenArg:
			codegenArg = trimmed
			expectCodegenArg = false
			danglingFlag = ""
		case trimmed == rustCodegenFlag || trimmed == rustCodegenLongFlag:
			expectCodegenArg = true
			danglingFlag = trimmed
			continue
		case strings.HasPrefix(trimmed, rustCodegenLongFlag+"="):
			codegenArg = strings.TrimSpace(strings.TrimPrefix(trimmed, rustCodegenLongFlag+"="))
		case strings.HasPrefix(trimmed, rustCodegenFlag):
			codegenArg = strings.TrimSpace(strings.TrimPrefix(trimmed, rustCodegenFlag))
		default:
			continue
		}

		if err := validateCodegenOption(canonArch, normTier, codegenArg); err != nil {
			return err
		}
	}
	if expectCodegenArg {
		return fmt.Errorf("dangling %s flag without codegen option", danglingFlag)
	}

	return nil
}

func validateArchAndTier(arch, tier string) (string, string, error) {
	canonArch := canonicalArch(arch)
	if canonArch != ArchAMD64 && canonArch != ArchARM64 {
		return "", "", fmt.Errorf("unsupported target architecture %q for rustflags", arch)
	}
	if Rank(canonArch, tier) < 0 {
		return "", "", fmt.Errorf("invalid microarchitecture tier %q for architecture %s", tier, canonArch)
	}
	return canonArch, Normalize(tier), nil
}

func validateCodegenOption(canonArch, tier, codegenArg string) error {
	key, rawVal, hasEq := strings.Cut(codegenArg, "=")
	key = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(key)), "_", "-")
	val := strings.ToLower(strings.TrimSpace(rawVal))

	switch key {
	case rustCodegenTargetCPU:
		if !hasEq || val == "" {
			return fmt.Errorf("-C %s requires a non-empty CPU name", rustCodegenTargetCPU)
		}
		return validateTargetCPUForTier(canonArch, tier, val)
	case rustCodegenTargetFeature:
		if !hasEq {
			return fmt.Errorf("-C %s requires a feature specification", rustCodegenTargetFeature)
		}
		return validateTargetFeaturesForTier(canonArch, tier, val)
	default:
		return nil
	}
}

func validateTargetCPUForTier(canonArch, tier, cpu string) error {
	if cpu == rustTargetCPUNative {
		return fmt.Errorf("-C %s=%s is not allowed for deterministic %s tier %s", rustCodegenTargetCPU, cpu, canonArch, tier)
	}

	switch canonArch {
	case ArchARM64:
		if cpu != rustTargetCPUGeneric {
			return fmt.Errorf("-C %s=%s is not allowed on %s; only %q is permitted for tier %s",
				rustCodegenTargetCPU, cpu, canonArch, rustTargetCPUGeneric, tier)
		}
		return nil
	case ArchAMD64:
		cpuTier, ok := amd64AllowedTargetCPUs[cpu]
		if !ok {
			return fmt.Errorf("-C %s=%s is not a canonical x86-64 microarchitecture level for tier %s",
				rustCodegenTargetCPU, cpu, tier)
		}
		if !TierSatisfies(ArchAMD64, cpuTier, tier) {
			return fmt.Errorf("-C %s=%s (%s) exceeds declared tier %s",
				rustCodegenTargetCPU, cpu, cpuTier, tier)
		}
		return nil
	default:
		return fmt.Errorf("unsupported target architecture %q", canonArch)
	}
}

func validateTargetFeaturesForTier(canonArch, tier, spec string) error {
	if spec == "" {
		return nil
	}
	for _, rawTok := range strings.Split(spec, ",") {
		tok := strings.TrimSpace(rawTok)
		if tok == "" {
			continue
		}
		if strings.HasPrefix(tok, "-") {
			// Negated features cannot introduce unsupported instructions.
			continue
		}
		feat, isPositive := strings.CutPrefix(tok, "+")
		if !isPositive || feat == "" {
			return fmt.Errorf("invalid target-feature token %q in -C %s", tok, rustCodegenTargetFeature)
		}
		if feat == rustFeatureCRTStatic {
			continue
		}

		if err := validatePositiveISAFeature(canonArch, tier, feat); err != nil {
			return err
		}
	}
	return nil
}

func validatePositiveISAFeature(canonArch, tier, feat string) error {
	switch canonArch {
	case ArchARM64:
		if _, rejected := arm64RejectedNonDAGFeatures[feat]; rejected {
			return fmt.Errorf("arm64 target-feature +%s is an optional non-DAG extension outside tier %s", feat, tier)
		}
		featTier, known := arm64ISAFeatureTiers[feat]
		if !known {
			return fmt.Errorf("unrecognized or unsupported arm64 target-feature +%s for tier %s", feat, tier)
		}
		if !TierSatisfies(ArchARM64, featTier, tier) {
			return fmt.Errorf("arm64 target-feature +%s (requires %s) exceeds declared tier %s", feat, featTier, tier)
		}
		return nil
	case ArchAMD64:
		if _, rejected := amd64RejectedCryptoFeatures[feat]; rejected {
			return fmt.Errorf("amd64 target-feature +%s is an optional crypto extension outside baseline tier %s", feat, tier)
		}
		featTier, known := amd64ISAFeatureTiers[feat]
		if !known {
			return fmt.Errorf("unrecognized or unsupported amd64 target-feature +%s for tier %s", feat, tier)
		}
		if !TierSatisfies(ArchAMD64, featTier, tier) {
			return fmt.Errorf("amd64 target-feature +%s (requires %s) exceeds declared tier %s", feat, featTier, tier)
		}
		return nil
	default:
		return fmt.Errorf("unsupported target architecture %q", canonArch)
	}
}
