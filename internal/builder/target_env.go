package builder

import (
	"fmt"
	"maps"
	"sort"
	"strings"

	"github.com/nodewright/microfat/internal/microarch"
)

// Reserved target environment variable names controlled exclusively by the manifest.
const (
	EnvGOOS    = "GOOS"
	EnvGOARCH  = "GOARCH"
	EnvGOAMD64 = "GOAMD64"
	EnvGOARM64 = "GOARM64"
)

const (
	sourceDateEpochEnv  = "SOURCE_DATE_EPOCH"
	cargoIncrementalEnv = "CARGO_INCREMENTAL"
)

// assembleTargetEnv constructs a deterministic, deduplicated compiler environment
// for compiling variant v of manifest m. Controlled target keys (GOOS, GOARCH, GOAMD64, GOARM64)
// are stripped from the ambient environment, validated ordinary variables are overlaid
// in ambient -> root -> variant order, and exactly one authoritative GOOS, GOARCH, and active
// architecture-tier variable is added. An ambient SOURCE_DATE_EPOCH is preserved unchanged.
func assembleTargetEnv(ambient []string, m *Manifest, v VariantConfig) []string {
	envMap, sourceDateEpoch, preserveEpoch := parseAmbientEnv(ambient, isReservedTargetKey)

	overlayEnv(envMap, m.Env, isReservedTargetKey)
	overlayEnv(envMap, v.Env, isReservedTargetKey)

	// The reproducible-build environment contract preserves an already exported
	// SOURCE_DATE_EPOCH unchanged for build children, including manifest builds.
	if preserveEpoch {
		envMap[sourceDateEpochEnv] = sourceDateEpoch
	}

	// Add authoritative target configuration
	envMap[EnvGOOS] = m.TargetOS
	envMap[EnvGOARCH] = m.TargetArch
	switch m.TargetArch {
	case microarch.ArchAMD64:
		envMap[EnvGOAMD64] = v.Level
	case microarch.ArchARM64:
		envMap[EnvGOARM64] = v.Level
	}

	return sortEnvMap(envMap)
}

// assembleNonGoTargetEnv constructs a deterministic, deduplicated environment for non-Go
// toolchains (cargo, exec). Ambient SOURCE_DATE_EPOCH is preserved unchanged, and variables
// are overlaid in ambient -> m.Env -> v.Env -> extra order. For cargo, ambient RUSTFLAGS,
// CARGO_ENCODED_RUSTFLAGS, CARGO_BUILD_RUSTFLAGS, and CARGO_TARGET_*_RUSTFLAGS are stripped
// and CARGO_INCREMENTAL=0 is defaulted unless overridden by m.Env or v.Env.
func assembleNonGoTargetEnv(ambient []string, m *Manifest, v VariantConfig, extra map[string]string) []string {
	isCargo := m != nil && m.Toolchain == ToolchainCargo
	var stripKey func(string) bool
	if isCargo {
		stripKey = isForbiddenCargoRustflagsEnvKey
	}

	envMap, sourceDateEpoch, preserveEpoch := parseAmbientEnv(ambient, stripKey)
	if isCargo {
		envMap[cargoIncrementalEnv] = "0"
	}

	if m != nil {
		overlayEnv(envMap, m.Env, stripKey)
	}
	overlayEnv(envMap, v.Env, stripKey)
	maps.Copy(envMap, extra)

	if preserveEpoch {
		envMap[sourceDateEpochEnv] = sourceDateEpoch
	}

	return sortEnvMap(envMap)
}

func parseAmbientEnv(ambient []string, strip func(string) bool) (envMap map[string]string, sourceDateEpoch string, preserveEpoch bool) {
	envMap = make(map[string]string, len(ambient))
	for _, entry := range ambient {
		k, val, ok := strings.Cut(entry, "=")
		if !ok || k == "" {
			continue
		}
		if strip != nil && strip(k) {
			continue
		}
		envMap[k] = val
	}
	sourceDateEpoch, preserveEpoch = envMap[sourceDateEpochEnv]
	return envMap, sourceDateEpoch, preserveEpoch
}

func overlayEnv(dst, src map[string]string, strip func(string) bool) {
	for k, val := range src {
		if strip != nil && strip(k) {
			continue
		}
		dst[k] = val
	}
}

func sortEnvMap(envMap map[string]string) []string {
	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	result := make([]string, len(keys))
	for i, k := range keys {
		result[i] = fmt.Sprintf("%s=%s", k, envMap[k])
	}
	return result
}

func isReservedTargetKey(k string) bool {
	return k == EnvGOOS || k == EnvGOARCH || k == EnvGOAMD64 || k == EnvGOARM64
}
