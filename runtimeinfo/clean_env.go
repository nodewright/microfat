package runtimeinfo

import "strings"

// CleanChildEnvOptions configures optional stripping behavior for CleanChildEnvWithOptions.
type CleanChildEnvOptions struct {
	// StripAutoTunedGoEnv removes GOMEMLIMIT, GOMAXPROCS, and GOGC entries
	// whose value exactly matches the launcher-emitted MICROFAT_CGROUP_*
	// recommendation in env (MICROFAT_CGROUP_GOMEMLIMIT,
	// MICROFAT_CGROUP_GOMAXPROCS, and MICROFAT_CGROUP_GOGC respectively),
	// preserving explicit operator-supplied values that differ.
	StripAutoTunedGoEnv bool
}

// internalTelemetryKeys is the authoritative set of launcher-emitted
// MICROFAT_* telemetry variables shared with readLauncher and readCgroup.
// Caller/operator keys (notably MICROFAT_EXEC_MODE and MICROFAT_EXPORT_META)
// are intentionally excluded so they survive child process invocation untouched.
var internalTelemetryKeys = map[string]struct{}{
	envOriginalExe:               {},
	envSelectedVariant:           {},
	envHostArch:                  {},
	envHostLevel:                 {},
	envDispatchMode:              {},
	envSelectedSHA256:            {},
	envSelectedSize:              {},
	envPolicyApplied:             {},
	envOverrideReason:            {},
	envCgroupVersion:             {},
	envCgroupLimitBytes:          {},
	envCgroupHighBytes:           {},
	envCgroupEffectiveLimitBytes: {},
	envCgroupCPUs:                {},
	envCgroupGOMEMLIMIT:          {},
	envCgroupGOMAXPROCS:          {},
	envCgroupGOGC:                {},
	envCgroupGCProfile:           {},
	envCgroupGOGCSkippedReason:   {},
}

type autoTunedRecommendations struct {
	gomemlimit     string
	seenGOMEMLIMIT bool
	gomaxprocs     string
	seenGOMAXPROCS bool
	gogc           string
	seenGOGC       bool
}

// CleanChildEnv returns a copy of env with all internal MICROFAT_* launcher
// telemetry variables removed while preserving operator configuration variables
// (such as MICROFAT_EXEC_MODE, MICROFAT_AUTOTUNE, and MICROFAT_CACHE_DIR),
// Go runtime variables, and all other environment entries.
func CleanChildEnv(env []string) []string {
	return CleanChildEnvWithOptions(env, CleanChildEnvOptions{})
}

// CleanChildEnvWithOptions returns a copy of env with internal MICROFAT_*
// launcher telemetry variables removed and optional auto-tuned Go runtime
// environment stripping applied according to opts.
func CleanChildEnvWithOptions(env []string, opts CleanChildEnvOptions) []string {
	out := make([]string, 0, len(env))
	var recs autoTunedRecommendations
	if opts.StripAutoTunedGoEnv {
		recs = resolveAutoTunedRecommendations(env)
	}
	for _, entry := range env {
		key, val, ok := strings.Cut(entry, "=")
		if !ok || key == "" {
			out = append(out, entry)
			continue
		}
		if _, internal := internalTelemetryKeys[key]; internal {
			continue
		}
		if opts.StripAutoTunedGoEnv && shouldStripAutoTunedGoVar(key, val, recs) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func resolveAutoTunedRecommendations(env []string) autoTunedRecommendations {
	var recs autoTunedRecommendations
	for _, entry := range env {
		key, val, ok := strings.Cut(entry, "=")
		if !ok || key == "" {
			continue
		}
		switch key {
		case envCgroupGOMEMLIMIT:
			if !recs.seenGOMEMLIMIT {
				recs.gomemlimit = val
				recs.seenGOMEMLIMIT = true
			}
		case envCgroupGOMAXPROCS:
			if !recs.seenGOMAXPROCS {
				recs.gomaxprocs = val
				recs.seenGOMAXPROCS = true
			}
		case envCgroupGOGC:
			if !recs.seenGOGC {
				recs.gogc = val
				recs.seenGOGC = true
			}
		}
		if recs.seenGOMEMLIMIT && recs.seenGOMAXPROCS && recs.seenGOGC {
			break
		}
	}
	return recs
}

func shouldStripAutoTunedGoVar(key, val string, recs autoTunedRecommendations) bool {
	switch key {
	case envGOMEMLIMIT:
		return recs.seenGOMEMLIMIT && recs.gomemlimit != "" && val == recs.gomemlimit
	case envGOMAXPROCS:
		return recs.seenGOMAXPROCS && recs.gomaxprocs != "" && val == recs.gomaxprocs
	case envGOGC:
		return recs.seenGOGC && recs.gogc != "" && val == recs.gogc
	default:
		return false
	}
}
