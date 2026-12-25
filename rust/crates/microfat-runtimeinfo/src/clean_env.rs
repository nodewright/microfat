//! Child environment scrubbing in strict parity with Go `runtimeinfo.CleanChildEnv`
//! and `microfat_stub_core::policy::is_microfat_internal_env`.

use std::ffi::{OsStr, OsString};
use std::process::Command;

use microfat_stub_core::policy::is_microfat_internal_env;

use crate::{
    ENV_CGROUP_GOGC, ENV_CGROUP_GOMAXPROCS, ENV_CGROUP_GOMEMLIMIT, ENV_GOGC, ENV_GOMAXPROCS,
    ENV_GOMEMLIMIT,
};

/// Options controlling optional auto-tuned Go variable stripping.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct CleanChildEnvOptions {
    /// Removes `GOMEMLIMIT`, `GOMAXPROCS`, and `GOGC` entries whose values match
    /// the first occurrence (when non-empty) of the launcher-emitted `MICROFAT_CGROUP_*` recommendation.
    pub strip_auto_tuned_go_env: bool,
}

#[derive(Default)]
struct AutoTunedRecommendations {
    gomemlimit: Option<Vec<u8>>,
    gomaxprocs: Option<Vec<u8>>,
    gogc: Option<Vec<u8>>,
}

/// Reports whether `key` is one of the 19 internal `MICROFAT_*` launcher telemetry keys.
#[inline]
pub fn is_internal_telemetry_key(key: &str) -> bool {
    is_microfat_internal_env(key.as_bytes())
}

/// Strips the 19 internal `MICROFAT_*` launcher telemetry variables while preserving
/// operator configuration (e.g., `MICROFAT_EXEC_MODE`, `MICROFAT_EXPORT_META`) and Go variables.
pub fn clean_child_env<I, K, V>(vars: I) -> Vec<(OsString, OsString)>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<OsString>,
    V: Into<OsString>,
{
    clean_child_env_with_options(vars, CleanChildEnvOptions::default())
}

/// Strips internal `MICROFAT_*` launcher telemetry and optionally strips launcher-tuned
/// Go runtime variables matching `MICROFAT_CGROUP_*` recommendations.
pub fn clean_child_env_with_options<I, K, V>(
    vars: I,
    opts: CleanChildEnvOptions,
) -> Vec<(OsString, OsString)>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<OsString>,
    V: Into<OsString>,
{
    let items: Vec<(OsString, OsString)> = vars
        .into_iter()
        .map(|(k, v)| (k.into(), v.into()))
        .collect();
    let recs = if opts.strip_auto_tuned_go_env {
        resolve_recs_pairs(&items)
    } else {
        AutoTunedRecommendations::default()
    };

    let mut out = Vec::with_capacity(items.len());
    for (k, v) in items {
        let Some(kb) = os_str_bytes(&k) else {
            out.push((k, v));
            continue;
        };
        if is_microfat_internal_env(kb) {
            continue;
        }
        if opts.strip_auto_tuned_go_env {
            if let Some(vb) = os_str_bytes(&v) {
                if should_strip_go_var(kb, vb, &recs) {
                    continue;
                }
            }
        }
        out.push((k, v));
    }
    out
}

/// Slice helper operating on raw `KEY=VALUE` entries while preserving malformed entries
/// without `=` and empty-key entries (`=val`), mirroring Go `CleanChildEnvWithOptions`.
pub fn clean_child_env_entries(entries: &[String], opts: CleanChildEnvOptions) -> Vec<String> {
    let mut recs = AutoTunedRecommendations::default();
    if opts.strip_auto_tuned_go_env {
        for entry in entries {
            if let Some((k, v)) = entry.split_once('=') {
                if !k.is_empty() {
                    record_rec(&mut recs, k.as_bytes(), v.as_bytes());
                }
            }
        }
    }

    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let Some((k, v)) = entry.split_once('=') else {
            out.push(entry.clone());
            continue;
        };
        if k.is_empty() {
            out.push(entry.clone());
            continue;
        }
        if is_microfat_internal_env(k.as_bytes()) {
            continue;
        }
        if opts.strip_auto_tuned_go_env && should_strip_go_var(k.as_bytes(), v.as_bytes(), &recs) {
            continue;
        }
        out.push(entry.clone());
    }
    out
}

/// Replaces `cmd`'s environment with the scrubbed current process environment.
pub fn apply_clean_child_env(cmd: &mut Command, opts: CleanChildEnvOptions) {
    let cleaned = clean_child_env_with_options(std::env::vars_os(), opts);
    cmd.env_clear().envs(cleaned);
}

#[cfg(unix)]
#[inline]
fn os_str_bytes(s: &OsStr) -> Option<&[u8]> {
    use std::os::unix::ffi::OsStrExt;
    Some(s.as_bytes())
}

#[cfg(not(unix))]
#[inline]
fn os_str_bytes(s: &OsStr) -> Option<&[u8]> {
    s.to_str().map(str::as_bytes)
}

fn resolve_recs_pairs(items: &[(OsString, OsString)]) -> AutoTunedRecommendations {
    let mut recs = AutoTunedRecommendations::default();
    for (k, v) in items {
        if let (Some(kb), Some(vb)) = (os_str_bytes(k), os_str_bytes(v)) {
            record_rec(&mut recs, kb, vb);
        }
    }
    recs
}

fn record_rec(recs: &mut AutoTunedRecommendations, key: &[u8], val: &[u8]) {
    if key == ENV_CGROUP_GOMEMLIMIT.as_bytes() && recs.gomemlimit.is_none() {
        recs.gomemlimit = Some(val.to_vec());
    } else if key == ENV_CGROUP_GOMAXPROCS.as_bytes() && recs.gomaxprocs.is_none() {
        recs.gomaxprocs = Some(val.to_vec());
    } else if key == ENV_CGROUP_GOGC.as_bytes() && recs.gogc.is_none() {
        recs.gogc = Some(val.to_vec());
    }
}

fn matches_non_empty(rec: &Option<Vec<u8>>, val: &[u8]) -> bool {
    matches!(rec.as_deref(), Some(expected) if !expected.is_empty() && expected == val)
}

fn should_strip_go_var(key: &[u8], val: &[u8], recs: &AutoTunedRecommendations) -> bool {
    if key == ENV_GOMEMLIMIT.as_bytes() {
        matches_non_empty(&recs.gomemlimit, val)
    } else if key == ENV_GOMAXPROCS.as_bytes() {
        matches_non_empty(&recs.gomaxprocs, val)
    } else if key == ENV_GOGC.as_bytes() {
        matches_non_empty(&recs.gogc, val)
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ENV_AUTOTUNE, ENV_CACHE_DIR, ENV_CGROUP_CPUS, ENV_CGROUP_EFFECTIVE_LIMIT_BYTES,
        ENV_CGROUP_GC_PROFILE, ENV_CGROUP_GOGC_SKIPPED_REASON, ENV_CGROUP_HIGH_BYTES,
        ENV_CGROUP_LIMIT_BYTES, ENV_CGROUP_VERSION, ENV_DISPATCH_MODE, ENV_EXEC_MODE,
        ENV_EXPORT_META, ENV_HOST_ARCH, ENV_HOST_LEVEL, ENV_ORIGINAL_EXE, ENV_OVERRIDE_REASON,
        ENV_POLICY_APPLIED, ENV_SELECTED_SHA256, ENV_SELECTED_SIZE, ENV_SELECTED_VARIANT,
    };

    const ALL_INTERNAL_KEYS: [&str; 19] = [
        ENV_ORIGINAL_EXE,
        ENV_SELECTED_VARIANT,
        ENV_HOST_ARCH,
        ENV_HOST_LEVEL,
        ENV_DISPATCH_MODE,
        ENV_SELECTED_SHA256,
        ENV_SELECTED_SIZE,
        ENV_POLICY_APPLIED,
        ENV_OVERRIDE_REASON,
        ENV_CGROUP_VERSION,
        ENV_CGROUP_LIMIT_BYTES,
        ENV_CGROUP_HIGH_BYTES,
        ENV_CGROUP_EFFECTIVE_LIMIT_BYTES,
        ENV_CGROUP_CPUS,
        ENV_CGROUP_GOMEMLIMIT,
        ENV_CGROUP_GOMAXPROCS,
        ENV_CGROUP_GOGC,
        ENV_CGROUP_GC_PROFILE,
        ENV_CGROUP_GOGC_SKIPPED_REASON,
    ];

    #[test]
    fn strips_all_19_internal_keys_and_preserves_operator_keys() {
        let mut vars: Vec<(&str, &str)> = ALL_INTERNAL_KEYS.iter().map(|k| (*k, "v")).collect();
        for key in ALL_INTERNAL_KEYS {
            assert!(is_internal_telemetry_key(key), "missing key {key}");
        }
        for preserved in [ENV_EXEC_MODE, ENV_EXPORT_META, ENV_AUTOTUNE, ENV_CACHE_DIR] {
            assert!(!is_internal_telemetry_key(preserved));
            vars.push((preserved, "keep"));
        }
        vars.push((ENV_GOMEMLIMIT, "v"));

        let cleaned = clean_child_env(vars);
        let keys: Vec<String> = cleaned
            .iter()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            keys,
            vec![
                ENV_EXEC_MODE,
                ENV_EXPORT_META,
                ENV_AUTOTUNE,
                ENV_CACHE_DIR,
                ENV_GOMEMLIMIT,
            ]
        );
    }

    #[test]
    fn strip_auto_tuned_go_env_uses_first_occurrence_exact_match() {
        let vars = vec![
            (ENV_CGROUP_GOMEMLIMIT, "100B"),
            (ENV_CGROUP_GOMEMLIMIT, "200B"),
            (ENV_CGROUP_GOMAXPROCS, "2"),
            (ENV_CGROUP_GOGC, "75"),
            (ENV_GOMEMLIMIT, "100B"),
            (ENV_GOMEMLIMIT, "200B"),
            (ENV_GOMAXPROCS, "4"),
            (ENV_GOGC, "75"),
            (ENV_EXEC_MODE, "auto"),
        ];
        let cleaned = clean_child_env_with_options(
            vars,
            CleanChildEnvOptions {
                strip_auto_tuned_go_env: true,
            },
        );
        let got: Vec<(String, String)> = cleaned
            .into_iter()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (ENV_GOMEMLIMIT.to_string(), "200B".to_string()),
                (ENV_GOMAXPROCS.to_string(), "4".to_string()),
                (ENV_EXEC_MODE.to_string(), "auto".to_string()),
            ]
        );
    }

    #[test]
    fn entries_helper_preserves_malformed_and_empty_keys_and_respects_empty_rec() {
        let entries: Vec<String> = [
            "MALFORMED",
            "=val",
            "MICROFAT_ORIGINAL_EXE=/bin/app",
            "MICROFAT_CGROUP_GOMEMLIMIT=",
            "MICROFAT_CGROUP_GOMEMLIMIT=100B",
            "GOMEMLIMIT=",
            "GOMEMLIMIT=100B",
            "MICROFAT_EXEC_MODE=cache",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();

        let stripped = clean_child_env_entries(
            &entries,
            CleanChildEnvOptions {
                strip_auto_tuned_go_env: true,
            },
        );
        assert_eq!(
            stripped,
            vec![
                "MALFORMED",
                "=val",
                "GOMEMLIMIT=",
                "GOMEMLIMIT=100B",
                "MICROFAT_EXEC_MODE=cache",
            ]
        );

        let default_clean = clean_child_env_entries(&entries, CleanChildEnvOptions::default());
        assert_eq!(default_clean, stripped);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn apply_clean_child_env_scrubs_command() {
        let mut cmd = Command::new("/usr/bin/env");
        apply_clean_child_env(&mut cmd, CleanChildEnvOptions::default());
        let envs: Vec<_> = cmd.get_envs().collect();
        assert!(!envs
            .iter()
            .any(|(k, _)| k.to_str().is_some_and(is_internal_telemetry_key)));
    }
}
