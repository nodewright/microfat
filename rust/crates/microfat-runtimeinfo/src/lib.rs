#![deny(unsafe_op_in_unsafe_fn)]
#![cfg_attr(not(test), deny(clippy::undocumented_unsafe_blocks))]

//! Lightweight runtime metadata, verified outer executable resolution, cgroup
//! budget helpers, and child environment hygiene for `microfat`-packaged Rust
//! binaries.
//!
//! Environment metadata is untrusted and may be absent, forged, or stale. Neither
//! a payload digest nor an executable path proves origin or authorizes access.
//! [`read`] does not inspect a fat binary, discover cgroups, or mutate process
//! state. [`resolve_verified_executable`] performs payload-to-container
//! consistency verification across native, `memfd`, and `cache` dispatch.

pub mod budget;
pub mod clean_env;
pub mod executable;
pub mod parse;

pub use budget::{CgroupBudget, CpuRounding};
pub use clean_env::{
    apply_clean_child_env, clean_child_env, clean_child_env_entries, clean_child_env_with_options,
    is_internal_telemetry_key, CleanChildEnvOptions,
};
pub use executable::{
    resolve_verified_executable, ExecutableError, ExecutionOrigin, VerifiedExecutable,
};

use std::ffi::OsString;

use parse::{
    digest_field_os, enum_field_os, gc_field_os, integer_field_os, quota_field_os, text_field_os,
};

// Authoritative launcher telemetry keys (19 keys, matching Go `runtimeinfo` and
// `microfat_stub_core::policy::is_microfat_internal_env`).
pub const ENV_ORIGINAL_EXE: &str = "MICROFAT_ORIGINAL_EXE";
pub const ENV_SELECTED_VARIANT: &str = "MICROFAT_SELECTED_VARIANT";
pub const ENV_HOST_ARCH: &str = "MICROFAT_HOST_ARCH";
pub const ENV_HOST_LEVEL: &str = "MICROFAT_HOST_LEVEL";
pub const ENV_DISPATCH_MODE: &str = "MICROFAT_DISPATCH_MODE";
pub const ENV_SELECTED_SHA256: &str = "MICROFAT_SELECTED_SHA256";
pub const ENV_SELECTED_SIZE: &str = "MICROFAT_SELECTED_SIZE";
pub const ENV_POLICY_APPLIED: &str = "MICROFAT_POLICY_APPLIED";
pub const ENV_OVERRIDE_REASON: &str = "MICROFAT_OVERRIDE_REASON";
pub const ENV_CGROUP_VERSION: &str = "MICROFAT_CGROUP_VERSION";
pub const ENV_CGROUP_LIMIT_BYTES: &str = "MICROFAT_CGROUP_LIMIT_BYTES";
pub const ENV_CGROUP_HIGH_BYTES: &str = "MICROFAT_CGROUP_HIGH_BYTES";
pub const ENV_CGROUP_EFFECTIVE_LIMIT_BYTES: &str = "MICROFAT_CGROUP_EFFECTIVE_LIMIT_BYTES";
pub const ENV_CGROUP_CPUS: &str = "MICROFAT_CGROUP_CPUS";
pub const ENV_CGROUP_GOMEMLIMIT: &str = "MICROFAT_CGROUP_GOMEMLIMIT";
pub const ENV_CGROUP_GOMAXPROCS: &str = "MICROFAT_CGROUP_GOMAXPROCS";
pub const ENV_CGROUP_GOGC: &str = "MICROFAT_CGROUP_GOGC";
pub const ENV_CGROUP_GC_PROFILE: &str = "MICROFAT_CGROUP_GC_PROFILE";
pub const ENV_CGROUP_GOGC_SKIPPED_REASON: &str = "MICROFAT_CGROUP_GOGC_SKIPPED_REASON";

// Caller/operator configuration keys preserved by `clean_child_env`.
pub const ENV_EXEC_MODE: &str = "MICROFAT_EXEC_MODE";
pub const ENV_CPU_POLICY: &str = "MICROFAT_CPU_POLICY";
pub const ENV_GC_PROFILE: &str = "MICROFAT_GC_PROFILE";
pub const ENV_AUTOTUNE: &str = "MICROFAT_AUTOTUNE";
pub const ENV_DRY_RUN: &str = "MICROFAT_DRY_RUN";
pub const ENV_MEM_RATIO: &str = "MICROFAT_MEM_RATIO";
pub const ENV_LIVE_HEAP_ESTIMATE: &str = "MICROFAT_LIVE_HEAP_ESTIMATE";
pub const ENV_EXPORT_META: &str = "MICROFAT_EXPORT_META";
pub const ENV_CACHE_DIR: &str = "MICROFAT_CACHE_DIR";

// Go runtime variables that may be auto-tuned by the launcher.
pub const ENV_GOMEMLIMIT: &str = "GOMEMLIMIT";
pub const ENV_GOMAXPROCS: &str = "GOMAXPROCS";
pub const ENV_GOGC: &str = "GOGC";

/// Availability and validation state of a parsed metadata field.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Status {
    Present,
    Missing,
    Invalid,
    Unsupported,
}

impl Status {
    /// Returns the lowercase wire label matching Go `runtimeinfo.Status`.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::Missing => "missing",
            Self::Invalid => "invalid",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Parsed metadata value paired with its raw environment text, status, and source key.
///
/// `value` is `Some(_)` only when `status == Status::Present`.
#[derive(Clone, Debug, PartialEq)]
pub struct Field<T> {
    pub value: Option<T>,
    pub raw: Option<String>,
    pub status: Status,
    pub source: &'static str,
}

impl<T> Field<T> {
    /// Reports whether the field is present and passed validation.
    #[inline]
    pub const fn is_present(&self) -> bool {
        matches!(self.status, Status::Present)
    }
}

/// Read-only snapshot separating launcher hints and configured environment text.
#[derive(Clone, Debug, PartialEq)]
pub struct Snapshot {
    pub launcher: LauncherHints,
    pub configured: ConfiguredEnvironment,
}

impl Snapshot {
    /// Derives non-Go cgroup memory and CPU sizing hints from launcher metadata.
    pub fn cgroup_budget(&self) -> CgroupBudget {
        CgroupBudget::from_launcher(&self.launcher)
    }
}

/// Environment hints exported by `microfat` launchers.
#[derive(Clone, Debug, PartialEq)]
pub struct LauncherHints {
    pub selected_variant: Field<String>,
    pub host_arch: Field<String>,
    pub host_level: Field<String>,
    pub exec_mode: Field<String>,
    pub dispatch_mode: Field<String>,
    pub selected_sha256: Field<String>,
    pub selected_size_bytes: Field<i64>,
    pub original_executable: Field<String>,
    pub policy_applied: Field<String>,
    pub override_reason: Field<String>,
    pub cgroup: CgroupHints,
}

/// Launcher-time cgroup observations and Go tuning recommendations.
#[derive(Clone, Debug, PartialEq)]
pub struct CgroupHints {
    pub version: Field<i64>,
    pub memory_limit_bytes: Field<i64>,
    pub memory_high_bytes: Field<i64>,
    pub effective_memory_limit_bytes: Field<i64>,
    pub cpu_quota: Field<f64>,
    pub recommended_gomemlimit: Field<String>,
    pub recommended_gomaxprocs: Field<i64>,
    pub recommended_gogc: Field<i64>,
    pub gc_profile: Field<String>,
    pub gogc_skipped_reason: Field<String>,
}

/// Verbatim current environment configuration text.
#[derive(Clone, Debug, PartialEq)]
pub struct ConfiguredEnvironment {
    pub gomemlimit: Field<String>,
    pub gomaxprocs: Field<String>,
    pub gogc: Field<String>,
    pub cpu_policy: Field<String>,
    pub gc_profile: Field<String>,
    pub exec_mode: Field<String>,
    pub autotune: Field<String>,
    pub dry_run: Field<String>,
    pub memory_ratio: Field<String>,
    pub live_heap_estimate: Field<String>,
    pub export_meta: Field<String>,
}

/// Reads current launcher hints and configuration from the process environment.
pub fn read() -> Snapshot {
    read_from_os(|key| std::env::var_os(key))
}

/// Reads launcher hints and configuration using a caller-supplied environment lookup.
pub fn read_from<F>(lookup: F) -> Snapshot
where
    F: Fn(&str) -> Option<String>,
{
    read_from_os(|key| lookup(key).map(OsString::from))
}

/// Reads launcher hints and configuration using an OS-string environment lookup.
pub fn read_from_os<F>(lookup: F) -> Snapshot
where
    F: Fn(&str) -> Option<OsString>,
{
    Snapshot {
        launcher: read_launcher(&lookup),
        configured: read_configured(&lookup),
    }
}

fn read_launcher<F>(lookup: &F) -> LauncherHints
where
    F: Fn(&str) -> Option<OsString>,
{
    LauncherHints {
        selected_variant: text_field_os(lookup, ENV_SELECTED_VARIANT),
        host_arch: enum_field_os(lookup, ENV_HOST_ARCH, &["amd64", "arm64"]),
        host_level: text_field_os(lookup, ENV_HOST_LEVEL),
        exec_mode: enum_field_os(lookup, ENV_EXEC_MODE, &["auto", "memfd", "cache"]),
        dispatch_mode: enum_field_os(lookup, ENV_DISPATCH_MODE, &["memfd", "cache"]),
        selected_sha256: digest_field_os(lookup, ENV_SELECTED_SHA256),
        selected_size_bytes: integer_field_os(lookup, ENV_SELECTED_SIZE, 1),
        original_executable: text_field_os(lookup, ENV_ORIGINAL_EXE),
        policy_applied: text_field_os(lookup, ENV_POLICY_APPLIED),
        override_reason: text_field_os(lookup, ENV_OVERRIDE_REASON),
        cgroup: read_cgroup(lookup),
    }
}

fn read_cgroup<F>(lookup: &F) -> CgroupHints
where
    F: Fn(&str) -> Option<OsString>,
{
    let mut version = integer_field_os(lookup, ENV_CGROUP_VERSION, 0);
    if let Some(v) = version.value {
        if v != 1 && v != 2 {
            version.value = None;
            version.status = Status::Unsupported;
        }
    }
    CgroupHints {
        version,
        memory_limit_bytes: integer_field_os(lookup, ENV_CGROUP_LIMIT_BYTES, 0),
        memory_high_bytes: integer_field_os(lookup, ENV_CGROUP_HIGH_BYTES, 0),
        effective_memory_limit_bytes: integer_field_os(lookup, ENV_CGROUP_EFFECTIVE_LIMIT_BYTES, 0),
        cpu_quota: quota_field_os(lookup, ENV_CGROUP_CPUS),
        recommended_gomemlimit: text_field_os(lookup, ENV_CGROUP_GOMEMLIMIT),
        recommended_gomaxprocs: integer_field_os(lookup, ENV_CGROUP_GOMAXPROCS, 1),
        recommended_gogc: gc_field_os(lookup, ENV_CGROUP_GOGC),
        gc_profile: enum_field_os(
            lookup,
            ENV_CGROUP_GC_PROFILE,
            &[
                "default",
                "latency_critical",
                "memory_constrained",
                "batch_etl",
                "adaptive",
            ],
        ),
        gogc_skipped_reason: text_field_os(lookup, ENV_CGROUP_GOGC_SKIPPED_REASON),
    }
}

fn read_configured<F>(lookup: &F) -> ConfiguredEnvironment
where
    F: Fn(&str) -> Option<OsString>,
{
    ConfiguredEnvironment {
        gomemlimit: text_field_os(lookup, ENV_GOMEMLIMIT),
        gomaxprocs: text_field_os(lookup, ENV_GOMAXPROCS),
        gogc: text_field_os(lookup, ENV_GOGC),
        cpu_policy: text_field_os(lookup, ENV_CPU_POLICY),
        gc_profile: text_field_os(lookup, ENV_GC_PROFILE),
        exec_mode: text_field_os(lookup, ENV_EXEC_MODE),
        autotune: text_field_os(lookup, ENV_AUTOTUNE),
        dry_run: text_field_os(lookup, ENV_DRY_RUN),
        memory_ratio: text_field_os(lookup, ENV_MEM_RATIO),
        live_heap_estimate: text_field_os(lookup, ENV_LIVE_HEAP_ESTIMATE),
        export_meta: text_field_os(lookup, ENV_EXPORT_META),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn map_lookup(entries: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: BTreeMap<String, String> = entries
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |key| map.get(key).cloned()
    }

    #[test]
    fn status_labels_match_go_contract() {
        assert_eq!(Status::Present.as_str(), "present");
        assert_eq!(Status::Missing.as_str(), "missing");
        assert_eq!(Status::Invalid.as_str(), "invalid");
        assert_eq!(Status::Unsupported.as_str(), "unsupported");
    }

    #[test]
    fn reads_complete_launcher_and_configured_snapshot() {
        let digest_upper = "AB".repeat(32);
        let snap = read_from(map_lookup(&[
            (ENV_SELECTED_VARIANT, "v3"),
            (ENV_HOST_ARCH, "amd64"),
            (ENV_HOST_LEVEL, "v4"),
            (ENV_EXEC_MODE, "auto"),
            (ENV_DISPATCH_MODE, "memfd"),
            (ENV_SELECTED_SHA256, &digest_upper),
            (ENV_SELECTED_SIZE, "4096"),
            (ENV_ORIGINAL_EXE, "/usr/local/bin/app"),
            (ENV_POLICY_APPLIED, "safe_avx512"),
            (ENV_OVERRIDE_REASON, ""),
            (ENV_CGROUP_VERSION, "2"),
            (ENV_CGROUP_LIMIT_BYTES, "536870912"),
            (ENV_CGROUP_HIGH_BYTES, "402653184"),
            (ENV_CGROUP_EFFECTIVE_LIMIT_BYTES, "402653184"),
            (ENV_CGROUP_CPUS, "2.50"),
            (ENV_CGROUP_GOMEMLIMIT, "300000000B"),
            (ENV_CGROUP_GOMAXPROCS, "2"),
            (ENV_CGROUP_GOGC, "off"),
            (ENV_CGROUP_GC_PROFILE, "memory_constrained"),
            (ENV_CGROUP_GOGC_SKIPPED_REASON, "none"),
            (ENV_AUTOTUNE, "0"),
            (ENV_EXPORT_META, "1"),
        ]));

        assert!(snap.launcher.selected_variant.is_present());
        assert_eq!(snap.launcher.host_arch.value.as_deref(), Some("amd64"));
        assert_eq!(snap.launcher.exec_mode.value.as_deref(), Some("auto"));
        assert_eq!(snap.launcher.dispatch_mode.value.as_deref(), Some("memfd"));
        assert_eq!(
            snap.launcher.selected_sha256.value.as_deref(),
            Some("ab".repeat(32).as_str())
        );
        assert_eq!(snap.launcher.selected_size_bytes.value, Some(4096));
        assert_eq!(snap.launcher.override_reason.raw.as_deref(), Some(""));
        assert!(snap.launcher.override_reason.is_present());
        assert_eq!(snap.launcher.cgroup.version.value, Some(2));
        assert_eq!(snap.launcher.cgroup.cpu_quota.value, Some(2.5));
        assert_eq!(snap.launcher.cgroup.recommended_gogc.value, Some(-1));
        assert_eq!(snap.configured.autotune.value.as_deref(), Some("0"));
        assert_eq!(snap.configured.export_meta.value.as_deref(), Some("1"));
        assert_eq!(snap.cgroup_budget().memory_ceiling_bytes, Some(402_653_184));
    }

    #[test]
    fn handles_missing_invalid_and_unsupported_fields_independently() {
        let snap = read_from(map_lookup(&[
            (ENV_HOST_ARCH, "riscv64"),
            (ENV_DISPATCH_MODE, "auto"),
            (ENV_SELECTED_SHA256, "not-a-digest"),
            (ENV_SELECTED_SIZE, "0"),
            (ENV_CGROUP_VERSION, "3"),
            (ENV_CGROUP_CPUS, "1.2.3"),
            (ENV_CGROUP_GOMAXPROCS, "-1"),
            (ENV_CGROUP_GC_PROFILE, "experimental"),
        ]));

        assert_eq!(snap.launcher.selected_variant.status, Status::Missing);
        assert!(!snap.launcher.selected_variant.is_present());
        assert_eq!(snap.launcher.host_arch.status, Status::Unsupported);
        assert_eq!(snap.launcher.host_arch.raw.as_deref(), Some("riscv64"));
        assert_eq!(snap.launcher.dispatch_mode.status, Status::Unsupported);
        assert_eq!(snap.launcher.selected_sha256.status, Status::Invalid);
        assert_eq!(snap.launcher.selected_size_bytes.status, Status::Invalid);
        assert_eq!(snap.launcher.cgroup.version.status, Status::Unsupported);
        assert_eq!(snap.launcher.cgroup.version.value, None);
        assert_eq!(snap.launcher.cgroup.cpu_quota.status, Status::Invalid);
        assert_eq!(
            snap.launcher.cgroup.recommended_gomaxprocs.status,
            Status::Invalid
        );
        assert_eq!(snap.launcher.cgroup.gc_profile.status, Status::Unsupported);
    }

    #[test]
    fn read_from_process_env_returns_snapshot() {
        let snap = read();
        assert_eq!(snap.launcher.selected_variant.source, ENV_SELECTED_VARIANT);
    }

    #[cfg(unix)]
    #[test]
    fn read_from_os_marks_non_utf8_env_vars_invalid() {
        use std::os::unix::ffi::OsStringExt;
        let bad = OsString::from_vec(vec![b'/', b't', b'm', b'p', b'/', 0xff]);
        let snap = read_from_os(|key| match key {
            ENV_ORIGINAL_EXE | ENV_HOST_ARCH | ENV_SELECTED_SHA256 | ENV_SELECTED_SIZE
            | ENV_CGROUP_CPUS | ENV_CGROUP_GOGC | ENV_EXPORT_META => Some(bad.clone()),
            _ => None,
        });
        assert_eq!(snap.launcher.original_executable.status, Status::Invalid);
        assert_eq!(snap.launcher.original_executable.value, None);
        assert_eq!(snap.launcher.original_executable.raw, None);
        assert_eq!(snap.launcher.host_arch.status, Status::Invalid);
        assert_eq!(snap.launcher.selected_sha256.status, Status::Invalid);
        assert_eq!(snap.launcher.selected_size_bytes.status, Status::Invalid);
        assert_eq!(snap.launcher.cgroup.cpu_quota.status, Status::Invalid);
        assert_eq!(
            snap.launcher.cgroup.recommended_gogc.status,
            Status::Invalid
        );
        assert_eq!(snap.configured.export_meta.status, Status::Invalid);
        assert_eq!(snap.launcher.selected_variant.status, Status::Missing);
    }
}
