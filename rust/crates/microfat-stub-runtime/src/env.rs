//! Process environment construction, `MICROFAT_EXEC_MODE` preservation (#516),
//! `MICROFAT_DISPATCH_MODE` output telemetry, and CPU selection policy resolution.

use alloc::vec::Vec;

use microfat_stub_core::cgroup::{
    compute_gomaxprocs, compute_gomemlimit, parse_byte_size_i64, parse_gc_profile, parse_ratio_bps,
    parse_runtime_memory_limit, profile_default_ratio_bps, resolve_cpu_policy,
    resolve_profile_gogc, retained_memory_limit, CpuPolicy, GcProfile, GogcOutcome,
    DEFAULT_MIN_HEADROOM_BYTES, UNLIMITED_CGROUP_V1_THRESHOLD,
};
use microfat_stub_core::microarch::{highest_arm64_level_str, HostCaps, SelectionPolicy};
use microfat_stub_core::policy::{
    encode_hex_sha256, env_key_of, export_meta_enabled, format_u64_decimal,
    is_microfat_internal_env, resolve_selection_policy_bounds, runtime_autotune_enabled,
};

use crate::cgroup_linux::CgroupLimits;
use crate::extract::DispatchVariant;

extern "C" {
    static environ: *const *const libc::c_char;
}

pub fn page_aligned_retained_bytes(uncompressed_size: u64, is_memfd: bool) -> i64 {
    if !is_memfd {
        return 0;
    }
    // SAFETY: `libc::sysconf(libc::_SC_PAGESIZE)` is safe and requires no pointers.
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page = if ps > 0 { ps as u64 } else { 4096 }.max(4096);
    let rounded = uncompressed_size.saturating_add(page - 1) / page * page;
    i64::try_from(rounded).unwrap_or(0)
}

pub fn resolve_selection_policy_full(
    host: HostCaps,
    force_raw: Option<&[u8]>,
    max_raw: Option<&[u8]>,
    disable_raw: Option<&[u8]>,
    policy_raw: Option<&[u8]>,
    avx512_prot_raw: Option<&[u8]>,
    is_skylake_x: bool,
) -> (SelectionPolicy, Option<&'static str>, Option<Vec<u8>>) {
    let (policy, applied, reason_token) = resolve_selection_policy_bounds(
        host,
        force_raw,
        max_raw,
        disable_raw,
        policy_raw,
        avx512_prot_raw,
        is_skylake_x,
    );
    let reason = match (applied, reason_token) {
        (Some("force_level"), Some(tok)) => {
            let mut r = Vec::with_capacity(b"MICROFAT_FORCE_LEVEL=".len() + tok.len());
            r.extend_from_slice(b"MICROFAT_FORCE_LEVEL=");
            r.extend_from_slice(tok);
            Some(r)
        }
        (Some("max_level"), Some(tok)) => {
            let mut r = Vec::with_capacity(b"MICROFAT_MAX_LEVEL=".len() + tok.len());
            r.extend_from_slice(b"MICROFAT_MAX_LEVEL=");
            r.extend_from_slice(tok);
            Some(r)
        }
        (Some("avx512_downclock_protection"), _) => Some(
            b"Intel Skylake-X/Cascade Lake AVX-512 downclocking protection applied (capped at v3)"
                .to_vec(),
        ),
        (Some("disable_variants"), Some(tok)) => {
            let mut r = Vec::with_capacity(b"MICROFAT_DISABLE_VARIANTS=".len() + tok.len());
            r.extend_from_slice(b"MICROFAT_DISABLE_VARIANTS=");
            r.extend_from_slice(tok);
            Some(r)
        }
        _ => None,
    };
    (policy, applied, reason)
}

pub fn build_exec_env_from(base_env: &[&[u8]], updates: &[(&[u8], &[u8])]) -> Vec<Vec<u8>> {
    let mut entries: Vec<Vec<u8>> = Vec::with_capacity(base_env.len() + updates.len());
    for &raw in base_env {
        let key = env_key_of(raw);
        if is_microfat_internal_env(key) || updates.iter().any(|(uk, _)| *uk == key) {
            continue;
        }
        let mut line = Vec::with_capacity(raw.len() + 1);
        line.extend_from_slice(raw);
        line.push(0);
        entries.push(line);
    }
    for (k, v) in updates {
        let mut line = Vec::with_capacity(k.len() + 1 + v.len() + 1);
        line.extend_from_slice(k);
        line.push(b'=');
        line.extend_from_slice(v);
        line.push(0);
        entries.push(line);
    }
    entries
}

pub fn format_quota_2dec(quota_us: i64, period_us: i64) -> Vec<u8> {
    if quota_us <= 0 || period_us <= 0 {
        return b"0.00".to_vec();
    }
    let mut q = quota_us as u64;
    let mut p = period_us as u64;
    while q > (u64::MAX / 200) && p >= 2 {
        q /= 2;
        p /= 2;
    }
    let scaled = (q.saturating_mul(100).saturating_add(p / 2)) / p.max(1);
    let whole = scaled / 100;
    let frac = (scaled % 100) as u8;
    let mut buf = [0u8; 24];
    let w_dec = format_u64_decimal(whole, &mut buf);
    let mut out = Vec::with_capacity(w_dec.len() + 3);
    out.extend_from_slice(w_dec);
    out.push(b'.');
    out.push(b'0' + (frac / 10));
    out.push(b'0' + (frac % 10));
    out
}

pub fn collect_ambient_env() -> Vec<&'static [u8]> {
    let mut out = Vec::new();
    // SAFETY: `environ` is a NULL-terminated array of NUL-terminated C strings on Linux.
    let mut cur = unsafe { environ };
    if cur.is_null() {
        return out;
    }
    // SAFETY: iterates until NULL terminator in ambient `environ`.
    unsafe {
        while !(*cur).is_null() {
            let p = *cur;
            let len = libc::strlen(p);
            out.push(core::slice::from_raw_parts(p.cast::<u8>(), len));
            cur = cur.add(1);
        }
    }
    out
}

pub fn env_val_of<'a>(env_lines: &'a [Vec<u8>], key: &[u8]) -> Option<&'a [u8]> {
    for line in env_lines {
        let trimmed = line.strip_suffix(b"\0").unwrap_or(line.as_slice());
        if let Some(rest) = trimmed.strip_prefix(key) {
            if let Some(val) = rest.strip_prefix(b"=") {
                return Some(val);
            }
        }
    }
    None
}

fn lookup_ambient<'a>(ambient: &[&'a [u8]], key: &[u8]) -> Option<&'a [u8]> {
    ambient
        .iter()
        .find_map(|e| e.strip_prefix(key).and_then(|rest| rest.strip_prefix(b"=")))
}

pub fn build_runtime_exec_env(
    original_exe: &[u8],
    host: HostCaps,
    variant: &DispatchVariant<'_>,
    exec_mode_str: &[u8],
    policy_applied: Option<&'static str>,
    override_reason: Option<&[u8]>,
    limits: Option<CgroupLimits>,
) -> Vec<Vec<u8>> {
    let ambient = collect_ambient_env();
    build_runtime_exec_env_from(
        &ambient,
        original_exe,
        host,
        variant,
        exec_mode_str,
        policy_applied,
        override_reason,
        limits,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_runtime_exec_env_from(
    ambient: &[&[u8]],
    original_exe: &[u8],
    host: HostCaps,
    variant: &DispatchVariant<'_>,
    exec_mode_str: &[u8],
    policy_applied: Option<&'static str>,
    override_reason: Option<&[u8]>,
    limits: Option<CgroupLimits>,
) -> Vec<Vec<u8>> {
    let ambient_gomemlimit = lookup_ambient(ambient, b"GOMEMLIMIT");
    let has_gomemlimit = ambient_gomemlimit.is_some();
    let has_gomaxprocs = lookup_ambient(ambient, b"GOMAXPROCS").is_some();
    let has_gogc = lookup_ambient(ambient, b"GOGC").is_some();
    let export_meta = export_meta_enabled(lookup_ambient(ambient, b"MICROFAT_EXPORT_META"));

    let mut owned_vals: Vec<(&[u8], Vec<u8>)> =
        Vec::with_capacity(if export_meta { 21 } else { 3 });
    if export_meta {
        let sha_hex = encode_hex_sha256(&variant.sha256);
        let mut size_buf = [0u8; 24];
        let size_bytes = format_u64_decimal(variant.uncompressed_size, &mut size_buf);

        let arch_bytes = host.expected_arch_bytes();
        let mut host_lvl_buf = [0u8; 8];
        let host_lvl_bytes: &[u8] = match host {
            HostCaps::Amd64(r) => {
                host_lvl_buf[0] = b'v';
                host_lvl_buf[1] = b'0' + core::cmp::min(r, 9);
                &host_lvl_buf[..2]
            }
            HostCaps::Arm64(mask) => highest_arm64_level_str(mask).as_bytes(),
        };

        owned_vals.push((b"MICROFAT_ORIGINAL_EXE", original_exe.to_vec()));
        owned_vals.push((b"MICROFAT_SELECTED_VARIANT", variant.level.to_vec()));
        owned_vals.push((b"MICROFAT_HOST_ARCH", arch_bytes.to_vec()));
        owned_vals.push((b"MICROFAT_HOST_LEVEL", host_lvl_bytes.to_vec()));
        owned_vals.push((b"MICROFAT_DISPATCH_MODE", exec_mode_str.to_vec()));
        owned_vals.push((b"MICROFAT_SELECTED_SHA256", sha_hex.to_vec()));
        owned_vals.push((b"MICROFAT_SELECTED_SIZE", size_bytes.to_vec()));
        if let Some(pa) = policy_applied {
            owned_vals.push((b"MICROFAT_POLICY_APPLIED", pa.as_bytes().to_vec()));
            if let Some(or_bytes) = override_reason {
                owned_vals.push((b"MICROFAT_OVERRIDE_REASON", or_bytes.to_vec()));
            }
        }
    }

    let autotune = runtime_autotune_enabled(
        lookup_ambient(ambient, b"MICROFAT_AUTOTUNE"),
        lookup_ambient(ambient, b"MICROFAT_DRY_RUN"),
    );

    if let Some(lim) = limits {
        if export_meta {
            let mut ver_buf = [0u8; 24];
            owned_vals.push((
                b"MICROFAT_CGROUP_VERSION",
                format_u64_decimal(lim.version as u64, &mut ver_buf).to_vec(),
            ));
        }

        let gc_profile = parse_gc_profile(lookup_ambient(ambient, b"MICROFAT_GC_PROFILE"));
        if export_meta && gc_profile != GcProfile::Default {
            owned_vals.push((
                b"MICROFAT_CGROUP_GC_PROFILE",
                gc_profile.as_str().as_bytes().to_vec(),
            ));
        }

        let ratio_bps = lookup_ambient(ambient, b"MICROFAT_MEM_RATIO")
            .and_then(parse_ratio_bps)
            .unwrap_or_else(|| profile_default_ratio_bps(gc_profile));

        if export_meta {
            if let Some(mem_max) = lim.memory_limit {
                if mem_max >= 0 {
                    let mut lim_buf = [0u8; 24];
                    owned_vals.push((
                        b"MICROFAT_CGROUP_LIMIT_BYTES",
                        format_u64_decimal(mem_max as u64, &mut lim_buf).to_vec(),
                    ));
                }
            }
            if let Some(mem_high) = lim.memory_high {
                if mem_high >= 0 {
                    let mut high_buf = [0u8; 24];
                    owned_vals.push((
                        b"MICROFAT_CGROUP_HIGH_BYTES",
                        format_u64_decimal(mem_high as u64, &mut high_buf).to_vec(),
                    ));
                }
            }
        }

        let mut computed_gomemlimit: Option<i64> = None;
        if let Some(ceiling) = lim.effective_memory_limit {
            if ceiling >= 0 {
                if export_meta {
                    let mut eff_buf = [0u8; 24];
                    owned_vals.push((
                        b"MICROFAT_CGROUP_EFFECTIVE_LIMIT_BYTES",
                        format_u64_decimal(ceiling as u64, &mut eff_buf).to_vec(),
                    ));
                }
                if ceiling < UNLIMITED_CGROUP_V1_THRESHOLD {
                    let retained = page_aligned_retained_bytes(
                        variant.uncompressed_size,
                        exec_mode_str == b"memfd",
                    );
                    let adj_limit = retained_memory_limit(ceiling, retained);
                    if let Some(budget) =
                        compute_gomemlimit(adj_limit, ratio_bps, DEFAULT_MIN_HEADROOM_BYTES)
                    {
                        computed_gomemlimit = Some(budget);
                        let mut mem_buf = [0u8; 24];
                        let dec = format_u64_decimal(budget as u64, &mut mem_buf);
                        let mut val = Vec::with_capacity(dec.len() + 1);
                        val.extend_from_slice(dec);
                        val.push(b'B');
                        if export_meta {
                            owned_vals.push((b"MICROFAT_CGROUP_GOMEMLIMIT", val.clone()));
                        }
                        if autotune && !has_gomemlimit {
                            owned_vals.push((b"GOMEMLIMIT", val));
                        }
                    } else {
                        if export_meta {
                            owned_vals.push((b"MICROFAT_CGROUP_GOMEMLIMIT", b"0B".to_vec()));
                        }
                        if autotune && !has_gomemlimit {
                            owned_vals.push((b"GOMEMLIMIT", b"0B".to_vec()));
                        }
                    }
                }
            }
        }

        if export_meta && lim.quota_us > 0 && lim.period_us > 0 {
            owned_vals.push((
                b"MICROFAT_CGROUP_CPUS",
                format_quota_2dec(lim.quota_us, lim.period_us),
            ));
        }

        if resolve_cpu_policy(lookup_ambient(ambient, b"MICROFAT_CPU_POLICY")) == CpuPolicy::Static
        {
            if let Some(cpus) = compute_gomaxprocs(lim.quota_us, lim.period_us) {
                let mut cpu_buf = [0u8; 24];
                let val = format_u64_decimal(cpus as u64, &mut cpu_buf).to_vec();
                if export_meta {
                    owned_vals.push((b"MICROFAT_CGROUP_GOMAXPROCS", val.clone()));
                }
                if autotune && !has_gomaxprocs {
                    owned_vals.push((b"GOMAXPROCS", val));
                }
            }
        }

        let effective_runtime_mem_limit = match ambient_gomemlimit {
            Some(raw) => parse_runtime_memory_limit(raw),
            None => computed_gomemlimit,
        };
        let live_heap =
            lookup_ambient(ambient, b"MICROFAT_LIVE_HEAP_ESTIMATE").and_then(parse_byte_size_i64);
        match resolve_profile_gogc(gc_profile, effective_runtime_mem_limit, live_heap) {
            GogcOutcome::Value(g) => {
                let mut g_buf = [0u8; 24];
                let g_val = format_u64_decimal(g as u64, &mut g_buf).to_vec();
                if export_meta {
                    owned_vals.push((b"MICROFAT_CGROUP_GOGC", g_val.clone()));
                }
                if autotune && !has_gogc {
                    owned_vals.push((b"GOGC", g_val));
                }
            }
            GogcOutcome::Off => {
                if export_meta {
                    owned_vals.push((b"MICROFAT_CGROUP_GOGC", b"off".to_vec()));
                }
                if autotune && !has_gogc {
                    owned_vals.push((b"GOGC", b"off".to_vec()));
                }
            }
            GogcOutcome::SkippedBatchNoLimit => {
                if export_meta && !has_gogc {
                    owned_vals.push((
                        b"MICROFAT_CGROUP_GOGC_SKIPPED_REASON",
                        b"batch_etl GOGC tuning skipped (no finite effective memory ceiling)"
                            .to_vec(),
                    ));
                }
            }
            GogcOutcome::Unset => {}
        }
    }

    let pairs: Vec<(&[u8], &[u8])> = owned_vals.iter().map(|(k, v)| (*k, v.as_slice())).collect();
    build_exec_env_from(ambient, &pairs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use microfat_stub_core::microarch::TargetArch;

    fn resolve_selection_policy_from(
        arch: TargetArch,
        force_raw: Option<&[u8]>,
        max_raw: Option<&[u8]>,
        disable_raw: Option<&[u8]>,
    ) -> (SelectionPolicy, Option<&'static str>) {
        let dummy_host = match arch {
            TargetArch::Amd64 => HostCaps::Amd64(4),
            TargetArch::Arm64 => HostCaps::Arm64(u16::MAX),
        };
        let (policy, applied, _) = resolve_selection_policy_full(
            dummy_host,
            force_raw,
            max_raw,
            disable_raw,
            None,
            None,
            false,
        );
        (policy, applied)
    }

    #[test]
    fn preserves_caller_exec_mode_and_strips_internal_telemetry() {
        let scrubbed = build_exec_env_from(
            &[
                b"PATH=/usr/bin",
                b"MICROFAT_EXEC_MODE=auto",
                b"MICROFAT_DISPATCH_MODE=cache",
                b"MICROFAT_POLICY_APPLIED=spoofed",
                b"MICROFAT_CGROUP_GOMEMLIMIT=1B",
                b"MICROFAT_CGROUP_GOGC=999",
            ],
            &[(b"MICROFAT_DISPATCH_MODE", b"memfd"), (b"GOMAXPROCS", b"2")],
        );
        assert!(scrubbed.iter().any(|x| x == b"PATH=/usr/bin\0"));
        assert!(scrubbed.iter().any(|x| x == b"MICROFAT_EXEC_MODE=auto\0"));
        assert!(scrubbed
            .iter()
            .any(|x| x == b"MICROFAT_DISPATCH_MODE=memfd\0"));
        assert!(!scrubbed
            .iter()
            .any(|x| x == b"MICROFAT_DISPATCH_MODE=cache\0"));
        assert!(!scrubbed
            .iter()
            .any(|x| x.starts_with(b"MICROFAT_POLICY_APPLIED=")));
        assert!(!scrubbed
            .iter()
            .any(|x| x.starts_with(b"MICROFAT_CGROUP_GOMEMLIMIT=")));
        assert!(!scrubbed
            .iter()
            .any(|x| x.starts_with(b"MICROFAT_CGROUP_GOGC=")));
    }

    #[test]
    fn parses_selection_policy_env_combinations() {
        let (p, reason) = resolve_selection_policy_from(
            TargetArch::Amd64,
            Some(b" v2 "),
            Some(b"v3"),
            Some(b"v3,v4"),
        );
        assert_eq!(p.force_rank, Some(2));
        assert_eq!(reason, Some("force_level"));

        let (p_bad, _) =
            resolve_selection_policy_from(TargetArch::Amd64, Some(b"invalid"), None, None);
        assert_eq!(p_bad.force_rank, Some(0));

        let (p_dis, r_dis) = resolve_selection_policy_from(
            TargetArch::Arm64,
            None,
            Some(b"arm64_v9.0"),
            Some(b" v8.2 , v8.1 "),
        );
        assert_eq!(p_dis.max_rank, Some(90));
        assert!(p_dis.is_disabled(82));
        assert!(p_dis.is_disabled(81));
        assert_eq!(r_dis, Some("max_level"));
    }

    #[test]
    fn runtime_exec_env_exports_distinct_memory_max_high_effective_and_zero_gomemlimit() {
        let variant = DispatchVariant {
            level: b"v3",
            sha256: [0xaa; 32],
            fsverity_sha256: None,
            uncompressed_size: 32 * 1024 * 1024,
        };

        // 1. memory.high < memory.max: export all three distinctly
        let lim_both = CgroupLimits {
            version: 2,
            memory_limit: Some(512 * 1024 * 1024),
            memory_high: Some(256 * 1024 * 1024),
            effective_memory_limit: Some(256 * 1024 * 1024),
            live_memfd_ceiling: None,
            quota_us: 0,
            period_us: 0,
        };
        let env_both = build_runtime_exec_env_from(
            &[],
            b"/app.fat",
            HostCaps::Amd64(3),
            &variant,
            b"cache",
            None,
            None,
            Some(lim_both),
        );
        assert_eq!(
            env_val_of(&env_both, b"MICROFAT_CGROUP_LIMIT_BYTES"),
            Some(b"536870912".as_slice())
        );
        assert_eq!(
            env_val_of(&env_both, b"MICROFAT_CGROUP_HIGH_BYTES"),
            Some(b"268435456".as_slice())
        );
        assert_eq!(
            env_val_of(&env_both, b"MICROFAT_CGROUP_EFFECTIVE_LIMIT_BYTES"),
            Some(b"268435456".as_slice())
        );

        // 2. memory.max == "max" (None) + finite memory.high: omit LIMIT_BYTES, emit HIGH + EFFECTIVE
        let lim_high_only = CgroupLimits {
            version: 2,
            memory_limit: None,
            memory_high: Some(256 * 1024 * 1024),
            effective_memory_limit: Some(256 * 1024 * 1024),
            live_memfd_ceiling: None,
            quota_us: 0,
            period_us: 0,
        };
        let env_high_only = build_runtime_exec_env_from(
            &[],
            b"/app.fat",
            HostCaps::Amd64(3),
            &variant,
            b"cache",
            None,
            None,
            Some(lim_high_only),
        );
        assert_eq!(
            env_val_of(&env_high_only, b"MICROFAT_CGROUP_LIMIT_BYTES"),
            None
        );
        assert_eq!(
            env_val_of(&env_high_only, b"MICROFAT_CGROUP_HIGH_BYTES"),
            Some(b"268435456".as_slice())
        );
        assert_eq!(
            env_val_of(&env_high_only, b"MICROFAT_CGROUP_EFFECTIVE_LIMIT_BYTES"),
            Some(b"268435456".as_slice())
        );

        // 3. memory.max only: emit LIMIT_BYTES + EFFECTIVE, omit HIGH_BYTES
        let lim_max_only = CgroupLimits {
            version: 2,
            memory_limit: Some(512 * 1024 * 1024),
            memory_high: None,
            effective_memory_limit: Some(512 * 1024 * 1024),
            live_memfd_ceiling: None,
            quota_us: 0,
            period_us: 0,
        };
        let env_max_only = build_runtime_exec_env_from(
            &[],
            b"/app.fat",
            HostCaps::Amd64(3),
            &variant,
            b"cache",
            None,
            None,
            Some(lim_max_only),
        );
        assert_eq!(
            env_val_of(&env_max_only, b"MICROFAT_CGROUP_LIMIT_BYTES"),
            Some(b"536870912".as_slice())
        );
        assert_eq!(
            env_val_of(&env_max_only, b"MICROFAT_CGROUP_HIGH_BYTES"),
            None
        );
        assert_eq!(
            env_val_of(&env_max_only, b"MICROFAT_CGROUP_EFFECTIVE_LIMIT_BYTES"),
            Some(b"536870912".as_slice())
        );

        // 4. Zero ceiling OR retained memfd exhaustion must emit GOMEMLIMIT=0B and keep batch_etl GOGC=off suppressed
        let batch_ambient: &[&[u8]] = &[b"MICROFAT_GC_PROFILE=batch_etl"];
        for lim_zero in [
            CgroupLimits {
                version: 2,
                memory_limit: Some(0),
                memory_high: None,
                effective_memory_limit: Some(0),
                live_memfd_ceiling: None,
                quota_us: 0,
                period_us: 0,
            },
            CgroupLimits {
                version: 2,
                memory_limit: Some(32 * 1024 * 1024),
                memory_high: None,
                effective_memory_limit: Some(32 * 1024 * 1024),
                live_memfd_ceiling: None,
                quota_us: 0,
                period_us: 0,
            },
            // Tiny positive post-deduction ceiling (1 byte) whose ratio budget floors to 0 must also emit 0B.
            CgroupLimits {
                version: 2,
                memory_limit: Some(1),
                memory_high: None,
                effective_memory_limit: Some(1),
                live_memfd_ceiling: None,
                quota_us: 0,
                period_us: 0,
            },
        ] {
            let env_zero = build_runtime_exec_env_from(
                batch_ambient,
                b"/app.fat",
                HostCaps::Amd64(3),
                &variant,
                b"memfd",
                None,
                None,
                Some(lim_zero),
            );
            assert_eq!(
                env_val_of(&env_zero, b"MICROFAT_CGROUP_GOMEMLIMIT"),
                Some(b"0B".as_slice())
            );
            assert_eq!(env_val_of(&env_zero, b"GOMEMLIMIT"), Some(b"0B".as_slice()));
            assert_eq!(
                env_val_of(&env_zero, b"GOGC"),
                None,
                "batch_etl must not set GOGC=off when budget is 0B"
            );
            assert!(env_val_of(&env_zero, b"MICROFAT_CGROUP_GOGC_SKIPPED_REASON").is_some());
        }

        // 5. Explicit user GOMEMLIMIT is preserved even when cgroup ceiling yields 0B telemetry.
        let explicit_ambient: &[&[u8]] = &[b"GOMEMLIMIT=128MiB"];
        let env_preserved = build_runtime_exec_env_from(
            explicit_ambient,
            b"/app.fat",
            HostCaps::Amd64(3),
            &variant,
            b"memfd",
            None,
            None,
            Some(CgroupLimits {
                version: 2,
                memory_limit: Some(0),
                memory_high: None,
                effective_memory_limit: Some(0),
                live_memfd_ceiling: None,
                quota_us: 0,
                period_us: 0,
            }),
        );
        assert_eq!(
            env_val_of(&env_preserved, b"MICROFAT_CGROUP_GOMEMLIMIT"),
            Some(b"0B".as_slice())
        );
        assert_eq!(
            env_val_of(&env_preserved, b"GOMEMLIMIT"),
            Some(b"128MiB".as_slice())
        );

        // 6. Explicit GOMEMLIMIT=off / 0B / "" must NEVER fall back to computed cgroup budget
        // under batch_etl (no GOGC=off OOM hazard) or adaptive.
        let finite_lim = CgroupLimits {
            version: 2,
            memory_limit: Some(1024 * 1024 * 1024),
            memory_high: None,
            effective_memory_limit: Some(1024 * 1024 * 1024),
            live_memfd_ceiling: None,
            quota_us: 0,
            period_us: 0,
        };
        for raw_mem in [
            b"GOMEMLIMIT=off".as_slice(),
            b"GOMEMLIMIT=0B",
            b"GOMEMLIMIT=",
        ] {
            let batch_env = build_runtime_exec_env_from(
                &[raw_mem, b"MICROFAT_GC_PROFILE=batch_etl"],
                b"/app.fat",
                HostCaps::Amd64(3),
                &variant,
                b"cache",
                None,
                None,
                Some(finite_lim),
            );
            assert_eq!(
                env_val_of(&batch_env, b"GOGC"),
                None,
                "batch_etl must not inject GOGC=off when user set {:?}",
                raw_mem
            );
            assert!(env_val_of(&batch_env, b"MICROFAT_CGROUP_GOGC_SKIPPED_REASON").is_some());

            let adaptive_env = build_runtime_exec_env_from(
                &[
                    raw_mem,
                    b"MICROFAT_GC_PROFILE=adaptive",
                    b"MICROFAT_LIVE_HEAP_ESTIMATE=256MiB",
                ],
                b"/app.fat",
                HostCaps::Amd64(3),
                &variant,
                b"cache",
                None,
                None,
                Some(finite_lim),
            );
            assert_eq!(
                env_val_of(&adaptive_env, b"GOGC"),
                None,
                "adaptive must not derive GOGC from cgroup budget when user set {:?}",
                raw_mem
            );
        }

        // 7. Explicit finite GOMEMLIMIT governs adaptive GOGC (both with finite and unlimited cgroups).
        let adaptive_override = build_runtime_exec_env_from(
            &[
                b"GOMEMLIMIT=512MiB",
                b"MICROFAT_GC_PROFILE=adaptive",
                b"MICROFAT_LIVE_HEAP_ESTIMATE=300MiB",
            ],
            b"/app.fat",
            HostCaps::Amd64(3),
            &variant,
            b"cache",
            None,
            None,
            Some(finite_lim),
        );
        assert_eq!(
            env_val_of(&adaptive_override, b"GOGC"),
            Some(b"71".as_slice()),
            "adaptive GOGC must reconcile against explicit GOMEMLIMIT=512MiB, not cgroup 921MiB"
        );
        let adaptive_unlimited = build_runtime_exec_env_from(
            &[
                b"GOMEMLIMIT=512MiB",
                b"MICROFAT_GC_PROFILE=adaptive",
                b"MICROFAT_LIVE_HEAP_ESTIMATE=300MiB",
            ],
            b"/app.fat",
            HostCaps::Amd64(3),
            &variant,
            b"cache",
            None,
            None,
            Some(CgroupLimits {
                version: 2,
                memory_limit: None,
                memory_high: None,
                effective_memory_limit: None,
                live_memfd_ceiling: None,
                quota_us: 0,
                period_us: 0,
            }),
        );
        assert_eq!(
            env_val_of(&adaptive_unlimited, b"GOGC"),
            Some(b"71".as_slice()),
            "adaptive GOGC must work under unlimited cgroup when explicit GOMEMLIMIT is set"
        );

        // 8. Unlimited threshold (1 PiB) under memfd must not subtract retained bytes into a finite GOMEMLIMIT.
        let lim_threshold = CgroupLimits {
            version: 2,
            memory_limit: Some(UNLIMITED_CGROUP_V1_THRESHOLD),
            memory_high: None,
            effective_memory_limit: Some(UNLIMITED_CGROUP_V1_THRESHOLD),
            live_memfd_ceiling: None,
            quota_us: 0,
            period_us: 0,
        };
        let threshold_memfd_env = build_runtime_exec_env_from(
            &[],
            b"/app.fat",
            HostCaps::Amd64(3),
            &variant,
            b"memfd",
            None,
            None,
            Some(lim_threshold),
        );
        assert_eq!(env_val_of(&threshold_memfd_env, b"GOMEMLIMIT"), None);
        assert_eq!(
            env_val_of(&threshold_memfd_env, b"MICROFAT_CGROUP_GOMEMLIMIT"),
            None
        );
    }

    #[test]
    fn export_meta_opt_out_suppresses_telemetry_scrubs_stale_and_retains_autotune() {
        let variant = DispatchVariant {
            level: b"v3",
            sha256: [0xbb; 32],
            fsverity_sha256: None,
            uncompressed_size: 16 * 1024 * 1024,
        };
        let lim = CgroupLimits {
            version: 2,
            memory_limit: Some(512 * 1024 * 1024),
            memory_high: Some(256 * 1024 * 1024),
            effective_memory_limit: Some(256 * 1024 * 1024),
            live_memfd_ceiling: None,
            quota_us: 200_000,
            period_us: 100_000,
        };

        for opt_out in [
            b"MICROFAT_EXPORT_META=0".as_slice(),
            b"MICROFAT_EXPORT_META=false",
            b"MICROFAT_EXPORT_META=NO",
            b"MICROFAT_EXPORT_META= off ",
        ] {
            let ambient: &[&[u8]] = &[
                b"PATH=/usr/bin",
                opt_out,
                b"MICROFAT_EXEC_MODE=cache",
                b"MICROFAT_CPU_POLICY=static",
                b"MICROFAT_GC_PROFILE=batch_etl",
                b"MICROFAT_ORIGINAL_EXE=/stale/parent",
                b"MICROFAT_SELECTED_VARIANT=v1",
                b"MICROFAT_DISPATCH_MODE=memfd",
                b"MICROFAT_POLICY_APPLIED=spoofed",
                b"MICROFAT_OVERRIDE_REASON=spoofed",
                b"MICROFAT_CGROUP_GOMEMLIMIT=1B",
                b"MICROFAT_CGROUP_GOGC=999",
                b"MICROFAT_CGROUP_GC_PROFILE=adaptive",
            ];
            let env = build_runtime_exec_env_from(
                ambient,
                b"/app.fat",
                HostCaps::Amd64(3),
                &variant,
                b"cache",
                Some("max_level"),
                Some(b"MICROFAT_MAX_LEVEL=v3"),
                Some(lim),
            );

            for line in &env {
                let raw = line.strip_suffix(b"\0").unwrap_or(line.as_slice());
                let key = env_key_of(raw);
                assert!(
                    !is_microfat_internal_env(key),
                    "internal telemetry key leaked under {}: {:?}",
                    core::str::from_utf8(opt_out).unwrap_or(""),
                    core::str::from_utf8(raw)
                );
            }
            assert_eq!(env_val_of(&env, b"PATH"), Some(b"/usr/bin".as_slice()));
            assert_eq!(
                env_val_of(&env, b"MICROFAT_EXEC_MODE"),
                Some(b"cache".as_slice())
            );
            assert!(env_val_of(&env, b"MICROFAT_EXPORT_META").is_some());
            assert_eq!(
                env_val_of(&env, b"MICROFAT_CPU_POLICY"),
                Some(b"static".as_slice())
            );
            assert_eq!(
                env_val_of(&env, b"MICROFAT_GC_PROFILE"),
                Some(b"batch_etl".as_slice())
            );
            assert_eq!(
                env_val_of(&env, b"GOMEMLIMIT"),
                Some(b"201326592B".as_slice())
            );
            assert_eq!(env_val_of(&env, b"GOMAXPROCS"), Some(b"2".as_slice()));
            assert_eq!(env_val_of(&env, b"GOGC"), Some(b"off".as_slice()));
        }

        // Combined MICROFAT_EXPORT_META=0 + MICROFAT_AUTOTUNE=0 suppresses both telemetry and Go autotune.
        let both_off = build_runtime_exec_env_from(
            &[
                b"MICROFAT_EXPORT_META=0",
                b"MICROFAT_AUTOTUNE=0",
                b"MICROFAT_CPU_POLICY=static",
                b"MICROFAT_GC_PROFILE=batch_etl",
            ],
            b"/app.fat",
            HostCaps::Amd64(3),
            &variant,
            b"cache",
            None,
            None,
            Some(lim),
        );
        assert_eq!(env_val_of(&both_off, b"MICROFAT_ORIGINAL_EXE"), None);
        assert_eq!(env_val_of(&both_off, b"GOMEMLIMIT"), None);
        assert_eq!(env_val_of(&both_off, b"GOMAXPROCS"), None);
        assert_eq!(env_val_of(&both_off, b"GOGC"), None);

        // Skipped batch_etl reason is also suppressed when MICROFAT_EXPORT_META=0.
        let skipped_off = build_runtime_exec_env_from(
            &[b"MICROFAT_EXPORT_META=0", b"MICROFAT_GC_PROFILE=batch_etl"],
            b"/app.fat",
            HostCaps::Amd64(3),
            &variant,
            b"cache",
            None,
            None,
            Some(CgroupLimits {
                version: 2,
                memory_limit: None,
                memory_high: None,
                effective_memory_limit: None,
                live_memfd_ceiling: None,
                quota_us: 0,
                period_us: 0,
            }),
        );
        assert_eq!(
            env_val_of(&skipped_off, b"MICROFAT_CGROUP_GOGC_SKIPPED_REASON"),
            None
        );

        // MICROFAT_EXPORT_META=1 exports telemetry identically to default.
        let opt_in = build_runtime_exec_env_from(
            &[b"MICROFAT_EXPORT_META=1", b"MICROFAT_GC_PROFILE=batch_etl"],
            b"/app.fat",
            HostCaps::Amd64(3),
            &variant,
            b"cache",
            None,
            None,
            Some(lim),
        );
        assert_eq!(
            env_val_of(&opt_in, b"MICROFAT_ORIGINAL_EXE"),
            Some(b"/app.fat".as_slice())
        );
        assert_eq!(
            env_val_of(&opt_in, b"MICROFAT_CGROUP_GC_PROFILE"),
            Some(b"batch_etl".as_slice())
        );
        assert_eq!(
            env_val_of(&opt_in, b"MICROFAT_EXPORT_META"),
            Some(b"1".as_slice())
        );
    }

    #[test]
    fn malformed_ambient_entries_without_equals_do_not_suppress_gomaxprocs_or_gogc() {
        let variant = DispatchVariant {
            level: b"v3",
            sha256: [0xcc; 32],
            fsverity_sha256: None,
            uncompressed_size: 8 * 1024 * 1024,
        };
        let lim = CgroupLimits {
            version: 2,
            memory_limit: Some(512 * 1024 * 1024),
            memory_high: None,
            effective_memory_limit: Some(512 * 1024 * 1024),
            live_memfd_ceiling: None,
            quota_us: 200_000,
            period_us: 100_000,
        };

        let env = build_runtime_exec_env_from(
            &[
                b"GOMAXPROCS",
                b"GOGC",
                b"MICROFAT_CPU_POLICY=static",
                b"MICROFAT_GC_PROFILE=batch_etl",
            ],
            b"/app.fat",
            HostCaps::Amd64(3),
            &variant,
            b"cache",
            None,
            None,
            Some(lim),
        );
        assert_eq!(env_val_of(&env, b"GOMAXPROCS"), Some(b"2".as_slice()));
        assert_eq!(env_val_of(&env, b"GOGC"), Some(b"off".as_slice()));

        let env_with_eq = build_runtime_exec_env_from(
            &[
                b"GOMAXPROCS=",
                b"GOGC=",
                b"MICROFAT_CPU_POLICY=static",
                b"MICROFAT_GC_PROFILE=batch_etl",
            ],
            b"/app.fat",
            HostCaps::Amd64(3),
            &variant,
            b"cache",
            None,
            None,
            Some(lim),
        );
        assert_eq!(
            env_val_of(&env_with_eq, b"GOMAXPROCS"),
            Some(b"".as_slice())
        );
        assert_eq!(env_val_of(&env_with_eq, b"GOGC"), Some(b"".as_slice()));
    }
}
