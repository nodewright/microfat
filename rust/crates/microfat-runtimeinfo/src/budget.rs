//! Cgroup memory and CPU sizing helpers for non-Go runtimes (e.g., Tokio, Rayon, custom allocators).

use microfat_stub_core::cgroup::{
    compute_gomemlimit, DEFAULT_MEMORY_RATIO_BPS, DEFAULT_MIN_HEADROOM_BYTES,
    RATIO_BPS_DENOMINATOR, UNLIMITED_CGROUP_V1_THRESHOLD,
};
use microfat_stub_core::policy::page_aligned_retained_bytes_with_page_size;

use crate::{LauncherHints, Status};

/// Rounding mode when converting fractional cgroup CPU quotas to thread counts.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum CpuRounding {
    Floor,
    Ceil,
}

/// Language-agnostic container budget derived from launcher telemetry hints.
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct CgroupBudget {
    pub memory_ceiling_bytes: Option<u64>,
    pub retained_memfd_bytes: Option<u64>,
    pub cpu_quota: Option<f64>,
}

#[cfg(unix)]
fn runtime_page_size() -> u64 {
    // SAFETY: `libc::sysconf(libc::_SC_PAGESIZE)` queries a process-wide integer
    // configuration constant without dereferencing any pointers.
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps > 0 {
        let page = ps as u64;
        if page.is_power_of_two() {
            return page;
        }
    }
    4096
}

#[cfg(not(unix))]
fn runtime_page_size() -> u64 {
    4096
}

impl CgroupBudget {
    /// Extracts finite cgroup ceilings, retained `memfd` image bytes (using the host page size),
    /// and CPU quota from launcher hints.
    pub fn from_launcher(launcher: &LauncherHints) -> Self {
        Self::from_launcher_with_page_size(launcher, runtime_page_size())
    }

    /// Extracts finite cgroup ceilings, retained `memfd` image bytes aligned to `page_size`,
    /// and CPU quota from launcher hints.
    pub fn from_launcher_with_page_size(launcher: &LauncherHints, page_size: u64) -> Self {
        let unlimited = UNLIMITED_CGROUP_V1_THRESHOLD;
        let finite = |field: &crate::Field<i64>| match (field.status, field.value) {
            (Status::Present, Some(v)) if v >= 0 && v < unlimited => Some(v as u64),
            _ => None,
        };
        let memory_ceiling_bytes =
            finite(&launcher.cgroup.effective_memory_limit_bytes).or_else(|| {
                match (
                    finite(&launcher.cgroup.memory_limit_bytes),
                    finite(&launcher.cgroup.memory_high_bytes),
                ) {
                    (Some(max_b), Some(high_b)) => Some(max_b.min(high_b)),
                    (Some(max_b), None) => Some(max_b),
                    (None, Some(high_b)) => Some(high_b),
                    (None, None) => None,
                }
            });

        let retained_memfd_bytes = match launcher.dispatch_mode.value.as_deref() {
            Some("memfd") if launcher.selected_size_bytes.is_present() => launcher
                .selected_size_bytes
                .value
                .filter(|&sz| sz > 0)
                .map(|sz| {
                    page_aligned_retained_bytes_with_page_size(sz as u64, true, page_size) as u64
                }),
            Some("cache") => Some(0),
            _ => None,
        };

        let cpu_quota = match (
            launcher.cgroup.cpu_quota.status,
            launcher.cgroup.cpu_quota.value,
        ) {
            (Status::Present, Some(q)) if q.is_finite() && q > 0.0 => Some(q),
            _ => None,
        };

        Self {
            memory_ceiling_bytes,
            retained_memfd_bytes,
            cpu_quota,
        }
    }

    /// Returns the finite memory ceiling minus any page-aligned retained `memfd` payload bytes.
    pub fn available_memory_bytes(&self) -> Option<u64> {
        let ceiling = self.memory_ceiling_bytes?;
        let retained = self.retained_memfd_bytes.unwrap_or(0);
        Some(ceiling.saturating_sub(retained))
    }

    /// Computes a soft application memory budget using `microfat-stub-core`'s verified formula.
    ///
    /// Passing `min_headroom_bytes <= 0` substitutes the launcher default (`64 MiB`,
    /// `DEFAULT_MIN_HEADROOM_BYTES`).
    ///
    /// Returns `None` when no finite ceiling exists, `ratio_bps` is outside `1..=10_000`,
    /// or the remaining headroom leaves no positive budget.
    pub fn recommended_memory_budget(
        &self,
        ratio_bps: u64,
        min_headroom_bytes: i64,
    ) -> Option<u64> {
        if ratio_bps == 0 || ratio_bps > RATIO_BPS_DENOMINATOR {
            return None;
        }
        let avail = self.available_memory_bytes()?;
        let clamped = i64::try_from(avail).unwrap_or(i64::MAX);
        compute_gomemlimit(clamped, ratio_bps, min_headroom_bytes)
            .filter(|&v| v > 0)
            .map(|v| v as u64)
    }

    /// Computes a soft application memory budget with the launcher defaults (90%, 64 MiB headroom).
    pub fn recommended_memory_budget_default(&self) -> Option<u64> {
        self.recommended_memory_budget(DEFAULT_MEMORY_RATIO_BPS, DEFAULT_MIN_HEADROOM_BYTES)
    }

    /// Returns a bounded worker count (`1..=max(1, available_parallelism)`) for Tokio/Rayon pools.
    pub fn recommended_worker_threads_with_rounding(
        &self,
        available_parallelism: usize,
        rounding: CpuRounding,
    ) -> usize {
        let host_cap = available_parallelism.max(1);
        let Some(quota) = self.cpu_quota else {
            return host_cap;
        };
        if !quota.is_finite() || quota <= 0.0 {
            return host_cap;
        }
        let rounded = match rounding {
            CpuRounding::Floor => quota.floor(),
            CpuRounding::Ceil => quota.ceil(),
        };
        if rounded <= 1.0 {
            return 1;
        }
        let cap_f64 = host_cap as f64;
        if rounded >= cap_f64 {
            host_cap
        } else {
            rounded as usize
        }
    }

    /// Returns a bounded worker count using floor rounding (matching static `GOMAXPROCS` policy).
    pub fn recommended_worker_threads(&self, available_parallelism: usize) -> usize {
        self.recommended_worker_threads_with_rounding(available_parallelism, CpuRounding::Floor)
    }

    /// Returns a bounded worker count using `std::thread::available_parallelism()` and floor rounding.
    pub fn recommended_worker_threads_default(&self) -> usize {
        let avail = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        self.recommended_worker_threads(avail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        read_from, ENV_CGROUP_CPUS, ENV_CGROUP_EFFECTIVE_LIMIT_BYTES, ENV_CGROUP_HIGH_BYTES,
        ENV_CGROUP_LIMIT_BYTES, ENV_DISPATCH_MODE, ENV_SELECTED_SIZE,
    };
    use std::collections::BTreeMap;

    fn budget_from_page_size(entries: &[(&str, &str)], page_size: u64) -> CgroupBudget {
        let map: BTreeMap<String, String> = entries
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        let snap = read_from(|k| map.get(k).cloned());
        CgroupBudget::from_launcher_with_page_size(&snap.launcher, page_size)
    }

    fn budget_from(entries: &[(&str, &str)]) -> CgroupBudget {
        budget_from_page_size(entries, 4096)
    }

    #[test]
    fn derives_memfd_cache_and_fallback_budgets() {
        let memfd = budget_from(&[
            (ENV_DISPATCH_MODE, "memfd"),
            (ENV_SELECTED_SIZE, "5000"),
            (ENV_CGROUP_EFFECTIVE_LIMIT_BYTES, "268435456"),
            (ENV_CGROUP_CPUS, "2.25"),
        ]);
        assert_eq!(memfd.memory_ceiling_bytes, Some(268_435_456));
        assert_eq!(memfd.retained_memfd_bytes, Some(8192));
        assert_eq!(memfd.available_memory_bytes(), Some(268_435_456 - 8192));
        assert!(memfd.recommended_memory_budget_default().is_some());
        assert_eq!(
            memfd.recommended_memory_budget(0, DEFAULT_MIN_HEADROOM_BYTES),
            None
        );
        assert_eq!(
            memfd.recommended_memory_budget(RATIO_BPS_DENOMINATOR + 1, DEFAULT_MIN_HEADROOM_BYTES),
            None
        );

        // Falls back to memory_limit_bytes when effective_memory_limit_bytes is missing or unlimited.
        let cache = budget_from(&[
            (ENV_DISPATCH_MODE, "cache"),
            (ENV_SELECTED_SIZE, "5000"),
            (ENV_CGROUP_LIMIT_BYTES, "536870912"),
        ]);
        assert_eq!(cache.memory_ceiling_bytes, Some(536_870_912));
        assert_eq!(cache.retained_memfd_bytes, Some(0));
        assert_eq!(cache.available_memory_bytes(), Some(536_870_912));

        // Unlimited sentinel yields None.
        let unlimited = budget_from(&[(
            ENV_CGROUP_EFFECTIVE_LIMIT_BYTES,
            &UNLIMITED_CGROUP_V1_THRESHOLD.to_string(),
        )]);
        assert_eq!(unlimited.memory_ceiling_bytes, None);
        assert_eq!(unlimited.available_memory_bytes(), None);
        assert_eq!(unlimited.recommended_memory_budget_default(), None);

        // Finite zero memory_limit_bytes and memory_high_bytes fallback.
        let zero_lim = budget_from(&[(ENV_CGROUP_LIMIT_BYTES, "0")]);
        assert_eq!(zero_lim.memory_ceiling_bytes, Some(0));
        assert_eq!(zero_lim.recommended_memory_budget_default(), None);

        let high_only = budget_from(&[(ENV_CGROUP_HIGH_BYTES, "134217728")]);
        assert_eq!(high_only.memory_ceiling_bytes, Some(134_217_728));

        let both = budget_from(&[
            (ENV_CGROUP_LIMIT_BYTES, "268435456"),
            (ENV_CGROUP_HIGH_BYTES, "134217728"),
        ]);
        assert_eq!(both.memory_ceiling_bytes, Some(134_217_728));
    }

    #[test]
    fn rounds_and_clamps_worker_threads() {
        let b = budget_from(&[(ENV_CGROUP_CPUS, "2.25")]);
        assert_eq!(b.recommended_worker_threads(8), 2);
        assert_eq!(
            b.recommended_worker_threads_with_rounding(8, CpuRounding::Ceil),
            3
        );
        assert_eq!(
            b.recommended_worker_threads_with_rounding(1, CpuRounding::Ceil),
            1
        );
        assert_eq!(
            b.recommended_worker_threads_with_rounding(0, CpuRounding::Floor),
            1
        );

        let fractional = budget_from(&[(ENV_CGROUP_CPUS, "0.25")]);
        assert_eq!(fractional.recommended_worker_threads(8), 1);

        let none = budget_from(&[]);
        assert_eq!(none.recommended_worker_threads(4), 4);
        assert!(none.recommended_worker_threads_default() >= 1);

        let bad_quota = CgroupBudget {
            memory_ceiling_bytes: None,
            retained_memfd_bytes: None,
            cpu_quota: Some(f64::NAN),
        };
        assert_eq!(bad_quota.recommended_worker_threads(4), 4);
    }

    #[test]
    fn aligns_memfd_retained_bytes_across_4k_16k_and_64k_page_sizes() {
        let entries = [
            (ENV_DISPATCH_MODE, "memfd"),
            (ENV_SELECTED_SIZE, "5000"),
            (ENV_CGROUP_EFFECTIVE_LIMIT_BYTES, "268435456"),
        ];

        let b_4k = budget_from_page_size(&entries, 4096);
        assert_eq!(b_4k.retained_memfd_bytes, Some(8192));
        assert_eq!(b_4k.available_memory_bytes(), Some(268_435_456 - 8192));

        let b_16k = budget_from_page_size(&entries, 16_384);
        assert_eq!(b_16k.retained_memfd_bytes, Some(16_384));
        assert_eq!(b_16k.available_memory_bytes(), Some(268_435_456 - 16_384));

        let b_64k = budget_from_page_size(&entries, 65_536);
        assert_eq!(b_64k.retained_memfd_bytes, Some(65_536));
        assert_eq!(b_64k.available_memory_bytes(), Some(268_435_456 - 65_536));

        let b_exact_64k = budget_from_page_size(
            &[
                (ENV_DISPATCH_MODE, "memfd"),
                (ENV_SELECTED_SIZE, "65536"),
                (ENV_CGROUP_EFFECTIVE_LIMIT_BYTES, "268435456"),
            ],
            65_536,
        );
        assert_eq!(b_exact_64k.retained_memfd_bytes, Some(65_536));

        let b_two_pages_64k = budget_from_page_size(
            &[
                (ENV_DISPATCH_MODE, "memfd"),
                (ENV_SELECTED_SIZE, "65537"),
                (ENV_CGROUP_EFFECTIVE_LIMIT_BYTES, "268435456"),
            ],
            65_536,
        );
        assert_eq!(b_two_pages_64k.retained_memfd_bytes, Some(131_072));

        // Invalid page size falls back safely to 4096.
        let b_bad = budget_from_page_size(&entries, 0);
        assert_eq!(b_bad.retained_memfd_bytes, Some(8192));
        let b_non_pow2 = budget_from_page_size(&entries, 12_288);
        assert_eq!(b_non_pow2.retained_memfd_bytes, Some(8192));

        // Host runtime page size delegates consistently.
        let host_ps = runtime_page_size();
        assert!(host_ps >= 4096 && host_ps.is_power_of_two());
        let map: BTreeMap<String, String> = entries
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        let host_budget = read_from(|k| map.get(k).cloned()).cgroup_budget();
        assert_eq!(
            host_budget.retained_memfd_bytes,
            Some(page_aligned_retained_bytes_with_page_size(5000, true, host_ps) as u64)
        );
    }
}
