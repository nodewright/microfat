//! Formally verified executable launcher protocol state machines and inductive Format v3
//! invariants checked by Verus (`#532`), Kani, and `rustc`.
//!
//! Zero `assume`, `admit`, or `external_body` axioms are used.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Mandatory Linux `memfd` seal mask: `F_SEAL_SEAL (1) | F_SEAL_SHRINK (2) | F_SEAL_GROW (4) | F_SEAL_WRITE (8)`.
pub const MANDATORY_MEMFD_SEALS: u32 = 0x000F;

pub const MODE_AUTO_CODE: u8 = 0;
pub const MODE_MEMFD_CODE: u8 = 1;
pub const MODE_CACHE_CODE: u8 = 2;

pub const WARM_HIT_CODE: u8 = 0;
pub const WARM_MISS_SAFE_CODE: u8 = 1;
pub const WARM_UNSAFE_CODE: u8 = 2;

pub const ACTION_EXEC_WARM_CACHE_CODE: u8 = 0;
pub const ACTION_TRY_MEMFD_CODE: u8 = 1;
pub const ACTION_MATERIALIZE_CACHE_CODE: u8 = 2;
pub const ACTION_FAIL_CLOSED_CODE: u8 = 3;

pub const V3_MAX_PAYLOAD_SIZE_VERUS: u64 = 1_073_741_824;
pub const V3_MAX_BLOCK_RAW_SIZE_VERUS: u32 = 4_194_304;
pub const V3_MACHINE_X86_64_VERUS: u16 = 62;
pub const V3_MACHINE_AARCH64_VERUS: u16 = 183;

/// Retries `memfd_create` without `MFD_EXEC` strictly when the first attempt failed with `EINVAL`.
#[cfg_attr(verus_keep_ghost, verus_spec(
    ret => ensures ret <==> (raw_fd_neg && is_einval)
))]
#[inline]
pub const fn memfd_should_retry_without_exec(raw_fd_neg: bool, is_einval: bool) -> bool {
    raw_fd_neg && is_einval
}

/// Enforces that all writable mappings are dropped and payload length/SHA-256 succeeded before sealing.
#[cfg_attr(verus_keep_ghost, verus_spec(
    ret => ensures ret <==> (fd_open && writable_mappings == 0 && size_verified && hash_verified)
))]
#[inline]
pub const fn memfd_can_seal(
    fd_open: bool,
    writable_mappings: u32,
    size_verified: bool,
    hash_verified: bool,
) -> bool {
    fd_open && writable_mappings == 0 && size_verified && hash_verified
}

/// Applies kernel seals iff pre-seal checks pass and all 4 mandatory seals (`0x000F`) are set monotonically.
#[cfg_attr(verus_keep_ghost, verus_spec(
    ret => ensures
        match ret {
            Some(next_seals) =>
                fd_open && writable_mappings == 0 && size_verified && hash_verified
                && (next_seals & 0x000Fu32) == 0x000Fu32
                && next_seals == (prev_seals | applied_seals),
            None =>
                !(fd_open && writable_mappings == 0 && size_verified && hash_verified
                  && ((prev_seals | applied_seals) & 0x000Fu32) == 0x000Fu32),
        }
))]
#[inline]
pub const fn memfd_apply_mandatory_seals(
    fd_open: bool,
    writable_mappings: u32,
    size_verified: bool,
    hash_verified: bool,
    prev_seals: u32,
    applied_seals: u32,
) -> Option<u32> {
    if !memfd_can_seal(fd_open, writable_mappings, size_verified, hash_verified) {
        return None;
    }
    let next_seals = prev_seals | applied_seals;
    if (next_seals & 0x000Fu32) != 0x000Fu32 {
        return None;
    }
    Some(next_seals)
}

/// Checks full precondition before `execve` of a sealed `memfd`.
#[cfg_attr(verus_keep_ghost, verus_spec(
    ret => ensures
        ret <==> (fd_open && writable_mappings == 0 && size_verified && hash_verified
                  && (seals & 0x000Fu32) == 0x000Fu32)
))]
#[inline]
pub const fn memfd_ready_for_exec(
    fd_open: bool,
    writable_mappings: u32,
    size_verified: bool,
    hash_verified: bool,
    seals: u32,
) -> bool {
    memfd_can_seal(fd_open, writable_mappings, size_verified, hash_verified)
        && (seals & 0x000Fu32) == 0x000Fu32
}

/// Validates cache directory descriptor invariants including non-`noexec` mount check (`#517`).
#[cfg_attr(verus_keep_ghost, verus_spec(
    ret => ensures ret <==> (is_dir && uid_matches && dir_not_noexec && unsafe_mode_bits_clear)
))]
#[inline]
pub const fn cache_dir_safe(
    is_dir: bool,
    uid_matches: bool,
    dir_not_noexec: bool,
    unsafe_mode_bits_clear: bool,
) -> bool {
    is_dir && uid_matches && dir_not_noexec && unsafe_mode_bits_clear
}

/// Checks that every descriptor-bound cache entry verification gate passed prior to execution.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(verus_keep_ghost, verus_spec(
    ret => ensures
        ret <==> (opened_nofollow && opened_nonblock && dir_not_noexec
                  && is_regular && uid_matches && unsafe_mode_bits_clear
                  && owner_exec_set && size_matches && sha256_matches)
))]
#[inline]
pub const fn cache_entry_exec_allowed(
    opened_nofollow: bool,
    opened_nonblock: bool,
    dir_not_noexec: bool,
    is_regular: bool,
    uid_matches: bool,
    unsafe_mode_bits_clear: bool,
    owner_exec_set: bool,
    size_matches: bool,
    sha256_matches: bool,
) -> bool {
    opened_nofollow
        && opened_nonblock
        && dir_not_noexec
        && is_regular
        && uid_matches
        && unsafe_mode_bits_clear
        && owner_exec_set
        && size_matches
        && sha256_matches
}

/// Evaluates descriptor-bound cache entry digest verification with optional index-authenticated
/// `fs-verity` (`SPEC-0003`).
#[cfg_attr(verus_keep_ghost, verus_spec(
    ret => ensures
        (has_expected_verity && verity_measured_ok && !verity_digest_matches) ==> !ret,
        (!has_expected_verity) ==> (ret <==> linear_sha256_matches),
        (has_expected_verity && !verity_measured_ok && !verity_unsupported_or_absent) ==> !ret,
        (has_expected_verity && verity_measured_ok) ==> (ret <==> verity_digest_matches),
        (has_expected_verity && !verity_measured_ok && verity_unsupported_or_absent)
            ==> (ret <==> linear_sha256_matches),
))]
#[inline]
pub const fn cache_hash_verified(
    has_expected_verity: bool,
    verity_measured_ok: bool,
    verity_digest_matches: bool,
    verity_unsupported_or_absent: bool,
    linear_sha256_matches: bool,
) -> bool {
    if has_expected_verity {
        if verity_measured_ok {
            verity_digest_matches
        } else if verity_unsupported_or_absent {
            linear_sha256_matches
        } else {
            false
        }
    } else {
        linear_sha256_matches
    }
}

/// Evaluates verified `auto` (`0`) / `memfd` (`1`) / `cache` (`2`) transition state machine (`DispatchState.lean` mirror).
#[cfg_attr(verus_keep_ghost, verus_spec(
    ret => ensures
        (mode != 1u8 && warm_status == 2u8) ==> ret == 3u8,
        (mode == 1u8) ==> (ret == 1u8 || ret == 3u8),
        (mode == 1u8 && memfd_ok) ==> ret == 1u8,
        (mode == 1u8 && !memfd_ok) ==> ret == 3u8,
        (mode == 0u8 && warm_status == 1u8 && memfd_ok) ==> ret == 1u8,
        (mode == 0u8 && warm_status == 1u8 && !memfd_ok && !memfd_eligible_fallback) ==> ret == 3u8,
        (mode == 2u8 && warm_status == 0u8) ==> ret == 0u8,
        (mode == 2u8 && warm_status == 1u8) ==> ret == 2u8,
))]
#[inline]
pub const fn auto_dispatch_step_code(
    mode: u8,
    warm_status: u8,
    memfd_ok: bool,
    memfd_eligible_fallback: bool,
) -> u8 {
    if mode == 1 {
        return if memfd_ok { 1 } else { 3 };
    }
    if warm_status == 2 {
        return 3;
    }
    if warm_status == 0 {
        return 0;
    }
    if warm_status != 1 {
        return 3;
    }
    if mode == 2 {
        2
    } else if memfd_ok {
        1
    } else if memfd_eligible_fallback {
        2
    } else {
        3
    }
}

/// Evaluates mandatory pre-environment and pre-cache privilege refusal checks (`SPEC-0003`).
#[cfg_attr(verus_keep_ghost, verus_spec(
    ret => ensures ret <==> (uid_eq_euid && gid_eq_egid && at_secure_zero && cap_xattr_safe)
))]
#[inline]
pub const fn privilege_checks_pass(
    uid_eq_euid: bool,
    gid_eq_egid: bool,
    at_secure_zero: bool,
    cap_xattr_safe: bool,
) -> bool {
    uid_eq_euid && gid_eq_egid && at_secure_zero && cap_xattr_safe
}

/// Gates any environment variable lookup, index read, or cache access behind `privilege_checks_pass`.
#[cfg_attr(verus_keep_ghost, verus_spec(
    ret => ensures ret <==> (privilege_checked && unprivileged_ok)
))]
#[inline]
pub const fn may_access_env_or_cache(privilege_checked: bool, unprivileged_ok: bool) -> bool {
    privilege_checked && unprivileged_ok
}

/// Inductively verifies contiguous Format v3 extent reconstruction over `[idx, len)` from offset `expected_off`.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(verus_keep_ghost, verus_spec(
    ret =>
        requires
            idx <= block_indices.len(),
            block_indices.len() == variant_offsets.len(),
            block_indices.len() == lengths.len(),
            block_indices.len() == filtered.len(),
            expected_off <= uncompressed_size,
        ensures
            ret ==> (
                uncompressed_size <= 1_073_741_824u64
                && forall|k: int| #![trigger block_indices[k]] idx <= k < block_indices.len() ==> (
                    (block_indices[k] as int) < block_raw_sizes.len()
                    && lengths[k] == block_raw_sizes[block_indices[k] as int]
                    && 0 < lengths[k] && lengths[k] <= 4_194_304u32
                    && (variant_offsets[k] as int) + (lengths[k] as int) <= uncompressed_size as int
                    && (!filtered[k] || machine == 62u16 || machine == 183u16)
                )
            )
))]
pub fn verify_v3_extent_partition_from(
    idx: usize,
    expected_off: u64,
    block_indices: &[u32],
    variant_offsets: &[u64],
    lengths: &[u32],
    filtered: &[bool],
    block_raw_sizes: &[u32],
    machine: u16,
    uncompressed_size: u64,
) -> bool {
    if uncompressed_size > 1_073_741_824u64 {
        return false;
    }
    let mut cur = idx;
    let mut cur_off = expected_off;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            idx <= cur <= block_indices.len(),
            block_indices.len() == variant_offsets.len(),
            block_indices.len() == lengths.len(),
            block_indices.len() == filtered.len(),
            uncompressed_size <= 1_073_741_824u64,
            cur_off <= uncompressed_size,
            forall|k: int| #![trigger block_indices[k]] idx <= k < cur ==> (
                (block_indices[k] as int) < block_raw_sizes.len()
                && lengths[k] == block_raw_sizes[block_indices[k] as int]
                && 0 < lengths[k] && lengths[k] <= 4_194_304u32
                && (variant_offsets[k] as int) + (lengths[k] as int) <= uncompressed_size as int
                && (!filtered[k] || machine == 62u16 || machine == 183u16)
            ),
        decreases block_indices.len() - cur
    ))]
    while cur < block_indices.len() {
        let b_idx = block_indices[cur] as usize;
        if b_idx >= block_raw_sizes.len() {
            return false;
        }
        let raw = block_raw_sizes[b_idx];
        let len = lengths[cur];
        if len == 0 || len > 4_194_304u32 || len != raw {
            return false;
        }
        if filtered[cur] && machine != 62u16 && machine != 183u16 {
            return false;
        }
        let v_off = variant_offsets[cur];
        if v_off != cur_off {
            return false;
        }
        let len_u64 = len as u64;
        if len_u64 > uncompressed_size - cur_off {
            return false;
        }
        cur_off += len_u64;
        cur += 1;
    }
    cur_off == uncompressed_size
}

/// Inductively verifies that a variant's Format v3 extents form a valid partition of `[0, uncompressed_size)`.
#[cfg_attr(verus_keep_ghost, verus_spec(
    ret =>
        ensures
            ret ==> (
                1 <= block_indices.len()
                && block_indices.len() == variant_offsets.len()
                && block_indices.len() == lengths.len()
                && block_indices.len() == filtered.len()
                && 1 <= uncompressed_size
                && uncompressed_size <= 1_073_741_824u64
                && forall|k: int| #![trigger block_indices[k]] 0 <= k < block_indices.len() ==> (
                    (block_indices[k] as int) < block_raw_sizes.len()
                    && lengths[k] == block_raw_sizes[block_indices[k] as int]
                    && 0 < lengths[k] && lengths[k] <= 4_194_304u32
                    && (variant_offsets[k] as int) + (lengths[k] as int) <= uncompressed_size as int
                    && (!filtered[k] || machine == 62u16 || machine == 183u16)
                )
            )
))]
pub fn verify_v3_extent_partition_inductive(
    block_indices: &[u32],
    variant_offsets: &[u64],
    lengths: &[u32],
    filtered: &[bool],
    block_raw_sizes: &[u32],
    machine: u16,
    uncompressed_size: u64,
) -> bool {
    if block_indices.is_empty()
        || block_indices.len() != variant_offsets.len()
        || block_indices.len() != lengths.len()
        || block_indices.len() != filtered.len()
        || uncompressed_size == 0
        || uncompressed_size > 1_073_741_824u64
    {
        return false;
    }
    verify_v3_extent_partition_from(
        0,
        0,
        block_indices,
        variant_offsets,
        lengths,
        filtered,
        block_raw_sizes,
        machine,
        uncompressed_size,
    )
}

/// Inductively verifies ascending Format v3 `trim` block-pool compaction reindexing over `[idx, kept.len())`.
#[cfg_attr(verus_keep_ghost, verus_spec(
    ret =>
        requires
            idx <= kept.len(),
            kept.len() == remap.len(),
            (next_id as int) <= idx as int,
            (next_id as int) <= kept.len(),
        ensures
            match ret {
                Some(total) =>
                    (total as int) <= kept.len()
                    && next_id <= total
                    && forall|k: int| #![trigger kept[k]] idx <= k < kept.len() && kept[k] ==> (remap[k] as int) < (total as int),
                None => true,
            }
))]
pub fn verify_v3_compaction_reindex_from(
    idx: usize,
    next_id: u32,
    kept: &[bool],
    remap: &[u32],
) -> Option<u32> {
    let mut cur = idx;
    let mut cur_id = next_id;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            idx <= cur <= kept.len(),
            kept.len() == remap.len(),
            next_id <= cur_id,
            (cur_id as int) <= cur as int,
            (cur_id as int) <= kept.len(),
            forall|k: int| #![trigger kept[k]] idx <= k < cur && kept[k] ==> (remap[k] as int) < (cur_id as int),
        decreases kept.len() - cur
    ))]
    while cur < kept.len() {
        if kept[cur] {
            if remap[cur] != cur_id || cur_id == u32::MAX {
                return None;
            }
            cur_id += 1;
        }
        cur += 1;
    }
    Some(cur_id)
}

/// Inductively verifies complete Format v3 `trim` block-pool compaction mapping (`kept[i] => remap[i] < compacted_len`).
#[cfg_attr(verus_keep_ghost, verus_spec(
    ret =>
        ensures
            match ret {
                Some(total) =>
                    kept.len() == remap.len()
                    && (total as int) <= kept.len()
                    && forall|k: int| #![trigger kept[k]] 0 <= k < kept.len() && kept[k] ==> (remap[k] as int) < (total as int),
                None => true,
            }
))]
pub fn verify_v3_compaction_reindex_inductive(kept: &[bool], remap: &[u32]) -> Option<u32> {
    if kept.len() != remap.len() {
        return None;
    }
    verify_v3_compaction_reindex_from(0, 0, kept, remap)
}

#[cfg(not(verus_keep_ghost))]
mod wrappers {
    use super::*;

    /// Ergonomic wrapper over Verus-verified `memfd_*` protocol functions.
    #[derive(Copy, Clone, Debug, Eq, PartialEq)]
    pub struct MemfdState {
        pub fd_open: bool,
        pub writable_mappings: u32,
        pub size_verified: bool,
        pub hash_verified: bool,
        pub seals: u32,
    }

    impl MemfdState {
        #[inline]
        pub const fn can_seal(self) -> bool {
            memfd_can_seal(
                self.fd_open,
                self.writable_mappings,
                self.size_verified,
                self.hash_verified,
            )
        }

        #[inline]
        pub const fn apply_mandatory_seals(self, applied_seals: u32) -> Option<Self> {
            match memfd_apply_mandatory_seals(
                self.fd_open,
                self.writable_mappings,
                self.size_verified,
                self.hash_verified,
                self.seals,
                applied_seals,
            ) {
                Some(seals) => Some(Self { seals, ..self }),
                None => None,
            }
        }

        #[inline]
        pub const fn ready_for_exec(self) -> bool {
            memfd_ready_for_exec(
                self.fd_open,
                self.writable_mappings,
                self.size_verified,
                self.hash_verified,
                self.seals,
            )
        }
    }

    /// Ergonomic wrapper over Verus-verified `cache_entry_exec_allowed`.
    #[derive(Copy, Clone, Debug, Eq, PartialEq)]
    pub struct CacheEntryCheck {
        pub opened_nofollow: bool,
        pub opened_nonblock: bool,
        pub dir_not_noexec: bool,
        pub is_regular: bool,
        pub uid_matches: bool,
        pub unsafe_mode_bits_clear: bool,
        pub owner_exec_set: bool,
        pub size_matches: bool,
        pub sha256_matches: bool,
    }

    impl CacheEntryCheck {
        #[inline]
        pub const fn exec_allowed(self) -> bool {
            cache_entry_exec_allowed(
                self.opened_nofollow,
                self.opened_nonblock,
                self.dir_not_noexec,
                self.is_regular,
                self.uid_matches,
                self.unsafe_mode_bits_clear,
                self.owner_exec_set,
                self.size_matches,
                self.sha256_matches,
            )
        }
    }

    #[derive(Copy, Clone, Debug, Eq, PartialEq)]
    pub enum WarmLookupStatus {
        VerifiedHit,
        MissingOrCorruptSafe,
        UnsafeEntry,
    }

    #[derive(Copy, Clone, Debug, Eq, PartialEq)]
    pub enum DispatchAction {
        ExecWarmCache,
        TryMemfd,
        MaterializeCache,
        FailClosed,
    }

    #[inline]
    pub const fn auto_dispatch_step(
        mode: u8,
        warm: WarmLookupStatus,
        memfd_ok: bool,
        memfd_eligible_fallback: bool,
    ) -> DispatchAction {
        let warm_code = match warm {
            WarmLookupStatus::VerifiedHit => WARM_HIT_CODE,
            WarmLookupStatus::MissingOrCorruptSafe => WARM_MISS_SAFE_CODE,
            WarmLookupStatus::UnsafeEntry => WARM_UNSAFE_CODE,
        };
        match auto_dispatch_step_code(mode, warm_code, memfd_ok, memfd_eligible_fallback) {
            ACTION_EXEC_WARM_CACHE_CODE => DispatchAction::ExecWarmCache,
            ACTION_TRY_MEMFD_CODE => DispatchAction::TryMemfd,
            ACTION_MATERIALIZE_CACHE_CODE => DispatchAction::MaterializeCache,
            _ => DispatchAction::FailClosed,
        }
    }

    #[derive(Copy, Clone, Debug, Eq, PartialEq)]
    pub struct PrivilegeSnapshot {
        pub uid_eq_euid: bool,
        pub gid_eq_egid: bool,
        pub at_secure_zero: bool,
        pub cap_xattr_safe: bool,
    }

    #[derive(Copy, Clone, Debug, Eq, PartialEq)]
    pub struct LauncherPhase {
        pub privilege_checked: bool,
        pub unprivileged_ok: bool,
    }

    #[inline]
    pub const fn evaluate_privilege_gate(p: PrivilegeSnapshot) -> LauncherPhase {
        LauncherPhase {
            privilege_checked: true,
            unprivileged_ok: privilege_checks_pass(
                p.uid_eq_euid,
                p.gid_eq_egid,
                p.at_secure_zero,
                p.cap_xattr_safe,
            ),
        }
    }
}

#[cfg(not(verus_keep_ghost))]
pub use self::wrappers::*;

#[cfg(all(test, not(verus_keep_ghost)))]
mod tests {
    use super::*;

    #[test]
    fn memfd_seal_and_retry_protocol() {
        assert!(!memfd_should_retry_without_exec(false, true));
        assert!(!memfd_should_retry_without_exec(true, false));
        assert!(memfd_should_retry_without_exec(true, true));

        let unverified = MemfdState {
            fd_open: true,
            writable_mappings: 0,
            size_verified: true,
            hash_verified: false,
            seals: 0,
        };
        assert!(!unverified.can_seal());
        assert!(unverified
            .apply_mandatory_seals(MANDATORY_MEMFD_SEALS)
            .is_none());

        let dirty_map = MemfdState {
            hash_verified: true,
            writable_mappings: 1,
            ..unverified
        };
        assert!(dirty_map
            .apply_mandatory_seals(MANDATORY_MEMFD_SEALS)
            .is_none());

        let ready = MemfdState {
            fd_open: true,
            writable_mappings: 0,
            size_verified: true,
            hash_verified: true,
            seals: 0,
        };
        assert!(ready.apply_mandatory_seals(0x0001).is_none());
        let sealed = ready.apply_mandatory_seals(MANDATORY_MEMFD_SEALS).unwrap();
        assert!(sealed.ready_for_exec());
    }

    #[test]
    fn cache_and_privilege_dispatch_state_machines() {
        assert!(cache_dir_safe(true, true, true, true));
        assert!(!cache_dir_safe(true, true, false, true));

        let valid = CacheEntryCheck {
            opened_nofollow: true,
            opened_nonblock: true,
            dir_not_noexec: true,
            is_regular: true,
            uid_matches: true,
            unsafe_mode_bits_clear: true,
            owner_exec_set: true,
            size_matches: true,
            sha256_matches: true,
        };
        assert!(valid.exec_allowed());
        let noexec = CacheEntryCheck {
            dir_not_noexec: false,
            ..valid
        };
        assert!(!noexec.exec_allowed());

        assert_eq!(
            auto_dispatch_step(MODE_AUTO_CODE, WarmLookupStatus::UnsafeEntry, true, true),
            DispatchAction::FailClosed
        );
        assert_eq!(
            auto_dispatch_step(
                MODE_AUTO_CODE,
                WarmLookupStatus::MissingOrCorruptSafe,
                true,
                true
            ),
            DispatchAction::TryMemfd
        );
        assert_eq!(
            auto_dispatch_step(
                MODE_AUTO_CODE,
                WarmLookupStatus::MissingOrCorruptSafe,
                false,
                true
            ),
            DispatchAction::MaterializeCache
        );
        assert_eq!(
            auto_dispatch_step(
                MODE_AUTO_CODE,
                WarmLookupStatus::MissingOrCorruptSafe,
                false,
                false
            ),
            DispatchAction::FailClosed
        );
        assert_eq!(
            auto_dispatch_step(MODE_MEMFD_CODE, WarmLookupStatus::VerifiedHit, false, true),
            DispatchAction::FailClosed
        );
        assert_eq!(
            auto_dispatch_step(
                MODE_MEMFD_CODE,
                WarmLookupStatus::MissingOrCorruptSafe,
                true,
                true
            ),
            DispatchAction::TryMemfd
        );
        assert_eq!(
            auto_dispatch_step(
                MODE_CACHE_CODE,
                WarmLookupStatus::MissingOrCorruptSafe,
                false,
                false
            ),
            DispatchAction::MaterializeCache
        );
        assert_eq!(
            auto_dispatch_step(MODE_CACHE_CODE, WarmLookupStatus::VerifiedHit, false, false),
            DispatchAction::ExecWarmCache
        );
        assert_eq!(
            auto_dispatch_step(MODE_AUTO_CODE, WarmLookupStatus::VerifiedHit, false, false),
            DispatchAction::ExecWarmCache
        );
        assert_eq!(
            auto_dispatch_step_code(MODE_AUTO_CODE, 9, true, true),
            ACTION_FAIL_CLOSED_CODE
        );

        let phase_ok = evaluate_privilege_gate(PrivilegeSnapshot {
            uid_eq_euid: true,
            gid_eq_egid: true,
            at_secure_zero: true,
            cap_xattr_safe: true,
        });
        assert!(may_access_env_or_cache(
            phase_ok.privilege_checked,
            phase_ok.unprivileged_ok
        ));
        let phase_bad = evaluate_privilege_gate(PrivilegeSnapshot {
            uid_eq_euid: true,
            gid_eq_egid: false,
            at_secure_zero: true,
            cap_xattr_safe: true,
        });
        assert!(!may_access_env_or_cache(
            phase_bad.privilege_checked,
            phase_bad.unprivileged_ok
        ));
    }

    #[test]
    fn v3_inductive_extents_and_compaction_reindexing() {
        let blocks = [64u32, 128u32, 32u32];
        assert!(verify_v3_extent_partition_inductive(
            &[0, 2],
            &[0, 64],
            &[64, 32],
            &[true, false],
            &blocks,
            V3_MACHINE_X86_64_VERUS,
            96,
        ));
        assert!(!verify_v3_extent_partition_inductive(
            &[0],
            &[0],
            &[64],
            &[true],
            &blocks,
            0,
            64,
        ));
        assert!(!verify_v3_extent_partition_inductive(
            &[0, 2],
            &[0, 65],
            &[64, 32],
            &[false, false],
            &blocks,
            V3_MACHINE_AARCH64_VERUS,
            96,
        ));
        assert!(!verify_v3_extent_partition_inductive(
            &[9],
            &[0],
            &[64],
            &[false],
            &blocks,
            V3_MACHINE_X86_64_VERUS,
            64,
        ));
        assert!(!verify_v3_extent_partition_inductive(
            &[],
            &[],
            &[],
            &[],
            &blocks,
            V3_MACHINE_X86_64_VERUS,
            0,
        ));
        // Extent length must match referenced block raw size (len != raw).
        assert!(!verify_v3_extent_partition_inductive(
            &[0],
            &[0],
            &[32],
            &[false],
            &blocks,
            V3_MACHINE_X86_64_VERUS,
            32,
        ));
        // Extent length must not exceed remaining uncompressed_size - cur_off.
        assert!(!verify_v3_extent_partition_inductive(
            &[0],
            &[0],
            &[64],
            &[false],
            &blocks,
            V3_MACHINE_X86_64_VERUS,
            32,
        ));

        assert_eq!(
            verify_v3_compaction_reindex_inductive(&[true, false, true], &[0, 99, 1]),
            Some(2)
        );
        assert_eq!(
            verify_v3_compaction_reindex_inductive(&[true, true], &[0, 0]),
            None
        );
        assert_eq!(
            verify_v3_compaction_reindex_inductive(&[true], &[0, 1]),
            None
        );
    }

    #[test]
    fn cache_hash_verified_protocol() {
        // Without expected fs-verity digest, always matches linear SHA-256.
        assert!(cache_hash_verified(false, false, false, false, true));
        assert!(cache_hash_verified(false, true, false, false, true));
        assert!(!cache_hash_verified(false, true, true, true, false));

        // Expected verity + successful measurement: O(1) hit iff digest matches; mismatch never falls back.
        assert!(cache_hash_verified(true, true, true, false, false));
        assert!(!cache_hash_verified(true, true, false, false, true));
        assert!(!cache_hash_verified(true, true, false, true, true));

        // Expected verity + absent/unsupported ioctl: fail-safe fallback to linear SHA-256.
        assert!(cache_hash_verified(true, false, false, true, true));
        assert!(!cache_hash_verified(true, false, true, true, false));

        // Expected verity + unexpected ioctl failure: fail closed, never falls back.
        assert!(!cache_hash_verified(true, false, true, false, true));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn verify_protocols_state_machines_kani() {
        let fd_open: bool = kani::any();
        let writable_mappings: u32 = kani::any();
        let size_verified: bool = kani::any();
        let hash_verified: bool = kani::any();
        let prev_seals: u32 = kani::any();
        let applied: u32 = kani::any();
        kani::cover!(memfd_apply_mandatory_seals(
            fd_open,
            writable_mappings,
            size_verified,
            hash_verified,
            prev_seals,
            applied
        )
        .is_some());
        if let Some(next_seals) = memfd_apply_mandatory_seals(
            fd_open,
            writable_mappings,
            size_verified,
            hash_verified,
            prev_seals,
            applied,
        ) {
            assert!(memfd_ready_for_exec(
                fd_open,
                writable_mappings,
                size_verified,
                hash_verified,
                next_seals
            ));
            assert_eq!(next_seals & MANDATORY_MEMFD_SEALS, MANDATORY_MEMFD_SEALS);
        }

        let mode: u8 = kani::any();
        let warm_status: u8 = kani::any();
        let memfd_ok: bool = kani::any();
        let eligible: bool = kani::any();
        let act = auto_dispatch_step_code(mode, warm_status, memfd_ok, eligible);
        if mode != MODE_MEMFD_CODE && warm_status == WARM_UNSAFE_CODE {
            assert_eq!(act, ACTION_FAIL_CLOSED_CODE);
        }
        if mode == MODE_MEMFD_CODE {
            assert!(act == ACTION_TRY_MEMFD_CODE || act == ACTION_FAIL_CLOSED_CODE);
        }

        let u_ok: bool = kani::any();
        let g_ok: bool = kani::any();
        let at_ok: bool = kani::any();
        let cap_ok: bool = kani::any();
        let priv_ok = privilege_checks_pass(u_ok, g_ok, at_ok, cap_ok);
        assert_eq!(
            may_access_env_or_cache(true, priv_ok),
            u_ok && g_ok && at_ok && cap_ok
        );

        let has_expected_verity: bool = kani::any();
        let verity_measured_ok: bool = kani::any();
        let verity_digest_matches: bool = kani::any();
        let verity_unsupported_or_absent: bool = kani::any();
        let linear_sha256_matches: bool = kani::any();
        let hash_ok = cache_hash_verified(
            has_expected_verity,
            verity_measured_ok,
            verity_digest_matches,
            verity_unsupported_or_absent,
            linear_sha256_matches,
        );
        if has_expected_verity && verity_measured_ok && !verity_digest_matches {
            assert!(!hash_ok);
        }
        if !has_expected_verity {
            assert_eq!(hash_ok, linear_sha256_matches);
        }
        if has_expected_verity && !verity_measured_ok && !verity_unsupported_or_absent {
            assert!(!hash_ok);
        }
        if has_expected_verity && !verity_measured_ok && verity_unsupported_or_absent {
            assert_eq!(hash_ok, linear_sha256_matches);
        }
        if has_expected_verity && verity_measured_ok {
            assert_eq!(hash_ok, verity_digest_matches);
        }
        kani::cover!(has_expected_verity && verity_measured_ok && hash_ok);
        kani::cover!(has_expected_verity && verity_measured_ok && !hash_ok);
        kani::cover!(
            has_expected_verity && !verity_measured_ok && verity_unsupported_or_absent && hash_ok
        );
        kani::cover!(has_expected_verity && !verity_measured_ok && !verity_unsupported_or_absent);
    }
}
