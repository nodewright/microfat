//! Main self-dispatch orchestration shared by `microfat-stub-minimal` and `microfat-stub-full`.

use alloc::vec::Vec;

use microfat_stub_core::format::{
    parse_and_select_v2_index_with_policy, FormatError, TrailerInfo, ValidatedIndex,
    INDEX_MAGIC_V2, MAX_INDEX_SIZE, TRAILER_SIZE,
};
use microfat_stub_core::format_v3::{
    parse_and_select_v3_index_with_policy, parse_v3_trailer, V3FormatError, V3ValidatedIndex,
    INDEX_MAGIC_V3,
};
use microfat_stub_core::microarch::{is_compatible_level, HostCaps, SelectionPolicy};
use microfat_stub_core::policy::{resolve_exec_mode_from, DiagMode, ExecMode};
use microfat_stub_core::protocols::{
    auto_dispatch_step, may_access_env_or_cache, DispatchAction, WarmLookupStatus,
};

use crate::cache::{
    ensure_secure_cache_dir, materialize_and_open_in_dir_fd, try_warm_cache, CacheOutcome,
};
use crate::cgroup_linux::{resolve_cgroup_limits_custom, CgroupLimits};
use crate::cpuid::{detect_host_caps, is_skylake_x_or_cascade_lake};
use crate::env::{build_runtime_exec_env, resolve_selection_policy_full};
use crate::extract::{
    check_extraction_budget, check_extraction_budget_with_mmap, format_err_msg, load_verified_dict,
    v3_format_err_msg, DispatchVariant,
};
use crate::io::{
    argv_bytes, fstat_fd, getenv_bytes, open_cstr_readonly, readlink_proc_self_exe, try_read_range,
    write_stderr, ByteCow, CacheError, MappedFile, MappedWritableFile, OwnedFd,
};
use crate::memfd::{create_sealable_memfd, exec_verified_fd, seal_verified_memfd};
use crate::privilege::check_unprivileged;
use crate::sha256_hw::FastSha256;
use crate::telemetry::{
    emit_dispatch_telemetry, emit_stage_error, fatal, fatal_after_stage, fatal_stage,
    fatal_stage_errno, monotonic_ns, resolve_diag_mode,
};
use crate::v3_extract::{
    extract_source_to_fd_with_mapped_dst, load_verified_v3_dict, plan_v3_extraction,
    plan_v3_extraction_with_mmap, try_load_verified_v3_dict, ExtractionSource, V3ExtractionPlan,
};

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum StubProfile {
    Minimal,
    Full,
}

#[derive(Clone, Copy)]
struct DispatchContext<'a> {
    original_exe: &'a [u8],
    diag_mode: DiagMode,
    start_ns: u64,
    host_caps: HostCaps,
    selected: &'a DispatchVariant<'a>,
    policy_applied: Option<&'static str>,
    override_reason: Option<&'a [u8]>,
    cgroup_limits: Option<CgroupLimits>,
}

pub enum SelectedIndex<'a> {
    V2(ValidatedIndex<'a>),
    V3(V3ValidatedIndex<'a>),
}

impl<'a> SelectedIndex<'a> {
    pub fn summary(&self) -> DispatchVariant<'_> {
        match self {
            Self::V2(v) => DispatchVariant::from(&v.selected),
            Self::V3(v) => DispatchVariant::from(&v.selected),
        }
    }
}

pub enum PreparedBudget {
    V2(u64),
    V3(V3ExtractionPlan),
}

fn prepare_dispatch_env(
    ctx: &DispatchContext<'_>,
    exec_mode_str: &[u8],
    cold_extract: bool,
    decomp_ns: u64,
) -> Vec<Vec<u8>> {
    let env_lines = build_runtime_exec_env(
        ctx.original_exe,
        ctx.host_caps,
        ctx.selected,
        exec_mode_str,
        ctx.policy_applied,
        ctx.override_reason,
        ctx.cgroup_limits,
    );
    let total_ns = if ctx.diag_mode != DiagMode::Off {
        monotonic_ns().saturating_sub(ctx.start_ns)
    } else {
        0
    };
    emit_dispatch_telemetry(
        ctx.diag_mode,
        ctx.host_caps,
        ctx.selected,
        exec_mode_str,
        ctx.policy_applied,
        ctx.override_reason,
        ctx.cgroup_limits,
        &env_lines,
        cold_extract,
        decomp_ns,
        total_ns,
    );
    env_lines
}

fn refuse_meta_command(profile: StubProfile) -> ! {
    match profile {
        StubProfile::Minimal => fatal(
            "meta-commands are disabled in minimal launcher stub profile; use microfat inspect or repack with --stub-profile=full",
        ),
        StubProfile::Full => {
            fatal("unrecognized microfat meta-command; run --microfat:help for supported commands")
        }
    }
}

pub fn selection_failure_msg(host_caps: HostCaps, policy: &SelectionPolicy) -> &'static str {
    match policy.force_rank {
        Some(0) => "selecting compatible CPU microarchitecture variant: unknown forced level",
        Some(r) if !is_compatible_level(host_caps, r) => {
            "selecting compatible CPU microarchitecture variant: forced variant is incompatible with host CPU hardware"
        }
        Some(_) => {
            "selecting compatible CPU microarchitecture variant: requested variant is not embedded in the fat binary"
        }
        None => "selecting compatible CPU microarchitecture variant: no compatible microarchitecture variant found for host CPU",
    }
}

fn fatal_no_compatible_variant(host_caps: HostCaps, policy: &SelectionPolicy) -> ! {
    fatal(selection_failure_msg(host_caps, policy))
}

pub fn try_prepare_extraction<'a>(
    selected: &'a SelectedIndex<'a>,
    cgroup_limits: Option<CgroupLimits>,
    exe_fd: libc::c_int,
    mapped: Option<&'a MappedFile>,
    for_memfd: bool,
) -> Result<(PreparedBudget, Option<ByteCow<'a>>), &'static str> {
    match selected {
        SelectedIndex::V2(v2) => {
            let zstd_max_win = check_extraction_budget(
                cgroup_limits,
                exe_fd,
                mapped,
                &v2.selected,
                v2.dict,
                for_memfd,
            )?;
            let dict = crate::extract::try_load_verified_dict(exe_fd, mapped, v2.dict)?;
            Ok((PreparedBudget::V2(zstd_max_win), dict))
        }
        SelectedIndex::V3(v3) => {
            let plan = plan_v3_extraction(cgroup_limits, exe_fd, mapped, v3, for_memfd)?;
            let dict = try_load_verified_v3_dict(exe_fd, mapped, v3.dict)?;
            Ok((PreparedBudget::V3(plan), dict))
        }
    }
}

pub fn prepare_extraction<'a>(
    selected: &'a SelectedIndex<'a>,
    cgroup_limits: Option<CgroupLimits>,
    exe_fd: libc::c_int,
    mapped: Option<&'a MappedFile>,
    for_memfd: bool,
) -> (PreparedBudget, Option<ByteCow<'a>>) {
    match selected {
        SelectedIndex::V2(v2) => {
            let zstd_max_win = check_extraction_budget(
                cgroup_limits,
                exe_fd,
                mapped,
                &v2.selected,
                v2.dict,
                for_memfd,
            )
            .unwrap_or_else(|msg| fatal(msg));
            let dict = load_verified_dict(exe_fd, mapped, v2.dict);
            (PreparedBudget::V2(zstd_max_win), dict)
        }
        SelectedIndex::V3(v3) => {
            let plan = plan_v3_extraction(cgroup_limits, exe_fd, mapped, v3, for_memfd)
                .unwrap_or_else(|msg| fatal(msg));
            let dict = load_verified_v3_dict(exe_fd, mapped, v3.dict);
            (PreparedBudget::V3(plan), dict)
        }
    }
}

pub(crate) fn should_fallback_on_memfd_prepare_err(exec_mode: ExecMode, msg: &str) -> bool {
    exec_mode == ExecMode::Auto && msg == "estimated extraction memory exceeds live cgroup headroom"
}

pub(crate) fn should_fallback_on_non_mmap_extract_err(
    exec_mode: ExecMode,
    used_mmap_dst: bool,
    msg: &str,
) -> bool {
    exec_mode == ExecMode::Auto
        && !used_mmap_dst
        && (msg.contains("ENOSPC") || msg.contains("EROFS"))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_memfd_target_with<F>(
    selected: &SelectedIndex<'_>,
    cgroup_limits: Option<CgroupLimits>,
    exe_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    memfd_fd: libc::c_int,
    allow_mmap_dst: bool,
    mut budget: PreparedBudget,
    try_map: F,
) -> Result<(PreparedBudget, Option<MappedWritableFile>), &'static str>
where
    F: FnOnce(libc::c_int, u64) -> Option<MappedWritableFile>,
{
    let expected_size = selected.summary().uncompressed_size;
    let dst_map = if allow_mmap_dst {
        try_map(memfd_fd, expected_size).filter(|m| m.len() as u64 == expected_size)
    } else {
        None
    };
    if dst_map.is_none() {
        budget = recheck_non_mmap_memfd_budget(selected, cgroup_limits, exe_fd, mapped)?;
    }
    Ok((budget, dst_map))
}

pub(crate) fn recheck_non_mmap_memfd_budget<'a>(
    selected: &'a SelectedIndex<'a>,
    cgroup_limits: Option<CgroupLimits>,
    exe_fd: libc::c_int,
    mapped: Option<&'a MappedFile>,
) -> Result<PreparedBudget, &'static str> {
    match selected {
        SelectedIndex::V2(v2) => check_extraction_budget_with_mmap(
            cgroup_limits,
            exe_fd,
            mapped,
            &v2.selected,
            v2.dict,
            true,
            false,
        )
        .map(PreparedBudget::V2),
        SelectedIndex::V3(v3) => {
            plan_v3_extraction_with_mmap(cgroup_limits, exe_fd, mapped, v3, true, false)
                .map(PreparedBudget::V3)
        }
    }
}

pub fn as_extraction_source<'a>(
    selected: &'a SelectedIndex<'a>,
    budget: &'a PreparedBudget,
    dict_bytes: Option<&'a [u8]>,
) -> ExtractionSource<'a> {
    match (selected, budget) {
        (SelectedIndex::V2(v2), PreparedBudget::V2(zstd_max_win)) => ExtractionSource::V2 {
            variant: &v2.selected,
            dict_bytes,
            zstd_max_window: *zstd_max_win,
        },
        (SelectedIndex::V3(v3), PreparedBudget::V3(plan)) => ExtractionSource::V3 {
            index: v3,
            dict_bytes,
            plan,
        },
        _ => fatal("internal extraction state mismatch"),
    }
}

pub struct BootstrappedExecutable {
    pub diag_mode: DiagMode,
    pub start_ns: u64,
    pub exe_fd: OwnedFd,
    pub file_size: u64,
    pub mapped: Option<MappedFile>,
    pub trailer: TrailerInfo,
}

impl BootstrappedExecutable {
    pub fn open_self() -> Self {
        let phase = check_unprivileged();
        if !may_access_env_or_cache(phase.privilege_checked, phase.unprivileged_ok) {
            fatal("privilege verification gate rejected environment/cache access");
        }

        let diag_mode = resolve_diag_mode();
        let start_ns = if diag_mode != DiagMode::Off {
            monotonic_ns()
        } else {
            0
        };

        let exe_fd = open_cstr_readonly(c"/proc/self/exe")
            .unwrap_or_else(|_| fatal("cannot open /proc/self/exe"));
        Self::from_open_fd(exe_fd, diag_mode, start_ns).unwrap_or_else(|msg| fatal(msg))
    }

    pub fn from_open_fd(
        exe_fd: OwnedFd,
        diag_mode: DiagMode,
        start_ns: u64,
    ) -> Result<Self, &'static str> {
        let st = fstat_fd(exe_fd.as_raw_fd()).ok_or("cannot stat /proc/self/exe")?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err("/proc/self/exe is not a regular file");
        }
        let Ok(file_size) = u64::try_from(st.st_size) else {
            return Err("negative executable size");
        };
        if file_size < TRAILER_SIZE as u64 {
            return Err(format_err_msg(FormatError::TooSmall));
        }

        let mapped = MappedFile::try_map_fd(exe_fd.as_raw_fd(), file_size);
        let trailer = {
            let trailer_cow = try_read_range(
                exe_fd.as_raw_fd(),
                mapped.as_ref(),
                file_size - TRAILER_SIZE as u64,
                TRAILER_SIZE,
            )
            .map_err(|_| "cannot read trailer")?;
            let trailer_arr: &[u8; TRAILER_SIZE] = trailer_cow
                .as_slice()
                .try_into()
                .map_err(|_| "cannot read trailer")?;
            parse_v3_trailer(file_size, trailer_arr).map_err(v3_format_err_msg)?
        };

        Ok(Self {
            diag_mode,
            start_ns,
            exe_fd,
            file_size,
            mapped,
            trailer,
        })
    }

    pub fn try_read_verified_index(&self) -> Result<ByteCow<'_>, &'static str> {
        let index_cow = try_read_range(
            self.exe_fd.as_raw_fd(),
            self.mapped.as_ref(),
            self.trailer.index_offset,
            self.trailer.index_size,
        )
        .map_err(|_| "cannot read index")?;
        let index_slice = index_cow.as_slice();
        if index_slice.len() != self.trailer.index_size {
            return Err(format_err_msg(FormatError::InvalidIndexSize));
        }
        if FastSha256::digest(index_slice) != self.trailer.expected_index_sha256 {
            return Err(format_err_msg(FormatError::IndexChecksumMismatch));
        }
        Ok(index_cow)
    }

    pub fn read_verified_index(&self) -> ByteCow<'_> {
        self.try_read_verified_index()
            .unwrap_or_else(|msg| fatal(msg))
    }
}

pub struct HostSelectionEnv {
    pub host_caps: HostCaps,
    pub policy: SelectionPolicy,
    pub policy_applied: Option<&'static str>,
    pub override_reason: Option<Vec<u8>>,
}

pub fn detect_host_selection_env() -> HostSelectionEnv {
    let host_caps = detect_host_caps();
    let (policy, policy_applied, override_reason) = resolve_selection_policy_full(
        host_caps,
        getenv_bytes(b"MICROFAT_FORCE_LEVEL\0"),
        getenv_bytes(b"MICROFAT_MAX_LEVEL\0"),
        getenv_bytes(b"MICROFAT_DISABLE_VARIANTS\0"),
        getenv_bytes(b"MICROFAT_POLICY\0"),
        getenv_bytes(b"MICROFAT_AVX512_DOWNCLOCK_PROTECTION\0"),
        is_skylake_x_or_cascade_lake(),
    );
    HostSelectionEnv {
        host_caps,
        policy,
        policy_applied,
        override_reason,
    }
}

/// Runs the production Rust self-dispatching launcher for `profile`.
///
/// # Safety
/// Caller must pass a valid `argc` and NULL-terminated C `argv` vector from C runtime startup.
pub unsafe fn run_launcher(
    profile: StubProfile,
    argc: libc::c_int,
    argv: *const *const libc::c_char,
) -> ! {
    let boot = BootstrappedExecutable::open_self();
    let index_cow = boot.read_verified_index();
    let index_slice = index_cow.as_slice();

    // SAFETY: caller guarantees `argc` and `argv` are valid C runtime arguments.
    let is_meta_cmd =
        unsafe { argv_bytes(argc, argv, 1) }.is_some_and(|a| a.starts_with(b"--microfat:"));
    let HostSelectionEnv {
        host_caps,
        policy,
        policy_applied,
        override_reason,
    } = detect_host_selection_env();

    let validated = if index_slice.starts_with(INDEX_MAGIC_V3) {
        match parse_and_select_v3_index_with_policy(
            index_slice,
            boot.trailer.index_offset,
            host_caps.expected_arch_bytes(),
            host_caps,
            &policy,
        ) {
            Ok(v) => SelectedIndex::V3(v),
            Err(V3FormatError::NoCompatibleVariant) => {
                if is_meta_cmd {
                    refuse_meta_command(profile);
                }
                fatal_no_compatible_variant(host_caps, &policy);
            }
            Err(e) => fatal(v3_format_err_msg(e)),
        }
    } else if index_slice.starts_with(INDEX_MAGIC_V2) {
        if (boot.trailer.index_size as u64) > MAX_INDEX_SIZE {
            fatal(format_err_msg(FormatError::InvalidIndexSize));
        }
        match parse_and_select_v2_index_with_policy(
            index_slice,
            boot.trailer.index_offset,
            host_caps.expected_arch_bytes(),
            host_caps,
            &policy,
        ) {
            Ok(v) => SelectedIndex::V2(v),
            Err(FormatError::NoCompatibleVariant) => {
                if is_meta_cmd {
                    refuse_meta_command(profile);
                }
                fatal_no_compatible_variant(host_caps, &policy);
            }
            Err(e) => fatal(format_err_msg(e)),
        }
    } else {
        fatal(format_err_msg(FormatError::InvalidMagic));
    };

    if is_meta_cmd {
        refuse_meta_command(profile);
    }

    // SAFETY: caller guarantees `argc` and `argv` are valid C runtime arguments.
    unsafe {
        exec_selected_binary(DispatchExecInput {
            argc,
            argv,
            diag_mode: boot.diag_mode,
            start_ns: boot.start_ns,
            host_caps,
            policy_applied,
            override_reason: override_reason.as_deref(),
            exe_fd: boot.exe_fd.as_raw_fd(),
            mapped: boot.mapped.as_ref(),
            validated: &validated,
        })
    }
}

pub struct DispatchExecInput<'a> {
    pub argc: libc::c_int,
    pub argv: *const *const libc::c_char,
    pub diag_mode: DiagMode,
    pub start_ns: u64,
    pub host_caps: HostCaps,
    pub policy_applied: Option<&'static str>,
    pub override_reason: Option<&'a [u8]>,
    pub exe_fd: libc::c_int,
    pub mapped: Option<&'a MappedFile>,
    pub validated: &'a SelectedIndex<'a>,
}

/// Executes the selected payload variant using cache-first auto-dispatch or explicit mode.
///
/// # Safety
/// Caller must pass valid `argc` and `argv` pointers from the C entrypoint.
pub unsafe fn exec_selected_binary(input: DispatchExecInput<'_>) -> ! {
    let DispatchExecInput {
        argc,
        argv,
        diag_mode,
        start_ns,
        host_caps,
        policy_applied,
        override_reason,
        exe_fd,
        mapped,
        validated,
    } = input;

    let summary = validated.summary();
    // SAFETY: caller guarantees `argc` and `argv` are valid C runtime arguments.
    let argv0_fallback = unsafe { argv_bytes(argc, argv, 0) }.unwrap_or(b"microfat");
    let original_exe = readlink_proc_self_exe(argv0_fallback);
    let cgroup_limits = resolve_cgroup_limits_custom(b"/sys/fs/cgroup", b"/proc/self/cgroup\0");
    let exec_mode = resolve_exec_mode_from(getenv_bytes(b"MICROFAT_EXEC_MODE\0"));
    let dispatch_ctx = DispatchContext {
        original_exe: &original_exe,
        diag_mode,
        start_ns,
        host_caps,
        selected: &summary,
        policy_applied,
        override_reason,
        cgroup_limits,
    };

    let mode_code = match exec_mode {
        ExecMode::Auto => 0u8,
        ExecMode::Memfd => 1u8,
        ExecMode::Cache => 2u8,
    };

    if exec_mode == ExecMode::Cache {
        let (warm_status, hit_fd, unsafe_err) = match try_warm_cache(
            &summary.sha256,
            summary.fsverity_sha256.as_ref(),
            summary.uncompressed_size,
        ) {
            Ok(CacheOutcome::Hit(fd)) => (WarmLookupStatus::VerifiedHit, Some(fd), None),
            Ok(CacheOutcome::Miss) => (WarmLookupStatus::MissingOrCorruptSafe, None, None),
            Err(err) => (WarmLookupStatus::UnsafeEntry, None, Some(err)),
        };
        let mut decomp_ns: u64 = 0;
        let mut cold_extract = false;
        let target_fd = match auto_dispatch_step(mode_code, warm_status, false, false) {
            DispatchAction::ExecWarmCache => match hit_fd {
                Some(fd) => fd,
                None => fatal("warm cache state invariant violated"),
            },
            DispatchAction::MaterializeCache => {
                cold_extract = true;
                // SAFETY: `libc::geteuid` takes no arguments and cannot fail.
                let euid = unsafe { libc::geteuid() };
                let dir_fd = ensure_secure_cache_dir(euid).unwrap_or_else(|err| {
                    fatal_stage(
                        "cache_dir_init",
                        "cache init failed",
                        err.msg(),
                        err.errno(),
                    )
                });
                let (budget, dict_bytes) =
                    try_prepare_extraction(validated, cgroup_limits, exe_fd, mapped, false)
                        .unwrap_or_else(|msg| {
                            fatal_stage("cache_extract", "preparing variant payload", msg, 0)
                        });
                let source = as_extraction_source(
                    validated,
                    &budget,
                    dict_bytes.as_ref().map(ByteCow::as_slice),
                );
                let ds = if diag_mode != DiagMode::Off {
                    monotonic_ns()
                } else {
                    0
                };
                let fd = materialize_and_open_in_dir_fd(
                    dir_fd.as_raw_fd(),
                    euid,
                    exe_fd,
                    mapped,
                    &summary,
                    source,
                )
                .unwrap_or_else(|err| {
                    fatal_stage(
                        err.stage(),
                        "cache materialization failed",
                        err.msg(),
                        err.errno(),
                    )
                });
                if diag_mode != DiagMode::Off {
                    decomp_ns = monotonic_ns().saturating_sub(ds);
                }
                drop(dict_bytes);
                fd
            }
            DispatchAction::FailClosed => {
                let err = unsafe_err.unwrap_or(CacheError::Unsafe("unsafe cache state"));
                fatal_stage(
                    "cache_create_temp",
                    "unsafe cache state",
                    err.msg(),
                    err.errno(),
                )
            }
            DispatchAction::TryMemfd => fatal("unreachable cache dispatch action"),
        };
        let env_lines = prepare_dispatch_env(&dispatch_ctx, b"cache", cold_extract, decomp_ns);
        let err = exec_verified_fd(target_fd, argc, argv, &env_lines);
        fatal_stage_errno("execve_cache", "cache execve failed", err);
    }

    let mut warm_hit_exec_failed = false;
    if exec_mode == ExecMode::Auto {
        let (warm_status, hit_fd, unsafe_err) = match try_warm_cache(
            &summary.sha256,
            summary.fsverity_sha256.as_ref(),
            summary.uncompressed_size,
        ) {
            Ok(CacheOutcome::Hit(fd)) => (WarmLookupStatus::VerifiedHit, Some(fd), None),
            Ok(CacheOutcome::Miss) => (WarmLookupStatus::MissingOrCorruptSafe, None, None),
            Err(err) => (WarmLookupStatus::UnsafeEntry, None, Some(err)),
        };
        match auto_dispatch_step(mode_code, warm_status, true, false) {
            DispatchAction::ExecWarmCache => {
                if let Some(cached_fd) = hit_fd {
                    let env_lines = prepare_dispatch_env(&dispatch_ctx, b"cache", false, 0);
                    let err = exec_verified_fd(cached_fd, argc, argv, &env_lines);
                    emit_stage_error(diag_mode, "execve_cache", "cache execve failed", "", err);
                    warm_hit_exec_failed = true;
                }
            }
            DispatchAction::FailClosed => {
                let err = unsafe_err.unwrap_or(CacheError::Unsafe("unsafe warm cache state"));
                fatal_stage(
                    "cache_create_temp",
                    "unsafe warm cache state",
                    err.msg(),
                    err.errno(),
                )
            }
            DispatchAction::TryMemfd | DispatchAction::MaterializeCache => {}
        }
    }

    let (memfd_failed, memfd_err_stage, memfd_err_detail, memfd_errno) =
        match try_prepare_extraction(validated, cgroup_limits, exe_fd, mapped, true) {
            Err(msg) => {
                if should_fallback_on_memfd_prepare_err(exec_mode, msg) {
                    emit_stage_error(
                        diag_mode,
                        "extract_memfd",
                        "preparing variant payload",
                        msg,
                        0,
                    );
                    (true, "extract_memfd", msg, 0)
                } else {
                    fatal_stage("extract_memfd", "preparing variant payload", msg, 0);
                }
            }
            Ok((budget, dict_bytes)) => {
                let memfd_res = create_sealable_memfd(summary.uncompressed_size);
                match memfd_res {
                    Ok((memfd, allow_mmap_dst)) => {
                        match prepare_memfd_target_with(
                            validated,
                            cgroup_limits,
                            exe_fd,
                            mapped,
                            memfd.as_raw_fd(),
                            allow_mmap_dst,
                            budget,
                            MappedWritableFile::try_map_fd,
                        ) {
                            Err(msg) => {
                                drop(memfd);
                                if exec_mode == ExecMode::Auto {
                                    emit_stage_error(
                                        diag_mode,
                                        "extract_memfd",
                                        "preparing variant payload",
                                        msg,
                                        0,
                                    );
                                    (true, "extract_memfd", msg, 0)
                                } else {
                                    fatal_stage(
                                        "extract_memfd",
                                        "preparing variant payload",
                                        msg,
                                        0,
                                    );
                                }
                            }
                            Ok((budget, dst_map)) => {
                                let used_mmap_dst = dst_map.is_some();
                                let source = as_extraction_source(
                                    validated,
                                    &budget,
                                    dict_bytes.as_ref().map(ByteCow::as_slice),
                                );
                                let ds = if diag_mode != DiagMode::Off {
                                    monotonic_ns()
                                } else {
                                    0
                                };
                                if let Err(msg) = extract_source_to_fd_with_mapped_dst(
                                    exe_fd,
                                    mapped,
                                    source,
                                    memfd.as_raw_fd(),
                                    dst_map,
                                ) {
                                    drop(memfd);
                                    if should_fallback_on_non_mmap_extract_err(
                                        exec_mode,
                                        used_mmap_dst,
                                        msg,
                                    ) {
                                        let extract_errno = if msg.contains("EROFS") {
                                            libc::EROFS
                                        } else {
                                            libc::ENOSPC
                                        };
                                        emit_stage_error(
                                            diag_mode,
                                            "extract_memfd",
                                            "decompressing variant payload",
                                            msg,
                                            extract_errno,
                                        );
                                        (true, "extract_memfd", msg, extract_errno)
                                    } else {
                                        fatal_stage(
                                            "extract_memfd",
                                            "decompressing variant payload",
                                            msg,
                                            0,
                                        );
                                    }
                                } else {
                                    let decomp_ns = if diag_mode != DiagMode::Off {
                                        monotonic_ns().saturating_sub(ds)
                                    } else {
                                        0
                                    };
                                    if let Err(seal_err) = seal_verified_memfd(&memfd, true, true) {
                                        emit_stage_error(
                                            diag_mode,
                                            "memfd_seal",
                                            "sealing memfd failed",
                                            "",
                                            seal_err,
                                        );
                                        (true, "memfd_seal", "", seal_err)
                                    } else {
                                        let env_lines = prepare_dispatch_env(
                                            &dispatch_ctx,
                                            b"memfd",
                                            true,
                                            decomp_ns,
                                        );
                                        let exec_err =
                                            exec_verified_fd(memfd, argc, argv, &env_lines);
                                        emit_stage_error(
                                            diag_mode,
                                            "execve_memfd",
                                            "execve failed on /proc/self/fd/memfd",
                                            "",
                                            exec_err,
                                        );
                                        (true, "execve_memfd", "", exec_err)
                                    }
                                }
                            }
                        }
                    }
                    Err(err) => {
                        emit_stage_error(diag_mode, "memfd_create", "memfd_create failed", "", err);
                        (true, "memfd_create", "", err)
                    }
                }
            }
        };

    let next_action = auto_dispatch_step(
        mode_code,
        WarmLookupStatus::MissingOrCorruptSafe,
        !memfd_failed,
        !warm_hit_exec_failed,
    );
    if next_action == DispatchAction::MaterializeCache {
        if diag_mode == DiagMode::Debug {
            write_stderr(
                b"[microfat:debug] memfd_create is unsupported or denied; falling back to cache\n",
            );
        }
        // SAFETY: `libc::geteuid` takes no arguments and cannot fail.
        let euid = unsafe { libc::geteuid() };
        let dir_fd = ensure_secure_cache_dir(euid).unwrap_or_else(|err| {
            fatal_stage(
                "cache_dir_init",
                "cache fallback init failed",
                err.msg(),
                err.errno(),
            )
        });
        let (cache_budget, cache_dict_bytes) =
            try_prepare_extraction(validated, cgroup_limits, exe_fd, mapped, false).unwrap_or_else(
                |msg| fatal_stage("cache_extract", "preparing variant payload", msg, 0),
            );
        let cache_source = as_extraction_source(
            validated,
            &cache_budget,
            cache_dict_bytes.as_ref().map(ByteCow::as_slice),
        );
        let ds = if diag_mode != DiagMode::Off {
            monotonic_ns()
        } else {
            0
        };
        let cached_fd = materialize_and_open_in_dir_fd(
            dir_fd.as_raw_fd(),
            euid,
            exe_fd,
            mapped,
            &summary,
            cache_source,
        )
        .unwrap_or_else(|err| {
            fatal_stage(
                err.stage(),
                "cache fallback materialization failed",
                err.msg(),
                err.errno(),
            )
        });
        let decomp_ns = if diag_mode != DiagMode::Off {
            monotonic_ns().saturating_sub(ds)
        } else {
            0
        };
        let env_lines = prepare_dispatch_env(&dispatch_ctx, b"cache", true, decomp_ns);
        drop(cache_dict_bytes);
        let err = exec_verified_fd(cached_fd, argc, argv, &env_lines);
        fatal_stage_errno("execve_cache", "cache fallback execve failed", err);
    }

    match memfd_err_stage {
        "execve_memfd" => {
            fatal_after_stage("execve failed on /proc/self/fd/memfd", "", memfd_errno)
        }
        "memfd_seal" => fatal_after_stage("sealing memfd failed", "", memfd_errno),
        "extract_memfd" => {
            fatal_after_stage("preparing variant payload", memfd_err_detail, memfd_errno)
        }
        _ => fatal_after_stage("memfd_create failed", "", memfd_errno),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_memfd_with_bytes(data: &[u8]) -> OwnedFd {
        // SAFETY: static NUL-terminated string passed to `libc::memfd_create`.
        let raw =
            unsafe { libc::memfd_create(c"microfat-bootstrap-test".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(raw >= 0);
        let fd = OwnedFd::from_raw(raw);
        crate::io::write_all_fd(fd.as_raw_fd(), data).expect("write memfd bytes");
        fd
    }

    fn build_trailer(
        index_offset: u64,
        index_size: u64,
        index_sha256: [u8; 32],
    ) -> [u8; TRAILER_SIZE] {
        let mut buf = [0u8; TRAILER_SIZE];
        buf[..8].copy_from_slice(&index_offset.to_le_bytes());
        buf[8..16].copy_from_slice(&index_size.to_le_bytes());
        buf[16..48].copy_from_slice(&index_sha256);
        buf[48..56].copy_from_slice(microfat_stub_core::format::TRAILER_MAGIC);
        buf
    }

    #[test]
    fn bootstrap_accepts_valid_trailer_and_verified_index() {
        let stub = b"stub-prefix-bytes";
        let index = b"\x00\xFAM2-test-index";
        let digest = FastSha256::digest(index);
        let trailer = build_trailer(stub.len() as u64, index.len() as u64, digest);
        let mut image = Vec::with_capacity(stub.len() + index.len() + trailer.len());
        image.extend_from_slice(stub);
        image.extend_from_slice(index);
        image.extend_from_slice(&trailer);

        let fd = make_memfd_with_bytes(&image);
        let boot = BootstrappedExecutable::from_open_fd(fd, DiagMode::Off, 0)
            .unwrap_or_else(|e| panic!("unexpected bootstrap error: {e}"));
        assert!(boot.mapped.is_some());
        assert_eq!(boot.file_size, image.len() as u64);
        assert_eq!(boot.trailer.index_offset, stub.len() as u64);
        assert_eq!(boot.trailer.index_size, index.len());
        assert_eq!(boot.trailer.expected_index_sha256, digest);

        let cow = boot
            .try_read_verified_index()
            .unwrap_or_else(|e| panic!("unexpected index verify error: {e}"));
        assert!(matches!(cow, ByteCow::Borrowed(_)));
        assert_eq!(cow.as_slice(), index);
    }

    #[test]
    fn bootstrap_reads_verified_index_via_pread_fallback() {
        let stub = b"stub-prefix-bytes";
        let index = b"\x00\xFAM3-test-index";
        let digest = FastSha256::digest(index);
        let trailer = build_trailer(stub.len() as u64, index.len() as u64, digest);
        let mut image = Vec::with_capacity(stub.len() + index.len() + trailer.len());
        image.extend_from_slice(stub);
        image.extend_from_slice(index);
        image.extend_from_slice(&trailer);

        let fd = make_memfd_with_bytes(&image);
        let mut boot = BootstrappedExecutable::from_open_fd(fd, DiagMode::Off, 0)
            .unwrap_or_else(|e| panic!("unexpected bootstrap error: {e}"));
        boot.mapped = None;

        let cow = boot
            .try_read_verified_index()
            .unwrap_or_else(|e| panic!("unexpected index verify error: {e}"));
        assert!(matches!(cow, ByteCow::Owned(_)));
        assert_eq!(cow.as_slice(), index);
    }

    #[test]
    fn bootstrap_rejects_non_regular_fd() {
        let mut fds = [-1 as libc::c_int; 2];
        // SAFETY: `fds` is a valid 2-element stack array for `libc::pipe`.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let read_fd = OwnedFd::from_raw(fds[0]);
        let _write_fd = OwnedFd::from_raw(fds[1]);
        let res = BootstrappedExecutable::from_open_fd(read_fd, DiagMode::Off, 0);
        assert_eq!(res.err(), Some("/proc/self/exe is not a regular file"));
    }

    #[test]
    fn bootstrap_rejects_bad_fd() {
        let res = BootstrappedExecutable::from_open_fd(OwnedFd::from_raw(-1), DiagMode::Off, 0);
        assert_eq!(res.err(), Some("cannot stat /proc/self/exe"));
    }

    #[test]
    fn bootstrap_rejects_too_small_file() {
        let fd = make_memfd_with_bytes(&[0u8; 16]);
        let res = BootstrappedExecutable::from_open_fd(fd, DiagMode::Off, 0);
        assert_eq!(res.err(), Some(format_err_msg(FormatError::TooSmall)));
    }

    #[test]
    fn bootstrap_rejects_invalid_trailer_magic() {
        let fd = make_memfd_with_bytes(&[0u8; 64]);
        let res = BootstrappedExecutable::from_open_fd(fd, DiagMode::Off, 0);
        assert_eq!(
            res.err(),
            Some(v3_format_err_msg(V3FormatError::InvalidMagic))
        );
    }

    #[test]
    fn bootstrap_rejects_index_checksum_mismatch() {
        let stub = b"stub";
        let index = b"\x00\xFAM2-bad-digest";
        let mut bad_digest = FastSha256::digest(index);
        bad_digest[0] ^= 0xff;
        let trailer = build_trailer(stub.len() as u64, index.len() as u64, bad_digest);
        let mut image = Vec::with_capacity(stub.len() + index.len() + trailer.len());
        image.extend_from_slice(stub);
        image.extend_from_slice(index);
        image.extend_from_slice(&trailer);

        let fd = make_memfd_with_bytes(&image);
        let boot = BootstrappedExecutable::from_open_fd(fd, DiagMode::Off, 0)
            .unwrap_or_else(|e| panic!("unexpected bootstrap error: {e}"));
        assert_eq!(
            boot.try_read_verified_index().err(),
            Some(format_err_msg(FormatError::IndexChecksumMismatch))
        );
    }

    #[test]
    fn try_read_range_fails_on_short_pread() {
        let fd = make_memfd_with_bytes(b"12345678");
        let res = try_read_range(fd.as_raw_fd(), None, 4, 16);
        assert!(matches!(res, Err(libc::EIO)));
    }

    #[test]
    fn auto_fallback_predicates_and_recheck_budget_contracts() {
        assert!(should_fallback_on_memfd_prepare_err(
            ExecMode::Auto,
            "estimated extraction memory exceeds live cgroup headroom"
        ));
        assert!(!should_fallback_on_memfd_prepare_err(
            ExecMode::Memfd,
            "estimated extraction memory exceeds live cgroup headroom"
        ));
        assert!(!should_fallback_on_memfd_prepare_err(
            ExecMode::Auto,
            "estimated extraction memory exceeds cgroup ceiling"
        ));

        assert!(should_fallback_on_non_mmap_extract_err(
            ExecMode::Auto,
            false,
            "failed writing decompressed zstd payload: no space left on device (ENOSPC)"
        ));
        assert!(should_fallback_on_non_mmap_extract_err(
            ExecMode::Auto,
            false,
            "failed writing reconstructed Format v3 extent: no space left on device (ENOSPC)"
        ));
        assert!(should_fallback_on_non_mmap_extract_err(
            ExecMode::Auto,
            false,
            "failed writing reconstructed Format v3 extent: read-only file system (EROFS)"
        ));
        assert!(!should_fallback_on_non_mmap_extract_err(
            ExecMode::Auto,
            true,
            "failed writing decompressed zstd payload: no space left on device (ENOSPC)"
        ));
        assert!(!should_fallback_on_non_mmap_extract_err(
            ExecMode::Memfd,
            false,
            "failed writing decompressed zstd payload: no space left on device (ENOSPC)"
        ));
        assert!(!should_fallback_on_non_mmap_extract_err(
            ExecMode::Memfd,
            false,
            "failed writing decompressed zstd payload: read-only file system (EROFS)"
        ));
        assert!(!should_fallback_on_non_mmap_extract_err(
            ExecMode::Auto,
            false,
            "decompressed payload SHA-256 checksum mismatch"
        ));

        const MB: u64 = 1024 * 1024;
        let v2_var = microfat_stub_core::format::SelectedVariant {
            level: b"v3",
            offset: 0,
            compressed_size: 4096,
            uncompressed_size: 40 * MB,
            sha256: [0; 32],
            compression: microfat_stub_core::format::Compression::Lz4,
            rank: 3,
        };
        let v2_selected = SelectedIndex::V2(ValidatedIndex {
            dict: None,
            variant_count: 1,
            selected: v2_var,
        });
        let limits = CgroupLimits {
            version: 2,
            memory_limit: Some((150 * MB) as i64),
            memory_high: None,
            effective_memory_limit: Some((150 * MB) as i64),
            live_memfd_ceiling: Some((135 * MB) as i64),
            quota_us: 200_000,
            period_us: 100_000,
        };
        let dummy_fd = make_memfd_with_bytes(&[0u8; 4096]);
        let dummy_map = MappedFile::try_map_fd(dummy_fd.as_raw_fd(), 4096).unwrap();

        // for_memfd=true, mmap=true fits 135 MiB; non-mmap 2x recheck fails; cache for_memfd=false fits.
        let (v2_budget, _) = try_prepare_extraction(
            &v2_selected,
            Some(limits),
            dummy_fd.as_raw_fd(),
            Some(&dummy_map),
            true,
        )
        .expect("1x memfd budget should pass");
        assert!(recheck_non_mmap_memfd_budget(
            &v2_selected,
            Some(limits),
            dummy_fd.as_raw_fd(),
            Some(&dummy_map)
        )
        .is_err());
        // When allow_mmap_dst=true but try_map_fd returns None, prepare_memfd_target_with MUST
        // enforce the 2x non-mmap ceiling and refuse before full_dst allocation.
        assert!(prepare_memfd_target_with(
            &v2_selected,
            Some(limits),
            dummy_fd.as_raw_fd(),
            Some(&dummy_map),
            dummy_fd.as_raw_fd(),
            true,
            v2_budget,
            |_, _| None,
        )
        .is_err());
        assert!(try_prepare_extraction(
            &v2_selected,
            Some(limits),
            dummy_fd.as_raw_fd(),
            Some(&dummy_map),
            false
        )
        .is_ok());

        // When allow_mmap_dst=true and try_map_fd succeeds, prepare_memfd_target_with establishes
        // MappedWritableFile cleanly and bypasses non-mmap 2x recheck.
        let small_var = microfat_stub_core::format::SelectedVariant {
            uncompressed_size: 4096,
            ..v2_var
        };
        let small_sel = SelectedIndex::V2(ValidatedIndex {
            dict: None,
            variant_count: 1,
            selected: small_var,
        });
        let (small_budget, _) = try_prepare_extraction(
            &small_sel,
            Some(limits),
            dummy_fd.as_raw_fd(),
            Some(&dummy_map),
            true,
        )
        .unwrap();
        let (small_fd, small_allow_mmap) = create_sealable_memfd(4096).unwrap();
        let (_, small_map) = prepare_memfd_target_with(
            &small_sel,
            Some(limits),
            dummy_fd.as_raw_fd(),
            Some(&dummy_map),
            small_fd.as_raw_fd(),
            small_allow_mmap,
            small_budget,
            MappedWritableFile::try_map_fd,
        )
        .unwrap();
        assert_eq!(small_map.is_some(), small_allow_mmap);
    }

    #[test]
    fn try_map_fd_none_rechecks_v3_unfilt_budget_and_enospc_triggers_auto_fallback() {
        use microfat_stub_core::format_v3::{
            verify_and_select_v3, V3BlockCodec, V3_EXTENT_FLAG_FILTERED, V3_MACHINE_X86_64,
            V3_VARIANT_FLAG_FILTERED,
        };

        const MB: usize = 1024 * 1024;
        const BLK_RAW: usize = 4 * MB;
        // 3 extents: blk 0 filtered twice (needs_unfilt_buf=true), blk 1 unfiltered -> 12 MiB payload.
        let orig = vec![0x90u8; BLK_RAW * 3];
        let blk0_sha = FastSha256::digest(&orig[..BLK_RAW]);
        let blk1_sha = FastSha256::digest(&orig[BLK_RAW..2 * BLK_RAW]);
        let mut idx = Vec::new();
        idx.extend_from_slice(b"\x00\xFAM3");
        idx.extend_from_slice(&3u16.to_le_bytes());
        idx.extend_from_slice(&3u16.to_le_bytes());
        idx.extend_from_slice(b"app");
        idx.push(5);
        idx.extend_from_slice(b"linux");
        idx.push(5);
        idx.extend_from_slice(b"amd64");
        idx.extend_from_slice(&1_700_000_000i64.to_le_bytes());
        idx.extend_from_slice(&V3_MACHINE_X86_64.to_le_bytes());
        idx.push(0); // no dict
        idx.extend_from_slice(&2u32.to_le_bytes());
        for (off, sha) in [(0u64, blk0_sha), (BLK_RAW as u64, blk1_sha)] {
            idx.extend_from_slice(&off.to_le_bytes());
            idx.extend_from_slice(&(BLK_RAW as u32).to_le_bytes());
            idx.extend_from_slice(&(BLK_RAW as u32).to_le_bytes());
            idx.push(V3BlockCodec::None as u8);
            idx.extend_from_slice(&sha);
        }
        idx.extend_from_slice(&1u32.to_le_bytes());
        idx.push(2);
        idx.extend_from_slice(b"v1");
        idx.push(V3_VARIANT_FLAG_FILTERED);
        idx.extend_from_slice(&((3 * BLK_RAW) as u64).to_le_bytes());
        idx.extend_from_slice(&FastSha256::digest(&orig));
        idx.extend_from_slice(&0u32.to_le_bytes());
        idx.extend_from_slice(&3u32.to_le_bytes());
        for (blk_i, off, filtered) in [
            (0u32, 0u64, Some(0x1000u32)),
            (1u32, BLK_RAW as u64, None),
            (0u32, (2 * BLK_RAW) as u64, Some(0x2000u32)),
        ] {
            idx.extend_from_slice(&blk_i.to_le_bytes());
            idx.extend_from_slice(&off.to_le_bytes());
            idx.extend_from_slice(&(BLK_RAW as u32).to_le_bytes());
            if let Some(base) = off_filter(filtered) {
                idx.push(V3_EXTENT_FLAG_FILTERED);
                idx.extend_from_slice(&base.to_le_bytes());
            } else {
                idx.push(0);
            }
        }

        fn off_filter(f: Option<u32>) -> Option<u32> {
            f
        }

        let idx_off = (BLK_RAW * 2) as u64;
        let file_len = idx_off + (idx.len() as u64) + 56;
        // SAFETY: static NUL-terminated string passed to `libc::memfd_create`.
        let raw_fd = unsafe {
            libc::memfd_create(c"microfat-launcher-v3-nommap".as_ptr(), libc::MFD_CLOEXEC)
        };
        assert!(raw_fd >= 0);
        let fd = OwnedFd::from_raw(raw_fd);
        // SAFETY: `fd` is an owned memfd; sizing creates sparse backing without 8 MiB allocation.
        assert_eq!(
            unsafe { libc::ftruncate(fd.as_raw_fd(), file_len as libc::off_t) },
            0
        );
        let tr = TrailerInfo {
            index_offset: idx_off,
            index_size: idx.len(),
            expected_index_sha256: FastSha256::digest(&idx),
        };
        let validated = SelectedIndex::V3(
            verify_and_select_v3(
                &tr,
                &idx,
                HostCaps::Amd64(1),
                &SelectionPolicy::default_none(),
            )
            .unwrap(),
        );
        let mapped = MappedFile::try_map_fd(fd.as_raw_fd(), file_len).unwrap();

        // At 82 MiB: mmap memfd fits 1 worker (80.03 MiB <= 82 MiB), but non-mmap unfilt_buf
        // requires 84.03 MiB > 82 MiB -> try_map_fd == None must refuse cleanly!
        let ceiling_82m = CgroupLimits {
            version: 2,
            memory_limit: Some((82 * MB) as i64),
            memory_high: None,
            effective_memory_limit: Some((82 * MB) as i64),
            live_memfd_ceiling: Some((82 * MB) as i64),
            quota_us: 400_000,
            period_us: 100_000,
        };
        let (budget_82m, _) = try_prepare_extraction(
            &validated,
            Some(ceiling_82m),
            fd.as_raw_fd(),
            Some(&mapped),
            true,
        )
        .unwrap();
        let err = prepare_memfd_target_with(
            &validated,
            Some(ceiling_82m),
            fd.as_raw_fd(),
            Some(&mapped),
            fd.as_raw_fd(),
            true,
            budget_82m,
            |_, _| None,
        )
        .err()
        .expect("try_map_fd == None must reject when unfilt_buf pushes over 82 MiB");
        assert_eq!(err, "estimated extraction memory exceeds cgroup ceiling");

        // At 86 MiB: mmap memfd admits 2 workers, whereas try_map_fd == None recomputes plan with
        // unfilt_buf_mem and clamps workers down to 1.
        let ceiling_86m = CgroupLimits {
            memory_limit: Some((86 * MB) as i64),
            effective_memory_limit: Some((86 * MB) as i64),
            live_memfd_ceiling: Some((86 * MB) as i64),
            ..ceiling_82m
        };
        let (budget_86m, _) = try_prepare_extraction(
            &validated,
            Some(ceiling_86m),
            fd.as_raw_fd(),
            Some(&mapped),
            true,
        )
        .unwrap();
        let (rechecked, dst_map) = prepare_memfd_target_with(
            &validated,
            Some(ceiling_86m),
            fd.as_raw_fd(),
            Some(&mapped),
            fd.as_raw_fd(),
            true,
            budget_86m,
            |_, _| None,
        )
        .unwrap();
        assert!(dst_map.is_none());
        match rechecked {
            PreparedBudget::V3(plan) => assert_eq!(plan.workers, 1),
            PreparedBudget::V2(_) => panic!("expected V3 plan"),
        }

        // Real write_all_fd ENOSPC via /dev/full after dst_map == None triggers Auto cache fallback.
        if let Ok(full_file) = std::fs::OpenOptions::new().write(true).open("/dev/full") {
            use std::os::unix::io::AsRawFd;
            let payload = b"enospc-fallback-probe";
            let src_fd = make_memfd_with_bytes(payload);
            let var = microfat_stub_core::format::SelectedVariant {
                level: b"v1",
                offset: 0,
                compressed_size: payload.len() as u64,
                uncompressed_size: payload.len() as u64,
                sha256: FastSha256::digest(payload),
                compression: microfat_stub_core::format::Compression::None,
                rank: 1,
            };
            let sel = SelectedIndex::V2(ValidatedIndex {
                dict: None,
                selected: var,
                variant_count: 1,
            });
            let budget = PreparedBudget::V2(microfat_stub_core::codec_bounds::MAX_ZSTD_WINDOW);
            let source = as_extraction_source(&sel, &budget, None);
            let msg = extract_source_to_fd_with_mapped_dst(
                src_fd.as_raw_fd(),
                None,
                source,
                full_file.as_raw_fd(),
                None,
            )
            .expect_err("/dev/full write must fail with ENOSPC");
            assert!(msg.contains("ENOSPC"), "unexpected error: {msg}");
            assert!(should_fallback_on_non_mmap_extract_err(
                ExecMode::Auto,
                false,
                msg
            ));
            assert!(!should_fallback_on_non_mmap_extract_err(
                ExecMode::Memfd,
                false,
                msg
            ));
        }
    }
}
