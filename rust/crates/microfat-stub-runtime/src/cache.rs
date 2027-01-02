//! Descriptor-bound cache directory and entry validation, atomic temp-file
//! materialization, and pinned-FD `ST_NOEXEC` mount checks (#517).

use alloc::vec;
use alloc::vec::Vec;

use microfat_stub_core::policy::{
    encode_hex_8, encode_hex_sha256, format_u64_decimal, is_hex_digest_64, is_noexec_mount_flags,
    is_prune_eligible_name, is_unsafe_cache_mode_bits, trim_ascii_bytes,
};
use microfat_stub_core::protocols::{cache_dir_safe, cache_hash_verified, CacheEntryCheck};

use crate::extract::{hash_fd_stream, DispatchVariant};
use crate::fsverity::{
    compute_fsverity_sha256, enable_fsverity, measure_fsverity, EnableVerityOutcome,
    MeasureVerityOutcome,
};
use crate::io::{
    bytes_to_cstr, clear_errno, fstat_fd, getenv_bytes, last_errno, random_bytes_8, write_all_fd,
    CacheError, MappedFile, OwnedFd,
};
use crate::v3_extract::{extract_source_to_fd_with_mmap, ExtractionSource};

#[derive(Debug)]
pub enum CacheOutcome {
    Hit(OwnedFd),
    Miss,
}

#[derive(Debug, Eq, PartialEq)]
pub enum CacheMaterializeError {
    CreateTemp { msg: &'static str, errno: i32 },
    Extract { msg: &'static str, errno: i32 },
}

impl CacheMaterializeError {
    #[inline]
    pub fn msg(&self) -> &'static str {
        match self {
            Self::CreateTemp { msg, .. } | Self::Extract { msg, .. } => msg,
        }
    }

    #[inline]
    pub fn errno(&self) -> i32 {
        match self {
            Self::CreateTemp { errno, .. } | Self::Extract { errno, .. } => *errno,
        }
    }

    #[inline]
    pub fn stage(&self) -> &'static str {
        match self {
            Self::CreateTemp { .. } => "cache_create_temp",
            Self::Extract { .. } => "cache_extract",
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum CacheVerifyStatus {
    Valid,
    Missing(&'static str),
    Corrupted {
        already_cached: bool,
        msg: &'static str,
    },
}

const UNSAFE_CACHE_MODE_BITS: libc::mode_t =
    libc::S_IWGRP | libc::S_IWOTH | libc::S_ISUID | libc::S_ISGID | libc::S_ISVTX;
#[allow(clippy::unnecessary_cast)]
const UNSAFE_CACHE_MODE_MASK_U32: u32 = UNSAFE_CACHE_MODE_BITS as u32;

#[allow(clippy::unnecessary_cast)]
#[inline]
fn dir_stat_protocol_ok(st: &libc::stat, euid: libc::uid_t, dir_not_noexec: bool) -> bool {
    cache_dir_safe(
        (st.st_mode & libc::S_IFMT) == libc::S_IFDIR,
        st.st_uid == euid,
        dir_not_noexec,
        !is_unsafe_cache_mode_bits(st.st_mode as u32, UNSAFE_CACHE_MODE_MASK_U32),
    )
}

#[inline]
pub fn is_noexec_mount(flags: u64) -> bool {
    #[allow(clippy::unnecessary_cast)]
    let noexec = libc::ST_NOEXEC as u64;
    is_noexec_mount_flags(flags, noexec)
}

pub fn fd_is_noexec_mount(fd: libc::c_int) -> bool {
    // SAFETY: `libc::statvfs` is plain-old-data initialized to zero and populated by `libc::fstatvfs`.
    let mut svfs: libc::statvfs = unsafe { core::mem::zeroed() };
    // SAFETY: `fd` is a valid open directory descriptor.
    if unsafe { libc::fstatvfs(fd, &mut svfs) } != 0 {
        return false;
    }
    #[allow(clippy::unnecessary_cast)]
    let flags = svfs.f_flag as u64;
    is_noexec_mount(flags)
}

pub fn validate_stat_metadata(
    st: &libc::stat,
    euid: libc::uid_t,
    must_be_dir: bool,
) -> Result<(), CacheError> {
    let kind = st.st_mode & libc::S_IFMT;
    let expected_kind = if must_be_dir {
        libc::S_IFDIR
    } else {
        libc::S_IFREG
    };
    if kind != expected_kind {
        return Err(CacheError::Unsafe(if must_be_dir {
            "cache directory path is not a directory"
        } else {
            "unsafe cache entry is not a regular file"
        }));
    }
    if st.st_uid != euid {
        return Err(CacheError::Unsafe(if must_be_dir {
            "cache directory owned by unexpected uid"
        } else {
            "cache entry owned by unexpected uid"
        }));
    }
    #[allow(clippy::unnecessary_cast)]
    if is_unsafe_cache_mode_bits(st.st_mode as u32, UNSAFE_CACHE_MODE_BITS as u32) {
        return Err(CacheError::Unsafe(if must_be_dir {
            "cache directory has unsafe write or special mode bits"
        } else {
            "cache entry has unsafe write or special mode bits"
        }));
    }
    Ok(())
}

#[inline]
fn retry_eintr<T, F: FnMut() -> Result<T, i32>>(mut op: F) -> Result<T, i32> {
    loop {
        match op() {
            Ok(v) => return Ok(v),
            Err(libc::EINTR) => continue,
            Err(err) => return Err(err),
        }
    }
}

fn check_dir_fd_not_root_with<F>(
    fd: libc::c_int,
    st: &libc::stat,
    mut fstatat_parent: F,
) -> Result<(), CacheError>
where
    F: FnMut(libc::c_int, &mut libc::stat) -> Result<(), i32>,
{
    // SAFETY: `libc::stat` is POD populated on success by `fstatat_parent`.
    let mut parent_st: libc::stat = unsafe { core::mem::zeroed() };
    if retry_eintr(|| fstatat_parent(fd, &mut parent_st)).is_err() {
        return Err(CacheError::Unsafe(
            "unable to stat parent of cache directory",
        ));
    }
    if st.st_dev == parent_st.st_dev && st.st_ino == parent_st.st_ino {
        return Err(CacheError::Unsafe(
            "cache directory cannot be filesystem root",
        ));
    }
    Ok(())
}

pub fn open_secure_cache_dir(
    dir_bytes: &[u8],
    euid: libc::uid_t,
    tighten: bool,
) -> Result<Option<OwnedFd>, CacheError> {
    if dir_bytes.is_empty() || dir_bytes == b"/" {
        return Err(CacheError::Unsafe(
            "cache directory cannot be filesystem root",
        ));
    }
    let c_dir = bytes_to_cstr(dir_bytes)?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let raw_fd = match retry_eintr(|| {
        // SAFETY: `c_dir` is a valid NUL-terminated C string.
        let fd = unsafe { libc::open(c_dir.as_ptr().cast(), flags) };
        if fd >= 0 {
            Ok(fd)
        } else {
            Err(last_errno())
        }
    }) {
        Ok(fd) => fd,
        Err(errno) => {
            return match errno {
                libc::ENOENT => Ok(None),
                libc::ELOOP => Err(CacheError::Unsafe("unsafe cache directory symlink")),
                libc::ENOTDIR => Err(CacheError::Unsafe(
                    "cache directory path is not a directory",
                )),
                _ => Err(CacheError::Os {
                    msg: "cannot open cache directory",
                    errno,
                }),
            };
        }
    };
    let fd = OwnedFd::from_raw(raw_fd);
    let st =
        fstat_fd(fd.as_raw_fd()).ok_or(CacheError::Unsafe("unable to fstat cache directory"))?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(CacheError::Unsafe(
            "cache directory path is not a directory",
        ));
    }
    check_dir_fd_not_root_with(fd.as_raw_fd(), &st, |dir_fd, parent_st| {
        // SAFETY: `dir_fd` is a validated open directory fd and `c".."` is NUL-terminated.
        if unsafe { libc::fstatat(dir_fd, c"..".as_ptr(), parent_st, 0) } == 0 {
            Ok(())
        } else {
            Err(last_errno())
        }
    })?;
    if st.st_uid != euid {
        return Err(CacheError::Unsafe(
            "cache directory owned by unexpected uid",
        ));
    }
    if fd_is_noexec_mount(fd.as_raw_fd()) {
        return Err(CacheError::Unsafe(
            "cache directory is on a noexec filesystem mount",
        ));
    }
    if !tighten {
        validate_stat_metadata(&st, euid, true)?;
        if !dir_stat_protocol_ok(&st, euid, true) {
            return Err(CacheError::Unsafe("unsafe cache directory protocol state"));
        }
        return Ok(Some(fd));
    }
    match validate_stat_metadata(&st, euid, true) {
        Ok(()) => {
            if !dir_stat_protocol_ok(&st, euid, true) {
                return Err(CacheError::Unsafe("unsafe cache directory protocol state"));
            }
            Ok(Some(fd))
        }
        Err(_) => {
            if retry_eintr(|| {
                // SAFETY: open descriptor to own-UID directory tightened to 0700.
                if unsafe { libc::fchmod(fd.as_raw_fd(), 0o700) } == 0 {
                    Ok(())
                } else {
                    Err(last_errno())
                }
            })
            .is_err()
            {
                return Err(CacheError::Unsafe("cannot tighten cache directory mode"));
            }
            let st2 = fstat_fd(fd.as_raw_fd())
                .ok_or(CacheError::Unsafe("unable to re-fstat cache directory"))?;
            validate_stat_metadata(&st2, euid, true)?;
            if !dir_stat_protocol_ok(&st2, euid, true) {
                return Err(CacheError::Unsafe("unsafe cache directory protocol state"));
            }
            Ok(Some(fd))
        }
    }
}

fn strip_inherited_special_bits_on_new_dir(c_path: &[u8], euid: libc::uid_t) {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let raw_fd = match retry_eintr(|| {
        // SAFETY: `c_path` is a valid NUL-terminated C string.
        let fd = unsafe { libc::open(c_path.as_ptr().cast(), flags) };
        if fd >= 0 {
            Ok(fd)
        } else {
            Err(last_errno())
        }
    }) {
        Ok(fd) => fd,
        Err(_) => return,
    };
    let fd = OwnedFd::from_raw(raw_fd);
    let Some(st) = fstat_fd(fd.as_raw_fd()) else {
        return;
    };
    if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
        && st.st_uid == euid
        && is_unsafe_cache_mode_bits(st.st_mode, UNSAFE_CACHE_MODE_BITS)
    {
        let _ = retry_eintr(|| {
            // SAFETY: open descriptor to newly created own-UID directory; strip inherited S_ISGID.
            if unsafe { libc::fchmod(fd.as_raw_fd(), 0o700) } == 0 {
                Ok(())
            } else {
                Err(last_errno())
            }
        });
    }
}

fn mkdir_p_0700(dir_bytes: &[u8], euid: libc::uid_t) -> i32 {
    if !dir_bytes.starts_with(b"/") || dir_bytes == b"/" || dir_bytes.contains(&0) {
        return libc::EINVAL;
    }
    let mut cur = Vec::with_capacity(dir_bytes.len() + 1);
    for comp in dir_bytes[1..].split(|&b| b == b'/') {
        if comp.is_empty() {
            continue;
        }
        cur.push(b'/');
        cur.extend_from_slice(comp);
        cur.push(0);
        // SAFETY: `cur` is NUL-terminated; fails cleanly with EEXIST if component exists.
        if unsafe { libc::mkdir(cur.as_ptr().cast(), 0o700) } == 0 {
            strip_inherited_special_bits_on_new_dir(&cur, euid);
        } else {
            let err = last_errno();
            if err != libc::EEXIST {
                return err;
            }
        }
        cur.pop();
    }
    0
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum CacheDigestCheck {
    Verified { verity_absent_upgradeable: bool },
    Corrupted(&'static str),
}

fn verify_cache_fd_digest_with<M, H>(
    expected_sha256: &[u8; 32],
    expected_fsverity_sha256: Option<&[u8; 32]>,
    mut measure_fn: M,
    mut hash_fn: H,
) -> CacheDigestCheck
where
    M: FnMut() -> MeasureVerityOutcome,
    H: FnMut() -> Result<[u8; 32], &'static str>,
{
    let (
        has_expected_verity,
        verity_measured_ok,
        verity_digest_matches,
        verity_unsupported_or_absent,
        verity_absent,
        fail_msg,
    ) = match expected_fsverity_sha256 {
        Some(expected_verity) => match measure_fn() {
            MeasureVerityOutcome::Digest(measured) => (
                true,
                true,
                measured == *expected_verity,
                false,
                false,
                "cached binary fs-verity digest mismatch",
            ),
            MeasureVerityOutcome::CorruptMetadata => (
                true,
                true,
                false,
                false,
                false,
                "cached binary fs-verity metadata invalid",
            ),
            MeasureVerityOutcome::Absent => (
                true,
                false,
                false,
                true,
                true,
                "cached binary SHA-256 checksum mismatch",
            ),
            MeasureVerityOutcome::Unsupported => (
                true,
                false,
                false,
                true,
                false,
                "cached binary SHA-256 checksum mismatch",
            ),
            MeasureVerityOutcome::Error(_) => (
                true,
                false,
                false,
                false,
                false,
                "cached binary fs-verity measurement failed",
            ),
        },
        None => (
            false,
            false,
            false,
            false,
            false,
            "cached binary SHA-256 checksum mismatch",
        ),
    };

    let linear_sha256_matches =
        if !has_expected_verity || (!verity_measured_ok && verity_unsupported_or_absent) {
            match hash_fn() {
                Ok(actual_sha) => actual_sha == *expected_sha256,
                Err(_) => return CacheDigestCheck::Corrupted("unable to hash cached binary"),
            }
        } else {
            false
        };

    if cache_hash_verified(
        has_expected_verity,
        verity_measured_ok,
        verity_digest_matches,
        verity_unsupported_or_absent,
        linear_sha256_matches,
    ) {
        CacheDigestCheck::Verified {
            verity_absent_upgradeable: verity_absent,
        }
    } else {
        CacheDigestCheck::Corrupted(fail_msg)
    }
}

fn verify_cache_fd_digest(
    fd: libc::c_int,
    expected_sha256: &[u8; 32],
    expected_fsverity_sha256: Option<&[u8; 32]>,
    expected_size: u64,
) -> CacheDigestCheck {
    verify_cache_fd_digest_with(
        expected_sha256,
        expected_fsverity_sha256,
        || measure_fsverity(fd),
        || hash_fd_stream(fd, expected_size),
    )
}

pub fn validate_cache_entry_at_fd_detailed(
    dir_fd: libc::c_int,
    expected_sha256: &[u8; 32],
    expected_fsverity_sha256: Option<&[u8; 32]>,
    expected_size: u64,
    euid: libc::uid_t,
) -> Result<Option<(OwnedFd, bool)>, CacheError> {
    let Ok(expected_size_i64) = i64::try_from(expected_size) else {
        return Ok(None);
    };
    let hex_name = encode_hex_sha256(expected_sha256);
    let mut name_buf = [0u8; 65];
    name_buf[..64].copy_from_slice(&hex_name);
    let name_ptr = name_buf.as_ptr().cast::<libc::c_char>();

    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let raw_fd = match retry_eintr(|| {
        // SAFETY: `dir_fd` is a validated open directory fd and `name_ptr` is NUL-terminated.
        let fd = unsafe { libc::openat(dir_fd, name_ptr, flags) };
        if fd >= 0 {
            Ok(fd)
        } else {
            Err(last_errno())
        }
    }) {
        Ok(fd) => fd,
        Err(errno) => {
            if errno == libc::ENOENT {
                return Ok(None);
            }
            if errno == libc::ELOOP {
                return Err(CacheError::Unsafe(
                    "refusal to execute symlink at cache entry",
                ));
            }
            // SAFETY: `libc::stat` is POD populated on success by `libc::fstatat`.
            let mut st_link: libc::stat = unsafe { core::mem::zeroed() };
            // SAFETY: `dir_fd` is valid and `name_ptr` is NUL-terminated.
            if unsafe { libc::fstatat(dir_fd, name_ptr, &mut st_link, libc::AT_SYMLINK_NOFOLLOW) }
                != 0
            {
                return Err(CacheError::Unsafe(
                    "cannot inspect cache entry after open failure",
                ));
            }
            validate_stat_metadata(&st_link, euid, false)?;
            return Ok(None);
        }
    };

    let entry_fd = OwnedFd::from_raw(raw_fd);
    let st =
        fstat_fd(entry_fd.as_raw_fd()).ok_or(CacheError::Unsafe("unable to fstat cache entry"))?;
    validate_stat_metadata(&st, euid, false)?;

    let owner_exec_set = (st.st_mode & libc::S_IXUSR) != 0;
    let size_matches = st.st_size == expected_size_i64;
    if !owner_exec_set || !size_matches {
        return Ok(None);
    }
    let (sha256_matches, verity_absent_upgradeable) = match verify_cache_fd_digest(
        entry_fd.as_raw_fd(),
        expected_sha256,
        expected_fsverity_sha256,
        expected_size,
    ) {
        CacheDigestCheck::Verified {
            verity_absent_upgradeable,
        } => (true, verity_absent_upgradeable),
        CacheDigestCheck::Corrupted(_) => (false, false),
    };
    #[allow(clippy::unnecessary_cast)]
    let check = CacheEntryCheck {
        opened_nofollow: true,
        opened_nonblock: true,
        dir_not_noexec: true,
        is_regular: (st.st_mode & libc::S_IFMT) == libc::S_IFREG,
        uid_matches: st.st_uid == euid,
        unsafe_mode_bits_clear: !is_unsafe_cache_mode_bits(
            st.st_mode as u32,
            UNSAFE_CACHE_MODE_MASK_U32,
        ),
        owner_exec_set,
        size_matches,
        sha256_matches,
    };
    if !check.exec_allowed() {
        return Ok(None);
    }
    Ok(Some((entry_fd, verity_absent_upgradeable)))
}

pub fn validate_cache_entry_at_fd(
    dir_fd: libc::c_int,
    expected_sha256: &[u8; 32],
    expected_fsverity_sha256: Option<&[u8; 32]>,
    expected_size: u64,
    euid: libc::uid_t,
) -> Result<Option<OwnedFd>, CacheError> {
    validate_cache_entry_at_fd_detailed(
        dir_fd,
        expected_sha256,
        expected_fsverity_sha256,
        expected_size,
        euid,
    )
    .map(|opt| opt.map(|(fd, _)| fd))
}

fn validate_cache_replacement_at(
    dir_fd: libc::c_int,
    name_cstr: &[u8],
    euid: libc::uid_t,
) -> Result<(), CacheError> {
    // SAFETY: `libc::stat` is POD populated by `libc::fstatat`.
    let mut st: libc::stat = unsafe { core::mem::zeroed() };
    // SAFETY: `dir_fd` is valid open dir and `name_cstr` is NUL-terminated.
    if unsafe {
        libc::fstatat(
            dir_fd,
            name_cstr.as_ptr().cast(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        if last_errno() == libc::ENOENT {
            return Ok(());
        }
        return Err(CacheError::Unsafe(
            "cannot inspect cache replacement target",
        ));
    }
    validate_stat_metadata(&st, euid, false)
}

fn append_sub_dir(base: &[u8], suffix: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(base.len() + 1 + suffix.len());
    out.extend_from_slice(base);
    if !base.ends_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(suffix);
    out
}

fn normalize_abs_path(raw: &[u8]) -> Vec<u8> {
    let mut parts: Vec<&[u8]> = Vec::new();
    for comp in raw.split(|&b| b == b'/') {
        if comp.is_empty() || comp == b"." {
            continue;
        }
        if comp == b".." {
            parts.pop();
            continue;
        }
        parts.push(comp);
    }
    if parts.is_empty() {
        return alloc::vec![b'/'];
    }
    let total_len: usize = parts.iter().map(|p| 1 + p.len()).sum();
    let mut out = Vec::with_capacity(total_len);
    for p in parts {
        out.push(b'/');
        out.extend_from_slice(p);
    }
    out
}

fn resolve_relative_to_cwd(rel: &[u8]) -> Result<Vec<u8>, CacheError> {
    if rel.contains(&0) {
        return Err(CacheError::Unsafe("cache directory path contains NUL byte"));
    }
    let mut cap = 4096usize;
    loop {
        let mut buf = alloc::vec![0u8; cap];
        // SAFETY: `buf` is a writable allocation of length `cap`.
        let ptr = unsafe { libc::getcwd(buf.as_mut_ptr().cast::<libc::c_char>(), buf.len()) };
        if !ptr.is_null() {
            let cwd_len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            let joined = append_sub_dir(&buf[..cwd_len], rel);
            return Ok(normalize_abs_path(&joined));
        }
        let err = last_errno();
        if err == libc::ERANGE && cap < 65_536 {
            cap *= 2;
            continue;
        }
        return Err(CacheError::Os {
            msg: "cannot resolve working directory for relative cache path",
            errno: err,
        });
    }
}

fn cache_dir_candidates_from_with<F>(
    euid: libc::uid_t,
    explicit_raw: Option<&[u8]>,
    xdg_raw: Option<&[u8]>,
    home_raw: Option<&[u8]>,
    tmpdir_raw: Option<&[u8]>,
    mut resolve_rel: F,
) -> Result<(Vec<Vec<u8>>, bool), CacheError>
where
    F: FnMut(&[u8]) -> Result<Vec<u8>, CacheError>,
{
    if let Some(explicit) = explicit_raw {
        let trimmed = trim_ascii_bytes(explicit);
        if !trimmed.is_empty() {
            if trimmed.starts_with(b"/") {
                return Ok((vec![normalize_abs_path(trimmed)], true));
            }
            let abs = resolve_rel(trimmed)?;
            return Ok((vec![abs], true));
        }
    }

    let mut candidates = Vec::with_capacity(2);
    if let Some(xdg) = xdg_raw.map(trim_ascii_bytes).filter(|s| !s.is_empty()) {
        if xdg.starts_with(b"/") {
            candidates.push(normalize_abs_path(&append_sub_dir(xdg, b"microfat")));
        } else {
            let abs = resolve_rel(xdg)?;
            candidates.push(normalize_abs_path(&append_sub_dir(&abs, b"microfat")));
        }
    } else if let Some(home) = home_raw
        .map(trim_ascii_bytes)
        .filter(|s| s.starts_with(b"/"))
    {
        let dot_cache = append_sub_dir(home, b".cache");
        candidates.push(normalize_abs_path(&append_sub_dir(&dot_cache, b"microfat")));
    }

    let tmp_root = tmpdir_raw
        .map(trim_ascii_bytes)
        .filter(|s| s.starts_with(b"/"))
        .unwrap_or(b"/tmp");
    let mut uid_buf = [0u8; 24];
    let uid_dec = format_u64_decimal(euid as u64, &mut uid_buf);
    let mut leaf = Vec::with_capacity(10 + uid_dec.len());
    leaf.extend_from_slice(b".microfat-");
    leaf.extend_from_slice(uid_dec);
    candidates.push(normalize_abs_path(&append_sub_dir(tmp_root, &leaf)));
    Ok((candidates, false))
}

fn cache_dir_candidates_from(
    euid: libc::uid_t,
    explicit_raw: Option<&[u8]>,
    xdg_raw: Option<&[u8]>,
    home_raw: Option<&[u8]>,
    tmpdir_raw: Option<&[u8]>,
) -> Result<(Vec<Vec<u8>>, bool), CacheError> {
    cache_dir_candidates_from_with(
        euid,
        explicit_raw,
        xdg_raw,
        home_raw,
        tmpdir_raw,
        resolve_relative_to_cwd,
    )
}

fn cache_dir_candidates(euid: libc::uid_t) -> Result<(Vec<Vec<u8>>, bool), CacheError> {
    cache_dir_candidates_from(
        euid,
        getenv_bytes(b"MICROFAT_CACHE_DIR\0"),
        getenv_bytes(b"XDG_CACHE_HOME\0"),
        getenv_bytes(b"HOME\0"),
        getenv_bytes(b"TMPDIR\0"),
    )
}

pub fn try_warm_cache(
    expected_sha256: &[u8; 32],
    expected_fsverity_sha256: Option<&[u8; 32]>,
    expected_size: u64,
) -> Result<CacheOutcome, CacheError> {
    // SAFETY: `libc::geteuid` takes no pointers and cannot fail.
    let euid = unsafe { libc::geteuid() };
    let (candidates, explicit) = match cache_dir_candidates(euid) {
        Ok(c) => c,
        Err(_) => return Ok(CacheOutcome::Miss),
    };
    for dir in &candidates {
        let dir_fd = match open_secure_cache_dir(dir, euid, false) {
            Ok(Some(fd)) => fd,
            Ok(None) | Err(_) => {
                if explicit {
                    return Ok(CacheOutcome::Miss);
                }
                continue;
            }
        };
        if let Some(entry_fd) = validate_cache_entry_at_fd(
            dir_fd.as_raw_fd(),
            expected_sha256,
            expected_fsverity_sha256,
            expected_size,
            euid,
        )? {
            return Ok(CacheOutcome::Hit(entry_fd));
        }
        if explicit {
            return Ok(CacheOutcome::Miss);
        }
    }
    Ok(CacheOutcome::Miss)
}

pub fn inspect_cache_entry_at_fd(
    dir_fd: libc::c_int,
    expected_sha256: &[u8; 32],
    expected_fsverity_sha256: Option<&[u8; 32]>,
    expected_size: u64,
    euid: libc::uid_t,
) -> CacheVerifyStatus {
    let Ok(expected_size_i64) = i64::try_from(expected_size) else {
        return CacheVerifyStatus::Corrupted {
            already_cached: false,
            msg: "expected payload size overflows i64",
        };
    };
    let hex_name = encode_hex_sha256(expected_sha256);
    let mut name_buf = [0u8; 65];
    name_buf[..64].copy_from_slice(&hex_name);
    let name_ptr = name_buf.as_ptr().cast::<libc::c_char>();

    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let raw_fd = match retry_eintr(|| {
        // SAFETY: `dir_fd` is a validated open directory fd and `name_ptr` is NUL-terminated.
        let fd = unsafe { libc::openat(dir_fd, name_ptr, flags) };
        if fd >= 0 {
            Ok(fd)
        } else {
            Err(last_errno())
        }
    }) {
        Ok(fd) => fd,
        Err(errno) => {
            return if errno == libc::ENOENT {
                CacheVerifyStatus::Missing("cached binary not found")
            } else {
                CacheVerifyStatus::Corrupted {
                    already_cached: false,
                    msg: "refusal to verify unsafe or symlink cache entry",
                }
            };
        }
    };
    let entry_fd = OwnedFd::from_raw(raw_fd);
    let Some(st) = fstat_fd(entry_fd.as_raw_fd()) else {
        return CacheVerifyStatus::Corrupted {
            already_cached: false,
            msg: "unable to fstat cache entry",
        };
    };
    if let Err(e) = validate_stat_metadata(&st, euid, false) {
        return CacheVerifyStatus::Corrupted {
            already_cached: true,
            msg: e.msg(),
        };
    }
    if (st.st_mode & libc::S_IXUSR) == 0 {
        return CacheVerifyStatus::Corrupted {
            already_cached: true,
            msg: "cached binary is missing owner execute permission",
        };
    }
    if st.st_size != expected_size_i64 {
        return CacheVerifyStatus::Corrupted {
            already_cached: true,
            msg: "cached binary size mismatch",
        };
    }
    match verify_cache_fd_digest(
        entry_fd.as_raw_fd(),
        expected_sha256,
        expected_fsverity_sha256,
        expected_size,
    ) {
        CacheDigestCheck::Verified { .. } => CacheVerifyStatus::Valid,
        CacheDigestCheck::Corrupted(msg) => CacheVerifyStatus::Corrupted {
            already_cached: true,
            msg,
        },
    }
}

pub fn resolve_existing_cache_dir_for_verify(
    euid: libc::uid_t,
) -> Result<(OwnedFd, Vec<u8>), CacheError> {
    let (candidates, explicit) = cache_dir_candidates(euid)?;
    resolve_existing_cache_dir_from_candidates(candidates, explicit, euid)
}

fn resolve_existing_cache_dir_from_candidates(
    candidates: Vec<Vec<u8>>,
    explicit: bool,
    euid: libc::uid_t,
) -> Result<(OwnedFd, Vec<u8>), CacheError> {
    if explicit {
        let dir = candidates.into_iter().next().unwrap_or_default();
        return match open_secure_cache_dir(&dir, euid, false)? {
            Some(fd) => Ok((fd, dir)),
            None => Err(CacheError::Unsafe("cache directory does not exist")),
        };
    }
    let mut last_err = CacheError::Unsafe("unable to resolve existing cache directory");
    for dir in candidates {
        match open_secure_cache_dir(&dir, euid, false) {
            Ok(Some(fd)) => return Ok((fd, dir)),
            Ok(None) => {}
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

pub fn resolve_or_create_cache_dir_with_path(
    euid: libc::uid_t,
) -> Result<(OwnedFd, Vec<u8>), CacheError> {
    resolve_or_create_cache_dir_with_path_checked(euid, false)
}

pub fn resolve_or_create_cache_dir_with_path_checked(
    euid: libc::uid_t,
    require_utf8: bool,
) -> Result<(OwnedFd, Vec<u8>), CacheError> {
    let (candidates, explicit) = cache_dir_candidates(euid)?;
    if explicit {
        let dir = candidates.into_iter().next().unwrap_or_default();
        if dir.is_empty() || dir == b"/" {
            return Err(CacheError::Unsafe(
                "cache directory cannot be filesystem root",
            ));
        }
        if require_utf8 && core::str::from_utf8(&dir).is_err() {
            return Err(CacheError::Unsafe(
                "cannot encode non-UTF-8 path in prewarm JSON output: /cache_dir",
            ));
        }
        let mkdir_err = mkdir_p_0700(&dir, euid);
        return match open_secure_cache_dir(&dir, euid, false)? {
            Some(fd) => Ok((fd, dir)),
            None if mkdir_err != 0 => Err(CacheError::Os {
                msg: "cannot open or create MICROFAT_CACHE_DIR",
                errno: mkdir_err,
            }),
            None => Err(CacheError::Unsafe(
                "cannot open or create MICROFAT_CACHE_DIR",
            )),
        };
    }
    let mut last_err = CacheError::Unsafe("unable to resolve secure cache directory");
    for dir in candidates {
        if dir.is_empty() || dir == b"/" {
            last_err = CacheError::Unsafe("cache directory cannot be filesystem root");
            continue;
        }
        if require_utf8 && core::str::from_utf8(&dir).is_err() {
            return Err(CacheError::Unsafe(
                "cannot encode non-UTF-8 path in prewarm JSON output: /cache_dir",
            ));
        }
        let mkdir_err = mkdir_p_0700(&dir, euid);
        match open_secure_cache_dir(&dir, euid, true) {
            Ok(Some(fd)) => return Ok((fd, dir)),
            Ok(None) if mkdir_err != 0 => {
                last_err = CacheError::Os {
                    msg: "cannot create cache directory",
                    errno: mkdir_err,
                };
            }
            Ok(None) => {}
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

pub fn ensure_secure_cache_dir(euid: libc::uid_t) -> Result<OwnedFd, CacheError> {
    resolve_or_create_cache_dir_with_path(euid).map(|(fd, _)| fd)
}

struct TempUnlinkGuard<'a> {
    dir_fd: libc::c_int,
    tmp_cstr: &'a [u8],
    armed: bool,
}

impl Drop for TempUnlinkGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            // SAFETY: best-effort cleanup of unpublished temp file inside pinned `dir_fd`.
            unsafe {
                let _ = libc::unlinkat(self.dir_fd, self.tmp_cstr.as_ptr().cast(), 0);
            }
        }
    }
}

pub(crate) fn preallocate_temp_cache_with<F, T>(
    size_off: libc::off_t,
    mut do_fallocate: F,
    mut do_ftruncate: T,
) -> Result<bool, i32>
where
    F: FnMut(libc::off_t) -> Result<(), i32>,
    T: FnMut(libc::off_t) -> Result<(), i32>,
{
    if size_off <= 0 {
        return Ok(false);
    }
    loop {
        match do_fallocate(size_off) {
            Ok(()) => return Ok(true),
            Err(libc::EINTR) => continue,
            Err(libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL) => break,
            Err(err) => return Err(err),
        }
    }
    retry_eintr(|| do_ftruncate(size_off))?;
    Ok(false)
}

fn preallocate_temp_cache_fd(fd: libc::c_int, size_off: libc::off_t) -> Result<bool, i32> {
    preallocate_temp_cache_with(
        size_off,
        |sz| {
            // SAFETY: `fd` is an open writable temp file descriptor.
            if unsafe { libc::fallocate(fd, 0, 0, sz) } == 0 {
                Ok(())
            } else {
                Err(last_errno())
            }
        },
        |sz| {
            // SAFETY: fallback for filesystems without `fallocate`; disables writable `MAP_SHARED` to avoid `SIGBUS`.
            if unsafe { libc::ftruncate(fd, sz) } == 0 {
                Ok(())
            } else {
                Err(last_errno())
            }
        },
    )
}

fn reopen_staged_ro_for_verity(
    dir_fd: libc::c_int,
    tmp_name: &[u8],
    tmp_fd: OwnedFd,
    euid: libc::uid_t,
    staged_stat: libc::stat,
) -> Result<OwnedFd, CacheMaterializeError> {
    let ro_flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let ro_raw = retry_eintr(|| {
        // SAFETY: `dir_fd` is a validated open directory fd and `tmp_name` is NUL-terminated.
        let fd = unsafe { libc::openat(dir_fd, tmp_name.as_ptr().cast(), ro_flags) };
        if fd >= 0 {
            Ok(fd)
        } else {
            Err(last_errno())
        }
    })
    .map_err(|errno| CacheMaterializeError::Extract {
        msg: "cannot reopen temp cache file read-only for fs-verity",
        errno,
    })?;
    let ro_fd = OwnedFd::from_raw(ro_raw);
    let Some(ro_st) = fstat_fd(ro_fd.as_raw_fd()) else {
        return Err(CacheMaterializeError::Extract {
            msg: "cannot fstat read-only temp cache file for fs-verity",
            errno: 0,
        });
    };
    validate_stat_metadata(&ro_st, euid, false).map_err(|e| CacheMaterializeError::Extract {
        msg: e.msg(),
        errno: e.errno(),
    })?;
    #[allow(clippy::unnecessary_cast)]
    let same_staged = (ro_st.st_dev as u64) == (staged_stat.st_dev as u64)
        && (ro_st.st_ino as u64) == (staged_stat.st_ino as u64);
    if !same_staged {
        return Err(CacheMaterializeError::Extract {
            msg: "staged temp cache file inode changed before fs-verity",
            errno: 0,
        });
    }
    // Drop writable descriptor so kernel `i_writecount == 0` before `FS_IOC_ENABLE_VERITY`.
    drop(tmp_fd);
    Ok(ro_fd)
}

/// Probes whether `FS_IOC_ENABLE_VERITY` can enable `fs-verity` on new regular files inside
/// `dir_fd`, returning `false` cleanly on unsupported mounts (`ENOTTY`, `EOPNOTSUPP`,
/// `EINVAL`, `EPERM`, `EROFS`, `EACCES`, `ENOSYS`) and always removing the probe file.
pub fn supports_fsverity_enable_at_dir_fd(dir_fd: libc::c_int, euid: libc::uid_t) -> bool {
    let mut tmp_name = [0u8; 33];
    let mut created_fd: Option<OwnedFd> = None;
    for _ in 0..64 {
        let rnd = encode_hex_8(&random_bytes_8());
        tmp_name[..12].copy_from_slice(b".exec-probe-");
        tmp_name[12..28].copy_from_slice(&rnd);
        tmp_name[28..32].copy_from_slice(b".tmp");
        tmp_name[32] = 0;

        let flags = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC;
        match retry_eintr(|| {
            // SAFETY: `dir_fd` is a valid open directory fd and `tmp_name` is NUL-terminated.
            let fd = unsafe { libc::openat(dir_fd, tmp_name.as_ptr().cast(), flags, 0o600) };
            if fd >= 0 {
                Ok(fd)
            } else {
                Err(last_errno())
            }
        }) {
            Ok(fd) => {
                created_fd = Some(OwnedFd::from_raw(fd));
                break;
            }
            Err(libc::EEXIST) => {}
            Err(_) => return false,
        }
    }
    let Some(tmp_fd) = created_fd else {
        return false;
    };
    let _guard = TempUnlinkGuard {
        dir_fd,
        tmp_cstr: &tmp_name,
        armed: true,
    };
    if write_all_fd(tmp_fd.as_raw_fd(), &[0u8]).is_err() {
        return false;
    }
    let Some(staged_stat) = fstat_fd(tmp_fd.as_raw_fd()) else {
        return false;
    };
    let Ok(ro_fd) = reopen_staged_ro_for_verity(dir_fd, &tmp_name, tmp_fd, euid, staged_stat)
    else {
        return false;
    };
    let expected = compute_fsverity_sha256(&[0u8]);
    matches!(
        enable_fsverity(ro_fd.as_raw_fd(), &expected),
        EnableVerityOutcome::Enabled
    )
}

#[allow(clippy::too_many_arguments)]
fn stage_and_rename_in_dir_fd(
    dir_fd: libc::c_int,
    euid: libc::uid_t,
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    variant: &DispatchVariant<'_>,
    source: ExtractionSource<'_>,
    verify_verity_fallback: bool,
    name_buf: &mut [u8; 65],
) -> Result<Option<libc::stat>, CacheMaterializeError> {
    let hex_name = encode_hex_sha256(&variant.sha256);
    name_buf[..64].copy_from_slice(&hex_name);
    name_buf[64] = 0;

    validate_cache_replacement_at(dir_fd, name_buf, euid).map_err(|e| {
        CacheMaterializeError::CreateTemp {
            msg: e.msg(),
            errno: e.errno(),
        }
    })?;

    let mut tmp_name = [0u8; 27];
    let mut created_fd: Option<OwnedFd> = None;
    for _ in 0..64 {
        let rnd = encode_hex_8(&random_bytes_8());
        tmp_name[..6].copy_from_slice(b".exec-");
        tmp_name[6..22].copy_from_slice(&rnd);
        tmp_name[22..26].copy_from_slice(b".tmp");
        tmp_name[26] = 0;

        let flags = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC;
        match retry_eintr(|| {
            // SAFETY: `dir_fd` is valid and `tmp_name` is NUL-terminated.
            let fd = unsafe { libc::openat(dir_fd, tmp_name.as_ptr().cast(), flags, 0o700) };
            if fd >= 0 {
                Ok(fd)
            } else {
                Err(last_errno())
            }
        }) {
            Ok(fd) => {
                created_fd = Some(OwnedFd::from_raw(fd));
                break;
            }
            Err(libc::EEXIST) => {}
            Err(err) => {
                return Err(if err == libc::ENOSPC {
                    CacheMaterializeError::Extract {
                        msg: "cannot create temp cache file",
                        errno: err,
                    }
                } else {
                    CacheMaterializeError::CreateTemp {
                        msg: "cannot create temp cache file",
                        errno: err,
                    }
                });
            }
        }
    }
    let tmp_fd = created_fd.ok_or(CacheMaterializeError::CreateTemp {
        msg: "exhausted temp cache file name attempts",
        errno: 0,
    })?;
    let mut guard = TempUnlinkGuard {
        dir_fd,
        tmp_cstr: &tmp_name,
        armed: true,
    };

    let Ok(size_off) = libc::off_t::try_from(variant.uncompressed_size) else {
        return Err(CacheMaterializeError::Extract {
            msg: "uncompressed size overflows off_t",
            errno: 0,
        });
    };
    let allow_mmap_dst =
        preallocate_temp_cache_fd(tmp_fd.as_raw_fd(), size_off).map_err(|err| {
            CacheMaterializeError::Extract {
                msg: "allocating temp cache file failed",
                errno: err,
            }
        })?;

    extract_source_to_fd_with_mmap(src_fd, mapped, source, tmp_fd.as_raw_fd(), allow_mmap_dst)
        .map_err(|msg| CacheMaterializeError::Extract { msg, errno: 0 })?;

    if let Err(err) = retry_eintr(|| {
        // SAFETY: `tmp_fd` is open and owned exclusively before rename.
        if unsafe { libc::fchmod(tmp_fd.as_raw_fd(), 0o700) } == 0 {
            Ok(())
        } else {
            Err(last_errno())
        }
    }) {
        return Err(if err == libc::ENOSPC {
            CacheMaterializeError::Extract {
                msg: "fchmod temp cache file failed",
                errno: err,
            }
        } else {
            CacheMaterializeError::CreateTemp {
                msg: "fchmod temp cache file failed",
                errno: err,
            }
        });
    }
    if let Err(err) = retry_eintr(|| {
        // SAFETY: `tmp_fd` is open.
        if unsafe { libc::fsync(tmp_fd.as_raw_fd()) } == 0 {
            Ok(())
        } else {
            Err(last_errno())
        }
    }) {
        return Err(if err == libc::ENOSPC {
            CacheMaterializeError::Extract {
                msg: "fsync temp cache file failed",
                errno: err,
            }
        } else {
            CacheMaterializeError::CreateTemp {
                msg: "fsync temp cache file failed",
                errno: err,
            }
        });
    }
    let staged_st = fstat_fd(tmp_fd.as_raw_fd());
    if let Some(expected_verity) = variant.fsverity_sha256 {
        let Some(staged_stat) = staged_st else {
            return Err(CacheMaterializeError::Extract {
                msg: "cannot fstat staged temp cache file for fs-verity",
                errno: 0,
            });
        };
        let ro_fd = reopen_staged_ro_for_verity(dir_fd, &tmp_name, tmp_fd, euid, staged_stat)?;
        match enable_fsverity(ro_fd.as_raw_fd(), &expected_verity) {
            EnableVerityOutcome::Enabled => {}
            EnableVerityOutcome::FallbackUnsupported => {
                if verify_verity_fallback {
                    crate::v3_extract::verify_fd_fsverity(
                        ro_fd.as_raw_fd(),
                        variant.uncompressed_size,
                        &expected_verity,
                    )
                    .map_err(|msg| CacheMaterializeError::Extract { msg, errno: 0 })?;
                }
            }
            EnableVerityOutcome::Failed { msg, errno } => {
                return Err(CacheMaterializeError::Extract { msg, errno });
            }
        }
        drop(ro_fd);
    } else {
        drop(tmp_fd);
    }

    if let Err(err) = retry_eintr(|| {
        // SAFETY: atomic POSIX publication within the same verified `dir_fd`.
        if unsafe {
            libc::renameat(
                dir_fd,
                tmp_name.as_ptr().cast(),
                dir_fd,
                name_buf.as_ptr().cast(),
            )
        } == 0
        {
            Ok(())
        } else {
            Err(last_errno())
        }
    }) {
        return Err(if err == libc::ENOSPC {
            CacheMaterializeError::Extract {
                msg: "renameat temp cache file failed",
                errno: err,
            }
        } else {
            CacheMaterializeError::CreateTemp {
                msg: "renameat temp cache file failed",
                errno: err,
            }
        });
    }
    guard.armed = false;
    Ok(staged_st)
}

pub fn materialize_and_open_in_dir_fd(
    dir_fd: libc::c_int,
    euid: libc::uid_t,
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    variant: &DispatchVariant<'_>,
    source: ExtractionSource<'_>,
) -> Result<OwnedFd, CacheMaterializeError> {
    let mut name_buf = [0u8; 65];
    let _staged_st = stage_and_rename_in_dir_fd(
        dir_fd,
        euid,
        src_fd,
        mapped,
        variant,
        source,
        false,
        &mut name_buf,
    )?;

    match validate_cache_entry_at_fd(
        dir_fd,
        &variant.sha256,
        variant.fsverity_sha256.as_ref(),
        variant.uncompressed_size,
        euid,
    ) {
        Ok(Some(fd)) => Ok(fd),
        Ok(None) => {
            // SAFETY: remove freshly published regular target whose post-publish verification failed.
            unsafe {
                let _ = libc::unlinkat(dir_fd, name_buf.as_ptr().cast(), 0);
            }
            Err(CacheMaterializeError::Extract {
                msg: "post-publish cache verification failed",
                errno: 0,
            })
        }
        Err(e) => Err(CacheMaterializeError::CreateTemp {
            msg: e.msg(),
            errno: e.errno(),
        }),
    }
}

pub fn materialize_nonexec_in_dir_fd(
    dir_fd: libc::c_int,
    euid: libc::uid_t,
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    variant: &DispatchVariant<'_>,
    source: ExtractionSource<'_>,
) -> Result<(), CacheMaterializeError> {
    let mut name_buf = [0u8; 65];
    let staged_st = stage_and_rename_in_dir_fd(
        dir_fd,
        euid,
        src_fd,
        mapped,
        variant,
        source,
        true,
        &mut name_buf,
    )?;

    verify_nonexec_published_entry(
        dir_fd,
        &name_buf,
        &variant.sha256,
        variant.fsverity_sha256.as_ref(),
        variant.uncompressed_size,
        euid,
        staged_st,
    )
}

fn verify_nonexec_published_entry(
    dir_fd: libc::c_int,
    name_buf: &[u8; 65],
    expected_sha256: &[u8; 32],
    expected_fsverity_sha256: Option<&[u8; 32]>,
    expected_size: u64,
    euid: libc::uid_t,
    staged_st: Option<libc::stat>,
) -> Result<(), CacheMaterializeError> {
    let Ok(expected_size_i64) = i64::try_from(expected_size) else {
        return Err(CacheMaterializeError::Extract {
            msg: "post-publish cache verification failed",
            errno: 0,
        });
    };
    let name_ptr = name_buf.as_ptr().cast::<libc::c_char>();
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let raw_fd = match retry_eintr(|| {
        // SAFETY: `dir_fd` is a validated open directory fd and `name_ptr` is NUL-terminated.
        let fd = unsafe { libc::openat(dir_fd, name_ptr, flags) };
        if fd >= 0 {
            Ok(fd)
        } else {
            Err(last_errno())
        }
    }) {
        Ok(fd) => fd,
        Err(errno) => {
            if errno == libc::ELOOP {
                return Err(CacheMaterializeError::CreateTemp {
                    msg: "refusal to verify symlink at cache entry",
                    errno,
                });
            }
            // SAFETY: `libc::stat` is POD populated on success by `libc::fstatat`.
            let mut st_link: libc::stat = unsafe { core::mem::zeroed() };
            // SAFETY: `dir_fd` is valid and `name_ptr` is NUL-terminated.
            if unsafe { libc::fstatat(dir_fd, name_ptr, &mut st_link, libc::AT_SYMLINK_NOFOLLOW) }
                != 0
            {
                return Err(CacheMaterializeError::CreateTemp {
                    msg: "cannot inspect cache entry after open failure",
                    errno,
                });
            }
            validate_stat_metadata(&st_link, euid, false).map_err(|e| {
                CacheMaterializeError::CreateTemp {
                    msg: e.msg(),
                    errno: e.errno(),
                }
            })?;
            return Err(CacheMaterializeError::CreateTemp {
                msg: "cannot open published cache entry",
                errno,
            });
        }
    };

    let entry_fd = OwnedFd::from_raw(raw_fd);
    let st = fstat_fd(entry_fd.as_raw_fd()).ok_or(CacheMaterializeError::CreateTemp {
        msg: "unable to fstat cache entry",
        errno: 0,
    })?;
    validate_stat_metadata(&st, euid, false).map_err(|e| CacheMaterializeError::CreateTemp {
        msg: e.msg(),
        errno: e.errno(),
    })?;

    let owner_exec_set = (st.st_mode & libc::S_IXUSR) != 0;
    let size_matches = st.st_size == expected_size_i64;
    if !owner_exec_set || !size_matches {
        // SAFETY: remove freshly published own-UID safe regular target whose metadata/size check failed.
        unsafe {
            let _ = libc::unlinkat(dir_fd, name_ptr, 0);
        }
        return Err(CacheMaterializeError::Extract {
            msg: "post-publish cache verification failed",
            errno: 0,
        });
    }

    #[allow(clippy::unnecessary_cast)]
    let same_inode = staged_st.is_some_and(|ss| {
        (ss.st_dev as u64) == (st.st_dev as u64) && (ss.st_ino as u64) == (st.st_ino as u64)
    });
    if same_inode {
        return Ok(());
    }

    let hash_ok = matches!(
        verify_cache_fd_digest(
            entry_fd.as_raw_fd(),
            expected_sha256,
            expected_fsverity_sha256,
            expected_size,
        ),
        CacheDigestCheck::Verified { .. }
    );
    if !hash_ok {
        // SAFETY: remove own-UID safe regular target whose fallback checksum verification failed.
        unsafe {
            let _ = libc::unlinkat(dir_fd, name_ptr, 0);
        }
        return Err(CacheMaterializeError::Extract {
            msg: "post-publish cache verification failed",
            errno: 0,
        });
    }
    Ok(())
}

pub const STALE_STAGING_GRACE_SECS: i64 = 300;

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PrunedEntry {
    pub name: Vec<u8>,
    pub kind: &'static str,
    pub size_bytes: u64,
    pub mtime_unix_nano: i64,
    pub reason: &'static str,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct CachePruneReport {
    pub kept_digests: Vec<[u8; 64]>,
    pub kept_count: u64,
    pub kept_bytes: u64,
    pub removed_count: u64,
    pub reclaimed_bytes: u64,
    pub remaining_count: u64,
    pub remaining_bytes: u64,
    pub skipped_unsafe_count: u64,
    pub skipped_other_count: u64,
    pub removed: Vec<PrunedEntry>,
}

struct DirStreamGuard(*mut libc::DIR);

impl Drop for DirStreamGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an open directory stream returned by `fdopendir`.
            unsafe {
                let _ = libc::closedir(self.0);
            }
        }
    }
}

struct PendingPruneUnlink {
    name: Vec<u8>,
    kind: &'static str,
    size_bytes: u64,
    mtime_unix_nano: i64,
    reason: &'static str,
}

fn realtime_ns() -> i64 {
    // SAFETY: `libc::timespec` is POD initialized by `clock_gettime`.
    let mut ts: libc::timespec = unsafe { core::mem::zeroed() };
    // SAFETY: `CLOCK_REALTIME` writes into valid stack `ts`.
    if unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) } != 0 {
        return 0;
    }
    #[allow(clippy::unnecessary_cast)]
    let sec = ts.tv_sec as i64;
    #[allow(clippy::unnecessary_cast)]
    let nsec = ts.tv_nsec as i64;
    sec.saturating_mul(1_000_000_000).saturating_add(nsec)
}

pub fn prune_cache_dir_at_fd(
    dir_fd: libc::c_int,
    euid: libc::uid_t,
    keep_sha256: &[[u8; 32]],
) -> Result<CachePruneReport, CacheError> {
    prune_cache_dir_at_fd_at_ns(dir_fd, euid, keep_sha256, realtime_ns())
}

pub fn prune_cache_dir_at_fd_at(
    dir_fd: libc::c_int,
    euid: libc::uid_t,
    keep_sha256: &[[u8; 32]],
    now_sec: i64,
) -> Result<CachePruneReport, CacheError> {
    prune_cache_dir_at_fd_at_ns(
        dir_fd,
        euid,
        keep_sha256,
        now_sec.saturating_mul(1_000_000_000),
    )
}

pub fn prune_cache_dir_at_fd_at_ns(
    dir_fd: libc::c_int,
    euid: libc::uid_t,
    keep_sha256: &[[u8; 32]],
    now_ns: i64,
) -> Result<CachePruneReport, CacheError> {
    let mut kept_digests: Vec<[u8; 64]> = Vec::with_capacity(keep_sha256.len());
    for sha in keep_sha256 {
        kept_digests.push(encode_hex_sha256(sha));
    }
    kept_digests.sort_unstable();
    kept_digests.dedup();

    let mut report = CachePruneReport {
        kept_digests,
        kept_count: 0,
        kept_bytes: 0,
        removed_count: 0,
        reclaimed_bytes: 0,
        remaining_count: 0,
        remaining_bytes: 0,
        skipped_unsafe_count: 0,
        skipped_other_count: 0,
        removed: Vec::new(),
    };

    let raw_stream_fd = retry_eintr(|| {
        // SAFETY: `dir_fd` is a valid open directory fd and `c"."` is NUL-terminated.
        let fd = unsafe {
            libc::openat(
                dir_fd,
                c".".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                0,
            )
        };
        if fd >= 0 {
            Ok(fd)
        } else {
            Err(last_errno())
        }
    })
    .map_err(|errno| CacheError::Os {
        msg: "cannot open cache directory stream for prune",
        errno,
    })?;
    let stream_fd = OwnedFd::from_raw(raw_stream_fd);
    // SAFETY: `stream_fd` is a valid open directory fd; ownership transfers to `fdopendir` on non-null return.
    let dir_ptr = unsafe { libc::fdopendir(stream_fd.as_raw_fd()) };
    if dir_ptr.is_null() {
        return Err(CacheError::Os {
            msg: "fdopendir failed on cache directory",
            errno: last_errno(),
        });
    }
    let _ = stream_fd.into_raw();
    let dir_guard = DirStreamGuard(dir_ptr);

    let mut pending_unlinks: Vec<PendingPruneUnlink> = Vec::new();
    loop {
        clear_errno();
        // SAFETY: `dir_guard.0` is an open `DIR*` stream.
        let ent = unsafe { libc::readdir(dir_guard.0) };
        if ent.is_null() {
            let err = last_errno();
            if err != 0 {
                return Err(CacheError::Os {
                    msg: "readdir failed on cache directory",
                    errno: err,
                });
            }
            break;
        }
        // SAFETY: `readdir` guarantees `d_name` is a NUL-terminated C string inside `ent`.
        let name_cstr = unsafe { core::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
        let name_bytes = name_cstr.to_bytes();
        if name_bytes == b"." || name_bytes == b".." {
            continue;
        }
        if !is_prune_eligible_name(name_bytes) {
            report.skipped_other_count += 1;
            continue;
        }

        // SAFETY: `libc::stat` is POD populated on success by `libc::fstatat`.
        let mut st: libc::stat = unsafe { core::mem::zeroed() };
        // SAFETY: `dir_fd` is a valid open directory fd and `name_cstr` is NUL-terminated.
        if unsafe {
            libc::fstatat(
                dir_fd,
                name_cstr.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let err = last_errno();
            if err == libc::ENOENT {
                continue;
            }
            return Err(CacheError::Os {
                msg: "fstatat failed on cache entry during prune",
                errno: err,
            });
        }

        #[allow(clippy::unnecessary_cast)]
        let is_reg = (st.st_mode & libc::S_IFMT) == libc::S_IFREG;
        #[allow(clippy::unnecessary_cast)]
        let unsafe_mode = is_unsafe_cache_mode_bits(st.st_mode as u32, UNSAFE_CACHE_MODE_MASK_U32);
        if !is_reg || st.st_uid != euid || unsafe_mode {
            report.skipped_unsafe_count += 1;
            continue;
        }

        #[allow(clippy::unnecessary_cast)]
        let size_bytes = (st.st_size as i64).max(0) as u64;
        #[allow(clippy::unnecessary_cast)]
        let mtime_sec = st.st_mtime as i64;
        #[allow(clippy::unnecessary_cast)]
        let mtime_nsec = st.st_mtime_nsec as i64;
        let mtime_unix_nano = mtime_sec
            .saturating_mul(1_000_000_000)
            .saturating_add(mtime_nsec);

        if is_hex_digest_64(name_bytes) {
            let mut key = [0u8; 64];
            key.copy_from_slice(name_bytes);
            if report.kept_digests.binary_search(&key).is_ok() {
                report.kept_count += 1;
                report.kept_bytes = report.kept_bytes.saturating_add(size_bytes);
                report.remaining_count += 1;
                report.remaining_bytes = report.remaining_bytes.saturating_add(size_bytes);
            } else {
                pending_unlinks.push(PendingPruneUnlink {
                    name: name_bytes.to_vec(),
                    kind: "digest",
                    size_bytes,
                    mtime_unix_nano,
                    reason: "superseded",
                });
            }
        } else {
            let age_ns = now_ns.saturating_sub(mtime_unix_nano);
            if age_ns >= STALE_STAGING_GRACE_SECS.saturating_mul(1_000_000_000) {
                pending_unlinks.push(PendingPruneUnlink {
                    name: name_bytes.to_vec(),
                    kind: "staging",
                    size_bytes,
                    mtime_unix_nano,
                    reason: "stale_staging",
                });
            } else {
                report.skipped_other_count += 1;
                report.remaining_count += 1;
                report.remaining_bytes = report.remaining_bytes.saturating_add(size_bytes);
            }
        }
    }
    drop(dir_guard);

    pending_unlinks.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    for item in pending_unlinks {
        let c_name = bytes_to_cstr(&item.name)?;
        match retry_eintr(|| {
            // SAFETY: `dir_fd` is valid and `c_name` is NUL-terminated.
            if unsafe { libc::unlinkat(dir_fd, c_name.as_ptr().cast(), 0) } == 0 {
                Ok(())
            } else {
                Err(last_errno())
            }
        }) {
            Ok(()) => {
                report.removed_count += 1;
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(item.size_bytes);
                report.removed.push(PrunedEntry {
                    name: item.name,
                    kind: item.kind,
                    size_bytes: item.size_bytes,
                    mtime_unix_nano: item.mtime_unix_nano,
                    reason: item.reason,
                });
            }
            Err(libc::ENOENT) => continue,
            Err(errno) => {
                return Err(CacheError::Os {
                    msg: "unlinkat failed during cache prune",
                    errno,
                });
            }
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::open_nul_readonly;
    use crate::sha256_hw::FastSha256;
    use microfat_stub_core::format::{Compression, SelectedVariant};
    use std::fs::{self, Permissions};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("microfat-cache-{label}-{}-{nanos}", process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn open_test_dir_fd(dir: &Path) -> OwnedFd {
        let dir_c = bytes_to_cstr(dir.as_os_str().as_bytes()).unwrap();
        let dir_raw = unsafe {
            libc::open(
                dir_c.as_ptr().cast(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        assert!(dir_raw >= 0);
        OwnedFd::from_raw(dir_raw)
    }

    struct CacheV2Fixture {
        dir: PathBuf,
        src_path: PathBuf,
        src_fd: OwnedFd,
        dir_fd: OwnedFd,
        sha: [u8; 32],
        variant: SelectedVariant<'static>,
    }

    impl CacheV2Fixture {
        fn new(label: &str, payload: &[u8]) -> Self {
            let sha = FastSha256::digest(payload);
            let dir = make_temp_dir(label);
            let src_path = dir.join("source.bin");
            fs::write(&src_path, payload).unwrap();
            let src_c = bytes_to_cstr(src_path.as_os_str().as_bytes()).unwrap();
            let src_fd = open_nul_readonly(&src_c).unwrap();
            let dir_fd = open_test_dir_fd(&dir);
            let variant = SelectedVariant {
                level: b"v3",
                offset: 0,
                compressed_size: payload.len() as u64,
                uncompressed_size: payload.len() as u64,
                sha256: sha,
                compression: Compression::None,
                rank: 3,
            };
            Self {
                dir,
                src_path,
                src_fd,
                dir_fd,
                sha,
                variant,
            }
        }

        fn summary(&self) -> DispatchVariant<'_> {
            DispatchVariant::from(&self.variant)
        }

        fn source(&self) -> ExtractionSource<'_> {
            ExtractionSource::V2 {
                variant: &self.variant,
                dict_bytes: None,
                zstd_max_window: microfat_stub_core::codec_bounds::MAX_ZSTD_WINDOW,
            }
        }

        fn hex_name(&self) -> String {
            String::from_utf8(encode_hex_sha256(&self.sha).to_vec()).unwrap()
        }
    }

    fn try_open_warm_cache_in_dir(
        dir: &Path,
        expected_sha256: &[u8; 32],
        expected_size: u64,
        euid: libc::uid_t,
    ) -> Result<CacheOutcome, CacheError> {
        let Some(dir_fd) = open_secure_cache_dir(dir.as_os_str().as_bytes(), euid, false)? else {
            return Ok(CacheOutcome::Miss);
        };
        match validate_cache_entry_at_fd(
            dir_fd.as_raw_fd(),
            expected_sha256,
            None,
            expected_size,
            euid,
        )? {
            Some(fd) => Ok(CacheOutcome::Hit(fd)),
            None => Ok(CacheOutcome::Miss),
        }
    }

    #[test]
    fn cold_cache_materializes_and_blocks_chaos_targets() {
        let euid = unsafe { libc::geteuid() };
        let payload = b"#!/bin/sh\necho microfat-cache-ok\n";
        let fixture = CacheV2Fixture::new("cold", payload);
        let summary = fixture.summary();
        let source = fixture.source();

        let mat_fd = materialize_and_open_in_dir_fd(
            fixture.dir_fd.as_raw_fd(),
            euid,
            fixture.src_fd.as_raw_fd(),
            None,
            &summary,
            source,
        )
        .unwrap();
        let mut got = vec![0u8; payload.len()];
        crate::io::pread_exact(mat_fd.as_raw_fd(), &mut got, 0).unwrap();
        assert_eq!(got.as_slice(), payload);
        drop(mat_fd);

        let hex_name = fixture.hex_name();
        let entry_path = fixture.dir.join(&hex_name);
        let meta = fs::symlink_metadata(&entry_path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);

        let mut bad_summary = summary;
        bad_summary.sha256[0] ^= 0xff;
        let mut bad_variant = fixture.variant;
        bad_variant.sha256 = bad_summary.sha256;
        let bad_source = ExtractionSource::V2 {
            variant: &bad_variant,
            dict_bytes: None,
            zstd_max_window: microfat_stub_core::codec_bounds::MAX_ZSTD_WINDOW,
        };
        assert!(materialize_and_open_in_dir_fd(
            fixture.dir_fd.as_raw_fd(),
            euid,
            fixture.src_fd.as_raw_fd(),
            None,
            &bad_summary,
            bad_source,
        )
        .is_err());

        assert!(matches!(
            try_open_warm_cache_in_dir(&fixture.dir, &fixture.sha, payload.len() as u64, euid),
            Ok(CacheOutcome::Hit(_))
        ));

        fs::remove_file(&entry_path).unwrap();
        let entry_c = bytes_to_cstr(entry_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(entry_c.as_ptr().cast(), 0o600) }, 0);
        assert!(matches!(
            try_open_warm_cache_in_dir(&fixture.dir, &fixture.sha, payload.len() as u64, euid),
            Err(CacheError::Unsafe(_))
        ));
        assert!(materialize_and_open_in_dir_fd(
            fixture.dir_fd.as_raw_fd(),
            euid,
            fixture.src_fd.as_raw_fd(),
            None,
            &summary,
            source,
        )
        .is_err());

        fs::remove_file(&entry_path).unwrap();
        symlink(&fixture.src_path, &entry_path).unwrap();
        assert!(matches!(
            try_open_warm_cache_in_dir(&fixture.dir, &fixture.sha, payload.len() as u64, euid),
            Err(CacheError::Unsafe(_))
        ));
        fs::remove_file(&entry_path).unwrap();
        fs::set_permissions(&fixture.dir, Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            try_open_warm_cache_in_dir(&fixture.dir, &fixture.sha, payload.len() as u64, euid),
            Err(CacheError::Unsafe(_))
        ));

        let _ = fs::remove_dir_all(&fixture.dir);
    }

    #[test]
    fn noexec_mount_flag_helper_and_executable_dir_probe() {
        #[allow(clippy::unnecessary_cast)]
        let noexec_flag = libc::ST_NOEXEC as u64;
        assert!(is_noexec_mount(noexec_flag));
        assert!(is_noexec_mount(noexec_flag | 1));
        assert!(!is_noexec_mount(0));
        assert!(!fd_is_noexec_mount(-1));

        let dir = make_temp_dir("exec-mount");
        let fd = open_test_dir_fd(&dir);
        assert!(!fd_is_noexec_mount(fd.as_raw_fd()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn retry_eintr_retries_transient_eintr_and_propagates_hard_error() {
        let mut attempts = 0usize;
        let ok = retry_eintr(|| {
            attempts += 1;
            if attempts < 3 {
                Err(libc::EINTR)
            } else {
                Ok(42)
            }
        });
        assert_eq!(ok, Ok(42));
        assert_eq!(attempts, 3);

        let mut fail_attempts = 0usize;
        let err = retry_eintr::<(), _>(|| {
            fail_attempts += 1;
            if fail_attempts == 1 {
                Err(libc::EINTR)
            } else {
                Err(libc::EACCES)
            }
        });
        assert_eq!(err, Err(libc::EACCES));
        assert_eq!(fail_attempts, 2);
    }

    #[test]
    fn preallocate_temp_cache_handles_eintr_fallback_and_hard_errors() {
        let mut fallocate_calls = 0usize;
        let mut ftruncate_calls = 0usize;
        let ok_eintr = preallocate_temp_cache_with(
            4096,
            |_| {
                fallocate_calls += 1;
                if fallocate_calls == 1 {
                    Err(libc::EINTR)
                } else {
                    Ok(())
                }
            },
            |_| {
                ftruncate_calls += 1;
                Ok(())
            },
        );
        assert_eq!(ok_eintr, Ok(true));
        assert_eq!(fallocate_calls, 2);
        assert_eq!(ftruncate_calls, 0);

        for fallback_err in [libc::EOPNOTSUPP, libc::ENOSYS, libc::EINVAL] {
            let mut trunc_calls = 0usize;
            let res = preallocate_temp_cache_with(
                4096,
                |_| Err(fallback_err),
                |_| {
                    trunc_calls += 1;
                    if trunc_calls <= 2 {
                        Err(libc::EINTR)
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(res, Ok(false), "fallback_err={fallback_err}");
            assert_eq!(trunc_calls, 3);
        }

        let mut trunc_err_calls = 0usize;
        let trunc_err = preallocate_temp_cache_with(
            4096,
            |_| Err(libc::EOPNOTSUPP),
            |_| {
                trunc_err_calls += 1;
                if trunc_err_calls == 1 {
                    Err(libc::EINTR)
                } else {
                    Err(libc::ENOSPC)
                }
            },
        );
        assert_eq!(trunc_err, Err(libc::ENOSPC));
        assert_eq!(trunc_err_calls, 2);

        for hard_err in [libc::ENOSPC, libc::EFBIG] {
            let mut trunc_called = false;
            let res = preallocate_temp_cache_with(
                4096,
                |_| Err(hard_err),
                |_| {
                    trunc_called = true;
                    Ok(())
                },
            );
            assert_eq!(res, Err(hard_err));
            assert!(
                !trunc_called,
                "must not fall back to ftruncate on {hard_err}"
            );
        }

        assert_eq!(
            preallocate_temp_cache_with(0, |_| panic!("unexpected"), |_| panic!("unexpected")),
            Ok(false)
        );
        assert_eq!(
            preallocate_temp_cache_with(-1, |_| panic!("unexpected"), |_| panic!("unexpected")),
            Ok(false)
        );
    }

    #[test]
    fn normalize_abs_path_collapses_dots_slashes_and_parents() {
        assert_eq!(normalize_abs_path(b"/"), b"/");
        assert_eq!(normalize_abs_path(b"/a/b/c/"), b"/a/b/c");
        assert_eq!(normalize_abs_path(b"/a/./b//../c"), b"/a/c");
        assert_eq!(normalize_abs_path(b"/../../x"), b"/x");
    }

    #[test]
    fn cache_dir_candidates_parity_relative_and_empty_xdg() {
        let cwd = std::env::current_dir().unwrap();
        let euid = unsafe { libc::geteuid() };
        let home_bytes = b"/tmp/microfat-home-fixture";
        let tmp_bytes = b"/tmp/microfat-tmp-fixture";

        // 1. Relative MICROFAT_CACHE_DIR resolves against CWD
        let (cands, explicit) = cache_dir_candidates_from(
            euid,
            Some(b"  project-cache  "),
            None,
            Some(home_bytes),
            Some(tmp_bytes),
        )
        .unwrap();
        assert!(explicit);
        let expected_rel = normalize_abs_path(&append_sub_dir(
            cwd.as_os_str().as_bytes(),
            b"project-cache",
        ));
        assert_eq!(cands, vec![expected_rel]);

        // 2. Empty XDG_CACHE_HOME falls back to $HOME/.cache/microfat
        let (cands_empty_xdg, explicit_empty) =
            cache_dir_candidates_from(euid, None, Some(b""), Some(home_bytes), Some(tmp_bytes))
                .unwrap();
        assert!(!explicit_empty);
        assert_eq!(
            cands_empty_xdg.first().map(Vec::as_slice),
            Some(b"/tmp/microfat-home-fixture/.cache/microfat".as_slice())
        );

        // 3. Unset XDG_CACHE_HOME matches empty XDG_CACHE_HOME
        let (cands_unset_xdg, explicit_unset) =
            cache_dir_candidates_from(euid, None, None, Some(home_bytes), Some(tmp_bytes)).unwrap();
        assert!(!explicit_unset);
        assert_eq!(cands_empty_xdg, cands_unset_xdg);

        // 4. Whitespace-only MICROFAT_CACHE_DIR is treated as unset
        let (cands_ws, explicit_ws) = cache_dir_candidates_from(
            euid,
            Some(b"   \t  "),
            None,
            Some(home_bytes),
            Some(tmp_bytes),
        )
        .unwrap();
        assert!(!explicit_ws);
        assert_eq!(cands_ws, cands_unset_xdg);

        // 5. Absolute MICROFAT_CACHE_DIR with trailing slash is normalized
        let (cands_abs, explicit_abs) = cache_dir_candidates_from(
            euid,
            Some(b"/tmp/microfat-abs-cache/"),
            None,
            Some(home_bytes),
            Some(tmp_bytes),
        )
        .unwrap();
        assert!(explicit_abs);
        assert_eq!(cands_abs, vec![b"/tmp/microfat-abs-cache".to_vec()]);

        // 6. Relative XDG_CACHE_HOME resolves against CWD and propagates getcwd/NUL failures
        let (cands_rel_xdg, explicit_rel_xdg) = cache_dir_candidates_from(
            euid,
            None,
            Some(b"rel-xdg"),
            Some(home_bytes),
            Some(tmp_bytes),
        )
        .unwrap();
        assert!(!explicit_rel_xdg);
        let expected_rel_xdg = normalize_abs_path(&append_sub_dir(
            &append_sub_dir(cwd.as_os_str().as_bytes(), b"rel-xdg"),
            b"microfat",
        ));
        assert_eq!(cands_rel_xdg.first(), Some(&expected_rel_xdg));

        assert!(matches!(
            cache_dir_candidates_from(
                euid,
                None,
                Some(b"rel\0xdg"),
                Some(home_bytes),
                Some(tmp_bytes),
            ),
            Err(CacheError::Unsafe(_))
        ));

        let cwd_err = cache_dir_candidates_from_with(
            euid,
            None,
            Some(b"rel-xdg"),
            Some(home_bytes),
            Some(tmp_bytes),
            |_| {
                Err(CacheError::Os {
                    msg: "cannot resolve working directory for relative cache path",
                    errno: libc::ENOENT,
                })
            },
        );
        assert!(matches!(
            cwd_err,
            Err(CacheError::Os {
                errno: libc::ENOENT,
                ..
            })
        ));
    }

    #[test]
    fn open_secure_cache_dir_rejects_root_via_fstatat_parent_guard() {
        let euid = unsafe { libc::geteuid() };
        for root_alias in [b"//".as_slice(), b"/.".as_slice()] {
            let err = open_secure_cache_dir(root_alias, euid, false)
                .expect_err("non-normalized root alias must be rejected by fstatat root guard");
            assert!(matches!(err, CacheError::Unsafe(msg) if msg.contains("filesystem root")));
        }

        let dir = make_temp_dir("fstatat-root-guard");
        let dir_fd = open_test_dir_fd(&dir);
        let st = fstat_fd(dir_fd.as_raw_fd()).unwrap();

        let err_fstatat =
            check_dir_fd_not_root_with(dir_fd.as_raw_fd(), &st, |_, _| Err(libc::EACCES))
                .expect_err("fstatat failure must fail closed");
        assert!(matches!(
            err_fstatat,
            CacheError::Unsafe(msg) if msg.contains("unable to stat parent")
        ));

        let mut eintr_calls = 0usize;
        let err_same_dev_ino =
            check_dir_fd_not_root_with(dir_fd.as_raw_fd(), &st, |_, parent_st| {
                eintr_calls += 1;
                if eintr_calls == 1 {
                    return Err(libc::EINTR);
                }
                *parent_st = st;
                Ok(())
            })
            .expect_err("matching (st_dev, st_ino) must fail closed");
        assert_eq!(eintr_calls, 2);
        assert!(matches!(
            err_same_dev_ino,
            CacheError::Unsafe(msg) if msg.contains("filesystem root")
        ));

        let mut distinct = st;
        distinct.st_ino = st.st_ino.wrapping_add(1);
        check_dir_fd_not_root_with(dir_fd.as_raw_fd(), &st, |_, parent_st| {
            *parent_st = distinct;
            Ok(())
        })
        .expect("distinct parent (st_dev, st_ino) must pass");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_existing_cache_dir_falls_through_insecure_primary_candidate() {
        let euid = unsafe { libc::geteuid() };
        let base = make_temp_dir("verify-fallback");
        let insecure = base.join("insecure");
        let secure = base.join("secure");
        fs::create_dir_all(&insecure).unwrap();
        fs::set_permissions(&insecure, Permissions::from_mode(0o777)).unwrap();
        fs::create_dir_all(&secure).unwrap();
        fs::set_permissions(&secure, Permissions::from_mode(0o700)).unwrap();

        let (fd, chosen) = resolve_existing_cache_dir_from_candidates(
            vec![
                insecure.as_os_str().as_bytes().to_vec(),
                secure.as_os_str().as_bytes().to_vec(),
            ],
            false,
            euid,
        )
        .expect("automatic discovery must fall through insecure primary candidate");
        drop(fd);
        assert_eq!(chosen, secure.as_os_str().as_bytes());

        // Explicit mode still fails closed on the insecure directory.
        assert!(resolve_existing_cache_dir_from_candidates(
            vec![insecure.as_os_str().as_bytes().to_vec()],
            true,
            euid,
        )
        .is_err());

        // Root directory "/" must always fail closed regardless of UID.
        assert!(open_secure_cache_dir(b"/", 0, false).is_err());
        assert!(open_secure_cache_dir(b"/", euid, true).is_err());

        // Creating a fresh cache directory inside a setgid parent strips inherited S_ISGID
        // while a pre-existing setgid directory still fails closed on tighten=false.
        let setgid_parent = base.join("setgid-parent");
        fs::create_dir_all(&setgid_parent).unwrap();
        fs::set_permissions(&setgid_parent, Permissions::from_mode(0o2700)).unwrap();
        let fresh_child = setgid_parent.join("fresh-cache");
        assert_eq!(mkdir_p_0700(fresh_child.as_os_str().as_bytes(), euid), 0);
        let fresh_fd = open_secure_cache_dir(fresh_child.as_os_str().as_bytes(), euid, false)
            .expect("newly created dir under setgid parent must pass strict check");
        assert!(fresh_fd.is_some());
        drop(fresh_fd);

        let existing_setgid = base.join("preexisting-setgid");
        fs::create_dir_all(&existing_setgid).unwrap();
        fs::set_permissions(&existing_setgid, Permissions::from_mode(0o2700)).unwrap();
        assert_eq!(
            mkdir_p_0700(existing_setgid.as_os_str().as_bytes(), euid),
            0
        );
        assert!(
            open_secure_cache_dir(existing_setgid.as_os_str().as_bytes(), euid, false).is_err(),
            "pre-existing setgid directory must still fail closed on strict check"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn nonexec_materialize_skips_rehash_on_same_inode_and_preserves_fail_closed_rules() {
        let euid = unsafe { libc::geteuid() };
        let payload = b"#!/bin/sh\necho nonexec-prewarm-ok\n";
        let fixture = CacheV2Fixture::new("nonexec", payload);
        let summary = fixture.summary();

        materialize_nonexec_in_dir_fd(
            fixture.dir_fd.as_raw_fd(),
            euid,
            fixture.src_fd.as_raw_fd(),
            None,
            &summary,
            fixture.source(),
        )
        .expect("nonexec materialize should succeed");

        let hex_name = fixture.hex_name();
        let entry_path = fixture.dir.join(&hex_name);
        assert_eq!(fs::read(&entry_path).unwrap(), payload);

        // Concurrent replacement (mismatching inode) falls back to hash_fd_stream and unlinks corrupt own-UID regular file.
        let mut name_buf = [0u8; 65];
        name_buf[..64].copy_from_slice(hex_name.as_bytes());
        let corrupt = b"#!/bin/sh\necho CORRUPT_PREWARM_!!\n";
        assert_eq!(corrupt.len(), payload.len());
        fs::write(&entry_path, corrupt).unwrap();
        fs::set_permissions(&entry_path, Permissions::from_mode(0o700)).unwrap();
        let stale_staged = fstat_fd(fixture.src_fd.as_raw_fd()); // different inode
        let err = verify_nonexec_published_entry(
            fixture.dir_fd.as_raw_fd(),
            &name_buf,
            &fixture.sha,
            None,
            payload.len() as u64,
            euid,
            stale_staged,
        )
        .expect_err("corrupt replacement with mismatched inode must fail closed");
        assert_eq!(err.msg(), "post-publish cache verification failed");
        assert!(
            !entry_path.exists(),
            "own-UID corrupt regular target should be unlinked"
        );

        // Unsafe symlink or group-writable target must fail closed WITHOUT unlinking.
        symlink(&fixture.src_path, &entry_path).unwrap();
        let sym_err = verify_nonexec_published_entry(
            fixture.dir_fd.as_raw_fd(),
            &name_buf,
            &fixture.sha,
            None,
            payload.len() as u64,
            euid,
            None,
        )
        .expect_err("symlink target must fail closed");
        assert_eq!(sym_err.errno(), libc::ELOOP);
        assert!(
            fs::symlink_metadata(&entry_path).is_ok(),
            "symlink must not be unlinked"
        );
        fs::remove_file(&entry_path).unwrap();

        fs::write(&entry_path, payload).unwrap();
        fs::set_permissions(&entry_path, Permissions::from_mode(0o770)).unwrap();
        assert!(verify_nonexec_published_entry(
            fixture.dir_fd.as_raw_fd(),
            &name_buf,
            &fixture.sha,
            None,
            payload.len() as u64,
            euid,
            None,
        )
        .is_err());
        assert!(
            entry_path.exists(),
            "unsafe mode target must not be unlinked"
        );

        let _ = fs::remove_dir_all(&fixture.dir);
    }

    #[test]
    fn verify_cache_fd_digest_enforces_o1_verity_and_no_fallback_on_mismatch() {
        let sha = [0x11u8; 32];
        let verity = [0x22u8; 32];
        let other = [0x33u8; 32];

        // 1. Verity hit skips linear hashing completely.
        assert_eq!(
            verify_cache_fd_digest_with(
                &sha,
                Some(&verity),
                || MeasureVerityOutcome::Digest(verity),
                || panic!("linear hash must be skipped on O(1) verity hit"),
            ),
            CacheDigestCheck::Verified {
                verity_absent_upgradeable: false
            }
        );

        // 2. Verity digest mismatch fails closed WITHOUT linear fallback.
        assert_eq!(
            verify_cache_fd_digest_with(
                &sha,
                Some(&verity),
                || MeasureVerityOutcome::Digest(other),
                || panic!("must not fall back to linear hash on verity mismatch"),
            ),
            CacheDigestCheck::Corrupted("cached binary fs-verity digest mismatch")
        );

        // 3. Corrupt verity metadata fails closed WITHOUT linear fallback.
        assert_eq!(
            verify_cache_fd_digest_with(
                &sha,
                Some(&verity),
                || MeasureVerityOutcome::CorruptMetadata,
                || panic!("must not fall back to linear hash on corrupt verity metadata"),
            ),
            CacheDigestCheck::Corrupted("cached binary fs-verity metadata invalid")
        );

        // 4. Hard ioctl error fails closed WITHOUT linear fallback.
        assert_eq!(
            verify_cache_fd_digest_with(
                &sha,
                Some(&verity),
                || MeasureVerityOutcome::Error(libc::EIO),
                || panic!("must not fall back to linear hash on ioctl error"),
            ),
            CacheDigestCheck::Corrupted("cached binary fs-verity measurement failed")
        );

        // 5. ENODATA (Absent) falls back to linear hash and marks upgradeable when valid.
        assert_eq!(
            verify_cache_fd_digest_with(
                &sha,
                Some(&verity),
                || MeasureVerityOutcome::Absent,
                || Ok(sha),
            ),
            CacheDigestCheck::Verified {
                verity_absent_upgradeable: true
            }
        );
        assert_eq!(
            verify_cache_fd_digest_with(
                &sha,
                Some(&verity),
                || MeasureVerityOutcome::Absent,
                || Ok(other),
            ),
            CacheDigestCheck::Corrupted("cached binary SHA-256 checksum mismatch")
        );

        // 6. Unsupported mount falls back to linear hash and does not mark upgradeable.
        assert_eq!(
            verify_cache_fd_digest_with(
                &sha,
                Some(&verity),
                || MeasureVerityOutcome::Unsupported,
                || Ok(sha),
            ),
            CacheDigestCheck::Verified {
                verity_absent_upgradeable: false
            }
        );

        // 7. None expected verity skips measure ioctl and uses linear hash.
        assert_eq!(
            verify_cache_fd_digest_with(
                &sha,
                None,
                || panic!("measure must not be called when expected verity is None"),
                || Ok(sha),
            ),
            CacheDigestCheck::Verified {
                verity_absent_upgradeable: false
            }
        );
    }

    #[test]
    fn materialize_with_fsverity_publishes_and_inspects_cleanly() {
        let euid = unsafe { libc::geteuid() };
        let payload = b"#!/bin/sh\necho microfat-fsverity-materialize\n";
        let fixture = CacheV2Fixture::new("verity-mat", payload);
        let verity = crate::fsverity::compute_fsverity_sha256(payload);
        let mut summary = fixture.summary();
        summary.fsverity_sha256 = Some(verity);

        let mat_fd = materialize_and_open_in_dir_fd(
            fixture.dir_fd.as_raw_fd(),
            euid,
            fixture.src_fd.as_raw_fd(),
            None,
            &summary,
            fixture.source(),
        )
        .expect("materialize with fs-verity fallback/enable must succeed");
        drop(mat_fd);

        assert_eq!(
            inspect_cache_entry_at_fd(
                fixture.dir_fd.as_raw_fd(),
                &fixture.sha,
                Some(&verity),
                payload.len() as u64,
                euid,
            ),
            CacheVerifyStatus::Valid
        );

        // On non-verity mounts (FallbackUnsupported), cold prewarm (materialize_nonexec_in_dir_fd)
        // must verify fsverity_sha256 strictly before renameat and refuse corrupt verity digests
        // without publishing the cache entry, whereas hot runtime materialize_and_open_in_dir_fd
        // skips fallback verity hashing per REQ-0010-08.
        if !supports_fsverity_enable_at_dir_fd(fixture.dir_fd.as_raw_fd(), euid) {
            let entry_path = fixture.dir.join(fixture.hex_name());
            fs::remove_file(&entry_path).unwrap();

            let mut bad_verity = verity;
            bad_verity[0] ^= 0xff;
            summary.fsverity_sha256 = Some(bad_verity);

            let prewarm_err = materialize_nonexec_in_dir_fd(
                fixture.dir_fd.as_raw_fd(),
                euid,
                fixture.src_fd.as_raw_fd(),
                None,
                &summary,
                fixture.source(),
            )
            .expect_err("cold non-verity prewarm must reject corrupted fsverity_sha256");
            assert!(
                prewarm_err.msg().contains("fs-verity"),
                "unexpected error: {}",
                prewarm_err.msg()
            );
            assert!(
                !entry_path.exists(),
                "failed cold non-verity prewarm must not publish entry before renameat"
            );

            let hot_fd = materialize_and_open_in_dir_fd(
                fixture.dir_fd.as_raw_fd(),
                euid,
                fixture.src_fd.as_raw_fd(),
                None,
                &summary,
                fixture.source(),
            )
            .expect("hot runtime materialize_and_open skips fallback verity hash per REQ-0010-08");
            drop(hot_fd);
            assert!(entry_path.exists());
        }
        let _ = fs::remove_dir_all(&fixture.dir);
    }

    #[test]
    fn prune_cache_dir_at_fd_enforces_keep_set_stale_grace_and_safety_boundaries() {
        let euid = unsafe { libc::geteuid() };
        let dir = make_temp_dir("prune");
        let dir_fd = open_test_dir_fd(&dir);

        let keep_sha_a = [0x11u8; 32];
        let keep_sha_b = [0x22u8; 32];
        let stale_sha = [0xaa; 32];
        let symlink_sha = [0xbb; 32];
        let subdir_sha = [0xcc; 32];
        let unsafe_mode_sha = [0xdd; 32];
        let fifo_sha = [0xee; 32];

        let keep_hex_a = String::from_utf8(encode_hex_sha256(&keep_sha_a).to_vec()).unwrap();
        let stale_hex = String::from_utf8(encode_hex_sha256(&stale_sha).to_vec()).unwrap();
        let symlink_hex = String::from_utf8(encode_hex_sha256(&symlink_sha).to_vec()).unwrap();
        let subdir_hex = String::from_utf8(encode_hex_sha256(&subdir_sha).to_vec()).unwrap();
        let unsafe_mode_hex =
            String::from_utf8(encode_hex_sha256(&unsafe_mode_sha).to_vec()).unwrap();
        let fifo_hex = String::from_utf8(encode_hex_sha256(&fifo_sha).to_vec()).unwrap();

        fs::write(dir.join(&keep_hex_a), b"keep-a").unwrap();
        fs::set_permissions(dir.join(&keep_hex_a), Permissions::from_mode(0o700)).unwrap();

        fs::write(dir.join(&stale_hex), b"stale-digest-payload").unwrap();
        fs::set_permissions(dir.join(&stale_hex), Permissions::from_mode(0o700)).unwrap();

        // Symlink, subdir, FIFO, and unsafe-mode file with digest names must NEVER be removed.
        let outside_target = dir.join("outside-target");
        fs::write(&outside_target, b"do-not-follow").unwrap();
        symlink(&outside_target, dir.join(&symlink_hex)).unwrap();
        fs::create_dir(dir.join(&subdir_hex)).unwrap();
        let fifo_c = bytes_to_cstr(dir.join(&fifo_hex).as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr().cast(), 0o600) }, 0);
        fs::write(dir.join(&unsafe_mode_hex), b"unsafe-mode").unwrap();
        fs::set_permissions(dir.join(&unsafe_mode_hex), Permissions::from_mode(0o720)).unwrap();

        // Unrelated files (including `.exec-.tmp` and uppercase digest) must NEVER be removed.
        fs::write(dir.join(".exec-.tmp"), b"empty-tag").unwrap();
        fs::write(dir.join("notes.txt"), b"unrelated").unwrap();
        fs::write(dir.join(stale_hex.to_ascii_uppercase()), b"upper").unwrap();

        // Staging files: one stale (age 300s), one fresh (age 299s).
        let stale_tmp = dir.join(".exec-0000000000000001.tmp");
        let fresh_tmp = dir.join(".exec-0000000000000002.tmp");
        fs::write(&stale_tmp, b"stale-stage").unwrap();
        fs::set_permissions(&stale_tmp, Permissions::from_mode(0o700)).unwrap();
        fs::write(&fresh_tmp, b"fresh-stage!").unwrap();
        fs::set_permissions(&fresh_tmp, Permissions::from_mode(0o700)).unwrap();

        let now_sec = realtime_ns() / 1_000_000_000;
        let stale_mtime = now_sec - STALE_STAGING_GRACE_SECS;
        let fresh_mtime = now_sec - (STALE_STAGING_GRACE_SECS - 1);
        for (path, sec) in [(&stale_tmp, stale_mtime), (&fresh_tmp, fresh_mtime)] {
            let c_p = bytes_to_cstr(path.as_os_str().as_bytes()).unwrap();
            let times = [
                libc::timespec {
                    tv_sec: sec as libc::time_t,
                    tv_nsec: 0,
                },
                libc::timespec {
                    tv_sec: sec as libc::time_t,
                    tv_nsec: 0,
                },
            ];
            assert_eq!(
                unsafe { libc::utimensat(libc::AT_FDCWD, c_p.as_ptr().cast(), times.as_ptr(), 0) },
                0
            );
        }

        // Duplicate keep_sha_a and unsorted keep_sha_b -> sorted unique kept_digests.
        let report = prune_cache_dir_at_fd_at(
            dir_fd.as_raw_fd(),
            euid,
            &[keep_sha_b, keep_sha_a, keep_sha_a],
            now_sec,
        )
        .expect("prune should succeed");

        assert_eq!(
            report.kept_digests,
            vec![
                encode_hex_sha256(&keep_sha_a),
                encode_hex_sha256(&keep_sha_b),
            ]
        );
        assert_eq!(report.kept_count, 1);
        assert_eq!(report.kept_bytes, 6);
        assert_eq!(report.removed_count, 2);
        assert_eq!(report.reclaimed_bytes, 20 + 11);
        assert_eq!(report.remaining_count, 2); // keep_hex_a (6) + fresh_tmp (12)
        assert_eq!(report.remaining_bytes, 6 + 12);
        assert_eq!(report.skipped_unsafe_count, 4); // symlink + subdir + fifo + 0720 file
                                                    // 4 unrelated (`outside-target`, `.exec-.tmp`, `notes.txt`, uppercase) + 1 fresh staging = 5
        assert_eq!(report.skipped_other_count, 5);
        assert_eq!(report.removed.len(), 2);
        assert_eq!(report.removed[0].name, b".exec-0000000000000001.tmp");
        assert_eq!(report.removed[0].kind, "staging");
        assert_eq!(report.removed[0].reason, "stale_staging");
        assert_eq!(report.removed[0].size_bytes, 11);
        assert_eq!(
            report.removed[0].mtime_unix_nano,
            stale_mtime * 1_000_000_000
        );
        assert_eq!(report.removed[1].name, stale_hex.as_bytes());
        assert_eq!(report.removed[1].kind, "digest");
        assert_eq!(report.removed[1].reason, "superseded");
        assert_eq!(report.removed[1].size_bytes, 20);

        // Verify disk state after prune.
        assert!(dir.join(&keep_hex_a).exists());
        assert!(!dir.join(&stale_hex).exists());
        assert!(!stale_tmp.exists());
        assert!(fresh_tmp.exists());
        assert!(fs::symlink_metadata(dir.join(&symlink_hex)).is_ok());
        assert!(dir.join(&subdir_hex).is_dir());
        assert!(fs::symlink_metadata(dir.join(&fifo_hex)).is_ok());
        assert!(dir.join(&unsafe_mode_hex).exists());
        assert!(dir.join(".exec-.tmp").exists());
        assert!(dir.join("notes.txt").exists());
        assert!(dir.join(stale_hex.to_ascii_uppercase()).exists());

        // Calling prune again on the same pinned `dir_fd` works (proving independent stream).
        let second = prune_cache_dir_at_fd(dir_fd.as_raw_fd(), euid, &[keep_sha_a]).unwrap();
        assert_eq!(second.kept_count, 1);
        assert_eq!(second.removed_count, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn supports_fsverity_enable_probe_cleans_up_and_handles_invalid_fd() {
        let euid = unsafe { libc::geteuid() };
        assert!(!supports_fsverity_enable_at_dir_fd(-1, euid));

        let dir = make_temp_dir("verity-probe");
        let dir_fd = open_test_dir_fd(&dir);
        let _supported = supports_fsverity_enable_at_dir_fd(dir_fd.as_raw_fd(), euid);

        // Probe must never leave temporary files behind.
        let entries: Vec<_> = fs::read_dir(&dir).unwrap().collect();
        assert!(entries.is_empty(), "probe temp file leaked in cache dir");

        if let Some(verity_dir) = std::env::var_os("MICROFAT_TEST_VERITY_DIR") {
            let vp = PathBuf::from(verity_dir);
            let vfd = open_test_dir_fd(&vp);
            assert!(supports_fsverity_enable_at_dir_fd(vfd.as_raw_fd(), euid));
            let leftover = fs::read_dir(&vp)
                .unwrap()
                .filter_map(Result::ok)
                .any(|e| e.file_name().to_string_lossy().starts_with(".exec-probe-"));
            assert!(!leftover, "probe temp file leaked in verity dir");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_cache_dir_at_fd_at_preserves_subsecond_staging_grace_and_prunes_at_expiry() {
        let euid = unsafe { libc::geteuid() };
        let dir = make_temp_dir("prune-subsec");
        let dir_fd = open_test_dir_fd(&dir);

        let almost_expired = dir.join(".exec-00000000000000a1.tmp");
        let exact_expired = dir.join(".exec-00000000000000a2.tmp");
        fs::write(&almost_expired, b"keep-100ms-left").unwrap();
        fs::write(&exact_expired, b"prune-expired").unwrap();
        fs::set_permissions(&almost_expired, Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&exact_expired, Permissions::from_mode(0o700)).unwrap();

        let now_sec = realtime_ns() / 1_000_000_000;
        let expiry_sec = now_sec - STALE_STAGING_GRACE_SECS;
        for (path, sec, nsec) in [
            (&almost_expired, expiry_sec, 100_000_000i64),
            (&exact_expired, expiry_sec, 0i64),
        ] {
            let c_p = bytes_to_cstr(path.as_os_str().as_bytes()).unwrap();
            let times = [
                libc::timespec {
                    tv_sec: sec as libc::time_t,
                    tv_nsec: nsec as libc::c_long,
                },
                libc::timespec {
                    tv_sec: sec as libc::time_t,
                    tv_nsec: nsec as libc::c_long,
                },
            ];
            assert_eq!(
                unsafe { libc::utimensat(libc::AT_FDCWD, c_p.as_ptr().cast(), times.as_ptr(), 0) },
                0
            );
        }

        let report =
            prune_cache_dir_at_fd_at(dir_fd.as_raw_fd(), euid, &[], now_sec).expect("prune");
        assert_eq!(report.removed_count, 1);
        assert_eq!(report.removed[0].name, b".exec-00000000000000a2.tmp");
        assert!(almost_expired.exists(), "100ms before expiry must be kept");
        assert!(!exact_expired.exists(), "at exact expiry must be pruned");

        // Sub-second `now_ns` boundary: +100ms advance makes `almost_expired` reach exact expiry.
        let report_ns = prune_cache_dir_at_fd_at_ns(
            dir_fd.as_raw_fd(),
            euid,
            &[],
            now_sec * 1_000_000_000 + 100_000_000,
        )
        .expect("prune ns");
        assert_eq!(report_ns.removed_count, 1);
        assert_eq!(report_ns.removed[0].name, b".exec-00000000000000a1.tmp");
        assert!(!almost_expired.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mkdir_p_0700_returns_immediate_root_cause_errno_instead_of_enoent() {
        let euid = unsafe { libc::geteuid() };
        let dir = make_temp_dir("mkdir-errno");

        let file_blocker = dir.join("not-a-dir");
        fs::write(&file_blocker, b"blocker").unwrap();
        let nested_under_file = file_blocker.join("sub/leaf");
        assert_eq!(
            mkdir_p_0700(nested_under_file.as_os_str().as_bytes(), euid),
            libc::ENOTDIR
        );

        if euid != 0 {
            let ro_parent = dir.join("ro-parent");
            fs::create_dir(&ro_parent).unwrap();
            fs::set_permissions(&ro_parent, Permissions::from_mode(0o500)).unwrap();
            let nested_under_ro = ro_parent.join("sub/leaf");
            assert_eq!(
                mkdir_p_0700(nested_under_ro.as_os_str().as_bytes(), euid),
                libc::EACCES
            );
            fs::set_permissions(&ro_parent, Permissions::from_mode(0o700)).unwrap();
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
