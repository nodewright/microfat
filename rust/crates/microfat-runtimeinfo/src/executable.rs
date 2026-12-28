//! Payload-to-container outer executable resolution mirroring Go `runtimeinfo/executable.go`.
//!
//! Matching the running image's size and SHA-256 against the outer fat binary index
//! confirms payload-to-container consistency for dispatch discovery; it does not
//! authenticate a publisher or authorize privileged operations.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

use microfat_stub_core::format::{
    parse_trailer, parse_v2_index_all, INDEX_MAGIC_V2, MAX_PAYLOAD_SIZE, TRAILER_SIZE,
};
use microfat_stub_core::format_v3::{parse_v3_index_all, parse_v3_trailer, INDEX_MAGIC_V3};
use microfat_stub_core::policy::trim_ascii_bytes;
use microfat_stub_core::sha256::{decode_hex_digest, encode_hex_lower, Sha256};

use crate::parse::is_decimal_digits;
use crate::{
    ENV_CACHE_DIR, ENV_DISPATCH_MODE, ENV_EXEC_MODE, ENV_ORIGINAL_EXE, ENV_SELECTED_SHA256,
    ENV_SELECTED_SIZE, ENV_SELECTED_VARIANT,
};

const DELETED_SUFFIX: &str = " (deleted)";
const CACHE_DIR_UNSAFE_MODE_MASK: u32 = 0o022;
const CACHE_DIR_SPECIAL_MODE_MASK: u32 = 0o7000;
const SELF_EXE_PATH: &str = "/proc/self/exe";
const PROC_STATUS_PATH: &str = "/proc/self/status";
const HASH_BUF_SIZE: usize = 64 * 1024;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "x86",
        target_arch = "arm",
        target_arch = "riscv64"
    )
))]
const LINUX_O_NONBLOCK: i32 = 0o4000;

/// Describes how the running executable image was launched.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ExecutionOrigin {
    Native,
    Memfd,
    Cache,
}

impl ExecutionOrigin {
    /// Returns the lowercase origin label matching Go `runtimeinfo.ExecutionOrigin`.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Memfd => "memfd",
            Self::Cache => "cache",
        }
    }
}

/// Verified outer executable path and consistency metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedExecutable {
    pub path: PathBuf,
    pub origin: ExecutionOrigin,
    pub selected_variant: Option<String>,
    pub payload_sha256: Option<String>,
    pub payload_size: Option<u64>,
}

/// Errors produced by [`resolve_verified_executable`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExecutableError {
    InvalidExecutableHint(String),
    PayloadMismatch(String),
    InvalidContainer(String),
    Io(String),
}

impl fmt::Display for ExecutableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidExecutableHint(msg) => {
                write!(
                    f,
                    "runtimeinfo: invalid or missing outer executable hint: {msg}"
                )
            }
            Self::PayloadMismatch(msg) => {
                write!(
                    f,
                    "runtimeinfo: running payload does not match outer executable index: {msg}"
                )
            }
            Self::InvalidContainer(msg) => {
                write!(
                    f,
                    "runtimeinfo: outer executable is not a valid microfat container: {msg}"
                )
            }
            Self::Io(msg) => write!(f, "runtimeinfo: I/O error: {msg}"),
        }
    }
}

impl std::error::Error for ExecutableError {}

trait ResolverDeps {
    fn is_linux(&self) -> bool;
    fn host_arch(&self) -> &'static str;
    fn lookup_env(&self, key: &str) -> Option<OsString>;
    fn current_exe(&self) -> Result<PathBuf, ExecutableError>;
    fn canonicalize(&self, path: &Path) -> Result<PathBuf, ExecutableError>;
    fn read_link_self(&self) -> Result<PathBuf, ExecutableError>;
    fn is_regular_file(&self, path: &Path) -> Result<bool, ExecutableError>;
    fn same_file(&self, a: &Path, b: &Path) -> Result<bool, ExecutableError>;
    fn hash_self_exe(&self) -> Result<(u64, [u8; 32]), ExecutableError>;
    fn open_container(&self, path: &Path) -> Result<Box<dyn ReadSeek>, ExecutableError>;
    fn temp_dir(&self) -> PathBuf;
    fn current_dir(&self) -> Option<PathBuf>;
    fn euid(&self) -> Option<u32>;
    fn validate_cache_dir(&self, dir: &Path) -> bool;
}

trait ReadSeek: Read + Seek {}
impl<T: Read + Seek> ReadSeek for T {}

struct StdResolverDeps;

impl ResolverDeps for StdResolverDeps {
    fn is_linux(&self) -> bool {
        cfg!(target_os = "linux")
    }

    fn host_arch(&self) -> &'static str {
        match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            other => other,
        }
    }

    fn lookup_env(&self, key: &str) -> Option<OsString> {
        std::env::var_os(key)
    }

    fn current_exe(&self) -> Result<PathBuf, ExecutableError> {
        std::env::current_exe().map_err(|e| ExecutableError::Io(format!("current_exe: {e}")))
    }

    fn canonicalize(&self, path: &Path) -> Result<PathBuf, ExecutableError> {
        fs::canonicalize(path)
            .map_err(|e| ExecutableError::Io(format!("canonicalize {}: {e}", path.display())))
    }

    fn read_link_self(&self) -> Result<PathBuf, ExecutableError> {
        fs::read_link(SELF_EXE_PATH)
            .map_err(|e| ExecutableError::Io(format!("read_link {SELF_EXE_PATH}: {e}")))
    }

    fn is_regular_file(&self, path: &Path) -> Result<bool, ExecutableError> {
        let meta = fs::metadata(path)
            .map_err(|e| ExecutableError::Io(format!("metadata {}: {e}", path.display())))?;
        Ok(meta.is_file())
    }

    fn same_file(&self, a: &Path, b: &Path) -> Result<bool, ExecutableError> {
        same_file_impl(a, b)
    }

    fn hash_self_exe(&self) -> Result<(u64, [u8; 32]), ExecutableError> {
        let mut f = open_regular_nonblock(Path::new(SELF_EXE_PATH))?;
        hash_reader_bounded(&mut f)
    }

    fn open_container(&self, path: &Path) -> Result<Box<dyn ReadSeek>, ExecutableError> {
        let f = open_regular_nonblock(path)?;
        Ok(Box::new(f))
    }

    fn temp_dir(&self) -> PathBuf {
        std::env::temp_dir()
    }

    fn current_dir(&self) -> Option<PathBuf> {
        std::env::current_dir().ok()
    }

    fn euid(&self) -> Option<u32> {
        let status = fs::read_to_string(PROC_STATUS_PATH).ok()?;
        parse_proc_status_euid(&status)
    }

    fn validate_cache_dir(&self, dir: &Path) -> bool {
        let Some(euid) = self.euid() else {
            return false;
        };
        validate_cache_dir_security(dir, euid)
    }
}

/// Resolves the physical executable path for native or `microfat`-dispatched processes.
pub fn resolve_verified_executable() -> Result<VerifiedExecutable, ExecutableError> {
    resolve_verified_executable_with(&StdResolverDeps)
}

fn resolve_verified_executable_with<D: ResolverDeps>(
    deps: &D,
) -> Result<VerifiedExecutable, ExecutableError> {
    if !deps.is_linux() {
        return resolve_native_non_linux(deps);
    }
    let Ok(target) = deps.read_link_self() else {
        return resolve_native_non_linux(deps);
    };
    let origin = if is_memfd_exe_target(target.as_os_str()) {
        ExecutionOrigin::Memfd
    } else if is_inside_cache_exe_target(&target, deps) {
        ExecutionOrigin::Cache
    } else {
        return resolve_native_linux(deps);
    };
    resolve_dispatched_executable(origin, deps)
}

fn resolve_native_non_linux<D: ResolverDeps>(
    deps: &D,
) -> Result<VerifiedExecutable, ExecutableError> {
    let exe = deps.current_exe()?;
    let physical = deps.canonicalize(&exe).unwrap_or(exe);
    if !deps.is_regular_file(&physical)? {
        return Err(ExecutableError::InvalidContainer(format!(
            "{} is not a regular file",
            physical.display()
        )));
    }
    Ok(VerifiedExecutable {
        path: physical,
        origin: ExecutionOrigin::Native,
        selected_variant: None,
        payload_sha256: None,
        payload_size: None,
    })
}

fn resolve_native_linux<D: ResolverDeps>(deps: &D) -> Result<VerifiedExecutable, ExecutableError> {
    let exe = deps.current_exe()?;
    let physical = deps.canonicalize(&exe).map_err(|e| {
        ExecutableError::PayloadMismatch(format!("resolving {}: {e}", exe.display()))
    })?;
    let same = deps
        .same_file(Path::new(SELF_EXE_PATH), &physical)
        .map_err(|e| {
            ExecutableError::PayloadMismatch(format!("stat {}: {e}", physical.display()))
        })?;
    if !same {
        return Err(ExecutableError::PayloadMismatch(format!(
            "running image differs from {}",
            physical.display()
        )));
    }
    Ok(VerifiedExecutable {
        path: physical,
        origin: ExecutionOrigin::Native,
        selected_variant: None,
        payload_sha256: None,
        payload_size: None,
    })
}

struct DispatchHints {
    orig_exe: PathBuf,
    variant: String,
    size: u64,
    sha256: [u8; 32],
}

fn read_and_validate_hints<D: ResolverDeps>(
    origin: ExecutionOrigin,
    deps: &D,
) -> Result<DispatchHints, ExecutableError> {
    let orig_raw = deps.lookup_env(ENV_ORIGINAL_EXE).unwrap_or_default();
    let orig_exe = PathBuf::from(&orig_raw);
    if orig_raw.is_empty() || !orig_exe.is_absolute() {
        return Err(ExecutableError::InvalidExecutableHint(
            "missing or non-absolute MICROFAT_ORIGINAL_EXE".to_string(),
        ));
    }

    let mode_os = deps
        .lookup_env(ENV_DISPATCH_MODE)
        .filter(|s| !s.is_empty())
        .or_else(|| deps.lookup_env(ENV_EXEC_MODE))
        .unwrap_or_default();
    if mode_os.to_str() != Some(origin.as_str()) {
        return Err(ExecutableError::InvalidExecutableHint(format!(
            "dispatch mode {mode_os:?} does not match origin {:?}",
            origin.as_str()
        )));
    }

    let variant = deps
        .lookup_env(ENV_SELECTED_VARIANT)
        .and_then(|s| s.into_string().ok())
        .unwrap_or_default();
    if variant.trim().is_empty() {
        return Err(ExecutableError::InvalidExecutableHint(
            "missing MICROFAT_SELECTED_VARIANT".to_string(),
        ));
    }

    let size_os = deps.lookup_env(ENV_SELECTED_SIZE).unwrap_or_default();
    let size = size_os
        .to_str()
        .filter(|s| is_decimal_digits(s))
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&v| v > 0 && v <= MAX_PAYLOAD_SIZE)
        .ok_or_else(|| {
            ExecutableError::InvalidExecutableHint(format!(
                "invalid or out-of-bounds MICROFAT_SELECTED_SIZE {size_os:?}"
            ))
        })?;

    let sha_os = deps.lookup_env(ENV_SELECTED_SHA256).unwrap_or_default();
    let sha256 = sha_os
        .to_str()
        .and_then(|s| decode_hex_digest(s.as_bytes()))
        .ok_or_else(|| {
            ExecutableError::InvalidExecutableHint(format!(
                "invalid MICROFAT_SELECTED_SHA256 {sha_os:?}"
            ))
        })?;

    Ok(DispatchHints {
        orig_exe,
        variant,
        size,
        sha256,
    })
}

fn resolve_dispatched_executable<D: ResolverDeps>(
    origin: ExecutionOrigin,
    deps: &D,
) -> Result<VerifiedExecutable, ExecutableError> {
    let hints = read_and_validate_hints(origin, deps)?;
    let (actual_size, actual_digest) = deps.hash_self_exe()?;
    if actual_size != hints.size || actual_digest != hints.sha256 {
        return Err(ExecutableError::PayloadMismatch(format!(
            "/proc/self/exe ({actual_size} bytes) mismatches hints ({} bytes)",
            hints.size
        )));
    }

    let physical_orig = deps.canonicalize(&hints.orig_exe)?;
    let mut reader = deps.open_container(&physical_orig)?;
    let idx = read_container_index(&mut *reader)?;
    let host_arch = deps.host_arch();
    if idx.target_arch != host_arch {
        return Err(ExecutableError::InvalidContainer(format!(
            "container arch {:?} does not match host {:?}",
            idx.target_arch, host_arch
        )));
    }

    let want = normalize_variant_level(&hints.variant);
    let entry = idx
        .variants
        .into_iter()
        .find(|v| normalize_variant_level(&v.level) == want)
        .ok_or_else(|| {
            ExecutableError::PayloadMismatch(format!(
                "variant {:?} missing from {}",
                hints.variant,
                physical_orig.display()
            ))
        })?;

    if entry.uncompressed_size != actual_size || entry.sha256 != actual_digest {
        return Err(ExecutableError::PayloadMismatch(format!(
            "variant {:?} mismatches running image",
            entry.level
        )));
    }

    let hex_bytes = encode_hex_lower(&actual_digest);
    let hex_str = core::str::from_utf8(&hex_bytes)
        .map_err(|e| ExecutableError::Io(format!("hex utf8: {e}")))?
        .to_string();

    Ok(VerifiedExecutable {
        path: physical_orig,
        origin,
        selected_variant: Some(entry.level),
        payload_sha256: Some(hex_str),
        payload_size: Some(actual_size),
    })
}

struct ContainerVariant {
    level: String,
    uncompressed_size: u64,
    sha256: [u8; 32],
}

struct ContainerIndex {
    target_arch: String,
    variants: Vec<ContainerVariant>,
}

fn read_container_index(r: &mut dyn ReadSeek) -> Result<ContainerIndex, ExecutableError> {
    let total_size = r
        .seek(SeekFrom::End(0))
        .map_err(|e| ExecutableError::InvalidContainer(format!("seek end: {e}")))?;
    if total_size < TRAILER_SIZE as u64 {
        return Err(ExecutableError::InvalidContainer(format!(
            "file size {total_size} smaller than trailer"
        )));
    }
    let mut trailer = [0u8; TRAILER_SIZE];
    r.seek(SeekFrom::Start(total_size - TRAILER_SIZE as u64))
        .map_err(|e| ExecutableError::InvalidContainer(format!("seek trailer: {e}")))?;
    r.read_exact(&mut trailer)
        .map_err(|e| ExecutableError::InvalidContainer(format!("read trailer: {e}")))?;

    let v3_info = parse_v3_trailer(total_size, &trailer)
        .map_err(|e| ExecutableError::InvalidContainer(format!("trailer: {e:?}")))?;
    r.seek(SeekFrom::Start(v3_info.index_offset))
        .map_err(|e| ExecutableError::InvalidContainer(format!("seek index: {e}")))?;
    let mut raw_idx = vec![0u8; v3_info.index_size];
    r.read_exact(&mut raw_idx)
        .map_err(|e| ExecutableError::InvalidContainer(format!("read index: {e}")))?;

    if raw_idx.len() < 4 {
        return Err(ExecutableError::InvalidContainer(
            "truncated binary index".to_string(),
        ));
    }
    if Sha256::digest(&raw_idx) != v3_info.expected_index_sha256 {
        return Err(ExecutableError::InvalidContainer(
            "index SHA-256 checksum mismatch".to_string(),
        ));
    }

    match &raw_idx[..4] {
        m if m == INDEX_MAGIC_V2 => {
            let v2_info = parse_trailer(total_size, &trailer)
                .map_err(|e| ExecutableError::InvalidContainer(format!("v2 trailer: {e:?}")))?;
            let mut variants = Vec::new();
            let header = parse_v2_index_all(&raw_idx, v2_info.index_offset, |v| {
                variants.push(ContainerVariant {
                    level: String::from_utf8_lossy(v.level).into_owned(),
                    uncompressed_size: v.uncompressed_size,
                    sha256: v.sha256,
                });
            })
            .map_err(|e| ExecutableError::InvalidContainer(format!("v2 index: {e:?}")))?;
            Ok(ContainerIndex {
                target_arch: String::from_utf8_lossy(header.target_arch).into_owned(),
                variants,
            })
        }
        m if m == INDEX_MAGIC_V3 => {
            let mut variants = Vec::new();
            let parsed = parse_v3_index_all(&raw_idx, v3_info.index_offset, |v| {
                variants.push(ContainerVariant {
                    level: String::from_utf8_lossy(v.level).into_owned(),
                    uncompressed_size: v.uncompressed_size,
                    sha256: v.orig_sha256,
                });
            })
            .map_err(|e| ExecutableError::InvalidContainer(format!("v3 index: {e:?}")))?;
            Ok(ContainerIndex {
                target_arch: String::from_utf8_lossy(parsed.header.target_arch).into_owned(),
                variants,
            })
        }
        _ => Err(ExecutableError::InvalidContainer(
            "invalid binary index magic".to_string(),
        )),
    }
}

fn normalize_variant_level(level: &str) -> String {
    let trimmed = level.trim().to_ascii_lowercase();
    let stripped = trimmed
        .strip_prefix("amd64_")
        .or_else(|| trimmed.strip_prefix("arm64_"))
        .unwrap_or(&trimmed);
    if stripped == "x86_64" || stripped == "x86-64" {
        "v1".to_string()
    } else {
        stripped.to_string()
    }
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

#[cfg(unix)]
fn trim_ascii_os(s: &OsStr) -> OsString {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    OsString::from_vec(trim_ascii_bytes(s.as_bytes()).to_vec())
}

#[cfg(not(unix))]
fn trim_ascii_os(s: &OsStr) -> OsString {
    match s.to_str() {
        Some(t) => OsString::from(t.trim_matches(|c: char| c.is_ascii_whitespace())),
        None => s.to_os_string(),
    }
}

#[cfg(unix)]
fn strip_deleted_suffix_path(path: &Path) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    let stripped = bytes
        .strip_suffix(DELETED_SUFFIX.as_bytes())
        .unwrap_or(bytes);
    PathBuf::from(OsStr::from_bytes(stripped))
}

#[cfg(not(unix))]
fn strip_deleted_suffix_path(path: &Path) -> PathBuf {
    match path.to_str() {
        Some(s) => PathBuf::from(s.strip_suffix(DELETED_SUFFIX).unwrap_or(s)),
        None => path.to_path_buf(),
    }
}

fn is_memfd_exe_target(target: impl AsRef<OsStr>) -> bool {
    let Some(bytes) = os_str_bytes(target.as_ref()) else {
        return false;
    };
    let rest = if let Some(r) = bytes.strip_prefix(b"/memfd:") {
        r
    } else if let Some(r) = bytes.strip_prefix(b"memfd:") {
        r
    } else {
        return false;
    };
    let Some(name) = rest.strip_suffix(DELETED_SUFFIX.as_bytes()) else {
        return false;
    };
    !name.is_empty() && !name.contains(&b'/') && !name.contains(&0)
}

fn is_lower_hex_sha256(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn eval_ancestor_symlinks<D: ResolverDeps>(path: &Path, deps: &D) -> PathBuf {
    if let Ok(canon) = deps.canonicalize(path) {
        return canon;
    }
    if let (Some(parent), Some(base)) = (path.parent(), path.file_name()) {
        if let Ok(canon_parent) = deps.canonicalize(parent) {
            return canon_parent.join(base);
        }
    }
    path.to_path_buf()
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if path.is_absolute() {
                    out.pop();
                    if out.as_os_str().is_empty() {
                        out.push(Path::new("/"));
                    }
                } else if out.as_os_str().is_empty()
                    || matches!(
                        out.components().next_back(),
                        Some(Component::ParentDir | Component::Prefix(_))
                    )
                {
                    out.push(comp.as_os_str());
                } else {
                    out.pop();
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() && path.is_absolute() {
        return PathBuf::from("/");
    }
    out
}

fn resolve_candidate_root<D: ResolverDeps>(raw: &OsStr, deps: &D) -> Option<PathBuf> {
    let p = Path::new(raw);
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        deps.current_dir()?.join(p)
    };
    Some(normalize_lexical_path(&abs))
}

fn candidate_cache_roots<D: ResolverDeps>(deps: &D) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(env_dir) = deps.lookup_env(ENV_CACHE_DIR) {
        let trimmed = trim_ascii_os(&env_dir);
        if !trimmed.is_empty() {
            if let Some(root) = resolve_candidate_root(&trimmed, deps) {
                roots.push(root);
            }
        }
    }
    let xdg = deps
        .lookup_env("XDG_CACHE_HOME")
        .map(|s| trim_ascii_os(&s))
        .filter(|s| !s.is_empty());
    if let Some(trimmed) = xdg {
        if let Some(base) = resolve_candidate_root(&trimmed, deps) {
            roots.push(normalize_lexical_path(&base.join("microfat")));
        }
    } else if let Some(home) = deps.lookup_env("HOME") {
        let trimmed = trim_ascii_os(&home);
        let home_path = Path::new(&trimmed);
        if !trimmed.is_empty() && home_path.is_absolute() {
            roots.push(normalize_lexical_path(
                &home_path.join(".cache").join("microfat"),
            ));
        }
    }
    if let Some(euid) = deps.euid() {
        let tmp_raw = deps.temp_dir();
        let tmp_trimmed = trim_ascii_os(tmp_raw.as_os_str());
        let tmp_path = PathBuf::from(&tmp_trimmed);
        let tmp_root = if !tmp_trimmed.is_empty() && tmp_path.is_absolute() {
            tmp_path
        } else {
            PathBuf::from("/tmp")
        };
        roots.push(normalize_lexical_path(
            &tmp_root.join(format!(".microfat-{euid}")),
        ));
    }
    roots
}

fn is_inside_cache_exe_target<D: ResolverDeps>(target: impl AsRef<Path>, deps: &D) -> bool {
    let raw_target = strip_deleted_suffix_path(target.as_ref());
    let target_abs = normalize_lexical_path(&eval_ancestor_symlinks(&raw_target, deps));
    let Some(base) = target_abs.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    if !is_lower_hex_sha256(base) {
        return false;
    }

    for root in candidate_cache_roots(deps) {
        let root = normalize_lexical_path(&root);
        if root == Path::new("/") || !root.is_absolute() {
            continue;
        }
        if !deps.validate_cache_dir(&root) {
            continue;
        }
        let canon_root = normalize_lexical_path(&eval_ancestor_symlinks(&root, deps));
        if canon_root == Path::new("/") {
            continue;
        }
        if let Ok(rel) = target_abs.strip_prefix(&canon_root) {
            let mut comps = rel.components();
            if matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none() {
                return true;
            }
        }
    }
    false
}

/// Parses the effective UID (second column of `Uid:`) from Linux `/proc/self/status`.
pub fn parse_proc_status_euid(status_text: &str) -> Option<u32> {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().nth(1)?.parse::<u32>().ok();
        }
    }
    None
}

fn hash_reader_bounded(reader: &mut dyn Read) -> Result<(u64, [u8; 32]), ExecutableError> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; HASH_BUF_SIZE];
    let mut total = 0u64;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| ExecutableError::Io(format!("hashing {SELF_EXE_PATH}: {e}")))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_PAYLOAD_SIZE {
            return Err(ExecutableError::PayloadMismatch(format!(
                "running image exceeds {MAX_PAYLOAD_SIZE} bytes"
            )));
        }
        hasher.update(&buf[..n]);
    }
    Ok((total, hasher.finalize()))
}

fn open_regular_nonblock(path: &Path) -> Result<File, ExecutableError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "x86",
            target_arch = "arm",
            target_arch = "riscv64"
        )
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(LINUX_O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| ExecutableError::Io(format!("open {}: {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| ExecutableError::Io(format!("stat {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(ExecutableError::InvalidContainer(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    Ok(file)
}

#[cfg(unix)]
fn same_file_impl(a: &Path, b: &Path) -> Result<bool, ExecutableError> {
    use std::os::unix::fs::MetadataExt;
    let ma =
        fs::metadata(a).map_err(|e| ExecutableError::Io(format!("stat {}: {e}", a.display())))?;
    let mb =
        fs::metadata(b).map_err(|e| ExecutableError::Io(format!("stat {}: {e}", b.display())))?;
    Ok(ma.dev() == mb.dev() && ma.ino() == mb.ino())
}

#[cfg(not(unix))]
fn same_file_impl(a: &Path, b: &Path) -> Result<bool, ExecutableError> {
    Ok(a == b)
}

#[cfg(unix)]
fn validate_cache_dir_security(dir: &Path, euid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    let ft = meta.file_type();
    if ft.is_symlink() || !ft.is_dir() {
        return false;
    }
    let mode = meta.mode();
    if (mode & CACHE_DIR_UNSAFE_MODE_MASK) != 0 || (mode & CACHE_DIR_SPECIAL_MODE_MASK) != 0 {
        return false;
    }
    meta.uid() == euid
}

#[cfg(not(unix))]
fn validate_cache_dir_security(_dir: &Path, _euid: u32) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use microfat_stub_core::format::{FORMAT_VERSION_2, TRAILER_MAGIC};
    use microfat_stub_core::format_v3::{FORMAT_VERSION_3, V3_MACHINE_X86_64};
    use std::collections::BTreeMap;
    use std::io::Cursor;

    fn build_v2_container(arch: &str, level: &str, payload: &[u8]) -> (Vec<u8>, [u8; 32]) {
        let digest = Sha256::digest(payload);
        let hex_bytes = encode_hex_lower(&digest);
        let mut buf = Vec::from(payload);
        let index_offset = buf.len() as u64;

        let mut idx = Vec::new();
        idx.extend_from_slice(INDEX_MAGIC_V2);
        idx.extend_from_slice(&FORMAT_VERSION_2.to_le_bytes());
        idx.extend_from_slice(&1_700_000_000i64.to_le_bytes());
        idx.extend_from_slice(&0i64.to_le_bytes());
        idx.extend_from_slice(&0i64.to_le_bytes());
        idx.extend_from_slice(&0u32.to_le_bytes());
        idx.push(0); // dict sha len
        idx.push(5);
        idx.extend_from_slice(b"linux");
        idx.push(arch.len() as u8);
        idx.extend_from_slice(arch.as_bytes());
        idx.extend_from_slice(&3u16.to_le_bytes());
        idx.extend_from_slice(b"app");
        idx.extend_from_slice(&1u16.to_le_bytes());
        idx.push(level.len() as u8);
        idx.extend_from_slice(level.as_bytes());
        idx.extend_from_slice(&0i64.to_le_bytes());
        idx.extend_from_slice(&(payload.len() as i64).to_le_bytes());
        idx.extend_from_slice(&(payload.len() as i64).to_le_bytes());
        idx.push(64);
        idx.extend_from_slice(&hex_bytes);
        idx.push(4);
        idx.extend_from_slice(b"none");

        append_trailer(&mut buf, &idx, index_offset);
        (buf, digest)
    }

    fn build_v3_container(arch: &str, level: &str, payload: &[u8]) -> (Vec<u8>, [u8; 32]) {
        let digest = Sha256::digest(payload);
        let mut buf = Vec::from(payload);
        let index_offset = buf.len() as u64;

        let mut idx = Vec::new();
        idx.extend_from_slice(INDEX_MAGIC_V3);
        idx.extend_from_slice(&FORMAT_VERSION_3.to_le_bytes());
        idx.extend_from_slice(&3u16.to_le_bytes());
        idx.extend_from_slice(b"app");
        idx.push(5);
        idx.extend_from_slice(b"linux");
        idx.push(arch.len() as u8);
        idx.extend_from_slice(arch.as_bytes());
        idx.extend_from_slice(&1_700_000_000u64.to_le_bytes());
        idx.extend_from_slice(&V3_MACHINE_X86_64.to_le_bytes());
        idx.push(0); // flags (no dict)
        idx.extend_from_slice(&1u32.to_le_bytes()); // block_count
        idx.extend_from_slice(&0u64.to_le_bytes());
        idx.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        idx.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        idx.push(0); // codec none
        idx.extend_from_slice(&digest);
        idx.extend_from_slice(&1u32.to_le_bytes()); // variant_count
        idx.push(level.len() as u8);
        idx.extend_from_slice(level.as_bytes());
        idx.push(0); // v_flags
        idx.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        idx.extend_from_slice(&digest);
        idx.extend_from_slice(&0u32.to_le_bytes()); // exec_range_count
        idx.extend_from_slice(&1u32.to_le_bytes()); // extent_count
        idx.extend_from_slice(&0u32.to_le_bytes());
        idx.extend_from_slice(&0u64.to_le_bytes());
        idx.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        idx.push(0); // extent flags

        append_trailer(&mut buf, &idx, index_offset);
        (buf, digest)
    }

    fn append_trailer(buf: &mut Vec<u8>, idx: &[u8], index_offset: u64) {
        let idx_hash = Sha256::digest(idx);
        buf.extend_from_slice(idx);
        buf.extend_from_slice(&index_offset.to_le_bytes());
        buf.extend_from_slice(&(idx.len() as u64).to_le_bytes());
        buf.extend_from_slice(&idx_hash);
        buf.extend_from_slice(TRAILER_MAGIC);
    }

    struct FakeDeps {
        linux: bool,
        arch: &'static str,
        env: BTreeMap<String, OsString>,
        self_link: Result<PathBuf, ExecutableError>,
        current_exe: PathBuf,
        is_reg: bool,
        same: bool,
        self_hash: (u64, [u8; 32]),
        container: Vec<u8>,
        valid_cache_dir: bool,
        fail_canon: bool,
        fail_same: bool,
        rel_tmp: bool,
    }

    impl ResolverDeps for FakeDeps {
        fn is_linux(&self) -> bool {
            self.linux
        }
        fn host_arch(&self) -> &'static str {
            self.arch
        }
        fn lookup_env(&self, key: &str) -> Option<OsString> {
            self.env.get(key).cloned()
        }
        fn current_exe(&self) -> Result<PathBuf, ExecutableError> {
            Ok(self.current_exe.clone())
        }
        fn canonicalize(&self, path: &Path) -> Result<PathBuf, ExecutableError> {
            if self.fail_canon {
                Err(ExecutableError::Io(format!("no {}", path.display())))
            } else {
                Ok(path.to_path_buf())
            }
        }
        fn read_link_self(&self) -> Result<PathBuf, ExecutableError> {
            self.self_link.clone()
        }
        fn is_regular_file(&self, _path: &Path) -> Result<bool, ExecutableError> {
            Ok(self.is_reg)
        }
        fn same_file(&self, _a: &Path, _b: &Path) -> Result<bool, ExecutableError> {
            if self.fail_same {
                Err(ExecutableError::Io("stat err".to_string()))
            } else {
                Ok(self.same)
            }
        }
        fn hash_self_exe(&self) -> Result<(u64, [u8; 32]), ExecutableError> {
            Ok(self.self_hash)
        }
        fn open_container(&self, _path: &Path) -> Result<Box<dyn ReadSeek>, ExecutableError> {
            Ok(Box::new(Cursor::new(self.container.clone())))
        }
        fn temp_dir(&self) -> PathBuf {
            if let Some(tmp) = self.env.get("TMPDIR") {
                return PathBuf::from(tmp);
            }
            if self.rel_tmp {
                PathBuf::from("relative-tmp")
            } else {
                PathBuf::from("/tmp")
            }
        }
        fn current_dir(&self) -> Option<PathBuf> {
            Some(PathBuf::from("/work"))
        }
        fn euid(&self) -> Option<u32> {
            Some(1000)
        }
        fn validate_cache_dir(&self, _dir: &Path) -> bool {
            self.valid_cache_dir
        }
    }

    fn base_env(
        orig: &str,
        mode: &str,
        variant: &str,
        size: usize,
        digest: &[u8; 32],
    ) -> BTreeMap<String, OsString> {
        let hex = core::str::from_utf8(&encode_hex_lower(digest))
            .unwrap()
            .to_string();
        [
            (ENV_ORIGINAL_EXE, OsString::from(orig)),
            (ENV_DISPATCH_MODE, OsString::from(mode)),
            (ENV_SELECTED_VARIANT, OsString::from(variant)),
            (ENV_SELECTED_SIZE, OsString::from(size.to_string())),
            (ENV_SELECTED_SHA256, OsString::from(hex)),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
    }

    #[test]
    fn resolves_v2_memfd_and_v3_cache_and_rejects_mismatches() {
        let payload = b"synthetic-elf-payload-bytes";
        let (v2_bytes, digest) = build_v2_container("amd64", "v3", payload);
        let deps = FakeDeps {
            linux: true,
            arch: "amd64",
            env: base_env("/opt/app", "memfd", "amd64_v3", payload.len(), &digest),
            self_link: Ok(PathBuf::from("/memfd:microfat_payload (deleted)")),
            current_exe: PathBuf::from("/memfd:microfat_payload (deleted)"),
            is_reg: true,
            same: true,
            self_hash: (payload.len() as u64, digest),
            container: v2_bytes.clone(),
            valid_cache_dir: true,
            fail_canon: false,
            fail_same: false,
            rel_tmp: false,
        };
        let resolved = resolve_verified_executable_with(&deps).unwrap();
        assert_eq!(resolved.origin, ExecutionOrigin::Memfd);
        assert_eq!(resolved.path, PathBuf::from("/opt/app"));
        assert_eq!(resolved.selected_variant.as_deref(), Some("v3"));
        assert_eq!(resolved.payload_size, Some(payload.len() as u64));

        let (v3_bytes, digest_v3) = build_v3_container("amd64", "v1", payload);
        let cache_file = format!("/cache/{}", "a".repeat(64));
        let mut cache_env = base_env("/opt/app-v3", "cache", "x86-64", payload.len(), &digest_v3);
        cache_env.insert(ENV_CACHE_DIR.to_string(), OsString::from("/cache"));
        let cache_deps = FakeDeps {
            env: cache_env,
            self_link: Ok(PathBuf::from(cache_file)),
            self_hash: (payload.len() as u64, digest_v3),
            container: v3_bytes,
            ..deps
        };
        let resolved_v3 = resolve_verified_executable_with(&cache_deps).unwrap();
        assert_eq!(resolved_v3.origin, ExecutionOrigin::Cache);
        assert_eq!(resolved_v3.selected_variant.as_deref(), Some("v1"));

        // Wrong arch, missing variant, size/hash mismatch, and bad hints.
        let mut wrong_arch = FakeDeps {
            linux: true,
            arch: "arm64",
            env: base_env("/opt/app", "memfd", "v3", payload.len(), &digest),
            self_link: Ok(PathBuf::from("/memfd:x (deleted)")),
            current_exe: PathBuf::from("/opt/app"),
            is_reg: true,
            same: true,
            self_hash: (payload.len() as u64, digest),
            container: v2_bytes,
            valid_cache_dir: true,
            fail_canon: false,
            fail_same: false,
            rel_tmp: false,
        };
        assert!(matches!(
            resolve_verified_executable_with(&wrong_arch),
            Err(ExecutableError::InvalidContainer(_))
        ));

        wrong_arch.arch = "amd64";
        wrong_arch
            .env
            .insert(ENV_SELECTED_VARIANT.to_string(), OsString::from("v4"));
        assert!(matches!(
            resolve_verified_executable_with(&wrong_arch),
            Err(ExecutableError::PayloadMismatch(_))
        ));

        wrong_arch.env = base_env("/opt/app", "memfd", "v3", payload.len(), &digest);
        wrong_arch.self_hash = (payload.len() as u64 + 1, digest);
        assert!(matches!(
            resolve_verified_executable_with(&wrong_arch),
            Err(ExecutableError::PayloadMismatch(_))
        ));

        wrong_arch
            .env
            .insert(ENV_ORIGINAL_EXE.to_string(), OsString::from("relative/app"));
        assert!(matches!(
            resolve_verified_executable_with(&wrong_arch),
            Err(ExecutableError::InvalidExecutableHint(_))
        ));

        wrong_arch.env = base_env("/opt/app", "cache", "v3", payload.len(), &digest);
        assert!(matches!(
            resolve_verified_executable_with(&wrong_arch),
            Err(ExecutableError::InvalidExecutableHint(_))
        ));

        wrong_arch.env = base_env("/opt/app", "memfd", "", payload.len(), &digest);
        assert!(matches!(
            resolve_verified_executable_with(&wrong_arch),
            Err(ExecutableError::InvalidExecutableHint(_))
        ));

        wrong_arch.env = base_env("/opt/app", "memfd", "v3", 0, &digest);
        assert!(matches!(
            resolve_verified_executable_with(&wrong_arch),
            Err(ExecutableError::InvalidExecutableHint(_))
        ));

        wrong_arch
            .env
            .insert(ENV_SELECTED_SIZE.to_string(), OsString::from("1"));
        wrong_arch
            .env
            .insert(ENV_SELECTED_SHA256.to_string(), OsString::from("bad"));
        assert!(matches!(
            resolve_verified_executable_with(&wrong_arch),
            Err(ExecutableError::InvalidExecutableHint(_))
        ));
    }

    #[test]
    fn resolves_native_modes_and_validates_errors_and_helpers() {
        let mut deps = FakeDeps {
            linux: false,
            arch: "amd64",
            env: BTreeMap::new(),
            self_link: Err(ExecutableError::Io("unsupported".to_string())),
            current_exe: PathBuf::from("/usr/bin/native"),
            is_reg: true,
            same: true,
            self_hash: (0, [0u8; 32]),
            container: Vec::new(),
            valid_cache_dir: false,
            fail_canon: false,
            fail_same: false,
            rel_tmp: false,
        };
        assert_eq!(
            resolve_verified_executable_with(&deps).unwrap().origin,
            ExecutionOrigin::Native
        );

        deps.is_reg = false;
        assert!(matches!(
            resolve_verified_executable_with(&deps),
            Err(ExecutableError::InvalidContainer(_))
        ));

        deps.linux = true;
        deps.is_reg = true;
        deps.self_link = Ok(PathBuf::from("/usr/bin/native"));
        assert_eq!(
            resolve_verified_executable_with(&deps).unwrap().origin,
            ExecutionOrigin::Native
        );

        deps.same = false;
        assert!(matches!(
            resolve_verified_executable_with(&deps),
            Err(ExecutableError::PayloadMismatch(_))
        ));

        assert!(is_memfd_exe_target("memfd:payload (deleted)"));
        assert!(!is_memfd_exe_target("/memfd:a/b (deleted)"));
        assert!(!is_memfd_exe_target("/memfd: (deleted)"));
        assert!(!is_memfd_exe_target("/memfd:payload"));
        assert!(!is_inside_cache_exe_target("/cache/not-sha", &deps));
        assert_eq!(
            parse_proc_status_euid("Name:\tapp\nUid:\t1000\t1001\t1001\t1001\n"),
            Some(1001)
        );
        assert_eq!(parse_proc_status_euid("Name:\tapp\n"), None);
        assert!(ExecutableError::InvalidExecutableHint("m".into())
            .to_string()
            .contains("m"));
        assert!(ExecutableError::PayloadMismatch("m".into())
            .to_string()
            .contains("m"));
        assert!(ExecutableError::InvalidContainer("m".into())
            .to_string()
            .contains("m"));
        assert!(ExecutableError::Io("m".into()).to_string().contains("m"));

        // Corrupt container checksum, bad index magic, and short trailer.
        assert!(matches!(
            read_container_index(&mut Cursor::new(b"short")),
            Err(ExecutableError::InvalidContainer(_))
        ));
        let (mut bad_cksum, _) = build_v2_container("amd64", "v1", b"abc");
        let len = bad_cksum.len();
        bad_cksum[len - TRAILER_SIZE - 1] ^= 0xff;
        assert!(matches!(
            read_container_index(&mut Cursor::new(bad_cksum)),
            Err(ExecutableError::InvalidContainer(_))
        ));

        let mut bad_magic = b"payload".to_vec();
        let bad_idx_off = bad_magic.len() as u64;
        append_trailer(&mut bad_magic, b"BADM1234", bad_idx_off);
        assert!(matches!(
            read_container_index(&mut Cursor::new(bad_magic)),
            Err(ExecutableError::InvalidContainer(_))
        ));

        // Hints fall back to MICROFAT_EXEC_MODE when MICROFAT_DISPATCH_MODE is absent.
        let mut fallback_deps = FakeDeps {
            linux: true,
            arch: "amd64",
            env: base_env("/opt/app", "memfd", "v1", 3, &Sha256::digest(b"abc")),
            self_link: Ok(PathBuf::from("/memfd:x (deleted)")),
            current_exe: PathBuf::from("/opt/app"),
            is_reg: true,
            same: true,
            self_hash: (3, Sha256::digest(b"abc")),
            container: Vec::new(),
            valid_cache_dir: true,
            fail_canon: false,
            fail_same: false,
            rel_tmp: false,
        };
        fallback_deps.env.remove(ENV_DISPATCH_MODE);
        fallback_deps
            .env
            .insert(ENV_EXEC_MODE.to_string(), OsString::from("memfd"));
        let h = read_and_validate_hints(ExecutionOrigin::Memfd, &fallback_deps).unwrap();
        assert_eq!(h.variant, "v1");
        assert_eq!(ExecutionOrigin::Native.as_str(), "native");

        let mut c = Cursor::new(b"hello world");
        let (n, d) = hash_reader_bounded(&mut c).unwrap();
        assert_eq!(n, 11);
        assert_eq!(d, Sha256::digest(b"hello world"));

        // Non-digit size hint, mismatched entry digest, bad v2/v3 index bodies, and readlink Err fallback.
        fallback_deps
            .env
            .insert(ENV_SELECTED_SIZE.to_string(), OsString::from("abc"));
        assert!(matches!(
            read_and_validate_hints(ExecutionOrigin::Memfd, &fallback_deps),
            Err(ExecutableError::InvalidExecutableHint(_))
        ));

        let (v2_other, _) = build_v2_container("amd64", "v1", b"different");
        let (other_sz, other_dig) = (3u64, Sha256::digest(b"abc"));
        let mismatch_deps = FakeDeps {
            linux: true,
            arch: "amd64",
            env: base_env("/opt/app", "memfd", "v1", other_sz as usize, &other_dig),
            self_link: Ok(PathBuf::from("/memfd:x (deleted)")),
            current_exe: PathBuf::from("/opt/app"),
            is_reg: true,
            same: true,
            self_hash: (other_sz, other_dig),
            container: v2_other,
            valid_cache_dir: true,
            fail_canon: false,
            fail_same: false,
            rel_tmp: false,
        };
        assert!(matches!(
            resolve_verified_executable_with(&mismatch_deps),
            Err(ExecutableError::PayloadMismatch(_))
        ));

        let mut bad_v2 = b"x".to_vec();
        append_trailer(&mut bad_v2, INDEX_MAGIC_V2, 1);
        assert!(matches!(
            read_container_index(&mut Cursor::new(bad_v2)),
            Err(ExecutableError::InvalidContainer(_))
        ));
        let mut bad_v3 = b"x".to_vec();
        append_trailer(&mut bad_v3, INDEX_MAGIC_V3, 1);
        assert!(matches!(
            read_container_index(&mut Cursor::new(bad_v3)),
            Err(ExecutableError::InvalidContainer(_))
        ));

        deps.linux = true;
        deps.self_link = Err(ExecutableError::Io("no proc".to_string()));
        deps.same = true;
        assert_eq!(
            resolve_verified_executable_with(&deps).unwrap().origin,
            ExecutionOrigin::Native
        );

        let mut err_deps = FakeDeps {
            linux: true,
            arch: "amd64",
            env: [("XDG_CACHE_HOME".to_string(), OsString::from(" "))]
                .into_iter()
                .collect(),
            self_link: Ok(PathBuf::from("/missing")),
            current_exe: PathBuf::from("/missing"),
            is_reg: true,
            same: true,
            self_hash: (0, [0u8; 32]),
            container: Vec::new(),
            valid_cache_dir: true,
            fail_canon: true,
            fail_same: true,
            rel_tmp: true,
        };
        assert!(matches!(
            resolve_native_linux(&err_deps),
            Err(ExecutableError::PayloadMismatch(_))
        ));
        err_deps.fail_canon = false;
        assert!(matches!(
            resolve_native_linux(&err_deps),
            Err(ExecutableError::PayloadMismatch(_))
        ));
        err_deps.fail_canon = true;
        assert_eq!(
            eval_ancestor_symlinks(Path::new("/a/b"), &err_deps),
            PathBuf::from("/a/b")
        );
        assert!(candidate_cache_roots(&err_deps).contains(&PathBuf::from("/tmp/.microfat-1000")));
        assert!(!is_inside_cache_exe_target(
            format!("/tmp/.microfat-1000/sub/{}", "0".repeat(64)),
            &err_deps
        ));
    }

    #[test]
    fn cache_root_fallback_and_validation() {
        let mut deps = FakeDeps {
            linux: true,
            arch: "amd64",
            env: [("HOME".to_string(), OsString::from("/home/u"))]
                .into_iter()
                .collect(),
            self_link: Ok(PathBuf::from("/home/u/.cache/microfat")),
            current_exe: PathBuf::from("/bin/x"),
            is_reg: true,
            same: true,
            self_hash: (0, [0u8; 32]),
            container: Vec::new(),
            valid_cache_dir: true,
            fail_canon: false,
            fail_same: false,
            rel_tmp: false,
        };
        let entry = format!("/home/u/.cache/microfat/{}", "0".repeat(64));
        assert!(is_inside_cache_exe_target(&entry, &deps));

        deps.env
            .insert("XDG_CACHE_HOME".to_string(), OsString::from("/xdg"));
        let xdg_entry = format!("/xdg/microfat/{}", "0".repeat(64));
        assert!(is_inside_cache_exe_target(&xdg_entry, &deps));
        assert!(!is_inside_cache_exe_target(&entry, &deps));

        // Root "/" (including non-normalized "//", "/.", "/tmp/..") and invalid cache dirs are skipped.
        for bad_root in ["/", "//", "/.", "/tmp/.."] {
            deps.env
                .insert(ENV_CACHE_DIR.to_string(), OsString::from(bad_root));
            assert!(
                !is_inside_cache_exe_target(format!("/{}", "0".repeat(64)), &deps),
                "expected {bad_root} to be rejected"
            );
        }
        // Empty/whitespace XDG_CACHE_HOME falls back to $HOME/.cache/microfat.
        deps.env.remove(ENV_CACHE_DIR);
        deps.env
            .insert("XDG_CACHE_HOME".to_string(), OsString::from(""));
        assert!(is_inside_cache_exe_target(&entry, &deps));
        deps.env
            .insert("XDG_CACHE_HOME".to_string(), OsString::from("   "));
        assert!(is_inside_cache_exe_target(&entry, &deps));

        // Relative MICROFAT_CACHE_DIR resolves against current_dir() ("/work").
        deps.env
            .insert(ENV_CACHE_DIR.to_string(), OsString::from("./cache"));
        assert!(is_inside_cache_exe_target(
            format!("/work/cache/{}", "0".repeat(64)),
            &deps
        ));

        deps.env
            .insert("XDG_CACHE_HOME".to_string(), OsString::from("/xdg"));
        deps.env.remove(ENV_CACHE_DIR);
        deps.valid_cache_dir = false;
        assert!(!is_inside_cache_exe_target(&xdg_entry, &deps));
        assert_eq!(
            normalize_lexical_path(Path::new("/tmp/symlink/")),
            PathBuf::from("/tmp/symlink")
        );
        assert_eq!(
            normalize_lexical_path(Path::new("/tmp/a/../b/.")),
            PathBuf::from("/tmp/b")
        );
        assert_eq!(
            normalize_lexical_path(Path::new("/tmp/..")),
            PathBuf::from("/")
        );
        assert_eq!(normalize_lexical_path(Path::new("//.")), PathBuf::from("/"));
        assert_eq!(
            normalize_lexical_path(Path::new("../../a")),
            PathBuf::from("../../a")
        );
        assert_eq!(
            normalize_lexical_path(Path::new("a/../../b")),
            PathBuf::from("../b")
        );
        assert_eq!(
            normalize_lexical_path(Path::new("/../../a")),
            PathBuf::from("/a")
        );
        assert_eq!(
            normalize_lexical_path(Path::new("../..")),
            PathBuf::from("../..")
        );
        assert_eq!(
            normalize_lexical_path(Path::new("a/../..")),
            PathBuf::from("..")
        );

        // Whitespace-padded TMPDIR, MICROFAT_CACHE_DIR, XDG_CACHE_HOME, and HOME.
        deps.valid_cache_dir = true;
        deps.env.remove("XDG_CACHE_HOME");
        deps.env.remove("HOME");
        deps.env
            .insert("TMPDIR".to_string(), OsString::from("  \t/var/tmp \n"));
        assert!(is_inside_cache_exe_target(
            format!("/var/tmp/.microfat-1000/{}", "0".repeat(64)),
            &deps
        ));
        deps.env
            .insert("TMPDIR".to_string(), OsString::from("   \t\n "));
        assert!(is_inside_cache_exe_target(
            format!("/tmp/.microfat-1000/{}", "0".repeat(64)),
            &deps
        ));
        deps.env
            .insert("TMPDIR".to_string(), OsString::from("  relative/tmp  "));
        assert!(is_inside_cache_exe_target(
            format!("/tmp/.microfat-1000/{}", "0".repeat(64)),
            &deps
        ));
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_paths_classify_accurately_across_memfd_and_cache_dispatch() {
        use std::os::unix::ffi::OsStringExt;

        let payload = b"non-utf8-path-payload";
        let (v3_bytes, digest) = build_v3_container("amd64", "v3", payload);
        let non_utf8_orig = OsString::from_vec(b"/opt/\xff/app".to_vec());
        let non_utf8_memfd = OsString::from_vec(b"/memfd:\xffpayload (deleted)".to_vec());
        let mut memfd_env = base_env("/unused", "memfd", "v3", payload.len(), &digest);
        memfd_env.insert(ENV_ORIGINAL_EXE.to_string(), non_utf8_orig.clone());

        let memfd_deps = FakeDeps {
            linux: true,
            arch: "amd64",
            env: memfd_env,
            self_link: Ok(PathBuf::from(non_utf8_memfd)),
            current_exe: PathBuf::from("/proc/self/exe"),
            is_reg: true,
            same: true,
            self_hash: (payload.len() as u64, digest),
            container: v3_bytes.clone(),
            valid_cache_dir: true,
            fail_canon: false,
            fail_same: false,
            rel_tmp: false,
        };
        let resolved_memfd = resolve_verified_executable_with(&memfd_deps).unwrap();
        assert_eq!(resolved_memfd.origin, ExecutionOrigin::Memfd);
        assert_eq!(resolved_memfd.path, PathBuf::from(&non_utf8_orig));

        // Non-UTF-8 MICROFAT_CACHE_DIR + non-UTF-8 /proc/self/exe parent + non-UTF-8 MICROFAT_ORIGINAL_EXE.
        let non_utf8_cache_dir = OsString::from_vec(b"  /var/cache/\xff_dir \t".to_vec());
        let mut cache_target_bytes = b"/var/cache/\xff_dir/".to_vec();
        cache_target_bytes.extend_from_slice(b"b".repeat(64).as_slice());
        cache_target_bytes.extend_from_slice(b" (deleted)");
        let non_utf8_cache_target = PathBuf::from(OsString::from_vec(cache_target_bytes));

        let mut cache_env = base_env("/unused", "cache", "v3", payload.len(), &digest);
        cache_env.insert(ENV_ORIGINAL_EXE.to_string(), non_utf8_orig.clone());
        cache_env.insert(ENV_CACHE_DIR.to_string(), non_utf8_cache_dir);

        let cache_deps = FakeDeps {
            env: cache_env,
            self_link: Ok(non_utf8_cache_target),
            container: v3_bytes.clone(),
            ..memfd_deps
        };
        let resolved_cache = resolve_verified_executable_with(&cache_deps).unwrap();
        assert_eq!(resolved_cache.origin, ExecutionOrigin::Cache);
        assert_eq!(resolved_cache.path, PathBuf::from(&non_utf8_orig));

        // Non-UTF-8 XDG_CACHE_HOME, HOME, and TMPDIR.
        let non_utf8_xdg = OsString::from_vec(b"\t/xdg/\xff ".to_vec());
        let mut xdg_target = b"/xdg/\xff/microfat/".to_vec();
        xdg_target.extend_from_slice(b"c".repeat(64).as_slice());
        let xdg_deps = FakeDeps {
            env: [("XDG_CACHE_HOME".to_string(), non_utf8_xdg)]
                .into_iter()
                .collect(),
            self_link: Ok(PathBuf::from("/unused")),
            container: Vec::new(),
            ..cache_deps
        };
        assert!(is_inside_cache_exe_target(
            PathBuf::from(OsString::from_vec(xdg_target)),
            &xdg_deps
        ));

        let non_utf8_home = OsString::from_vec(b" /home/\xff\n".to_vec());
        let mut home_target = b"/home/\xff/.cache/microfat/".to_vec();
        home_target.extend_from_slice(b"d".repeat(64).as_slice());
        let home_deps = FakeDeps {
            env: [("HOME".to_string(), non_utf8_home)].into_iter().collect(),
            ..xdg_deps
        };
        assert!(is_inside_cache_exe_target(
            PathBuf::from(OsString::from_vec(home_target)),
            &home_deps
        ));

        let non_utf8_tmp = OsString::from_vec(b" /tmp/\xff_tmp ".to_vec());
        let mut tmp_target = b"/tmp/\xff_tmp/.microfat-1000/".to_vec();
        tmp_target.extend_from_slice(b"e".repeat(64).as_slice());
        let tmp_deps = FakeDeps {
            env: [("TMPDIR".to_string(), non_utf8_tmp)].into_iter().collect(),
            ..home_deps
        };
        assert!(is_inside_cache_exe_target(
            PathBuf::from(OsString::from_vec(tmp_target)),
            &tmp_deps
        ));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn resolves_current_test_binary_natively_and_checks_cache_dir_security() {
        let res = resolve_verified_executable().unwrap();
        assert_eq!(res.origin, ExecutionOrigin::Native);
        assert!(!StdResolverDeps.host_arch().is_empty());
        assert!(StdResolverDeps
            .lookup_env("MICROFAT_NONEXISTENT_KEY_XYZ")
            .is_none());
        assert!(StdResolverDeps.is_regular_file(&res.path).unwrap());
        assert!(StdResolverDeps
            .same_file(Path::new(SELF_EXE_PATH), &res.path)
            .unwrap());
        let (self_sz, _) = StdResolverDeps.hash_self_exe().unwrap();
        assert!(self_sz > 0);
        let _ = StdResolverDeps.open_container(&res.path).unwrap();
        assert!(StdResolverDeps.temp_dir().is_absolute());
        assert!(StdResolverDeps.current_dir().is_some());

        let euid = StdResolverDeps.euid().unwrap();
        let dir = std::env::temp_dir().join(format!("microfat-rt-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        assert!(!validate_cache_dir_security(&dir.join("missing"), euid));
        assert!(matches!(
            open_regular_nonblock(&dir),
            Err(ExecutableError::InvalidContainer(_))
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(StdResolverDeps.validate_cache_dir(&dir));
            let sym = dir.join("sym");
            let _ = std::os::unix::fs::symlink(&dir, &sym);
            assert!(!validate_cache_dir_security(&sym, euid));
            let sym_slash = PathBuf::from(format!("{}/", sym.display()));
            let normalized_sym = normalize_lexical_path(&sym_slash);
            assert!(!validate_cache_dir_security(&normalized_sym, euid));
            let file_path = dir.join("regular");
            fs::write(&file_path, b"x").unwrap();
            assert!(!validate_cache_dir_security(&file_path, euid));
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
            assert!(!validate_cache_dir_security(&dir, euid));
        }
        let missing_child = dir.join("nonexistent-entry");
        let resolved_child = eval_ancestor_symlinks(&missing_child, &StdResolverDeps);
        assert!(resolved_child.ends_with("nonexistent-entry"));
        let _ = fs::remove_dir_all(&dir);
    }
}
