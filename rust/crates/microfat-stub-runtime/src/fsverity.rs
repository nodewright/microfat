//! `#![no_std]` Linux `fs-verity` ioctl wrappers (`FS_IOC_ENABLE_VERITY` / `FS_IOC_MEASURE_VERITY`),
//! streaming `O(log N)` Merkle tree digest calculation (`FsVerityHasher`), and fail-safe /
//! fail-closed errno classification (`SPEC-0003`, `SPEC-0010`).

use crate::io::last_errno;
use crate::sha256_hw::FastSha256;

/// Linux `_IOW('f', 133, struct fsverity_enable_arg)` (128-byte arg).
/// PowerPC/MIPS/SPARC encode `_IOC_WRITE = 4` with a 13-bit size (`0x8080_6685`);
/// asm-generic architectures encode `_IOC_WRITE = 1` with a 14-bit size (`0x4080_6685`).
#[cfg(any(
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "mips32r6",
    target_arch = "mips64r6",
    target_arch = "sparc",
    target_arch = "sparc64"
))]
pub const FS_IOC_ENABLE_VERITY: u32 = 0x8080_6685;
#[cfg(not(any(
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "mips32r6",
    target_arch = "mips64r6",
    target_arch = "sparc",
    target_arch = "sparc64"
)))]
pub const FS_IOC_ENABLE_VERITY: u32 = 0x4080_6685;

/// Linux `_IOWR('f', 134, struct fsverity_digest)` (4-byte header).
/// Identical (`0xC004_6686`) across asm-generic (`(3 << 30)`) and PowerPC/MIPS/SPARC (`(6 << 29)`).
pub const FS_IOC_MEASURE_VERITY: u32 = 0xC004_6686;

/// `FS_VERITY_HASH_ALG_SHA256` from `<linux/fsverity.h>`.
pub const FS_VERITY_HASH_ALG_SHA256: u16 = 1;
/// `fsverity_enable_arg.version` from `<linux/fsverity.h>`.
pub const FS_VERITY_VERSION: u32 = 1;
/// Canonical fixed Merkle block log2 size matching `SPEC-0010` (`1 << 12 = 4096`).
pub const FS_VERITY_LOG_BLOCK_SIZE: u8 = 12;
/// Canonical fixed Merkle block size matching `SPEC-0010` (`log_blocksize = 12`).
pub const FS_VERITY_BLOCK_SIZE: u32 = 1 << FS_VERITY_LOG_BLOCK_SIZE;
/// Canonical `<linux/fsverity.h>` `struct fsverity_descriptor` size in bytes.
pub const FS_VERITY_DESCRIPTOR_SIZE: usize = 256;
/// Maximum Merkle tree depth (`4096 * 128^7 > 2^60` bytes), keeping memory strictly `O(log N)`.
pub const FS_VERITY_MAX_LEVELS: usize = 8;
/// SHA-256 digest length in bytes.
pub const FS_VERITY_SHA256_DIGEST_SIZE: u16 = 32;
/// Maximum digest buffer capacity (`SHA-512` = 64 bytes) passed to `FS_IOC_MEASURE_VERITY`.
pub const FS_VERITY_MAX_DIGEST_SIZE: usize = 64;

static FS_VERITY_ZERO_BLOCK: [u8; FS_VERITY_BLOCK_SIZE as usize] =
    [0u8; FS_VERITY_BLOCK_SIZE as usize];

struct FsVerityMerkleLevel {
    hasher: Option<FastSha256>,
    first_hash: [u8; 32],
    has_first: bool,
    multi: bool,
    in_block: usize,
}

impl FsVerityMerkleLevel {
    const fn empty() -> Self {
        Self {
            hasher: None,
            first_hash: [0u8; 32],
            has_first: false,
            multi: false,
            in_block: 0,
        }
    }
}

/// Streaming `O(log N)` Linux `fs-verity` SHA-256 Merkle tree hasher (`version=1`,
/// `hash_algorithm=1`, `log_blocksize=12`, `salt_size=0`), matching Go `format.FsVerityHasher`.
pub struct FsVerityHasher {
    levels: [FsVerityMerkleLevel; FS_VERITY_MAX_LEVELS],
    total_bytes: u64,
}

impl FsVerityHasher {
    /// Creates an initialized streaming `fs-verity` Merkle tree hasher with bounded state.
    pub fn new() -> Self {
        let mut levels = [const { FsVerityMerkleLevel::empty() }; FS_VERITY_MAX_LEVELS];
        levels[0].hasher = Some(FastSha256::new());
        Self {
            levels,
            total_bytes: 0,
        }
    }

    /// Streams payload bytes into the leaf level of the `fs-verity` Merkle tree.
    pub fn update(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u64);
        let block_size = FS_VERITY_BLOCK_SIZE as usize;
        let mut rem = data;
        while !rem.is_empty() {
            let space = block_size - self.levels[0].in_block;
            let take = core::cmp::min(rem.len(), space);
            let h = self.levels[0].hasher.get_or_insert_with(FastSha256::new);
            h.update(&rem[..take]);
            self.levels[0].in_block += take;
            rem = &rem[take..];
            if self.levels[0].in_block == block_size {
                let digest = self.levels[0].hasher.take().unwrap_or_default().finalize();
                self.levels[0].in_block = 0;
                self.push_hash(1, digest);
            }
        }
    }

    fn push_hash(&mut self, lvl: usize, digest: [u8; 32]) {
        if lvl >= FS_VERITY_MAX_LEVELS {
            return;
        }
        let block_size = FS_VERITY_BLOCK_SIZE as usize;
        let l = &mut self.levels[lvl];
        if !l.has_first {
            l.first_hash = digest;
            l.has_first = true;
            return;
        }
        if !l.multi {
            l.multi = true;
            let h = l.hasher.get_or_insert_with(FastSha256::new);
            h.update(&l.first_hash);
            l.in_block = 32;
        }
        let h = l.hasher.get_or_insert_with(FastSha256::new);
        h.update(&digest);
        l.in_block += 32;
        if l.in_block == block_size {
            let next_digest = l.hasher.take().unwrap_or_default().finalize();
            l.in_block = 0;
            self.push_hash(lvl + 1, next_digest);
        }
    }

    /// Finalizes the Merkle tree and returns the 32-byte `fs-verity` descriptor digest.
    pub fn finalize(mut self) -> [u8; 32] {
        let block_size = FS_VERITY_BLOCK_SIZE as usize;
        let mut root_hash = [0u8; 32];
        if self.total_bytes > 0 {
            if self.levels[0].in_block > 0 {
                let pad = block_size - self.levels[0].in_block;
                let mut h = self.levels[0].hasher.take().unwrap_or_default();
                h.update(&FS_VERITY_ZERO_BLOCK[..pad]);
                let digest = h.finalize();
                self.levels[0].in_block = 0;
                self.push_hash(1, digest);
            }
            for lvl in 1..FS_VERITY_MAX_LEVELS {
                if !self.levels[lvl].has_first {
                    break;
                }
                if !self.levels[lvl].multi {
                    root_hash = self.levels[lvl].first_hash;
                    break;
                }
                if self.levels[lvl].in_block > 0 {
                    let pad = block_size - self.levels[lvl].in_block;
                    let mut h = self.levels[lvl].hasher.take().unwrap_or_default();
                    h.update(&FS_VERITY_ZERO_BLOCK[..pad]);
                    let digest = h.finalize();
                    self.levels[lvl].in_block = 0;
                    self.push_hash(lvl + 1, digest);
                }
            }
        }

        let mut desc = [0u8; FS_VERITY_DESCRIPTOR_SIZE];
        desc[0] = FS_VERITY_VERSION as u8;
        desc[1] = FS_VERITY_HASH_ALG_SHA256 as u8;
        desc[2] = FS_VERITY_LOG_BLOCK_SIZE;
        desc[3] = 0;
        desc[8..16].copy_from_slice(&self.total_bytes.to_le_bytes());
        if self.total_bytes > 0 {
            desc[16..48].copy_from_slice(&root_hash);
        }
        FastSha256::digest(&desc)
    }
}

impl Default for FsVerityHasher {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Computes the canonical Linux `fs-verity` SHA-256 digest of `data`.
pub fn compute_fsverity_sha256(data: &[u8]) -> [u8; 32] {
    let mut h = FsVerityHasher::new();
    h.update(data);
    h.finalize()
}

/// Kernel `struct fsverity_enable_arg` from `<linux/fsverity.h>`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FsverityEnableArg {
    pub version: u32,
    pub hash_algorithm: u32,
    pub block_size: u32,
    pub salt_size: u32,
    pub salt_ptr: u64,
    pub sig_size: u32,
    pub reserved1: u32,
    pub sig_ptr: u64,
    pub reserved2: [u64; 11],
}

const _: () = assert!(core::mem::size_of::<FsverityEnableArg>() == 128);

impl FsverityEnableArg {
    /// Constructs canonical SHA-256, 4 KiB block, unsalted, unsigned `fs-verity` parameters.
    #[inline]
    pub const fn sha256_4k() -> Self {
        Self {
            version: FS_VERITY_VERSION,
            hash_algorithm: FS_VERITY_HASH_ALG_SHA256 as u32,
            block_size: FS_VERITY_BLOCK_SIZE,
            salt_size: 0,
            salt_ptr: 0,
            sig_size: 0,
            reserved1: 0,
            sig_ptr: 0,
            reserved2: [0u64; 11],
        }
    }
}

/// Kernel `struct fsverity_digest` header followed by a 64-byte digest buffer.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FsverityDigestBuffer {
    pub digest_algorithm: u16,
    pub digest_size: u16,
    pub digest: [u8; FS_VERITY_MAX_DIGEST_SIZE],
}

const _: () =
    assert!(core::mem::size_of::<FsverityDigestBuffer>() == 4 + FS_VERITY_MAX_DIGEST_SIZE);
const _: () = assert!(core::mem::offset_of!(FsverityDigestBuffer, digest) == 4);

impl FsverityDigestBuffer {
    /// Creates an initialized `FS_IOC_MEASURE_VERITY` output buffer with `digest_size = 64`.
    #[inline]
    pub const fn new() -> Self {
        Self {
            digest_algorithm: 0,
            digest_size: FS_VERITY_MAX_DIGEST_SIZE as u16,
            digest: [0u8; FS_VERITY_MAX_DIGEST_SIZE],
        }
    }
}

impl Default for FsverityDigestBuffer {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Result of measuring an open file descriptor with `FS_IOC_MEASURE_VERITY`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum MeasureVerityOutcome {
    /// `FS_IOC_MEASURE_VERITY` succeeded with `alg == 1 (SHA-256)` and `size == 32`.
    Digest([u8; 32]),
    /// `FS_IOC_MEASURE_VERITY` succeeded with an unexpected algorithm or digest size.
    CorruptMetadata,
    /// `ENODATA`: file is on a verity-capable filesystem without `fs-verity` enabled.
    Absent,
    /// `ENOTTY | EOPNOTSUPP | ENOSYS | EINVAL | EPERM | EACCES`: mount/kernel/seccomp fallback.
    Unsupported,
    /// Any other errno: fail closed without falling back to linear hashing.
    Error(i32),
}

/// Result of enabling `fs-verity` on a read-only staged file descriptor.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum EnableVerityOutcome {
    /// `FS_IOC_ENABLE_VERITY` succeeded and `FS_IOC_MEASURE_VERITY` matched `expected`.
    Enabled,
    /// `ENOTTY | EOPNOTSUPP | ENOSYS | EINVAL | EROFS | EPERM | EACCES`: fail-safe fallback.
    FallbackUnsupported,
    /// Hard failure (`ETXTBSY`, `ENOSPC`, `EDQUOT`, `EFBIG`, `EIO`, other errno, or verify mismatch).
    Failed { msg: &'static str, errno: i32 },
}

#[inline]
fn retry_eintr<F: FnMut() -> Result<(), i32>>(mut op: F) -> Result<(), i32> {
    loop {
        match op() {
            Ok(()) => return Ok(()),
            Err(libc::EINTR) => continue,
            Err(err) => return Err(err),
        }
    }
}

#[inline]
const fn is_measure_fallback_errno(errno: i32) -> bool {
    matches!(
        errno,
        libc::ENODATA
            | libc::ENOTTY
            | libc::EOPNOTSUPP
            | libc::ENOSYS
            | libc::EINVAL
            | libc::EPERM
            | libc::EACCES
    )
}

#[inline]
const fn is_enable_fallback_errno(errno: i32) -> bool {
    matches!(
        errno,
        libc::ENOTTY
            | libc::EOPNOTSUPP
            | libc::ENOSYS
            | libc::EINVAL
            | libc::EROFS
            | libc::EPERM
            | libc::EACCES
    )
}

pub(crate) fn measure_fsverity_with<F>(mut ioctl_measure: F) -> MeasureVerityOutcome
where
    F: FnMut(&mut FsverityDigestBuffer) -> Result<(), i32>,
{
    let mut buf = FsverityDigestBuffer::new();
    match retry_eintr(|| {
        buf = FsverityDigestBuffer::new();
        ioctl_measure(&mut buf)
    }) {
        Ok(()) => {
            if buf.digest_algorithm == FS_VERITY_HASH_ALG_SHA256
                && buf.digest_size == FS_VERITY_SHA256_DIGEST_SIZE
            {
                let mut out = [0u8; 32];
                out.copy_from_slice(&buf.digest[..32]);
                MeasureVerityOutcome::Digest(out)
            } else {
                MeasureVerityOutcome::CorruptMetadata
            }
        }
        Err(libc::ENODATA) => MeasureVerityOutcome::Absent,
        Err(err) if is_measure_fallback_errno(err) => MeasureVerityOutcome::Unsupported,
        Err(err) => MeasureVerityOutcome::Error(err),
    }
}

pub(crate) fn enable_fsverity_with<E, M>(
    expected_digest: &[u8; 32],
    mut ioctl_enable: E,
    ioctl_measure: M,
) -> EnableVerityOutcome
where
    E: FnMut(&FsverityEnableArg) -> Result<(), i32>,
    M: FnMut(&mut FsverityDigestBuffer) -> Result<(), i32>,
{
    let arg = FsverityEnableArg::sha256_4k();
    match retry_eintr(|| ioctl_enable(&arg)) {
        Ok(()) => match measure_fsverity_with(ioctl_measure) {
            MeasureVerityOutcome::Digest(measured) if measured == *expected_digest => {
                EnableVerityOutcome::Enabled
            }
            MeasureVerityOutcome::Digest(_) | MeasureVerityOutcome::CorruptMetadata => {
                EnableVerityOutcome::Failed {
                    msg: "post-enable fs-verity digest mismatch",
                    errno: 0,
                }
            }
            MeasureVerityOutcome::Error(errno) => EnableVerityOutcome::Failed {
                msg: "post-enable fs-verity measurement failed",
                errno,
            },
            MeasureVerityOutcome::Absent | MeasureVerityOutcome::Unsupported => {
                EnableVerityOutcome::Failed {
                    msg: "post-enable fs-verity measurement missing",
                    errno: 0,
                }
            }
        },
        Err(err) if is_enable_fallback_errno(err) => EnableVerityOutcome::FallbackUnsupported,
        Err(err) => EnableVerityOutcome::Failed {
            msg: "enabling fs-verity on staged cache file failed",
            errno: err,
        },
    }
}

#[inline]
fn raw_ioctl_measure(fd: libc::c_int, buf: &mut FsverityDigestBuffer) -> Result<(), i32> {
    #[allow(clippy::unnecessary_cast)]
    let req = FS_IOC_MEASURE_VERITY as libc::Ioctl;
    // SAFETY: `fd` is an open descriptor and `buf` is a stack-allocated `FsverityDigestBuffer`
    // initialized with `digest_size = 64` per `<linux/fsverity.h>`.
    if unsafe { libc::ioctl(fd, req, buf as *mut FsverityDigestBuffer) } == 0 {
        Ok(())
    } else {
        Err(last_errno())
    }
}

#[inline]
fn raw_ioctl_enable(fd: libc::c_int, arg: &FsverityEnableArg) -> Result<(), i32> {
    #[allow(clippy::unnecessary_cast)]
    let req = FS_IOC_ENABLE_VERITY as libc::Ioctl;
    // SAFETY: `fd` is an open read-only descriptor to a regular file with no writable fds,
    // and `arg` is a valid initialized `FsverityEnableArg`.
    if unsafe { libc::ioctl(fd, req, arg as *const FsverityEnableArg) } == 0 {
        Ok(())
    } else {
        Err(last_errno())
    }
}

/// Measures `fs-verity` on `fd` via `FS_IOC_MEASURE_VERITY` (`EINTR`-safe).
pub fn measure_fsverity(fd: libc::c_int) -> MeasureVerityOutcome {
    measure_fsverity_with(|buf| raw_ioctl_measure(fd, buf))
}

/// Enables `fs-verity` on read-only `fd` via `FS_IOC_ENABLE_VERITY` and verifies the
/// resulting kernel measurement matches `expected_digest`.
pub fn enable_fsverity(fd: libc::c_int, expected_digest: &[u8; 32]) -> EnableVerityOutcome {
    enable_fsverity_with(
        expected_digest,
        |arg| raw_ioctl_enable(fd, arg),
        |buf| raw_ioctl_measure(fd, buf),
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use microfat_stub_core::sha256::Sha256;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::AsRawFd;

    fn compute_fsverity_sha256_reference(data: &[u8]) -> [u8; 32] {
        let mut level = Vec::new();
        if data.is_empty() {
            level.extend_from_slice(&[0u8; 32]);
        } else {
            for chunk in data.chunks(FS_VERITY_BLOCK_SIZE as usize) {
                let mut block = [0u8; FS_VERITY_BLOCK_SIZE as usize];
                block[..chunk.len()].copy_from_slice(chunk);
                level.extend_from_slice(&Sha256::digest(&block));
            }
        }
        while level.len() > 32 {
            let mut next = Vec::new();
            for chunk in level.chunks(FS_VERITY_BLOCK_SIZE as usize) {
                let mut block = [0u8; FS_VERITY_BLOCK_SIZE as usize];
                block[..chunk.len()].copy_from_slice(chunk);
                next.extend_from_slice(&Sha256::digest(&block));
            }
            level = next;
        }
        let mut desc = [0u8; 256];
        desc[0] = FS_VERITY_VERSION as u8;
        desc[1] = FS_VERITY_HASH_ALG_SHA256 as u8;
        desc[2] = FS_VERITY_LOG_BLOCK_SIZE;
        desc[3] = 0; // salt_size
        desc[8..16].copy_from_slice(&(data.len() as u64).to_le_bytes());
        desc[16..48].copy_from_slice(&level[..32]);
        Sha256::digest(&desc)
    }

    #[test]
    fn streaming_fsverity_hasher_matches_reference_across_boundaries() {
        let max_len = 128 * (FS_VERITY_BLOCK_SIZE as usize) + 17;
        let mut data = vec![0u8; max_len];
        let mut seed = 0x517C_C1B7_2722_0A95u64;
        for b in &mut data {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (seed >> 24) as u8;
        }

        for len in [
            0usize,
            1,
            37,
            4095,
            4096,
            4097,
            8192,
            128 * 4096 - 1,
            128 * 4096,
            128 * 4096 + 1,
            max_len,
        ] {
            let slice = &data[..len];
            let expected = compute_fsverity_sha256_reference(slice);
            assert_eq!(
                compute_fsverity_sha256(slice),
                expected,
                "one-shot parity mismatch at len={len}"
            );

            let mut streamed = FsVerityHasher::default();
            streamed.update(&[]);
            let mut off = 0usize;
            for step in [1usize, 7, 63, 64, 4095, 4096, 4097, 16385]
                .into_iter()
                .cycle()
            {
                if off >= slice.len() {
                    break;
                }
                let take = core::cmp::min(step, slice.len() - off);
                streamed.update(&slice[off..off + take]);
                off += take;
            }
            assert_eq!(
                streamed.finalize(),
                expected,
                "streaming parity mismatch at len={len}"
            );
        }
    }

    #[test]
    fn measure_fsverity_classifies_eintr_success_corrupt_fallback_and_hard_errors() {
        let expected = [0xA5u8; 32];
        let mut calls = 0usize;
        let ok = measure_fsverity_with(|buf| {
            calls += 1;
            if calls == 1 {
                return Err(libc::EINTR);
            }
            assert_eq!(buf.digest_size, FS_VERITY_MAX_DIGEST_SIZE as u16);
            buf.digest_algorithm = FS_VERITY_HASH_ALG_SHA256;
            buf.digest_size = FS_VERITY_SHA256_DIGEST_SIZE;
            buf.digest[..32].copy_from_slice(&expected);
            Ok(())
        });
        assert_eq!(ok, MeasureVerityOutcome::Digest(expected));
        assert_eq!(calls, 2);

        for (alg, sz) in [(2u16, 32u16), (1, 64), (1, 0), (0, 32)] {
            let res = measure_fsverity_with(|buf| {
                buf.digest_algorithm = alg;
                buf.digest_size = sz;
                Ok(())
            });
            assert_eq!(
                res,
                MeasureVerityOutcome::CorruptMetadata,
                "alg={alg}, sz={sz}"
            );
        }

        assert_eq!(
            measure_fsverity_with(|_| Err(libc::ENODATA)),
            MeasureVerityOutcome::Absent
        );

        for fb in [
            libc::ENOTTY,
            libc::EOPNOTSUPP,
            libc::ENOSYS,
            libc::EINVAL,
            libc::EPERM,
            libc::EACCES,
        ] {
            assert_eq!(
                measure_fsverity_with(|_| Err(fb)),
                MeasureVerityOutcome::Unsupported,
                "fallback errno={fb}"
            );
        }

        for hard in [libc::EIO, libc::EOVERFLOW, libc::EBADF, libc::ENOMEM] {
            assert_eq!(
                measure_fsverity_with(|_| Err(hard)),
                MeasureVerityOutcome::Error(hard),
                "hard errno={hard}"
            );
        }
    }

    #[test]
    fn enable_fsverity_classifies_verify_fallback_and_hard_errors() {
        let expected = [0x42u8; 32];
        let mut enable_calls = 0usize;
        let ok = enable_fsverity_with(
            &expected,
            |arg| {
                enable_calls += 1;
                if enable_calls == 1 {
                    return Err(libc::EINTR);
                }
                assert_eq!(*arg, FsverityEnableArg::sha256_4k());
                Ok(())
            },
            |buf| {
                buf.digest_algorithm = FS_VERITY_HASH_ALG_SHA256;
                buf.digest_size = FS_VERITY_SHA256_DIGEST_SIZE;
                buf.digest[..32].copy_from_slice(&expected);
                Ok(())
            },
        );
        assert_eq!(ok, EnableVerityOutcome::Enabled);
        assert_eq!(enable_calls, 2);

        let mismatch = enable_fsverity_with(
            &expected,
            |_| Ok(()),
            |buf| {
                buf.digest_algorithm = FS_VERITY_HASH_ALG_SHA256;
                buf.digest_size = FS_VERITY_SHA256_DIGEST_SIZE;
                buf.digest[..32].copy_from_slice(&[0x99; 32]);
                Ok(())
            },
        );
        assert!(matches!(mismatch, EnableVerityOutcome::Failed { .. }));

        let bad_meta = enable_fsverity_with(
            &expected,
            |_| Ok(()),
            |buf| {
                buf.digest_algorithm = 2;
                buf.digest_size = 64;
                Ok(())
            },
        );
        assert!(matches!(bad_meta, EnableVerityOutcome::Failed { .. }));

        let measure_err = enable_fsverity_with(&expected, |_| Ok(()), |_| Err(libc::EIO));
        assert_eq!(
            measure_err,
            EnableVerityOutcome::Failed {
                msg: "post-enable fs-verity measurement failed",
                errno: libc::EIO,
            }
        );

        let measure_absent = enable_fsverity_with(&expected, |_| Ok(()), |_| Err(libc::ENODATA));
        assert!(matches!(measure_absent, EnableVerityOutcome::Failed { .. }));

        for fb in [
            libc::ENOTTY,
            libc::EOPNOTSUPP,
            libc::ENOSYS,
            libc::EINVAL,
            libc::EROFS,
            libc::EPERM,
            libc::EACCES,
        ] {
            assert_eq!(
                enable_fsverity_with(&expected, |_| Err(fb), |_| panic!("unexpected measure")),
                EnableVerityOutcome::FallbackUnsupported,
                "enable fallback errno={fb}"
            );
        }

        for hard in [
            libc::ETXTBSY,
            libc::ENOSPC,
            libc::EDQUOT,
            libc::EFBIG,
            libc::EIO,
            libc::EFAULT,
        ] {
            assert_eq!(
                enable_fsverity_with(&expected, |_| Err(hard), |_| panic!("unexpected measure")),
                EnableVerityOutcome::Failed {
                    msg: "enabling fs-verity on staged cache file failed",
                    errno: hard,
                },
                "enable hard errno={hard}"
            );
        }
    }

    #[test]
    fn kernel_fsverity_ioctls_handle_tmpfs_and_optional_verity_mount() {
        let payload = b"microfat-fsverity-kernel-probe-payload";
        let expected = compute_fsverity_sha256(payload);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let probe_path = std::env::temp_dir().join(format!(
            "microfat-fsverity-probe-{}-{nanos}.bin",
            std::process::id()
        ));
        std::fs::write(&probe_path, payload).unwrap();
        let file = std::fs::File::open(&probe_path).unwrap();
        let meas = measure_fsverity(file.as_raw_fd());
        assert!(
            matches!(
                meas,
                MeasureVerityOutcome::Absent | MeasureVerityOutcome::Unsupported
            ),
            "unexpected tmpfs measure outcome: {meas:?}"
        );
        let en = enable_fsverity(file.as_raw_fd(), &expected);
        assert!(
            matches!(
                en,
                EnableVerityOutcome::Enabled | EnableVerityOutcome::FallbackUnsupported
            ),
            "unexpected enable outcome: {en:?}"
        );
        drop(file);
        let _ = std::fs::remove_file(&probe_path);

        if let Some(dir) = std::env::var_os("MICROFAT_TEST_VERITY_DIR") {
            let dir_path = std::path::PathBuf::from(dir);
            let vp = dir_path.join(format!("microfat-v-{}-{nanos}.bin", std::process::id()));
            std::fs::write(&vp, payload).unwrap();
            let vf = std::fs::File::open(&vp).unwrap();
            assert_eq!(
                enable_fsverity(vf.as_raw_fd(), &expected),
                EnableVerityOutcome::Enabled
            );
            assert_eq!(
                measure_fsverity(vf.as_raw_fd()),
                MeasureVerityOutcome::Digest(expected)
            );
            drop(vf);
            let _ = std::fs::remove_file(&vp);
            let _ = dir_path.as_os_str().as_bytes();
        }
    }
}
