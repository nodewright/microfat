//! `#![no_std]` Linux `fs-verity` ioctl wrappers (`FS_IOC_ENABLE_VERITY` / `FS_IOC_MEASURE_VERITY`)
//! and fail-safe / fail-closed errno classification (`SPEC-0003`, `SPEC-0010`).

use crate::io::last_errno;

/// Linux asm-generic `_IOW('f', 133, struct fsverity_enable_arg)` (128-byte arg).
pub const FS_IOC_ENABLE_VERITY: u32 = 0x4080_6685;
/// Linux asm-generic `_IOWR('f', 134, struct fsverity_digest)` (4-byte header).
pub const FS_IOC_MEASURE_VERITY: u32 = 0xC004_6686;

/// `FS_VERITY_HASH_ALG_SHA256` from `<linux/fsverity.h>`.
pub const FS_VERITY_HASH_ALG_SHA256: u16 = 1;
/// `fsverity_enable_arg.version` from `<linux/fsverity.h>`.
pub const FS_VERITY_VERSION: u32 = 1;
/// Canonical fixed Merkle block size matching `SPEC-0010` (`log_blocksize = 12`).
pub const FS_VERITY_BLOCK_SIZE: u32 = 4096;
/// SHA-256 digest length in bytes.
pub const FS_VERITY_SHA256_DIGEST_SIZE: u16 = 32;
/// Maximum digest buffer capacity (`SHA-512` = 64 bytes) passed to `FS_IOC_MEASURE_VERITY`.
pub const FS_VERITY_MAX_DIGEST_SIZE: usize = 64;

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

    pub(crate) fn compute_fsverity_sha256_for_test(data: &[u8]) -> [u8; 32] {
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
        desc[2] = 12; // log2(4096)
        desc[3] = 0; // salt_size
        desc[8..16].copy_from_slice(&(data.len() as u64).to_le_bytes());
        desc[16..48].copy_from_slice(&level[..32]);
        Sha256::digest(&desc)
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
        let expected = compute_fsverity_sha256_for_test(payload);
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
