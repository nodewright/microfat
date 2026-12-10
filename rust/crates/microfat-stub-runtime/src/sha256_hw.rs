//! Runtime-dispatched x86-64 SHA-NI / AVX2+BMI2 / SSSE3 and ARM64 ARMv8 SHA2 SHA-256
//! with `opt-level = 3` unrolled scalar fallback (`microfat-stub-sha256`).

use core::sync::atomic::{AtomicU8, Ordering};
#[cfg(any(target_arch = "x86_64", test))]
use microfat_stub_core::microarch::{
    X86Features, BIT_AVX, BIT_AVX2, BIT_BMI2, BIT_OSXSAVE, BIT_SSE41, BIT_SSSE3,
};
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
use microfat_stub_sha256::compress_blocks_arm64_sha2;
#[cfg(target_arch = "x86_64")]
use microfat_stub_sha256::{
    compress_blocks_avx2_bmi2, compress_blocks_shani, compress_blocks_ssse3,
};
use microfat_stub_sha256::{compress_blocks_scalar, IV};

#[cfg(any(target_arch = "x86_64", test))]
const X86_AVX2_BMI2_MASK: u32 = BIT_OSXSAVE | BIT_AVX | BIT_AVX2 | BIT_BMI2 | BIT_SSSE3 | BIT_SSE41;

#[cfg(any(target_arch = "x86_64", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum X86Sha256Tier {
    ShaNi,
    Avx2Bmi2,
    Ssse3,
    Scalar,
}

#[cfg(any(target_arch = "x86_64", test))]
const fn select_x86_sha256_tier(has_sha_ni: bool, features: X86Features) -> X86Sha256Tier {
    if has_sha_ni {
        X86Sha256Tier::ShaNi
    } else if features.has_all(X86_AVX2_BMI2_MASK) {
        X86Sha256Tier::Avx2Bmi2
    } else if features.has_all(BIT_SSSE3) {
        X86Sha256Tier::Ssse3
    } else {
        X86Sha256Tier::Scalar
    }
}

#[cfg(target_arch = "x86_64")]
fn has_x86_sha_ni() -> bool {
    let r0 = core::arch::x86_64::__cpuid_count(0, 0);
    if r0.eax < 7 {
        return false;
    }
    let r1 = core::arch::x86_64::__cpuid_count(1, 0);
    let sse_ready =
        (r1.edx & (1 << 26)) != 0 && (r1.ecx & (1 << 9)) != 0 && (r1.ecx & (1 << 19)) != 0;
    if !sse_ready {
        return false;
    }
    let r7 = core::arch::x86_64::__cpuid_count(7, 0);
    (r7.ebx & (1 << 29)) != 0
}

#[cfg(any(all(target_arch = "aarch64", target_endian = "little"), test))]
const HWCAP_ASIMD: u64 = 1 << 1;
#[cfg(any(all(target_arch = "aarch64", target_endian = "little"), test))]
const HWCAP_SHA2: u64 = 1 << 6;

#[cfg(any(all(target_arch = "aarch64", target_endian = "little"), test))]
const fn has_arm64_sha2_from_hwcap(hwcap: u64) -> bool {
    (hwcap & (HWCAP_ASIMD | HWCAP_SHA2)) == (HWCAP_ASIMD | HWCAP_SHA2)
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
fn has_arm64_sha2() -> bool {
    let (hwcap, _) = crate::cpuid::read_arm64_hwcaps();
    has_arm64_sha2_from_hwcap(hwcap)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Backend {
    #[cfg(target_arch = "x86_64")]
    ShaNi,
    #[cfg(target_arch = "x86_64")]
    Avx2Bmi2,
    #[cfg(target_arch = "x86_64")]
    Ssse3,
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    Arm64Sha2,
    Scalar,
}

const TAG_UNINIT: u8 = 0;
const TAG_SCALAR: u8 = 1;
#[cfg(target_arch = "x86_64")]
const TAG_SHANI: u8 = 2;
#[cfg(target_arch = "x86_64")]
const TAG_AVX2_BMI2: u8 = 3;
#[cfg(target_arch = "x86_64")]
const TAG_SSSE3: u8 = 4;
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
const TAG_ARM64_SHA2: u8 = 5;

static CACHED_BACKEND: AtomicU8 = AtomicU8::new(TAG_UNINIT);

const fn backend_to_tag(backend: Backend) -> u8 {
    match backend {
        #[cfg(target_arch = "x86_64")]
        Backend::ShaNi => TAG_SHANI,
        #[cfg(target_arch = "x86_64")]
        Backend::Avx2Bmi2 => TAG_AVX2_BMI2,
        #[cfg(target_arch = "x86_64")]
        Backend::Ssse3 => TAG_SSSE3,
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        Backend::Arm64Sha2 => TAG_ARM64_SHA2,
        Backend::Scalar => TAG_SCALAR,
    }
}

const fn backend_from_tag(tag: u8) -> Option<Backend> {
    match tag {
        TAG_SCALAR => Some(Backend::Scalar),
        #[cfg(target_arch = "x86_64")]
        TAG_SHANI => Some(Backend::ShaNi),
        #[cfg(target_arch = "x86_64")]
        TAG_AVX2_BMI2 => Some(Backend::Avx2Bmi2),
        #[cfg(target_arch = "x86_64")]
        TAG_SSSE3 => Some(Backend::Ssse3),
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        TAG_ARM64_SHA2 => Some(Backend::Arm64Sha2),
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn detect_backend_slow() -> Backend {
    let backend = detect_backend_uncached();
    CACHED_BACKEND.store(backend_to_tag(backend), Ordering::Relaxed);
    backend
}

fn detect_backend_uncached() -> Backend {
    #[cfg(target_arch = "x86_64")]
    {
        if has_x86_sha_ni() {
            return Backend::ShaNi;
        }
        match select_x86_sha256_tier(false, crate::cpuid::probe_x86_features()) {
            X86Sha256Tier::ShaNi => Backend::ShaNi,
            X86Sha256Tier::Avx2Bmi2 => Backend::Avx2Bmi2,
            X86Sha256Tier::Ssse3 => Backend::Ssse3,
            X86Sha256Tier::Scalar => Backend::Scalar,
        }
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        if has_arm64_sha2() {
            Backend::Arm64Sha2
        } else {
            Backend::Scalar
        }
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little")
    )))]
    {
        Backend::Scalar
    }
}

#[inline]
fn detect_backend() -> Backend {
    if let Some(cached) = backend_from_tag(CACHED_BACKEND.load(Ordering::Relaxed)) {
        return cached;
    }
    detect_backend_slow()
}

fn compress_blocks_with_backend(backend: Backend, state: &mut [u32; 8], blocks: &[u8]) {
    match backend {
        #[cfg(target_arch = "x86_64")]
        Backend::ShaNi => {
            // SAFETY: `Backend::ShaNi` is selected only after `has_x86_sha_ni()` confirms `SHA` + `SSE2/SSSE3/SSE4.1`.
            unsafe { compress_blocks_shani(state, blocks) };
        }
        #[cfg(target_arch = "x86_64")]
        Backend::Avx2Bmi2 => {
            // SAFETY: `Backend::Avx2Bmi2` is selected only after `probe_x86_features()` confirms `X86_AVX2_BMI2_MASK` (`OSXSAVE`, `XCR0[2:1]`, `AVX`, `AVX2`, `BMI2`, `SSSE3`, `SSE4.1`).
            unsafe { compress_blocks_avx2_bmi2(state, blocks) };
        }
        #[cfg(target_arch = "x86_64")]
        Backend::Ssse3 => {
            // SAFETY: `Backend::Ssse3` is selected only after `probe_x86_features()` confirms `SSSE3`.
            unsafe { compress_blocks_ssse3(state, blocks) };
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        Backend::Arm64Sha2 => {
            // SAFETY: `Backend::Arm64Sha2` is selected only after `has_arm64_sha2()` confirms `ASIMD` + `SHA2`.
            unsafe { compress_blocks_arm64_sha2(state, blocks) };
        }
        Backend::Scalar => {
            compress_blocks_scalar(state, blocks);
        }
    }
}

/// Streaming SHA-256 with automatic x86-64 SHA-NI / AVX2+BMI2 / SSSE3 and ARM64 SHA2 runtime dispatch.
pub struct FastSha256 {
    backend: Backend,
    state: [u32; 8],
    total_bytes: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl FastSha256 {
    pub fn new() -> Self {
        Self::with_backend(detect_backend())
    }

    const fn with_backend(backend: Backend) -> Self {
        Self {
            backend,
            state: IV,
            total_bytes: 0,
            buf: [0u8; 64],
            buf_len: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn is_hardware_accelerated(&self) -> bool {
        !matches!(self.backend, Backend::Scalar)
    }

    pub fn digest(data: &[u8]) -> [u8; 32] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }

    pub fn update(&mut self, data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        let mut rest = data;
        if self.buf_len > 0 {
            let take = core::cmp::min(64 - self.buf_len, rest.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&rest[..take]);
            self.buf_len += take;
            rest = &rest[take..];
            if self.buf_len == 64 {
                compress_blocks_with_backend(self.backend, &mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }
        let full_len = rest.len() & !63;
        if full_len > 0 {
            compress_blocks_with_backend(self.backend, &mut self.state, &rest[..full_len]);
            rest = &rest[full_len..];
        }
        if !rest.is_empty() {
            self.buf[..rest.len()].copy_from_slice(rest);
            self.buf_len = rest.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            compress_blocks_with_backend(self.backend, &mut self.state, &self.buf);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        compress_blocks_with_backend(self.backend, &mut self.state, &self.buf);

        let mut out = [0u8; 32];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

impl Default for FastSha256 {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use microfat_stub_core::sha256::{decode_hex_digest, encode_hex_lower, Sha256};
    use std::path::Path;

    fn supported_host_backends() -> Vec<Backend> {
        let mut out = Vec::new();
        #[cfg(target_arch = "x86_64")]
        {
            if has_x86_sha_ni() {
                out.push(Backend::ShaNi);
            }
            let features = crate::cpuid::probe_x86_features();
            if features.has_all(X86_AVX2_BMI2_MASK) {
                out.push(Backend::Avx2Bmi2);
            }
            if features.has_all(BIT_SSSE3) {
                out.push(Backend::Ssse3);
            }
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        {
            if has_arm64_sha2() {
                out.push(Backend::Arm64Sha2);
            }
        }
        out.push(Backend::Scalar);
        out
    }

    fn digest_with_backend(backend: Backend, data: &[u8]) -> [u8; 32] {
        let mut h = FastSha256::with_backend(backend);
        h.update(data);
        h.finalize()
    }

    fn unhex_bytes(hex: &str) -> Vec<u8> {
        hex.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u8::from_str_radix(core::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }

    fn extract_quoted_field<'a>(block: &'a str, key: &str) -> Option<&'a str> {
        let needle = format!("\"{key}\": \"");
        let start = block.find(&needle)? + needle.len();
        let end = start + block[start..].find('"')?;
        Some(&block[start..end])
    }

    fn verify_backend_streaming(backend: Backend, msg: &[u8], expected_hex: &str) {
        let expected = decode_hex_digest(expected_hex.as_bytes()).expect("valid sha256 hex");
        assert_eq!(
            digest_with_backend(backend, msg),
            expected,
            "one-shot mismatch on {backend:?}"
        );

        let steps = [1usize, 3, 7, 13, 31, 63, 64, 65, 129];
        let mut h = FastSha256::with_backend(backend);
        let mut off = 0usize;
        let mut idx = 0usize;
        while off < msg.len() {
            let take = core::cmp::min(steps[idx % steps.len()], msg.len() - off);
            h.update(&msg[off..off + take]);
            off += take;
            idx += 1;
        }
        assert_eq!(h.finalize(), expected, "streaming mismatch on {backend:?}");
    }

    #[test]
    fn x86_tier_selection_requires_osxsave_for_avx2() {
        assert_eq!(
            select_x86_sha256_tier(true, X86Features::new(X86_AVX2_BMI2_MASK)),
            X86Sha256Tier::ShaNi
        );
        assert_eq!(
            select_x86_sha256_tier(false, X86Features::new(X86_AVX2_BMI2_MASK)),
            X86Sha256Tier::Avx2Bmi2
        );
        // Missing any required AVX2/BMI2 ecosystem bit must fall back safely (SIGILL safety).
        for missing in [BIT_OSXSAVE, BIT_AVX, BIT_AVX2, BIT_SSE41] {
            assert_eq!(
                select_x86_sha256_tier(false, X86Features::new(X86_AVX2_BMI2_MASK & !missing)),
                X86Sha256Tier::Ssse3,
                "expected Ssse3 fallback when bit {missing:#x} missing"
            );
        }
        assert_eq!(
            select_x86_sha256_tier(false, X86Features::new(X86_AVX2_BMI2_MASK & !BIT_SSSE3)),
            X86Sha256Tier::Scalar
        );
        assert_eq!(
            select_x86_sha256_tier(false, X86Features::new(BIT_AVX2 | BIT_BMI2)),
            X86Sha256Tier::Scalar
        );
        assert_eq!(
            select_x86_sha256_tier(false, X86Features::new(X86_AVX2_BMI2_MASK & !BIT_BMI2)),
            X86Sha256Tier::Ssse3
        );
        assert_eq!(
            select_x86_sha256_tier(false, X86Features::new(BIT_SSSE3)),
            X86Sha256Tier::Ssse3
        );
        assert_eq!(
            select_x86_sha256_tier(false, X86Features::new(0)),
            X86Sha256Tier::Scalar
        );
    }

    #[test]
    fn nist_cavp_sha256_hw_conformance() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("formal")
            .join("conformance")
            .join("sha256_cavp.json");
        let raw = std::fs::read_to_string(path).expect("read sha256_cavp.json");
        let (vectors_part, rest) = raw
            .split_once("\"million_a_vector\"")
            .expect("million_a_vector section");
        let (million_part, monte_part) = rest
            .split_once("\"shavs_monte_carlo\"")
            .expect("shavs_monte_carlo section");
        let million_sha = extract_quoted_field(million_part, "sha256").expect("million sha256");
        let million_payload = vec![b'a'; 1_000_000];
        let seed_hex = extract_quoted_field(monte_part, "seed_hex").expect("seed_hex");
        let initial_seed = decode_hex_digest(seed_hex.as_bytes()).expect("32-byte seed");
        let mut checkpoints = std::collections::BTreeMap::new();
        for chunk in monte_part.split('{').skip(1) {
            if let (Some(round_pos), Some(sha)) = (
                chunk.find("\"round\":"),
                extract_quoted_field(chunk, "sha256"),
            ) {
                let after = chunk[round_pos + 8..].trim_start();
                let digits_len = after
                    .find(|c: char| !c.is_ascii_digit())
                    .unwrap_or(after.len());
                let round: usize = after[..digits_len].parse().expect("round integer");
                checkpoints.insert(round, sha.to_string());
            }
        }
        assert!(!checkpoints.is_empty());

        for backend in supported_host_backends() {
            let mut vector_count = 0usize;
            for chunk in vectors_part.split('{').skip(1) {
                if let (Some(msg_hex), Some(want)) = (
                    extract_quoted_field(chunk, "msg_hex"),
                    extract_quoted_field(chunk, "sha256"),
                ) {
                    let msg = unhex_bytes(msg_hex);
                    verify_backend_streaming(backend, &msg, want);
                    vector_count += 1;
                }
            }
            assert!(vector_count >= 25, "expected FIPS 180-4 + CAVP vectors");

            verify_backend_streaming(backend, &million_payload, million_sha);

            let mut cur_seed = initial_seed;
            let mut verified = 0usize;
            let mut buf = [0u8; 96];
            for round in 0..100usize {
                let mut md0 = cur_seed;
                let mut md1 = cur_seed;
                let mut md2 = cur_seed;
                for _ in 0..1000usize {
                    buf[0..32].copy_from_slice(&md0);
                    buf[32..64].copy_from_slice(&md1);
                    buf[64..96].copy_from_slice(&md2);
                    let next = digest_with_backend(backend, &buf);
                    md0 = md1;
                    md1 = md2;
                    md2 = next;
                }
                cur_seed = md2;
                if let Some(want) = checkpoints.get(&round) {
                    let got = encode_hex_lower(&cur_seed);
                    assert_eq!(
                        core::str::from_utf8(&got).unwrap(),
                        want.as_str(),
                        "{backend:?} monte carlo round {round} mismatch"
                    );
                    verified += 1;
                }
            }
            assert_eq!(verified, checkpoints.len());
        }
    }

    #[test]
    fn differential_against_core_sha256() {
        let mut payload = vec![0u8; 1024 * 1024 + 137];
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        for b in &mut payload {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (seed >> 24) as u8;
        }

        for backend in supported_host_backends() {
            assert_eq!(digest_with_backend(backend, b""), Sha256::digest(b""));
            assert_eq!(digest_with_backend(backend, b"abc"), Sha256::digest(b"abc"));

            for len in 0..=257 {
                assert_eq!(
                    digest_with_backend(backend, &payload[..len]),
                    Sha256::digest(&payload[..len]),
                    "{backend:?} mismatch at length {len}"
                );
            }

            // Cover exact single/pair/odd multi-block boundaries (notably 128B+64B AVX2 tail).
            for len in [64usize, 128, 192, 256, 320, 384, 512, 1024] {
                assert_eq!(
                    digest_with_backend(backend, &payload[..len]),
                    Sha256::digest(&payload[..len]),
                    "{backend:?} multi-block mismatch at length {len}"
                );
            }

            // Streaming misaligned chunk boundaries over 1 MiB+.
            let mut fast = FastSha256::with_backend(backend);
            let mut slow = Sha256::new();
            let mut off = 0usize;
            for step in [1usize, 7, 63, 64, 65, 191, 4093, 32771]
                .into_iter()
                .cycle()
            {
                if off >= payload.len() {
                    break;
                }
                let take = core::cmp::min(step, payload.len() - off);
                fast.update(&payload[off..off + take]);
                slow.update(&payload[off..off + take]);
                off += take;
            }
            assert_eq!(
                fast.finalize(),
                slow.finalize(),
                "{backend:?} stream mismatch"
            );
        }

        let mut sw = FastSha256::with_backend(Backend::Scalar);
        assert!(!sw.is_hardware_accelerated());
        sw.update(&payload[..128]);
        sw.update(&payload[128..]);
        assert_eq!(sw.finalize(), Sha256::digest(&payload));
    }

    #[test]
    fn arm64_sha2_hwcap_predicate() {
        assert!(!has_arm64_sha2_from_hwcap(0));
        assert!(!has_arm64_sha2_from_hwcap(HWCAP_ASIMD));
        assert!(!has_arm64_sha2_from_hwcap(HWCAP_SHA2));
        assert!(has_arm64_sha2_from_hwcap(HWCAP_ASIMD | HWCAP_SHA2));
        assert!(has_arm64_sha2_from_hwcap(
            HWCAP_ASIMD | HWCAP_SHA2 | (1 << 0) | (1 << 20)
        ));
    }

    #[test]
    fn hw_dispatch_active_when_supported() {
        let fast = FastSha256::default();
        let cached = detect_backend();
        assert_eq!(fast.backend, cached);
        assert_eq!(detect_backend(), cached);
        assert_eq!(
            fast.is_hardware_accelerated(),
            !matches!(cached, Backend::Scalar)
        );
        #[cfg(target_arch = "x86_64")]
        {
            let expected = match select_x86_sha256_tier(
                has_x86_sha_ni(),
                crate::cpuid::probe_x86_features(),
            ) {
                X86Sha256Tier::ShaNi => Backend::ShaNi,
                X86Sha256Tier::Avx2Bmi2 => Backend::Avx2Bmi2,
                X86Sha256Tier::Ssse3 => Backend::Ssse3,
                X86Sha256Tier::Scalar => Backend::Scalar,
            };
            assert_eq!(fast.backend, expected);
            eprintln!("sha256_hw x86_64 backend={:?}", fast.backend);
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        {
            assert_eq!(fast.is_hardware_accelerated(), has_arm64_sha2());
            eprintln!("sha256_hw aarch64 backend={:?}", fast.backend);
        }
    }
}
