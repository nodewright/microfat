//! `opt-level = 3` SHA-256 block compression kernels for `microfat` static-musl stubs (`#727`).
#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]
#![cfg_attr(not(test), deny(clippy::undocumented_unsafe_blocks))]

/// Initial FIPS 180-4 SHA-256 hash state words.
pub const IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// FIPS 180-4 SHA-256 round constants.
pub const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

macro_rules! sha256_round {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $wk:expr) => {{
        let s1 = $e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25);
        let ch = ($e & $f) ^ ((!$e) & $g);
        let t1 = $h.wrapping_add(s1).wrapping_add(ch).wrapping_add($wk);
        let s0 = $a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22);
        let maj = ($a & $b) ^ ($a & $c) ^ ($b & $c);
        let t2 = s0.wrapping_add(maj);
        $d = $d.wrapping_add(t1);
        $h = t1.wrapping_add(t2);
    }};
}

macro_rules! sha256_rounds_8 {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $wk:expr, $base:expr) => {{
        sha256_round!($a, $b, $c, $d, $e, $f, $g, $h, $wk[$base]);
        sha256_round!($h, $a, $b, $c, $d, $e, $f, $g, $wk[$base + 1]);
        sha256_round!($g, $h, $a, $b, $c, $d, $e, $f, $wk[$base + 2]);
        sha256_round!($f, $g, $h, $a, $b, $c, $d, $e, $wk[$base + 3]);
        sha256_round!($e, $f, $g, $h, $a, $b, $c, $d, $wk[$base + 4]);
        sha256_round!($d, $e, $f, $g, $h, $a, $b, $c, $wk[$base + 5]);
        sha256_round!($c, $d, $e, $f, $g, $h, $a, $b, $wk[$base + 6]);
        sha256_round!($b, $c, $d, $e, $f, $g, $h, $a, $wk[$base + 7]);
    }};
}

macro_rules! sha256_rounds_64 {
    ($state:ident, $wk:expr) => {{
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *$state;
        sha256_rounds_8!(a, b, c, d, e, f, g, h, $wk, 0);
        sha256_rounds_8!(a, b, c, d, e, f, g, h, $wk, 8);
        sha256_rounds_8!(a, b, c, d, e, f, g, h, $wk, 16);
        sha256_rounds_8!(a, b, c, d, e, f, g, h, $wk, 24);
        sha256_rounds_8!(a, b, c, d, e, f, g, h, $wk, 32);
        sha256_rounds_8!(a, b, c, d, e, f, g, h, $wk, 40);
        sha256_rounds_8!(a, b, c, d, e, f, g, h, $wk, 48);
        sha256_rounds_8!(a, b, c, d, e, f, g, h, $wk, 56);
        $state[0] = $state[0].wrapping_add(a);
        $state[1] = $state[1].wrapping_add(b);
        $state[2] = $state[2].wrapping_add(c);
        $state[3] = $state[3].wrapping_add(d);
        $state[4] = $state[4].wrapping_add(e);
        $state[5] = $state[5].wrapping_add(f);
        $state[6] = $state[6].wrapping_add(g);
        $state[7] = $state[7].wrapping_add(h);
    }};
}

#[forbid(unsafe_code)]
mod scalar {
    use super::K;

    /// Compresses a single pre-scheduled 64-word `W[i] + K[i]` block into `state`.
    #[inline(never)]
    pub(crate) fn compress_wk(state: &mut [u32; 8], wk: &[u32; 64]) {
        sha256_rounds_64!(state, wk);
    }

    /// Compresses full 64-byte SHA-256 blocks using safe unrolled scalar arithmetic at `opt-level = 3`.
    #[inline(never)]
    pub fn compress_blocks_scalar(state: &mut [u32; 8], blocks: &[u8]) {
        for block in blocks.as_chunks::<64>().0 {
            let mut w = [0u32; 64];
            let mut wk = [0u32; 64];
            for i in 0..16 {
                let off = i * 4;
                w[i] = u32::from_be_bytes([
                    block[off],
                    block[off + 1],
                    block[off + 2],
                    block[off + 3],
                ]);
                wk[i] = w[i].wrapping_add(K[i]);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
                wk[i] = w[i].wrapping_add(K[i]);
            }
            compress_wk(state, &wk);
        }
    }
}

pub use scalar::compress_blocks_scalar;

#[cfg(target_arch = "x86_64")]
mod x86_64_impl {
    use super::scalar::compress_wk;
    use super::K;
    use core::arch::x86_64::{
        _mm256_add_epi32, _mm256_alignr_epi8, _mm256_castsi256_si128, _mm256_extracti128_si256,
        _mm256_or_si256, _mm256_set_m128i, _mm256_shuffle_epi8, _mm256_slli_epi32,
        _mm256_slli_si256, _mm256_srli_epi32, _mm256_srli_si256, _mm256_xor_si256, _mm_add_epi32,
        _mm_alignr_epi8, _mm_loadu_si128, _mm_or_si128, _mm_set_epi32, _mm_set_epi8,
        _mm_sha256msg1_epu32, _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32, _mm_shuffle_epi32,
        _mm_shuffle_epi8, _mm_slli_epi32, _mm_slli_si128, _mm_srli_epi32, _mm_srli_si128,
        _mm_storeu_si128, _mm_xor_si128,
    };

    /// Compresses full 64-byte blocks using x86-64 SHA-NI hardware instructions.
    ///
    /// # Safety
    /// Caller must ensure runtime `sha`, `sse2`, `ssse3`, and `sse4.1` support.
    #[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
    pub unsafe fn compress_blocks_shani(state: &mut [u32; 8], blocks: &[u8]) {
        macro_rules! step4 {
            ($state0:ident, $state1:ident, $msg:expr, $k_base:expr) => {{
                let k_vec = _mm_set_epi32(
                    K[$k_base + 3] as i32,
                    K[$k_base + 2] as i32,
                    K[$k_base + 1] as i32,
                    K[$k_base] as i32,
                );
                let wk = _mm_add_epi32($msg, k_vec);
                $state1 = _mm_sha256rnds2_epu32($state1, $state0, wk);
                let wk_hi = _mm_shuffle_epi32::<0x0E>(wk);
                $state0 = _mm_sha256rnds2_epu32($state0, $state1, wk_hi);
            }};
        }

        macro_rules! next_msg {
            ($w0:expr, $w1:expr, $w2:expr, $w3:expr) => {{
                let t = _mm_sha256msg1_epu32($w0, $w1);
                let t2 = _mm_add_epi32(t, _mm_alignr_epi8::<4>($w3, $w2));
                _mm_sha256msg2_epu32(t2, $w3)
            }};
        }

        let bswap = _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);
        let mut off = 0usize;
        while off + 64 <= blocks.len() {
            // SAFETY: Loop guard `off + 64 <= blocks.len()` guarantees all 64 bytes at `off..off + 64` are in bounds.
            let (m0, m1, m2, m3) = unsafe {
                let ptr = blocks.as_ptr().add(off);
                (
                    _mm_loadu_si128(ptr.cast()),
                    _mm_loadu_si128(ptr.add(16).cast()),
                    _mm_loadu_si128(ptr.add(32).cast()),
                    _mm_loadu_si128(ptr.add(48).cast()),
                )
            };
            let mut msg0 = _mm_shuffle_epi8(m0, bswap);
            let mut msg1 = _mm_shuffle_epi8(m1, bswap);
            let mut msg2 = _mm_shuffle_epi8(m2, bswap);
            let mut msg3 = _mm_shuffle_epi8(m3, bswap);

            let mut state0 = _mm_set_epi32(
                state[0] as i32,
                state[1] as i32,
                state[4] as i32,
                state[5] as i32,
            );
            let mut state1 = _mm_set_epi32(
                state[2] as i32,
                state[3] as i32,
                state[6] as i32,
                state[7] as i32,
            );

            step4!(state0, state1, msg0, 0);
            step4!(state0, state1, msg1, 4);
            step4!(state0, state1, msg2, 8);
            step4!(state0, state1, msg3, 12);

            let mut round = 16usize;
            while round < 64 {
                msg0 = next_msg!(msg0, msg1, msg2, msg3);
                step4!(state0, state1, msg0, round);

                msg1 = next_msg!(msg1, msg2, msg3, msg0);
                step4!(state0, state1, msg1, round + 4);

                msg2 = next_msg!(msg2, msg3, msg0, msg1);
                step4!(state0, state1, msg2, round + 8);

                msg3 = next_msg!(msg3, msg0, msg1, msg2);
                step4!(state0, state1, msg3, round + 12);

                round += 16;
            }

            let mut s0 = [0u32; 4];
            let mut s1 = [0u32; 4];
            // SAFETY: `s0` and `s1` are 16-byte stack buffers valid for unaligned `_mm_storeu_si128`.
            unsafe {
                _mm_storeu_si128(s0.as_mut_ptr().cast(), state0);
                _mm_storeu_si128(s1.as_mut_ptr().cast(), state1);
            }

            state[0] = state[0].wrapping_add(s0[3]);
            state[1] = state[1].wrapping_add(s0[2]);
            state[2] = state[2].wrapping_add(s1[3]);
            state[3] = state[3].wrapping_add(s1[2]);
            state[4] = state[4].wrapping_add(s0[1]);
            state[5] = state[5].wrapping_add(s0[0]);
            state[6] = state[6].wrapping_add(s1[1]);
            state[7] = state[7].wrapping_add(s1[0]);

            off += 64;
        }
    }

    macro_rules! sigma0_128 {
        ($v:expr) => {{
            let r7 = _mm_or_si128(_mm_srli_epi32::<7>($v), _mm_slli_epi32::<25>($v));
            let r18 = _mm_or_si128(_mm_srli_epi32::<18>($v), _mm_slli_epi32::<14>($v));
            let s3 = _mm_srli_epi32::<3>($v);
            _mm_xor_si128(_mm_xor_si128(r7, r18), s3)
        }};
    }

    macro_rules! sigma1_128 {
        ($v:expr) => {{
            let r17 = _mm_or_si128(_mm_srli_epi32::<17>($v), _mm_slli_epi32::<15>($v));
            let r19 = _mm_or_si128(_mm_srli_epi32::<19>($v), _mm_slli_epi32::<13>($v));
            let s10 = _mm_srli_epi32::<10>($v);
            _mm_xor_si128(_mm_xor_si128(r17, r19), s10)
        }};
    }

    macro_rules! next_msg_128 {
        ($x0:expr, $x1:expr, $x2:expr, $x3:expr) => {{
            let w_m15 = _mm_alignr_epi8::<4>($x1, $x0);
            let w_m7 = _mm_alignr_epi8::<4>($x3, $x2);
            let t0 = _mm_add_epi32(_mm_add_epi32($x0, sigma0_128!(w_m15)), w_m7);
            let s1_lo = sigma1_128!(_mm_srli_si128::<8>($x3));
            let t1 = _mm_add_epi32(t0, s1_lo);
            let s1_hi = sigma1_128!(_mm_slli_si128::<8>(t1));
            _mm_add_epi32(t1, s1_hi)
        }};
    }

    macro_rules! k_vec_128 {
        ($idx:expr) => {
            _mm_set_epi32(
                K[$idx + 3] as i32,
                K[$idx + 2] as i32,
                K[$idx + 1] as i32,
                K[$idx] as i32,
            )
        };
    }

    macro_rules! schedule_block_128 {
        ($m0:expr, $m1:expr, $m2:expr, $m3:expr, $bswap:expr, $wk:ident) => {{
            let mut x0 = _mm_shuffle_epi8($m0, $bswap);
            let mut x1 = _mm_shuffle_epi8($m1, $bswap);
            let mut x2 = _mm_shuffle_epi8($m2, $bswap);
            let mut x3 = _mm_shuffle_epi8($m3, $bswap);

            macro_rules! store_wk_128 {
                ($idx:expr, $x:expr) => {{
                    let sum = _mm_add_epi32($x, k_vec_128!($idx));
                    // SAFETY: `$wk` has length 64 (`u32`) and every `$idx <= 60`, so `$idx..$idx + 4` fits cleanly.
                    unsafe { _mm_storeu_si128($wk.as_mut_ptr().add($idx).cast(), sum) };
                }};
            }

            store_wk_128!(0, x0);
            store_wk_128!(4, x1);
            store_wk_128!(8, x2);
            store_wk_128!(12, x3);

            let mut round = 16usize;
            while round < 64 {
                x0 = next_msg_128!(x0, x1, x2, x3);
                store_wk_128!(round, x0);
                x1 = next_msg_128!(x1, x2, x3, x0);
                store_wk_128!(round + 4, x1);
                x2 = next_msg_128!(x2, x3, x0, x1);
                store_wk_128!(round + 8, x2);
                x3 = next_msg_128!(x3, x0, x1, x2);
                store_wk_128!(round + 12, x3);
                round += 16;
            }
        }};
    }

    /// Compresses full 64-byte blocks using x86-64 SSSE3 4-way message scheduling.
    ///
    /// # Safety
    /// Caller must ensure runtime `ssse3` support.
    #[target_feature(enable = "ssse3")]
    pub unsafe fn compress_blocks_ssse3(state: &mut [u32; 8], blocks: &[u8]) {
        let bswap = _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);
        let mut wk = [0u32; 64];
        let mut off = 0usize;
        while off + 64 <= blocks.len() {
            // SAFETY: Loop guard `off + 64 <= blocks.len()` guarantees 64 bytes at `off..off + 64` are in bounds.
            let (m0, m1, m2, m3) = unsafe {
                let ptr = blocks.as_ptr().add(off);
                (
                    _mm_loadu_si128(ptr.cast()),
                    _mm_loadu_si128(ptr.add(16).cast()),
                    _mm_loadu_si128(ptr.add(32).cast()),
                    _mm_loadu_si128(ptr.add(48).cast()),
                )
            };
            schedule_block_128!(m0, m1, m2, m3, bswap, wk);
            compress_wk(state, &wk);
            off += 64;
        }
    }

    #[target_feature(enable = "avx2,bmi2")]
    #[inline(never)]
    unsafe fn compress_wk_bmi2(state: &mut [u32; 8], wk: &[u32; 64]) {
        sha256_rounds_64!(state, wk);
    }

    /// Compresses full 64-byte blocks using x86-64 AVX2 2-block parallel message scheduling and BMI2 rounds.
    ///
    /// # Safety
    /// Caller must ensure runtime `osxsave` (`XCR0[2:1]`), `avx2`, and `bmi2` support.
    #[target_feature(enable = "avx2,bmi2")]
    pub unsafe fn compress_blocks_avx2_bmi2(state: &mut [u32; 8], blocks: &[u8]) {
        macro_rules! sigma0_256 {
            ($v:expr) => {{
                let r7 = _mm256_or_si256(_mm256_srli_epi32::<7>($v), _mm256_slli_epi32::<25>($v));
                let r18 = _mm256_or_si256(_mm256_srli_epi32::<18>($v), _mm256_slli_epi32::<14>($v));
                let s3 = _mm256_srli_epi32::<3>($v);
                _mm256_xor_si256(_mm256_xor_si256(r7, r18), s3)
            }};
        }

        macro_rules! sigma1_256 {
            ($v:expr) => {{
                let r17 = _mm256_or_si256(_mm256_srli_epi32::<17>($v), _mm256_slli_epi32::<15>($v));
                let r19 = _mm256_or_si256(_mm256_srli_epi32::<19>($v), _mm256_slli_epi32::<13>($v));
                let s10 = _mm256_srli_epi32::<10>($v);
                _mm256_xor_si256(_mm256_xor_si256(r17, r19), s10)
            }};
        }

        macro_rules! next_msg_256 {
            ($x0:expr, $x1:expr, $x2:expr, $x3:expr) => {{
                let w_m15 = _mm256_alignr_epi8::<4>($x1, $x0);
                let w_m7 = _mm256_alignr_epi8::<4>($x3, $x2);
                let t0 = _mm256_add_epi32(_mm256_add_epi32($x0, sigma0_256!(w_m15)), w_m7);
                let s1_lo = sigma1_256!(_mm256_srli_si256::<8>($x3));
                let t1 = _mm256_add_epi32(t0, s1_lo);
                let s1_hi = sigma1_256!(_mm256_slli_si256::<8>(t1));
                _mm256_add_epi32(t1, s1_hi)
            }};
        }

        let bswap128 = _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);
        let bswap256 = _mm256_set_m128i(bswap128, bswap128);
        let mut wk0 = [0u32; 64];
        let mut wk1 = [0u32; 64];
        let mut off = 0usize;

        while off + 128 <= blocks.len() {
            // SAFETY: Loop guard `off + 128 <= blocks.len()` guarantees all 128 bytes at `off..off + 128` are in bounds.
            let (m0, m1, m2, m3) = unsafe {
                let p0 = blocks.as_ptr().add(off);
                let p1 = p0.add(64);
                (
                    _mm256_set_m128i(_mm_loadu_si128(p1.cast()), _mm_loadu_si128(p0.cast())),
                    _mm256_set_m128i(
                        _mm_loadu_si128(p1.add(16).cast()),
                        _mm_loadu_si128(p0.add(16).cast()),
                    ),
                    _mm256_set_m128i(
                        _mm_loadu_si128(p1.add(32).cast()),
                        _mm_loadu_si128(p0.add(32).cast()),
                    ),
                    _mm256_set_m128i(
                        _mm_loadu_si128(p1.add(48).cast()),
                        _mm_loadu_si128(p0.add(48).cast()),
                    ),
                )
            };

            let mut x0 = _mm256_shuffle_epi8(m0, bswap256);
            let mut x1 = _mm256_shuffle_epi8(m1, bswap256);
            let mut x2 = _mm256_shuffle_epi8(m2, bswap256);
            let mut x3 = _mm256_shuffle_epi8(m3, bswap256);

            macro_rules! store_wk_256 {
                ($idx:expr, $x:expr) => {{
                    let k128 = k_vec_128!($idx);
                    let k256 = _mm256_set_m128i(k128, k128);
                    let sum = _mm256_add_epi32($x, k256);
                    // SAFETY: `wk0`/`wk1` have length 64 (`u32`) and `$idx <= 60`, so `$idx..$idx + 4` fits cleanly.
                    unsafe {
                        _mm_storeu_si128(
                            wk0.as_mut_ptr().add($idx).cast(),
                            _mm256_castsi256_si128(sum),
                        );
                        _mm_storeu_si128(
                            wk1.as_mut_ptr().add($idx).cast(),
                            _mm256_extracti128_si256::<1>(sum),
                        );
                    }
                }};
            }

            store_wk_256!(0, x0);
            store_wk_256!(4, x1);
            store_wk_256!(8, x2);
            store_wk_256!(12, x3);

            let mut round = 16usize;
            while round < 64 {
                x0 = next_msg_256!(x0, x1, x2, x3);
                store_wk_256!(round, x0);
                x1 = next_msg_256!(x1, x2, x3, x0);
                store_wk_256!(round + 4, x1);
                x2 = next_msg_256!(x2, x3, x0, x1);
                store_wk_256!(round + 8, x2);
                x3 = next_msg_256!(x3, x0, x1, x2);
                store_wk_256!(round + 12, x3);
                round += 16;
            }

            // SAFETY: Caller has already verified `avx2` + `bmi2` support.
            unsafe {
                compress_wk_bmi2(state, &wk0);
                compress_wk_bmi2(state, &wk1);
            }
            off += 128;
        }

        if off + 64 <= blocks.len() {
            // SAFETY: Branch guard `off + 64 <= blocks.len()` guarantees 64 bytes at `off..off + 64` are in bounds.
            let (m0, m1, m2, m3) = unsafe {
                let ptr = blocks.as_ptr().add(off);
                (
                    _mm_loadu_si128(ptr.cast()),
                    _mm_loadu_si128(ptr.add(16).cast()),
                    _mm_loadu_si128(ptr.add(32).cast()),
                    _mm_loadu_si128(ptr.add(48).cast()),
                )
            };
            schedule_block_128!(m0, m1, m2, m3, bswap128, wk0);
            // SAFETY: Caller has already verified `avx2` + `bmi2` support.
            unsafe { compress_wk_bmi2(state, &wk0) };
        }
    }
}

#[cfg(target_arch = "x86_64")]
pub use x86_64_impl::{compress_blocks_avx2_bmi2, compress_blocks_shani, compress_blocks_ssse3};

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
mod aarch64_impl {
    use super::K;
    use core::arch::aarch64::{
        vaddq_u32, vld1q_u32, vld1q_u8, vreinterpretq_u32_u8, vrev32q_u8, vsha256h2q_u32,
        vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32, vst1q_u32,
    };

    /// Compresses full 64-byte blocks using ARMv8 SHA2 hardware instructions.
    ///
    /// # Safety
    /// Caller must ensure runtime little-endian `aarch64` `asimd` + `sha2` support.
    #[target_feature(enable = "sha2")]
    pub unsafe fn compress_blocks_arm64_sha2(state: &mut [u32; 8], blocks: &[u8]) {
        if blocks.len() < 64 {
            return;
        }

        macro_rules! step4 {
            ($abcd:ident, $efgh:ident, $msg:expr, $k_base:expr) => {{
                // SAFETY: Every call site passes `$k_base <= 60`, keeping `$k_base..$k_base + 4` within `K: [u32; 64]`.
                let k_vec = unsafe { vld1q_u32(K.as_ptr().add($k_base)) };
                let wk = vaddq_u32($msg, k_vec);
                let abcd_prev = $abcd;
                $abcd = vsha256hq_u32($abcd, $efgh, wk);
                $efgh = vsha256h2q_u32($efgh, abcd_prev, wk);
            }};
        }

        // SAFETY: `state` has length 8 (`[u32; 8]`), so offsets `0..4` and `4..8` are valid 4-byte aligned reads.
        let (mut abcd, mut efgh) =
            unsafe { (vld1q_u32(state.as_ptr()), vld1q_u32(state.as_ptr().add(4))) };

        let mut off = 0usize;
        while off + 64 <= blocks.len() {
            let abcd_save = abcd;
            let efgh_save = efgh;

            // SAFETY: Loop guard `off + 64 <= blocks.len()` guarantees all 64 bytes at `off..off + 64` are in bounds.
            let (raw0, raw1, raw2, raw3) = unsafe {
                let ptr = blocks.as_ptr().add(off);
                (
                    vld1q_u8(ptr),
                    vld1q_u8(ptr.add(16)),
                    vld1q_u8(ptr.add(32)),
                    vld1q_u8(ptr.add(48)),
                )
            };
            let mut msg0 = vreinterpretq_u32_u8(vrev32q_u8(raw0));
            let mut msg1 = vreinterpretq_u32_u8(vrev32q_u8(raw1));
            let mut msg2 = vreinterpretq_u32_u8(vrev32q_u8(raw2));
            let mut msg3 = vreinterpretq_u32_u8(vrev32q_u8(raw3));

            step4!(abcd, efgh, msg0, 0);
            step4!(abcd, efgh, msg1, 4);
            step4!(abcd, efgh, msg2, 8);
            step4!(abcd, efgh, msg3, 12);

            let mut round = 16usize;
            while round < 64 {
                msg0 = vsha256su1q_u32(vsha256su0q_u32(msg0, msg1), msg2, msg3);
                step4!(abcd, efgh, msg0, round);

                msg1 = vsha256su1q_u32(vsha256su0q_u32(msg1, msg2), msg3, msg0);
                step4!(abcd, efgh, msg1, round + 4);

                msg2 = vsha256su1q_u32(vsha256su0q_u32(msg2, msg3), msg0, msg1);
                step4!(abcd, efgh, msg2, round + 8);

                msg3 = vsha256su1q_u32(vsha256su0q_u32(msg3, msg0), msg1, msg2);
                step4!(abcd, efgh, msg3, round + 12);

                round += 16;
            }

            abcd = vaddq_u32(abcd, abcd_save);
            efgh = vaddq_u32(efgh, efgh_save);
            off += 64;
        }

        // SAFETY: `state` has length 8 (`[u32; 8]`), so offsets `0..4` and `4..8` are valid 4-byte aligned writes.
        unsafe {
            vst1q_u32(state.as_mut_ptr(), abcd);
            vst1q_u32(state.as_mut_ptr().add(4), efgh);
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
pub use aarch64_impl::compress_blocks_arm64_sha2;

#[cfg(test)]
mod tests {
    use super::*;

    fn finish_sha256(msg: &[u8]) -> [u8; 32] {
        let mut state = IV;
        let full = msg.len() & !63;
        if full > 0 {
            compress_blocks_scalar(&mut state, &msg[..full]);
        }
        let mut tail = [0u8; 128];
        let rem = msg.len() - full;
        tail[..rem].copy_from_slice(&msg[full..]);
        tail[rem] = 0x80;
        let total_blocks_len = if rem + 1 > 56 { 128 } else { 64 };
        let bit_len = (msg.len() as u64).wrapping_mul(8);
        tail[total_blocks_len - 8..total_blocks_len].copy_from_slice(&bit_len.to_be_bytes());
        compress_blocks_scalar(&mut state, &tail[..total_blocks_len]);
        let mut out = [0u8; 32];
        for (i, w) in state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    #[test]
    fn scalar_kernel_matches_nist_vectors() {
        assert_eq!(
            finish_sha256(b""),
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55
            ]
        );
        assert_eq!(
            finish_sha256(b"abc"),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad
            ]
        );
        assert_eq!(
            finish_sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            [
                0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e,
                0x60, 0x39, 0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4,
                0x19, 0xdb, 0x06, 0xc1
            ]
        );
    }
}
