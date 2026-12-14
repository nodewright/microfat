# `zrip-decode` 0.8.25 & Offline `minlz` / OpenZL Track 4A Evaluation (`#742`)

Upgrade `zrip-decode` in [`rust/Cargo.toml`](../../rust/Cargo.toml) from `0.8.18` to `0.8.25` with `default-features = false, features = ["alloc"]`, retaining `#![no_std]`, `#![forbid(unsafe_code)]`, zero wire-format changes, and zero formal-proof churn. Reject enabling `zrip-decode/simd` (`fearless_simd`) on production launcher stubs and record a negative Track 4A promotion gate for `minio/minlz` and OpenZL/PivCo-Huffman on Go ELF workloads. This is the bounded `v0.6.0` evaluation and deliverable for [#742](https://github.com/nodewright/microfat/issues/742).

## Summary of findings

1. **`zrip-decode` `0.8.18` -> `0.8.25` (`no_std + alloc`)**:
   - [`rust/Cargo.lock`](../../rust/Cargo.lock) already resolved `zrip-decode 0.8.25` (`zrip-core 0.14.7`); raising the manifest lower bound in [`rust/Cargo.toml`](../../rust/Cargo.toml) from `0.8.18` to `0.8.25` incurs **0 B binary delta** against `origin/main` (`248,864 B` `minimal` and `339,856 B` `full` on `x86_64-unknown-linux-musl`; `234,256 B` `minimal` and `314,072 B` `full` on `aarch64-unknown-linux-musl`), remaining under the `~260 KiB` (`266,240 B`) minimal stub budget.
   - Relative to an actual `0.8.18` lockfile, `0.8.25` adds `+12,904 B` on `x86_64` `minimal` (`+30,080 B` on `aarch64` `minimal`, reflecting `0.8.20` `exec/aarch64.rs` row-decoding and `0.8.23` static compile-time predefined sequence tables), improves real `amd64` `PushDecoder` block throughput by **`+1.0%–5.7%`** (`781.1–1,178.5 MB/s` vs `757.2–1,149.4 MB/s`), and keeps end-to-end cold `memfd` Format v3 launch parity (`0.959x–1.032x` across 8 Go corpus groups).
2. **`fearless_simd` (`zrip-decode/simd`) rejected for production stubs**:
   - In `zrip-decode 0.8.25`, `simd = ["std", "dep:fearless_simd"]` requires `feature = "std"` (`fearless_simd::Level::new()`), violating `#![no_std]` on `microfat-stub-{runtime,minimal,full}`.
   - `simd_body!` in `zrip-decode 0.8.25` (`src/lib.rs`) is gated on `target_arch = "x86_64", not(target_feature = "avx2")` — there is **no `aarch64` (`arm64`) `fearless_simd` dispatch path** in `0.8.25`.
   - Enabling `std + simd` adds `+103,456 B` (`+101.0 KiB`) for `fearless_simd` alone on top of a `356.1 KiB` (`364,608 B`) `std` static musl baseline, blowing past the `~260 KiB` minimal stub budget while yielding only **`+3.4%–7.2%`** (`820.1–1,231.7 MB/s`) on raw `128 KiB` Format v3 block decoding (far below the `1.8x` Track 4A threshold).
3. **`minio/minlz` & `minlz-rs` do not clear Format v4 Track 4A**:
   - On the deduplicated `128 KiB` `elffilter`-normalized Format v3 block pools of the pinned 4-family Go ELF corpus, `github.com/minio/minlz v1.0.1` (`LevelSmallest`) produces **`+10.1%–22.1%` larger pools** than Format v3 `zstd:best` (`7.37 MB` vs `6.17 MB` on `actionlint/stripped`; `46.58 MB` vs `38.16 MB` on `task/stripped`).
   - Simulating a **pool-level shared Huffman table** (`256`-symbol canonical, max 11-bit code lengths, `132 B` once per pool) over `minlz` `LevelSmallest` blocks (and over stream-split MinLZ literals + control/offsets) reduces the penalty but still leaves MinLZ **`+5.6%–12.8%` larger** than `zstd:best` because MinLZ lacks FSE entropy coding for match/literal lengths and offsets. Meanwhile, per-block Zstd entropy headers across `128 KiB` chunks total only **`0.11%–0.23%`** (`13.4–95.9 KiB`) of the Format v3 pool, leaving negligible table overhead to amortize at `128 KiB`.
   - Auditing `minlz-rs 1.2.3` (`KarpelesLab/minlz-rs`): although `--no-default-features --features minlz` compiles `#![no_std]` + `alloc`, it is **`BSD-3-Clause`** (disallowed by [`rust/deny.toml`](../../rust/deny.toml)), uses **`unsafe` raw pointer arithmetic** in `src/minlz/block/decode.rs` (violating `#![forbid(unsafe_code)]`), gates AVX2/SSSE3 dispatch on `feature = "std"` (`no_std` falls back to scalar `1,076.3–1,549.7 MB/s` / `1.38x–1.41x` vs `zrip-decode` in the 5 tabulated groups and `1,076.3–1,736.5 MB/s` / `1.38x–1.47x` across all 8 groups, `< 1.8x`), and produces `+25.0%–27.0%` larger pools on stripped groups (`+12.4%–13.6%` on unstripped groups, `+12.9%` on `actionlint/unstripped`) than `zstd:best`.
4. **OpenZL (`mopenzl 0.2.10`, `ozlrip 0.6.0`) & `PivCo-Huffman` do not clear Track 4A**:
   - On unstructured/mixed `128 KiB` ELF chunks, OpenZL `CompressGeneric` selects `StandardGraph::Zstd`, producing `+0.5%–3.0%` larger pools than Format v3 `zstd:best`; `StandardGraph::FieldLz` rejects raw ELF byte streams; standalone `StandardGraph::HuffmanPivco` (`PivCo-Huffman`) achieves only `~33%` compression (`12.10 MB` on `actionlint/stripped`, `91.25 MB` on `task/stripped`) at `453–1,752 MB/s`.
   - `mopenzl` (`no_std + decompression + pivco-huffman + zstd`) adds `+449.7 KiB` (`825,120 B` total in a static musl probe), and `ozlrip 0.6.0` adds `+380.7 KiB` (`754,464 B`, plus fails to resolve alongside `zrip-core 0.14.7`), breaking the `~260 KiB` stub budget.

---

## Protocol, environment, and corpus identity

- **Host hardware & OS**: Native `linux/amd64` AMD Ryzen 9 3950X (`16` cores / `32` logical CPUs, `AVX2`, `BMI1/2`, `SHA-NI`), kernel `7.3.8-201.nobara.fc44.x86_64`.
- **Toolchains**: Go `1.27.5` (`GOTOOLCHAIN=local`), Rust `1.100.1` (`x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`), Miri `nightly-2026-11-25`, Kani `0.68.0`, Verus `v0.2026.12.06.d8ac11a`.
- **Corpus**: Pinned 4-family Go ELF corpus built via [`scripts/codec-policy-corpus.sh`](../../scripts/codec-policy-corpus.sh) from [`experiments/codecpolicy/sources.lock.json`](../../experiments/codecpolicy/sources.lock.json): `actionlint v1.7.12`, `fortio v1.76.0`, `govulncheck v1.9.0`, and `task v3.54.0` (`stripped` and `unstripped`, `amd64` `v1`/`v2`/`v3`, `CGO_ENABLED=0`).
- **Workspace isolation**: All `fearless_simd`, `minlz`, `minlz-rs`, `mopenzl`, and `ozlrip` probes were built and benchmarked in disposable `/tmp/eval-742-{go,rust}` harnesses strictly outside `rust/Cargo.{toml,lock}` and root `go.mod`, preserving production `.note.microfat.deps` and `rust/deny.toml` (`Apache-2.0`/`MIT` only).
- **ARM64 scope limitation**: `aarch64-unknown-linux-musl` binary sizes were measured via cross-compiled static musl release builds, and `zrip-decode 0.8.25` `aarch64` dispatch was verified by source inspection. No `arm64` runtime timing was collected on this `x86_64` host; QEMU user-mode timing is excluded as non-representative of native `arm64` performance.

---

## 1. `zrip-decode` `0.8.18` vs `0.8.25` (`no_std`) vs `0.8.25 + fearless_simd`

### Static musl stub sizes & safety properties

| Target / Artifact | `0.8.18` (`no_std+alloc`) | `0.8.25` (`no_std+alloc`) | Delta vs `0.8.18` | Budget / Invariant |
| --- | ---: | ---: | ---: | --- |
| `x86_64` `microfat-stub-minimal` | 235,960 B | 248,864 B | +12,904 B (+5.47%) | `<= ~260 KiB` (266,240 B) |
| `x86_64` `microfat-stub-full` | 326,752 B | 339,856 B | +13,104 B (+4.01%) | Full diagnostic stub |
| `aarch64` `microfat-stub-minimal` | 204,176 B | 234,256 B | +30,080 B (+14.73%) | `<= ~260 KiB` (266,240 B) |
| `aarch64` `microfat-stub-full` | 283,976 B | 314,072 B | +30,096 B (+10.60%) | Full diagnostic stub |

Isolated `x86_64-unknown-linux-musl` `opt-level = "z"`, `lto = "fat"`, `strip = true` binary size probe (over `baseline_std_empty` = `364,608 B`):

| Probe configuration | Binary bytes | Delta over `std` baseline | `#![no_std]` | `#![forbid(unsafe_code)]` | `rust/deny.toml` (`Apache-2.0`/`MIT`) |
| --- | ---: | ---: | :---: | :---: | :---: |
| `baseline_std_empty` (`std` CLI skeleton) | 364,608 | — | No (`std`) | Yes | Yes |
| `zrip-decode 0.8.25` (`alloc` only) | 465,824 | +101,216 B | **Yes** | **Yes** | **Yes** |
| `zrip-decode 0.8.25` (`std + simd` / `fearless_simd 1.3.0`) | 569,280 | +204,672 B (**+103,456 B** for `simd`) | **No (`std`)** | Yes | Yes |
| `minlz 1.2.3` (`minlz`, no `std`) | 367,744 | +3,136 B | Yes | **No (`unsafe`)** | **No (`BSD-3-Clause`)** |
| `minlz 1.2.3` (`minlz + std`, AVX2/SSSE3) | 372,576 | +7,968 B | **No (`std`)** | **No (`unsafe`)** | **No (`BSD-3-Clause`)** |
| `ozlrip 0.6.0` (`alloc + zstd + lz4`, `zrip-decode 0.8.13`) | 754,464 | +389,856 B | Yes | Yes | Yes (incompatible `zrip-core 0.11`) |
| `mopenzl 0.2.10` (`no_std + decompression + pivco + zstd`) | 825,120 | +460,512 B | Yes | `#![cfg_attr(not(test), forbid(unsafe_code))]` (0 non-test `unsafe` uses) | Yes (`MIT OR Apache-2.0`) |

### `amd64` Zstd block decode throughput (`128 KiB` Format v3 `zstd:best` pools)

Each cell reports the **median MB/s over 7 outer trials** on native `x86_64` (`AMD Ryzen 9 3950X`) decoding every `128 KiB` `elffilter`-transformed `zstd:best` block via `zrip_decode::push::PushDecoder` (the exact sans-I/O API used by `microfat-stub-runtime`) and `DecompressContext::decompress_into`:

| Group (`3` variants) | `0.8.18` `no_std` (`push` / `ctx` MB/s) | `0.8.25` `no_std` (`push` / `ctx` MB/s) | `0.8.25` `std+simd` (`push` / `ctx` MB/s) | `0.8.25` `no_std +avx2` (`push` / `ctx` MB/s) | `0.8.25` `no_std` vs `0.8.18` (`push`) | `0.8.25` `simd` vs `no_std` (`push`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `actionlint / stripped` | 813.0 / 822.3 | 840.7 / 822.6 | 901.0 / 913.7 | 931.1 / 901.3 | +3.4% | +7.2% |
| `actionlint / unstripped` | 1048.8 / 1102.5 | 1100.5 / 1069.9 | 1137.6 / 1152.6 | 1176.2 / 1203.5 | +4.9% | +3.4% |
| `fortio / stripped` | 801.6 / 755.3 | 809.3 / 770.7 | 854.6 / 802.5 | 862.8 / 814.1 | +1.0% | +5.6% |
| `fortio / unstripped` | 1012.3 / 1008.6 | 1056.2 / 1033.7 | 1109.4 / 1081.9 | 1135.1 / 1101.1 | +4.3% | +5.0% |
| `govulncheck / stripped` | 757.2 / 708.8 | 781.1 / 740.4 | 820.1 / 767.7 | 841.1 / 784.6 | +3.2% | +5.0% |
| `govulncheck / unstripped` | 978.4 / 969.4 | 1032.6 / 1010.3 | 1081.0 / 1055.0 | 1117.2 / 1084.1 | +5.5% | +4.7% |
| `task / stripped` | 905.9 / 889.9 | 957.3 / 886.3 | 1000.0 / 957.5 | 1037.8 / 977.0 | +5.7% | +4.5% |
| `task / unstripped` | 1149.4 / 1140.7 | 1178.5 / 1158.7 | 1231.7 / 1213.4 | 1289.1 / 1239.3 | +2.5% | +4.5% |

### End-to-end Format v3 cold `memfd` launch (`stub-minimal` `0.8.18` vs `0.8.25`, `#![no_std]`)

Median wall-clock execution latency (`MICROFAT_EXEC_MODE=memfd`, telemetry disabled via `XDG_CONFIG_HOME`, `15` interleaved paired rounds after `2` warmups, `GOMAXPROCS=4` pack with `--format-version 3 --profile size --compression zstd --compression-level best --dict-profitable`):

| Group | Command | `0.8.18` median (ms) | `0.8.25` median (ms) | Ratio (`0.8.25 / 0.8.18`) |
| --- | --- | ---: | ---: | ---: |
| `actionlint / stripped` | `-version` | 12.68 | 12.87 | 1.015x |
| `actionlint / unstripped` | `-version` | 18.46 | 19.06 | 1.032x |
| `fortio / stripped` | `version` | 45.43 | 45.78 | 1.008x |
| `fortio / unstripped` | `version` | 50.55 | 50.11 | 0.991x |
| `govulncheck / stripped` | `-version` | 147.87 | 141.79 | 0.959x |
| `govulncheck / unstripped` | `-version` | 122.41 | 122.14 | 0.998x |
| `task / stripped` | `--version` | 124.40 | 123.19 | 0.990x |
| `task / unstripped` | `--version` | 145.84 | 145.47 | 0.997x |

**Conclusion**: Bumping `zrip-decode` to `0.8.25` (`no_std + alloc`) captures `+1.0%–5.7%` block-decode speedups (`PushDecoder` boxed state, zero-skip block reuse, single-pass 16-bit Huffman rows, and in-place dictionary sequence table reuse) with zero `memfd` regression, zero stub bloat vs `Cargo.lock`, and clean Kani (`38/38`), Verus (`23/23`), and Miri verification. Enabling `fearless_simd` (`+3.4%–7.2%` block decode) cannot justify breaking `#![no_std]`, adding `+101.0 KiB` of `fearless_simd` codegen on top of `std` (`356.1 KiB` musl baseline), or shipping an `x86_64`-only dispatch path.

---

## 2. Offline `minio/minlz` & OpenZL / PivCo-Huffman Corpus Study

### Deduplicated `128 KiB` Format v3 pool bytes

All pools below share the exact Format v3 `128 KiB` FastCDC `elffilter`-transformed deduplicated block set (`--format-version 3`) unless labeled *(unfiltered)*:

| Group | Unique blocks | Raw pool (B) | `v3 zstd:best` pool (B) | Zstd hdr overhead (B / %) | `v3 zstd:better` pool (B) | `v3 lz4` pool (B) | `minlz` L1 (B) | `minlz` L3 (B) | `minlz` L3 *(unfilt.)* (B) | `minlz` L3 + shared Huff (B) | `minlz` L3 + lit-split Huff (B) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `actionlint / stripped` | 128 | 18,174,345 | **6,170,745** | 13,672 (0.22%) | 6,512,371 | 8,907,150 | 8,928,332 | 7,373,572 | 8,069,738 | 6,764,216 | 6,762,886 |
| `actionlint / unstripped` | 195 | 26,017,882 | **13,064,743** | 15,295 (0.12%) | 13,421,158 | 16,006,689 | 15,999,201 | 14,382,984 | 15,079,150 | 13,841,711 | 13,794,832 |
| `fortio / stripped` | 300 | 53,038,017 | **18,652,556** | 40,657 (0.22%) | 19,945,518 | 27,143,776 | 27,270,759 | 22,522,232 | 23,939,694 | 20,758,713 | 20,758,066 |
| `fortio / unstripped` | 453 | 76,643,713 | **39,311,382** | 45,387 (0.12%) | 40,586,605 | 48,352,330 | 48,389,289 | 43,473,820 | 44,891,282 | 41,926,878 | 41,895,438 |
| `govulncheck / stripped` | 201 | 30,382,925 | **11,497,666** | 24,500 (0.21%) | 12,326,070 | 16,542,017 | 16,766,510 | 13,824,656 | 14,684,282 | 12,731,628 | 12,729,620 |
| `govulncheck / unstripped` | 295 | 44,780,833 | **24,507,685** | 27,389 (0.11%) | 25,321,871 | 29,827,072 | 30,012,888 | 26,979,470 | 27,839,096 | 26,011,455 | 26,011,860 |
| `task / stripped` | 701 | 136,258,921 | **38,158,869** | 86,350 (0.23%) | 40,881,162 | 57,257,003 | 56,244,402 | 46,579,011 | 50,829,763 | 43,058,543 | 43,055,937 |
| `task / unstripped` | 1,023 | 191,239,076 | **83,307,539** | 98,190 (0.12%) | 86,020,622 | 104,003,168 | 102,716,526 | 92,605,782 | 96,856,534 | 89,534,240 | 89,531,927 |

### OpenZL (`mopenzl 0.2.10`) & Rust `minlz` (`1.2.3`) comparison

| Group | `v3 zstd:best` pool (B) | `mopenzl` `Zstd` / `CompressGeneric` (B) | `mopenzl` `HuffmanPivco` (B) | `mopenzl` `Entropy` (B) | `minlz-rs` `Smallest` (B) | `minlz-rs` `no_std` dec (MB/s) | `minlz-rs` `std` AVX2 dec (MB/s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `actionlint / stripped` | 6,170,745 | 6,252,452 (+1.3%) | 12,101,121 | 12,062,733 | 7,731,492 | 1,164.4 | 1,163.0 |
| `actionlint / unstripped` | 13,064,743 | 13,129,525 (+0.5%) | 19,376,106 | 19,337,006 | 14,746,586 | 1,549.7 | 1,525.6 |
| `fortio / stripped` | 18,652,556 | 19,156,228 (+2.7%) | 35,876,923 | 35,793,947 | 23,376,545 | 1,120.4 | 1,117.6 |
| `govulncheck / stripped` | 11,497,666 | 11,837,713 (+3.0%) | 20,649,690 | 20,600,769 | 14,372,122 | 1,076.3 | 1,074.4 |
| `task / stripped` | 38,158,869 | 39,123,074 (+2.5%) | 91,249,306 | 90,972,012 | 48,469,425 | 1,349.6 | 1,318.8 |

*(Go `github.com/minio/minlz v1.0.1` `asm_amd64.s` decode speed across the 8 groups measured `646.7–1,744.7 MB/s`, vs `klauspost/compress/zstd` `287.6–1,268.1 MB/s` and `zrip-decode 0.8.25` `no_std` `781.1–1,178.5 MB/s`; `mopenzl` `FieldLz` rejected all raw ELF byte chunks with 0 frames accepted.)*

---

## Format v4 Track 4A Gate Disposition

The Format v4 promotion gate ([roadmap](../roadmap.md#format-v4-frontier-research-track-v4lab-gated--non-blocking-to-v100)) requires **`>= 15%` additional multi-tier size reduction** OR **`>= 1.8x` cold `zstd`-class decode speedup**, while maintaining a **`<= ~260 KiB`** minimal static stub footprint, finite cgroup Peak RSS bounds, and full 5-prover verification (`Lean 4`, `Verus`, `Kani`, `Gobra`, `Z3`):

| Candidate | Size win vs `v3 zstd:best` | Decode speedup vs `zrip 0.8.25 no_std` | Minimal stub (`<= ~260 KiB`) | `#![no_std]` & `#![forbid(unsafe_code)]` & License | Gate verdict |
| --- | --- | --- | --- | --- | --- |
| `zrip-decode 0.8.25` (`no_std + alloc`) | Baseline (0 B) | **1.01x–1.06x** vs `0.8.18` | **Pass** (`243.0 KiB` `amd64`, `228.8 KiB` `arm64`) | **Pass** (`MIT`, `#![no_std]`, `#![forbid(unsafe_code)]`) | **Promote for `v0.6.0`** |
| `zrip-decode 0.8.25` (`std + fearless_simd`) | Baseline (0 B) | 1.03x–1.07x (`x86_64` only) | **Fail** (`+101.0 KiB` `simd` + `std`) | **Fail** (requires `std`, no `arm64` path) | **Reject** |
| `minio/minlz` + simulated shared Huffman | **Fail** (`+5.6%–12.8%` larger) | 1.38x–1.47x (`< 1.8x`; `minlz-rs` 8 groups, 1.38x–1.41x tabulated) | **Fail** (`minlz-rs` `no_std` is scalar-only) | **Fail** (`BSD-3-Clause`, `unsafe` pointers) | **Fail Track 4A Gate** |
| OpenZL (`mopenzl` / `ozlrip` / `PivCo-Huffman`) | **Fail** (`+0.5%–3.0%` larger) | 0.99x–1.17x (`mopenzl Zstd`) | **Fail** (`+380.7–449.7 KiB` decoder footprint) | `mopenzl` `MIT OR Apache-2.0` (`no_std`); `ozlrip` `zrip-core` conflict | **Fail Track 4A Gate** |

### Next steps

1. Ship the `zrip-decode` `0.8.18 -> 0.8.25` lower-bound bump in [`rust/Cargo.toml`](../../rust/Cargo.toml) (`v0.6.0`, `#742`) with zero container, formal-proof, or `#![no_std]` changes.
2. Keep Format v4 Track 4A parked until either an upstream `#![no_std]` `#![forbid(unsafe_code)]` Zstd SIMD backend (`target_arch = "x86_64"` and `aarch64` without `std::is_x86_feature_detected!`) or a Track 4C homogeneous ELF section-family representation (`.text` / `.rodata` / `.gopclntab` typed splitting) clears both the `>= 15%` size or `>= 1.8x` decode threshold within the `<= ~260 KiB` stub budget.
