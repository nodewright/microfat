# Native v0.6.0 Paired Qualification & ADR-0014 Re-Qualification Results

The native `v050-paired` qualification suite re-evaluates the `v0.6.0` candidate stack
(`Format v2` and `Format v3`, `#![no_std]` static-musl Rust `minimal` and `full` stubs,
`{none, lz4, zstd, zstd+dict}`) against the published `v0.4.1` Go-stub controls on native
Linux `amd64` (`ubuntu-26.04`) and `arm64` (`ubuntu-26.04-arm`) runners
([#746](https://github.com/nodewright/microfat/issues/746)). Every candidate and control
bundles identical host-built `./cmd/microfat` (`detect --json`) variant ELFs inside delegated
cgroup v2 controls (`scripts/benchmark-controls.sh`), plus `128`, `256`, `512` MiB, and
unlimited memory envelopes (`10` startup blocks, `5` Pack blocks per arm).

> **Arm ID & Harness Note:** Unmodified `.github/workflows/benchmarks.yml` (`tier=v050-paired`)
> invokes `v050-bench` without `-revision`, so the harness emits `v0.5.0-f2-*` and
> `v0.5.0-f3-*` arm IDs in the retained TSVs (`sizes.tsv`, `startup.tsv`, `pack.tsv`,
> `envelopes.tsv`, `comparisons.tsv`) and `summary.md` headers. In run `50558737739`, all
> `v0.5.0-*` arm IDs measure `HeadCommit`
> (`66594b70c03414fb1e8bfe5fef0e7f24a0747979`, the `v0.6.0` candidate stack incorporating
> `#744`, `#742`, `#745`, `#731`, and `#740`) against `BaseCommit`
> (`118fd760d22db272b9e35883928906a2f1705a56`, `v0.4.1`).

## Campaign & Verified Artifacts

- **Head Commit (`v0.6.0` candidate stack)**: `66594b70c03414fb1e8bfe5fef0e7f24a0747979`
- **Base Commit (`v0.4.1`)**: `118fd760d22db272b9e35883928906a2f1705a56`
- **`v050-paired` Run**:
  [`50558737739`, attempt 1](https://github.com/nodewright/microfat/actions/runs/50558737739/attempts/1)
  with `go1.27.5`:
  - **`amd64` (`ubuntu-26.04`)**: job `156004129611`, artifact `v050-paired-amd64-50558737739-1`
    (`id=17337489634`, `2,850,248` bytes,
    `sha256:1dfd2c459883cd2192690c399deb93573a806cb18155c794b8e74b38ad8fa326`), verdict
    `opt-in`, `0` OOM kills, `0` candidate envelope failures (`24` `v0.4.1` `zstd` failures).
  - **`arm64` (`ubuntu-26.04-arm`)**: job `156004129873`, artifact
    `v050-paired-arm64-50558737739-1` (`id=17338586092`, `2,628,345` bytes,
    `sha256:9475db061e780018a424b4cc532cdbdf2db6f7d22104b6134b41cc6376427a06`), verdict
    `opt-in`, `0` OOM kills, `0` candidate envelope failures (`24` `v0.4.1` `zstd` failures).
- Both artifact archives match GitHub Actions SHA-256 metadata, and all `5/5` committed TSVs in
  each architecture's `SHA256SUMS` pass offline verification.

## Host Environments (`50558737739`)

| Field | `amd64` (`ubuntu-26.04`) | `arm64` (`ubuntu-26.04-arm`) |
| --- | --- | --- |
| Kernel | `Linux 7.0.0-1024-azure x86_64` | `Linux 7.0.0-1024-azure aarch64` |
| Go Toolchain | `go1.27.5` | `go1.27.5` |
| Host ISA -> Selected | `v4` -> `v3` (`v1,v2,v3` packed) | `v8.4` -> `v8.2` (`v8.0,v8.1,v8.2` packed) |
| Selected Native ELF | `14,233,760` bytes (`13.57 MiB`) | `13,041,824` bytes (`12.44 MiB`) |
| Stub Bytes (`66594b70` min / full) | `248,864` / `339,856` B | `234,256` / `314,072` B |
| Stub Bytes (`v0.4.1` min / full) | `2,900,128` / `3,920,032` B | `2,752,672` / `3,604,640` B |
| Delegated Cgroup v2 Active | `true` (`4 KiB` pages) | `true` (`4 KiB` pages) |

## Results on Native `amd64`

Selected native baseline: **13.57 MiB** (`14,233,760` bytes), `8.41 / 8.52 ms` (p50/p99),
`12.94 MiB` p50 RSS. (`v0.5.0-*` arm IDs correspond to `HeadCommit` `66594b70`.)

| Arm | MiB (Ratio) | Cold Memfd p50/p99 (ms) | Cold Cache p50/p99 (ms) | Warm Auto p50/p99 (ms) | Cold Memfd RSS (MiB) | Pack p50 (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `native-selected` | 13.57 (1.00x) | 8.41 / 8.52 | 8.41 / 8.52 | 8.41 / 8.52 | 12.94 | - |
| `v0.5.0-f2-full-none` | 41.07 (3.03x) | 30.71 / 31.18 | 85.09 / 85.84 | 17.94 / 18.77 | 27.39 | 375.3 |
| `v0.5.0-f2-full-lz4` | 22.50 (1.66x) | 37.01 / 37.96 | 92.81 / 93.42 | 18.28 / 19.10 | 21.26 | 309.8 |
| `v0.5.0-f2-full-zstd` | 16.36 (1.21x) | 58.33 / 59.46 | 113.72 / 114.53 | 18.22 / 18.67 | 32.87 | 445.6 |
| `v0.5.0-f2-full-zstd-dict` | 16.40 (1.21x) | 59.11 / 60.07 | 114.44 / 115.12 | 18.11 / 18.84 | 33.28 | 485.0 |
| `v0.5.0-f2-minimal-none` | 40.98 (3.02x) | 30.71 / 31.88 | 85.29 / 85.90 | 18.15 / 18.90 | 27.35 | 395.6 |
| `v0.5.0-f2-minimal-lz4` | 22.42 (1.65x) | 37.33 / 38.23 | 92.44 / 93.22 | 18.34 / 19.36 | 21.10 | 301.9 |
| `v0.5.0-f2-minimal-zstd` | 16.27 (1.20x) | 58.42 / 59.29 | 113.55 / 115.20 | 18.39 / 18.77 | 32.83 | 444.5 |
| `v0.5.0-f2-minimal-zstd-dict` | 16.31 (1.20x) | 58.96 / 59.79 | 114.30 / 114.73 | 18.02 / 18.63 | 33.25 | 478.1 |
| `v0.5.0-f3-full-none` | 37.54 (2.77x) | 32.33 / 33.36 | 89.55 / 93.39 | 18.58 / 19.06 | 27.67 | 538.8 |
| `v0.5.0-f3-full-lz4` | 20.26 (1.49x) | 33.38 / 34.30 | 91.19 / 91.87 | 18.80 / 19.11 | 21.15 | 529.6 |
| `v0.5.0-f3-full-zstd` | 15.12 (1.11x) | 37.91 / 38.88 | 95.76 / 96.50 | 18.62 / 19.18 | 20.60 | 603.1 |
| `v0.5.0-f3-full-zstd-dict` | 15.07 (1.11x) | 38.95 / 40.45 | 96.85 / 97.54 | 18.65 / 19.22 | 21.76 | 957.8 |
| `v0.5.0-f3-minimal-none` | 37.45 (2.76x) | 32.24 / 33.70 | 89.75 / 90.32 | 18.39 / 19.23 | 27.45 | 560.2 |
| `v0.5.0-f3-minimal-lz4` | 20.18 (1.49x) | 33.36 / 34.40 | 90.69 / 91.60 | 18.42 / 19.20 | 21.07 | 526.9 |
| `v0.5.0-f3-minimal-zstd` | 15.04 (1.11x) | 37.81 / 38.52 | 95.60 / 96.31 | 18.43 / 19.24 | 20.59 | 603.5 |
| `v0.5.0-f3-minimal-zstd-dict` | 14.98 (1.10x) | 39.05 / 39.47 | 96.29 / 97.39 | 18.44 / 18.97 | 21.66 | 962.1 |
| `v0.4.1-f2-full-none` | 44.49 (3.28x) | 26.68 / 27.85 | 87.78 / 90.17 | 20.60 / 21.86 | 12.72 | 271.4 |
| `v0.4.1-f2-full-lz4` | 25.92 (1.91x) | 37.77 / 38.52 | 98.99 / 99.77 | 20.25 / 21.24 | 12.72 | 259.4 |
| `v0.4.1-f2-full-zstd` | 19.78 (1.46x) | 34.23 / 38.47 | 96.03 / 96.65 | 20.90 / 21.84 | 20.16 | 423.7 |
| `v0.4.1-f2-full-zstd-dict` | 19.81 (1.46x) | 37.31 / 38.24 | 99.20 / 99.89 | 21.06 / 21.66 | 21.16 | 447.7 |
| `v0.4.1-f2-minimal-none` | 43.51 (3.21x) | 26.77 / 27.47 | 87.77 / 88.42 | 20.49 / 21.53 | 12.72 | 275.5 |
| `v0.4.1-f2-minimal-lz4` | 24.94 (1.84x) | 37.55 / 38.18 | 98.80 / 99.71 | 20.40 / 21.21 | 12.65 | 248.9 |
| `v0.4.1-f2-minimal-zstd` | 18.80 (1.39x) | 34.22 / 34.35 | 95.25 / 97.25 | 20.98 / 21.76 | 19.19 | 406.1 |
| `v0.4.1-f2-minimal-zstd-dict` | 18.84 (1.39x) | 37.10 / 37.70 | 98.26 / 99.57 | 20.84 / 21.34 | 20.25 | 435.9 |

## Results on Native `arm64`

Selected native baseline: **12.44 MiB** (`13,041,824` bytes), `7.47 / 7.96 ms` (p50/p99),
`12.02 MiB` p50 RSS. (`v0.5.0-*` arm IDs correspond to `HeadCommit` `66594b70`.)

| Arm | MiB (Ratio) | Cold Memfd p50/p99 (ms) | Cold Cache p50/p99 (ms) | Warm Auto p50/p99 (ms) | Cold Memfd RSS (MiB) | Pack p50 (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `native-selected` | 12.44 (1.00x) | 7.47 / 7.96 | 7.47 / 7.96 | 7.47 / 7.96 | 12.02 | - |
| `v0.5.0-f2-full-none` | 37.68 (3.03x) | 26.15 / 26.73 | 64.43 / 65.68 | 15.35 / 15.58 | 25.10 | 243.4 |
| `v0.5.0-f2-full-lz4` | 20.30 (1.63x) | 32.28 / 33.43 | 70.37 / 74.15 | 15.34 / 15.76 | 19.23 | 199.7 |
| `v0.5.0-f2-full-zstd` | 14.65 (1.18x) | 46.06 / 46.58 | 84.40 / 85.20 | 15.44 / 15.82 | 30.08 | 332.9 |
| `v0.5.0-f2-full-zstd-dict` | 14.68 (1.18x) | 46.40 / 47.00 | 84.76 / 85.23 | 15.40 / 15.72 | 30.36 | 361.9 |
| `v0.5.0-f2-minimal-none` | 37.60 (3.02x) | 26.28 / 26.78 | 64.48 / 65.31 | 15.31 / 15.62 | 24.95 | 247.1 |
| `v0.5.0-f2-minimal-lz4` | 20.22 (1.63x) | 32.53 / 33.19 | 70.54 / 70.85 | 15.36 / 15.65 | 19.20 | 200.7 |
| `v0.5.0-f2-minimal-zstd` | 14.57 (1.17x) | 45.62 / 46.84 | 84.35 / 85.12 | 15.49 / 15.80 | 30.05 | 319.1 |
| `v0.5.0-f2-minimal-zstd-dict` | 14.61 (1.17x) | 46.32 / 46.95 | 85.15 / 85.63 | 15.36 / 15.65 | 30.46 | 357.8 |
| `v0.5.0-f3-full-none` | 24.05 (1.93x) | 22.60 / 23.05 | 63.34 / 67.67 | 15.92 / 16.94 | 25.16 | 213.6 |
| `v0.5.0-f3-full-lz4` | 12.84 (1.03x) | 22.71 / 23.85 | 63.71 / 64.63 | 16.07 / 16.60 | 19.15 | 195.8 |
| `v0.5.0-f3-full-zstd` | 9.54 (0.77x) | 24.45 / 26.29 | 65.64 / 66.18 | 16.01 / 16.17 | 19.03 | 233.8 |
| `v0.5.0-f3-full-zstd-dict` | 9.52 (0.77x) | 24.90 / 25.68 | 66.82 / 118.94 | 16.05 / 16.48 | 20.11 | 449.0 |
| `v0.5.0-f3-minimal-none` | 23.97 (1.93x) | 22.66 / 23.40 | 62.96 / 63.64 | 15.81 / 16.16 | 25.14 | 212.8 |
| `v0.5.0-f3-minimal-lz4` | 12.77 (1.03x) | 22.90 / 23.43 | 63.74 / 64.25 | 16.01 / 16.45 | 19.12 | 196.3 |
| `v0.5.0-f3-minimal-zstd` | 9.46 (0.76x) | 24.68 / 24.99 | 65.48 / 66.12 | 16.07 / 16.37 | 18.81 | 235.1 |
| `v0.5.0-f3-minimal-zstd-dict` | 9.45 (0.76x) | 25.52 / 25.94 | 66.49 / 67.17 | 16.16 / 16.50 | 19.86 | 450.9 |
| `v0.4.1-f2-full-none` | 40.81 (3.28x) | 22.72 / 23.09 | 63.99 / 64.52 | 16.18 / 16.96 | 11.86 | 183.4 |
| `v0.4.1-f2-full-lz4` | 23.44 (1.88x) | 30.27 / 30.91 | 70.89 / 71.24 | 15.99 / 16.39 | 11.92 | 167.2 |
| `v0.4.1-f2-full-zstd` | 17.79 (1.43x) | 26.87 / 28.36 | 70.01 / 71.10 | 16.30 / 16.78 | 18.48 | 321.8 |
| `v0.4.1-f2-full-zstd-dict` | 17.82 (1.43x) | 28.35 / 34.32 | 71.11 / 74.66 | 16.12 / 16.75 | 19.04 | 360.9 |
| `v0.4.1-f2-minimal-none` | 40.00 (3.22x) | 22.55 / 22.89 | 63.90 / 64.23 | 16.03 / 16.71 | 11.86 | 182.2 |
| `v0.4.1-f2-minimal-lz4` | 22.63 (1.82x) | 30.11 / 30.84 | 70.68 / 72.38 | 15.96 / 16.18 | 11.98 | 165.3 |
| `v0.4.1-f2-minimal-zstd` | 16.98 (1.36x) | 26.81 / 30.43 | 69.58 / 72.00 | 16.03 / 16.44 | 17.65 | 318.9 |
| `v0.4.1-f2-minimal-zstd-dict` | 17.01 (1.37x) | 28.48 / 29.24 | 70.76 / 71.85 | 16.09 / 16.48 | 18.28 | 350.5 |

## Visual Comparisons

### Bundle Size (`minimal` stub, MiB)

*Series key (left-to-right bars per codec):* **1.** `v0.4.1-f2` (Go stub) · **2.** `v0.6.0-f2` (`v0.5.0-f2`, Rust minimal) · **3.** `v0.6.0-f3` (`v0.5.0-f3`, Rust minimal). Native single-variant baselines: `13.57 MiB` (`amd64`), `12.44 MiB` (`arm64`).

```mermaid
xychart-beta
    title "amd64 3-Variant Bundle Size (MiB, minimal stub; native 13.57 MiB)"
    x-axis ["none", "lz4", "zstd", "zstd+dict"]
    y-axis "Bundle Size (MiB)" 0 --> 48
    bar [43.51, 24.94, 18.80, 18.84]
    bar [40.98, 22.42, 16.27, 16.31]
    bar [37.45, 20.18, 15.04, 14.98]
```

```mermaid
xychart-beta
    title "arm64 3-Variant Bundle Size (MiB, minimal stub; native 12.44 MiB)"
    x-axis ["none", "lz4", "zstd", "zstd+dict"]
    y-axis "Bundle Size (MiB)" 0 --> 45
    bar [40.00, 22.63, 16.98, 17.01]
    bar [37.60, 20.22, 14.57, 14.61]
    bar [23.97, 12.77, 9.46, 9.45]
```

### Startup Latency (`minimal` `zstd`, p50 ms)

*Series key (left-to-right bars per mode):* **1.** `v0.4.1-f2` (Go stub) · **2.** `v0.6.0-f2` (`v0.5.0-f2`, Rust minimal) · **3.** `v0.6.0-f3` (`v0.5.0-f3`, Rust minimal, `MappedWritableFile` parallel decode). Native baselines: `8.41 ms` (`amd64`), `7.47 ms` (`arm64`).

```mermaid
xychart-beta
    title "amd64 Startup p50 Latency (ms, minimal zstd; native 8.41 ms)"
    x-axis ["cold_memfd", "cold_cache", "warm_auto"]
    y-axis "p50 Latency (ms)" 0 --> 120
    bar [34.22, 95.25, 20.98]
    bar [58.42, 113.55, 18.39]
    bar [37.81, 95.60, 18.43]
```

```mermaid
xychart-beta
    title "arm64 Startup p50 Latency (ms, minimal zstd; native 7.47 ms)"
    x-axis ["cold_memfd", "cold_cache", "warm_auto"]
    y-axis "p50 Latency (ms)" 0 --> 90
    bar [26.81, 69.58, 16.03]
    bar [45.62, 84.35, 15.49]
    bar [24.68, 65.48, 16.07]
```

### Cold `zstd` Peak RSS (`minimal` stub, MiB)

*Series key (left-to-right bars per arm):* **1.** `v0.4.1-f2` (`19.19 / 20.25 / 17.65 / 18.28 MiB`) · **2.** `v0.6.0-f2` (`32.83 / 33.25 / 30.05 / 30.46 MiB`) · **3.** `v0.6.0-f3` (`20.59 / 21.66 / 18.81 / 19.86 MiB`, `-34.8%` to `-37.4%` vs Format v2). Native baselines: `12.94 MiB` (`amd64`), `12.02 MiB` (`arm64`).

```mermaid
xychart-beta
    title "Cold Memfd zstd Peak RSS (MiB, minimal stub; lower is better)"
    x-axis ["amd64 zstd", "amd64 zstd+dict", "arm64 zstd", "arm64 zstd+dict"]
    y-axis "Peak RSS (MiB)" 0 --> 36
    bar [19.19, 20.25, 17.65, 18.28]
    bar [32.83, 33.25, 30.05, 30.46]
    bar [20.59, 21.66, 18.81, 19.86]
```

## Detailed Comparisons & Delta vs `v0.5.0` (`47335809560`) and `v0.4.1`

### 1. Format v3 Improvements Since `v0.5.0` (`47335809560`)

Because `v0.5.0` (`47335809560`) ran `amd64` on `ubuntu-24.04` (`Linux 7.0.0-1018-aws`, `go1.27.4`)
and `v0.6.0` (`50558737739`) ran both architectures on `ubuntu-26.04` / `ubuntu-26.04-arm`
(`Linux 7.0.0-1024-azure`, `go1.27.5`), absolute cross-run timings reflect runner and Go
toolchain differences as well as `v0.6.0` code changes, whereas within-run `v3-vs-v2` and
`v050-vs-v041` paired comparisons are VM-controlled:

- **`amd64` `v3-vs-v2` progress (`47335809560` -> `50558737739`):**
  - `pack_wall_ns` median overhead dropped sharply from **`+165.17%`** (`0` wins / `8` regs)
    in `v0.5.0` to **`+58.92%`** (`0` wins / `8` regs) in `v0.6.0` (`f3-minimal-zstd` vs `f2`
    fell from `+67.43%` to `+34.45%`, `f3-minimal-none` from `+316.19%` to `+44.50%`), driven by
    streaming/in-memory `packV3` (`#739`, `#740`).
  - `cold_memfd_ns` improved from **`-8.95%`** (`4` wins / `3` regs) to **`-22.04%`** (`6` wins
    / `2` regs): `lz4` flipped from a regression to **`-9.97%` (`full`) / `-10.14%` (`minimal`)**
    significant wins, while `zstd` improved from `-22.3%` to **`-35.32%` (`full`) / `-35.24%`
    (`minimal`)** (`37.81 ms` vs `58.42 ms` on `minimal-zstd`).
  - `cold_cache_ns` flipped from **`+3.31%`** (`4` wins / `4` regs) to **`-8.81%`** (`4` wins /
    `2` regs), and `warm_auto_ns` regressions dropped from `3` to **`0`** (`+1.99%` median).
  - Total regressed metric families on `amd64` dropped from **`5`** (`v0.5.0`) to **`4`**
    (`cold_memfd_ns` on `none`, `cold_cache_ns` on `none`, `pack_wall_ns` on all `8`, and
    `pack_rss_bytes` on `none`).
- **`arm64` `v3-vs-v2` progress (`47335809560` -> `50558737739`):**
  - `cold_memfd_ns` expanded from **`-23.98%`** (`6` wins / `0` regs) to **`-37.45%`** (`8/8`
    significant wins, `0` regs — including `-12.72%`/`-14.57%` on `none`, `-29.51%`/`-29.69%` on
    `lz4`, and `-46.79%`/`-45.85%` on `zstd`).
  - `cold_cache_ns` improved from **`-10.93%`** (`4/8` wins) to **`-15.33%`** (`6/8` wins, `0`
    regs).
  - `pack_wall_ns` median delta flipped from **`+17.93%`** (`2` wins / `6` regs) to **`-8.21%`**
    (`2` wins / `2` regs; `f3-full-zstd` packs `-30.38%` faster than `f2-full-zstd`, `233.8 ms`
    vs `332.9 ms`, while `zstd-dict` still incurs `+25.36%`/`+27.83%` dictionary-training pack
    overhead).
  - Total regressed metric families on `arm64` remained **`2`** (`pack_wall_ns` on `zstd-dict`,
    `pack_rss_bytes` on `none`).

### 2. Comparison Against `v0.4.1` Controls

- **Warm-cache verification (`warm_auto_ns`):** With AVX2/SSSE3 `FastSha256` (`#748`) and
  `zrip-decode` `0.8.25` (`Cargo.lock` `0.8.27`), `v0.6.0` beats `v0.4.1` on `amd64` `warm_auto` across all `8/8` Format
  v2 (`-10.10%` to `-13.70%`, `18.02–18.39 ms` vs `20.25–21.06 ms`) and `8/8` Format v3
  (`-8.51%` to `-11.47%`) arms, and matches or beats `v0.4.1` on `arm64` (`-3.49%` to `-5.29%` on
  Format v2, statistically tied `-1.62%` to `+0.99%` on Format v3).
- **Cold `zstd` parity & wins:**
  - On `arm64`, Format v3 (`f3-minimal-zstd`) now **beats `v0.4.1`** across bundle size
    (`-44.28%`, `9.46 MiB` vs `16.98 MiB`), `cold_memfd` (`-7.72%`, `24.68 ms` vs `26.81 ms`),
    `cold_cache` (`-6.30%`, `65.48 ms` vs `69.58 ms`), and `pack_rss_bytes` (`-17.08%`).
    `f3-minimal-lz4` beats `v0.4.1-f2-minimal-lz4` by `-24.24%` `cold_memfd` (`22.90 ms` vs
    `30.11 ms`) and `-9.90%` `cold_cache`.
  - On `amd64`, `f3-minimal-zstd` cuts the `cold_memfd` gap against `v0.4.1` from `+72.60%`
    (`f2-minimal-zstd`) down to `+10.70%` (`+3.66 ms`, `37.81 ms` vs `34.22 ms`), achieves
    statistical parity on `cold_cache` (`+0.37%`, `95.60 ms` vs `95.25 ms`, not significant), and
    beats `v0.4.1-f2-minimal-zstd-dict` on `cold_cache` (`-1.96%`, `96.29 ms` vs `98.26 ms`) and
    `bundle_bytes` (`-20.50%`).

### 3. Memory Envelopes (`128 / 256 / 512 MiB`)

All `392` envelope trials (`196` per architecture across `128`, `256`, `512` MiB enforced via
`cgroup/memory.peak`, plus unlimited `0` MiB) recorded **`0` OOM kills**:

- Every `v0.6.0` (`v0.5.0-*` arm ID) Format v2 and Format v3 arm (`16/16` per budget, `memfd` and
  `cache` modes) exited `0` at `128`, `256`, and `512` MiB (`17.88–28.37 MiB` peak RSS on
  `amd64`, `16.62–26.25 MiB` on `arm64`, with `0` candidate failures).
- Every `v0.4.1` `zstd` / `zstd-dict` arm failed under all constrained budgets (`24/24` per
  architecture = `48` total failures across `128 / 256 / 512 MiB`) with `exit_code=1`
  (`insufficient or invalid extraction memory budget: estimated extraction 618246304 bytes` on
  `amd64` / `617054368 bytes` on `arm64`, `+dict` `+98,453 B` / `+98,457 B`).

## ADR-0014 Decision (`opt-in`)

Under [ADR-0014](../adr/ADR-0014-format-v3-block-deduplicated-container-with-v2-coexistence.md)
Section 2.2 (`0` significant `> +5.0%` regressed metric families required on both architectures for
`default-candidate`), both `amd64` and `arm64` independently report **`opt-in`**:

| Metric Family (`v3-vs-v2`, 8 pairs/arch) | `amd64` Median (Wins / Regs) | `arm64` Median (Wins / Regs) |
| --- | ---: | ---: |
| `bundle_bytes` | `-8.39%` (0 / 0) | `-35.75%` (0 / 0) |
| `cold_memfd_ns` | `-22.04%` (6 / 2) | `-37.45%` (8 / 0) |
| `cold_cache_ns` | `-8.81%` (4 / 2) | `-15.33%` (6 / 0) |
| `warm_auto_ns` | `+1.99%` (0 / 0) | `+3.94%` (0 / 0) |
| `cold_memfd_rss_bytes` | `-17.57%` (4 / 0) | `-17.15%` (4 / 0) |
| `cold_cache_rss_bytes` | `-17.20%` (4 / 0) | `-16.42%` (4 / 0) |
| `pack_wall_ns` | `+58.92%` (0 / 8) | `-8.21%` (2 / 2) |
| `pack_rss_bytes` | `-10.24%` (6 / 2) | `-16.21%` (6 / 2) |

Because `amd64` records `4` metric families with significant `>5.0%` Format v3 regressions
(`pack_wall_ns` `+58.92%` across all `8` pairs, `none` `cold_memfd_ns`/`cold_cache_ns`, and
`none` `pack_rss_bytes`) and `arm64` records `2` (`zstd-dict` `pack_wall_ns` and `none`
`pack_rss_bytes`), **`--format-version 2` (`FormatVersionCurrent = FormatVersion2`) remains the
`v0.6.0` default** while **`--format-version 3` remains opt-in** for size-constrained and
`zstd`-compressed multi-variant bundles.

## Retained Records & Measurement Limits

- [Campaign & artifact shard index (`shards.tsv`)](v060-paired-50558737739/shards.tsv)
- `amd64` TSV records and checksums:
  [sizes.tsv](v060-paired-50558737739/amd64/sizes.tsv),
  [startup.tsv](v060-paired-50558737739/amd64/startup.tsv),
  [pack.tsv](v060-paired-50558737739/amd64/pack.tsv),
  [envelopes.tsv](v060-paired-50558737739/amd64/envelopes.tsv),
  [comparisons.tsv](v060-paired-50558737739/amd64/comparisons.tsv),
  [SHA256SUMS](v060-paired-50558737739/amd64/SHA256SUMS)
- `arm64` TSV records and checksums:
  [sizes.tsv](v060-paired-50558737739/arm64/sizes.tsv),
  [startup.tsv](v060-paired-50558737739/arm64/startup.tsv),
  [pack.tsv](v060-paired-50558737739/arm64/pack.tsv),
  [envelopes.tsv](v060-paired-50558737739/arm64/envelopes.tsv),
  [comparisons.tsv](v060-paired-50558737739/arm64/comparisons.tsv),
  [SHA256SUMS](v060-paired-50558737739/arm64/SHA256SUMS)

The raw JSON bundles (`results.json`, ~1.2 MiB each) and per-arch `summary.md` reports remain
retained in the immutable GitHub Actions artifacts linked in `shards.tsv`; their SHA-256 digests
are pinned in each architecture's `SHA256SUMS`. As standard public GitHub-hosted VM runs, these
measurements provide controlled within-VM paired comparative evidence and cgroup memory-cap
enforcement, not dedicated physical hardware certification (`#182`).
