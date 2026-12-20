# Format v3 FastCDC Chunk Sizing & Offline Per-Block Codec Evaluation

Retain the existing `128 KiB` (`131,072 B`) uniform section-aligned FastCDC default (`pack.V3DefaultAvgChunkSize`) and existing profile-driven codec selection (`balanced` = `zstd:better`, `size` = `zstd:best` + `--dict-profitable`, `latency` = `none`/`lz4`), while exposing explicit opt-in `--v3-chunk-size` (`v3_chunk_size` in manifests, bounded to `[16384, 2097152]` / `[16 KiB, 2 MiB]`) on Format v3 (`#731`).

Neither finer `32–64 KiB` non-`.text` (non-`SHF_EXECINSTR`, e.g., `.rodata`/`.gopclntab`) FastCDC chunking nor an offline trial-encoding per-block `V3BlockMeta.Codec` (`none`/`lz4`/`zstd`) selector clears the net-positive replacement gate across complete bundle bytes, `pack_wall_ns`, cold `MappedWritableFile` startup (`memfd`/`cache`), and peak RSS without regressions:

1. **Chunking disposition (`128 KiB` retained default + opt-in `--v3-chunk-size`)**:
   - Uniform smaller chunks (`64 KiB` and `32 KiB`) frequently *increase* complete bundle size on `balanced` (`+0.20%` to `+1.85%` on `task`, `actionlint`, `govulncheck`, `microfat`), inflate `V3Index` metadata `1.6x–3.7x` (e.g., `task/unstripped` `72,112 B -> 140,695 B -> 269,508 B`), and add `+17%` to `+95%` `pack_wall_ns` under `size`.
   - Split section chunking (`128 KiB` on `SHF_EXECINSTR` `.text` + `32–64 KiB` on non-`SHF_EXECINSTR` sections) increases block deduplication `2x–4x` (`dedup_blocks` `130 -> 545` on `task/stripped`) and trims `-1.12%` to `-3.58%` of complete bundle bytes across `10/10` groups at `32 KiB` non-`.text` (`-0.01%` to `-1.66%` on `9/10` `balanced` and `-0.15%` to `-1.51%` on `8/10` `size` groups at `64 KiB` non-`.text`, with `+0.02%` on `actionlint/unstripped` under `size` and `+0.12%..+0.16%` on `govulncheck/unstripped`), but enlarges `V3Index` `1.4x–2.8x`, slows `size` packing by `+6.8%` to `+67.1%`, and exhibits cold `memfd` regressions up to `+8.6%..+13.1%` on `fortio` and `+3.1%..+3.4%` on `task`.
2. **Offline per-block `V3BlockMeta.Codec` selector disposition (profile defaults retained)**:
   - On `stripped` Go ELFs, `98%–99%` of unique blocks are already strictly smallest under `zstd`; only `3–10` tiny header/build-id blocks choose `none`, saving `-24` to `-49 B` (`-0.00%`).
   - On `unstripped` Go ELFs, `26.5%–32.0%` of unique blocks (primarily Go's zlib-compressed `.zdebug_*` sections) route to `none`, saving only `-951` to `-4,895 B` (`-0.01%`), while `0–6` blocks out of `128–1,023` qualify for `lz4` even within a `10%` size tolerance.
   - Meanwhile, dual-codec trial encoding on `V3PendingBlock`s slows packing by `+668%` to `+781%` (`7.7x–8.8x`) and increases pack peak RSS by `+7.5%` to `+53.3%`. Format v3's existing per-block `V3BlockMeta.Codec` enum (`0=none`, `1=zstd`, `2=lz4`) remains intact with zero wire, stub, or formal-proof churn.

---

## Protocol and Corpus Identity

All measurements ran natively on `linux/amd64` (AMD Ryzen 9 3950X, 32 logical CPUs, Linux `7.3.8-201.nobara.fc44.x86_64`) using Go `go1.27.5`, `CGO_ENABLED=0`, `GOMAXPROCS=4`, `SOURCE_DATE_EPOCH=0`, Format v3 (`--format-version 3`), unmodified `microfat-stub-minimal` (`248,896 B`, SHA-256 `6cf95ffc12136bb96a594edf03672eeef82f59a3c981b0ae51b0a7b3ea943f79`, `MappedWritableFile` + `F_SEAL_WRITE` + `FastSha256`), and isolated `XDG_CONFIG_HOME` telemetry-off configuration (`off 1970-01-01\n`):

| Family | Variant `v1` (stripped) | Variant `v1` (unstripped) | Readiness Command |
| :--- | ---: | ---: | :--- |
| `microfat` (`cmd/microfat` @ `4726bd75`) | 14,168,188 B | 20,331,680 B | `--version` |
| `actionlint` (`v1.7.12`) | 6,520,956 B | 9,219,812 B | `-version` |
| `fortio` (`v1.76.0`) | 19,759,228 B | 28,299,475 B | `version` |
| `govulncheck` (`v1.9.0`) | 10,858,620 B | 15,909,506 B | `-version` |
| `task` (`v3.54.0`) | 52,441,212 B | 74,031,828 B | `--version` |

Each family/profile group (`10` groups total) was packaged with `amd64` tiers `v1`, `v2`, and `v3`. Every configuration ran `3` isolated subprocess pack rounds (reporting median `pack_wall_ns` and `wait4` `pack_max_rss_kib`), `pack.VerifyBinary` full-payload SHA-256 verification, and `5` rounds each of `cold_memfd` (`MICROFAT_EXEC_MODE=memfd`), `cold_cache` (`MICROFAT_EXEC_MODE=cache` with fresh empty cache directory per round), and `warm_auto` (`MICROFAT_EXEC_MODE=auto` against a prewarmed verified cache), checking exact native stdout parity (`100%` pass across all `160` configurations / `2,400` launches).

---

## Experiment 1: Non-`.text` Finer FastCDC Chunking vs. Uniform `128 KiB`

Policies evaluated across both `balanced` (`zstd:better`) and `size` (`zstd:best` + `--dict-profitable`) profiles:

- `uniform_128k`: Baseline production section-aligned FastCDC (`128 KiB` average everywhere).
- `uniform_64k`: Uniform `64 KiB` average via `--v3-chunk-size 65536`.
- `uniform_32k`: Uniform `32 KiB` average via `--v3-chunk-size 32768`.
- `split_128k_64k`: `128 KiB` average inside `SHF_EXECINSTR` (`.text`) spans; `64 KiB` average inside non-`SHF_EXECINSTR` spans (`.rodata`, `.gopclntab`, ELF metadata, `.zdebug_*`).
- `split_128k_32k`: `128 KiB` average inside `SHF_EXECINSTR` spans; `32 KiB` average inside non-`SHF_EXECINSTR` spans.

### `balanced` Profile Summary (`zstd:better`)

| Group | Policy | Bundle Bytes | vs. 128K | `V3Index` B | Unique / Dedup Blks | Pack Wall | vs. 128K | Cold `memfd` | vs. 128K | Cold `cache` | Warm `auto` |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `actionlint / stripped` | `uniform_128k` | 6,770,569 | 0.00% | 9,246 | 128 / 21 | 163 ms | 0.00% | 13.5 ms | 0.00% | 16.2 ms | 6.2 ms |
| `actionlint / stripped` | `uniform_64k` | 6,824,966 | +0.80% | 15,191 | 212 / 34 | 161 ms | -1.23% | 13.0 ms | -3.56% | 16.0 ms | 6.4 ms |
| `actionlint / stripped` | `uniform_32k` | 6,769,265 | -0.02% | 26,246 | 369 / 55 | 155 ms | -4.35% | 13.0 ms | -3.85% | 16.0 ms | 6.1 ms |
| `actionlint / stripped` | `split_128k_64k` | 6,756,975 | -0.20% | 12,041 | 167 / 34 | 159 ms | -2.31% | 13.0 ms | -4.15% | 16.0 ms | 6.3 ms |
| `actionlint / stripped` | `split_128k_32k` | 6,613,027 | -2.33% | 17,216 | 240 / 55 | 161 ms | -0.77% | 13.3 ms | -1.56% | 16.5 ms | 6.4 ms |
| `actionlint / unstripped` | `uniform_128k` | 13,683,880 | 0.00% | 13,770 | 195 / 27 | 195 ms | 0.00% | 16.4 ms | 0.00% | 20.5 ms | 8.1 ms |
| `actionlint / unstripped` | `uniform_64k` | 13,750,710 | +0.49% | 22,553 | 322 / 40 | 199 ms | +2.18% | 16.4 ms | -0.01% | 21.5 ms | 8.3 ms |
| `actionlint / unstripped` | `uniform_32k` | 13,679,529 | -0.03% | 39,601 | 568 / 68 | 192 ms | -1.25% | 15.8 ms | -3.81% | 20.4 ms | 8.1 ms |
| `actionlint / unstripped` | `split_128k_64k` | 13,682,719 | -0.01% | 19,403 | 277 / 40 | 192 ms | -1.52% | 16.9 ms | +2.89% | 21.2 ms | 8.2 ms |
| `actionlint / unstripped` | `split_128k_32k` | 13,523,291 | -1.17% | 30,571 | 439 / 68 | 188 ms | -3.44% | 15.9 ms | -3.35% | 20.8 ms | 8.3 ms |
| `fortio / stripped` | `uniform_128k` | 20,215,863 | 0.00% | 21,393 | 300 / 48 | 459 ms | 0.00% | 36.5 ms | 0.00% | 45.4 ms | 18.3 ms |
| `fortio / stripped` | `uniform_64k` | 20,198,325 | -0.09% | 39,933 | 561 / 94 | 437 ms | -4.87% | 35.7 ms | -2.41% | 46.1 ms | 18.6 ms |
| `fortio / stripped` | `uniform_32k` | 20,222,406 | +0.03% | 75,443 | 1,056 / 202 | 432 ms | -5.90% | 38.3 ms | +4.68% | 46.6 ms | 18.6 ms |
| `fortio / stripped` | `split_128k_64k` | 19,923,024 | -1.45% | 30,623 | 428 / 94 | 439 ms | -4.44% | 38.5 ms | +5.49% | 46.4 ms | 18.4 ms |
| `fortio / stripped` | `split_128k_32k` | 19,627,785 | -2.91% | 48,563 | 672 / 202 | 447 ms | -2.65% | 37.2 ms | +1.88% | 46.1 ms | 18.1 ms |
| `fortio / unstripped` | `uniform_128k` | 40,867,286 | 0.00% | 31,729 | 453 / 62 | 515 ms | 0.00% | 44.8 ms | 0.00% | 59.2 ms | 23.5 ms |
| `fortio / unstripped` | `uniform_64k` | 40,833,155 | -0.08% | 58,904 | 842 / 119 | 507 ms | -1.44% | 47.1 ms | +5.17% | 60.2 ms | 23.7 ms |
| `fortio / unstripped` | `uniform_32k` | 40,847,838 | -0.05% | 112,674 | 1,608 / 249 | 516 ms | +0.22% | 46.6 ms | +4.03% | 60.7 ms | 23.4 ms |
| `fortio / unstripped` | `split_128k_64k` | 40,557,854 | -0.76% | 49,594 | 709 / 119 | 518 ms | +0.67% | 45.5 ms | +1.58% | 58.6 ms | 23.5 ms |
| `fortio / unstripped` | `split_128k_32k` | 40,253,217 | -1.50% | 85,794 | 1,224 / 249 | 542 ms | +5.39% | 48.7 ms | +8.64% | 61.0 ms | 23.9 ms |
| `govulncheck / stripped` | `uniform_128k` | 12,589,362 | 0.00% | 14,340 | 201 / 28 | 286 ms | 0.00% | 116.1 ms | 0.00% | 120.5 ms | 103.5 ms |
| `govulncheck / stripped` | `uniform_64k` | 12,656,223 | +0.53% | 24,127 | 340 / 45 | 269 ms | -5.81% | 115.7 ms | -0.35% | 118.0 ms | 102.5 ms |
| `govulncheck / stripped` | `uniform_32k` | 12,639,136 | +0.40% | 44,661 | 631 / 85 | 272 ms | -4.69% | 113.4 ms | -2.30% | 117.4 ms | 103.1 ms |
| `govulncheck / stripped` | `split_128k_64k` | 12,488,488 | -0.80% | 18,457 | 259 / 45 | 281 ms | -1.73% | 113.8 ms | -1.95% | 115.2 ms | 101.9 ms |
| `govulncheck / stripped` | `split_128k_32k` | 12,270,926 | -2.53% | 27,651 | 388 / 85 | 296 ms | +3.76% | 111.7 ms | -3.83% | 120.6 ms | 103.9 ms |
| `govulncheck / unstripped` | `uniform_128k` | 25,591,520 | 0.00% | 20,697 | 295 / 37 | 355 ms | 0.00% | 120.6 ms | 0.00% | 128.2 ms | 104.3 ms |
| `govulncheck / unstripped` | `uniform_64k` | 25,788,892 | +0.77% | 36,026 | 519 / 50 | 330 ms | -7.11% | 123.3 ms | +2.21% | 126.0 ms | 104.8 ms |
| `govulncheck / unstripped` | `uniform_32k` | 25,652,847 | +0.24% | 67,028 | 965 / 104 | 323 ms | -8.91% | 119.0 ms | -1.35% | 129.9 ms | 110.9 ms |
| `govulncheck / unstripped` | `split_128k_64k` | 25,621,157 | +0.12% | 30,356 | 438 / 50 | 345 ms | -2.89% | 119.8 ms | -0.69% | 126.3 ms | 106.3 ms |
| `govulncheck / unstripped` | `split_128k_32k` | 25,284,637 | -1.20% | 50,018 | 722 / 104 | 334 ms | -5.74% | 114.0 ms | -5.50% | 128.2 ms | 105.3 ms |
| `microfat / stripped` | `uniform_128k` | 15,665,025 | 0.00% | 16,810 | 235 / 37 | 343 ms | 0.00% | 27.4 ms | 0.00% | 36.3 ms | 14.8 ms |
| `microfat / stripped` | `uniform_64k` | 15,709,678 | +0.29% | 31,108 | 437 / 67 | 332 ms | -3.25% | 27.6 ms | +0.59% | 36.6 ms | 14.8 ms |
| `microfat / stripped` | `uniform_32k` | 15,544,444 | -0.77% | 55,449 | 777 / 136 | 336 ms | -1.99% | 27.8 ms | +1.44% | 36.1 ms | 14.9 ms |
| `microfat / stripped` | `split_128k_64k` | 15,501,695 | -1.04% | 23,128 | 323 / 67 | 341 ms | -0.58% | 26.2 ms | -4.62% | 35.5 ms | 14.6 ms |
| `microfat / stripped` | `split_128k_32k` | 15,103,864 | -3.58% | 34,729 | 481 / 136 | 346 ms | +1.03% | 27.8 ms | +1.51% | 36.3 ms | 16.6 ms |
| `microfat / unstripped` | `uniform_128k` | 31,541,174 | 0.00% | 24,504 | 349 / 47 | 451 ms | 0.00% | 33.8 ms | 0.00% | 44.9 ms | 18.6 ms |
| `microfat / unstripped` | `uniform_64k` | 31,618,122 | +0.24% | 45,404 | 650 / 81 | 388 ms | -13.90% | 34.0 ms | +0.76% | 45.0 ms | 18.6 ms |
| `microfat / unstripped` | `uniform_32k` | 31,425,049 | -0.37% | 82,951 | 1,187 / 162 | 401 ms | -11.02% | 37.2 ms | +10.08% | 47.6 ms | 19.2 ms |
| `microfat / unstripped` | `split_128k_64k` | 31,410,139 | -0.42% | 37,424 | 536 / 81 | 410 ms | -9.08% | 34.2 ms | +1.32% | 45.0 ms | 18.2 ms |
| `microfat / unstripped` | `split_128k_32k` | 30,984,469 | -1.77% | 62,231 | 891 / 162 | 415 ms | -8.00% | 34.8 ms | +3.10% | 46.3 ms | 18.3 ms |
| `task / stripped` | `uniform_128k` | 41,180,141 | 0.00% | 50,027 | 701 / 130 | 1,185 ms | 0.00% | 120.7 ms | 0.00% | 147.0 ms | 78.7 ms |
| `task / stripped` | `uniform_64k` | 41,368,326 | +0.46% | 97,362 | 1,361 / 269 | 1,067 ms | -9.93% | 116.8 ms | -3.25% | 151.2 ms | 83.9 ms |
| `task / stripped` | `uniform_32k` | 41,943,711 | +1.85% | 185,156 | 2,582 / 545 | 1,080 ms | -8.84% | 123.5 ms | +2.31% | 146.8 ms | 78.8 ms |
| `task / stripped` | `split_128k_64k` | 40,496,873 | -1.66% | 72,652 | 1,008 / 269 | 1,087 ms | -8.28% | 118.4 ms | -1.92% | 144.7 ms | 79.4 ms |
| `task / stripped` | `split_128k_32k` | 40,034,076 | -2.78% | 116,416 | 1,600 / 545 | 1,155 ms | -2.50% | 121.8 ms | +0.92% | 148.4 ms | 77.8 ms |
| `task / unstripped` | `uniform_128k` | 86,341,686 | 0.00% | 72,112 | 1,023 / 179 | 1,331 ms | 0.00% | 143.2 ms | 0.00% | 181.3 ms | 92.6 ms |
| `task / unstripped` | `uniform_64k` | 86,510,125 | +0.20% | 140,695 | 1,990 / 376 | 1,258 ms | -5.50% | 144.7 ms | +1.09% | 178.2 ms | 91.2 ms |
| `task / unstripped` | `uniform_32k` | 87,116,023 | +0.90% | 269,508 | 3,807 / 751 | 1,259 ms | -5.41% | 148.5 ms | +3.73% | 181.8 ms | 91.3 ms |
| `task / unstripped` | `split_128k_64k` | 85,638,672 | -0.81% | 115,985 | 1,637 / 376 | 1,249 ms | -6.20% | 134.0 ms | -6.42% | 176.0 ms | 90.8 ms |
| `task / unstripped` | `split_128k_32k` | 85,206,388 | -1.31% | 200,768 | 2,825 / 751 | 1,241 ms | -6.76% | 140.9 ms | -1.56% | 178.2 ms | 90.8 ms |

### `size` Profile Summary (`zstd:best` + `--dict-profitable`)

| Group | Policy | Bundle Bytes | vs. 128K | `V3Index` B | Pack Wall | vs. 128K | Cold `memfd` | vs. 128K |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `actionlint / stripped` | `uniform_128k` | 6,428,943 | 0.00% | 9,246 | 668 ms | 0.00% | 13.5 ms | 0.00% |
| `actionlint / stripped` | `uniform_64k` | 6,466,953 | +0.59% | 15,239 | 814 ms | +21.74% | 13.6 ms | +1.20% |
| `actionlint / stripped` | `uniform_32k` | 6,402,099 | -0.42% | 26,294 | 1,068 ms | +59.87% | 13.6 ms | +0.95% |
| `actionlint / stripped` | `split_128k_64k` | 6,419,531 | -0.15% | 12,041 | 714 ms | +6.78% | 12.5 ms | -7.18% |
| `actionlint / stripped` | `split_128k_32k` | 6,280,543 | -2.31% | 17,216 | 835 ms | +24.93% | 12.9 ms | -4.55% |
| `actionlint / unstripped` | `uniform_128k` | 13,327,465 | 0.00% | 13,770 | 828 ms | 0.00% | 15.8 ms | 0.00% |
| `actionlint / unstripped` | `uniform_64k` | 13,409,686 | +0.62% | 22,553 | 1,018 ms | +22.98% | 16.0 ms | +1.29% |
| `actionlint / unstripped` | `uniform_32k` | 13,348,392 | +0.16% | 39,601 | 1,464 ms | +76.77% | 18.0 ms | +14.06% |
| `actionlint / unstripped` | `split_128k_64k` | 13,330,516 | +0.02% | 19,403 | 981 ms | +18.49% | 17.0 ms | +7.68% |
| `actionlint / unstripped` | `split_128k_32k` | 13,176,657 | -1.13% | 30,571 | 1,258 ms | +51.95% | 16.2 ms | +2.53% |
| `fortio / stripped` | `uniform_128k` | 19,037,831 | 0.00% | 21,441 | 1,768 ms | 0.00% | 36.7 ms | 0.00% |
| `fortio / stripped` | `uniform_64k` | 18,943,106 | -0.50% | 39,981 | 2,138 ms | +20.94% | 41.5 ms | +12.90% |
| `fortio / stripped` | `uniform_32k` | 18,910,032 | -0.67% | 75,491 | 2,983 ms | +68.73% | 37.4 ms | +1.78% |
| `fortio / stripped` | `split_128k_64k` | 18,782,762 | -1.34% | 30,671 | 1,961 ms | +10.89% | 37.2 ms | +1.44% |
| `fortio / stripped` | `split_128k_32k` | 18,553,852 | -2.54% | 48,611 | 2,339 ms | +32.31% | 41.5 ms | +13.06% |
| `fortio / unstripped` | `uniform_128k` | 39,706,983 | 0.00% | 31,777 | 2,197 ms | 0.00% | 46.4 ms | 0.00% |
| `fortio / unstripped` | `uniform_64k` | 39,635,452 | -0.18% | 58,952 | 2,740 ms | +24.73% | 47.0 ms | +1.27% |
| `fortio / unstripped` | `uniform_32k` | 39,629,712 | -0.19% | 112,722 | 4,138 ms | +88.32% | 49.7 ms | +6.96% |
| `fortio / unstripped` | `split_128k_64k` | 39,454,855 | -0.63% | 49,642 | 2,548 ms | +15.95% | 46.2 ms | -0.55% |
| `fortio / unstripped` | `split_128k_32k` | 39,203,755 | -1.27% | 85,794 | 3,438 ms | +56.46% | 46.8 ms | +0.80% |
| `govulncheck / stripped` | `uniform_128k` | 11,875,853 | 0.00% | 14,388 | 1,114 ms | 0.00% | 112.5 ms | 0.00% |
| `govulncheck / stripped` | `uniform_64k` | 11,902,703 | +0.23% | 24,175 | 1,342 ms | +20.46% | 114.2 ms | +1.53% |
| `govulncheck / stripped` | `uniform_32k` | 11,830,057 | -0.39% | 44,709 | 1,804 ms | +61.95% | 114.5 ms | +1.78% |
| `govulncheck / stripped` | `split_128k_64k` | 11,801,955 | -0.62% | 18,505 | 1,198 ms | +7.51% | 114.1 ms | +1.38% |
| `govulncheck / stripped` | `split_128k_32k` | 11,605,702 | -2.27% | 27,699 | 1,528 ms | +37.20% | 113.5 ms | +0.85% |
| `govulncheck / unstripped` | `uniform_128k` | 24,892,203 | 0.00% | 20,745 | 1,467 ms | 0.00% | 117.5 ms | 0.00% |
| `govulncheck / unstripped` | `uniform_64k` | 25,063,215 | +0.69% | 36,074 | 1,709 ms | +16.55% | 119.0 ms | +1.24% |
| `govulncheck / unstripped` | `uniform_32k` | 24,903,266 | +0.04% | 67,076 | 2,553 ms | +74.11% | 118.0 ms | +0.43% |
| `govulncheck / unstripped` | `split_128k_64k` | 24,932,928 | +0.16% | 30,356 | 1,587 ms | +8.24% | 117.8 ms | +0.23% |
| `govulncheck / unstripped` | `split_128k_32k` | 24,602,534 | -1.16% | 50,018 | 2,045 ms | +39.46% | 117.4 ms | -0.11% |
| `microfat / stripped` | `uniform_128k` | 14,782,235 | 0.00% | 16,858 | 1,367 ms | 0.00% | 27.6 ms | 0.00% |
| `microfat / stripped` | `uniform_64k` | 14,759,154 | -0.16% | 31,156 | 1,654 ms | +21.02% | 27.9 ms | +1.33% |
| `microfat / stripped` | `uniform_32k` | 14,545,235 | -1.60% | 55,497 | 2,210 ms | +61.65% | 28.5 ms | +3.30% |
| `microfat / stripped` | `split_128k_64k` | 14,654,338 | -0.87% | 23,176 | 1,470 ms | +7.53% | 28.3 ms | +2.65% |
| `microfat / stripped` | `split_128k_32k` | 14,293,780 | -3.30% | 34,777 | 1,712 ms | +25.26% | 27.9 ms | +1.13% |
| `microfat / unstripped` | `uniform_128k` | 30,671,884 | 0.00% | 24,552 | 1,661 ms | 0.00% | 33.3 ms | 0.00% |
| `microfat / unstripped` | `uniform_64k` | 30,710,545 | +0.13% | 45,452 | 2,113 ms | +27.23% | 33.7 ms | +1.32% |
| `microfat / unstripped` | `uniform_32k` | 30,504,679 | -0.55% | 82,999 | 2,975 ms | +79.13% | 33.6 ms | +1.05% |
| `microfat / unstripped` | `split_128k_64k` | 30,580,331 | -0.30% | 37,424 | 1,950 ms | +17.44% | 33.4 ms | +0.44% |
| `microfat / unstripped` | `split_128k_32k` | 30,173,873 | -1.62% | 62,231 | 2,542 ms | +53.07% | 34.1 ms | +2.48% |
| `task / stripped` | `uniform_128k` | 38,573,862 | 0.00% | 50,075 | 3,807 ms | 0.00% | 120.2 ms | 0.00% |
| `task / stripped` | `uniform_64k` | 38,602,290 | +0.07% | 97,410 | 4,884 ms | +28.28% | 122.0 ms | +1.52% |
| `task / stripped` | `uniform_32k` | 38,970,158 | +1.03% | 185,204 | 6,990 ms | +83.58% | 124.6 ms | +3.70% |
| `task / stripped` | `split_128k_64k` | 37,993,242 | -1.51% | 72,700 | 4,266 ms | +12.04% | 119.9 ms | -0.24% |
| `task / stripped` | `split_128k_32k` | 37,655,217 | -2.38% | 116,464 | 5,245 ms | +37.76% | 124.3 ms | +3.43% |
| `task / unstripped` | `uniform_128k` | 83,744,741 | 0.00% | 72,160 | 4,756 ms | 0.00% | 143.8 ms | 0.00% |
| `task / unstripped` | `uniform_64k` | 83,730,854 | -0.02% | 140,743 | 6,311 ms | +32.68% | 146.9 ms | +2.14% |
| `task / unstripped` | `uniform_32k` | 84,070,438 | +0.39% | 269,556 | 9,284 ms | +95.18% | 146.5 ms | +1.83% |
| `task / unstripped` | `split_128k_64k` | 83,161,433 | -0.70% | 116,033 | 5,749 ms | +20.86% | 146.6 ms | +1.89% |
| `task / unstripped` | `split_128k_32k` | 82,807,455 | -1.12% | 200,816 | 7,950 ms | +67.13% | 148.3 ms | +3.07% |

Peak RSS during runtime launches (`cold_memfd_rss_kib`, `cold_cache_rss_kib`, `warm_auto_rss_kib`) tracked payload size (`25–51 MiB` on `actionlint`/`fortio`/`govulncheck`/`microfat`, `67–104 MiB` on `task`), rising modestly at finer chunking on `task/stripped` (`66,436 KiB -> 67,956 KiB` under `size`). Peak RSS during `pack` ranged from `91–456 MiB` under `balanced` and `774–1,278 MiB` under `size`.

---

## Experiment 2: Offline Per-Block `V3BlockMeta.Codec` Selector

At `128 KiB` FastCDC chunking (`balanced` baseline = `zstd_better`), we evaluated three offline per-block selectors on `V3PendingBlock`s using `SPEC-0010`'s existing per-block `Codec` byte (`0=none`, `1=zstd`, `2=lz4`) alongside uniform `zstd_best_dictprof` (`size`) and `lz4_best`:

- `selector_min_bytes`: Trial-encodes each unique block with `zstd:better` and `lz4:best` (`level 9`); picks `none` if raw `<= min(zstd, lz4)`, else `lz4` if `lz4 <= zstd`, else `zstd`.
- `selector_speed5`: Picks `none` when best compressed size saves `< 5%` (`>= 95%` raw); picks `lz4:best` when within `+5%` of `zstd`; else `zstd:better`.
- `selector_speed10`: Same `none` threshold (`< 5%` savings); picks `lz4:best` when within `+10%` of `zstd`; else `zstd:better`.

| Group | Policy | Bundle Bytes | vs. `zstd_better` | Codec Mix (`zstd/lz4/none`) | Pack Wall | vs. `zstd_better` | Pack RSS | Cold `memfd` | vs. `zstd_better` |
| :--- | :--- | ---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: |
| `actionlint / stripped` | `zstd_better` | 6,770,569 | 0.00% | `128/0/0` | 157 ms | 0.00% | 93 MiB | 12.8 ms | 0.00% |
| `actionlint / stripped` | `zstd_best_dictprof` | 6,428,943 | -5.05% | `128/0/0` | 672 ms | +327.4% | 902 MiB | 12.8 ms | -0.36% |
| `actionlint / stripped` | `lz4_best` | 8,108,078 | +19.75% | `0/128/0` | 252 ms | +60.2% | 89 MiB | 11.4 ms | -11.07% |
| `actionlint / stripped` | `selector_min_bytes` | 6,770,545 | -0.00% | `125/0/3` | 1,357 ms | +763.4% | 131 MiB | 12.9 ms | +0.10% |
| `actionlint / stripped` | `selector_speed5` | 6,770,545 | -0.00% | `125/0/3` | 1,358 ms | +764.2% | 133 MiB | 12.7 ms | -0.82% |
| `actionlint / stripped` | `selector_speed10` | 6,788,866 | +0.27% | `123/2/3` | 1,361 ms | +766.3% | 137 MiB | 12.9 ms | +0.65% |
| `actionlint / unstripped` | `zstd_better` | 13,683,880 | 0.00% | `195/0/0` | 184 ms | 0.00% | 117 MiB | 15.9 ms | 0.00% |
| `actionlint / unstripped` | `selector_min_bytes` | 13,682,929 | -0.01% | `138/0/57` | 1,573 ms | +755.8% | 162 MiB | 15.7 ms | -1.57% |
| `actionlint / unstripped` | `selector_speed10` | 13,702,059 | +0.13% | `132/2/61` | 1,560 ms | +748.3% | 158 MiB | 15.5 ms | -2.84% |
| `fortio / stripped` | `zstd_better` | 20,215,863 | 0.00% | `300/0/0` | 466 ms | 0.00% | 151 MiB | 36.2 ms | 0.00% |
| `fortio / stripped` | `lz4_best` | 24,317,141 | +20.29% | `0/300/0` | 698 ms | +49.9% | 159 MiB | 32.2 ms | -10.97% |
| `fortio / stripped` | `selector_min_bytes` | 20,215,814 | -0.00% | `290/0/10` | 3,846 ms | +725.9% | 211 MiB | 35.2 ms | -2.62% |
| `fortio / stripped` | `selector_speed10` | 20,233,773 | +0.09% | `288/2/10` | 3,849 ms | +726.5% | 208 MiB | 35.4 ms | -2.15% |
| `fortio / unstripped` | `zstd_better` | 40,867,286 | 0.00% | `453/0/0` | 513 ms | 0.00% | 185 MiB | 44.8 ms | 0.00% |
| `fortio / unstripped` | `selector_min_bytes` | 40,863,893 | -0.01% | `308/2/143` | 4,370 ms | +751.3% | 266 MiB | 45.0 ms | +0.54% |
| `fortio / unstripped` | `selector_speed10` | 40,882,794 | +0.04% | `306/2/145` | 4,416 ms | +760.3% | 259 MiB | 43.9 ms | -1.84% |
| `govulncheck / stripped` | `zstd_better` | 12,589,362 | 0.00% | `201/0/0` | 268 ms | 0.00% | 107 MiB | 114.3 ms | 0.00% |
| `govulncheck / stripped` | `selector_min_bytes` | 12,589,327 | -0.00% | `197/0/4` | 2,362 ms | +781.2% | 161 MiB | 112.4 ms | -1.73% |
| `govulncheck / stripped` | `selector_speed10` | 12,611,054 | +0.17% | `191/3/7` | 2,330 ms | +769.5% | 164 MiB | 111.8 ms | -2.18% |
| `govulncheck / unstripped` | `zstd_better` | 25,591,520 | 0.00% | `295/0/0` | 327 ms | 0.00% | 143 MiB | 120.0 ms | 0.00% |
| `govulncheck / unstripped` | `selector_min_bytes` | 25,590,036 | -0.01% | `209/0/86` | 2,683 ms | +720.8% | 202 MiB | 112.8 ms | -6.07% |
| `govulncheck / unstripped` | `selector_speed10` | 25,611,763 | +0.08% | `203/3/89` | 2,653 ms | +711.8% | 189 MiB | 115.6 ms | -3.68% |
| `microfat / stripped` | `zstd_better` | 15,665,025 | 0.00% | `235/0/0` | 345 ms | 0.00% | 119 MiB | 26.6 ms | 0.00% |
| `microfat / stripped` | `lz4_best` | 18,637,702 | +18.98% | `0/235/0` | 535 ms | +54.9% | 127 MiB | 24.3 ms | -8.71% |
| `microfat / stripped` | `selector_min_bytes` | 15,664,982 | -0.00% | `230/0/5` | 2,993 ms | +767.2% | 179 MiB | 27.2 ms | +2.18% |
| `microfat / stripped` | `selector_speed10` | 15,701,483 | +0.23% | `221/6/8` | 2,979 ms | +763.3% | 175 MiB | 26.9 ms | +1.31% |
| `microfat / unstripped` | `zstd_better` | 31,541,174 | 0.00% | `349/0/0` | 396 ms | 0.00% | 173 MiB | 32.9 ms | 0.00% |
| `microfat / unstripped` | `selector_min_bytes` | 31,539,344 | -0.01% | `243/0/106` | 3,327 ms | +740.9% | 217 MiB | 32.1 ms | -2.31% |
| `microfat / unstripped` | `selector_speed10` | 31,575,845 | +0.11% | `234/6/109` | 3,329 ms | +741.6% | 225 MiB | 32.2 ms | -2.11% |
| `task / stripped` | `zstd_better` | 41,180,141 | 0.00% | `701/0/0` | 1,107 ms | 0.00% | 323 MiB | 117.2 ms | 0.00% |
| `task / stripped` | `zstd_best_dictprof` | 38,573,862 | -6.33% | `701/0/0` | 3,806 ms | +243.7% | 907 MiB | 120.0 ms | +2.35% |
| `task / stripped` | `lz4_best` | 50,765,510 | +23.28% | `0/701/0` | 1,610 ms | +45.4% | 336 MiB | 113.9 ms | -2.86% |
| `task / stripped` | `selector_min_bytes` | 41,180,098 | -0.00% | `695/0/6` | 8,510 ms | +668.6% | 384 MiB | 119.4 ms | +1.83% |
| `task / stripped` | `selector_speed10` | 41,216,289 | +0.09% | `688/4/9` | 8,521 ms | +669.7% | 381 MiB | 118.5 ms | +1.10% |
| `task / unstripped` | `zstd_better` | 86,341,686 | 0.00% | `1023/0/0` | 1,249 ms | 0.00% | 451 MiB | 140.8 ms | 0.00% |
| `task / unstripped` | `selector_min_bytes` | 86,336,791 | -0.01% | `751/1/271` | 9,754 ms | +681.2% | 490 MiB | 139.6 ms | -0.87% |
| `task / unstripped` | `selector_speed10` | 86,382,146 | +0.05% | `740/5/278` | 9,803 ms | +685.2% | 485 MiB | 141.2 ms | +0.26% |

### Why Per-Block Codec Trial Selection Fails on Real Go ELFs

1. **Zstd dominates `lz4` across every compressible ELF section**: With `MappedWritableFile` + `FastSha256` + parallel `v3_extract` workers (`1..4` threads), `zstd` decompression latency is already small compared to `SHA-256` + Go binary initialization, while `lz4:best` trails `zstd:better` in size by `+10%` to `+23.3%`. Almost no blocks (`0–6` per binary) sit within `+5%..+10%` of `zstd`.
2. **Incompressible blocks are primarily `.zdebug_*` in unstripped binaries**: Go compresses DWARF sections with zlib (`.zdebug_*`) at link time. Those blocks fail to shrink further under `zstd`/`lz4`, so routing them to `none` saves `-951` to `-4,895 B` (`-0.01%`) and trims `-0.9%` to `-6.1%` cold `memfd` time on unstripped binaries—far too small to justify `+668%` to `+781%` packing time across all blocks, while `stripped` binaries gain `< 50 B`.

---

## Disposition

1. **Keep `V3DefaultAvgChunkSize = 131072` (`128 KiB`)** uniform section-aligned FastCDC as the default Format v3 chunk size.
2. **Expose `--v3-chunk-size` / manifest `v3_chunk_size` (`[16384, 2097152]`)** on Format v3 (`pack`, `pack --manifest`, `pgo-pack`) so size-oriented workflows can trade pack latency and `V3Index` size for finer multi-variant deduplication explicitly.
3. **Keep profile-driven codec selection** (`balanced`, `size`, `latency`, and per-variant `--variant-compression`) unchanged while preserving `SPEC-0010`'s per-block `V3BlockMeta.Codec` (`0=none`, `1=zstd`, `2=lz4`) container contract with zero wire, stub, or formal-proof changes.
