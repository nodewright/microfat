# Real-World Workload Case Studies & Evaluation Playbooks

This page provides reproducible packaging and evaluation playbooks for representative Go and Rust workloads (`prometheus`/`caddy`-class servers and `ripgrep`-class CLI tools). Every published measurement in this portal links strictly to checked-in raw evidence; no unmeasured figures are estimated here.

## Verified Repository Evidence Baseline

- **Paired native `amd64`/`arm64` matrix (`v0.6.0`)**: See [v0.6.0 Paired Results](v060-paired-results.md) for the paired native Format v2 vs v3 pack/decode/startup matrix, and [Benchmark Methodology](methodology.md) for the Fortio server harness protocol and statistical assumptions.
- **Format v2 vs Format v3 Rust ELF benchmarks**: See `internal/pack/rust_benchmark_test.go` (`TestRustFormatV2V3CompressionAndDedupRatios`, `BenchmarkRustFormatV2V3Compression`) for reproducible Format v2/v3 compression and FastCDC block-deduplication tests on real-style Rust ELF layouts.

---

## 1. Go Server Class (`prometheus` / `caddy`)

Build `v1`/`v3`/`v4` (or ARM64 `v8.0`/`v8.2`/`v9.0`) variants with PGO via `microfat pgo-pack` and evaluate bundle size, Format v3 pruning, startup overhead, and workload throughput:

```bash
# Build and package with Format v3 pruning and atomic verification
microfat pgo-pack --manifest pgo.yaml \
  --format-version 3 \
  --prune-redundant \
  --verify \
  -o dist/service

# Evaluate Format v2 vs Format v3 vs pruned Format v3 locally
microfat eval \
  --variant-dir dist/variants \
  --startup-args --version \
  --bench-cmd "{bin} bench --duration 5s" \
  --bench-runs 3 \
  --json > eval-report.json
```

Key metrics to inspect:
- `summary.v3_savings_vs_v2_pct` and `containers[].pruned_variants` (identifies tiers that add zero meaningful unique blocks).
- `startup[].overhead_vs_baseline_ms` comparing cold `memfd` vs warm `cache` execution.
- `workload[].speedup_vs_baseline` across host-compatible tiers only (incompatible tiers are reported as `skipped_reason` and never executed).

---

## 2. Rust CLI Class (`ripgrep` / static-musl tools)

Package static-musl Rust binaries using `toolchain: cargo` in a declarative manifest (see `docs/adr/ADR-0017-first-class-rust-and-exec-elf-packaging.md`) or `microfat pack --variant-dir` when `NT_GNU_PROPERTY_TYPE_0` notes are present:

```bash
# Package Rust ELF variants compiled for x86-64 v1/v3/v4
microfat pack \
  --name rg \
  --format-version 3 \
  --prune-redundant \
  --verify \
  -v v1=target/x86_64-unknown-linux-musl-v1/release/rg \
  -v v3=target/x86_64-unknown-linux-musl-v3/release/rg \
  -v v4=target/x86_64-unknown-linux-musl-v4/release/rg \
  -o dist/rg

# Inspect embedded cargo-auditable crates and verify reproducibility
microfat inspect --buildinfo dist/rg
microfat sbom dist/rg --format cyclonedx-json -o dist/rg.cdx.json
```

Compare cold `memfd`, warm `cache`, and raw native execution against your own representative corpus with `microfat eval --bench-cmd "{bin} --no-ignore pattern ./corpus"`.
