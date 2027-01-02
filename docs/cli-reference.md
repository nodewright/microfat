# Microfat CLI & Launcher Stub Reference

[**← Architecture Specification**](architecture.md) | [**Main Index**](../README.md#documentation-guide) | [**Container Runtime Tuning →**](runtime-tuning.md)

---

This document provides an exhaustive reference for the `microfat` developer and CI CLI toolkit, as well as the runtime launcher stub (`microfat-stub`) meta-commands, flags, exit codes, and environment variable controls.

The separate native `microfat-install` bootstrap helper is documented in the
[installation guide](installation.md). It selects a product with `--version`, reports its own build
with `--helper-version`, supports explicit roots/system mode, repair, downgrade and uninstall, and
authenticates locally staged signed releases with `--release-dir`. It is not a `microfat update`
subcommand or a fourth installed public binary.

---

## 1. Overview & Tooling Architecture

`microfat` distributes two main command-line interfaces:

1. **`microfat`**: The primary developer CLI used during build, packaging, inspection, validation, container preparation, and environment testing.
2. **`microfat-stub-minimal` / `microfat-stub`**: Native `#![no_std]` static-musl Rust launcher binaries prefixed to packaged fat executables (`microfat-stub-minimal` is the default `--stub-profile=minimal` launcher; `microfat-stub` is the opt-in `--stub-profile=full` launcher). They intercept execution at launch time, auto-detect host microarchitecture, configure Linux container resource limits, and (in `full`) handle reserved meta-commands (`--microfat:*`).

```mermaid
flowchart TD
    subgraph DeveloperWorkflows ["Developer & CI Workflows (cmd/microfat)"]
        A["microfat pack / pgo-pack"] --> Fat["fat-executable"]
        B["microfat doctor"] --> Diag["Environment Health Report"]
        C["microfat inspect"] --> Manifest["Index Manifest & BuildInfo"]
        D["microfat verify"] --> Integrity["Payload Checksums"]
        EX["microfat extract"] --> RawELF["Verified Variant ELF"]
        SB["microfat sbom"] --> SBOMDoc["CycloneDX 1.7 / SPDX 3.0.1"]
        E["microfat trim"] --> Trimmed["Single-Variant Fat Binary"]
        F["microfat prewarm"] --> PrewarmedCache["$XDG_CACHE_HOME/microfat"]
        G["microfat cache status / gc"] --> PrewarmedCache
        EV["microfat eval"] --> ROI["Size, Startup & Throughput ROI"]
    end

    subgraph RuntimeDispatches ["Runtime Execution (Rust Launcher Stubs)"]
        Fat -->|./fat-executable args...| Dispatch{"Meta-Command or Execution?"}
        Dispatch -->|Standard auto Execution| ExistingCache{"Existing verified cache?"}
        ExistingCache -->|Hit| CachedExec["Execute verified cache descriptor"]
        ExistingCache -->|Miss| RAM["Verified sealed memfd"]
        Dispatch -->|--microfat:info| Info["Host & Binary Diagnostics"]
        Dispatch -->|--microfat:verify| Verify["Read-Only Integrity Check"]
        Dispatch -->|--microfat:prewarm| Cache["Node Cache Prewarm"]
        Dispatch -->|--microfat:trim| InPlaceTrim["Trim in-place (-50% disk)"]
        Dispatch -->|--microfat:optimize| NativeELF["Raw Native ELF (no launcher)"]
    end
```

---

## 2. Developer CLI Commands (`microfat`)

### Global Flags

| Flag | Shorthand | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--version` | `-v` | `bool` | `false` | Display version, commit, build date, and vendor metadata. |
| `--help` | `-h` | `bool` | `false` | Show command help and usage instructions. |
| `--pprof-port` | *(none)* | `string` | `MICROFAT_PPROF_PORT` | Port to run background `pprof` HTTP server (e.g. `6060` or `127.0.0.1:6060`). |
| `--pprof-block-rate` | *(none)* | `int` | `MICROFAT_PPROF_BLOCK_RATE` (`0`) | Go runtime block profile sampling rate (`runtime.SetBlockProfileRate`). |
| `--pprof-mutex-fraction` | *(none)* | `int` | `MICROFAT_PPROF_MUTEX_FRACTION` (`0`) | Go runtime mutex contention sampling fraction (`runtime.SetMutexProfileFraction`). |

---

### `microfat detect`

Detect the local host CPU microarchitecture level, supported vector extensions, and CPU features.

```bash
# Human-readable output
microfat detect

# Machine-readable JSON output
microfat detect --json
```

#### Flags
| Flag | Shorthand | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--json` | *(none)* | `bool` | `false` | Output results in formatted JSON. |

#### Example JSON Output
```json
{
  "os": "linux",
  "arch": "amd64",
  "level": "v3",
  "features": [
    "cx16",
    "popcnt",
    "sse3",
    "ssse3",
    "sse4.1",
    "sse4.2",
    "avx",
    "avx2",
    "bmi1",
    "bmi2",
    "fma",
    "osxsave"
  ]
}
```

---

### `microfat doctor`

Inspect local CPU capabilities, `memfd_create` and disk cache prerequisites, Linux container
cgroup limits, and a dry-run runtime tuning plan. Doctor does not execute a payload; passing
prerequisite checks does not prove that the application will execute successfully.

```bash
# Standard environment inspection
microfat doctor

# Machine-readable JSON output (recommended for CI/CD gates)
microfat doctor --json

# Strict mode (requires both memfd and disk cache prerequisites)
microfat doctor --strict

# Custom cache directory audit
microfat doctor --cache-dir /var/cache/microfat

# Preview adaptive GC tuning using a supplied peak live-heap estimate
microfat doctor --gc-profile adaptive --live-heap-estimate 150MiB

# Inspect candidate tuning and the effective environment separately
microfat doctor --json --gc-profile memory_constrained
```

#### Flags
| Flag | Shorthand | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--json` | *(none)* | `bool` | `false` | Output complete diagnostic report in JSON. |
| `--cache-dir` | *(none)* | `string` | *(unset)* | Custom disk cache directory path to probe and verify. |
| `--strict` | *(none)* | `bool` | `false` | Require both `memfd_create` and disk cache prerequisites to pass. |
| `--gc-profile` | *(none)* | `string` | `MICROFAT_GC_PROFILE`, then `default` | Preview `default`, `latency_critical`, `memory_constrained`, `batch_etl`, or `adaptive` GC tuning. |
| `--live-heap-estimate` | *(none)* | `string` | `MICROFAT_LIVE_HEAP_ESTIMATE`, then unset | Supplied peak live-heap estimate, such as `150MiB`, for adaptive tuning. |

#### Tuning Preview and Input Precedence

Each preview flag overrides its corresponding environment variable. An absent profile uses
`default`; an absent live-heap estimate remains unavailable. Invalid profiles and negative,
malformed, or overflowing estimates fail before doctor runs environment probes.

Both text and JSON reports include the preview. JSON always includes a top-level
`tuning_preview` with `applied: false`. Its `inputs` records raw values, their sources, parse
status, and parsed values, so automation can distinguish a supplied estimate from a missing
one. The estimate is operator input, not a measurement of this process or the application.

The preview separates two views:

- `tuning` is the calculated candidate plan, including the selected GC profile and any reason
  for skipping a batch GC adjustment.
- `effective_environment` contains `GOMEMLIMIT`, `GOMAXPROCS`, and `GOGC`. Each entry records
  `present`, `value`, and `source` (`inherited`, `autotune`, or `unset`). An explicitly empty Go
  environment variable remains present and inherited. Reasons explain settings that would
  remain inherited, unset, or suppressed.

Candidate values do not imply application. The effective view honors explicit Go environment
settings, `MICROFAT_CPU_POLICY`, `MICROFAT_AUTOTUNE`, and `MICROFAT_DRY_RUN`. Native CPU policy
does not inject `GOMAXPROCS`; disabled tuning and dry-run controls do not inject candidate
values. The `batch_etl` profile only proposes `GOGC=off` when a finite effective memory limit
supports it; an inherited `GOGC` still takes precedence.

The existing `cgroup` report remains the observed limits and legacy default recommendations;
its `gomemlimit_*` and `gomaxprocs` fields are not the profile-specific effective preview.
An observation without a finite limit means unlimited or unavailable, not confirmed unlimited.
Doctor does not select a payload, so this preview excludes retained executable storage that
can reduce a launcher's memory budget. `GOMEMLIMIT` is a soft Go runtime budget, not a cap on
RSS or container memory. See [runtime tuning](runtime-tuning.md) for these constraints.

The preview changes no runtime settings or permissions. Doctor's existing prerequisite probes
may still create and remove temporary files or memfd descriptors; previewing tuning does not
turn those probes into a side-effect-free host audit.

#### Human-Readable Prerequisite Output (Excerpt)

Resource values and available CPU features vary by host. The full report also includes the
tuning preview described above.

```text
=== Microfat Host Environment Doctor ===

[✔] Host CPU Microarchitecture
    • OS/Arch:        linux/amd64
    • Detected Level: v3
    • Key Features:   cx16, popcnt, sse3, ssse3, sse4.1, sse4.2, avx, avx2, bmi1, bmi2, fma, osxsave
    • AVX-512 Status: not present (no downclock risk)

[✔] In-Memory Execution (memfd_create) Prerequisites
    • Kernel Support: Available (Linux 6.8.0-generic)
    • Seccomp Filter: Unknown (not independently tested)
    • Execution Test: not_tested

[✔] Disk Cache Execution Fallback Prerequisites
    • Resolved Path:  /home/deployer/.cache/microfat
    • Permissions:    0700 (read/write OK)
    • Mount Exec:     exec
    • Execution Test: unknown (prerequisite check only; payload execution was not tested)

[✔] Container Resource Limits (cgroup v2)
    • Memory Limit:   2147483648 B (2.00 GiB)
    • CFS CPU Quota:  4.00 cores
    • Auto GOMEMLIMIT: 1932735283 B (~1.80 GiB)
    • Auto GOMAXPROCS: 4

[✔] Toolchain & Version Metadata
    • Version:        v0.2.1
    • Commit:         7cba82c
    • Build Date:     2026-09-02T20:00:00Z

...
```

---

### `microfat inspect <binary>` (alias: `microfat info`)

Inspect embedded variants, format version, dictionary metadata, uncompressed/compressed sizes, and platform targeting inside an existing fat binary.

```bash
# Standard table inspection
microfat inspect bin/myapp

# Or using the 'info' alias
microfat info bin/myapp

# JSON inspection
microfat inspect bin/myapp --json

# Inspect outer stub provenance and decompressed embedded Go BuildInfo + dependency drift
microfat inspect bin/myapp --buildinfo
microfat inspect bin/myapp --buildinfo --json
```

JSON output preserves all `Index` fields and adds coexistence and stub provenance fields (`container_format`, `stub_engine` with values `rust-minimal` | `rust-full` | `go-minimal` | `go-full` | `unknown`, and for Format v3 `total_block_count`, `unique_block_count`, `deduplicated_block_count`, `elffilter_version`, and per-variant `variant_contributions` with `level`, `extent_count`, `total_blocks`, `unique_blocks`, `shared_blocks`, and `marginal_compressed_bytes`). When packaged with Format v3 `--fs-verity`, each variant object also includes `fsverity_sha256` (omitted when absent so non-verity JSON output remains unchanged). Human text output for Format v3 also includes each variant's `blocks: <total> total, <unique> unique (+<marginal> B marginal)` accounting. Passing `--buildinfo` verifies and decompresses every embedded variant (Format v2 or v3) to populate `buildinfo` (`binary_sha256`, `stub` provenance including Rust Cargo crates or Go modules, per-variant Go `go_version` / `main_module` / target settings / `deps`, bounded Rust `cargo-auditable` `.dep-v0` `rust_deps` and FDO `.note.package` `fdo_package` metadata, and `dependency_drift` / `has_drift` across Go modules or `pkg:cargo/<name>` Cargo crates); omitting `--buildinfo` leaves `buildinfo` omitted in JSON for backwards compatibility. The coexistence and provenance fields (`container_format`, `stub_engine`, and Format v3 container-level block/filter counters) also appear on `verify --json`, `doctor --json` (reporting the active CLI default stub profile and discovered companion engine), and `--microfat:info --json`.

> [!NOTE]
> **Format v1 Removed**: Legacy Format v1 JSON manifests were permanently removed in `v0.4.0`. Inspecting, verifying, or launching a Format v1 binary fails closed with an unsupported-version error; re-package using `microfat pack` (Format v2 or Format v3).

#### Flags
| Flag | Shorthand | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--json` | *(none)* | `bool` | `false` | Output binary index manifest in JSON. |
| `--buildinfo` | *(none)* | `bool` | `false` | Verify and decompress embedded variants to report outer stub and Go BuildInfo provenance and cross-variant dependency drift. |

#### Example Output
```text
Binary Path:       bin/myapp
App Name:          myapp
Format Version:    v2 (compact binary table)
Stub Engine:       rust-minimal
Target Platform:   linux/amd64
Total Size:        12582912 bytes
Shared Dictionary: 114688 bytes (offset 3254120, sha256: 8f3c4e1b...)
Created At:        2026-08-28T02:30:00Z
Created Unix:      1787884200

Embedded Variants (3 total):
  • v1     [zstd] offset:    3368808 | comp:    2945120 B | raw:    7397639 B (39.8%) | sha256: f4e7f675b059...
  • v3     [zstd] offset:    6313928 | comp:    2891240 B | raw:    7389447 B (39.1%) | sha256: fda5c10d86f6...
  • v4     [zstd] offset:    9205168 | comp:    2892110 B | raw:    7389447 B (39.1%) | sha256: 56b5656ccdd1...
```

`Created Unix` and JSON `created_unix` preserve the exact signed integer epoch. `Created At`
shows its UTC RFC3339 calendar representation for years 0000 through 9999, or `unavailable`
outside that range. The creation epoch is caller-supplied metadata, not proof of producer
identity or a measurement of when the build actually ran.

---

### `microfat verify <binary>`

Validate the 56-byte trailer magic, index SHA-256 hash, and payload integrity checksums of all embedded variants.

Both text and `--json` modes exit nonzero if any variant is invalid. JSON mode emits the
structured result to stdout before reporting an integrity failure on stderr. A malformed
index can fail before a structured result is available. Successful integrity verification
does not certify executable ELF structure or runtime compatibility.

```bash
# Verify binary integrity
microfat verify bin/myapp

# JSON output for CI pipeline checks
microfat verify bin/myapp --json
```

#### Flags
| Flag | Shorthand | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--json` | *(none)* | `bool` | `false` | Output verification results in structured JSON format. |

#### Exit Code Behavior
- `0`: All embedded payloads and trailers matched their SHA-256 payload integrity checksums.
- `1`: One or more variants failed verification or trailer was corrupted.

> [!NOTE]
> `microfat verify` performs payload and index integrity validation (detecting bit-rot, transmission corruption, and partial tampering). It does not authenticate the producer of the fat binary; publisher authenticity requires external signature verification before first execution. See [SECURITY.md](../SECURITY.md#6-payload-integrity-vs-producer-authenticity-hashing-vs-signing).

---

### `microfat extract <binary>`

Extract and SHA-256-verify a single embedded variant ELF binary strictly read-only without executing the container, modifying the source file, or triggering root-ownership policy checks (`IntentCreateOnly` vs invoking-user writes). Works on both Format v2 and Format v3 containers, including cross-architecture variant extraction via `--level` on foreign CI runners. When `--level` is omitted, `extract` resolves the host-compatible variant using `MICROFAT_FORCE_LEVEL`, `MICROFAT_MAX_LEVEL`, `MICROFAT_DISABLE_VARIANTS`, `MICROFAT_POLICY`, and `MICROFAT_AVX512_DOWNCLOCK_PROTECTION` policy controls.

```bash
# Extract the host-compatible variant to an executable file (0755)
microfat extract bin/myapp -o dist/myapp.native

# Extract an explicit variant (including cross-arch, e.g. arm64 v8.0 on an amd64 runner)
microfat extract bin/myapp-arm64 --level v8.0 -o dist/myapp-v80

# Stream SHA-256-verified bytes to stdout for supply-chain scanners (zero partial bytes on failure)
microfat extract bin/myapp --level v3 -o - | go version -m /dev/stdin
```

#### Flags
| Flag | Shorthand | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--output` | `-o` | `string` | *(required)* | Destination file path (`0755`, atomic replace) or `'-'` to write verified bytes directly to stdout. |
| `--level` | `-l` | `string` | *(host-compatible)* | Target variant microarchitecture level (accepts normalized aliases such as `amd64_v3` or `v8.0`). Required when the host cannot execute `target_arch`. |

When `-o -` is specified, extraction buffers and SHA-256-verifies the entire payload before writing to stdout so scanners never observe corrupt or partial ELF streams.

---

### `microfat sbom <binary>`

Generate a self-validated CycloneDX `1.7` (`cyclonedx-json`, default) or SPDX `3.0.1` JSON-LD (`spdx-json`) SBOM, or an opt-in CycloneDX `1.6` (`cyclonedx-1.6-json`) or SPDX `2.3` JSON (`spdx-2.3-json`) compatibility export, directly from a verified fat binary (Format v2 or Format v3) without requiring external Node or `cdxgen` binaries. `microfat`'s own release SBOMs remain exclusively CycloneDX `1.7` and SPDX `3.0.1`. Combines outer Rust (`PT_NOTE` `.note.microfat.stub` / `.note.microfat.deps` Cargo crates) or Go launcher stub metadata with per-variant embedded Go `debug/buildinfo` module coordinates, bounded Rust `cargo-auditable` `.dep-v0` Cargo crates (`pkg:cargo/...`), and FDO `.note.package` metadata.

```bash
# Emit CycloneDX 1.7 JSON to stdout (default)
microfat sbom bin/myapp --format cyclonedx-json

# Emit reproducible SPDX 3.0.1 JSON-LD to a file under SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=1787884200 microfat sbom bin/myapp --format spdx-json -o bin/myapp.spdx.json

# Emit compatibility exports for scanners that require CycloneDX 1.6 or SPDX 2.3
microfat sbom bin/myapp --format cyclonedx-1.6-json -o bin/myapp.cdx16.json
microfat sbom bin/myapp --format spdx-2.3-json -o bin/myapp.spdx23.json
```

#### Flags
| Flag | Shorthand | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--format` | `-f` | `string` | `"cyclonedx-json"` | Output format: `cyclonedx-json` (`cyclonedx`, `1.7`), `cyclonedx-1.6-json` (`cyclonedx-1.6`), `spdx-json` (`spdx`, `3.0.1`), or `spdx-2.3-json` (`spdx-2.3`). |
| `--output` | `-o` | `string` | `"-"` | Destination file path (`0644`, atomic replace) or `'-'` for stdout. |
| `--supplier` | | `string` | `""` | Explicit supplier organization name for the packaged application (first-party `nodewright` is stamped automatically only for `microfat` modules and the embedded launcher stub). |
| `--supplier-url` | | `string` | `""` | Explicit supplier website URL (`http` or `https`) for the packaged application. |
| `--app-version` | | `string` | `""` | Explicit application version override for the root component (`Version`, `microfat:release_version`) and embedded variants (`Version`, `PackageURL`), e.g., when `-buildvcs=false` reports `(devel)`. |

Set `SOURCE_DATE_EPOCH` (signed integer Unix seconds within UTC RFC3339 4-digit year bounds) for deterministic timestamps and `serialNumber` / SPDX IRIs.

---

### `microfat pack`

Package multiple pre-compiled microarchitecture-specific ELF binaries into a self-dispatching fat executable.

The stub and variants must be nonempty regular files (symlinks to regular files are supported).
Inputs are opened without waiting for FIFO peers and validated through their open descriptors.
Each packaging input is limited to 1 GiB and snapshotted before validation and compression.
ELF validation accepts 64-bit `ET_EXEC` and `ET_DYN` executables, including dynamically linked
executables and PIE/static PIE, with an entry point in a file-backed executable load segment.
Relocatable objects, core dumps and nonexecutable shared libraries are rejected before replacing
any output. This does not certify interpreter/libc compatibility across variants.
Validation checks ELF and program headers plus section-table bounds, without reading section
contents or resolving section names. Compressed auxiliary metadata cannot force decompression
or repeated name allocations during this check; malformed unused section contents are outside
its execution contract.
`--skip-elf-validation` bypasses ELF structure checks only; regular-file, size and snapshot
checks still apply, and a bypassed input is not guaranteed to execute.

```bash
# AMD64 packaging (launcher stub auto-discovered from same directory or $PATH)
microfat pack \
  --name myapp \
  -v v1=dist/app_v1 \
  -v v3=dist/app_v3 \
  -v v4=dist/app_v4 \
  -o bin/myapp

# Or explicitly specifying launcher stub path
microfat pack \
  --stub bin/microfat-stub \
  --name myapp \
  -v v1=dist/app_v1 \
  -v v3=dist/app_v3 \
  -v v4=dist/app_v4 \
  -o bin/myapp

# ARM64 packaging with shared dictionary compression
microfat pack \
  --stub bin/microfat-stub-arm64 \
  --name myapp \
  --arch arm64 \
  --dict \
  -v v8.0=dist/app_arm64_v80 \
  -v v8.2=dist/app_arm64_v82 \
  -v v9.0=dist/app_arm64_v90 \
  -o bin/myapp-arm64

# Auto-discover Linux ELF variants in a directory and atomically verify before publishing
microfat pack \
  --variant-dir dist \
  --verify \
  --name myapp \
  -o bin/myapp

# Declarative build using manifest file
microfat pack --manifest pgo.yaml -o bin/myapp
```

#### Flags
| Flag | Shorthand | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--stub` | *(none)* | `string` | `""` | Path to launcher stub binary. Takes precedence over automatic discovery; if omitted, evaluates strict precedence: manifest `stub:`, sibling companion stub, then absolute PATH directories matching `--stub-profile`. |
| `--stub-profile` | *(none)* | `string` | `""` | Launcher stub profile: `minimal` (default, selects `microfat-stub-minimal`) or `full` (selects `microfat-stub`). |
| `--output` | `-o` | `string` | `""` | Destination output path for the packaged fat executable. |
| `--name` | *(none)* | `string` | `""` | Valid UTF-8 application name embedded in manifest. |
| `--os` | *(none)* | `string` | `"linux"` | Target operating system. |
| `--arch` | *(none)* | `string` | `"amd64"` | Target architecture (`amd64` or `arm64`). |
| `--variant` | `-v` | `stringArray` | `[]` | Variant mapping in `<level>=<path>` format (e.g. `-v v1=bin/v1 -v v3=bin/v3`). |
| `--variant-dir` | *(none)* | `string` | `""` | Tool-agnostic directory to auto-discover Linux ELF variants via Go `debug/buildinfo` and AMD64 `NT_GNU_PROPERTY_TYPE_0` notes (mutually exclusive with `--variant`, `--manifest`, and `--skip-elf-validation`). |
| `--verify` | *(none)* | `bool` | `false` | Atomically run SHA-256 payload verification and cross-variant Go/Cargo `buildinfo` drift checks on the staged container before renaming to `--output` (available on `pack`, `pack --manifest`, and `pgo-pack`). |
| `--profile` | *(none)* | `string` | `""` | Compression profile preset: `latency`, `balanced`, `size`. |
| `--compression` | *(none)* | `string` | `""` | Compression algorithm: `zstd`, `lz4`, `none` (e.g. `zstd:11`). |
| `--compression-level` | *(none)* | `string` | `""` | Compression level override: `fastest`, `default`, `better`, `best`, or number. |
| `--variant-compression` | *(none)* | `stringArray` | `[]` | Override one supplied variant with `<level>=<codec>[:<compression-level>]`; repeat for multiple variants. Available for direct `pack`, `pack --manifest`, and `pgo-pack`. |
| `--dict`, `--zstd-dict` | *(none)* | `bool` | `false` | Enable shared Zstandard inter-variant dictionary compression. |
| `--dict-profitable` | *(none)* | `bool` | `false` | Embed a shared Zstandard dictionary only when it strictly reduces complete artifact bytes. |
| `--dict-size` | *(none)* | `int` | `114688` | Target shared dictionary size in bytes (default: 112 KB). |
| `--format-version` | *(none)* | `int` | `2` | Binary format version (`2` compact binary table, `3` block-deduplicated container; Format `1` was removed in `v0.4.0`). Declarative manifests also accept `format_version`, overridden by an explicit `--format-version` flag. |
| `--v3-chunk-size` | *(none)* | `int` | `131072` | Format v3 only: FastCDC average chunk size in bytes (`16384`–`2097152`, i.e., `16 KiB`–`2 MiB`; default `131072` / `128 KiB`). Declarative manifests also accept `v3_chunk_size`, overridden by an explicit `--v3-chunk-size` flag; explicit values outside range (including `0`) or on non-v3 containers fail closed. |
| `--prune-redundant` | *(none)* | `bool` | `false` | Format v3 only: statically alias higher microarchitecture variants contributing fewer than `--prune-min-unique-blocks` unique blocks relative to a compatible predecessor, compacting dropped blocks from the pool without changing wire format. |
| `--prune-min-unique-blocks` | *(none)* | `int` | `1` | Minimum unique blocks relative to a compatible predecessor required to retain a higher Format v3 tier under `--prune-redundant`. Defaults to `1` when omitted (or `0` in a manifest), aliasing variants with `0` unique blocks; explicit CLI values must be `>= 1`. Requires `--prune-redundant` (or manifest `prune_redundant: true`). |
| `--fs-verity` | *(none)* | `bool` | `false` | Format v3 only: compute and embed deterministic SHA-256 (`4096`-byte block, unsalted) `fs-verity` Merkle root digests (`FsVeritySHA256`) for O(1) warm-cache verification (`FS_IOC_MEASURE_VERITY`). Fails closed unless `--format-version 3` (or manifest `format_version: 3` with `fs_verity: true`) is active. |
| `--skip-elf-validation` | *(none)* | `bool` | `false` | Skip ELF architecture, executable type, load segment and entry-point checks. |
| `--allow-mixed-abi` | *(none)* | `bool` | `false` | Allow packaging variants with differing declared ABI requirements (interpreters, dependencies, symbol versions). |
| `--allow-tier-mismatch` | *(none)* | `bool` | `false` | Allow packaging variants or stubs whose declared microarchitecture tier mismatches `NT_GNU_PROPERTY_TYPE_0` or Go `buildinfo` metadata (emits an `[OVERRIDDEN]` warning instead of failing closed; does not bypass ELF bounds validation). |
| `--manifest` | `-m` | `string` | `""` | Path to YAML or JSON declarative build manifest. |
| `--concurrency` | `-j` | `int` | `NumCPU` | Concurrent compiler workers when building via manifest. |
| `--keep-intermediates` | *(none)* | `bool` | `false` | Retain intermediate compiled variant binaries when building via manifest. |
| `--go-binary` | *(none)* | `string` | `""` | Path to custom Go toolchain binary (defaults to `$GO` or `go`). |
| `--cargo-binary` | *(none)* | `string` | `""` | Path to custom Cargo binary for `toolchain: cargo` manifests (defaults to `$CARGO` or `cargo`). |

#### Non-Go ELF Tier Validation and Dynamic Path Warnings

- **AMD64 `NT_GNU_PROPERTY_TYPE_0` Tier Verification**: For non-Go `amd64` variant ELFs and launcher stubs, `pack` performs bounded `PT_NOTE` inspection (`<= 1 MiB` per `PT_NOTE` segment, `<= 2 MiB` aggregate per variant, supporting `p_align == 4` and `8`) for `NT_GNU_PROPERTY_TYPE_0` (`GNU_PROPERTY_X86_ISA_1_NEEDED`: `0x01` baseline/`v1`, `0x02` `v2`, `0x04` `v3`, `0x08` `v4`). If a binary requires a higher x86-64 tier than its declared `--variant` slot (for example, packing an `x86-64-v3` Rust payload under `-v v1=...`) or sets unknown ISA bits outside `0x0f`, packaging fails closed unless `--allow-tier-mismatch` is specified. When `NT_GNU_PROPERTY_TYPE_0` is absent (for example, `rust-lld` outputs without property notes), `pack` accepts the variant for compatibility and emits a single non-fatal diagnostic warning on `amd64` (never on `arm64`).
- **`$ORIGIN` Dynamic RPATH / RUNPATH Warnings**: Dynamically linked ELFs (such as `*-unknown-linux-gnu` Rust binaries) are inspected within bounded dynamic-entry limits for `DT_RPATH` and `DT_RUNPATH` entries containing colon-delimited `$ORIGIN` or `${ORIGIN}` tokens (without false positives on `$ORIGINAL`). Because `microfat` executes payloads from `/proc/self/fd/<fd>` (`memfd_create`) or the node cache directory (`$XDG_CACHE_HOME/microfat`), `$ORIGIN` resolves relative to the kernel fd or cache directory rather than the outer fat executable. Matching entries emit a non-fatal warning on stderr and in the ABI report (`VariantABIReport.Warnings` / `ArtifactABIReport.Warnings`).

#### Reproducible Creation Epoch

Direct `pack`, `pack --manifest`, and `pgo-pack` read
[`SOURCE_DATE_EPOCH`](https://reproducible-builds.org/specs/source-date-epoch/) once before
building or snapshotting packaging inputs. When absent, new packages retain wall-clock Unix
seconds. When present, the value must be an ASCII decimal integer with an optional `+` or `-`
sign that fits `int64` (`-9223372036854775808` through `9223372036854775807`). Zero and
pre-1970 epochs are accepted. Empty values, whitespace, fractions, non-ASCII digits and overflow
fail with an error before packaging changes output files. An already exported value is
preserved for compiler/build children, taking precedence over manifest `env` entries for this
variable. When the ambient variable is absent, a manifest `env` entry remains a build-child
setting and does not select the package creation epoch.

```bash
# Reuse one epoch for every packaging operation in this build.
export SOURCE_DATE_EPOCH=1787884200
microfat pack --stub bin/microfat-stub -v v1=dist/app_v1 -o bin/myapp
microfat pack --manifest pgo.yaml -o bin/myapp-manifest
microfat pgo-pack --manifest pgo.yaml -o bin/myapp-pgo
```

With identical stub/payload bytes, effective compression settings, dictionary inputs, epoch,
other metadata/options, and pinned toolchain/codec, repeated packaging produces identical
complete bytes and SHA-256.
The epoch is preserved in Format v2 and Format v3. This controls new package metadata; it does
not normalize ELF build IDs, source paths, compiler provenance or signatures, and does not
guarantee identical arbitrary source builds or output across different toolchains/codecs.
Trim/optimize transformations retain their existing timestamp and filesystem metadata policies.

Internal Go callers can set `pack.Options.CreatedUnix` to an `*int64`; nil selects wall-clock
seconds and a pointer to zero selects epoch zero. Core `Pack` resolves this option once and
does not read `SOURCE_DATE_EPOCH` itself.

#### Compression Precedence and Profile Resolution Contract

Use repeated `--variant-compression <level>=<codec>[:<compression-level>]` flags to mix
`none`, `lz4`, and `zstd` in one executable:

```bash
microfat pack --stub bin/microfat-stub \
  -v v1=dist/app_v1 -v v2=dist/app_v2 -v v3=dist/app_v3 \
  --variant-compression v1=none \
  --variant-compression v2=lz4:fastest \
  --variant-compression amd64_v3=zstd:best -o bin/myapp

# The same overrides apply when the manifest builds the variants.
microfat pgo-pack --manifest pgo.yaml --variant-compression v3=zstd:best -o bin/myapp-pgo
```

Variant keys accept the same normalized aliases as `--variant`, including `V3`,
`amd64_v3`, and `arm64-v8.2`. Each key must belong to the selected architecture and
refer to a supplied direct or manifest variant. Repeated keys, including different
aliases for the same variant, are rejected. Missing keys/codecs, extra separators,
unknown codecs, unsupported inline levels and a trailing empty `:` are rejected before
compilation or packaging. `none` accepts no inline compression level.

Codec names and named compression levels are case-insensitive. The level mappings
match the existing codec encoders:

| Codec | Accepted compression levels |
| :--- | :--- |
| `zstd` | `fastest`/`fast`/`speed`; `default`/`standard`; `better`; `best`/`max`. Integers up to 1 select `fastest`, 2 selects `default`, 3–9 select `better`, and 10 or above select `best`. |
| `lz4` | `fastest`/`fast`/`default` select fast mode; `better` selects level 5; `best`/`max` select level 9. Integers up to 0 select fast mode, 1–8 select that level, and 9 or above select level 9. |
| `none` | No level; payload bytes are stored uncompressed. |

Numeric levels accept leading zeros, a plus or minus sign, and surrounding
whitespace. Zstandard numbers select microfat encoder presets.

Algorithm, compression level and profile are resolved separately for each variant:

1. The algorithm comes from `--variant-compression`, then the manifest variant's
   `compression.algorithm`, then global `--compression`, then root manifest
   `compression.algorithm`. The first supplied algorithm wins.
2. A variant CLI inline level overrides that variant's manifest level. A
   **codec-only** variant CLI override preserves its manifest's separate
   `compression.level` and `compression.profile` fields. It replaces the entire
   `compression.algorithm` field, including any inline level in that field.
3. Without a variant CLI inline level, the variant's separate `compression.level`
   outranks an inline level in its effective variant algorithm. Either outranks
   the global level. A codec-only variant algorithm inherits the global level
   when the variant has no separate level.
4. The inherited global level comes from `--compression-level`, then an inline
   level in CLI `--compression`, then root manifest `compression.level`. An inline
   level in root manifest `compression.algorithm` remains part of that field:
   replacing its algorithm with a global or variant override replaces that inline
   level too. Codec-only overrides retain a separate root level.
5. The profile comes from the manifest variant's `compression.profile`, then
   global `--profile`, then root manifest `compression.profile`, then `balanced`.
   When the algorithm is absent, `latency` selects `none` for positive payload
   sizes below 512 KiB (524,288 bytes), otherwise `lz4`; `size` and `balanced`
   select `zstd`. An omitted Zstandard level defaults to `best` with `size` or
   `better` with `balanced`; `latency` uses the codec default.

For example, a manifest variant with `compression: {algorithm: zstd, level: best}`
and `--variant-compression v3=lz4` uses LZ4 level 9. Adding `:fastest` to that CLI
override selects LZ4 fast mode. A global `--compression=lz4` does not replace a
manifest variant's explicit algorithm.

Format v2, Format v3, and both the full and minimal launcher stubs support mixed codecs
in `memfd` and `cache` execution modes. `--dict` (or manifest `compression.dict`)
forces shared Zstandard dictionary training across the supplied payloads and
requires at least two variants; only Zstandard frames consume the dictionary.
`--dict-profitable` (or root manifest `compression.dict_profitable`) gates shared
Zstandard dictionary embedding on complete artifact bytes (launcher stub, optional
dictionary payload, compressed frames, metadata index, and 56-byte trailer): when
at least two variants are supplied and at least one resolves to Zstandard, `Pack`
trains a candidate dictionary, stages one no-dictionary and one with-dictionary
frame per Zstandard variant within a bounded 2 GiB temporary spool while encoding
non-dictionary (`none`, `lz4`) variants once, and embeds the dictionary only when
the complete with-dictionary artifact is strictly smaller than the complete
no-dictionary artifact (exact byte ties omit the dictionary). Winning staged
frames are copied directly without re-encoding. Combining `--dict` and
`--dict-profitable` in one CLI invocation or setting both `dict` and
`dict_profitable` in the same manifest scope is rejected before compilation or
packaging; across scopes, an explicit CLI `--dict` overrides manifest
`compression.dict_profitable`, and an explicit CLI `--dict-profitable` overrides
manifest `compression.dict`.
The root `size` profile trains an automatic dictionary candidate when at least two
variants are supplied and at least one resolves to Zstandard, and gates
embedding on complete artifact bytes using the same profitability check as
`--dict-profitable` so `--profile size` never inflates output (pass `--dict` to
force unconditional dictionary embedding). If every variant resolves to `none` or
`lz4`, no dictionary is trained automatically. Automatic and profitability-gated
training failures on degenerate samples emit a warning and fall back to
independent frames; explicit `--dict` requests fail on training errors. Codec
overrides leave dictionary settings in place, and explicit `--dict` requests
retain dictionary metadata even when all variants use `none` or `lz4`.

The following manifest fragment illustrates omitting algorithms while selecting profiles at root and variant scopes:

```yaml
# Manifest fragment (illustrates profile selection with omitted algorithms)
target_arch: amd64
compression:
  profile: balanced
variants:
  - level: v1
    compression:
      profile: latency
```

#### Launcher Stub Profile Selection Contract

`microfat` packages fat binaries using either the standard full launcher stub or the lightweight minimal launcher stub:

- **`minimal` Profile (`microfat-stub-minimal`, default)**: Static-musl `#![no_std]` Rust launcher with meta-command handlers stripped for a minimal footprint.
  Retains container resource auto-tuning, zero-allocation binary table decoding, in-RAM/cache dispatch, and environment controls such as
  `MICROFAT_FORCE_LEVEL`, `MICROFAT_EXEC_MODE`, and `MICROFAT_GC_PROFILE`, while explicitly rejecting interactive meta-commands (`--microfat:*`).
  Stub size depends on architecture and release profile; measure the selected artifact rather than assuming a fixed size limit.
- **`full` Profile (`microfat-stub`)**: Opt-in static-musl `#![no_std]` Rust launcher that adds interactive runtime meta-commands (`--microfat:info`, `--microfat:verify`, `--microfat:optimize`,
  `--microfat:trim`, `--microfat:prewarm`, etc.), alongside identical container resource auto-tuning, zero-allocation binary table decoding, and in-RAM/cache dispatch.

**Resolution & Conflict Contract**:
1. **Explicit `--stub <path>`**: Takes deliberate precedence over profile auto-discovery.
2. **Explicit `--stub-profile <full|minimal>`**: Selects the companion stub binary name (`microfat-stub` or `microfat-stub-minimal`)
   for auto-discovery in the sibling directory or `$PATH`.
3. **Explicit Conflict Enforcement**: If an explicit stub path contradicts an explicitly requested profile (e.g. `--stub microfat-stub`
   with `--stub-profile minimal`, or manifest `stub: microfat-stub` with `stub_profile: minimal`), `microfat` terminates execution
   immediately with an explicit conflict error.
4. **Non-Executing Candidate Inspection**: Companion candidate inspection verifies regular file status, executable permissions, ELF magic
   bytes (`\x7fELF`), and machine architecture compatibility (`EM_X86_64` vs `EM_AARCH64`) without executing unverified binaries.

---

### `microfat pgo-pack`

Compile and package multiple microarchitecture variants with Profile-Guided Optimization (`-pgo`) profiles concurrently in a single step using a declarative YAML/JSON manifest.

Both `pgo-pack` and `pack --manifest` anchor the manifest directory before starting
the compiler. Per-variant `pgo` and top-level `default_pgo` paths are relative to
that directory; automatic `default.pgo` discovery uses the package directory.
Relative and absolute manifest arguments work from other working directories,
including paths containing spaces. Profile paths preserve leading and trailing
whitespace in quoted values. The exact value `off` (case-insensitive) disables
profile discovery; an empty value uses the default profile fallback. `pgo: off`
disables profile discovery for that variant. Manifest-relative output placement
and explicit `--stub` precedence apply as before.

A manifest's `compression.dict_size` is retained unless `--dict-size` is explicitly
supplied. Omitting the size from both sources uses the normal 112 KiB default.

```bash
microfat pgo-pack --manifest pgo.yaml -o bin/myapp
```

#### Manifest Schema (`pgo.yaml`)
```yaml
name: payment-service
package: ./cmd/payment-service
output: bin/payment-service
stub: bin/microfat-stub
target_os: linux
target_arch: amd64
default_pgo: profiles/baseline.pgo
build_flags:
  - "-trimpath"
  - "-ldflags=-s -w"
variants:
  - level: v1
    pgo: "off"
  - level: v3
    pgo: profiles/v3.pgo
  - level: v4
    pgo: profiles/v4.pgo
```

#### Flags
Accepts the manifest and compiler flags matching `microfat pack`: `--manifest`,
`-o`, `--stub`, `--stub-profile`, `--concurrency`, `--profile`, `--compression`,
`--compression-level`, repeated `--variant-compression`, `--dict`/`--zstd-dict`,
`--dict-profitable`, `--dict-size`, `--format-version`, `--v3-chunk-size`, `--prune-redundant`, `--prune-min-unique-blocks`, `--fs-verity`, `--keep-intermediates`,
`--go-binary`, `--cargo-binary`, `--allow-mixed-abi`, `--allow-tier-mismatch`, `--skip-elf-validation`, and `--verify`. Declarative manifests also accept `toolchain`, `cargo`, `exec`, `variants[].rustflags`, `format_version`, `v3_chunk_size`, `prune_redundant`, `prune_min_unique_blocks`, and `fs_verity`. Per-variant CLI compression overrides
follow the same precedence contract above for `pgo-pack` and `pack --manifest`.

> [!NOTE]
> **Authoritative Target Policy**: For `toolchain: go` (the default), `GOOS`, `GOARCH`, `GOAMD64`, and `GOARM64` are reserved target variables; ambient values are sanitized, contradictory manifest `env` values are rejected, and every compiled Go artifact is validated via `debug/buildinfo`. For `toolchain: cargo`, `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, and `CARGO_TARGET_*_RUSTFLAGS` are reserved and rejected in manifest `env`, while ambient `SOURCE_DATE_EPOCH` is preserved unchanged for reproducible builds.

#### Non-Go Toolchain Manifest Drivers (`cargo` and `exec`)

Declarative manifests default to `toolchain: go` when `toolchain` is omitted or empty, and opt into native Rust (`toolchain: cargo`) or generic shell-free command templates (`toolchain: exec`):

```yaml
# Rust Cargo manifest example with optional LLVM PGO
name: rust-service
toolchain: cargo
target_os: linux
target_arch: amd64
cargo:
  manifest_path: ./Cargo.toml
  binary: rust-service
  target: x86_64-unknown-linux-musl   # default for amd64 (or x86_64-unknown-linux-gnu)
  profile: release                    # default; omit or "dev" for debug
  locked: true                        # default true (--locked)
  features: ["metrics"]
  no_default_features: false
  rustflags: ["-C", "lto=thin"]
variants:
  - level: v1
    pgo: "off"
  - level: v3
    pgo: profiles/merged.profdata
    rustflags: ["-C", "opt-level=3"]
```

- **`toolchain: cargo` Driver Contract**:
  - Supported `cargo.target` triples: `x86_64-unknown-linux-musl` (default on `amd64`) and `x86_64-unknown-linux-gnu`; `aarch64-unknown-linux-musl` (default on `arm64`) and `aarch64-unknown-linux-gnu`. Cross-architecture or non-Linux triples fail validation.
  - Each variant compiles with an isolated `--target-dir`, `--message-format=json` (separate `stdout` and `stderr` buffers), `--locked` (unless `cargo.locked: false`), `CARGO_INCREMENTAL=0` (unless overridden in `env`), and authoritative `CARGO_ENCODED_RUSTFLAGS` (`0x1f`-delimited) combining canonical tier flags, automatic cross-musl `-C linker=rust-lld -C linker-flavor=ld.lld` when cross-compiling `*-musl` without an explicit linker, optional LLVM PGO (`-C profile-use=<abs>` from `variants[].pgo` / `default_pgo`; Go `default.pgo` auto-discovery is disabled), `--remap-path-prefix`, and validated `cargo.rustflags` / `variants[].rustflags`.
  - Conflicting Cargo orchestration flags (`--message-format`, `--target`, `--target-dir`, `--manifest-path`, `-p`, `--package`, `--bin`, `-m`, `--config`, `--workspace`, `--all`, `--all-targets`, `--bins`, `--lib`, `--tests`, `--test`, `--examples`, `--example`, `--benches`, `--bench`, `-r`, `--release`, `--profile`, `-F`, `--features`, `--all-features`, `--no-default-features`, plus bundled short flags containing `-p`/`-m`/`-r`/`-F`) in `build_flags` / `variants[].flags`, Go-only `tags`, and `\x00`/`\x1f` bytes in flags are rejected before spawning `cargo`.
  - **Canonical `RUSTFLAGS` Mapping**: `amd64` maps `v1`..`v4` to `-C target-cpu=x86-64` and `x86-64-v{2,3,4}` (rejecting `x86-64-v1`). `arm64` maps `v8.0`–`v8.6` and `v9.0`–`v9.2` strictly to deterministic `-C target-feature=<comma-joined>` subsets derived from `microfat`'s ARM64 ISA DAG (`v8.0`: `+neon`; `v8.1`: `+neon,+lse,+crc`; `v8.2`: `...+fp16`; `v8.3`: `...+jsconv,+fcma,+rcpc`; `v8.4`: `...+dpb,+dotprod`; `v8.5`: `...+dit`; `v8.6`: `...+i8mm,+bf16`; `v9.0`: `...+dit,+sve`; `v9.1`: `...+i8mm,+bf16,+sve`; `v9.2`: `...+sve2`). `@file` response files, named ARM64 `-C target-cpu=<core>` presets (other than `generic`), `-C target-cpu=native`, ARM64 ISA meta-features (`+v8.1a`..`+v9.5a`, `+v9a`), out-of-tier ISA features, and optional non-DAG crypto/security extensions (`aes`, `sha2`, `sha3`, `sm4`, `pmull`, `crypto`, `rand`, `mte`, `paca`, `pacg`, `bti`, etc.) are rejected; `-C target-feature=-crt-static` (glibc dynamic) and `+crt-static` are permitted. ARM64 tiers `v8.7`–`v8.9` (`wfxt`, `mops`, `hbc`, plus unsupported `gcs`/`the`) and `v9.3`–`v9.5` (`sme`, `sme2`) fail closed (`CanonicalRustflagsForTier`, `ARM64RustTargetFeatures`, and `ValidateRustflagsForTier`) because their canonical `rustc` target features are unstable or unrecognized under `rust-lang/rust#162235`; target `v8.6` or `v9.2` or lower for `toolchain: cargo` (or use `toolchain: exec`/`go` where higher ARM64 tiers are needed).
- **`toolchain: exec` Driver Contract**:
  - Configured via `exec.command` (non-empty `argv` array containing `{output}` in at least one argument) and optional `exec.work_dir` (relative to manifest directory). Executes directly without a shell, resolving relative `argv[0]` containing a path separator against `exec.work_dir`.
  - Expands single-pass placeholders `{output}`, `{level}`, `{arch}`, `{os}`, `{pgo}`, `{package}`, and `{manifest_dir}` across `exec.command`, `build_flags`, and `variants[].flags` (`{pgo}` expands to `""` when unset or `"off"`), and exports `MICROFAT_BUILD_OUTPUT`, `MICROFAT_BUILD_LEVEL`, `MICROFAT_BUILD_ARCH`, `MICROFAT_BUILD_OS`, and `MICROFAT_BUILD_PGO`.
  - Both `cargo` and `exec` drivers verify the staged output via `os.Lstat` (non-symlink regular non-empty file) and run bounded ELF and `NT_GNU_PROPERTY_TYPE_0` tier validation unless `--skip-elf-validation` is set.

**Practical Notes for Real-World Rust Applications**:
- **`musl` vs `gnu` with C-allocator crates**: Crates embedding C code (such as `tikv-jemalloc-sys`, `libmimalloc-sys`, or `cc` build scripts) require a musl C cross-compiler (`x86_64-linux-musl-gcc` or `CC_x86_64_unknown_linux_musl`) when targeting `x86_64-unknown-linux-musl`; alternatively set `cargo.target: x86_64-unknown-linux-gnu` to link with the host glibc toolchain.
- **Strip debug info for fast cold starts**: Upstream release profiles that retain line-table or full debug symbols inflate payload bytes (for example, `ripgrep` `16.0.0` shrinks from `~31.8 MB` unstripped to `~5.4 MB` stripped), directly increasing `memfd` decompression and SHA-256 verification latency on both cold and warm starts. Prefer Cargo `[profile.release] strip = true` or `cargo.rustflags: ["-C", "strip=symbols"]`.
- **Real-world `NT_GNU_PROPERTY_TYPE_0` behavior**: Default `rustc` + `ld.bfd`/`rust-lld` invocations often omit x86 ISA property notes unless `-C link-arg=-Wl,-z,x86-64-v<N>` is passed, producing a non-fatal absent-note warning. Conversely, `x86-64-v3`-baseline Linux distributions (such as Ubuntu 26.04 or RHEL 10) tag dynamic `gnu` binaries via distro `Scrt1.o`, causing `v1`/`v2` slots to fail closed unless built statically with `musl` or against a `v1` sysroot.
- **Format v2 (`zstd+dict`) vs Format v3 (`elffilter`) & benchmarking**: Format v2 `zstd+dict` can yield smaller archives on Rust ELFs because whole-file Zstandard compression uses a larger window than Format v3's `128 KiB` FastCDC chunks; Format v3 trades some archive density for parallel `memfd` cold-start decode on large binaries and cross-tier block deduplication. Benchmark target workloads before shipping extra tiers for crates that already perform runtime SIMD dispatch.

---

### `microfat trim <binary>`

Trim unneeded microarchitecture variants from a fat binary, retaining the launcher stub, container auto-tuning, and the selected compatible level on disk. Set `SOURCE_DATE_EPOCH` to signed integer Unix seconds to override the trimmed container's creation timestamp reproducibly; when unset, `trim` preserves the source container's creation timestamp (`CreatedUnix`) for byte-for-byte determinism.

```bash
# In-place trimming to host microarchitecture level (-50% disk footprint)
microfat trim bin/myapp

# Trim to explicit target level and output path
microfat trim bin/myapp --level v3 -o bin/myapp-v3

# Trim applying max ceiling and safe downclock policy
microfat trim bin/myapp --max-level v3 --policy safe_avx512 -o bin/myapp-safe
```

#### Flags
| Flag | Shorthand | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--output` | `-o` | `string` | `""` | Destination output path (defaults to in-place replacement). |
| `--level` | *(none)* | `string` | `""` | Target level to retain (defaults to auto-detected host level). |
| `--max-level` | *(none)* | `string` | `""` | Maximum microarchitecture level ceiling to retain. |
| `--disable-variants` | *(none)* | `string` | `""` | Comma-separated list of variant levels to exclude. |
| `--policy` | *(none)* | `string` | `""` | Policy preset name (`safe_avx512`, `no_downclock`). |
| `--metadata-policy` | *(none)* | `string` | `"strict"` | Metadata policy (`strict`, `strip`). In-place strict preserves owner, mode, and supported xattrs; `-o` defaults to invoking-user ownership unless `strict` is explicit; `strip` discards extra metadata. |
| `--break-hardlinks` | *(none)* | `bool` | `false` | Allow in-place mutation of files with multiple hard links by breaking link and replacing only the invoked path. |

---

### `microfat prewarm <binary>`

Pre-extract payload variants into the local node cache (`$XDG_CACHE_HOME/microfat`) to avoid
decompression on a verified warm hit. Default auto mode uses existing cache entries without an
execution-mode override. Verification, launcher work and normal ELF startup still apply.

```bash
# Prewarm selected compatible variant into cache
microfat prewarm bin/myapp

# Prewarm all embedded variants (for multi-tenant cache partitions)
microfat prewarm bin/myapp --all

# Prewarm to custom cache path
microfat prewarm bin/myapp --cache-dir /var/cache/microfat

# Verify cache health without re-extracting
microfat prewarm bin/myapp --verify

# Inspect selected work without changing the cache
microfat prewarm bin/myapp --all --plan --cache-dir /var/cache/microfat

# Plan and then apply a 32 MiB logical selected-payload budget
microfat prewarm bin/myapp --all --plan --json --max-payload-bytes=33554432 \
  --cache-dir /var/cache/microfat
microfat prewarm bin/myapp --all --max-payload-bytes=33554432 \
  --cache-dir /var/cache/microfat

# Prewarm and prune stale cache entries not belonging to this binary
microfat prewarm bin/myapp --prune
microfat prewarm bin/myapp --all --prune --json

# Structured JSON output for initContainers
microfat prewarm bin/myapp --json
```

#### Flags
| Flag | Shorthand | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--level` | `-l` | `string` | `""` | Specific variant level to prewarm (defaults to selected compatible). |
| `--all` | *(none)* | `bool` | `false` | Prewarm all embedded variants into the cache directory. |
| `--cache-dir` | *(none)* | `string` | `""` | Custom cache directory path. |
| `--verify` | *(none)* | `bool` | `false` | Verify existing cache entries without creating directories, repairing permissions, extracting, or removing entries. |
| `--plan` | *(none)* | `bool` | `false` | Report selected declarations, read-only cache checks and materialization prerequisites without extracting or executing payloads. |
| `--max-payload-bytes` | *(none)* | `decimal bytes` | unlimited | Admit at most this many unique selected raw payload bytes, independently of cache state. |
| `--prune` | *(none)* | `bool` | `false` | Evict stale cache entries not belonging to this binary after prewarming succeeds. |
| `--json` | *(none)* | `bool` | `false` | Output results in JSON telemetry format. |

`--all` and `--level` are mutually exclusive. Omit both to select the host-compatible variant.
Explicit `--level` and `--all` can stage supported foreign-architecture payloads without executing
them. Unsupported target architectures fail. `--plan` and `--verify` are mutually exclusive, and
`--prune` is mutually exclusive with both `--plan` and `--verify`. `--max-payload-bytes` works with
planning, verification and extraction. `--plan` and `--max-payload-bytes` apply to the CLI only.

When `--prune` is set, pruning executes on the **same pinned `dirFD`** strictly **after** prewarming
succeeds for all selected variants. If prewarming fails, pruning does not run and existing cache
entries remain untouched. On success, pruning retains every embedded variant SHA-256 digest in the
binary's Format v2/v3 index and evicts superseded 64-hex digest entries (`reason: "superseded"`) and
stale `.exec-*.tmp` staging files (`age >= 5m`, `reason: "stale_staging"`), leaving symlinks,
directories, foreign-owned files, unsafe-mode entries, fresh staging files, and unrelated filenames
untouched. Text mode appends `Pruned <N> stale cache entries (<B> bytes reclaimed)`; `--json`
populates `"prune"` (`cache_gc` schema) inside the `event: "prewarm"` payload (`PrewarmTelemetry.Prune`).
If pruning fails after prewarming succeeds, completed prewarm results are emitted to stdout before
returning a non-zero exit status.

Prewarm and verification deduplicate variants by `(sha256, uncompressed_size, fsverity_sha256)`
and fail closed if two selected variants share `(sha256, uncompressed_size)` with conflicting
`fsverity_sha256` declarations. When a Format v3 index embeds `fsverity_sha256` and an existing
safe regular cache entry fails `FS_IOC_MEASURE_VERITY` with `ENODATA` (non-verity inode on a
verity-capable mount):
- Read-only `--verify` and `--plan` never mutate disk; if the entry passes linear `OrigSHA256`,
  they report it as `valid`.
- Write-capable `prewarm` (and `--microfat:prewarm`) upgrades the entry by staging a temp file,
  invoking `FS_IOC_ENABLE_VERITY` before `renameat`, and replacing `<sha256_hex>` atomically (or
  falling back fail-safely to the linear-verified regular file if enabling fails with an unsupported
  or seccomp-denied errno). When `FS_IOC_MEASURE_VERITY` returns an unsupported/seccomp errno
  (`ENOTTY`, `EOPNOTSUPP`, `ENOSYS`, `EINVAL`, `EPERM`, `EACCES`), `prewarm` verifies linear
  `OrigSHA256` and reports `already_cached` without re-extracting.

The byte limit accepts one or more ASCII decimal digits in the range `0` through
`18446744073709551615`; signs, whitespace, units, fractions, hexadecimal and empty values fail.
The exact limit is admitted. Explicit zero rejects every nonempty selection. Omission preserves
unlimited admission. SHA-256 identities shared by several selected levels count once; conflicting
declared sizes and arithmetic overflow fail. The limit is checked before cache discovery,
directory creation, permission repair, temporary files or extraction. An oversized request fails
without partial materialization, even if every selected payload is already cached.

This is a logical selected-payload cap, not a filesystem quota, free-space check or reservation.
It excludes filesystem metadata, temporary and replacement overlap, other processes, sparse or
compressed filesystem allocation, and RSS. A later operational failure can leave earlier entries
successfully materialized; this is not a multi-entry transaction. On such a failure, prewarm emits
completed results and a failing exit status. JSON `results` contains only completed entries.

Planning never creates, repairs, chmods, removes or replaces cache entries or directories. It
validates the source index and shared dictionary, and checks existing entries by opening and
hashing their descriptors with the normal size, ownership, mode and SHA-256 requirements. This
performs reads and hashing. Reported payload hashes and raw sizes are validated index declarations,
not verification of embedded payload contents. Authenticate or verify the whole artifact separately.
Every observation can become stale immediately; a later prewarm invocation revalidates its own
opened descriptors and retains normal atomic publication and error handling.

An explicit missing cache directory is reported as planned work without creating it. Automatic
discovery uses existing secure directories; when none can be securely identified, the plan reports
`unavailable` and an empty `cache_path`, rather than guessing a future extraction destination.
Read-only automatic discovery can observe an existing fallback directory while a later mutating
resolution creates or repairs a primary directory and uses a different path with different cache
totals. Supply the same explicit `--cache-dir` to review and apply the same destination; its state
can still change between invocations.
Cache state and decoder availability are independent: a descriptor-verified cache hit can be reused
even if its embedded codec is unavailable.

#### Plan JSON vocabulary

`--plan --json` emits `event: "prewarm_plan"`, `app_name`, `target_os`, `target_arch`, the following
totals, and an `entries` array. All sizes are integer bytes. Each total deduplicates selected SHA-256
identities; `entries` still lists every selected level. Existing extraction and `--verify` JSON keep
their `event: "prewarm"` shape when `--plan` is absent, including when a cap is supplied.

| Field | Meaning |
| :--- | :--- |
| `unique_payload_count` | Number of distinct selected SHA-256 identities. |
| `unique_payload_bytes` | Sum of their index-declared raw sizes; the admission limit uses this total. |
| `verified_cache_bytes` | Logical bytes whose existing descriptors passed mandatory validation. |
| `needs_materialization_bytes` | Declared logical bytes with cache status `missing` or `corrupt_safe`, including when their decoder is unavailable. |
| `blocked_payload_bytes` | Declared logical bytes with cache status `unsafe` or `unavailable`. |

| Entry field | Meaning |
| :--- | :--- |
| `level`, `sha256`, `uncompressed_size` | Selected level and validated index-declared identity and raw bytes. |
| `cache_path` | Observed or explicit destination pathname; empty when discovery could not identify one. |
| `cache_status` | `valid`, `missing`, `corrupt_safe`, `unsafe` or `unavailable`, as described below. |
| `cache_error` | Explanation of a failed cache observation; omitted when empty. |
| `decoder_available`, `decoder_error` | Whether the CLI has the declared codec, and an optional explanation when it does not. |
| `materialization_possible` | Whether known decoder and cache safety prerequisites permit extraction if needed; no capacity or success guarantee. |
| `can_prewarm` | Whether a verified hit, known extraction prerequisites or earlier same-identity staging can satisfy this entry. |
| `reuse_after_level` | Optional earlier selected level whose successful staging would let this entry reuse the same payload. |

`valid` requires a descriptor-verified executable entry. `missing` means an explicit directory or
entry is absent. `corrupt_safe` means a safe regular entry failed executable-mode, size or content
validation and can be replaced by explicit extraction. `unsafe` means directory or entry metadata
violates cache safety requirements, including symlinks and nonregular entries. `unavailable` means
the directory or entry could not be inspected or securely discovered; it does not claim absence.

The plan is printed before a failing exit status when any selected entry cannot prewarm, including
unsafe or unavailable cache observations and an unavailable decoder without a reusable hit or
earlier supported duplicate. A later duplicate can depend on earlier successful materialization;
`reuse_after_level` is a conditional dependency, not a reservation. A missing entry with a known
decoder normally produces a successful plan. None of these outcomes authorizes skipping validation
when applying the work.

---

### `microfat cache`

Inspect and garbage-collect extracted executable variants in the local node cache using the same
descriptor-pinned security model as runtime dispatch (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`,
ownership validation, mode checks, and `unlinkat`).

#### `microfat cache status`

Inspect the resolved cache directory strictly read-only and report mount execution capability,
aggregate entry/byte counts, and per-entry integrity status without creating directories, repairing
permissions, or modifying files.

```bash
# Inspect default auto-discovered cache directory
microfat cache status

# Inspect an explicit cache directory as JSON
microfat cache status --cache-dir /var/cache/microfat --json
```

##### Flags
| Flag | Shorthand | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--cache-dir` | *(none)* | `string` | *(unset)* | Custom cache directory path (rejects explicit empty string). |
| `--json` | *(none)* | `bool` | `false` | Output `CacheStatusReport` JSON to stdout. |

No positional arguments are accepted.

##### Read-Only Resolution & Inspection Semantics

- **Candidate precedence**: `--cache-dir` → `MICROFAT_CACHE_DIR` → `$XDG_CACHE_HOME/microfat`
  (or `$HOME/.cache/microfat`) → `$TMPDIR/.microfat-<euid>` (or `/tmp/.microfat-<euid>`).
- **Security checks**: Opens candidates via `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`,
  rejecting `/`, non-directories (`ENOTDIR`), symlinks (`ELOOP`), foreign UIDs (`uid != geteuid()`),
  and insecure modes (`(mode & 0o7022) != 0`).
- **Mount `exec` / `noexec` reporting**: Reports Linux `fstatfs` `ST_NOEXEC` status as `"exec"`,
  `"noexec"`, or `"unknown"`. Does **not** fail on `ST_NOEXEC`; auto-discovery prefers the first
  safe `exec` candidate and falls back to the first safe `noexec` candidate if none are `exec`.
- **Missing directory**: When an explicit path returns `ENOENT`, or all auto-discovery candidates
  return `ENOENT`, reports `exists: false`, `mount_exec: "unknown"`, `entry_count: 0`,
  `total_bytes: 0`, `entries: []` and exits `0`.
- **Entry classification**: Enumerates via `openat(dirFD, ".", O_RDONLY|O_DIRECTORY|O_CLOEXEC, 0)`
  and `fstatat(dirFD, name, AT_SYMLINK_NOFOLLOW)` (skipping entries removed concurrently with `ENOENT`):
  - `[0-9a-f]{64}` names are classified as `kind: "digest"`.
  - `.exec-*.tmp` names (non-empty inner token, no `/` or `\x00`) are classified as `kind: "staging"`.
  - All other filenames increment `untracked_count` without hashing or modification.
  - Non-regular entries (`!S_ISREG`), foreign-owned entries, or entries with `(mode & 0o6022) != 0`
    report `validity: "unsafe"`, `valid: false` (`size_bytes: 0` when `!S_ISREG`) and increment `unsafe_count`.
  - Safe regular staging files report `validity: "staging"`, `valid: false`, and increment `staging_count`.
  - Safe regular digest files lacking owner execute permission (`0o100`) report `validity: "non_executable"`, `valid: false`.
  - Safe regular executable digest files are opened via `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`,
    re-`fstat`-checked, and SHA-256-verified: matching digests report `validity: "valid"` (`valid: true`);
    mismatches report `validity: "corrupt"` (`valid: false`).
  - `entries` are sorted deterministically by `name` ascending.

##### JSON Schema (`event: "cache_status"`)

| Field | Type | Meaning |
| :--- | :--- | :--- |
| `event` | `string` | Always `"cache_status"`. |
| `timestamp_unix_nano` | `int64` | Report creation timestamp (UTC Unix nanoseconds). |
| `cache_dir` | `string` | Resolved directory path (or primary candidate path if missing). |
| `exists` | `bool` | `false` when no cache directory exists yet (`ENOENT`). |
| `mount_exec` | `string` | `"exec"`, `"noexec"`, or `"unknown"`. |
| `entry_count` | `int` | Count of inspected managed entries (`digest` + `staging`). |
| `total_bytes` | `int64` | Sum of `size_bytes` across `entries`. |
| `staging_count` | `int` | Count of `.exec-*.tmp` entries. |
| `unsafe_count` | `int` | Count of managed-named entries with unsafe type, owner, or mode. |
| `untracked_count` | `int` | Count of directory entries matching neither `[0-9a-f]{64}` nor `.exec-*.tmp`. |
| `entries` | `[]CacheStatusEntry` | Always non-null array sorted by `name` ascending (`name`, `kind`, `size_bytes`, `mtime_unix_nano`, `mtime`, `mode`, `validity`, `valid`, optional `error`). |

##### Exit Codes
- `0`: Inspection succeeded (including `exists: false` and `mount_exec: "noexec"`).
- `1`: Invalid flags/arguments or cache directory security validation failure.

---

#### `microfat cache gc`

Prune superseded, expired, or over-budget cached variants and stale staging temporary files while
protecting active fat binary digests and enforcing strict descriptor-pinned security boundaries.

```bash
# Retain variants embedded in active fat binaries and prune superseded digests
microfat cache gc --keep-for /usr/local/bin/myapp --keep-for /usr/local/bin/worker

# Preview age- and size-bounded eviction without deleting files
microfat cache gc --keep-for bin/myapp --max-age 7d --max-bytes 512MiB --dry-run --json

# Purge all evictable entries in a custom cache directory
microfat cache gc --cache-dir /var/cache/microfat --max-bytes 0
```

##### Flags
| Flag | Shorthand | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--cache-dir` | *(none)* | `string` | *(unset)* | Custom cache directory path (rejects explicit empty string). |
| `--keep-for` | *(none)* | `stringArray` | `[]` | Repeatable path to an active Format v2/v3 fat binary whose embedded variant digests must be retained (rejects empty elements). |
| `--max-age` | *(none)* | `string` | *(unset)* | Non-negative age threshold for unretained entries (`time.ParseDuration` syntax plus `<N>d` = `24h` and `<N>w` = `168h`; `0` matches all unretained entries). |
| `--max-bytes` | *(none)* | `string` | *(unset)* | Target maximum cache bytes (parsed via IEC/SI byte sizes, e.g. `256MiB`, `1GB`, `0`; `0` purges all evictable entries). |
| `--dry-run` | *(none)* | `bool` | `false` | Plan and report candidate evictions without unlinking files. |
| `--json` | *(none)* | `bool` | `false` | Output `CacheGCReport` JSON to stdout. |

No positional arguments are accepted. At least one of `--keep-for`, `--max-age`, or `--max-bytes` is required.

##### Pre-Checks, Precedence & Eviction Order

1. **Up-front fail-closed validation**: Before touching the cache directory, validates policy flags
   and opens/parses every `--keep-for` Format v2/v3 fat binary. Any missing, unreadable, or corrupt
   `--keep-for` binary fails closed with exit `1`.
2. **Directory validation**: Resolves the cache directory via the shared read-only per-candidate
   resolver with `ST_NOEXEC` rejection enabled (`ErrCacheDirNoExec`). A missing directory (`ENOENT`)
   yields `exists: false`, `removed_count: 0`, `reclaimed_bytes: 0` with exit `0`; security errors or
   `ST_NOEXEC` fail closed with exit `1`.
3. **Deterministic eviction phases**:
   - **Phase 1 — Stale staging (`reason: "stale_staging"`)**: Evicts safe regular `.exec-*.tmp` files
     whose age is `>= 5m` (`StaleStagingGrace`) or meets `--max-age` (`max_age == 0 || age >= max_age`).
     Fresh staging files are treated as active writes, preserved (`skipped_other_count++`), and
     counted in `remaining_bytes`.
   - **Phase 2 — Protected `--keep-for` set**: Safe regular `[0-9a-f]{64}` entries matching any
     embedded variant digest from `--keep-for` binaries are retained unconditionally (`kept_count`,
     `kept_bytes`) and are never evicted by `--max-age` or `--max-bytes`.
   - **Phase 3 — Keep-for-only mode** (`--keep-for` supplied without `--max-age` or `--max-bytes`):
     Evicts all safe digest entries outside the protected set (`reason: "superseded"`).
   - **Phase 4 — `--max-age` phase** (`reason: "max_age"`): Evicts remaining non-kept safe digest
     entries where `max_age == 0 || age >= max_age` (`--max-age=0` evicts all non-kept entries,
     including future-mtime entries).
   - **Phase 5 — `--max-bytes` phase** (`reason: "max_bytes"`): Computes `remaining_bytes` across
     retained `--keep-for` entries, surviving unretained digest entries, and surviving fresh staging
     entries. Sorts surviving unretained digest entries deterministically by `(mtime ASC, name ASC)`
     (oldest first, lexicographic tie-break) and evicts entries until `remaining_bytes <= max_bytes`
     or no evictable entries remain (if `kept_bytes > max_bytes`, eviction stops cleanly after
     removing all evictable entries).

##### Security Invariants
- Enumerates via `openat(dirFD, ".", O_RDONLY|O_DIRECTORY|O_CLOEXEC, 0)` and `fstatat(dirFD, name, AT_SYMLINK_NOFOLLOW)`,
  and removes entries solely via `unlinkat(dirFD, name, 0)`.
- **Never** follows symlinks or deletes symlinks, subdirectories, FIFOs, sockets, devices, foreign-owned
  files, files with unsafe permissions (`mode & 0o6022 != 0`), fresh staging files, or unrelated filenames.
- Entries disappearing concurrently (`ENOENT` on `fstatat` or `unlinkat`) are skipped cleanly and
  omitted from `removed`, `removed_count`, and `reclaimed_bytes`.

##### JSON Schema (`event: "cache_gc"`)

| Field | Type | Meaning |
| :--- | :--- | :--- |
| `event` | `string` | Always `"cache_gc"`. |
| `timestamp_unix_nano` | `int64` | Report creation timestamp (UTC Unix nanoseconds). |
| `cache_dir` | `string` | Resolved directory path. |
| `exists` | `bool` | `false` when no cache directory exists yet (`ENOENT`). |
| `dry_run` | `bool` | `true` when `--dry-run` was supplied. |
| `kept_digests` | `[]string` | Optional sorted unique lowercase 64-hex digests protected by `--keep-for` (or binary manifest). |
| `kept_count`, `kept_bytes` | `int`, `int64` | Count and total bytes of matching protected entries retained on disk. |
| `removed_count`, `reclaimed_bytes` | `int`, `int64` | Count and total bytes unlinked (or planned under `--dry-run`). |
| `remaining_count`, `remaining_bytes` | `int`, `int64` | Count and total bytes of safe managed entries remaining after GC. |
| `skipped_unsafe_count` | `int` | Non-regular, foreign-UID, or `0o6022`-mode entries left untouched. |
| `skipped_other_count` | `int` | Unrelated filenames and fresh (non-stale) staging files left untouched. |
| `removed` | `[]CacheGCEntry` | Always non-null array (`name`, `kind`, `size_bytes`, `mtime_unix_nano`, `reason`: `"superseded"` \| `"max_age"` \| `"max_bytes"` \| `"stale_staging"`). |

##### Exit Codes
- `0`: GC completed (or planned under `--dry-run`), including `exists: false` or zero removals.
- `1`: Invalid flags/arguments, missing/corrupt `--keep-for` binary, cache directory security or
  `ST_NOEXEC` failure, or non-`ENOENT` `unlinkat` failure (in `--json` mode, partial `CacheGCReport`
  reflecting completed removals is emitted to stdout before exiting `1`).

---

### `microfat eval`

Run a single-command ROI evaluation comparing supplied or auto-discovered Linux ELF microarchitecture variants across Format v2, Format v3, and Format v3 `--prune-redundant` containers inside a private temporary directory. Reports bundle size, block deduplication, pruned tier aliases, cold `memfd` / warm `cache` startup latency, and optional `--bench-cmd` workload throughput without executing variants above the host CPU tier.

```bash
# Auto-discover variants and report size + startup latency
microfat eval --variant-dir dist --startup-args --version

# Measure size and Format v3 pruning only (safe for cross-arch CI runners)
microfat eval --arch arm64 -v v8.0=dist/app_v80 -v v8.2=dist/app_v82 --skip-exec --json

# Include a custom workload throughput command ({bin} substituted without a shell)
microfat eval -v v1=dist/app_v1 -v v3=dist/app_v3 -v v4=dist/app_v4 \
  --bench-cmd "{bin} bench --iters 1000" --bench-runs 3
```

#### Flags
| Flag | Shorthand | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--variant` | `-v` | `stringArray` | `[]` | Variant mapping in `<level>=<path>` format (mutually exclusive with `--variant-dir`). |
| `--variant-dir` | *(none)* | `string` | `""` | Auto-discover Linux ELF variants via Go `debug/buildinfo` and AMD64 `NT_GNU_PROPERTY_TYPE_0`. |
| `--arch` | *(none)* | `string` | *(host arch)* | Target architecture (`amd64` or `arm64`). |
| `--baseline` | *(none)* | `string` | *(lowest tier)* | Baseline tier used for size ratios and workload speedup calculations (explicit empty value rejected). |
| `--stub` | *(none)* | `string` | `""` | Path to microfat launcher stub binary (auto-discovered when omitted and excluded from `--variant-dir`). |
| `--stub-profile` | *(none)* | `string` | `""` | Launcher stub profile: `minimal` (default) or `full`. |
| `--profile` | *(none)* | `string` | `""` | Compression profile preset: `latency`, `balanced`, `size`. |
| `--compression` | *(none)* | `string` | `""` | Compression algorithm: `lz4`, `zstd`, `none`. |
| `--compression-level` | *(none)* | `string` | `""` | Compression level override. |
| `--startup-args` | *(none)* | `stringArray` | `[]` | Repeatable argument passed to each binary during startup latency probes (one argument per flag). |
| `--startup-runs` | *(none)* | `int` | `5` | Number of startup latency samples per target/mode (`1`–`100`; explicit out-of-range values rejected). |
| `--bench-cmd` | *(none)* | `string` | `""` | Optional POSIX-tokenized command template containing `{bin}` (executed directly without a shell; explicit empty value rejected). |
| `--bench-runs` | *(none)* | `int` | `3` | Number of workload benchmark samples per target (`1`–`50`; explicit out-of-range values rejected). |
| `--timeout` | *(none)* | `duration` | `30s` | Per-invocation timeout for startup and workload runs (must be positive when explicitly set). |
| `--skip-exec` | *(none)* | `bool` | `false` | Measure container sizes and deduplication only without executing binaries. |
| `--json` | *(none)* | `bool` | `false` | Emit pure JSON report to stdout (progress logs route to stderr). |

---

### `microfat benchmark`

Run the built-in baseline benchmark harness or the paired Fortio server experiment suite (`run`, `verify`, `report`, `compare`, `qualify`, `calibrate`, `gate`).

```bash
# Run built-in baseline workload and emit JSON evidence
microfat benchmark --workload baseline --trials 5 --trial-time 1s --warmup 500ms --json
microfat benchmark -o results/baseline.json
```

#### Flags (top-level `microfat benchmark`)
| Flag | Shorthand | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--workload` | *(none)* | `string` | `"baseline"` | Benchmark workload to execute (`baseline`). |
| `--trials` | *(none)* | `int` | `5` | Number of benchmark trials to execute. |
| `--trial-time` | *(none)* | `duration` | `1s` | Target duration per trial (e.g. `1s`, `500ms`). |
| `--warmup` | *(none)* | `duration` | `500ms` | Warmup duration before trial measurements (e.g. `500ms`, `0s`). |
| `--output` | `-o` | `string` | `""` | Destination file path to save evidence envelope JSON. |
| `--json` | *(none)* | `bool` | `false` | Emit canonical JSON experiment payload to stdout. |

#### Paired server experiments

`microfat benchmark` retains the legacy baseline suite. Its `run` subcommand builds
identical native and packaged server payloads, drives them with pinned external Fortio,
and records a counterbalanced trial schedule and resource evidence.

```bash
task benchmark-tools
task benchmark-smoke
bin/microfat benchmark run --config benchmarks/config/smoke.json \
  --fortio .work/benchmark-tools/fortio --output-dir .work/server-evidence
bin/microfat benchmark verify <bundle>
bin/microfat benchmark report --input <bundle> --format markdown
bin/microfat benchmark compare --input <bundle> --baseline native-specialized --json
```

For paired packer/stub revision comparisons, add `--base-repository <base-checkout>`
to `run`; the native payload source remains fixed to the current checkout. `benchmark gate`
evaluates those retained base/head pairs offline. Startup enforcement requires an explicit
calibrated absolute floor; size enforcement uses the default 5% coarse threshold.

##### Subcommand Flags (`microfat benchmark <subcommand>`)
| Subcommand | Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `run` | `--config` | `string` | `""` | Versioned experiment suite JSON path. |
| `run` | `--output-dir` | `string` | `"results/benchmarks"` | Parent directory for immutable evidence bundles. |
| `run` | `--fortio` | `string` | `MICROFAT_BENCH_FORTIO` | Path to pinned Fortio binary. |
| `run` | `--repository` | `string` | `"."` | Harness source repository; default source for native and fat builds. |
| `run` | `--head-repository` | `string` | `""` | Head payload/packer/stub checkout (defaults to `--repository`). |
| `run` | `--base-repository` | `string` | `""` | Base checkout for counterbalanced packer/stub revision comparison. |
| `run` | `--go` | `string` | `"go"` | Go executable path. |
| `report`, `compare` | `--input` | `string` | `""` | Evidence bundle directory. |
| `report`, `compare` | `--format` | `string` | `"terminal"` | Output format (`terminal`, `markdown`, or `json`). |
| `report`, `compare` | `--json` | `bool` | `false` | Emit JSON only on stdout. |
| `report`, `compare` | `--baseline` | `string` | `""` | Baseline configuration ID for comparison. |
| `qualify` | `--input` | `string` | `""` | Verified paired evidence bundle. |
| `qualify` | `--policy` | `string` | `"hosted-release"` | Publication policy (`hosted-release`). |
| `calibrate` | `--input` | `string` | `""` | JSON list of independently verified no-change bundle directories. |
| `gate` | `--input` | `string` | `""` | Verified paired base/head evidence bundle. |
| `gate` | `--calibration` | `string` | `""` | Trusted base revision calibration policy JSON. |
| `gate` | `--startup-calibrated` | `bool` | `false` | Enable a previously calibrated startup threshold. |
| `gate` | `--startup-floor-ns` | `float64` | `0` | Absolute startup regression floor from no-change calibration. |

See [server benchmark usage](benchmarks/README.md) for configuration fields, controls,
CI tiers, and evidence replay, and [measurement methodology](benchmarks/methodology.md)
for uncertainty, histogram, cache, tuning, and memory qualifications.

#### Hosted benchmark evidence and calibration

- `microfat benchmark qualify --policy hosted-release --input <bundle>`: JSON publication verdict; nonzero for
  incomplete, uncontrolled or invalid hosted evidence. This never grants dedicated-hardware qualification.
- `microfat benchmark calibrate --input <bundle-list.json>`: verify listed no-change bundles and generate a
  candidate runner-class policy from independent training/holdout jobs.
- `microfat benchmark gate --input <bundle> --calibration <trusted-policy.json>`: retain coarse size gating and
  enable startup gating only for a matching validated runner class. Unmatched startup results remain report-only.

---

### `microfat update`

Check official release metadata or explicitly update an installer-owned Linux amd64/arm64 installation.

```bash
microfat update --check --json
microfat update
microfat update --version 0.6.0
microfat update --version 0.2.5 --allow-downgrade
```

#### Flags
| Flag | Shorthand | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--check` | *(none)* | `bool` | `false` | Read published stable release metadata; no artifact authentication or installation changes. |
| `--json` | *(none)* | `bool` | `false` | Emit one schema-versioned result for successful operations and operational failures; usage errors leave stdout empty. Diagnostics go to stderr. |
| `--version` | *(none)* | `string` | `""` | Select an exact published stable release (default: latest stable), optionally prefixed with `v`. |
| `--allow-downgrade` | *(none)* | `bool` | `false` | Permit an explicitly selected older release; requires `--version`. |
| `--system` | *(none)* | `bool` | `false` | Explicit root-owned update while already running as root. |
| `--staging-dir` | *(none)* | `string` | `""` | Existing safe parent for private acquisition storage and verifier execution. |
| `--cosign` | *(none)* | `string` | `""` | Paired independent verifier override binary path. |
| `--cosign-sha256` | *(none)* | `string` | `""` | Independent SHA-256 pin for the verifier override. |

`--check` cannot be combined with mutation-only options. No positional arguments are accepted.
Stable releases before v0.2.3, prereleases, drafts, and unknown development versions are unsupported.
The top-level `microfat --version` still prints build identity.

Exit codes: 0 for successful checks, no-ops and updates; 1 for operational failure; 2 for invalid
updater arguments. Both `current` and `update_available` checks return 0. Exit 2 leaves stdout empty even
with `--json`; scripts must check the exit status before decoding stdout. Successful operations and
operational failures emit a JSON result when output can be written. JSON schema 1 reports:

| Field | Meaning |
| :--- | :--- |
| `status` | `current`, `update_available`, `installed_newer`, `selected_older`, `updated`, `downgraded`, or `error`. |
| `running_version`, `current_version`, `target_version` | Canonical stable versions without `v`, or null when unknown. |
| `update_available` | Target is newer than the observed installation; false after successful activation. |
| `management` | `microfat-installer`, `homebrew`, `unmanaged`, or null when not established. |
| `can_self_update` | The process owns the active managed generation; false after activation makes this process stale. Root still needs `--system`. |
| `verification` | `not_performed`, `metadata_only`, or `artifact_verified`. |
| `activated` | Whether this operation activated a generation, including before a later failure. |
| `error`, `guidance` | Optional diagnostic and next-step text. |

Manual/Homebrew installations may check but cannot self-update. Failed activation completion may
leave the new version active: inspect `activated` and the reported current version before recovery.
See [installation and recovery](installation.md#explicit-release-checks-and-updates).

---

## 3. Runtime Launcher Stub Meta-Commands

Every fat binary packaged with the `full` launcher stub (`--stub-profile=full`) supports built-in meta-commands:

```bash
# 1. Print runtime diagnostic information
./myapp --microfat:info
./myapp --microfat:info=json
./myapp --microfat:info --json

# 2. Verify embedded container and payload integrity strictly read-only
./myapp --microfat:verify
./myapp --microfat:verify=all
./myapp --microfat:verify --all
./myapp --microfat:verify --json
./myapp --microfat:verify=all,json

# 3. Prewarm variant into node cache and exit 0 (optionally pruning stale entries)
./myapp --microfat:prewarm
./myapp --microfat:prewarm=all
./myapp --microfat:prewarm=verify
./myapp --microfat:prewarm --prune
./myapp --microfat:prewarm=all,prune

# 4. In-place trim unneeded variants on disk
./myapp --microfat:trim
./myapp --microfat:specialize
# With metadata policy options (strict default, strip, or break-hardlinks):
./myapp --microfat:trim --microfat:metadata-policy=strip --microfat:break-hardlinks

# 5. Extract single-variant fat binary to a target file
./myapp --microfat:trim-to /usr/local/bin/myapp
./myapp --microfat:specialize-to /usr/local/bin/myapp

# 6. In-place permanently specialize to raw uncompressed native ELF
./myapp --microfat:optimize
./myapp --microfat:optimize --microfat:metadata-policy=strip

# 7. Extract raw uncompressed native ELF to a target file
./myapp --microfat:optimize-to /usr/local/bin/myapp

# 8. Print launcher stub help message
./myapp --microfat:help
```

`--microfat:verify` performs strictly read-only, non-executing self-verification of the container: it
runs the privilege gate, validates the 56-byte EOF trailer, verifies the metadata index SHA-256,
verifies any embedded shared dictionary SHA-256 (even when targeted variants use `none` or `lz4`),
and decompresses and SHA-256-verifies either the host-selected variant (default, `scope: "selected"`)
or every embedded variant (`--all` / `=all`, `scope: "all"`) in memory without calling `execve`,
`memfd_create`, or creating/modifying/inspecting cache directories or files on disk. Format v2
`none` and Format v3 verification stream within single-block/buffer cgroup memory budgets; on
Format v3 containers, `--all` / `=all` additionally verifies every unreferenced block in the block
pool and reports container-wide failures under top-level `error` (while preserving per-variant
`variants` results). All `--microfat:verify` forms accept `--json` / `-json` / `=json` (including
combined `--microfat:verify=json`, `--microfat:verify=all,json`, and `--microfat:verify --all --json`),
keep stdout human-readable when `MICROFAT_LOG=json` is set without `--json` (while formatting
stderr `dispatch_error` telemetry as JSON), and ignore lifecycle transformation flags
(`--microfat:break-hardlinks`, `--microfat:metadata-policy*`) while rejecting unknown flags,
invalid `=` directives, `--`, or stray positional arguments fail-closed.

When `--json` or `=json` is supplied and the trailer/index parses cleanly, stdout receives
pretty-printed JSON:

| Field | Meaning |
| :--- | :--- |
| `app_name` | Application name from the embedded metadata index. |
| `valid` | `true` only when the optional dictionary, all targeted `variants`, and (for Format v3 `--all`) all unreferenced blocks pass verification. |
| `container_format` | Container wire format (`"v2"` or `"v3"`). |
| `stub_engine` | Launcher stub provenance (`"rust-full"`). |
| `scope` | Verification scope (`"selected"` or `"all"`). |
| `total_block_count`, `unique_block_count`, `deduplicated_block_count`, `elffilter_version` | Format v3 container diagnostics (omitted when `0` or empty, e.g., on Format v2). |
| `error` | Optional container-wide verification failure message (such as shared dictionary corruption or Format v3 unreferenced-block failure under `--all`); omitted when empty. |
| `variants` | Array of verified variant records (`level`, `compressed_size`, `uncompressed_size`, `sha256`, `compression`, `valid`, and optional `error` when `valid` is `false`). |

Exit codes for `--microfat:verify`:
- `0`: Privilege check, trailer, index, optional dictionary, every targeted variant, and (for Format v3 `--all`) all unreferenced blocks passed verification.
- `1`: Any failure (privilege refusal, invalid flags/arguments, host selection failure without `--all`, malformed trailer or index, dictionary SHA-256 mismatch, cgroup/window budget error, decompression/checksum failure, or unreferenced Format v3 block failure). When `--json` emits a dictionary, variant, or unreferenced-block failure object to stdout, the stub reports the error on stderr and still exits `1`.

`info` reports the requested execution policy before application dispatch. Its JSON `exec_mode`
is `auto`, `cache`, or `memfd`; `auto` lists separate prospective cache and memfd plans under
`runtime.candidates`. Each `variants` element includes optional `fsverity_sha256` when packaged
with Format v3 `--fs-verity` (`V3VariantFlagHasFsVerity`), omitted otherwise. Inspection does not
choose an execution path, run the application, or populate the cache. The memfd plan accounts for
page-rounded retained executable storage.

`--microfat:prewarm` accepts `--prune` / `-prune` or the comma-separated `prune` directive (such as
`./myapp --microfat:prewarm=all,prune`). `--prune` is mutually exclusive with `--verify` / `verify`
(failing closed with exit `1`) and runs on the same pinned `dirFD` strictly after materialization
succeeds for all selected targets, retaining all embedded variant digests in the binary manifest
and pruning superseded digest entries (`reason: "superseded"`) and stale `.exec-*.tmp` staging
files (`age >= 5m`, `reason: "stale_staging"`). Text mode appends
`[microfat] Pruned <N> stale cache entries (<B> bytes reclaimed)`; `--json` attaches `"prune"`
(`cache_gc` schema matching `PrewarmTelemetry.Prune`) to the `"event": "prewarm"` JSON object.
If pruning fails after materialization succeeds, completed prewarm results are emitted to stdout
before exiting `1`.

Help, `info`, and `--microfat:verify=all` / `--microfat:verify --all` remain available when CPU
compatibility or selection policy excludes every payload. JSON `info` then leaves `selected_variant`
empty, reports `selection_error`, and omits prospective runtime candidates; default
`--microfat:verify` (without `--all`) fails closed with an actionable `--all` hint on selection
failure. Explicit `prewarm=all` or `prewarm=LEVEL` can stage payloads without a host-selected
variant; plain prewarm and host-selected transformations still require compatible selection.

Each candidate separates computed tuning from `effective_environment`, which describes the
`GOMEMLIMIT`, `GOMAXPROCS`, and `GOGC` values that would reach the application. Inherited values,
including explicitly empty values, take priority. Disabled tuning and dry-run retain the computed
plan without injecting it. Cgroup observation statuses distinguish finite values from unknown
observations; a zero numeric observation does not establish that resources are unlimited.
The legacy `cgroup` tuning fields describe a computed plan only for an explicit cache or memfd policy;
use each candidate's `effective_environment` to inspect its inherited or injected values.

> [!NOTE]
> **Minimal Stub Profile (Default)**:
> Fat binaries packaged without `--stub-profile` default to the static-musl Rust `microfat-stub-minimal` launcher (`task build` produces both `bin/microfat-stub-minimal` and `bin/microfat-stub`). The minimal stub retains container resource auto-tuning, environment controls, zero-allocation binary table decoding, and cache-first auto/sealed memfd dispatch, while rejecting interactive meta-commands (`--microfat:*`) with a hint pointing to `microfat inspect` / `--stub-profile=full`. Use `--stub-profile=full` when in-binary `--microfat:*` commands are needed.

---

## 4. Environment Variables Reference

### Input Configuration & Policy Controls

| Variable | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `MICROFAT_AUTOTUNE` | `bool` (`1`/`0`, `true`/`false`) | `1` | Enable automatic Linux cgroup v1/v2 limit probing and `GOMEMLIMIT`/`GOMAXPROCS` injection. |
| `MICROFAT_CPU_POLICY` | `string` (`native`/`static`) | `native` | Preserve Go 1.25+ native CPU policy by default (`native`), or opt into fixed floor-rounded quota tuning (`static`). Native leaves `GOMAXPROCS` untouched while memory and GC tuning remain enabled. A valid value overrides `runtimeinit.WithCPUPolicy`; invalid input falls back to that option/default. See [CPU policy caveats](runtime-tuning.md#b-gomaxprocs-cpu-quota). |
| `MICROFAT_V3_WORKERS` | `int` (`>= 1`) | *(auto)* | Optional override for Format v3 parallel block decode worker count (`1..=4`), overriding the automatic `min(ceil(quota / period), online_cpu_count())` CPU cap while remaining strictly bounded by `admit_v3_decode_workers` cgroup memory headroom and unique block count. Zero or invalid values fall back to automatic sizing. |
| `MICROFAT_DRY_RUN` | `bool` (`1`/`0`, `true`/`false`) | `0` | Simulate cgroup auto-tuning without modifying active Go runtime state (`debug.SetMemoryLimit`, `runtime.GOMAXPROCS`, `debug.SetGCPercent`). |
| `MICROFAT_MEM_RATIO` | `float` | `0.90` | Fraction of container cgroup memory ceiling assigned to `GOMEMLIMIT` (e.g. `0.85` or `0.80`). |
| `MICROFAT_GC_PROFILE` | `string` | `default` | GC profile: `latency_critical` (75), `memory_constrained` (40), `batch_etl` (off only with a finite effective memory ceiling), `adaptive`. |
| `MICROFAT_LIVE_HEAP_ESTIMATE` | `string` | *(unset)* | Steady-state live heap size string for `adaptive` profile (e.g. `150MB`, `150MiB`, `157286400`). |
| `MICROFAT_FORCE_LEVEL` | `string` | *(unset)* | Strictly pin execution to a specific variant level (`v1`, `v2`, `v3`, `v4`, `v8.0`..`v9.5`). Fails fast if unsupported. |
| `MICROFAT_MAX_LEVEL` | `string` | *(unset)* | Cap selection ceiling to a maximum level (e.g. `v3` or `v8.2`). |
| `MICROFAT_DISABLE_VARIANTS` | `string` | *(unset)* | Comma-separated list of variant levels to exclude from selection (e.g. `v4,v9.2`). |
| `MICROFAT_POLICY` | `string` | *(unset)* | Preset dispatch policy name (`safe_avx512`, `no_downclock`). |
| `MICROFAT_AVX512_DOWNCLOCK_PROTECTION` | `bool` | `0` | Enable Intel Skylake-X/Cascade Lake Xeon downclocking mitigation. |
| `MICROFAT_EXEC_MODE` | `string` | *(unset: auto)* | Caller execution policy: `auto` checks an existing verified cache entry, then sealed memfd on a miss (cold memfd denial can materialize cache). Explicit `memfd` bypasses cache and fails closed; `cache` materializes verified disk entries. Preserved untouched across `execve` for child processes. |
| `MICROFAT_EXPORT_META` | `bool` (`1`/`0`, `true`/`false`, `yes`/`no`, `off`) | `1` | Export the 19 `MICROFAT_*` launcher telemetry variables into the child process environment. Setting `0`, `false`, `no`, or `off` (ASCII-trimmed, case-insensitive) suppresses telemetry export while still scrubbing inherited telemetry on entry and retaining `MICROFAT_EXEC_MODE`, `MICROFAT_EXPORT_META`, and cgroup auto-tuning (unless `MICROFAT_AUTOTUNE=0` or `MICROFAT_DRY_RUN=1`). |
| `MICROFAT_CACHE_DIR` | `string` | *(unset)* | Custom node cache directory path (defaults to `$XDG_CACHE_HOME/microfat`). |
| `MICROFAT_VERIFY_CACHE` | *(ignored)* | *(ignored)* | Cache size, owner, permissions and SHA-256 checks are mandatory on every hit; this variable cannot disable them. |
| `MICROFAT_LOG` | `string` | *(unset: off)* | Logging mode: unset/off (zero stderr bytes), `text`, or `json` (structured JSON telemetry on stderr). |
| `MICROFAT_DEBUG` | `bool` | `0` | Enable detailed microsecond startup and dispatch logging on stderr. |
| `MICROFAT_PPROF_PORT` | `string` | *(unset)* | Port or address for background `microfat` CLI `pprof` HTTP server (overridden by `--pprof-port`). |
| `MICROFAT_PPROF_BLOCK_RATE` | `int` | `0` | Block profile sampling rate for `microfat` CLI (overridden by `--pprof-block-rate`). |
| `MICROFAT_PPROF_MUTEX_FRACTION` | `int` | `0` | Mutex contention sampling fraction for `microfat` CLI (overridden by `--pprof-mutex-fraction`). |
| `MICROFAT_BENCH_FORTIO` | `string` | *(unset)* | Default path to pinned Fortio binary for `microfat benchmark run` (overridden by `--fortio`). |
| `GOMEMLIMIT` | `string` | *(unset)* | If already set in the environment, Microfat **never** overrides it. |
| `GOMAXPROCS` | `string` | *(unset)* | If already set in the environment, Microfat **never** overrides it. |
| `GOGC` | `string` | *(unset)* | If already set in the environment, Microfat **never** overrides it. |

In auto mode, cache lookup is read-only: absent or corrupt safe regular entries remain untouched
before sealed memfd execution. Unsafe entries fail closed. A valid hit executes the verified
descriptor without source payload/dictionary decompression. If that descriptor cannot execute,
auto tries sealed memfd once and reports both failures if it fails, without another cache attempt.
Extraction corruption is terminal. See the [complete dispatch and trust contract](architecture.md#7-cache-first-auto-dispatch--descriptor-bound-execution).

---

### Exported Downstream Runtime Telemetry Variables

Whenever the launcher stub executes a payload variant, it exports runtime metadata variables to child processes in `os.Environ()` (`MICROFAT_EXEC_MODE` and `MICROFAT_EXPORT_META` stay preserved untouched as caller input policy). Setting `MICROFAT_EXPORT_META=0` (or `false`, `no`, `off`) suppresses exporting all 19 telemetry variables below while retaining cgroup auto-tuning (`GOMEMLIMIT` / `GOMAXPROCS` / `GOGC`, unless `MICROFAT_AUTOTUNE=0` or `MICROFAT_DRY_RUN=1`) and scrubbing inherited telemetry on entry. Go applications spawning unrelated subprocesses can also strip exported telemetry (and optionally launcher-injected Go runtime variables) using [`runtimeinfo.CleanChildEnv`](runtimeinfo.md#cleaning-child-environments-cleanchildenv):

| Environment Variable | Type | Example Value | Description |
| :--- | :--- | :--- | :--- |
| `MICROFAT_ORIGINAL_EXE` | `string` | `/usr/local/bin/myapp` | Original fat executable path prior to `memfd`/cache dispatch (when non-empty). Informational asset-resolution hint only; do not use as a cryptographic identity or access-control token. |
| `MICROFAT_SELECTED_VARIANT` | `string` | `v3` | Microarchitecture level selected for execution. |
| `MICROFAT_HOST_ARCH` | `string` | `amd64` | Detected host CPU architecture. |
| `MICROFAT_HOST_LEVEL` | `string` | `v4` | Highest detected microarchitecture capability of host CPU. |
| `MICROFAT_DISPATCH_MODE` | `string` | `memfd` | Output-only realized runtime dispatch mechanism (`memfd` or `cache`). Stripped from parent environments on entry and never read as an input override. |
| `MICROFAT_POLICY_APPLIED` | `string` | `safe_avx512` | Policy applied during variant selection. |
| `MICROFAT_OVERRIDE_REASON` | `string` | `Intel Skylake-X downclock protection` | Explanatory reason for policy override. |
| `MICROFAT_SELECTED_SHA256` | `string` | `fda5c10d86f6...` | SHA-256 hash of the uncompressed payload. |
| `MICROFAT_SELECTED_SIZE` | `int64` | `7389447` | Uncompressed byte length of selected payload. |
| `MICROFAT_CGROUP_VERSION` | `int` | `2` | Detected cgroup version (`1` or `2`). |
| `MICROFAT_CGROUP_LIMIT_BYTES` | `int64` | `2147483648` | Raw container memory limit in bytes. |
| `MICROFAT_CGROUP_HIGH_BYTES` | `int64` | `1932735283` | Container `memory.high` watermark in bytes (exported when set). |
| `MICROFAT_CGROUP_EFFECTIVE_LIMIT_BYTES` | `int64` | `1932735283` | Effective finite container memory bound in bytes used for autotuning (exported when finite). |
| `MICROFAT_CGROUP_CPUS` | `float64` | `4.00` | Raw container CPU CFS quota. |
| `MICROFAT_CGROUP_GOMEMLIMIT` | `string` | `1932735283B` | Auto-computed `GOMEMLIMIT` ceiling. |
| `MICROFAT_CGROUP_GOMAXPROCS` | `string` | `4` | Auto-computed `GOMAXPROCS` thread count. |
| `MICROFAT_CGROUP_GOGC` | `string` | `75` | Auto-computed `GOGC` pacing target. |
| `MICROFAT_CGROUP_GOGC_SKIPPED_REASON` | `string` | `live_heap_missing` | Reason automatic `GOGC` tuning was skipped when `GOGC` is unset in the parent environment. |
| `MICROFAT_CGROUP_GC_PROFILE` | `string` | `latency_critical` | Active GC workload profile name. |

### Build Driver Environment Variables (`toolchain: exec`)

When `microfat pack --manifest` or `microfat pgo-pack` invokes a `toolchain: exec` driver (`internal/builder/exec.go`), it exports the following build-step variables to the child command alongside expanded placeholders:

| Environment Variable | Type | Example Value | Description |
| :--- | :--- | :--- | :--- |
| `MICROFAT_BUILD_OUTPUT` | `string` | `/tmp/.../app_v3` | Destination file path where the driver must write the built ELF binary. |
| `MICROFAT_BUILD_LEVEL` | `string` | `v3` | Target microarchitecture level for the current variant build. |
| `MICROFAT_BUILD_ARCH` | `string` | `amd64` | Target architecture (`amd64` or `arm64`). |
| `MICROFAT_BUILD_OS` | `string` | `linux` | Target operating system (`linux`). |
| `MICROFAT_BUILD_PGO` | `string` | `/abs/profiles/v3.pgo` | Resolved PGO profile path, or empty string when unset/`off`. |

---

[**← Architecture Specification**](architecture.md) | [**Main Index**](../README.md#documentation-guide) | [**Container Runtime Tuning →**](runtime-tuning.md)
