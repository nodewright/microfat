# ADR-0017: First-Class Rust and Generic `exec` ELF Packaging

- **Status**: Accepted
- **Date**: 2026-12-25
- **Deciders**: Project Maintainer (@nodewright)
- **Related Issues**: [#811](https://github.com/nodewright/microfat/issues/811)
- **Related Specs**: [SPEC-0005](../specs/SPEC-0005-packaging-codecs-and-dictionaries.md), [SPEC-0002](../specs/SPEC-0002-cpu-microarchitecture-and-policy.md), [SPEC-0009](../specs/SPEC-0009-cli-telemetry-and-diagnostics.md), [ADR-0003](ADR-0003-dual-tier-cpu-probing-and-arm64-dag-selection.md), [ADR-0006](ADR-0006-compression-engine-codec-policy-and-shared-dictionaries.md), [ADR-0013](ADR-0013-native-rust-launcher-stubs-and-go-stub-retirement.md)
- **Supersedes**: None
- **Superseded By**: None

## Context

`microfat`'s Format v2 and Format v3 containers, reversible ELF ISA pre-filters (`elffilter`), bounded ELF ABI consistency auditor ([`internal/pack/abi.go`](../../internal/pack/abi.go)), and `#![no_std]` static-musl Rust launcher stubs ([ADR-0013](ADR-0013-native-rust-launcher-stubs-and-go-stub-retirement.md)) already accept and dispatch non-Go Linux ELF payloads via `microfat pack` ([SPEC-0005](../specs/SPEC-0005-packaging-codecs-and-dictionaries.md) `REQ-0005-01`). However, four gaps prevented Rust and other AOT/systems toolchains from receiving first-class packaging safety and ergonomics equivalent to Go:

1. **No Pack-Time Microarchitecture Tier Verification for Non-Go ELFs**: Go binaries embed `GOAMD64` and `GOARM64` in `debug/buildinfo`, allowing `pack` to reject tier mismatches fail-closed. Non-Go ELFs lack Go `buildinfo`, so packing an `x86-64-v3` Rust or C/C++ binary into a `v1` slot silently succeeded and failed only at runtime with `SIGILL` on baseline CPUs.
2. **Unsafe ARM64 Target-CPU Mapping**: Named `-C target-cpu=<cpu>` presets in `rustc` (such as `neoverse-n1` or `apple-m1`) implicitly enable optional extensions (`aes`, `sha2`, `sha3`, `sm4`, `pmull`, `crypto`, `rand`, `mte`, `paca`) or higher ISA tiers outside `microfat`'s runtime-probed ARM64 DAG (`v8.0`–`v9.5`).
3. **Silent `$ORIGIN` RPATH/RUNPATH Breakage Under `memfd` & Cache Dispatch**: Dynamically linked Rust (`*-unknown-linux-gnu`) and C/C++ ELFs frequently embed `$ORIGIN` or `${ORIGIN}` in `DT_RPATH`/`DT_RUNPATH`. At runtime, `microfat` executes payloads from `/proc/self/fd/<fd>` (`memfd_create`) or `$XDG_CACHE_HOME/microfat/<sha256>`, where `$ORIGIN` resolves relative to the kernel fd or cache directory rather than the outer fat binary's directory.
4. **No Declarative Build/PGO Manifest Drivers Outside Go**: `microfat pack --manifest` and `microfat pgo-pack` assumed Go (`go build -pgo=...`), requiring external wrapper scripts for Rust Cargo workspaces (including per-tier `RUSTFLAGS`, `--locked`, LLVM PGO `-C profile-use=...`, and cross-target `rust-lld`) and non-Go toolchains (Zig, C/C++, .NET NativeAOT).

## Decision

`microfat` elevates Rust and generic non-Go Linux ELFs to first-class packaging status through four cohesive mechanisms while keeping Go (`toolchain: "go"`) as the default manifest driver:

1. **Fail-Closed `NT_GNU_PROPERTY_TYPE_0` Tier Validation (`amd64`) & `--allow-tier-mismatch`**:
   - For non-Go `amd64` variant ELFs and non-Go `amd64` launcher stubs, [`internal/pack/tier_validation.go`](../../internal/pack/tier_validation.go) performs bounded `PT_NOTE` parsing (`<= 1 MiB` per `PT_NOTE` segment, `<= 2 MiB` aggregate per variant, `<= 4 KiB` for stub `MICROFAT` provenance notes, supporting both `p_align == 8` and `p_align == 4` ELF note layouts) to inspect `NT_GNU_PROPERTY_TYPE_0` (`owner == "GNU"`, `n_type == 5`) property `GNU_PROPERTY_X86_ISA_1_NEEDED` (`0xc0008002`).
   - Present bitmasks (`0x01` baseline/`v1`, `0x02` `v2`, `0x04` `v3`, `0x08` `v4`, OR-combined across records) determine the minimum required tier `reqTier` (`v1`–`v4`); unknown bits outside `0x0f` or `!microarch.TierSatisfies(ArchAMD64, reqTier, expectedTier)` fail closed with `ErrInvalidELF` unless `--allow-tier-mismatch` (`pack.Options.AllowTierMismatch`) is set, which emits an `[OVERRIDDEN]` warning instead (without bypassing structural ELF or `PT_NOTE` bounds validation).
   - When `NT_GNU_PROPERTY_TYPE_0` / `GNU_PROPERTY_X86_ISA_1_NEEDED` is absent (for example, `rust-lld` outputs without property notes), `pack` accepts the binary for compatibility and emits a single non-fatal diagnostic warning per variant on `amd64`. `arm64` non-Go variants never trigger x86 property-note warnings.
2. **Canonical `RUSTFLAGS` Mapping & Validator ([`internal/microarch/rustflags.go`](../../internal/microarch/rustflags.go))**:
   - `CanonicalRustflagsForTier` maps `amd64` `v1`–`v4` to `-C target-cpu=x86-64` and `x86-64-v{2,3,4}`, and derives `arm64` `v8.0`–`v9.5` strictly from `arm64LevelRequirements` as deterministic `-C target-feature=+...` flags (for example, `v8.0` -> `+neon`, `v8.1` -> `+neon,+lse,+crc`, `v8.2` -> `+neon,+lse,+crc,+fp16`, `v9.0` -> `...+dit,+sve`).
   - `ValidateRustflagsForTier` inspects user-supplied `cargo.rustflags` and `variants[].rustflags` (supporting both `-C key=val` and `-Ckey=val`, rejecting `\x00`, `\x1f`, and `@file` response files), forbids named ARM64 `-C target-cpu` presets other than `generic`, forbids `-C target-cpu=native`, rejects ARM64 ISA meta-features (`+v8.1a`..`+v9.5a`, `+v9a`) that implicitly enable non-DAG or out-of-tier extensions, rejects optional non-DAG crypto/security extensions (`aes`, `sha2`, `sha3`, `sm4`, `pmull`, `crypto`, `rand`, `mte`, `paca`, `pacg`, `bti`, etc.), rejects out-of-tier positive ISA features, and allows `-crt-static` / `+crt-static` and negated `-feat` tokens.
3. **Bounded `$ORIGIN` `DT_RPATH` / `DT_RUNPATH` ABI Warnings ([`internal/pack/abi.go`](../../internal/pack/abi.go), [`internal/pack/abi_render.go`](../../internal/pack/abi_render.go))**:
   - Extend bounded dynamic section inspection to extract `DT_RPATH` (`15`) and `DT_RUNPATH` (`29`) within existing dynamic-entry and string-byte budgets (`MaxDynamicEntries`, `MaxABIStringBytesPerInput`, `MaxMetadataBytesPerInput`).
   - Match colon-delimited `$ORIGIN` tokens (`${ORIGIN}` substring or `$ORIGIN` followed by `/` or end-of-string, preventing false positives such as `$ORIGINAL`) and emit non-fatal warnings in `VariantABIReport.Warnings`, `ArtifactABIReport.Warnings`, `WarnFunc`, and rendered ABI reports explaining that `$ORIGIN` resolves relative to `/proc/self/fd` or the cache directory rather than the outer fat executable.
4. **Opt-In `toolchain: cargo` and `toolchain: exec` Manifest Drivers ([`internal/builder/manifest.go`](../../internal/builder/manifest.go))**:
   - Extend `Manifest` with `toolchain` (`""` / `"go"` default, `"cargo"`, `"exec"`), `cargo` (`manifest_path`, `binary`, `target`, `profile`, `locked`, `features`, `no_default_features`, `rustflags`), `exec` (`command`, `work_dir`), and per-variant `rustflags`, plus CLI `--cargo-binary` and `--allow-tier-mismatch`.
   - `toolchain: cargo` isolates per-variant `--target-dir`, defaults to `--locked` (`locked: true`), enforces Linux `x86_64`/`aarch64` `-musl` (default) or `-gnu` triples, passes separate `stdout`/`stderr` buffers for `--message-format=json`, strips conflicting ambient `RUSTFLAGS`/`CARGO_*_RUSTFLAGS` while injecting `CARGO_ENCODED_RUSTFLAGS` (tier flags, cross-musl `rust-lld`, optional LLVM PGO `-C profile-use=<abs>`, deterministic `--remap-path-prefix`, and validated manifest flags), preserves ambient `SOURCE_DATE_EPOCH`, and runs post-compile bounded ELF + tier validation (`!SkipELFValidation`).
   - `toolchain: exec` expands single-pass placeholders (`{output}`, `{level}`, `{arch}`, `{os}`, `{pgo}`, `{package}`, `{manifest_dir}`) and exports `MICROFAT_BUILD_*` without invoking a shell, verifies the produced `{output}` via `os.Lstat` (non-symlink non-empty regular file), and runs the same post-compile bounded ELF + tier validation.

### Alternatives Rejected

- **Executing Variant Binaries Under Emulation or Host Traps to Detect `SIGILL`**: Rejected because packaging must remain strictly non-executing for untrusted/unverified inputs and cross-architecture builds (e.g., building `arm64` variants on `amd64` runners) cannot execute target payloads natively.
- **Mapping ARM64 Tiers to Named `rustc` `-C target-cpu=<core>` Presets**: Rejected because `rustc` core presets enable optional crypto/security features (such as `aes`, `sha2`, `sha3`, `pmull`, or `paca`) that are not guaranteed by `microfat`'s `AT_HWCAP` ARM64 tier DAG ([ADR-0003](ADR-0003-dual-tier-cpu-probing-and-arm64-dag-selection.md)).
- **Failing Closed on Absent `NT_GNU_PROPERTY_TYPE_0` or `$ORIGIN` `DT_RUNPATH`**: Rejected because `rust-lld` and third-party static ELFs commonly omit `.note.gnu.property`, and `$ORIGIN` binaries with fallback `ld.so.conf`/absolute rpaths or self-contained static binaries may still execute safely; both emit actionable diagnostics while verified mismatches fail closed.
- **Building Bespoke Drivers for Every Non-Go Compiler (Zig, Clang, Swift, NativeAOT)**: Rejected in favor of a single first-class `cargo` driver (sharing the Rust toolchain already pinned in `.config/tool-versions.env`) paired with a general, shell-free `toolchain: exec` hook that preserves bounded ELF and tier validation.

## Consequences & Tradeoffs

- **Deterministic Cross-Language Tier Safety**: `amd64` Rust and `exec`-built payloads gain fail-closed `NT_GNU_PROPERTY_TYPE_0` protection against `SIGILL` mis-slotting, while `arm64` Cargo builds stay strictly within the verified `AT_HWCAP` ISA DAG.
- **Zero Regression to Go Workflows**: `toolchain: "go"` remains the default, `assembleTargetEnv` and `default.pgo` auto-discovery for Go are unchanged, and `SkipELFValidation` / `AllowMixedABI` preserve existing test seams.
- **Compiler Flag & Toolchain Caveats**: On `rustc` `1.100.1`, ARM64 tiers `v8.7`–`v8.9` (`wfxt`, `mops`, `hbc`, `gcs`, `the`) and `v9.3`–`v9.5` (`sme`, `sme2`) emit compiler warnings as unstable/unknown target features unless suppressed, though builds exit `0` unless `-D warnings` is explicitly added. Additionally, `NT_GNU_PROPERTY_TYPE_0` metadata cannot catch hand-written inline assembly that emits higher-ISA instructions without updating `.note.gnu.property`.

## Rollback

Revert `ADR-0017`, the `SPEC-0005` `REQ-0005-07`..`REQ-0005-10` additions, the `cargo`/`exec` manifest drivers, `NT_GNU_PROPERTY_TYPE_0` / `$ORIGIN` checks, and `--cargo-binary`/`--allow-tier-mismatch` flags. Existing Format v2/v3 containers and Go packaging manifests remain wire-compatible and unaffected because container formats and runtime stub dispatch semantics are unchanged.
