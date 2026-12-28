# Runtime metadata for applications

Import `github.com/nodewright/microfat/runtimeinfo` and call `Read()` to collect
informational launcher metadata and current Go runtime settings. The package uses
only the Go standard library. Importing it and reading a snapshot do not tune the
runtime, change the environment, open cache files or discover cgroups.

```go
snapshot := runtimeinfo.Read()
if snapshot.Launcher.SelectedVariant.Status == runtimeinfo.StatusPresent {
    fmt.Println("launcher variant hint:", snapshot.Launcher.SelectedVariant.Value)
}
if snapshot.Observed.GOMAXPROCS.Status == runtimeinfo.StatusPresent {
    fmt.Println("observed GOMAXPROCS:", snapshot.Observed.GOMAXPROCS.Value)
}
```

The three groups have different sources:

| Group | Meaning |
| --- | --- |
| `Launcher` | Environment hints reported by a launcher, including its cgroup observations and calculated recommendations. These can be forged, inherited or stale. |
| `Configured` | Current environment text, which may have been set by a user, launcher or application. It does not identify who set it or prove that the runtime applied it. |
| `Observed` | Current settings read from this Go process through `runtime/metrics`, including programmatic tuning after startup. |

Both full and minimal launchers export the same metadata contract. Native programs
normally have missing launcher hints and available runtime observations.
`runtimeinit.AutoTune` applies settings and returns its own result; it does not
export launcher metadata. No field is a certificate that microfat launched this
process. In particular, a payload digest or original-executable hint is not an
authentication, authorization or producer-identity proof. `OriginalExecutable`
preserves the hint verbatim; use [`ResolveVerifiedExecutable`](#verified-outer-executable-resolution-resolveverifiedexecutable) when you need payload-to-container consistency across `memfd` and `cache` dispatch, or `runtimeinit.Executable` for the existing
asset-resolution fallback behavior.

## Availability and parsing

Each `Field[T]` has `Value`, `Raw`, `Status` and `Source`. Use `Value` only when
`Status == StatusPresent`. `Source` is the exact environment key or
`runtime/metrics:` followed by the metric name. Environment `Raw` preserves the
original text even when parsing fails; runtime observations have no raw text.

| Status | Meaning |
| --- | --- |
| `present` | Available; parsed successfully for typed numeric/enum/digest fields, or copied verbatim for opaque strings. |
| `missing` | The environment key is absent. No default or effective value is inferred. |
| `invalid` | A numeric value is malformed, outside the accepted range or overflows; or a digest is malformed. |
| `unsupported` | A known enum field contains a value outside this accessor's supported contract. Raw text remains available. |
| `unavailable` | A requested runtime metric is unavailable or has an unexpected metric kind. |

Opaque strings, including configuration and level/policy names, are not validated:
a present empty string remains present. Typed numeric fields reject empty text,
signs, whitespace, exponent notation and non-ASCII digits. Integer parsing uses
decimal signed 64-bit bounds. Quota parsing accepts nonnegative finite decimal
numbers with an optional fractional part. No field failure fails the snapshot.
Unknown future environment keys are ignored, and known keys are interpreted
independently without trying to repair contradictory hints or infer their age.
Repeated calls refresh values, but a call is not an atomic process snapshot.

## Launcher fields

All sources in this table have the prefix `MICROFAT_`.

| `Launcher` field | Source suffix | Interpretation |
| --- | --- | --- |
| `SelectedVariant` | `SELECTED_VARIANT` | Opaque selected architecture level, such as `v3` or `v8.0`; no compatibility inference. |
| `HostArch` | `HOST_ARCH` | Supported values `amd64`, `arm64`; unknown values are unsupported. |
| `HostLevel` | `HOST_LEVEL` | Opaque launcher-detected level. |
| `ExecMode` | `EXEC_MODE` | Caller execution policy hint (`auto`, `memfd`, or `cache`), preserved untouched across `execve`. Missing when unset; non-policy strings are unsupported. |
| `DispatchMode` | `DISPATCH_MODE` | Output-only realized dispatch mechanism (`memfd` or `cache`) emitted by the launcher. Values such as `auto` are unsupported as realized dispatch modes. |
| `SelectedSHA256` | `SELECTED_SHA256` | Exactly 64 hexadecimal characters, normalized to lowercase in `Value`. This reads a claim; it does not verify bytes. |
| `SelectedSizeBytes` | `SELECTED_SIZE` | Positive uncompressed payload bytes. |
| `OriginalExecutable` | `ORIGINAL_EXE` | Opaque informational asset-resolution path; no filesystem validation. |
| `PolicyApplied`, `OverrideReason` | `POLICY_APPLIED`, `OVERRIDE_REASON` | Opaque selection policy/reason text; an empty reason can be present. |

`Launcher.Cgroup` uses these sources, also prefixed `MICROFAT_`:

| Field | Source suffix | Interpretation |
| --- | --- | --- |
| `Version` | `CGROUP_VERSION` | Integer `1` or `2`; other nonnegative integers are unsupported. |
| `MemoryLimitBytes` | `CGROUP_LIMIT_BYTES` | Nonnegative hard-limit observation. `0` alone cannot distinguish absent/unlimited from finite zero in the launcher contract. |
| `MemoryHighBytes` | `CGROUP_HIGH_BYTES` | Nonnegative throttle boundary, only exported when finite. A present zero is finite zero. |
| `EffectiveMemoryLimitBytes` | `CGROUP_EFFECTIVE_LIMIT_BYTES` | Nonnegative effective hard/throttle ceiling, only exported when finite. A present zero is finite zero; absence is unknown to this reader. |
| `CPUQuota` | `CGROUP_CPUS` | CPU equivalents, rounded by the launcher to two decimal places. `0.00` does not prove unlimited quota: it can also reflect absent data or a tiny rounded quota. |
| `RecommendedGOMEMLIMIT` | `CGROUP_GOMEMLIMIT` | Opaque Go memory-limit configuration text, currently an integer with a `B` suffix. This field does not parse it into a byte count. |
| `RecommendedGOMAXPROCS` | `CGROUP_GOMAXPROCS` | Positive recommended execution-thread count. |
| `RecommendedGOGC` | `CGROUP_GOGC` | Nonnegative heap-growth percentage, or exact `off` represented as `-1`. |
| `GCProfile` | `CGROUP_GC_PROFILE` | Supported `default`, `latency_critical`, `memory_constrained`, `batch_etl`, `adaptive`. The launcher normally omits its default profile; absence stays unknown. |
| `GOGCSkippedReason` | `CGROUP_GOGC_SKIPPED_REASON` | Opaque explanation for an omitted GC recommendation. |

These observations date from launcher dispatch, not the current cgroup state.
Recommendations can be present with `MICROFAT_AUTOTUNE=0`, dry run or explicit
`GOMEMLIMIT`, `GOMAXPROCS` and `GOGC` overrides. They do not establish that tuning
was applied. Byte counts are not physical quotas, and a Go memory budget is not
an RSS cap. Missing profile metadata does not imply a default was applied.

## Configuration and current observations

`Configured.GOMEMLIMIT`, `.GOMAXPROCS` and `.GOGC` copy those exact environment
keys. The remaining fields copy `MICROFAT_CPU_POLICY`, `MICROFAT_GC_PROFILE`,
`MICROFAT_EXEC_MODE`, `MICROFAT_EXPORT_META`, `MICROFAT_AUTOTUNE`, `MICROFAT_DRY_RUN`,
`MICROFAT_MEM_RATIO` and `MICROFAT_LIVE_HEAP_ESTIMATE` into `CPUPolicy`,
`GCProfile`, `ExecMode`, `ExportMeta` (`export_meta`), `Autotune`, `DryRun`,
`MemoryRatio` and `LiveHeapEstimate`, respectively. All are opaque strings, with
no parsing, validation or default resolution. A supplied live-heap estimate is not
a measured heap. This reader does not recompute recommendations; doctor owns
diagnostic tuning previews.

| `Observed` field | Runtime metric | Units and sentinel |
| --- | --- | --- |
| `GOMEMLIMITBytes` | `/gc/gomemlimit:bytes` | Unsigned bytes; `math.MaxInt64` means no Go memory limit. This soft budget does not cap RSS. |
| `GOMAXPROCS` | `/sched/gomaxprocs:threads` | Unsigned count of threads that can execute Go code simultaneously; not a physical CPU count. |
| `GOGCPercent` | `/gc/gogc:percent` | Unsigned heap-growth percentage; `math.MaxUint64` means the percentage trigger is off. A finite memory limit can still trigger garbage collection. |

No time/duration, live cgroup limit, application identity, effective CPU policy,
applied GC profile or measured heap is synthesized from the exported hints.

## Verified outer executable resolution (`ResolveVerifiedExecutable`)

Call `runtimeinfo.ResolveVerifiedExecutable()` (Go standard library only) when an embedded Go application needs the verified physical path of its outer `microfat` container across `native`, `memfd`, and `cache` execution:

- **Native execution (`OriginNative`)**: When `/proc/self/exe` is neither a `memfd:` image nor inside a `microfat` cache directory, inherited `MICROFAT_*` environment variables (such as a `MICROFAT_ORIGINAL_EXE` inherited by a non-packed subprocess) are ignored and `ResolveVerifiedExecutable()` verifies and returns the process's physical native executable path.
- **Dispatched execution (`OriginMemfd`, `OriginCache`)**: Hashes `/proc/self/exe` (bounded to `1 GiB`), parses the bounded 56-byte EOF trailer and Format v2 or Format v3 binary index of `MICROFAT_ORIGINAL_EXE` using non-blocking regular-file I/O, and verifies matching architecture, selected variant, byte size, and SHA-256 digest before returning `VerifiedExecutable`.

> [!NOTE]
> **Security boundary**: Matching running payload size and SHA-256 against the outer fat binary's index establishes container-to-payload consistency for discovery. It does **not** authenticate a publisher, verify cryptographic signatures, or authorize privileged operations.

## Cleaning child environments (`CleanChildEnv`)

When a packed Go daemon or orchestrator spawns unrelated child processes (for example, `podman`, `buildah`, `kubectl`, or build helpers), inheriting launcher telemetry (`MICROFAT_ORIGINAL_EXE`, `MICROFAT_CGROUP_*`, etc.) or launcher-tuned `GOMEMLIMIT` / `GOMAXPROCS` / `GOGC` values can confuse subprocess asset resolution or constrain transient child jobs. Use the stdlib-only helpers in `runtimeinfo`:

- `CleanChildEnv(env []string) []string` strips the 19 authoritative launcher telemetry keys while leaving all other variables intact.
- `CleanChildEnvWithOptions(env []string, opts CleanChildEnvOptions) []string` additionally removes auto-tuned Go runtime variables when `opts.StripAutoTunedGoEnv` is `true`.

Both functions are pure (they never mutate the input slice or `os.Environ()`), always return a non-nil `[]string` (safe to assign directly to `exec.Cmd.Env`), and preserve relative order, malformed entries without `=`, and empty-key entries (`=val`). Key matching is case-sensitive.

### Stripped vs. preserved `MICROFAT_*` keys

`CleanChildEnv` and `CleanChildEnvWithOptions` maintain the exact 19-key launcher telemetry list shared with `readLauncher` / `readCgroup` and `is_microfat_internal_env` in the Rust stub:

- **Stripped (19 launcher telemetry keys)**: `MICROFAT_ORIGINAL_EXE`, `MICROFAT_SELECTED_VARIANT`, `MICROFAT_HOST_ARCH`, `MICROFAT_HOST_LEVEL`, `MICROFAT_DISPATCH_MODE`, `MICROFAT_SELECTED_SHA256`, `MICROFAT_SELECTED_SIZE`, `MICROFAT_POLICY_APPLIED`, `MICROFAT_OVERRIDE_REASON`, `MICROFAT_CGROUP_VERSION`, `MICROFAT_CGROUP_LIMIT_BYTES`, `MICROFAT_CGROUP_HIGH_BYTES`, `MICROFAT_CGROUP_EFFECTIVE_LIMIT_BYTES`, `MICROFAT_CGROUP_CPUS`, `MICROFAT_CGROUP_GOMEMLIMIT`, `MICROFAT_CGROUP_GOMAXPROCS`, `MICROFAT_CGROUP_GOGC`, `MICROFAT_CGROUP_GC_PROFILE`, and `MICROFAT_CGROUP_GOGC_SKIPPED_REASON`.
- **Preserved (operator, nested-execution, and user keys)**: `MICROFAT_EXEC_MODE`, `MICROFAT_EXPORT_META`, `MICROFAT_AUTOTUNE`, `MICROFAT_CPU_POLICY`, `MICROFAT_V3_WORKERS`, `MICROFAT_DRY_RUN`, `MICROFAT_MEM_RATIO`, `MICROFAT_GC_PROFILE`, `MICROFAT_LIVE_HEAP_ESTIMATE`, `MICROFAT_FORCE_LEVEL`, `MICROFAT_MAX_LEVEL`, `MICROFAT_DISABLE_VARIANTS`, `MICROFAT_POLICY`, `MICROFAT_AVX512_DOWNCLOCK_PROTECTION`, `MICROFAT_CACHE_DIR`, `MICROFAT_VERIFY_CACHE`, `MICROFAT_LOG`, `MICROFAT_DEBUG`, `MICROFAT_PPROF_*`, `MICROFAT_BENCH_FORTIO`, and any unknown or user-defined `MICROFAT_*` variables.

### `StripAutoTunedGoEnv` semantics

When `CleanChildEnvOptions{StripAutoTunedGoEnv: true}` is passed, `CleanChildEnvWithOptions` inspects `env` using first-occurrence lookup (matching `os.LookupEnv` / `Read()`) for the launcher-recommended pairs:

- `GOMEMLIMIT` <-> `MICROFAT_CGROUP_GOMEMLIMIT`
- `GOMAXPROCS` <-> `MICROFAT_CGROUP_GOMAXPROCS`
- `GOGC` <-> `MICROFAT_CGROUP_GOGC`

An entry for `GOMEMLIMIT`, `GOMAXPROCS`, or `GOGC` is removed if and only if its paired `MICROFAT_CGROUP_*` key is present in `env`, has a non-empty value, and matches the entry's value byte-for-byte. Explicit operator overrides that differ from the launcher recommendation (or duplicate overrides appended after an inherited launcher value) are preserved.

### Interaction with `MICROFAT_EXPORT_META=0`

Operators can also suppress launcher telemetry emission at dispatch time by setting `MICROFAT_EXPORT_META=0` (or `false`, `no`, `off`). When `MICROFAT_EXPORT_META=0` is active:

- `Read().Launcher` telemetry hints report `StatusMissing` (`Launcher.ExecMode` still reflects caller `MICROFAT_EXEC_MODE` if set).
- `ResolveVerifiedExecutable()` returns `ErrInvalidExecutableHint` on dispatched `memfd` / `cache` runs because `MICROFAT_ORIGINAL_EXE` is not exported.
- `CleanChildEnvWithOptions(..., CleanChildEnvOptions{StripAutoTunedGoEnv: true})` preserves `GOMEMLIMIT`, `GOMAXPROCS`, and `GOGC` because the paired `MICROFAT_CGROUP_*` recommendation variables are absent.

## Rust companion crate (`microfat-runtimeinfo`)

Rust binaries packaged inside `microfat` containers see `/memfd:<name> (deleted)` or the
cache file path from `std::env::current_exe()` rather than the outer fat executable. The
workspace crate at [`rust/crates/microfat-runtimeinfo`](../rust/crates/microfat-runtimeinfo/src/lib.rs)
uses `libc::sysconf(libc::_SC_PAGESIZE)` on Unix under `#[deny(unsafe_op_in_unsafe_fn)]` and
`#[cfg_attr(not(test), deny(clippy::undocumented_unsafe_blocks))]` (while delegating core policy
and parsing to `#![forbid(unsafe_code)]` `microfat-stub-core`), mirroring Go `runtimeinfo`:

- `read()` / `read_from(lookup)`: typed parsing of all `MICROFAT_*` launcher and configuration
  fields with `Status` (`present`, `missing`, `invalid`, `unsupported`).
- `resolve_verified_executable()`: verifies `/proc/self/exe` size and SHA-256 against the outer
  Format v2 or Format v3 container index across `memfd` and `cache` dispatch, and ignores spoofed
  `MICROFAT_*` hints on native runs.
- `Snapshot::cgroup_budget()` / `CgroupBudget`: computes finite cgroup memory ceilings minus
  page-aligned retained `memfd` payload bytes, soft budgets via `microfat-stub-core`'s
  `compute_gomemlimit`, and bounded worker thread counts (`Floor` / `Ceil`) for Tokio or Rayon.
- `clean_child_env()`, `clean_child_env_with_options()`, `clean_child_env_entries()`, and
  `apply_clean_child_env()`: delegate directly to `microfat_stub_core::policy::is_microfat_internal_env`
  for 1-for-1 parity with Go `CleanChildEnv` and optional `strip_auto_tuned_go_env` scrubbing.

Non-Go binaries that spawn Go subprocesses should set `MICROFAT_AUTOTUNE=0` (suppresses
launcher `GOMEMLIMIT`/`GOGC`/`GOMAXPROCS` injection), `MICROFAT_EXPORT_META=0` (suppresses
`MICROFAT_*` telemetry export), or invoke `clean_child_env_with_options` with
`strip_auto_tuned_go_env: true`.

## Observability recipes

[Prometheus and OpenTelemetry examples](../examples/runtimeinfo/README.md) live in
separate Go modules, so their SDKs do not enter the core accessor's dependencies.
They include commands that collect once and exit, and label launcher hints and
observed runtime settings explicitly. They handle disabled-GC and unlimited-budget
sentinels without emitting misleading huge percentage/budget gauges. `GOGC=off`
does not disable memory-limit-driven garbage collection. Avoid using
arbitrary environment paths or digests as metric labels.

Run `task test-runtimeinfo-examples` to compile and exercise both recipes.
The regular race/coverage pipeline covers the accessor and native full/minimal
memfd/cache integration. CI also checks both example modules and their dependencies.
