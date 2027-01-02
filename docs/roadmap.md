# Production roadmap

Updated 2026-12-26 (v0.7.0 promotion & v0.8.0 language expansion): Promoted enterprise hardening
and ecosystem distribution tracks ([#815](https://github.com/nodewright/microfat/issues/815),
[#816](https://github.com/nodewright/microfat/issues/816),
[#817](https://github.com/nodewright/microfat/issues/817),
[#818](https://github.com/nodewright/microfat/issues/818)) into active
[Milestone `v0.7.0`](https://github.com/nodewright/microfat/milestone/19) Wave 4 alongside open PRs
`#841`–`#849`, and refocused
[Milestone `v0.8.0`](https://github.com/nodewright/microfat/milestone/20) on **Official Zig, C, C++,
Fortran, Odin, and Nim Support** ([#850](https://github.com/nodewright/microfat/issues/850),
[#851](https://github.com/nodewright/microfat/issues/851),
[#852](https://github.com/nodewright/microfat/issues/852),
[#853](https://github.com/nodewright/microfat/issues/853),
[#854](https://github.com/nodewright/microfat/issues/854)).
Updated 2026-12-21 (roadmap split): Split the former 14-item `v0.7.0` backlog into active
[Milestone `v0.7.0`](https://github.com/nodewright/microfat/milestone/19) (runtime/cache hardening,
first-class Rust/`exec` ELF packaging, and CLI onboarding:
[#810](https://github.com/nodewright/microfat/issues/810),
[#729](https://github.com/nodewright/microfat/issues/729),
[#728](https://github.com/nodewright/microfat/issues/728),
[#733](https://github.com/nodewright/microfat/issues/733),
[#811](https://github.com/nodewright/microfat/issues/811),
[#812](https://github.com/nodewright/microfat/issues/812),
[#730](https://github.com/nodewright/microfat/issues/730),
[#813](https://github.com/nodewright/microfat/issues/813),
[#734](https://github.com/nodewright/microfat/issues/734),
[#814](https://github.com/nodewright/microfat/issues/814)) and planned
[Milestone `v0.8.0`](https://github.com/nodewright/microfat/milestone/20) (enterprise hardening and
ecosystem distribution: [#815](https://github.com/nodewright/microfat/issues/815),
[#816](https://github.com/nodewright/microfat/issues/816),
[#817](https://github.com/nodewright/microfat/issues/817),
[#818](https://github.com/nodewright/microfat/issues/818)). Reorganized
[GitHub Project #1](https://github.com/users/nodewright/projects/1) views and waves around
`v0.7.0 -> v0.8.0 -> v1.0.0`, converted all `9` committed drafts to tracked issues, and recorded
that `v0.6.0` [#742](https://github.com/nodewright/microfat/issues/742) returned a negative Track
4A gate for Format v4 (`v4lab`, leaving only Tracks 4B and 4C unrefuted and non-blocking).
Updated 2026-12-21: `v0.6.0` passed source/candidate qualification, tag-bound hosted evidence, SLSA/OpenVEX,
and advisory scan gates and was published immutable (`490955760`). Independently reviewed public
archive audits and clean native bootstrap checks passed, the authenticated `v0.6.0` Homebrew recipe
is merged, and final combined public installer/tap acceptance passed on both native architectures.
Updated 2026-12-14: Realigned `v0.6.0`–`v0.8.0` roadmap against landed Wave 1–4 progress
([#747](https://github.com/nodewright/microfat/pull/747)–[#750](https://github.com/nodewright/microfat/pull/750),
[#762](https://github.com/nodewright/microfat/pull/762)–[#768](https://github.com/nodewright/microfat/pull/768))
and late-2026 compression research: tightened [#742](https://github.com/nodewright/microfat/issues/742)
(`zrip-decode` `0.8.25+` / `fearless_simd` first vs. offline MinLZ shared-table & OpenZL/PivCo-Huffman benchmarks)
and [#731](https://github.com/nodewright/microfat/issues/731) (offline Format v3 per-block codec evaluation),
synced Project #1's `v0.7.0` Rust ELF packaging track, promoted a gated Format v4 Frontier Research track
(`v4lab` Tracks 4A–4C, additive/non-blocking to `v1.0.0`), and documented explicit architectural non-goals
(QAT/IAA, embedded Wasm, neural/LLM codecs). Landed the `v0.6.0` **CI pipeline throughput & sharding**
engineering velocity track ([#767](https://github.com/nodewright/microfat/pull/767),
[#768](https://github.com/nodewright/microfat/pull/768)) targeting PR CI wall clock `~30.5m -> ~10–12m`
with zero gate weakening, and added a
`v0.7.0` **Adoption & ecosystem onboarding** track: promoted
[#734](https://github.com/nodewright/microfat/issues/734) (`--variant-dir --verify`), first-party
`.github/actions/{setup-microfat,pack}` (`.github/actions/setup-microfat` and `.github/actions/pack`) + multi-arch `ghcr.io/nodewright/microfat` OCI builder image +
distroless/Kubernetes deployment guides + real-world case studies, a 60-second `microfat eval` ROI command
(pragmatic slice of [#95](https://github.com/nodewright/microfat/issues/95)), optional generic
`toolchain: exec` manifest hook alongside `toolchain: cargo`, and deterministic APT/RPM/Nix/AUR packages built
from signed immutable release assets.
Updated 2026-12-09: Post-`v0.5.1` incoming issues ([#727](https://github.com/nodewright/microfat/issues/727)–[#734](https://github.com/nodewright/microfat/issues/734),
plus split [#735](https://github.com/nodewright/microfat/issues/735)) were verified and scheduled across
`v0.6.0`, `v0.7.0`, and `Future / Demand-Driven` on [GitHub Project #1](https://github.com/users/nodewright/projects/1).
Updated 2026-12-08: `v0.5.1` passed source/candidate qualification, tag-bound hosted evidence, SLSA/OpenVEX,
and advisory scan gates and was published immutable (`473301319`). Independently reviewed public
archive audits and clean native bootstrap checks passed, the authenticated `v0.5.1` Homebrew recipe
is merged, and final combined public installer/tap acceptance passed on both native architectures.
[GitHub Project #1 (`microfat Roadmap & Delivery`)](https://github.com/users/nodewright/projects/1)
now serves as the unified control plane across `v0.6.0`, `v0.7.0`, `v1.0.0`,
`Future / Demand-Driven`, and `Research / Parked`.
Updated 2026-12-06: v0.5.0 passed source/candidate qualification, tag-bound hosted evidence, SLSA/OpenVEX,
and advisory scan gates and was published immutable (`470682664`). Independently reviewed public
archive audits and clean native bootstrap checks passed, the authenticated v0.5.0 Homebrew recipe
is merged, and final combined public installer/tap acceptance passed on both native architectures.
Updated 2026-12-05: Diátaxis GitHub Pages documentation portal (`ADR-0015`, `ADR-0016`, `SPEC-0011`,
Mermaid pan-zoom inspector, and 4-mode Multi-Run Benchmark Explorer), `runtimeinfo` Format v3 and SLSA/OpenVEX
hardening, and `ubuntu-26.04` / pinned toolchain completion (`task lint-pins`) are integrated on `main`.
Updated 2026-11-22: v0.4.1 passed source/candidate qualification, hosted evidence and advisory
scan gates and was published immutable. Independently reviewed public archive audits and clean native
bootstrap checks passed, the authenticated v0.4.1 Homebrew recipe is merged, and final combined
public installer/tap acceptance passed on both native architectures.
GitHub Projects coordinate active multi-wave releases alongside long-horizon planning, benchmark, and research tracks; GitHub Issues track actionable bugs, regressions, focused feature requests, and accessibility barriers. Milestones group deliverable outcomes; they are not dates.

## Current baseline

[v0.6.0](https://github.com/nodewright/microfat/releases/tag/v0.6.0) is the latest published
release, published on 2026-12-21 at 11:36:36 UTC as immutable release `490955760` from source
`f371b8381c4a05da78b6e171d4c730174c59cf19`, built with Go 1.27.5 and Rust 1.100.1. Its
[acceptance record](releases/v0.6.0.md#release-acceptance) separates signed-candidate qualification,
hosted measurements, SLSA/OpenVEX verification, publication, advisory scan, archive audit, and public
installer/tap results.

[v0.5.1](https://github.com/nodewright/microfat/releases/tag/v0.5.1) was published on
2026-12-08 at 08:05:48 UTC as immutable release `473301319` from source
`bf7d5e153c063b84f7df7e696912efccaf4302d7`, built with Go 1.27.4 and Rust 1.100.1. Its
[acceptance record](releases/v0.5.1.md#release-acceptance) separates signed-candidate qualification,
hosted measurements, SLSA/OpenVEX verification, publication, advisory scan, archive audit, and public
installer/tap results.

[v0.5.0](https://github.com/nodewright/microfat/releases/tag/v0.5.0) was published on
2026-12-06 at 00:16:02 UTC as immutable release `470682664` from source
`605aad16389d4ffd1d836ad80594b7d1c48b5830`, built with Go 1.27.4 and Rust 1.100.1. Its
[acceptance record](releases/v0.5.0.md#release-acceptance) separates signed-candidate qualification,
hosted measurements, SLSA/OpenVEX verification, publication, advisory scan, archive audit, and public
installer/tap results.

[v0.4.1](https://github.com/nodewright/microfat/releases/tag/v0.4.1) was published on
2026-11-22 at 15:31:10 UTC as immutable release `454465507` from source
`118fd760d22db272b9e35883928906a2f1705a56`, built with Go 1.27.4. Its
[acceptance record](releases/v0.4.1.md#release-acceptance) separates source CI, signed-candidate
qualification, hosted measurements, publication, advisory scan and public installer/tap results.

[v0.4.0](https://github.com/nodewright/microfat/releases/tag/v0.4.0) was published on
2026-11-16 at 09:48:04 UTC as immutable release `446786773` from source
`48032c2c6b9b66e0f2148ae023a74466ccd2c391`, built with Go 1.27.4 and clearing `GO-2026-6859`. Its
[acceptance record](releases/v0.4.0.md#release-acceptance) separates source CI, signed-candidate
qualification, hosted measurements, publication, advisory scan and public installer/tap results.

[v0.3.1](https://github.com/nodewright/microfat/releases/tag/v0.3.1) was published on
2026-10-23 at 05:04:02 UTC as immutable release `421362795` from source
`94cb9f6ad26c14931ea28e53a8969f09790eff80`. See its
[acceptance record](releases/v0.3.1.md#release-acceptance).

[v0.3.0](https://github.com/nodewright/microfat/releases/tag/v0.3.0) was published on
2026-10-13 at 05:25:54 UTC as immutable release `411193467`.
Its source is `d3883d59674eb32351717f6d28744862d1cc45c9`; its
[final main CI](https://github.com/nodewright/microfat/actions/runs/38320256153/attempts/4) passed: the full same-source
attempt 3 supplied 23 successful checks, and the bounded retry completed native arm64 installer and `CI Complete`
in attempt 4. Failed earlier attempts remain available.
Its [then-private signed candidate](https://github.com/nodewright/microfat/actions/runs/38334917557/attempts/1)
passed native installer and runtime qualification on amd64 and arm64.
The authenticated recipe is merged in [tap PR #4](https://github.com/nodewright/homebrew-tap/pull/4).
Verified public installer/tap acceptance passed in the same fresh
[38376089070, attempt 2](https://github.com/nodewright/microfat/actions/runs/38376089070/attempts/2)
cohort, using qualification source `5f09b0185b1c51daa54a641d7241ac111c340555` against the immutable
release source above. See its
[release notes and acceptance record](releases/v0.3.0.md#release-acceptance).

[v0.2.5](https://github.com/nodewright/microfat/releases/tag/v0.2.5) was published on
2026-09-21. Both v0.2.4 and v0.2.5 milestones are closed.

[v0.2.3](https://github.com/nodewright/microfat/releases/tag/v0.2.3) was published on
2026-09-16. It includes the safety and hosted-measurement foundation, per-architecture fat CLI
archives with companion full/minimal stubs, and release integrity/SBOM validation. Format v1
is deprecated; support must follow the documented policy rather than disappear incidentally.
See [release artifacts](release-artifacts.md) and [benchmark evidence](benchmarks/README.md).
The historical release-note verification instructions were corrected in
[#197](https://github.com/nodewright/microfat/issues/197), using the published checksum signature.
The [v0.2.4 release notes](releases/v0.2.4.md) describe the subsequent correctness fixes.
The [v0.2.5 release notes](releases/v0.2.5.md) describe the Go/Task tooling migration, modern
SBOMs, staged CI and benchmark corrections.

Before v0.2.5, [PR #192](https://github.com/nodewright/microfat/pull/192) added developer
workflow/profiling/leak checks and [PR #194](https://github.com/nodewright/microfat/pull/194)
added ShellCheck. They are merged into `main`; they are not new work to implement again.

## Delivery sequence

```mermaid
flowchart LR
    v050["`v0.5.0 (Shipped)
    Rust stubs, opt-in Format v3,
    formal gates, Diátaxis portal`"] --> v051["`v0.5.1 (Shipped)
    Security hardening, v0.5.0 fixes,
    formal sync, CI/tap, #701/#702`"]
    v051 --> v060["`v0.6.0 (Shipped · 490955760)
    Format v3 perf waves 1–4, CI sharding,
    opt-in Format v3 retained, Go 1.27.5`"]
    v060 --> v070["`v0.7.0 (Active · Milestone #19)
    fs-verity, cache gc, CleanChildEnv, --microfat:verify,
    Rust/exec ELFs, SBOM compat, #734, eval, #815–#818`"]
    v070 --> v080["`v0.8.0 (Planned · Milestone #20)
    Official Zig, C, C++, Fortran,
    Odin & Nim Support (#850–#854)`"]
    v080 --> v100["`v1.0.0 (GA Stability)
    Wire v2/v3, CLI/API freeze &
    supported release lifecycle`"]
    v060 --> v4lab["`v4lab (Gated -> Optional v1.x)
    4A: Negative gate (#742)
    4B: Adjacent-base deltas · 4C: ELF split`"]
```

| Milestone | Status | Outcome | What must not delay it |
| --- | --- | --- | --- |
| [v0.2.4](https://github.com/nodewright/microfat/milestone/12) | Shipped | Correct existing runtime, packaging, verification and documentation defects | Tooling migrations and new distribution features |
| [v0.2.5](https://github.com/nodewright/microfat/milestone/13) | Shipped | Consolidate tooling, release trust and CI without losing validation | Installer/updater/tap features or speculative attestations |
| [v0.3.0](https://github.com/nodewright/microfat/milestone/2) | Shipped | Coherent installation and executable lifecycle contracts | Native macOS support and new compression formats |
| [v0.3.1](releases/v0.3.1.md) | Shipped | Installer/dictionary corrections and dependency/toolchain updates | New binary formats and dedicated-hardware certification |
| [v0.4.0](releases/v0.4.0.md) | Shipped | Observability, Format v2 migration and evidence-backed cold-cache improvements | Arbitrary latency targets and dedicated-hardware availability |
| [v0.4.1](releases/v0.4.1.md) | Shipped | Security hardening, Format v2 index validation, launcher telemetry, and release tooling updates | Speculative format changes |
| [v0.5.0](releases/v0.5.0.md) | Shipped | Native Rust stubs (`minimal` default + `full`), opt-in Format v3 coexistence, mandatory formal proofs, and supply-chain compliance | Dedicated-hardware certification and uncommitted research formats |
| [v0.5.1](releases/v0.5.1.md) | Shipped | Security hardening, post-`v0.5.0` Rust stub/cgroup/cache/CLI fixes, formal-model sync, CI/tap hardening, and two directly overlapping Go perf wins (`#701`, `#702`) | Stub/packer performance rewrites (`v0.6.0`), `fs-verity`, and new format changes |
| [v0.6.0](releases/v0.6.0.md) | Shipped | Format v3 decode/pack performance wave (`MappedWritableFile`, AVX2 `FastSha256`, ceil workers, streaming `packV3`, `--prune-redundant`, `--v3-chunk-size`), `zrip-decode` `0.8.25` (`Cargo.lock` `0.8.27`), CLI/prewarm/update I/O elimination, CI sharding, correctness fixes, Go `1.27.5`, and `#746` `ADR-0014` re-qualification (`opt-in` Format v3 retained) | Enterprise STIG/FIPS lanes, Rust ELF packaging (`v0.7.0`), macOS portability, and Format v4 research (`v4lab`) |
| [v0.7.0](https://github.com/nodewright/microfat/milestone/19) | Active | Runtime/Cache hardening (`#810` `fs-verity`, `#729` cache GC, `#728` `CleanChildEnv`, `#733` `--microfat:verify`), first-class Rust/`exec` ELF packaging (`#811` `GNU_PROPERTY`/Cargo/`exec`, `#812` `cargo-auditable`/FDO `.note.package`, `#813` `microfat-runtimeinfo`), standalone SBOM compat (`#730`), CLI onboarding (`#734` `--variant-dir --verify`, `#814` `microfat eval`), enterprise hardening (`#815` `GOFIPS140`/fuzzing/STIG, `#816` `ADR-0018`), and ecosystem distribution (`#817` actions/OCI/recipes, `#818` APT/RPM/Nix/AUR) | `v0.8.0` Zig/C/C++/Fortran/Odin/Nim toolchains, Format v4 (`v4lab`), and dedicated-hardware certification |
| [v0.8.0](https://github.com/nodewright/microfat/milestone/20) | Planned | Official Zig, C, C++, Fortran, Odin, and Nim support (`#850` Zig driver, `#851` C/C++/Fortran `cc` driver & ABI auditing, `#854` Odin driver & Nim integration, `#852` `microfat_runtimeinfo.h` & Zig module, `#853` ELF provenance, SBOM enrichment, tutorials & native qualification benchmarks) | Format v4 (`v4lab`), fleet policy/tuner UIs, and dedicated-hardware certification |
| [v1.0.0](https://github.com/users/nodewright/projects/1) | Horizon | GA stability freeze for Format v2/v3 wire specs, CLI/JSON/exit-code and `runtimeinfo`/`runtimeinit` APIs, plus supported release-branch maintenance (following `v0.7.0` and `v0.8.0`; unblocked by additive Format v4 if still in `v4lab`) | Uncommitted `Future / Demand-Driven` proposals and non-blocking Format v4 research |

Urgent, independently validated corrections can ship earlier in the patch stream. A tooling
migration must not hold a known runtime fix. Work can proceed independently where dependencies
allow, but overlapping refactors follow correctness fixes and retain their regressions.

## v0.2.4: correctness and compatibility

The v0.2.4 patch fixes existing behavior using the current build/release tools. The linked issues
record the acceptance criteria and regression evidence; later milestones retain the broader work.

| Scope | Issues |
| --- | --- |
| Kernel-held image identity, executable memfd, safe GC and complete AMD64 checks | [#206](https://github.com/nodewright/microfat/issues/206), [#195](https://github.com/nodewright/microfat/issues/195), [#208](https://github.com/nodewright/microfat/issues/208), [#209](https://github.com/nodewright/microfat/issues/209) |
| Integrity exit status, nonblocking inputs, executable ELF validation and read-only cache checks | [#207](https://github.com/nodewright/microfat/issues/207), [#211](https://github.com/nodewright/microfat/issues/211), [#216](https://github.com/nodewright/microfat/issues/216), [#214](https://github.com/nodewright/microfat/issues/214) |
| Manifest PGO paths and explicit dictionary-size precedence | [#212](https://github.com/nodewright/microfat/issues/212), [#213](https://github.com/nodewright/microfat/issues/213) |
| Observed benchmark duration and completeness | [#210](https://github.com/nodewright/microfat/issues/210) |
| Existing installer regression, post-pack stripping guidance and signature instructions | [#215](https://github.com/nodewright/microfat/issues/215), [#196](https://github.com/nodewright/microfat/issues/196), [#197](https://github.com/nodewright/microfat/issues/197) |
| Executable-path, stale-hint and re-exec guidance after the image-identity fix | [#158](https://github.com/nodewright/microfat/issues/158) |

Exit: targeted regressions and applicable full/minimal, memfd/cache and architecture checks pass.
Benchmark qualification examines actual observations before accepting new release evidence.
Documentation describes verified behavior. Passing a general test suite alone does not resolve a
reproduced defect outside its assertions. Task, Python removal and SBOM migration are not prerequisites.

## v0.2.5: tooling and release trust

The published release consolidates Go/Task tooling and release trust. The linked issues record
acceptance evidence; subsequent releases must retain the signed-asset and benchmark gates below.

| Scope | Issues |
| --- | --- |
| Complete the existing threat model, then external verification policy | [#85](https://github.com/nodewright/microfat/issues/85), [#86](https://github.com/nodewright/microfat/issues/86) |
| Replace repository Python helpers with Go, then migrate Make callers to Task | [#198](https://github.com/nodewright/microfat/issues/198), [#199](https://github.com/nodewright/microfat/issues/199) |
| Prove and migrate the cdxgen-based modern SBOM path | [#202](https://github.com/nodewright/microfat/issues/202) |
| Stage all PR work behind fast checks and a fail-closed final result | [#200](https://github.com/nodewright/microfat/issues/200) |
| Resolve actionable quality findings and scan the integrated candidate | [#201](https://github.com/nodewright/microfat/issues/201) |
| Correct memfd benchmark helpers, user-writable installation and ignored-file formatting | [#227](https://github.com/nodewright/microfat/issues/227), [#228](https://github.com/nodewright/microfat/issues/228), [#229](https://github.com/nodewright/microfat/issues/229) |
| Bound executable-fixture retries and report nested CPU limits correctly | [#245](https://github.com/nodewright/microfat/issues/245), [#249](https://github.com/nodewright/microfat/issues/249) |

Go helpers and Task callers now preserve the existing contracts without repository Python or Make.
The cdxgen path validates CycloneDX 1.7 / SPDX 3.0.1 schemas and archive/variant inventory fidelity
without Python/BLINT. Staged CI includes a required fail-closed completion check. Quality review
follows the integrated migrations; exact function exceptions preserve readable validation and
resource ownership rather than moving branches merely to improve a metric.

Exit: active workflows work without repository Python/Make dependencies; exact coverage, benchmark
replay, verified downloads, process cleanup, developer workflows and meaningful validation remain
intact. Modern SBOMs pass schema and independent semantic checks on both architectures. Keep historical
schema support explicit. Signed checksums and draft-first publication remain mandatory. CDXA, new
attestations and historical asset replacement are outside this milestone.

## v0.3.0: installation and lifecycle contracts

### Integrated v0.3.0 source

| Scope | Issues |
| --- | --- |
| Shared atomic trim/optimize identity and metadata policy | [#150](https://github.com/nodewright/microfat/issues/150) |
| Full/minimal stub selection through direct pack, manifest pack and pgo-pack | [#40](https://github.com/nodewright/microfat/issues/40) |
| Bounded declared dynamic-linker, dependency and ABI consistency checks | [#154](https://github.com/nodewright/microfat/issues/154) |
| Builder target validation, memory-budget/byte-size corrections and compression precedence | [#252](https://github.com/nodewright/microfat/issues/252), [#253](https://github.com/nodewright/microfat/issues/253), [#255](https://github.com/nodewright/microfat/issues/255), [#254](https://github.com/nodewright/microfat/issues/254) |
| Codec lock correction, executable-path whitespace and mode-aware doctor diagnostics | [#257](https://github.com/nodewright/microfat/issues/257), [#256](https://github.com/nodewright/microfat/issues/256), [#259](https://github.com/nodewright/microfat/issues/259) |
| Codecov reporting while retaining the authoritative exact coverage gate | [#262](https://github.com/nodewright/microfat/issues/262) |
| Explicit verified update checks and generation-based self-update | [#204](https://github.com/nodewright/microfat/issues/204) |
| Source-built native mount, executable-hint and mounted-generation qualification | [#157](https://github.com/nodewright/microfat/issues/157) |
| Verified installer source implementation, generation transactions and ownership | [#203](https://github.com/nodewright/microfat/issues/203) |
| Authenticated Homebrew cask generator and native lifecycle qualification | [#205](https://github.com/nodewright/microfat/issues/205) |
| Source-built real-process concurrency/policy qualification and signed-candidate release gate | [#260](https://github.com/nodewright/microfat/issues/260) |
| F-only ARM64 QEMU descriptor-execution qualification | [#231](https://github.com/nodewright/microfat/issues/231) |
| Independent native Go CPU adaptation with explicit tuning precedence | [#258](https://github.com/nodewright/microfat/issues/258) |
| Cache-first auto dispatch with descriptor verification and non-mutating misses | [#44](https://github.com/nodewright/microfat/issues/44) |
| Exact cgroup paths, independent v1 mounts and finite zero memory boundaries | [#340](https://github.com/nodewright/microfat/issues/340), [#341](https://github.com/nodewright/microfat/issues/341), [#342](https://github.com/nodewright/microfat/issues/342) |
| Independent Linux release validation, canonical launcher discovery and exact cache paths | [#343](https://github.com/nodewright/microfat/issues/343), [#344](https://github.com/nodewright/microfat/issues/344), [#348](https://github.com/nodewright/microfat/issues/348) |
| Bounded benchmark trials, complete selected-CPU evidence and effective-limit density | [#345](https://github.com/nodewright/microfat/issues/345), [#346](https://github.com/nodewright/microfat/issues/346), [#347](https://github.com/nodewright/microfat/issues/347) |

These source implementations are merged into the final integrated revision. Issues #203, #205 and
#260 have completed the acceptance requirements below; final closure follows the reviewed documentation merge.
Installer source landed in
[#276](https://github.com/nodewright/microfat/pull/276), Homebrew tooling in
[#282](https://github.com/nodewright/microfat/pull/282), and runtime qualification in
[#283](https://github.com/nodewright/microfat/pull/283). ABI metadata consistency does not
prove that a target system provides a compatible loader or libc. The #203 implementation supplies
the [installation contract](design/installation-discovery-contract.md), authenticated bootstrap,
generation transactions and native qualification jobs. Published signed helpers and actual public-path
acceptance now establish its release availability; source and snapshot results retain separate scope.

### Release acceptance

The acceptance issues track the integrated release and its public distribution. The
[release acceptance record](releases/v0.3.0.md#release-acceptance) binds the evidence to its source,
producer attempt, signed inventory and reviewed tap recipe.
Native source qualification, unsigned packaging snapshots, authenticated candidate qualification,
and public availability establish different facts and must retain separate evidence.

| Scope | Issue | Acceptance evidence and completion boundary |
| --- | --- | --- |
| Verified user installer | [#203](https://github.com/nodewright/microfat/issues/203) | Signed-candidate installer qualification passed with eight detection and four update observations per native architecture. Independently verified [public acceptance 38376089070/2](https://github.com/nodewright/microfat/actions/runs/38376089070/attempts/2) passed the actual versioned bootstrap on both architectures in fresh nonroot containers without Go or preinstalled Cosign: authenticated triad hashes, default latest/pinned/reinstall, full/minimal discovery, memfd/cache and conservative uninstall. Custom/system roots and adversarial cases retain source/candidate scope. Closure follows reviewed documentation merge. |
| Official Linux Homebrew tap | [#205](https://github.com/nodewright/microfat/issues/205) | The [final tooling pin](https://github.com/nodewright/homebrew-tap/pull/3), immutable publication and authenticated [recipe PR #4](https://github.com/nodewright/homebrew-tap/pull/4) are complete. Both native legs of [38376089070/2](https://github.com/nodewright/microfat/actions/runs/38376089070/attempts/2) passed the documented official remote install at tap `87061d5bd8411a3e729ad5a6d25925ff76f669bb`: authenticated product triads, full/minimal memfd/cache discovery, ownership/self-update refusal, reinstall, same-version upgrade and conservative uninstall. Controlled cross-version/recovery fixtures remain separate. Closure follows reviewed documentation merge. |
| Authenticated runtime candidate qualification | [#260](https://github.com/nodewright/microfat/issues/260) | Passed in [producer 38334917557, attempt 1](https://github.com/nodewright/microfat/actions/runs/38334917557/attempts/1) against then-private draft release `411193467`, subsequently published immutable: each native architecture completed 1,059/1,059 cases, 4,051 execution observations and no skips. The complete retained matrix binds the same source and signed inventory. The published aggregate's whole hash/gzip CRC and fourteen selected authentication/summary members were verified; native production validators passed. Independent review and public integration passed; closure follows reviewed documentation merge. Source-built and QEMU results retain their own scope. |

### Reusable release order and exit

1. Merge reviewed correctness fixes and require the full source CI, exact coverage, native qualification
   and product-oriented snapshot checks on the integrated revision. A branch-only `benchmarks.yml`
   `tier=release` rehearsal can check source benchmark/evidence before staging; it skips the tag-only
   publisher. Update the release notes and tap tooling pin to the reviewed source; preserve environment
   limits and unavailable checks explicitly.
2. For signed draft qualification before publication approval, set the exact tag in the repository
   Actions variable `MICROFAT_DRAFT_ONLY_TAG` before pushing it. The release and benchmark pipelines
   still qualify the candidate; that tag's automatic publication job is skipped. Without this hold,
   a successful tag finalizer publishes the release. After approval, explicit `release-finalize.yml`
   dispatch publishes only from the successful tag-bound evidence and complete draft inventory.
3. After approval, require the exact signed draft's installer and runtime gates on native amd64/arm64,
   complete hosted benchmark evidence, and inventory revalidation before immutable publication.
4. Verify the first public bootstrap/helper path. Authenticate and qualify the first public Homebrew
   recipe before merging it and verifying its install command. Close #203, #205 and #260 only from
   their own completed acceptance evidence, not from source CI or milestone readiness alone.

The installer defaults to a user directory; system-wide writes are explicit. Homebrew controls its
own upgrades and removal. Native macOS, new binary formats, speculative compression research and
dedicated-hardware certification are outside this milestone.

Exit: a failure before activation preserves the prior release; a failure after activation reports the
new coherent selected generation accurately. Ownership and running-image
identity are checked before replacement. CLI/full/minimal stubs remain discoverable through supported
links and execution modes without mixing generations. Native and emulator qualification records include
environment limits and skips. CPU-policy precedence, cache integrity and the documented trust boundary
remain intact. The supported architecture/profile/format/codec/execution matrix, exact coverage and
shared release gates below apply to the final candidate; green intermediate CI is not release publication.

## v0.4.0: measured improvements and observability

Start with reproducible new-Pack creation epochs [#391](https://github.com/nodewright/microfat/issues/391)
and per-variant CLI compression #43. The live
[delivery index #378](https://github.com/nodewright/microfat/issues/378) records the complete
ten-issue commitment and ordering, including verified-descriptor handoff #392, prewarm planning
and payload-byte admission #390, and the original matched service-p99 investigation #230.
These shipped in v0.4.0 alongside [#423](https://github.com/nodewright/microfat/issues/423)
and [#441](https://github.com/nodewright/microfat/issues/441); issue-local acceptance records
the completed scope and documented limits.

| Scope | Issues |
| --- | --- |
| Explicit new-Pack epoch and CLI `SOURCE_DATE_EPOCH` | [#391](https://github.com/nodewright/microfat/issues/391) |
| Runtime metadata accessor/recipes and non-mutating doctor tuning preview | [#15](https://github.com/nodewright/microfat/issues/15), [#156](https://github.com/nodewright/microfat/issues/156) |
| Attribute and reduce disabled-telemetry overhead | [#41](https://github.com/nodewright/microfat/issues/41) |
| Evaluate complete codec costs; retain defaults unless a replacement qualifies | [#42](https://github.com/nodewright/microfat/issues/42), [evaluation](research/codec-policy-results.md) |
| Known-size Zstd frame/window evaluation and opt-in complete-byte dictionary profitability | [#409](https://github.com/nodewright/microfat/issues/409), [evaluation](research/zstd-frame-and-dict-profitability.md) |
| Per-variant CLI compression with existing manifest support and explicit precedence | [#43](https://github.com/nodewright/microfat/issues/43) |
| Requirements-exact selection qualification; masks only when measured work justifies them | [#153](https://github.com/nodewright/microfat/issues/153), [evaluation](research/requirements-exact-selection-results.md) |
| Controlled historical service-p99 investigation and explicit inconclusive disposition | [#230](https://github.com/nodewright/microfat/issues/230), [results](research/hosted-p99-investigation-results.md) |
| Permanent removal of deprecated legacy Format v1 JSON manifest support | [#427](https://github.com/nodewright/microfat/issues/427), [migration](release-artifacts.md#4-legacy-format-v1-removal-notice) |

Exit: metadata fields/profiles and unknowns are accurate, previews preserve safe GC prerequisites,
and optimizations demonstrate useful benefit without weakening correctness. Include AMD64 missing-feature
and cross-branch ARM64 cases. Fixed codec thresholds, sub-50ns selection and sub-100us startup are
hypotheses, not portable release requirements. Retaining a simpler default is a valid result.

## v0.5.0: native Rust stubs, Format v3 coexistence & formal verification

The [v0.5.0 index #523](https://github.com/nodewright/microfat/issues/523) integrates native `#![no_std]`
static-musl Rust launcher stubs (`minimal` default + opt-in `full`, retiring Go `cmd/microfat-stub` per
[ADR-0013](adr/ADR-0013-native-rust-launcher-stubs-and-go-stub-retirement.md)), opt-in Format v3
block-deduplicated container coexistence (`--format-version 3`, Format v2 default per
[ADR-0014](adr/ADR-0014-format-v3-block-deduplicated-container-with-v2-coexistence.md) and
[SPEC-0010](specs/SPEC-0010-format-v3-container.md)), docs-as-code governance (`ADR-0012`), mandatory
multi-toolchain formal verification ([Verification Ledger](verification/README.md)), and SLSA / BSI TR-03183-2 /
OpenVEX supply-chain compliance, published immutable in [#540](https://github.com/nodewright/microfat/issues/540).
See [the v0.5.0 paired native qualification results](benchmarks/v050-paired-results.md) and
[the v0.5.0 release notes](releases/v0.5.0.md#release-acceptance).

| Scope | Issues |
| --- | --- |
| Engineering governance, ADRs (`ADR-0002`–`ADR-0016`), normative SPECs (`SPEC-0001`–`SPEC-0011`), ledger, and >=95% Go/Rust quality gates | [#523](https://github.com/nodewright/microfat/issues/523), [#524](https://github.com/nodewright/microfat/issues/524), [#525](https://github.com/nodewright/microfat/issues/525), [#526](https://github.com/nodewright/microfat/issues/526), [#527](https://github.com/nodewright/microfat/issues/527) |
| Diátaxis Hugo + Hextra documentation portal (`ADR-0015`, `ADR-0016`, `SPEC-0011`), Mermaid pan-zoom inspector, and 4-mode Multi-Run Benchmark Explorer (`task docs-build`, `task benchmark-catalog-check`) | [#650](https://github.com/nodewright/microfat/pull/650), [#660](https://github.com/nodewright/microfat/pull/660), [#661](https://github.com/nodewright/microfat/pull/661), [#662](https://github.com/nodewright/microfat/pull/662) |
| Mandatory Gobra production backfill, Lean 4 / Z3 state models, Verus inductive proofs, Kani harnesses, Miri, and fuzzers | [#528](https://github.com/nodewright/microfat/issues/528), [#529](https://github.com/nodewright/microfat/issues/529), [#532](https://github.com/nodewright/microfat/issues/532) |
| Native Rust `minimal` (default) + `full` stubs, ARMv8 SHA2 hardware dispatch, `stub_engine` provenance, and Go stub retirement | [#531](https://github.com/nodewright/microfat/issues/531), [#533](https://github.com/nodewright/microfat/issues/533), [#534](https://github.com/nodewright/microfat/issues/534), [#535](https://github.com/nodewright/microfat/issues/535), [#643](https://github.com/nodewright/microfat/pull/643) |
| Opt-in Format v3 (`--format-version 3`) FastCDC block pool, fused ISA filters, and `trim` compaction | [#530](https://github.com/nodewright/microfat/issues/530) |
| Format/stub hardening, `inspect --buildinfo`, `extract`, standalone `sbom`, `runtimeinit.Executable()`, `runtimeinfo` Format v3, Rust `EINTR`/`O(1)` bitset, `native` CPU policy, and live memfd ceiling | [#516](https://github.com/nodewright/microfat/issues/516)–[#522](https://github.com/nodewright/microfat/issues/522), [#573](https://github.com/nodewright/microfat/issues/573), [#659](https://github.com/nodewright/microfat/pull/659) |
| TLS 1.3 + NIST CAVP SHA-256, CodeQL Rust, SLSA provenance (OpenVEX), Scorecard, license audit, BSI SBOM/OpenVEX, namespace migration, `ubuntu-26.04` / `task lint-pins`, and module/dupl gates | [#536](https://github.com/nodewright/microfat/issues/536), [#538](https://github.com/nodewright/microfat/issues/538), [#542](https://github.com/nodewright/microfat/issues/542), [#544](https://github.com/nodewright/microfat/issues/544)–[#546](https://github.com/nodewright/microfat/issues/546), [#572](https://github.com/nodewright/microfat/issues/572), [#620](https://github.com/nodewright/microfat/issues/620), [#630](https://github.com/nodewright/microfat/issues/630), [#640](https://github.com/nodewright/microfat/issues/640), [#658](https://github.com/nodewright/microfat/pull/658), [#659](https://github.com/nodewright/microfat/pull/659) |
| Canonical hosted `amd64`/`arm64` paired benchmarks (`opt-in` Format v3) and `v3lab` prototype archival | [#537](https://github.com/nodewright/microfat/issues/537), [#539](https://github.com/nodewright/microfat/issues/539), [#642](https://github.com/nodewright/microfat/pull/642), [#644](https://github.com/nodewright/microfat/pull/644) |
| Signed draft qualification, immutable `v0.5.0` publication, and native installer/Homebrew acceptance | [#540](https://github.com/nodewright/microfat/issues/540) |

Exit: all source, formal-proof, conformance, coverage (`>= 95%`), hosted paired benchmark, `v3lab` cleanup,
signed draft qualification, immutable `v0.5.0` publication (`470682664`), and native `amd64`/`arm64`
public installer and Homebrew tap acceptance gates are complete; see the
[v0.5.0 acceptance record](releases/v0.5.0.md#release-acceptance).

## v0.5.1: security hardening, regression fixes & verification hygiene

[Milestone v0.5.1](https://github.com/nodewright/microfat/milestone/17) (delivery index
[#703](https://github.com/nodewright/microfat/issues/703), tracked on
[GitHub Project #1](https://github.com/users/nodewright/projects/1)) is a focused patch release
addressing security findings, post-`v0.5.0` Rust launcher/cgroup/cache regressions, Format v2/v3
and CLI correctness, formal-model drift, OpenVEX/SBOM accuracy, CI/benchmark hygiene, two directly
overlapping low-risk Go performance fixes ([#701](https://github.com/nodewright/microfat/issues/701),
[#702](https://github.com/nodewright/microfat/issues/702)), and companion `nodewright/homebrew-tap`
automation and qualification fixes
([`homebrew-tap#20`](https://github.com/nodewright/homebrew-tap/issues/20),
[`homebrew-tap#21`](https://github.com/nodewright/homebrew-tap/issues/21)).

| Wave | Focus | Issues |
| --- | --- | --- |
| Wave 1 | Security-critical (`P0`) env isolation, Zstd skippable-frame budget / `LAW-KANI-06` wiring, cache-origin hardening, `lifecycle.Execute` TOCTOU, and archive/open bounds | [#678](https://github.com/nodewright/microfat/issues/678), [#679](https://github.com/nodewright/microfat/issues/679), [#680](https://github.com/nodewright/microfat/issues/680), [#688](https://github.com/nodewright/microfat/issues/688), [#696](https://github.com/nodewright/microfat/issues/696) |
| Wave 2 | Rust stub cgroup enforcement (`--microfat:prewarm`/`optimize`), `MICROFAT_CGROUP_HIGH_BYTES` & `GOMEMLIMIT=0B`, strict int CPU quota parsing, cache-dir parity, all 16 ARM64 disabled ranks, fail-closed `--microfat:*`, and UTF-8 prewarm JSON | [#682](https://github.com/nodewright/microfat/issues/682), [#683](https://github.com/nodewright/microfat/issues/683), [#684](https://github.com/nodewright/microfat/issues/684), [#685](https://github.com/nodewright/microfat/issues/685), [#671](https://github.com/nodewright/microfat/issues/671), [#672](https://github.com/nodewright/microfat/issues/672), [#689](https://github.com/nodewright/microfat/issues/689), [#670](https://github.com/nodewright/microfat/issues/670) |
| Wave 3 | `extract`/`sbom` input-overwrite guard, bounded ELF/provenance parsing, strict `--level` validation, canonical wire levels + Format v3 block verification & decoder reuse, v2 `trim` dict pruning/checksum, `BuildAndPack` paths, `ProfileAdaptive`, CLI flag checks, and `memfd` adapter/mode cleanup | [#669](https://github.com/nodewright/microfat/issues/669), [#686](https://github.com/nodewright/microfat/issues/686), [#687](https://github.com/nodewright/microfat/issues/687), [#690](https://github.com/nodewright/microfat/issues/690), [#701](https://github.com/nodewright/microfat/issues/701), [#691](https://github.com/nodewright/microfat/issues/691), [#693](https://github.com/nodewright/microfat/issues/693), [#694](https://github.com/nodewright/microfat/issues/694), [#697](https://github.com/nodewright/microfat/issues/697), [#698](https://github.com/nodewright/microfat/issues/698) |
| Wave 4 | OpenVEX `(advisory, PURL)` dedup & `Fixed in: N/A`, third-party `microfat sbom` attribution, Lean/Z3/Verus/Gobra & `install-kani.sh` sync, `v050bench`/trial hygiene & `TraceExec` early-stop, CI/GoReleaser/release/Pages hardening, `v0.5.0` archive-size erratum, and pre-tag Homebrew tap fixes | [#681](https://github.com/nodewright/microfat/issues/681), [#695](https://github.com/nodewright/microfat/issues/695), [#692](https://github.com/nodewright/microfat/issues/692), [#699](https://github.com/nodewright/microfat/issues/699), [#702](https://github.com/nodewright/microfat/issues/702), [#700](https://github.com/nodewright/microfat/issues/700), [#673](https://github.com/nodewright/microfat/issues/673), [`homebrew-tap#20`](https://github.com/nodewright/homebrew-tap/issues/20), [`homebrew-tap#21`](https://github.com/nodewright/homebrew-tap/issues/21) |
| Wave 5 | Signed draft qualification, SLSA/OpenVEX & archive-member verification, immutable `v0.5.1` publication, and native `amd64`/`arm64` public installer/Homebrew acceptance | [#703](https://github.com/nodewright/microfat/issues/703) |

Exit: Waves 1–4 and pre-release audit hardening (`#717`, `#720`) landed via reviewed PRs with
`task all`, `task verify-formal`, Rust coverage/Miri, `task lint-docs`, `task docs-build`, and
`task verify-reproducible` green; companion tap fixes (`homebrew-tap#22`, `homebrew-tap#23`)
merged before tagging; signed draft qualification, immutable `v0.5.1` publication (`473301319`),
and combined native `amd64`/`arm64` public installer and Homebrew tap acceptance passed and are
recorded in the [v0.5.1 acceptance record](releases/v0.5.1.md#release-acceptance). Larger Format v3
stub/packer and CLI I/O performance refactors remain cleanly scoped to `v0.6.0`.

## v0.6.0: Format v3 performance & default-promotion gate

Tracked under `Horizon: v0.6.0` on [GitHub Project #1](https://github.com/users/nodewright/projects/1).
In `v0.5.0`, [ADR-0014](adr/ADR-0014-format-v3-block-deduplicated-container-with-v2-coexistence.md)
kept Format v3 opt-in solely due to `pack_wall_ns` overhead (`+165%` median on `amd64`) and
`none`/`lz4` cold startup regressions on `amd64` (plus the cold `zstd` delta vs `v0.4.1`). `v0.6.0`
targets those measured bottlenecks and eliminates redundant full-binary I/O across CLI workflows
before re-running paired native qualification:

- **Landed on `main` (Waves 1–2 & Wave 4 partial):**
  - **Runtime v3 decode & hashing (`Wave 1` — [#727](https://github.com/nodewright/microfat/issues/727), [#738](https://github.com/nodewright/microfat/issues/738), [#732](https://github.com/nodewright/microfat/issues/732)):**
    Decoded verified disjoint Format v3 extents directly into `MappedWritableFile` (`MAP_SHARED`, dropped before `F_SEAL_WRITE` per `LAW-VERUS-05`) and streamed `orig_sha256` hot in cache ([#749](https://github.com/nodewright/microfat/pull/749)); added `OSXSAVE`/`XCR0`-gated x86-64 AVX2/SSSE3 tiers and crate-scoped `opt-level = 3` for `FastSha256` ([#748](https://github.com/nodewright/microfat/pull/748)); and switched Format v3 worker admission to overflow-safe ceiling CPU quota rounding + memory-bounded `MICROFAT_V3_WORKERS` ([#750](https://github.com/nodewright/microfat/pull/750)).
  - **Packer memory & deduplication visibility (`Wave 2` — [#739](https://github.com/nodewright/microfat/issues/739), [#741](https://github.com/nodewright/microfat/issues/741)):**
    Reduced `packV3` peak RAM via reusable scratch buffers, pre-filter deduplication, eager raw-block release, and single-winner pool retention ([#762](https://github.com/nodewright/microfat/pull/762)); added per-variant block/marginal byte accounting in `pack`/`inspect` and opt-in `--prune-redundant` / `--prune-min-unique-blocks` static recipe aliasing ([#763](https://github.com/nodewright/microfat/pull/763)).
  - **Prewarm I/O, SBOM versioning & CI handoff (`Wave 4` — [#735](https://github.com/nodewright/microfat/issues/735), [#743](https://github.com/nodewright/microfat/issues/743)):**
    Eliminated redundant second full-file SHA-256 hashing on non-executing `MaterializeVariantAtFD`, pinned a single validated `dirFD` across multi-variant `prewarm`/`verify`/`plan`, deduplicated identical digests, and threaded pre-parsed `*format.Index` in `prewarm` ([#764](https://github.com/nodewright/microfat/pull/764)); added `--app-version` to `microfat sbom` ([#747](https://github.com/nodewright/microfat/pull/747)); and hardened cross-attempt CI artifact handoffs via job outputs ([#765](https://github.com/nodewright/microfat/pull/765)).
  - **CI pipeline throughput, sharding & caching (`Wave 4` — [#767](https://github.com/nodewright/microfat/pull/767), [#768](https://github.com/nodewright/microfat/pull/768)):**
    Landed on `main` from the measured `30m 33s` PR CI critical-path baseline (`Run 49177516305`) with zero checks, formal proofs, coverage thresholds, or native runtime qualification cases weakened or dropped: slimmed Stage-1 `lint`, sharded `coverage-unit` across 3 matrix shards, split `fuzz` out of `integration`, parallelized `runtimequalify` (`--workers`), replaced heavy `os.Executable()` test-binary fixtures with `internal/testutil.TinyGoBinaryBytes`, parallelized `tests/e2e` setup and signature checks, and added scoped `GOCACHE` caching in `build`.
- **Completed candidate Waves 2–4 (`#731`, `#740`, `#742`, `#744`, `#745`):**
  - **[#731](https://github.com/nodewright/microfat/issues/731) — `--v3-chunk-size`, non-`.text` CDC & offline per-block codec evaluation:**
    Exposed `--v3-chunk-size` on `pack`/manifests and completed the offline non-`.text` chunking and per-block codec evaluation in [v3 chunking and block-codec evaluation](research/v3-chunking-and-block-codec-eval.md) using Format v3's existing `V3BlockMeta.Codec` field (`SPEC-0010`).
  - **[#740](https://github.com/nodewright/microfat/issues/740) (from [#575](https://github.com/nodewright/microfat/issues/575)) — Streaming `GOCACHE` + `packV3` pipeline:**
    Bounded concurrent `cmd/link` workers against host/cgroup memory ceilings (`runtimeinfo`/cgroup) and streamed completed variant ELFs directly into Format v3 filter/chunk/compress workers while preserving bit-identical output under `SOURCE_DATE_EPOCH`.
  - **[#742](https://github.com/nodewright/microfat/issues/742) — Three-track codec evaluation:**
    Bumped `zrip-decode` (`0.8.18 -> 0.8.25` in `rust/Cargo.toml`, `Cargo.lock` `0.8.27`) and recorded the offline `fearless_simd`, `minlz`, and OpenZL/PivCo-Huffman disposition in [codec evaluation (`zrip-decode` / `MinLZ` / `OpenZL`)](research/codec-zrip-minlz-openzl.md).
  - **[#744](https://github.com/nodewright/microfat/issues/744) (`perf(update)`):** Short-circuited running generation checks and eliminated `6x–8x` redundant full-binary SHA-256 verification passes (`3 -> 1` on `update --check`, `8 -> 2` on `update`).
  - **[#745](https://github.com/nodewright/microfat/issues/745) (`perf(pack,inspect)`):** Added Linux `FICLONE` reflink and private `BuildAndPack` artifact reuse without redundant `/tmp` copying, switched `InspectBuildInfo` to zero-RAM `io.NewSectionReader` / bounded streaming, made `VariantFacts.Data` opt-in in `releasecheck.ValidateArchive`, and finished pre-parsed `*format.Index` / `DetectStubEngineFromReader` deduplication in `cmd/microfat/{main,sbom,extract}.go`.
- **CI pipeline throughput & sharding (landed on `main` via [#767](https://github.com/nodewright/microfat/pull/767) & [#768](https://github.com/nodewright/microfat/pull/768), zero gate weakening):**
  From the measured PR CI critical-path baseline of `30m 33s` wall clock on Run `49177516305`, PR CI now executes with zero checks, formal proofs, coverage thresholds, or native runtime qualification cases weakened or dropped (with `internal/cigate` workflow contract tests updated in lockstep):
  1. **Slimmed Stage-1 `lint` (`5m 13s` baseline) & decoupled `vulncheck` (`28s`) ([#767](https://github.com/nodewright/microfat/pull/767)):** Moved the 8 serial Gobra proof steps (`2m 54s`) into parallel Stage-2 `gobra`, moved `test-runtimeinfo-examples` (`49s`) and workflow/harness contracts into parallel Stage-2 `contracts`, and decoupled `vulncheck` from Stage-2 `needs:` while keeping all checks mandatory in `CI Complete`.
  2. **Sharded `coverage-unit` (`10m 16s` baseline) across 3 deterministic shards ([#767](https://github.com/nodewright/microfat/pull/767), [#768](https://github.com/nodewright/microfat/pull/768)):** Partitioned unit coverage across 3 parallel matrix shards (`internal/coveragegate` + `internal/cmd/coverage`) merging into a fast `coverage-gate` (`test`) job while preserving the exact unrounded `>= 95%` default/minimal statement coverage invariant and Codecov reporting.
  3. **Split `fuzz` & parallelized `runtimequalify` (`14m 04s` `amd64` / `12m 20s` `arm64` baseline) ([#767](https://github.com/nodewright/microfat/pull/767)):** Split `task fuzz FUZZTIME=2s` into Stage-2 `fuzz`, eliminated `O(N^2)` `summary.json` serialization in `internal/runtimequalify`, and enabled bounded `--workers` (`RUNTIME_WORKERS=4` in CI) while keeping concurrent stress cases serialized and results deterministically ordered.
  4. **Eliminated heavy test-binary fixtures, parallelized E2E setup & cached `build` `GOCACHE` ([#768](https://github.com/nodewright/microfat/pull/768)):** Replaced heavy `os.Executable()` test-binary fixtures with cached `internal/testutil.TinyGoBinaryBytes`, parallelized `tests/e2e` `TestMain` fixture setup and signature checks, moved `Verify real published signature rejection policy` into Stage-2 `contracts`, and added scoped `GOCACHE` caching for `build` compile + GoReleaser snapshot steps (preserving `rm -rf rust/target` and `diff -u` reproducibility verification).
- **Exit gate (`#746` — complete; shipped immutable as `v0.6.0`):**
  Paired native `amd64`/`arm64` re-qualification (`run_id=50558737739` at `66594b70`, `0` OOM kills and `0` candidate failures across `128/256/512 MiB` envelopes; see [v0.6.0 paired results](benchmarks/v060-paired-results.md)) cut `amd64` `pack_wall_ns` overhead from `+165.17%` to `+58.92%` (`4` regressed families) and improved `arm64` `cold_memfd_ns` to `-37.45%` (`8/8` wins) and `pack_wall_ns` to `-8.21%` (`2` regressed families). Post-`#794`/`#795`/`#797` re-qualification (`50700842698`) recorded `0` OOM kills and `pack_rss_bytes` `-14.10%` (`amd64`) / `-25.16%` (`arm64`). Under [ADR-0014](adr/ADR-0014-format-v3-block-deduplicated-container-with-v2-coexistence.md), **`--format-version 2` remains the `v0.6.0` default** and **`--format-version 3` remains opt-in**; immutable release `490955760` and combined native `amd64`/`arm64` public installer and Homebrew tap acceptance passed and are recorded in the [v0.6.0 acceptance record](releases/v0.6.0.md#release-acceptance).

## v0.7.0: runtime/cache hardening, first-class Rust ELF & CLI onboarding

[Milestone `v0.7.0`](https://github.com/nodewright/microfat/milestone/19) ·
`Horizon: v0.7.0` on [GitHub Project #1](https://github.com/users/nodewright/projects/1)

`v0.7.0` locks runtime/cache/stub contracts, adds first-class Rust and generic `exec` ELF packaging,
and delivers low-friction CLI onboarding ahead of the `v1.0.0` API freeze:

| Wave | Focus | Issues / Scope |
| --- | --- | --- |
| Wave 0 | Post-`v0.6.0` hygiene & pins | Jammy guest kernel lock refresh, `homebrew-tap` `README.md` update, `docs/roadmap.md` split sync, `v0.6.0` stub-size prose alignment, repo `homepageUrl`, and OpenSSF badge registration (Project #1 draft) |
| Wave 1 | Core runtime, cache & stub surface | [#810](https://github.com/nodewright/microfat/issues/810) Linux `fs-verity` (`FS_IOC_ENABLE_VERITY` / `FS_IOC_MEASURE_VERITY`) O(1) warm-cache verification with `tmpfs`/`overlayfs` fallback; [#729](https://github.com/nodewright/microfat/issues/729) bounded `microfat cache status/gc` & shared-cache-safe `--prune` (with `.exec-*.tmp` `mtime` grace protection); [#728](https://github.com/nodewright/microfat/issues/728) `runtimeinfo.CleanChildEnv` & opt-in `MICROFAT_EXPORT_META=0` (in cross-language parity with `is_microfat_internal_env`); [#733](https://github.com/nodewright/microfat/issues/733) read-only `--microfat:verify [--all] [--json]` in `microfat-stub-full`; [#822](https://github.com/nodewright/microfat/issues/822) OpenSSF OSPS Baseline-1 badge (`24/24` controls on [bestpractices.dev/projects/18488](https://www.bestpractices.dev/projects/18488)) |
| Wave 2 | First-class Rust/`exec` ELF & SBOM | [#811](https://github.com/nodewright/microfat/issues/811) fail-closed x86-64 `NT_GNU_PROPERTY_TYPE_0` tier validation, ARM64 target mapping, `$ORIGIN` RPATH warnings, `toolchain: cargo`, and optional generic `toolchain: exec` manifest hooks; [#812](https://github.com/nodewright/microfat/issues/812) bounded `cargo-auditable` `.dep-v0` & FDO `.note.package` extraction in `inspect`/`microfat sbom`; [#730](https://github.com/nodewright/microfat/issues/730) opt-in CycloneDX `1.6` / SPDX `2.3` export strictly on standalone `microfat sbom` (retaining CDX `1.7` + SPDX `3.0.1` for release SBOMs); [#813](https://github.com/nodewright/microfat/issues/813) non-Go autotune boundary & lightweight Rust `microfat-runtimeinfo` crate |
| Wave 3 | CLI pack & onboarding | [#734](https://github.com/nodewright/microfat/issues/734) tool-agnostic `microfat pack --variant-dir <dir> --verify` (re-scoped cleanly away from single-pass OSS GoReleaser `artifacts.json` hook coupling); [#814](https://github.com/nodewright/microfat/issues/814) 60-second self-serve `microfat eval` ROI command (pragmatic slice of [#95](https://github.com/nodewright/microfat/issues/95)) |
| Wave 4 | Enterprise hardening & ecosystem distribution *(promoted from `v0.8.0`)* | [#815](https://github.com/nodewright/microfat/issues/815) scheduled `GOFIPS140` / `GODEBUG=fips140=only` CI compatibility lane with explicit module boundary documentation, scheduled extended continuous fuzzing beyond `2s` PR smoke checks, and DISA STIG host compatibility matrix; [#816](https://github.com/nodewright/microfat/issues/816) isolated reusable builder evaluation for migrating from SLSA v1.0 Build L2 to **SLSA Build L3** (`ADR-0018`, deferred through pre-`v1.0.0`); [#817](https://github.com/nodewright/microfat/issues/817) official pinned `.github/actions/{setup-microfat,pack}` (`.github/actions/setup-microfat` and `.github/actions/pack`), Cosign/SLSA-signed multi-arch OCI builder image (`ghcr.io/nodewright/microfat`), turnkey `FROM scratch` / distroless / Kubernetes recipes, and case-study playbooks on the Hugo docs portal; [#818](https://github.com/nodewright/microfat/issues/818) deterministic APT (`.deb`), RPM (`.rpm`/`.spec`), Nix flake, and AUR packages derived strictly from signed immutable release archives and checksums |
| Wave 5 | Release & acceptance | Release notes (`docs/releases/v0.7.0.md`) and pre-release deploy pins prepared after Waves 0–4 and pre-release audit fixes (`#893`–`#901`, `#909`–`#915`); pending native Go/Rust/`exec` qualification, signed draft staging, immutable publication, and public acceptance (Project #1 draft) |

## v0.8.0: official Zig, C, C++, Fortran, Odin & Nim support

[Milestone `v0.8.0`](https://github.com/nodewright/microfat/milestone/20) ·
`Horizon: v0.8.0` on [GitHub Project #1](https://github.com/users/nodewright/projects/1)

`v0.8.0` extends `microfat`'s first-class compiler drivers, ABI auditing, lightweight runtime
libraries, provenance/SBOM extraction, and native qualification benchmarks beyond Go and Rust to
**Zig**, **C**, **C++**, **Fortran**, **Odin**, and **Nim**:

| Wave | Focus | Issues / Scope |
| --- | --- | --- |
| Wave 1 | Native toolchain drivers & ABI auditing | [#850](https://github.com/nodewright/microfat/issues/850) official Zig toolchain driver (`toolchain: zig`), canonical CPU/feature mapping, and manifest integration; [#851](https://github.com/nodewright/microfat/issues/851) official C, C++, and Fortran toolchain support (`toolchain: cc`, CMake/Meson helpers), canonical GCC/LLVM `-march` mapping, and C++/Fortran ABI auditing; [#854](https://github.com/nodewright/microfat/issues/854) official Odin toolchain driver (`toolchain: odin`), canonical microarch mapping, and Nim C/C++ build integration |
| Wave 2 | Runtime libraries, provenance, SBOM & qualification | [#852](https://github.com/nodewright/microfat/issues/852) zero-dependency C/C++ header-only `microfat_runtimeinfo.h` and Zig `microfat_runtimeinfo` module; [#853](https://github.com/nodewright/microfat/issues/853) Zig, C, C++, Fortran, Odin, and Nim ELF provenance extraction, SBOM enrichment, tutorials, and native qualification benchmarks |

## v1.0.0: GA stability & supported lifecycle

Tracked under `Horizon: v1.0.0` on [GitHub Project #1](https://github.com/users/nodewright/projects/1).
Graduating to `v1.0.0` requires sustained production adoption after `v0.6.0`, `v0.7.0`, and `v0.8.0`
rather than a fixed calendar date:

- **Wire-format stability freeze:** Lock Format v2 (`SPEC-0001`) and Format v3 (`SPEC-0010`)
  compatibility guarantees with cross-version golden conformance suites.
- **CLI & Go library API freeze:** Stabilize `cmd/microfat` flags, `--json` schemas, exit codes,
  `MICROFAT_*` environment contracts (`SPEC-0009`), and public `runtimeinfo` / `runtimeinit` APIs.
- **Supported security maintenance lifecycle:** Transition [`SECURITY.md`](../SECURITY.md#1-supported-versions)
  from pre-`1.0.0` forward-only releases to a documented supported `v1.x` release-branch window
  backed by automated advisory/OpenVEX publishing and formal verification gates.
- **OpenSSF Metal Silver & OSPS Baseline-2 (`#18488`):** Add `GOVERNANCE.md` (decision model, named
  roles, and real-world `access_continuity`), `docs/assurance-case.md`, caller-extensible `RUSTFLAGS`
  handling in `scripts/build-rust-stubs.sh`, and a DCO `Signed-off-by:` CI check to earn Metal Silver
  (`7/10` Scorecard `CII-Best-Practices`) and OSPS Baseline-2 alongside GA readiness *(OSPS Baseline-3
  and Metal Gold remain contingent on adding a second maintainer)*.

## Research / uncommitted

[Research milestone](https://github.com/nodewright/microfat/milestone/4) ·
`Research / Parked Archive` view on [GitHub Project #1](https://github.com/users/nodewright/projects/1)

The old v0.5.0/v0.6.0/v0.7.0/v1.0.0-lab sequence implied releases before feasibility was known.
Promoted Format v3 block deduplication and chunk-local reversible ISA filters (`#500` -> `#537`)
shipped in `v0.5.0`; window-accurate extraction budgets and hardware SHA-2 (`#498`) shipped in
`v0.5.0` while its `fs-verity` track graduated to `v0.7.0`. The twelve remaining pre-`v0.5.0`
proposals are explicitly **parked** (`Status: Parked` on Project #1) with their negative or
inconclusive evidence and restart gates preserved intact:

| Scope | Issues |
| --- | --- |
| Delta baseline → bounded reconstruction → bounded-depth topology | [#45](https://github.com/nodewright/microfat/issues/45), [#46](https://github.com/nodewright/microfat/issues/46), [#162](https://github.com/nodewright/microfat/issues/162) |
| Section study, pangenome range paths, and broader reversible transforms | [#47](https://github.com/nodewright/microfat/issues/47), [#379](https://github.com/nodewright/microfat/issues/379), [#163](https://github.com/nodewright/microfat/issues/163) *(closed/retired: [#164](https://github.com/nodewright/microfat/issues/164)–[#168](https://github.com/nodewright/microfat/issues/168))* |
| Dictionary sampling/superstrings, regret predictors, encoder Reset/pooling, adaptive prewarm, and calibration methodology | [#160](https://github.com/nodewright/microfat/issues/160), [#161](https://github.com/nodewright/microfat/issues/161), [#375](https://github.com/nodewright/microfat/issues/375), [#376](https://github.com/nodewright/microfat/issues/376), [#377](https://github.com/nodewright/microfat/issues/377), [#380](https://github.com/nodewright/microfat/issues/380) |

Start with isolated, bounded experiments only when a restart gate clears. Require byte-exact
reconstruction for reversible encoding and explicit semantic proof obligations for code-changing
transforms. Count model/metadata/base sizes, packaging cost, peak memory and full startup. A
compression ratio alone is insufficient. Production promotion requires an explicit format/decoder
design, corruption/fuzz validation, the complete supported format/profile/codec/mode matrix and a
compatibility/rollback plan.

### Format v4 Frontier Research Track (`v4lab`, gated & non-blocking to `v1.0.0`)

Because Format v3 (`MappedWritableFile` + `F_SEAL_WRITE`) already delivers direct `mmap` extraction in `v0.6.0`, Format v4 research does not block `v0.7.0`, `v0.8.0`, or `v1.0.0` (where Format v2 and Format v3 wire contracts freeze cleanly via versioned container magic). Any future promotion (optional additive `v1.x`) is governed by three bounded tracks superseding the parked pre-`v0.5.0` whole-binary hypotheses ([#45](https://github.com/nodewright/microfat/issues/45)–[#47](https://github.com/nodewright/microfat/issues/47), [#161](https://github.com/nodewright/microfat/issues/161)–[#163](https://github.com/nodewright/microfat/issues/163)):

- **Track 4A — Shared-table SIMD block codec (negative gate closed in `v0.6.0`, [#742](https://github.com/nodewright/microfat/issues/742)):**
  Evaluated in [codec evaluation (`zrip-decode` / `MinLZ` / `OpenZL`)](research/codec-zrip-minlz-openzl.md): `minio/minlz`, `minlz-rs` (`BSD-3-Clause`, `unsafe`, scalar `no_std`), `zrip-decode/simd` (`fearless_simd`, requires `std`, `x86_64`-only, `+101 KiB` bloat), and OpenZL/`PivCo-Huffman` failed the Track 4A promotion gate, and per-block Zstd entropy headers total only `0.11%–0.23%` at `128 KiB`. Note also [#731](https://github.com/nodewright/microfat/issues/731) ([v3 chunking and block-codec evaluation](research/v3-chunking-and-block-codec-eval.md)) yielded only `-0.7%` to `-3.6%` from finer non-`.text` CDC.
- **Track 4B — Bounded adjacent-base shifted-block deltas (supersedes [#46](https://github.com/nodewright/microfat/issues/46), [#163](https://github.com/nodewright/microfat/issues/163)):**
  Recover FastCDC shifted-block deduplication losses across microarchitecture tiers via one-base adjacent-block extension (`64–128 KiB` base + adjacent pooled block), capping per-worker decode scratch at `128–256 KiB` (preserving finite-cgroup OOM proofs) and enforcing strict per-block byte-profitability gating to prevent low-threshold false-positive delta regressions.
- **Track 4C — ELF section-family decomposition, scoped dictionaries & offline planner (supersedes [#47](https://github.com/nodewright/microfat/issues/47), [#161](https://github.com/nodewright/microfat/issues/161)):**
  Split heterogeneous ELF binaries into homogeneous `.text`, `.rodata`/string, and `.gopclntab`/offset block families reassembled via the extent manifest, pairing section-scoped shared dictionaries, clean-room reference pooling (avoiding historical Courgette patent issues), and lightweight string/offset transforms with 100% offline graph selection in `microfat pack` (0 B ML runtime overhead in the stub).
- **Format v4 promotion gate:** Require `>= 15%` additional multi-tier size reduction or `>= 1.8×` cold `zstd`-class speedup on native `amd64`/`arm64`, `<= ~260 KiB` minimal static stub footprint, finite cgroup Peak RSS bounds, and full 5-prover verification (Lean 4, Verus, Kani, Gobra, Z3).

### Explicit Architectural Non-Goals

- **Intel QAT / IAA hardware offload:** Rejected — `69.3 µs` QAT IOMMU/MMIO setup overhead hurts `6–17 ms` startup, IAA requires privileged/container-exposed `idxd` work queues, and both bind to Deflate rather than portable `#![no_std]` syscalls.
- **Embedded WebAssembly decoders (F3-style):** Rejected — embedding a Wasm runtime adds `~150 KiB` to `microfat-stub-minimal` (breaking the `~220 KiB` stub budget), imposes a `15%–35%` decode penalty, and expands the formal-verification TCB.
- **Neural / LLM lossless compression (`tunazip`, `FineZip`, `OmniZip`):** Rejected — `KB/s` to `~1 MB/s` decode throughput, GPU/NPU dependency, model-weight bloat, and floating-point non-determinism are incompatible with millisecond Linux ELF dispatch.
- **`misa77`-class C++/assembly WORM codecs (watchlist only):** Not committed unless cleanly ported to `#![no_std]` Rust — `1.39 MB/s` optimal encode throughput penalizes iterative builds, and C++/assembly kernels violate the pure-Rust verification boundary.

## Future / uncommitted

[Future milestone](https://github.com/nodewright/microfat/milestone/11) ·
`Horizon: Future / Demand-Driven` on [GitHub Project #1](https://github.com/users/nodewright/projects/1)

| Scope | Issues |
| --- | --- |
| Fleet policy files, reduced-capability macOS launcher, and generalized non-level CPU capabilities | [#16](https://github.com/nodewright/microfat/issues/16), [#17](https://github.com/nodewright/microfat/issues/17), [#159](https://github.com/nodewright/microfat/issues/159) |
| Full workload analysis, packaging search, and capacity/cost modeling (60-second self-serve `microfat eval` slice promoted to `v0.7.0`) | [#95](https://github.com/nodewright/microfat/issues/95), [#48](https://github.com/nodewright/microfat/issues/48), [#94](https://github.com/nodewright/microfat/issues/94) |
| Optional dedicated-hardware qualification with explicit host availability/ownership | [#182](https://github.com/nodewright/microfat/issues/182) |

These proposals have no promised release/date. A concrete user need, focused design, owner and
reproducible evidence are required before promotion. Dedicated hardware is optional; hosted results
remain comparative evidence and cannot be relabeled as exclusive-hardware certification. No paid
resources or homelab changes are committed by this roadmap.

## Shared release gates

- Keep the Go patch pinned in `go.mod`, race checks, exact default/minimal statement coverage of at least 95%, lint,
  ShellCheck, vulnerability/security checks and the applicable integration/packaging matrix.
- Preserve mandatory payload/cache hashes, descriptor-bound reads/execution, bounded decompression,
  mandatory memfd seals and elevated-launch rejection. Same-UID cache writers remain trusted.
- Establish CPU compatibility before ranking; describe Go resource tuning as a soft budget.
- Verify publisher identity and exact downloaded bytes externally before first execution. A launcher
  cannot establish its own authenticity merely by checking embedded hashes.
- Compare native baseline, native specialized, fat memfd and fat cache with identical tuning;
  distinguish microbenchmarks, full startup, steady-state effects and environment limitations.
- Keep routine PR checks bounded; deep sustained/stress work stays scheduled/manual/release-specific.
  Report unavailable architecture/privileged checks explicitly rather than treating skips as success.
- Attach and verify all release assets while still in draft. Merged code, passing tests, milestone
  closure and publication are separate states; maintainer review governs merge and release actions.
