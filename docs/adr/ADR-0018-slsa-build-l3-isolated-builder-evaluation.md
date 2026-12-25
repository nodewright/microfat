# ADR-0018: SLSA Build L3 Isolated Reusable Builder Evaluation

- **Status**: Accepted
- **Date**: 2026-12-25
- **Deciders**: Project Maintainer (@nodewright)
- **Related Issues**: [#545](https://github.com/nodewright/microfat/issues/545), [#816](https://github.com/nodewright/microfat/issues/816)
- **Related Specs**: [SPEC-0008](../specs/SPEC-0008-release-supply-chain-and-sboms.md), [Security Standards Compliance Matrix](../security-standards-compliance.md), [Release Verification](../release-verification.md)
- **Supersedes**: None
- **Superseded By**: None

## Context

In `v0.5.0`, `microfat` achieved **SLSA v1.0 Build L2** conformance via commit-pinned `actions/attest` emitting signed in-toto/DSSE `https://slsa.dev/provenance/v1` bundles (`slsa-provenance.sigstore.json`) inside `nodewright/microfat/.github/workflows/release.yml`, verified by `internal/cmd/release-audit verify-slsa`, paired with keyless Sigstore Cosign signatures over `checksums.txt`, draft-first immutable releases, and Concurrent-vs-Serialized deterministic snapshot checks (`task verify-reproducible`).

Separately, the OpenSSF Best Practices **Passing (`100%`)** badge and **OSPS Baseline-1 (`100%`, `24/24` `MUST` controls)** are already earned and published at [bestpractices.dev/projects/18488](https://www.bestpractices.dev/projects/18488) and [bestpractices.dev/projects/18488/baseline-1](https://www.bestpractices.dev/projects/18488/baseline-1).

Issue [#816](https://github.com/nodewright/microfat/issues/816) evaluates whether to migrate from in-repo **SLSA Build L2** to an isolated reusable org builder (`nodewright/slsa-builder`) targeting **SLSA v1.0/v1.1 Build L3**, which additionally requires strong build-platform isolation so the project repository's own workflow definitions and secrets cannot tamper with provenance generation or artifact signing.

## Decision

**Retain verified SLSA v1.0 Build L2 with deterministic rebuild verification through pre-`v1.0.0` releases (`v0.7.0+`), and defer migration to an isolated reusable organization builder (`nodewright/slsa-builder`) until multi-maintainer governance or the `v1.0.0` Metal Silver / OSPS Baseline-2 milestone.**

### Evaluated Target Architecture (`nodewright/slsa-builder`)

When promoted, the isolated builder SHALL satisfy the following boundary:

1. **Separate Repository & Rulesets**: `nodewright/slsa-builder` maintains independent branch/tag protection rulesets, required reviews, commit sign-off, and `CODEOWNERS` decoupled from `nodewright/microfat`.
2. **Allowlisted `workflow_call` Interface**: Accepts strictly typed inputs (`target_repo`, `tag_ref`, `commit_sha`) with zero arbitrary script hooks, zero untrusted environment variable passthrough, and no writable checkout tokens.
3. **Isolated Ephemeral Execution & OIDC Identity**: Executes exclusively on ephemeral GitHub-hosted runners (`ubuntu-latest` / native `arm64`) minting OIDC identities bound to `nodewright/slsa-builder/.github/workflows/build-release.yml@refs/tags/v*` so downstream verifiers can cryptographically distinguish builder code from target application source.
4. **Verifier Identity Migration**: Requires coordinated updates across `internal/releaseaudit`, `internal/installrelease`, `scripts/install.sh`, and `internal/homebrew` (plus `nodewright/homebrew-tap` qualification) to accept and pin the new builder signer identity alongside tag-bound source provenance.

### Why Deferred Through Pre-`v1.0.0` Releases (`v0.7.0+`)

- **Single-Maintainer Separation-of-Duties Limit**: Under single-maintainer administration, placing the reusable builder in a second repository under the same sole admin identity introduces cross-repo operational overhead (synchronized updates across `.config/tool-versions.env`, `go.mod`, `rust/Cargo.lock`, `CDXGEN_LINUX_*`, `COSIGN_LINUX_*`, and paired release tags) without achieving independent human separation of duties.
- **Strong Existing Assurance Baseline**: Current Build L2 controls already enforce commit-pinned workflows, draft-first immutable releases, independent post-publish audit (`release-audit.yml`), signed `checksums.txt`, signed SLSA v1.0 provenance, and automated Concurrent-vs-Serialized reproducibility checks (`ci.yml`).
- **Clear Promotion Trigger**: Revisit and implement `nodewright/slsa-builder` when either (a) a second independent maintainer/approver owns builder-repository merge approvals, or (b) `v1.0.0` Metal Silver and OSPS Baseline-2 readiness begins.

### Alternatives Rejected

- **Adopting `slsa-github-generator`**: Rejected because its legacy `node20` / SLSA v0.2 reusable workflow model forbids full 40-hex commit-SHA pinning required by `microfat`'s workflow integrity gates (`internal/cigate`).
- **Persistent Self-Hosted Builder Runners**: Rejected because persistent state weakens ephemeral build isolation, enlarges the trusted computing base, and conflicts with Build L3 non-falsifiability assumptions.
- **Claiming Build L3 from In-Repo `actions/attest`**: Rejected as inaccurate; in-repo workflows share administrative and definition trust boundaries with target repository CI, which satisfies SLSA Build L2 rather than Build L3.

## Consequences & Tradeoffs

- **Assurance Honesty**: `docs/security-standards-compliance.md` continues claiming strictly verified **SLSA v1.0 Build L2** without overstating Build L3 isolation.
- **Operational Velocity**: Tool pins, Rust/Go toolchains, `cdx-convert`, and Cosign verification stay atomically versioned in a single repository through pre-`v1.0.0` releases (`v0.7.0+`).
- **Deferred Work**: Multi-repo builder extraction, cross-repo pin mirroring, and dual-signer verifier migration remain cleanly scoped for `v1.0.0` or multi-maintainer promotion.

## Rollback

This ADR introduces no runtime or pipeline mutation. When `nodewright/slsa-builder` is later introduced, verifiers (`internal/releaseaudit`, `internal/installrelease`, `scripts/install.sh`, `internal/homebrew`) SHALL support an explicit version-bounded transition window accepting historical `v0.5.0` through pre-`v1.0.0` releases signed by the in-repo Build L2 identity while requiring the isolated builder identity strictly for tags cut at or after the cutover release; rolling back before cutover leaves the verified Build L2 `release.yml` workflow unchanged.
