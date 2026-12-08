# Z3 Bit-Vector SMT Proofs (`QF_BV`)

64-bit signed bit-vector models of `int64` arithmetic and boundary checks in `microfat`.

## Pinned Tool

- **Solver**: Z3 `5.5.0` (`z3-5.5.0-x64-glibc-2.43.zip`, pinned in `.config/tool-versions.env`)
- **Upstream Release**: <https://github.com/Z3Prover/z3/releases/tag/z3-5.5.0>
- **SHA-256 (Linux x64 zip)**: `fad139a681b8cbf5bb3a26e910238235b4a7a6e4dff592e76dc15321f128740e`
- **Installer & Verifier**: `bash scripts/install-z3.sh .work/tools/z3` and `task verify-z3`

## Verification Protocol

Every `.smt2` file enforces two mandatory checks via `(push 1)` / `(pop 1)`:
1. **Non-vacuity (`sat`)**: Premises admit at least one concrete 64-bit assignment.
2. **Safety (`unsat`)**: Negated safety conditions (signed `int64` wraparound, subtraction
   underflow, overlapping segments, out-of-bounds slices, codec window/block budgets) have zero
   counterexamples across all `2^64` 64-bit signed values.

Run locally from the repository root:

```bash
task verify-z3
```

Models verified by `scripts/verify-z3.sh`:
- `formal/smt/format_v2_bounds.smt2`
- `formal/smt/format_v3_bounds.smt2`
- `formal/smt/cgroup_memory.smt2`
- `formal/smt/microarch_dag.smt2`
- `formal/smt/lz4_zstd_bounds.smt2`

## Claim Boundary

These SMT queries check exact 64-bit signed bit-vector encodings (`QF_BV`) derived directly
from `internal/format/{format,bounds,v3,v3_bounds}.go`, `internal/cgroup/{memory,cgroup}.go`,
`internal/microarch/`, `internal/codec/`, and `rust/crates/microfat-stub-core/src/`.
Go runtime string/map handling (`seenLevels`) and IEEE-754 floating-point `ratio`
rounding are out of scope of `QF_BV` and verified via Go unit/fuzz tests and Lean 4.
