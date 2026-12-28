---
title: "Formal Design Proofs"
linkTitle: "Formal Design Proofs"
weight: 40
sidebar:
  open: false
---

Design-level formal verification documents and `ADR-0001` establishing machine-checked proof foundations for `microfat`.

{{< cards cols="2" >}}
  {{< card
    link="adr-0001-formal-verification-and-v3-lab/"
    title="ADR-0001: Formal Verification & v3 Lab"
    subtitle="Foundational decision establishing Gobra, Z3, Lean 4, Kani, Verus, and the Format v3 block-deduplicated lab."
    icon="academic-cap"
  >}}
  {{< card
    link="cgroup-memory-verification/"
    title="Cgroup Memory Verification"
    subtitle="Machine-checked arithmetic laws for container memory headroom, GOMEMLIMIT, and fallback caps."
    icon="shield-check"
  >}}
  {{< card
    link="format-bounds-verification/"
    title="Format Bounds Verification"
    subtitle="Formal bounds proofs for Format v2/v3 headers, variant tables, and trailer offsets."
    icon="check-circle"
  >}}
{{< /cards >}}
