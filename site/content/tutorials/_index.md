---
title: "Start Here & Tutorials"
linkTitle: "Start Here"
weight: 10
sidebar:
  open: false
---

Learning-oriented hands-on tutorials for getting started with `microfat` from installation to hardened container deployment.

{{< cards cols="2" >}}
  {{< card
    link="overview/"
    title="Project Overview"
    subtitle="High-level introduction, Quick Start (v0.6.0 published defaults), architecture diagram, and programmatic CLI integration."
    icon="book-open"
  >}}
  {{< card
    link="first-fat-binary/"
    title="Build & Verify Your First Fat Binary"
    subtitle="Compile three ISA tiers, package with Format v2 / minimal or opt-in Format v3 / full, inspect, verify, and trace dispatch."
    icon="play"
  >}}
  {{< card
    link="container-deployment/"
    title="Container Deployment & Prewarming"
    subtitle="Multi-stage Containerfile with microfat trim, cgroup v2 tuning, read-only rootfs initContainer prewarming, and runtimeinfo."
    icon="cube"
  >}}
  {{< card
    link="demo/"
    title="Demo & Benchmark Suite"
    subtitle="Self-contained SIMD, memory/Zstd, and concurrent Go workload suite demonstrating ISA specialization and lifecycle modes."
    icon="beaker"
  >}}
{{< /cards >}}
