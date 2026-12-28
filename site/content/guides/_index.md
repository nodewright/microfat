---
title: "How-To Guides"
linkTitle: "Guides"
weight: 20
sidebar:
  open: false
---

Task-oriented operational guides for installing, tuning, optimizing, verifying, and troubleshooting `microfat`.

{{< cards cols="2" >}}
  {{< card
    link="installation/"
    title="Linux Installation"
    subtitle="Install v0.6.0 via Homebrew (nodewright/tap/microfat) or the verified standalone installer, plus EpicBlackWolfZ -> nodewright upgrade steps."
    icon="download"
  >}}
  {{< card
    link="runtime-tuning/"
    title="Container Runtime Tuning"
    subtitle="Configure GOMEMLIMIT, GOMAXPROCS, MICROFAT_GC_PROFILE, and standalone runtimeinit/autoload."
    icon="adjustments"
  >}}
  {{< card
    link="advanced-optimizations/"
    title="Advanced Optimizations"
    subtitle="Profile-guided optimization (microfat pgo-pack), shared Zstd dictionaries, and codec policy selection."
    icon="lightning-bolt"
  >}}
  {{< card
    link="release-verification/"
    title="Release Verification"
    subtitle="Verify Cosign OIDC signatures, SLSA Build L2 provenance, CycloneDX/SPDX SBOMs, and OpenVEX attestations."
    icon="badge-check"
  >}}
  {{< card
    link="homebrew/"
    title="Homebrew Maintenance"
    subtitle="Automated cask generation, release authentication, and disposable prefix qualification."
    icon="cog"
  >}}
  {{< card
    link="troubleshooting/"
    title="Troubleshooting"
    subtitle="Diagnose cache misses, memfd_create seccomp denials, privilege refusal, and launcher logs."
    icon="support"
  >}}
  {{< card
    link="dependency-updates/"
    title="Dependency Updates"
    subtitle="Track Renovate pins, paired SHA-256 verification, and toolchain updates."
    icon="refresh"
  >}}
  {{< card
    link="contributing/"
    title="Contributing"
    subtitle="Development workflow, Task targets, coding standards, and documentation-only PR rules."
    icon="users"
  >}}
{{< /cards >}}
