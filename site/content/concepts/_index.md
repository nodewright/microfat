---
title: "Architecture & Concepts"
linkTitle: "Concepts"
weight: 30
sidebar:
  open: false
---

Understanding-oriented explanations of `microfat`'s binary container format, dispatch security model, lifecycle modes, and roadmap.

{{< cards cols="2" >}}
  {{< card
    link="architecture/"
    title="Architecture & Format"
    subtitle="56-byte EOF trailer, Format v2 compact binary index, opt-in Format v3 block deduplication, #![no_std] Rust stubs, and descriptor-bound dispatch."
    icon="chip"
  >}}
  {{< card
    link="lifecycle-modes/"
    title="Binary Lifecycle Modes"
    subtitle="Universal Fat vs Trimmed Fat (trim) vs Raw Native ELF (optimize) and metadata preservation policies."
    icon="switch-horizontal"
  >}}
  {{< card
    link="mount-layouts/"
    title="Mount Layouts"
    subtitle="Behavior across read-only rootfs, noexec / nosuid mounts, /proc/self/fd, and overlay filesystems."
    icon="server"
  >}}
  {{< card
    link="roadmap/"
    title="Roadmap"
    subtitle="Milestone progression, Format v3 evolution, and release readiness plans."
    icon="map"
  >}}
{{< /cards >}}
