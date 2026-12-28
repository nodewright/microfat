---
title: "Technical Reference"
linkTitle: "Reference"
weight: 40
sidebar:
  open: false
---

Information-oriented technical specifications for CLI commands, public Go packages, artifact schemas, security boundaries, and accessibility.

{{< cards cols="2" >}}
  {{< card
    link="cli-reference/"
    title="CLI & Stub Reference"
    subtitle="Complete reference for microfat subcommands, flags, --microfat:* full-stub meta-commands, exit codes, and environment variables."
    icon="terminal"
  >}}
  {{< card
    link="runtimeinfo/"
    title="runtimeinfo Package"
    subtitle="Stdlib-only Go API (runtimeinfo.Read, ResolveVerifiedExecutable) and Prometheus/OpenTelemetry export examples."
    icon="code"
  >}}
  {{< card
    link="release-artifacts/"
    title="Release Artifacts"
    subtitle="Tarball naming, checksums, Cosign bundles, SBOMs, OpenVEX, and GoReleaser output inventory."
    icon="archive"
  >}}
  {{< card
    link="installation-discovery-contract/"
    title="Installation Discovery Contract"
    subtitle="Deterministic companion stub discovery, trust checks, and error semantics."
    icon="document-search"
  >}}
  {{< card
    link="security/"
    title="Security Policy"
    subtitle="Threat model, privilege refusal (uid == euid, AT_SECURE == 0, capabilities), hashing vs signing, and disclosure process."
    icon="lock-closed"
  >}}
  {{< card
    link="accessibility/"
    title="Accessibility"
    subtitle="WCAG 2.1 AA commitments, CLI output accessibility (NO_COLOR), and documentation portal accessibility conformance."
    icon="eye"
  >}}
{{< /cards >}}
