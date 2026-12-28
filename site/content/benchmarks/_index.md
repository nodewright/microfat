---
title: "Benchmarks & Evidence"
linkTitle: "Benchmarks"
weight: 50
sidebar:
  open: false
---

Empirical performance, footprint, and memory-envelope evidence across native `amd64` and `arm64` hardware.

> [!TIP]
> Launch the **[Interactive Benchmark Explorer](/explorer/)** to filter, compare, and inspect verified `v0.5.0` and `v0.6.0` multi-run paired CLI matrix and server suite TSV datasets across `amd64` and `arm64` in real time.

{{< cards cols="2" >}}
  {{< card
    link="../explorer/"
    title="Interactive Benchmark Explorer"
    subtitle="Interactive Chart.js and tabular explorer over canonical v0.3.0–v0.6.0 server suites and v0.5.0 paired CLI qualification TSVs."
    icon="chart-bar"
    tag="Interactive"
    tagColor="blue"
  >}}
  {{< card
    link="v060-paired-results/"
    title="v0.6.0 Paired Results"
    subtitle="Native amd64 and arm64 re-qualification (run_id=50558737739) evaluating the v0.6.0 Format v2/v3 stack under ADR-0014."
    icon="trending-up"
    tag="Latest"
  >}}
  {{< card
    link="v050-paired-results/"
    title="v0.5.0 Paired Results"
    subtitle="Full native amd64 and arm64 comparison of Format v2/v3 and #![no_std] Rust stubs against v0.4.1 Go stubs and native baselines."
    icon="presentation-chart-line"
  >}}
  {{< card
    link="workload-case-studies/"
    title="Workload Case Studies"
    subtitle="Reproducible packaging and evaluation playbooks for representative Go server and Rust CLI workloads."
    icon="briefcase"
  >}}
  {{< card
    link="suite/"
    title="Server Benchmark Suite"
    subtitle="Reproducible Fortio HTTP server benchmark harness, calibration, and kernel-enforced cgroup controls."
    icon="server"
  >}}
  {{< card
    link="methodology/"
    title="Methodology & Metrics"
    subtitle="Paired execution protocols, Hodges-Lehmann estimators, bootstrap confidence intervals, and measurement isolation."
    icon="scale"
  >}}
  {{< card
    link="parallel-pack/"
    title="Parallel Pack Protocol"
    subtitle="Experimental protocol for concurrent multi-variant compression and dictionary training."
    icon="clipboard-list"
  >}}
  {{< card
    link="parallel-pack-results/"
    title="Parallel Pack Results"
    subtitle="Qualification results for deterministic concurrent vs serialized microfat pack execution."
    icon="document-report"
  >}}
  {{< card
    link="codec-42/c2-pack/"
    title="Codec C2 Pack Evaluation"
    subtitle="Isolated codec-policy pack latency and artifact-size characterization."
    icon="beaker"
  >}}
{{< /cards >}}
