package eval

import (
	"fmt"
	"io"
)

// RenderText formats a human-readable ROI evaluation report.
func RenderText(w io.Writer, r *Report) error {
	if r == nil {
		return nil
	}
	_, _ = fmt.Fprintf(w, "=== Microfat Self-Serve Evaluation ===\n")
	_, _ = fmt.Fprintf(w, "Host:       %s/%s (%s)\n", r.Host.OS, r.Host.Arch, r.Host.Level)
	_, _ = fmt.Fprintf(w, "Target:     %s/%s (baseline: %s, stub: %s)\n\n",
		r.TargetOS, r.TargetArch, r.BaselineLevel, r.StubEngine)

	_, _ = fmt.Fprintf(w, "Input Variants (%d total, raw sum: %d B):\n", len(r.Variants), r.SumRawBytes)
	for _, v := range r.Variants {
		status := "compatible"
		if !v.HostCompatible {
			status = "skipped: " + v.SkippedReason
		}
		_, _ = fmt.Fprintf(w, "  • %-6s %10d B  (%s)\n", v.Level, v.RawBytes, status)
	}

	_, _ = fmt.Fprintln(w, "\nContainer Bundle Size & Deduplication:")
	for _, c := range r.Containers {
		extra := ""
		if c.UniqueBlocks > 0 {
			extra = fmt.Sprintf(" | blocks: %d unique / %d total (%d dedup)",
				c.UniqueBlocks, c.TotalBlocks, c.DeduplicatedBlocks)
		}
		_, _ = fmt.Fprintf(w, "  • %-30s %10d B  (%.2fx baseline, %.2fx sum, %+.1f%% vs v2)%s\n",
			c.Label, c.SizeBytes, c.RatioVsBaseline, c.RatioVsSumRaw, c.DeltaVsV2Pct, extra)
		for _, p := range c.PrunedVariants {
			_, _ = fmt.Fprintf(w, "      aliased %s -> %s (%d unique block(s) before pruning)\n",
				p.Level, p.AliasedTo, p.UniqueBlocksBefore)
		}
	}

	if r.ExecSkipped {
		_, _ = fmt.Fprintln(w, "\nExecution Benchmarks: skipped (--skip-exec)")
	} else {
		_, _ = fmt.Fprintln(w, "\nStartup Latency (median / min / max ms):")
		for _, s := range r.Startup {
			if s.SkippedReason != "" {
				_, _ = fmt.Fprintf(w, "  • %-20s [%-5s] skipped (%s)\n", s.Target, s.Mode, s.SkippedReason)
				continue
			}
			_, _ = fmt.Fprintf(w, "  • %-20s [%-5s] %7.2f / %7.2f / %7.2f ms (%+.2f ms vs baseline, n=%d)\n",
				s.Target, s.Mode, s.MedianMs, s.MinMs, s.MaxMs, s.OverheadVsBaselineMs, s.Runs)
		}
	}

	if len(r.Workload) > 0 {
		_, _ = fmt.Fprintf(w, "\nWorkload Throughput (%s):\n", r.BenchCmd)
		for _, row := range r.Workload {
			if row.SkippedReason != "" {
				_, _ = fmt.Fprintf(w, "  • %-20s [%-5s] skipped (%s)\n", row.Target, row.Mode, row.SkippedReason)
				continue
			}
			_, _ = fmt.Fprintf(w, "  • %-20s [%-5s] %7.2f ms median | %7.2f runs/s | %.2fx baseline (n=%d)\n",
				row.Target, row.Mode, row.MedianMs, row.RunsPerSec, row.SpeedupVsBaseline, row.Runs)
		}
	}

	_, _ = fmt.Fprintln(w, "\nSummary:")
	_, _ = fmt.Fprintf(w, "  • Smallest container: %s (%d B, %.1f%% savings vs Format v2, %d tier(s) pruned)\n",
		r.Summary.SmallestContainerID, r.Summary.SmallestSizeBytes, r.Summary.V3SavingsVsV2Pct, r.Summary.PrunedTierCount)
	if !r.ExecSkipped {
		_, _ = fmt.Fprintf(w, "  • Warm-cache startup overhead: %+.2f ms vs raw baseline\n", r.Summary.WarmCacheOverheadMs)
	}
	if r.Summary.BestTierLevel != "" {
		_, _ = fmt.Fprintf(w, "  • Fastest host-compatible tier: %s (%.2fx vs %s)\n",
			r.Summary.BestTierLevel, r.Summary.BestTierSpeedup, r.BaselineLevel)
	}
	return nil
}
