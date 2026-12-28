package eval

import (
	"fmt"
	"io"
)

type errWriter struct {
	w   io.Writer
	err error
}

func (ew *errWriter) Write(p []byte) (int, error) {
	if ew.err != nil {
		return 0, ew.err
	}
	n, err := ew.w.Write(p)
	if err != nil {
		ew.err = err
	}
	return n, err
}

// RenderText formats a human-readable ROI evaluation report.
func RenderText(w io.Writer, r *Report) error {
	if r == nil {
		return nil
	}
	ew := &errWriter{w: w}
	_, _ = fmt.Fprintf(ew, "=== Microfat Self-Serve Evaluation ===\n")
	_, _ = fmt.Fprintf(ew, "Host:       %s/%s (%s)\n", r.Host.OS, r.Host.Arch, r.Host.Level)
	_, _ = fmt.Fprintf(ew, "Target:     %s/%s (baseline: %s, stub: %s)\n\n",
		r.TargetOS, r.TargetArch, r.BaselineLevel, r.StubEngine)

	_, _ = fmt.Fprintf(ew, "Input Variants (%d total, raw sum: %d B):\n", len(r.Variants), r.SumRawBytes)
	for _, v := range r.Variants {
		status := "compatible"
		if !v.HostCompatible {
			status = "skipped: " + v.SkippedReason
		}
		_, _ = fmt.Fprintf(ew, "  • %-6s %10d B  (%s)\n", v.Level, v.RawBytes, status)
	}

	_, _ = fmt.Fprintln(ew, "\nContainer Bundle Size & Deduplication:")
	for _, c := range r.Containers {
		extra := ""
		if c.UniqueBlocks > 0 {
			extra = fmt.Sprintf(" | blocks: %d unique / %d total (%d dedup)",
				c.UniqueBlocks, c.TotalBlocks, c.DeduplicatedBlocks)
		}
		_, _ = fmt.Fprintf(ew, "  • %-30s %10d B  (%.2fx baseline, %.2fx sum, %+.1f%% vs v2)%s\n",
			c.Label, c.SizeBytes, c.RatioVsBaseline, c.RatioVsSumRaw, c.DeltaVsV2Pct, extra)
		for _, p := range c.PrunedVariants {
			_, _ = fmt.Fprintf(ew, "      aliased %s -> %s (%d unique block(s) before pruning)\n",
				p.Level, p.AliasedTo, p.UniqueBlocksBefore)
		}
	}

	if r.ExecSkipped {
		_, _ = fmt.Fprintln(ew, "\nExecution Benchmarks: skipped (--skip-exec)")
	} else {
		_, _ = fmt.Fprintln(ew, "\nStartup Latency (median / min / max ms):")
		for _, s := range r.Startup {
			if s.SkippedReason != "" {
				_, _ = fmt.Fprintf(ew, "  • %-20s [%-5s] skipped (%s)\n", s.Target, s.Mode, s.SkippedReason)
				continue
			}
			if s.OverheadVsBaselineMs == nil {
				_, _ = fmt.Fprintf(ew, "  • %-20s [%-5s] %7.2f / %7.2f / %7.2f ms (baseline skipped, n=%d)\n",
					s.Target, s.Mode, s.MedianMs, s.MinMs, s.MaxMs, s.Runs)
				continue
			}
			_, _ = fmt.Fprintf(ew, "  • %-20s [%-5s] %7.2f / %7.2f / %7.2f ms (%+.2f ms vs baseline, n=%d)\n",
				s.Target, s.Mode, s.MedianMs, s.MinMs, s.MaxMs, *s.OverheadVsBaselineMs, s.Runs)
		}
	}

	if len(r.Workload) > 0 {
		_, _ = fmt.Fprintf(ew, "\nWorkload Throughput (%s):\n", r.BenchCmd)
		for _, row := range r.Workload {
			if row.SkippedReason != "" {
				_, _ = fmt.Fprintf(ew, "  • %-20s [%-5s] skipped (%s)\n", row.Target, row.Mode, row.SkippedReason)
				continue
			}
			if row.SpeedupVsBaseline == nil {
				_, _ = fmt.Fprintf(ew, "  • %-20s [%-5s] %7.2f ms median | %7.2f runs/s | (baseline skipped, n=%d)\n",
					row.Target, row.Mode, row.MedianMs, row.RunsPerSec, row.Runs)
				continue
			}
			_, _ = fmt.Fprintf(ew, "  • %-20s [%-5s] %7.2f ms median | %7.2f runs/s | %.2fx baseline (n=%d)\n",
				row.Target, row.Mode, row.MedianMs, row.RunsPerSec, *row.SpeedupVsBaseline, row.Runs)
		}
	}

	_, _ = fmt.Fprintln(ew, "\nSummary:")
	_, _ = fmt.Fprintf(ew, "  • Smallest container: %s (%d B, %.1f%% savings vs Format v2)\n",
		r.Summary.SmallestContainerID, r.Summary.SmallestSizeBytes, r.Summary.SmallestSavingsVsV2Pct)
	_, _ = fmt.Fprintf(ew, "  • Format v3 (--prune-redundant): %.1f%% savings vs Format v2, %d tier(s) pruned\n",
		r.Summary.V3SavingsVsV2Pct, r.Summary.PrunedTierCount)
	if !r.ExecSkipped {
		if r.Summary.WarmCacheOverheadMs != nil {
			_, _ = fmt.Fprintf(ew, "  • Warm-cache startup overhead: %+.2f ms vs raw baseline\n", *r.Summary.WarmCacheOverheadMs)
		} else {
			_, _ = fmt.Fprintln(ew, "  • Warm-cache startup overhead: n/a (baseline skipped)")
		}
	}
	if r.Summary.BestTierLevel != "" {
		_, _ = fmt.Fprintf(ew, "  • Fastest host-compatible tier: %s (%.2fx vs %s)\n",
			r.Summary.BestTierLevel, r.Summary.BestTierSpeedup, r.BaselineLevel)
	}
	return ew.err
}
