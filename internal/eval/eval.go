package eval

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nodewright/microfat/internal/codec"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/microarch"
	"github.com/nodewright/microfat/internal/pack"
)

const (
	// DefaultStartupRuns is the default number of startup timing samples per target/mode.
	DefaultStartupRuns = 5
	// MaxStartupRuns bounds startup timing samples to keep eval fast and predictable.
	MaxStartupRuns = 100
	// DefaultBenchRuns is the default number of workload benchmark samples per target.
	DefaultBenchRuns = 3
	// MaxBenchRuns bounds workload benchmark samples per target.
	MaxBenchRuns = 50
	// DefaultTimeout is the default per-invocation timeout for startup and benchmark runs.
	DefaultTimeout = 30 * time.Second

	containerIDV2       = "format_v2"
	containerIDV3       = "format_v3"
	containerIDV3Pruned = "format_v3_pruned"

	modeRaw   = "raw"
	modeMemfd = "memfd"
	modeCache = "cache"

	percentScale   = 100.0
	evalTempDirMod = 0o700
	evalCacheMod   = 0o700
)

// Options configures a single-command microfat ROI evaluation.
type Options struct {
	TargetOS          string
	TargetArch        string
	StubPath          string
	Variants          map[string]string
	BaselineLevel     string
	Profile           string
	Compression       string
	CompressionLevel  string
	StartupArgs       []string
	StartupRuns       int
	BenchCmd          string
	BenchRuns         int
	Timeout           time.Duration
	SkipExec          bool
	SkipELFValidation bool
	HostInfo          *microarch.Info
	Runner            CommandRunner
	LogWriter         io.Writer
}

// VariantSizeReport captures raw size and host compatibility for one input ELF tier.
type VariantSizeReport struct {
	Level          string `json:"level"`
	Path           string `json:"path"`
	RawBytes       int64  `json:"raw_bytes"`
	HostCompatible bool   `json:"host_compatible"`
	SkippedReason  string `json:"skipped_reason,omitempty"`
}

// PrunedVariantReport records a higher Format v3 tier statically aliased by --prune-redundant.
type PrunedVariantReport struct {
	Level              string `json:"level"`
	AliasedTo          string `json:"aliased_to"`
	UniqueBlocksBefore int    `json:"unique_blocks_before"`
}

// ContainerReport captures packaged size, deduplication, and pruning metrics for one format configuration.
type ContainerReport struct {
	ID                 string                `json:"id"`
	Label              string                `json:"label"`
	FormatVersion      int                   `json:"format_version"`
	PruneRedundant     bool                  `json:"prune_redundant"`
	SizeBytes          int64                 `json:"size_bytes"`
	RatioVsBaseline    float64               `json:"ratio_vs_baseline"`
	RatioVsSumRaw      float64               `json:"ratio_vs_sum_raw"`
	DeltaVsV2Bytes     int64                 `json:"delta_vs_v2_bytes"`
	DeltaVsV2Pct       float64               `json:"delta_vs_v2_pct"`
	UniqueBlocks       int                   `json:"unique_blocks,omitempty"`
	TotalBlocks        int                   `json:"total_blocks,omitempty"`
	DeduplicatedBlocks int                   `json:"deduplicated_blocks,omitempty"`
	PrunedVariants     []PrunedVariantReport `json:"pruned_variants,omitempty"`
}

// StartupReport captures startup latency summary for one target and execution mode.
type StartupReport struct {
	Target               string   `json:"target"`
	Mode                 string   `json:"mode"`
	Runs                 int      `json:"runs"`
	MedianMs             float64  `json:"median_ms"`
	MinMs                float64  `json:"min_ms"`
	MaxMs                float64  `json:"max_ms"`
	OverheadVsBaselineMs *float64 `json:"overhead_vs_baseline_ms,omitempty"`
	SkippedReason        string   `json:"skipped_reason,omitempty"`
}

// WorkloadReport captures throughput and latency summary for a user-supplied --bench-cmd.
type WorkloadReport struct {
	Target            string   `json:"target"`
	Mode              string   `json:"mode"`
	Runs              int      `json:"runs"`
	MedianMs          float64  `json:"median_ms"`
	MinMs             float64  `json:"min_ms"`
	MaxMs             float64  `json:"max_ms"`
	RunsPerSec        float64  `json:"runs_per_sec"`
	SpeedupVsBaseline *float64 `json:"speedup_vs_baseline,omitempty"`
	SkippedReason     string   `json:"skipped_reason,omitempty"`
}

// SummaryReport provides headline ROI recommendations derived from the evaluation.
type SummaryReport struct {
	SmallestContainerID    string   `json:"smallest_container_id"`
	SmallestSizeBytes      int64    `json:"smallest_size_bytes"`
	SmallestSavingsVsV2Pct float64  `json:"smallest_savings_vs_v2_pct"`
	V3SavingsVsV2Pct       float64  `json:"v3_savings_vs_v2_pct"`
	PrunedTierCount        int      `json:"pruned_tier_count"`
	WarmCacheOverheadMs    *float64 `json:"warm_cache_overhead_ms,omitempty"`
	BestTierLevel          string   `json:"best_tier_level,omitempty"`
	BestTierSpeedup        float64  `json:"best_tier_speedup,omitempty"`
}

// Report aggregates bundle size, startup latency, and optional workload throughput results.
type Report struct {
	Host             microarch.Info      `json:"host"`
	TargetOS         string              `json:"target_os"`
	TargetArch       string              `json:"target_arch"`
	BaselineLevel    string              `json:"baseline_level"`
	StubEngine       string              `json:"stub_engine"`
	Variants         []VariantSizeReport `json:"variants"`
	SumRawBytes      int64               `json:"sum_raw_bytes"`
	BaselineRawBytes int64               `json:"baseline_raw_bytes"`
	Containers       []ContainerReport   `json:"containers"`
	ExecSkipped      bool                `json:"exec_skipped"`
	Startup          []StartupReport     `json:"startup,omitempty"`
	BenchCmd         string              `json:"bench_cmd,omitempty"`
	Workload         []WorkloadReport    `json:"workload,omitempty"`
	Summary          SummaryReport       `json:"summary"`
}

type validatedConfig struct {
	host        microarch.Info
	targetOS    string
	targetArch  string
	levels      []string
	variants    map[string]string
	baseline    string
	startupRuns int
	benchRuns   int
	benchTokens []string
	runner      CommandRunner
	logW        io.Writer
}

func validateOptions(opts Options) (*validatedConfig, error) {
	host := microarch.Detect()
	if opts.HostInfo != nil {
		host = *opts.HostInfo
	}
	targetOS, err := pack.NormalizeTargetOS(opts.TargetOS)
	if err != nil {
		return nil, err
	}
	targetArch := opts.TargetArch
	if targetArch == "" {
		targetArch = host.Arch
	}
	targetArch, err = pack.NormalizeTargetArch(targetArch)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.StubPath) == "" {
		return nil, pack.ErrStubMissing
	}
	if len(opts.Variants) == 0 {
		return nil, pack.ErrNoVariantsSpecified
	}

	normVariants := make(map[string]string, len(opts.Variants))
	levels := make([]string, 0, len(opts.Variants))
	for lvl, path := range opts.Variants {
		if microarch.Rank(targetArch, lvl) < 0 {
			return nil, fmt.Errorf("%w: unrecognized level %q for arch %s", pack.ErrInvalidVariant, lvl, targetArch)
		}
		norm := format.NormalizeVariant(lvl)
		if _, dup := normVariants[norm]; dup {
			return nil, fmt.Errorf("%w: duplicate normalized level %q", pack.ErrDuplicateVariant, norm)
		}
		absPath, absErr := filepath.Abs(filepath.Clean(path))
		if absErr != nil {
			return nil, fmt.Errorf("resolving variant path %q: %w", path, absErr)
		}
		normVariants[norm] = absPath
		levels = append(levels, norm)
	}
	slices.SortFunc(levels, func(a, b string) int {
		return microarch.Compare(targetArch, a, b)
	})

	baseline := levels[0]
	if opts.BaselineLevel != "" {
		normBase := format.NormalizeVariant(opts.BaselineLevel)
		if _, ok := normVariants[normBase]; !ok {
			return nil, fmt.Errorf("%w: baseline level %q is not among supplied variants", pack.ErrInvalidVariant, opts.BaselineLevel)
		}
		baseline = normBase
	}

	startupRuns, benchRuns, timeout, err := validateRunCounts(opts)
	if err != nil {
		return nil, err
	}

	var benchTokens []string
	if strings.TrimSpace(opts.BenchCmd) != "" {
		benchTokens, err = SplitCommandTemplate(opts.BenchCmd)
		if err != nil {
			return nil, err
		}
	}
	if !opts.SkipExec && (host.OS != targetOS || host.Arch != targetArch) {
		return nil, fmt.Errorf(
			"cannot execute %s/%s binaries on %s/%s host (rerun with --skip-exec for size-only evaluation)",
			targetOS, targetArch, host.OS, host.Arch)
	}

	if err := codec.ValidateCompression(opts.Profile, opts.Compression, opts.CompressionLevel); err != nil {
		return nil, fmt.Errorf("invalid compression options: %w", err)
	}

	runner := opts.Runner
	if runner == nil {
		runner = execCommandRunner{timeout: timeout}
	}
	logW := opts.LogWriter
	if logW == nil {
		logW = io.Discard
	}

	return &validatedConfig{
		host:        host,
		targetOS:    targetOS,
		targetArch:  targetArch,
		levels:      levels,
		variants:    normVariants,
		baseline:    baseline,
		startupRuns: startupRuns,
		benchRuns:   benchRuns,
		benchTokens: benchTokens,
		runner:      runner,
		logW:        logW,
	}, nil
}

func validateRunCounts(opts Options) (int, int, time.Duration, error) {
	startupRuns := opts.StartupRuns
	if startupRuns == 0 {
		startupRuns = DefaultStartupRuns
	}
	if startupRuns < 1 || startupRuns > MaxStartupRuns {
		return 0, 0, 0, fmt.Errorf("startup-runs must be between 1 and %d (got %d)", MaxStartupRuns, startupRuns)
	}
	benchRuns := opts.BenchRuns
	if benchRuns == 0 {
		benchRuns = DefaultBenchRuns
	}
	if benchRuns < 1 || benchRuns > MaxBenchRuns {
		return 0, 0, 0, fmt.Errorf("bench-runs must be between 1 and %d (got %d)", MaxBenchRuns, benchRuns)
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	if timeout < 0 {
		return 0, 0, 0, fmt.Errorf("timeout must be positive (got %s)", timeout)
	}
	return startupRuns, benchRuns, timeout, nil
}

// Run packs the supplied variants into Format v2, Format v3, and Format v3 --prune-redundant
// containers inside a temporary directory and optionally benchmarks startup and workload throughput.
func Run(ctx context.Context, opts Options) (*Report, error) {
	cfg, err := validateOptions(opts)
	if err != nil {
		return nil, err
	}

	tmpDir, err := os.MkdirTemp("", "microfat-eval-*")
	if err != nil {
		return nil, fmt.Errorf("creating eval temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	// #nosec G302 -- owner-only 0o700 temporary directory
	if err := os.Chmod(tmpDir, evalTempDirMod); err != nil {
		return nil, fmt.Errorf("securing eval temp dir: %w", err)
	}

	rep := &Report{
		Host:          cfg.host,
		TargetOS:      cfg.targetOS,
		TargetArch:    cfg.targetArch,
		BaselineLevel: cfg.baseline,
		StubEngine:    format.DetectStubEngine(opts.StubPath),
		ExecSkipped:   opts.SkipExec,
		BenchCmd:      strings.TrimSpace(opts.BenchCmd),
	}

	for _, lvl := range cfg.levels {
		fi, statErr := os.Stat(filepath.Clean(cfg.variants[lvl]))
		if statErr != nil {
			return nil, fmt.Errorf("stat variant %s: %w", lvl, statErr)
		}
		if fi.Size() <= 0 {
			return nil, fmt.Errorf("variant %s (%s) must be non-empty", lvl, cfg.variants[lvl])
		}
		compat := isHostCompatible(cfg.host, cfg.targetOS, cfg.targetArch, lvl)
		skipped := ""
		if !compat {
			skipped = hostIncompatibleReason(cfg.host, cfg.targetOS, cfg.targetArch, lvl)
		}
		rep.Variants = append(rep.Variants, VariantSizeReport{
			Level:          lvl,
			Path:           cfg.variants[lvl],
			RawBytes:       fi.Size(),
			HostCompatible: compat,
			SkippedReason:  skipped,
		})
		rep.SumRawBytes += fi.Size()
		if lvl == cfg.baseline {
			rep.BaselineRawBytes = fi.Size()
		}
	}

	containerPaths, err := packEvalContainers(ctx, tmpDir, opts, cfg, rep)
	if err != nil {
		return nil, err
	}

	if !opts.SkipExec {
		if err := measureStartupSuite(ctx, tmpDir, opts.StartupArgs, cfg, containerPaths, rep); err != nil {
			return nil, err
		}
		if len(cfg.benchTokens) > 0 {
			if err := measureWorkloadSuite(ctx, tmpDir, cfg, containerPaths, rep); err != nil {
				return nil, err
			}
		}
	}

	populateSummary(rep)
	return rep, nil
}

type containerSpec struct {
	id    string
	label string
	ver   int
	prune bool
}

func evalContainerSpecs() []containerSpec {
	return []containerSpec{
		{id: containerIDV2, label: "Format v2", ver: format.FormatVersion2, prune: false},
		{id: containerIDV3, label: "Format v3", ver: format.FormatVersion3, prune: false},
		{id: containerIDV3Pruned, label: "Format v3 (--prune-redundant)", ver: format.FormatVersion3, prune: true},
	}
}

func floatPtr(v float64) *float64 {
	return &v
}

func normalizeZero(v float64) float64 {
	if v == 0 {
		return 0
	}
	return v
}

func isHostCompatible(host microarch.Info, targetOS, targetArch, level string) bool {
	return host.OS == targetOS && host.Arch == targetArch && microarch.TierSatisfies(targetArch, level, host.Level)
}

func hostIncompatibleReason(host microarch.Info, targetOS, targetArch, level string) string {
	if host.OS != targetOS || host.Arch != targetArch {
		return fmt.Sprintf("requires %s/%s on %s/%s host", targetOS, targetArch, host.OS, host.Arch)
	}
	return fmt.Sprintf("requires %s %s > host %s", targetArch, level, host.Level)
}

func maybeOverhead(baseCompat bool, medianMs, baseMedianMs float64) *float64 {
	if !baseCompat {
		return nil
	}
	return floatPtr(normalizeZero(medianMs - baseMedianMs))
}

func packEvalContainers(
	ctx context.Context,
	tmpDir string,
	opts Options,
	cfg *validatedConfig,
	rep *Report,
) (map[string]string, error) {
	paths := make(map[string]string, len(evalContainerSpecs()))
	var v2Size int64

	for _, spec := range evalContainerSpecs() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		_, _ = fmt.Fprintf(cfg.logW, "[eval] Packing %s...\n", spec.label)
		outPath := filepath.Join(tmpDir, spec.id)
		packOpts := pack.DefaultOptions()
		packOpts.StubPath = opts.StubPath
		packOpts.OutputPath = outPath
		packOpts.AppName = "microfat-eval"
		packOpts.TargetOS = cfg.targetOS
		packOpts.TargetArch = cfg.targetArch
		packOpts.Variants = cfg.variants
		packOpts.Profile = opts.Profile
		packOpts.Compression = opts.Compression
		packOpts.CompressionLevel = opts.CompressionLevel
		packOpts.FormatVersion = spec.ver
		packOpts.V3PruneRedundant = spec.prune
		packOpts.SkipELFValidation = opts.SkipELFValidation
		packOpts.WarnFunc = func(format string, args ...any) {
			_, _ = fmt.Fprintf(cfg.logW, "[eval] warning: "+format+"\n", args...)
		}

		var pruneRep *pack.V3PruneReport
		packOpts.V3PruneReportCallback = func(r *pack.V3PruneReport) { pruneRep = r }

		idx, err := pack.Pack(packOpts)
		if err != nil {
			return nil, fmt.Errorf("packing %s: %w", spec.label, err)
		}
		fi, err := os.Stat(outPath)
		if err != nil {
			return nil, fmt.Errorf("stat packed %s: %w", spec.label, err)
		}
		if spec.id == containerIDV2 {
			v2Size = fi.Size()
		}
		diag := idx.Diagnostics()
		var ratioVsBaseline, ratioVsSumRaw float64
		if rep.BaselineRawBytes > 0 {
			ratioVsBaseline = float64(fi.Size()) / float64(rep.BaselineRawBytes)
		}
		if rep.SumRawBytes > 0 {
			ratioVsSumRaw = float64(fi.Size()) / float64(rep.SumRawBytes)
		}
		cr := ContainerReport{
			ID:                 spec.id,
			Label:              spec.label,
			FormatVersion:      spec.ver,
			PruneRedundant:     spec.prune,
			SizeBytes:          fi.Size(),
			RatioVsBaseline:    ratioVsBaseline,
			RatioVsSumRaw:      ratioVsSumRaw,
			DeltaVsV2Bytes:     fi.Size() - v2Size,
			UniqueBlocks:       diag.UniqueBlockCount,
			TotalBlocks:        diag.TotalBlockCount,
			DeduplicatedBlocks: diag.DeduplicatedBlockCount,
		}
		if v2Size > 0 {
			cr.DeltaVsV2Pct = normalizeZero(float64(cr.DeltaVsV2Bytes) / float64(v2Size) * percentScale)
		}
		if pruneRep != nil {
			for _, a := range pruneRep.Aliased {
				cr.PrunedVariants = append(cr.PrunedVariants, PrunedVariantReport{
					Level:              a.Level,
					AliasedTo:          a.AliasedTo,
					UniqueBlocksBefore: a.UniqueBlocksBefore,
				})
			}
		}
		rep.Containers = append(rep.Containers, cr)
		paths[spec.id] = outPath
	}
	return paths, nil
}

func makeTempCacheDir(parent, name string) (string, error) {
	dir := filepath.Join(parent, name)
	if err := os.MkdirAll(dir, evalCacheMod); err != nil {
		return "", fmt.Errorf("creating temp cache dir %s: %w", dir, err)
	}
	return dir, nil
}

func measureStartupSuite(
	ctx context.Context,
	tmpDir string,
	startupArgs []string,
	cfg *validatedConfig,
	containerPaths map[string]string,
	rep *Report,
) error {
	baseEnv := baseEvalEnv()
	var baseMedianMs float64

	baseCompat := isHostCompatible(cfg.host, cfg.targetOS, cfg.targetArch, cfg.baseline)
	if !baseCompat {
		rep.Startup = append(rep.Startup, StartupReport{
			Target:        cfg.baseline,
			Mode:          modeRaw,
			SkippedReason: hostIncompatibleReason(cfg.host, cfg.targetOS, cfg.targetArch, cfg.baseline),
		})
	} else {
		_, _ = fmt.Fprintf(cfg.logW, "[eval] Measuring raw %s startup (%d runs)...\n", cfg.baseline, cfg.startupRuns)
		row, err := runStartupSamples(
			ctx, cfg.runner, cfg.baseline, modeRaw, cfg.variants[cfg.baseline], startupArgs, baseEnv, cfg.startupRuns,
		)
		if err != nil {
			return err
		}
		baseMedianMs = row.MedianMs
		row.OverheadVsBaselineMs = floatPtr(0)
		rep.Startup = append(rep.Startup, row)
	}

	highest := highestCompatibleLevel(rep.Variants)
	if highest != "" && highest != cfg.baseline {
		_, _ = fmt.Fprintf(cfg.logW, "[eval] Measuring raw %s startup (%d runs)...\n", highest, cfg.startupRuns)
		row, err := runStartupSamples(
			ctx, cfg.runner, highest, modeRaw, cfg.variants[highest], startupArgs, baseEnv, cfg.startupRuns,
		)
		if err != nil {
			return err
		}
		row.OverheadVsBaselineMs = maybeOverhead(baseCompat, row.MedianMs, baseMedianMs)
		rep.Startup = append(rep.Startup, row)
	}

	hasCompat := highest != ""
	for _, spec := range evalContainerSpecs() {
		if !hasCompat {
			rep.Startup = append(rep.Startup,
				StartupReport{Target: spec.id, Mode: modeMemfd, SkippedReason: "no host-compatible variant available"},
				StartupReport{Target: spec.id, Mode: modeCache, SkippedReason: "no host-compatible variant available"},
			)
			continue
		}
		coldDir, err := makeTempCacheDir(tmpDir, "cold-"+spec.id)
		if err != nil {
			return err
		}
		memfdEnv := overrideEnv(baseEnv, map[string]string{
			"MICROFAT_EXEC_MODE": modeMemfd,
			"MICROFAT_CACHE_DIR": coldDir,
			"XDG_CACHE_HOME":     coldDir,
		})
		_, _ = fmt.Fprintf(cfg.logW, "[eval] Measuring %s cold memfd startup (%d runs)...\n", spec.id, cfg.startupRuns)
		coldRow, err := runStartupSamples(
			ctx, cfg.runner, spec.id, modeMemfd, containerPaths[spec.id], startupArgs, memfdEnv, cfg.startupRuns,
		)
		if err != nil {
			return err
		}
		coldRow.OverheadVsBaselineMs = maybeOverhead(baseCompat, coldRow.MedianMs, baseMedianMs)
		rep.Startup = append(rep.Startup, coldRow)

		warmDir, err := makeTempCacheDir(tmpDir, "warm-"+spec.id)
		if err != nil {
			return err
		}
		cacheEnv := overrideEnv(baseEnv, map[string]string{
			"MICROFAT_EXEC_MODE": modeCache,
			"MICROFAT_CACHE_DIR": warmDir,
			"XDG_CACHE_HOME":     warmDir,
		})
		if _, err := cfg.runner.Run(ctx, containerPaths[spec.id], startupArgs, cacheEnv); err != nil {
			return fmt.Errorf("prewarming %s cache: %w", spec.id, err)
		}
		_, _ = fmt.Fprintf(cfg.logW, "[eval] Measuring %s warm cache startup (%d runs)...\n", spec.id, cfg.startupRuns)
		warmRow, err := runStartupSamples(
			ctx, cfg.runner, spec.id, modeCache, containerPaths[spec.id], startupArgs, cacheEnv, cfg.startupRuns,
		)
		if err != nil {
			return err
		}
		warmRow.OverheadVsBaselineMs = maybeOverhead(baseCompat, warmRow.MedianMs, baseMedianMs)
		rep.Startup = append(rep.Startup, warmRow)
	}
	return nil
}

func highestCompatibleLevel(variants []VariantSizeReport) string {
	best := ""
	for _, v := range variants {
		if v.HostCompatible {
			best = v.Level
		}
	}
	return best
}

func runStartupSamples(
	ctx context.Context,
	runner CommandRunner,
	target, mode, bin string,
	args, env []string,
	runs int,
) (StartupReport, error) {
	samples := make([]time.Duration, 0, runs)
	for range runs {
		d, err := runner.Run(ctx, bin, args, env)
		if err != nil {
			return StartupReport{}, err
		}
		samples = append(samples, d)
	}
	med, minMs, maxMs := computeTimingStats(samples)
	return StartupReport{
		Target:   target,
		Mode:     mode,
		Runs:     runs,
		MedianMs: med,
		MinMs:    minMs,
		MaxMs:    maxMs,
	}, nil
}

func measureWorkloadSuite(
	ctx context.Context,
	tmpDir string,
	cfg *validatedConfig,
	containerPaths map[string]string,
	rep *Report,
) error {
	baseEnv := baseEvalEnv()
	var baseMedianMs float64

	for _, v := range rep.Variants {
		if !v.HostCompatible {
			rep.Workload = append(rep.Workload, WorkloadReport{
				Target:        v.Level,
				Mode:          modeRaw,
				SkippedReason: v.SkippedReason,
			})
			continue
		}
		_, _ = fmt.Fprintf(cfg.logW, "[eval] Benchmarking raw %s workload (%d runs)...\n", v.Level, cfg.benchRuns)
		row, err := runWorkloadSamples(ctx, cfg.runner, v.Level, modeRaw, v.Path, cfg.benchTokens, baseEnv, cfg.benchRuns)
		if err != nil {
			return err
		}
		if v.Level == cfg.baseline {
			baseMedianMs = row.MedianMs
		}
		rep.Workload = append(rep.Workload, row)
	}

	hasCompat := highestCompatibleLevel(rep.Variants) != ""
	for _, spec := range evalContainerSpecs() {
		if !hasCompat {
			rep.Workload = append(rep.Workload, WorkloadReport{
				Target:        spec.id,
				Mode:          modeCache,
				SkippedReason: "no host-compatible variant available",
			})
			continue
		}
		warmDir, err := makeTempCacheDir(tmpDir, "bench-"+spec.id)
		if err != nil {
			return err
		}
		cacheEnv := overrideEnv(baseEnv, map[string]string{
			"MICROFAT_EXEC_MODE": modeCache,
			"MICROFAT_CACHE_DIR": warmDir,
			"XDG_CACHE_HOME":     warmDir,
		})
		_, _ = fmt.Fprintf(cfg.logW, "[eval] Benchmarking %s warm cache workload (%d runs)...\n", spec.id, cfg.benchRuns)
		row, err := runWorkloadSamples(
			ctx, cfg.runner, spec.id, modeCache, containerPaths[spec.id], cfg.benchTokens, cacheEnv, cfg.benchRuns,
		)
		if err != nil {
			return err
		}
		rep.Workload = append(rep.Workload, row)
	}

	if baseMedianMs > 0 {
		for i := range rep.Workload {
			if rep.Workload[i].MedianMs > 0 && rep.Workload[i].SkippedReason == "" {
				rep.Workload[i].SpeedupVsBaseline = floatPtr(baseMedianMs / rep.Workload[i].MedianMs)
			}
		}
	}
	return nil
}

func runWorkloadSamples(
	ctx context.Context,
	runner CommandRunner,
	target, mode, bin string,
	tokens, env []string,
	runs int,
) (WorkloadReport, error) {
	cmdPath, cmdArgs := ExpandCommandTemplate(tokens, bin)
	// Warmup run (also primes warm cache directory for container targets).
	if _, err := runner.Run(ctx, cmdPath, cmdArgs, env); err != nil {
		return WorkloadReport{}, fmt.Errorf("workload warmup for %s: %w", target, err)
	}
	samples := make([]time.Duration, 0, runs)
	for range runs {
		d, err := runner.Run(ctx, cmdPath, cmdArgs, env)
		if err != nil {
			return WorkloadReport{}, err
		}
		samples = append(samples, d)
	}
	med, minMs, maxMs := computeTimingStats(samples)
	rps := 0.0
	if med > 0 {
		rps = msPerSecond / med
	}
	return WorkloadReport{
		Target:     target,
		Mode:       mode,
		Runs:       runs,
		MedianMs:   med,
		MinMs:      minMs,
		MaxMs:      maxMs,
		RunsPerSec: rps,
	}, nil
}

func populateSummary(rep *Report) {
	if len(rep.Containers) == 0 {
		return
	}
	smallest := rep.Containers[0]
	for _, c := range rep.Containers {
		if c.SizeBytes < smallest.SizeBytes {
			smallest = c
		}
		if c.ID == containerIDV3Pruned {
			rep.Summary.PrunedTierCount = len(c.PrunedVariants)
			rep.Summary.V3SavingsVsV2Pct = normalizeZero(-c.DeltaVsV2Pct)
		}
	}
	rep.Summary.SmallestContainerID = smallest.ID
	rep.Summary.SmallestSizeBytes = smallest.SizeBytes
	rep.Summary.SmallestSavingsVsV2Pct = normalizeZero(-smallest.DeltaVsV2Pct)

	for _, s := range rep.Startup {
		if s.Target == smallest.ID && s.Mode == modeCache && s.SkippedReason == "" {
			if s.OverheadVsBaselineMs != nil {
				rep.Summary.WarmCacheOverheadMs = s.OverheadVsBaselineMs
			}
			break
		}
	}
	var bestSpeedup float64
	var bestTier string
	for _, w := range rep.Workload {
		if w.Mode == modeRaw && w.SkippedReason == "" && w.SpeedupVsBaseline != nil && *w.SpeedupVsBaseline > bestSpeedup {
			bestSpeedup = *w.SpeedupVsBaseline
			bestTier = w.Target
		}
	}
	if bestTier != "" {
		rep.Summary.BestTierLevel = bestTier
		rep.Summary.BestTierSpeedup = bestSpeedup
	}
}
