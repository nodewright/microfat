package main

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nodewright/microfat/internal/builder"
	"github.com/nodewright/microfat/internal/eval"
	"github.com/nodewright/microfat/internal/microarch"
	"github.com/nodewright/microfat/internal/pack"
	"github.com/spf13/cobra"
)

func newEvalCmd() *cobra.Command {
	var (
		rawVariants      []string
		variantDir       string
		targetArch       string
		baselineLevel    string
		stubPath         string
		stubProfile      string
		profile          string
		compression      string
		compressionLevel string
		startupArgs      []string
		startupRuns      int
		benchCmd         string
		benchRuns        int
		timeout          time.Duration
		skipExec         bool
		jsonOutput       bool
	)

	cmd := &cobra.Command{
		Use:   "eval (-v <level>=<path> ... | --variant-dir <dir>) [flags]",
		Short: "Evaluate microarchitecture variants across Format v2, Format v3, and pruned Format v3",
		Long: `eval packs supplied or auto-discovered Linux ELF variants into Format v2, Format v3,
and Format v3 (--prune-redundant) containers inside a temporary directory and reports bundle size,
deduplication, cold memfd / warm cache startup latency, and optional workload throughput.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := validateEvalFlags(
				cmd, startupRuns, benchRuns, timeout, benchCmd, baselineLevel, stubPath, stubProfile,
			); err != nil {
				return err
			}
			host := microarch.Detect()
			if targetArch == "" {
				targetArch = host.Arch
			}
			normArch, err := pack.NormalizeTargetArch(targetArch)
			if err != nil {
				return err
			}
			if err := validateEvalVariantFlags(cmd, variantDir, rawVariants); err != nil {
				return err
			}
			actualStub, err := builder.ResolveStubWithOptions(builder.ResolveStubOptions{
				CLIStub:    stubPath,
				CLIProfile: stubProfile,
				TargetArch: normArch,
				WarnFunc:   cmdWarnFunc(cmd),
			})
			if err != nil {
				return fmt.Errorf("launcher stub resolution failed: %w", err)
			}
			variants, err := resolveEvalVariants(cmd, variantDir, rawVariants, normArch, actualStub)
			if err != nil {
				return err
			}

			logW := cmd.ErrOrStderr()
			if !jsonOutput && stubPath == "" {
				_, _ = fmt.Fprintf(logW, "Using auto-discovered launcher stub: %s\n", actualStub)
			}

			rep, err := eval.Run(cmd.Context(), eval.Options{
				TargetOS:         "linux",
				TargetArch:       normArch,
				StubPath:         actualStub,
				Variants:         variants,
				BaselineLevel:    baselineLevel,
				Profile:          profile,
				Compression:      compression,
				CompressionLevel: compressionLevel,
				StartupArgs:      startupArgs,
				StartupRuns:      startupRuns,
				BenchCmd:         benchCmd,
				BenchRuns:        benchRuns,
				Timeout:          timeout,
				SkipExec:         skipExec,
				LogWriter:        logW,
			})
			if err != nil {
				return err
			}
			if jsonOutput {
				if err := json.MarshalWrite(cmd.OutOrStdout(), rep, jsontext.WithIndent("  ")); err != nil {
					return fmt.Errorf("encoding json: %w", err)
				}
				_, _ = fmt.Fprintln(cmd.OutOrStdout())
				return nil
			}
			return eval.RenderText(cmd.OutOrStdout(), rep)
		},
	}

	cmd.Flags().StringArrayVarP(&rawVariants, "variant", "v", nil,
		"Variant mapping in <level>=<path> format (e.g. -v v1=dist/app_v1 -v v3=dist/app_v3)")
	cmd.Flags().StringVar(&variantDir, "variant-dir", "",
		"Directory to auto-discover Linux ELF variants (mutually exclusive with --variant)")
	cmd.Flags().StringVar(&targetArch, "arch", "", "Target architecture (defaults to host architecture)")
	cmd.Flags().StringVar(&baselineLevel, "baseline", "", "Baseline tier for ratios and speedups (defaults to lowest tier)")
	cmd.Flags().StringVar(&stubPath, "stub", "", "Path to microfat launcher stub binary")
	cmd.Flags().StringVar(&stubProfile, "stub-profile", "", "Launcher stub profile: minimal (default) or full")
	cmd.Flags().StringVar(&profile, "profile", "", "Compression profile preset: latency, balanced, size")
	cmd.Flags().StringVar(&compression, "compression", "", "Compression algorithm: lz4, zstd, none")
	cmd.Flags().StringVar(&compressionLevel, "compression-level", "", "Compression level override")
	cmd.Flags().StringArrayVar(&startupArgs, "startup-args", nil,
		"Repeatable argument passed to each binary during startup latency probes (one argument per flag)")
	cmd.Flags().IntVar(&startupRuns, "startup-runs", eval.DefaultStartupRuns, "Number of startup latency samples per target/mode")
	cmd.Flags().StringVar(&benchCmd, "bench-cmd", "", "Optional command template containing {bin} for workload throughput comparison")
	cmd.Flags().IntVar(&benchRuns, "bench-runs", eval.DefaultBenchRuns, "Number of workload benchmark samples per target")
	cmd.Flags().DurationVar(&timeout, "timeout", eval.DefaultTimeout, "Per-invocation timeout for startup and workload runs")
	cmd.Flags().BoolVar(&skipExec, "skip-exec", false, "Measure container sizes and deduplication only without executing binaries")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Emit pure JSON report to stdout (logs routed to stderr)")
	return cmd
}

func validateEvalFlags(
	cmd *cobra.Command,
	startupRuns, benchRuns int,
	timeout time.Duration,
	benchCmd, baselineLevel, stubPath, stubProfile string,
) error {
	flags := cmd.Flags()
	if flags.Changed("startup-runs") && (startupRuns < 1 || startupRuns > eval.MaxStartupRuns) {
		return fmt.Errorf("flag --startup-runs must be between 1 and %d (got %d)", eval.MaxStartupRuns, startupRuns)
	}
	if flags.Changed("bench-runs") && (benchRuns < 1 || benchRuns > eval.MaxBenchRuns) {
		return fmt.Errorf("flag --bench-runs must be between 1 and %d (got %d)", eval.MaxBenchRuns, benchRuns)
	}
	if flags.Changed("timeout") && timeout <= 0 {
		return fmt.Errorf("flag --timeout must be positive (got %s)", timeout)
	}
	if flags.Changed("bench-cmd") && strings.TrimSpace(benchCmd) == "" {
		return errors.New("flag --bench-cmd cannot be empty")
	}
	if flags.Changed("baseline") && strings.TrimSpace(baselineLevel) == "" {
		return errors.New("flag --baseline cannot be empty")
	}
	if flags.Changed("stub") && strings.TrimSpace(stubPath) == "" {
		return errors.New("flag --stub cannot be empty")
	}
	if flags.Changed("stub-profile") && strings.TrimSpace(stubProfile) == "" {
		return errors.New("flag --stub-profile cannot be empty")
	}
	return nil
}

func validateEvalVariantFlags(cmd *cobra.Command, variantDir string, rawVariants []string) error {
	dirChanged := cmd.Flags().Changed("variant-dir")
	if dirChanged && strings.TrimSpace(variantDir) == "" {
		return errors.New("flag --variant-dir cannot be empty")
	}
	if dirChanged && len(rawVariants) > 0 {
		return errors.New("flag --variant-dir cannot be combined with --variant")
	}
	if !dirChanged && len(rawVariants) == 0 {
		return errors.New("either --variant or --variant-dir is required")
	}
	return nil
}

func resolveEvalVariants(
	cmd *cobra.Command,
	variantDir string,
	rawVariants []string,
	targetArch, stubPath string,
) (map[string]string, error) {
	if cmd.Flags().Changed("variant-dir") {
		res, err := pack.DiscoverVariants(pack.DiscoverOptions{
			Dir:          variantDir,
			TargetOS:     "linux",
			TargetArch:   targetArch,
			ExcludePaths: []string{stubPath},
		})
		if err != nil {
			return nil, fmt.Errorf("auto-discovering variants in %s: %w", variantDir, err)
		}
		return res.Variants, nil
	}
	return parseRawVariants(rawVariants)
}
