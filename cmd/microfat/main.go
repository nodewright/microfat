// Package main provides the microfat CLI developer and CI toolkit.
package main

import (
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	// #nosec G108 -- opt-in profiling endpoint explicitly controlled via --pprof-port / MICROFAT_PPROF_PORT
	_ "net/http/pprof"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nodewright/microfat/internal/builder"
	"github.com/nodewright/microfat/internal/codec"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/inputfile"
	"github.com/nodewright/microfat/internal/lifecycle"
	"github.com/nodewright/microfat/internal/microarch"
	"github.com/nodewright/microfat/internal/pack"
	"github.com/nodewright/microfat/internal/version"
	"github.com/spf13/cobra"
)

const (
	percentMultiplier            = 100.0
	keyValueParts                = 2
	defaultDirMode               = 0o750
	pprofHeaderTimeoutSec        = 3
	pprofReadHeaderTimeout       = pprofHeaderTimeoutSec * time.Second
	sourceDateEpochEnv           = pack.SourceDateEpochEnv
	creationDateUnavailable      = "unavailable"
	flagNameFormatVersion        = "format-version"
	flagNameV3ChunkSize          = "v3-chunk-size"
	flagNamePruneRedundant       = "prune-redundant"
	flagNamePruneMinUniqueBlocks = "prune-min-unique-blocks"
	flagNameFsVerity             = "fs-verity"
	// UTC RFC3339 dates have four-digit years, from 0000 through 9999.
	minCreationDateUnix int64 = -62167219200
	maxCreationDateUnix int64 = 253402300799
)

var exitFunc = os.Exit

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	rootCmd := newRootCmd()
	if err := rootCmd.ExecuteContext(ctx); err != nil {
		var updateErr updateCommandError
		if errors.As(err, &updateErr) {
			_, _ = fmt.Fprintln(rootCmd.ErrOrStderr(), "microfat update:", err)
			exitFunc(updateErr.code)
			return
		}
		exitFunc(1)
	}
}

func startPprofServer(ctx context.Context, port string, logWriter io.Writer) error {
	_, err := startPprofServerWithCleanup(ctx, port, logWriter)
	return err
}

func startPprofServerWithCleanup(ctx context.Context, port string, logWriter io.Writer) (func(), error) {
	addr := net.JoinHostPort("localhost", port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	_, _ = fmt.Fprintf(logWriter, "[microfat:pprof] serving pprof endpoints at http://%s/debug/pprof/\n", ln.Addr().String())
	server := &http.Server{
		ReadHeaderTimeout: pprofReadHeaderTimeout,
	}
	serverClosed := make(chan struct{})
	go func() {
		_ = server.Serve(ln)
		close(serverClosed)
	}()
	var closeOnce sync.Once
	cleanup := func() {
		closeOnce.Do(func() {
			_ = server.Close()
			_ = ln.Close()
			<-serverClosed
		})
	}
	if ctx != nil && ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				cleanup()
			case <-serverClosed:
			}
		}()
	}
	return cleanup, nil
}

func newRootCmd() *cobra.Command {
	var (
		showVersion        bool
		pprofPort          string
		pprofBlockRate     int
		pprofMutexFraction int
		pprofCleanup       func()
	)

	cmd := &cobra.Command{
		Use:   "microfat",
		Short: "Microfat - Dynamic CPU Microarchitecture Optimization and Packaging Tool",
		Long: `Microfat combines multiple microarchitecture-specific Go ELF binaries into a single,
self-dispatching fat executable with zero persistent process overhead and payload integrity verification.`,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			port := pprofPort
			if port == "" {
				port = os.Getenv("MICROFAT_PPROF_PORT")
			}
			blockRate := pprofBlockRate
			if blockRate == 0 {
				if envVal := os.Getenv("MICROFAT_PPROF_BLOCK_RATE"); envVal != "" {
					if parsed, err := strconv.Atoi(envVal); err == nil && parsed > 0 {
						blockRate = parsed
					}
				}
			}
			mutexFraction := pprofMutexFraction
			if mutexFraction == 0 {
				if envVal := os.Getenv("MICROFAT_PPROF_MUTEX_FRACTION"); envVal != "" {
					if parsed, err := strconv.Atoi(envVal); err == nil && parsed > 0 {
						mutexFraction = parsed
					}
				}
			}

			if blockRate > 0 {
				runtime.SetBlockProfileRate(blockRate)
			}
			if mutexFraction > 0 {
				runtime.SetMutexProfileFraction(mutexFraction)
			}

			if port != "" {
				cleanup, err := startPprofServerWithCleanup(cmd.Context(), port, cmd.ErrOrStderr())
				if err != nil {
					return fmt.Errorf("starting pprof server on port %s: %w", port, err)
				}
				if cmd.Context() == nil || cmd.Context().Done() == nil {
					pprofCleanup = cleanup
				}
			}
			return nil
		},
		PersistentPostRunE: func(cmd *cobra.Command, args []string) error {
			if pprofCleanup != nil {
				pprofCleanup()
				pprofCleanup = nil
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if showVersion {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), version.Info())
				return nil
			}
			return cmd.Help()
		},
	}

	cmd.Flags().BoolVarP(&showVersion, "version", "v", false, "Print version and build info")
	cmd.PersistentFlags().StringVar(&pprofPort, "pprof-port", "",
		"Port to run background pprof server (or via MICROFAT_PPROF_PORT env var)")
	cmd.PersistentFlags().IntVar(&pprofBlockRate, "pprof-block-rate", 0,
		"Block profile sampling rate (or via MICROFAT_PPROF_BLOCK_RATE env var)")
	cmd.PersistentFlags().IntVar(&pprofMutexFraction, "pprof-mutex-fraction", 0,
		"Mutex profile sampling fraction (or via MICROFAT_PPROF_MUTEX_FRACTION env var)")

	cmd.AddCommand(newDetectCmd())
	cmd.AddCommand(newInspectCmd())
	cmd.AddCommand(newVerifyCmd())
	cmd.AddCommand(newExtractCmd())
	cmd.AddCommand(newSbomCmd())
	cmd.AddCommand(newTrimCmd())
	cmd.AddCommand(newPackCmd())
	cmd.AddCommand(newPgoPackCmd())
	cmd.AddCommand(newPrewarmCmd())
	cmd.AddCommand(newCacheCmd())
	cmd.AddCommand(newDoctorCmd())
	cmd.AddCommand(newUpdateCmd())
	cmd.AddCommand(newEvalCmd())
	cmd.AddCommand(newBenchmarkCmd())

	return cmd
}

func newDetectCmd() *cobra.Command {
	var jsonOutput bool

	cmd := &cobra.Command{
		Use:   "detect",
		Short: "Detect host CPU microarchitecture level and features",
		RunE: func(cmd *cobra.Command, args []string) error {
			info := microarch.Detect()
			out := cmd.OutOrStdout()
			if jsonOutput {
				if err := json.MarshalWrite(out, info, jsontext.WithIndent("  ")); err != nil {
					return fmt.Errorf("encoding json: %w", err)
				}
				_, _ = fmt.Fprintln(out)
				return nil
			}

			_, _ = fmt.Fprintf(out, "OS:       %s\n", info.OS)
			_, _ = fmt.Fprintf(out, "Arch:     %s\n", info.Arch)
			_, _ = fmt.Fprintf(out, "Level:    %s\n", info.Level)
			_, _ = fmt.Fprintf(out, "Features: %s\n", strings.Join(info.Features, ", "))
			return nil
		},
	}

	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Output results in JSON format")
	return cmd
}

func newInspectCmd() *cobra.Command {
	var (
		jsonOutput    bool
		showBuildInfo bool
	)

	cmd := &cobra.Command{
		Use:     "inspect <binary>",
		Aliases: []string{"info"},
		Short:   "Inspect embedded variants and metadata inside a microfat binary",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := filepath.Clean(args[0])
			// #nosec G304 -- user-supplied binary path to inspect
			f, err := inputfile.Open(path)
			if err != nil {
				return fmt.Errorf("opening %s: %w", path, err)
			}
			defer func() { _ = f.Close() }()

			stat, err := f.Stat()
			if err != nil {
				return fmt.Errorf("stat %s: %w", path, err)
			}

			if !format.IsFatBinary(f, stat.Size()) {
				return fmt.Errorf("'%s' is not a valid microfat fat binary (missing magic trailer)", path)
			}

			idx, err := format.ReadTrailerAndIndex(f, stat.Size())
			if err != nil {
				return fmt.Errorf("reading binary manifest: %w", err)
			}

			var (
				buildInfoReport *pack.BinaryBuildInfo
				stubEngine      string
			)
			if showBuildInfo {
				buildInfoReport, err = pack.InspectBuildInfoWithIndex(f, stat.Size(), idx)
				if err != nil {
					return fmt.Errorf("inspecting embedded buildinfo: %w", err)
				}
				stubEngine = buildInfoReport.Stub.Engine
			} else {
				stubEngine = detectBoundedStubEngine(f, idx, stat.Size())
			}

			diag := idx.Diagnostics()
			if jsonOutput {
				out := struct {
					*format.Index
					ContainerFormat        string                         `json:"container_format"`
					StubEngine             string                         `json:"stub_engine"`
					TotalBlockCount        int                            `json:"total_block_count,omitempty,omitzero"`
					UniqueBlockCount       int                            `json:"unique_block_count,omitempty,omitzero"`
					DeduplicatedBlockCount int                            `json:"deduplicated_block_count,omitempty,omitzero"`
					ElfFilterVersion       string                         `json:"elffilter_version,omitempty"`
					VariantContributions   []format.V3VariantContribution `json:"variant_contributions,omitempty"`
					BuildInfo              *pack.BinaryBuildInfo          `json:"buildinfo,omitempty"`
				}{
					Index:                  idx,
					ContainerFormat:        diag.ContainerFormat,
					StubEngine:             stubEngine,
					TotalBlockCount:        diag.TotalBlockCount,
					UniqueBlockCount:       diag.UniqueBlockCount,
					DeduplicatedBlockCount: diag.DeduplicatedBlockCount,
					ElfFilterVersion:       diag.ElfFilterVersion,
					VariantContributions:   diag.VariantContributions,
					BuildInfo:              buildInfoReport,
				}
				if err := json.MarshalWrite(cmd.OutOrStdout(), out, jsontext.WithIndent("  ")); err != nil {
					return fmt.Errorf("encoding json: %w", err)
				}
				_, _ = fmt.Fprintln(cmd.OutOrStdout())
				return nil
			}

			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "Binary Path:       %s\n", path)
			_, _ = fmt.Fprintf(out, "App Name:          %s\n", idx.AppName)
			_, _ = fmt.Fprintf(out, "Format Version:    v%d (%s)\n", idx.Version, formatVersionName(idx.Version))
			_, _ = fmt.Fprintf(out, "Stub Engine:       %s\n", stubEngine)
			_, _ = fmt.Fprintf(out, "Target Platform:   %s/%s\n", idx.TargetOS, idx.TargetArch)
			_, _ = fmt.Fprintf(out, "Total Size:        %d bytes\n", stat.Size())
			if diag.UniqueBlockCount > 0 {
				_, _ = fmt.Fprintf(out, "Block Pool:        %d unique blocks / %d total extents (%d deduplicated, elffilter: %s)\n",
					diag.UniqueBlockCount, diag.TotalBlockCount, diag.DeduplicatedBlockCount, diag.ElfFilterVersion)
			}
			if idx.DictionarySize > 0 {
				_, _ = fmt.Fprintf(out, "Shared Dictionary: %d bytes (offset %d, sha256: %.12s...)\n",
					idx.DictionarySize, idx.DictionaryOffset, idx.DictionarySHA256)
			}
			_, _ = fmt.Fprintf(out, "Created At:        %s\n", creationDate(idx.CreatedUnix))
			_, _ = fmt.Fprintf(out, "Created Unix:      %d\n\n", idx.CreatedUnix)

			_, _ = fmt.Fprintf(out, "Embedded Variants (%d total):\n", len(idx.Variants))
			printInspectVariants(out, idx, diag)
			if buildInfoReport != nil {
				printInspectBuildInfo(out, buildInfoReport)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Output results in JSON format")
	cmd.Flags().BoolVar(&showBuildInfo, "buildinfo", false,
		"Decompress and verify embedded variants to report stub and Go buildinfo provenance")
	return cmd
}

func newVerifyCmd() *cobra.Command {
	var jsonOutput bool

	cmd := &cobra.Command{
		Use:   "verify <binary>",
		Short: "Validate trailer, index SHA-256 hash, and payload integrity of all embedded variants",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := filepath.Clean(args[0])
			// #nosec G304 -- user-supplied binary path to verify
			f, err := inputfile.Open(path)
			if err != nil {
				return fmt.Errorf("opening %s: %w", path, err)
			}
			defer func() { _ = f.Close() }()

			stat, err := f.Stat()
			if err != nil {
				return fmt.Errorf("stat %s: %w", path, err)
			}

			idx, results, err := pack.VerifyBinary(f, stat.Size())
			if err != nil {
				return fmt.Errorf("verification failed: %w", err)
			}

			if jsonOutput {
				diag := idx.Diagnostics()
				out := struct {
					AppName                string                    `json:"app_name"`
					Valid                  bool                      `json:"valid"`
					ContainerFormat        string                    `json:"container_format"`
					StubEngine             string                    `json:"stub_engine"`
					TotalBlockCount        int                       `json:"total_block_count,omitempty,omitzero"`
					UniqueBlockCount       int                       `json:"unique_block_count,omitempty,omitzero"`
					DeduplicatedBlockCount int                       `json:"deduplicated_block_count,omitempty,omitzero"`
					ElfFilterVersion       string                    `json:"elffilter_version,omitempty"`
					Results                []pack.VerificationResult `json:"results"`
				}{
					AppName:                idx.AppName,
					Valid:                  true,
					ContainerFormat:        diag.ContainerFormat,
					StubEngine:             detectBoundedStubEngine(f, idx, stat.Size()),
					TotalBlockCount:        diag.TotalBlockCount,
					UniqueBlockCount:       diag.UniqueBlockCount,
					DeduplicatedBlockCount: diag.DeduplicatedBlockCount,
					ElfFilterVersion:       diag.ElfFilterVersion,
					Results:                results,
				}
				for _, r := range results {
					if !r.Valid {
						out.Valid = false
						break
					}
				}
				if err := json.MarshalWrite(cmd.OutOrStdout(), out, jsontext.WithIndent("  ")); err != nil {
					return fmt.Errorf("encoding json: %w", err)
				}
				_, _ = fmt.Fprintln(cmd.OutOrStdout())
				if !out.Valid {
					return fmt.Errorf("one or more variants failed checksum/integrity verification")
				}
				return nil
			}

			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "Verifying '%s' (%s - %s/%s)...\n\n", path, idx.AppName, idx.TargetOS, idx.TargetArch)
			allValid := true
			for _, r := range results {
				if r.Valid {
					_, _ = fmt.Fprintf(out, "  [PASS] Variant %-6s (size: %d B, sha256: %.16s...)\n", r.Level, r.UncompressedSize, r.ActualSHA256)
				} else {
					allValid = false
					_, _ = fmt.Fprintf(out, "  [FAIL] Variant %-6s: %v\n", r.Level, r.Error)
				}
			}

			_, _ = fmt.Fprintln(out)
			if allValid {
				_, _ = fmt.Fprintln(out, "Result: All embedded variants verified successfully with matching SHA-256 checksums.")
				return nil
			}
			return fmt.Errorf("one or more variants failed checksum/integrity verification")
		},
	}

	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Output results in JSON format")
	return cmd
}

func newTrimCmd() *cobra.Command {
	var (
		outputPath        string
		targetLevel       string
		maxLevel          string
		disabledVariants  string
		policyName        string
		metadataPolicyStr string
		breakHardlinks    bool
	)

	cmd := &cobra.Command{
		Use:   "trim <binary> [-o <output>] [--level <level>]",
		Short: "Trim away unneeded variant payloads, keeping the launcher stub and selected variant",
		Long: `Trim away unneeded variant payloads, keeping the launcher stub and selected variant.
Set SOURCE_DATE_EPOCH to signed integer Unix seconds to supply reproducible creation metadata;
when unset, trim preserves the source binary's creation timestamp.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			epoch, err := sourceDateEpoch()
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("output") {
				if strings.TrimSpace(outputPath) == "" {
					return errors.New("destination output path cannot be empty")
				}
			}
			if err := validateTrimFlags(cmd, targetLevel, maxLevel, disabledVariants, policyName); err != nil {
				return err
			}

			metaPolicy, err := lifecycle.ParsePolicy(metadataPolicyStr)
			if err != nil {
				return err
			}
			srcPath := filepath.Clean(args[0])
			// #nosec G304 -- user-supplied binary path to trim
			f, err := inputfile.Open(srcPath)
			if err != nil {
				return fmt.Errorf("opening %s: %w", srcPath, err)
			}
			defer func() { _ = f.Close() }()

			stat, err := f.Stat()
			if err != nil {
				return fmt.Errorf("stat %s: %w", srcPath, err)
			}

			if !format.IsFatBinary(f, stat.Size()) {
				return fmt.Errorf("'%s' is not a valid microfat fat binary (missing magic trailer)", srcPath)
			}

			idx, err := format.ReadTrailerAndIndex(f, stat.Size())
			if err != nil {
				return fmt.Errorf("reading binary manifest: %w", err)
			}

			policyRes, err := resolveTrimTargetLevel(cmd, idx, targetLevel, maxLevel, disabledVariants, policyName)
			if err != nil {
				return err
			}
			selectedLevel := policyRes.SelectedVariant

			out := cmd.OutOrStdout()
			intent := lifecycle.IntentReplaceSource
			destPath := srcPath
			if cmd.Flags().Changed("output") {
				intent = lifecycle.IntentCreateOnly
				destPath = filepath.Clean(outputPath)
			} else {
				realPath, err := filepath.EvalSymlinks(srcPath)
				if err == nil && realPath != srcPath {
					_, _ = fmt.Fprintf(out, "[microfat] Notice: resolved symlink '%s' -> target '%s'\n", srcPath, realPath)
					destPath = realPath
				}
			}

			var newIdx *format.Index
			err = lifecycle.Execute(lifecycle.Transaction{
				SrcPath:  srcPath,
				SrcFile:  f,
				DestPath: destPath,
				Intent:   intent,
				Opts: lifecycle.Options{
					Policy:         metaPolicy,
					ExplicitPolicy: cmd.Flags().Changed("metadata-policy"),
					BreakHardlinks: breakHardlinks,
					FlagPrefix:     "--",
				},
				Transform: func(staged *os.File) error {
					var trimErr error
					newIdx, trimErr = pack.TrimBinaryWithOptions(
						f, stat.Size(), selectedLevel, staged, pack.TrimOptions{CreatedUnix: epoch},
					)
					return trimErr
				},
			})
			if err != nil {
				return fmt.Errorf("trimming binary: %w", err)
			}

			newStat, _ := os.Stat(destPath)
			var newSize int64
			if newStat != nil {
				newSize = newStat.Size()
			}

			_, _ = fmt.Fprintf(out, "Successfully trimmed '%s' to variant '%s':\n", destPath, selectedLevel)
			_, _ = fmt.Fprintf(out, "  • Size: %d bytes -> %d bytes\n", stat.Size(), newSize)
			_, _ = fmt.Fprintf(out, "  • Variants: %d embedded (%s)\n", len(newIdx.Variants), selectedLevel)
			if policyRes.PolicyApplied != "" {
				_, _ = fmt.Fprintf(out, "  • Policy: %s (%s)\n", policyRes.PolicyApplied, policyRes.OverrideReason)
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "Destination output path (defaults to in-place replacement)")
	cmd.Flags().StringVar(&targetLevel, "level", "", "Target microarchitecture level to retain (defaults to auto-detected host level)")
	cmd.Flags().StringVar(&maxLevel, "max-level", "", "Maximum microarchitecture level ceiling to retain")
	cmd.Flags().StringVar(&disabledVariants, "disable-variants", "", "Comma-separated list of variant levels to exclude")
	cmd.Flags().StringVar(&policyName, "policy", "", "Policy preset name (e.g. safe_avx512, no_downclock)")
	cmd.Flags().StringVar(&metadataPolicyStr, "metadata-policy", "strict", "Metadata preservation policy: 'strict' (default) or 'strip'")
	cmd.Flags().BoolVar(&breakHardlinks, "break-hardlinks", false,
		"Allow in-place transformation to break hard links if multi-link file is detected")

	return cmd
}

func validateEmptyStubFlags(cmd *cobra.Command, flags builder.BuildOptions) error {
	if cmd.Flags().Changed("stub") && flags.StubPath == "" {
		return errors.New("flag --stub cannot be empty")
	}
	if cmd.Flags().Changed("stub-profile") && strings.TrimSpace(flags.StubProfile) == "" {
		return errors.New("flag --stub-profile cannot be empty")
	}
	return nil
}

func parseRawVariants(rawVariants []string) (map[string]string, error) {
	variants := make(map[string]string, len(rawVariants))
	for _, item := range rawVariants {
		parts := strings.SplitN(item, "=", keyValueParts)
		if len(parts) != keyValueParts || parts[0] == "" || parts[1] == "" {
			return nil, fmt.Errorf("invalid variant specification %q, expected <level>=<path> (e.g. v3=dist/app_v3)", item)
		}
		level := parts[0]
		if _, exists := variants[level]; exists {
			return nil, fmt.Errorf("duplicate variant level %q specified", level)
		}
		variants[level] = parts[1]
	}
	return variants, nil
}

func cmdWarnFunc(cmd *cobra.Command) func(string, ...any) {
	return func(format string, args ...any) {
		var msg string
		if len(args) == 0 {
			msg = format
		} else {
			msg = fmt.Sprintf(format, args...)
		}
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), msg)
	}
}

// sourceDateEpoch resolves the packaging epoch without modifying the environment
// inherited by compiler and other build children.
func sourceDateEpoch() (*int64, error) {
	return pack.ParseSourceDateEpoch()
}

func creationDate(epoch int64) string {
	// Bound the numeric input before constructing a time.Time: some int64 Unix
	// seconds overflow Go's internal time representation and produce bogus dates.
	if epoch < minCreationDateUnix || epoch > maxCreationDateUnix {
		return creationDateUnavailable
	}
	return time.Unix(epoch, 0).UTC().Format(time.RFC3339)
}

func newPackCmd() *cobra.Command {
	var flags builder.BuildOptions
	var (
		appName, targetOS, targetArch, variantDir string
		rawVariants, rawCompression               []string
	)

	cmd := &cobra.Command{
		Use:   "pack [--manifest <file> | [--stub <stub>] (-v <level>=<path> ... | --variant-dir <dir>) -o <output>]",
		Short: "Package multiple Linux ELF microarchitecture binaries into a single fat binary",
		Long: `Package multiple Linux ELF microarchitecture binaries into a single fat binary.
Set SOURCE_DATE_EPOCH to signed integer Unix seconds to supply reproducible creation metadata.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			epoch, err := sourceDateEpoch()
			if err != nil {
				return err
			}
			flags.CreatedUnix = epoch
			if err := validatePackBuildFlags(cmd, flags); err != nil {
				return err
			}
			if flags.SkipELFValidation {
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(),
					"[microfat] Warning: ELF platform, architecture and declared ABI validation explicitly skipped via --skip-elf-validation")
			}
			if cmd.Flags().Changed("manifest") {
				if strings.TrimSpace(flags.ManifestPath) == "" {
					return errors.New("flag --manifest cannot be empty")
				}
				if err := rejectConflictingDirectPackFlags(cmd); err != nil {
					return err
				}
				return runManifestPack(cmd, flags, rawCompression)
			}
			return runDirectPack(cmd, flags, appName, targetOS, targetArch, variantDir, rawVariants, rawCompression)
		},
	}

	cmd.Flags().StringVarP(&flags.ManifestPath, "manifest", "m", "", "Path to YAML or JSON build manifest file")
	cmd.Flags().StringVar(&flags.StubPath, "stub", "", "Path to microfat launcher stub binary")
	cmd.Flags().StringVarP(&flags.OutputPath, "output", "o", "", "Destination output path for the fat binary")
	cmd.Flags().StringVar(&appName, "name", "", "Application name")
	cmd.Flags().StringVar(&targetOS, "os", "linux", "Target operating system (linux)")
	cmd.Flags().StringVar(&targetArch, "arch", "amd64", "Target architecture (amd64 or arm64)")
	cmd.Flags().StringArrayVarP(&rawVariants, "variant", "v", nil,
		"Variant mapping in <level>=<path> format (e.g. -v v1=bin/v1 -v v3=bin/v3 for amd64, or -v v8.0=bin/v80 -v v8.2=bin/v82 for arm64)")
	cmd.Flags().StringVar(&variantDir, "variant-dir", "",
		"Directory to auto-discover Linux ELF variants via Go debug/buildinfo and AMD64 NT_GNU_PROPERTY_TYPE_0 notes")
	cmd.Flags().IntVarP(&flags.Concurrency, "concurrency", "j", 0, "Number of concurrent compiler workers (when using --manifest)")

	bindManifestBuildFlags(cmd, &flags, &rawCompression)
	return cmd
}

// An omitted flag must not override a declarative manifest setting. Zero lets
// the builder retain the manifest value (and the packer supply its default).
func explicitDictionarySize(cmd *cobra.Command, size int) int {
	if cmd.Flags().Changed("dict-size") {
		return size
	}
	return 0
}

func explicitFormatVersion(cmd *cobra.Command, version int) int {
	if cmd.Flags().Changed(flagNameFormatVersion) {
		return version
	}
	return 0
}

func explicitV3ChunkSize(cmd *cobra.Command, size int) int {
	if cmd.Flags().Changed(flagNameV3ChunkSize) {
		return size
	}
	return 0
}

func explicitPruneMinUniqueBlocks(cmd *cobra.Command, threshold int) int {
	if cmd.Flags().Changed(flagNamePruneMinUniqueBlocks) {
		return threshold
	}
	return 0
}

func printInspectVariants(out io.Writer, idx *format.Index, diag format.V3Diagnostics) {
	hasContrib := len(diag.VariantContributions) == len(idx.Variants)
	for i, v := range idx.Variants {
		ratio := float64(v.CompressedSize) / float64(v.UncompressedSize) * percentMultiplier
		if hasContrib {
			c := diag.VariantContributions[i]
			_, _ = fmt.Fprintf(
				out,
				"  • %-6s [%s] offset: %10d | comp: %10d B | raw: %10d B (%.1f%%) | "+
					"blocks: %d total, %d unique (+%d B marginal) | sha256: %.12s...\n",
				v.Level, v.Compression, v.Offset, v.CompressedSize, v.UncompressedSize, ratio,
				c.TotalBlockCount, c.UniqueBlockCount, c.MarginalCompressedBytes, v.SHA256,
			)
			continue
		}
		_, _ = fmt.Fprintf(out, "  • %-6s [%s] offset: %10d | comp: %10d B | raw: %10d B (%.1f%%) | sha256: %.12s...\n",
			v.Level, v.Compression, v.Offset, v.CompressedSize, v.UncompressedSize, ratio, v.SHA256)
	}
}

func validateTrimFlags(cmd *cobra.Command, targetLevel, maxLevel, disabledVariants, policyName string) error {
	if cmd.Flags().Changed("level") {
		if strings.TrimSpace(targetLevel) == "" {
			return errors.New("flag --level cannot be empty")
		}
		if cmd.Flags().Changed("max-level") || cmd.Flags().Changed("disable-variants") || cmd.Flags().Changed("policy") {
			return errors.New("flag --level cannot be combined with --max-level, --disable-variants, or --policy")
		}
	}
	if cmd.Flags().Changed("max-level") && strings.TrimSpace(maxLevel) == "" {
		return errors.New("flag --max-level cannot be empty")
	}
	if cmd.Flags().Changed("policy") {
		normPolicy := strings.ToLower(strings.TrimSpace(policyName))
		switch normPolicy {
		case microarch.PolicyDefault, microarch.PolicySafeAVX512, microarch.PolicyNoDownclock:
		default:
			return fmt.Errorf("invalid --policy %q: expected %q, %q, or %q",
				policyName, microarch.PolicyDefault, microarch.PolicySafeAVX512, microarch.PolicyNoDownclock)
		}
	}
	if cmd.Flags().Changed("disable-variants") {
		if strings.TrimSpace(disabledVariants) == "" {
			return errors.New("flag --disable-variants cannot be empty")
		}
		for part := range strings.SplitSeq(disabledVariants, ",") {
			if strings.TrimSpace(part) == "" {
				return fmt.Errorf("invalid --disable-variants %q: contains empty variant entry", disabledVariants)
			}
		}
	}
	return nil
}

func resolveTrimTargetLevel(
	cmd *cobra.Command,
	idx *format.Index,
	targetLevel, maxLevel, disabledVariants, policyName string,
) (microarch.PolicyResult, error) {
	policy := microarch.ReadPolicyFromEnv()
	if targetLevel != "" {
		policy.ForceLevel = targetLevel
	} else if cmd.Flags().Changed("max-level") || cmd.Flags().Changed("disable-variants") || cmd.Flags().Changed("policy") {
		// Explicit CLI restriction flags take precedence over ambient MICROFAT_FORCE_LEVEL.
		policy.ForceLevel = ""
	}
	if maxLevel != "" {
		if cmd.Flags().Changed("max-level") && microarch.Rank(idx.TargetArch, maxLevel) < 0 {
			return microarch.PolicyResult{}, fmt.Errorf("invalid --max-level %q for target architecture %s", maxLevel, idx.TargetArch)
		}
		policy.MaxLevel = maxLevel
	}
	if disabledVariants != "" {
		for v := range strings.SplitSeq(disabledVariants, ",") {
			v = strings.TrimSpace(v)
			if v != "" {
				if cmd.Flags().Changed("disable-variants") && microarch.Rank(idx.TargetArch, v) < 0 {
					return microarch.PolicyResult{}, fmt.Errorf(
						"invalid --disable-variants entry %q for target architecture %s", v, idx.TargetArch,
					)
				}
				policy.DisabledVariants = append(policy.DisabledVariants, v)
			}
		}
	}
	if policyName != "" {
		policy.Name = strings.ToLower(strings.TrimSpace(policyName))
	}

	var (
		policyRes microarch.PolicyResult
		selErr    error
	)
	if targetLevel != "" {
		// Explicit trimming transforms an artifact; it does not execute it on this host.
		policyRes, selErr = microarch.SelectVariantWithPolicy(idx.TargetArch, targetLevel, idx.VariantLevels(), policy)
	} else {
		policyRes, selErr = microarch.SelectVariantForHost(idx.TargetArch, microarch.Detect(), idx.VariantLevels(), policy)
	}
	if selErr != nil {
		return microarch.PolicyResult{}, fmt.Errorf("selecting optimal variant with policy: %w", selErr)
	}
	return policyRes, nil
}

func applyDirectPackFlags(opts *pack.Options, flags builder.BuildOptions) {
	opts.Profile, opts.Compression, opts.CompressionLevel = codec.MergeCompressionOverrides(
		opts.Profile, opts.Compression, opts.CompressionLevel,
		flags.Profile, flags.Compression, flags.CompressionLevel,
	)
	if flags.EnableDict {
		opts.EnableDict = flags.EnableDict
	}
	if flags.DictProfitable {
		opts.DictProfitable = flags.DictProfitable
	}
	if flags.DictSize > 0 {
		opts.DictSize = flags.DictSize
	}
	if flags.FormatVersion != 0 {
		opts.FormatVersion = flags.FormatVersion
	}
	if flags.V3ChunkSize != 0 {
		opts.V3AvgChunkSize = flags.V3ChunkSize
	}
	if flags.PruneRedundant {
		opts.V3PruneRedundant = true
	}
	if flags.PruneMinUniqueBlocks > 0 {
		opts.V3PruneMinUniqueBlocks = flags.PruneMinUniqueBlocks
	}
	if flags.FsVerity {
		opts.FsVerity = true
	}
}

func validatePackBuildFlags(cmd *cobra.Command, flags builder.BuildOptions) error {
	if cmd.Flags().Changed("output") && strings.TrimSpace(flags.OutputPath) == "" {
		return errors.New("flag --output cannot be empty")
	}
	if err := validateEmptyStubFlags(cmd, flags); err != nil {
		return err
	}
	if err := validateFormatVersionFlag(cmd, flags.FormatVersion); err != nil {
		return err
	}
	if flags.EnableDict && flags.DictProfitable {
		return pack.ErrConflictingDictOptions
	}
	if cmd.Flags().Changed("dict-size") && (flags.DictSize <= 0 || flags.DictSize > codec.MaxDictSize) {
		return fmt.Errorf("flag --dict-size must be between 1 and %d bytes (got %d)", codec.MaxDictSize, flags.DictSize)
	}
	if cmd.Flags().Changed(flagNamePruneMinUniqueBlocks) && flags.PruneMinUniqueBlocks <= 0 {
		return fmt.Errorf("flag --%s must be >= 1 (got %d)", flagNamePruneMinUniqueBlocks, flags.PruneMinUniqueBlocks)
	}
	if cmd.Flags().Changed(flagNameV3ChunkSize) &&
		(flags.V3ChunkSize < pack.V3MinAvgChunkSize || flags.V3ChunkSize > pack.V3MaxAvgChunkSize) {
		return fmt.Errorf("flag --%s must be between %d and %d bytes (got %d)",
			flagNameV3ChunkSize, pack.V3MinAvgChunkSize, pack.V3MaxAvgChunkSize, flags.V3ChunkSize)
	}
	return nil
}

func rejectConflictingDirectPackFlags(cmd *cobra.Command) error {
	for _, name := range []string{"name", "os", "arch", "variant", "variant-dir"} {
		if cmd.Flags().Changed(name) {
			return fmt.Errorf("flag --manifest cannot be combined with direct-pack flag --%s", name)
		}
	}
	return nil
}

func validateFormatVersionFlag(cmd *cobra.Command, version int) error {
	if !cmd.Flags().Changed(flagNameFormatVersion) {
		return nil
	}
	if version == format.FormatVersion1 {
		return fmt.Errorf("%w: Format v1 was removed in v0.4.0; use Format v2", format.ErrUnsupportedVersion)
	}
	if version != format.FormatVersion2 && version != format.FormatVersion3 {
		return fmt.Errorf("%w: got version %d, expected %d or %d",
			format.ErrUnsupportedVersion, version, format.FormatVersion2, format.FormatVersion3)
	}
	return nil
}

func printPackV3Summary(out io.Writer, diag format.V3Diagnostics) {
	if diag.ContainerFormat == "v3" {
		_, _ = fmt.Fprintf(out, "  • Format v3: %d unique blocks / %d total extents (%d deduplicated, elffilter: %s)\n",
			diag.UniqueBlockCount, diag.TotalBlockCount, diag.DeduplicatedBlockCount, diag.ElfFilterVersion)
	}
}

func printPackResultDetails(out io.Writer, idx *format.Index, pgoApplied map[string]string, pruneReport *pack.V3PruneReport) {
	diag := idx.Diagnostics()
	hasContrib := len(diag.VariantContributions) == len(idx.Variants)
	printPackV3Summary(out, diag)
	for i, v := range idx.Variants {
		pgoSegment := ""
		if pgoApplied != nil {
			pgoSegment = fmt.Sprintf(" (pgo: %-20s)", pgoApplied[v.Level])
		}
		blockSegment := ""
		if hasContrib {
			c := diag.VariantContributions[i]
			blockSegment = fmt.Sprintf(" | blocks: %d total, %d unique (+%d B marginal)",
				c.TotalBlockCount, c.UniqueBlockCount, c.MarginalCompressedBytes)
		}
		_, _ = fmt.Fprintf(out, "  • %-6s [%s]%s -> uncompressed: %d B | compressed: %d B%s\n",
			v.Level, v.Compression, pgoSegment, v.UncompressedSize, v.CompressedSize, blockSegment)
	}
	if pruneReport != nil && len(pruneReport.Aliased) > 0 {
		_, _ = fmt.Fprintf(out, "  • Format v3 --prune-redundant: %d variant(s) aliased (%d pool block(s) dropped, min-unique-blocks=%d)\n",
			len(pruneReport.Aliased), pruneReport.DroppedBlocks, pruneReport.MinUniqueBlocks)
		for _, a := range pruneReport.Aliased {
			_, _ = fmt.Fprintf(out, "    - %s -> aliased to %s (%d unique block(s) before pruning)\n",
				a.Level, a.AliasedTo, a.UniqueBlocksBefore)
		}
	}
}

func runManifestPack(cmd *cobra.Command, flags builder.BuildOptions, rawCompression []string) error {
	m, err := builder.LoadManifest(flags.ManifestPath)
	if err != nil {
		return err
	}
	flags.VariantCompression, err = manifestVariantCompression(m, rawCompression)
	if err != nil {
		return err
	}
	opts := manifestBuildOptions(cmd, flags)
	out := cmd.OutOrStdout()
	_, _ = fmt.Fprintf(out, "Compiling and packaging PGO matrix for '%s' (%s/%s)...\n", m.AppName, m.TargetOS, m.TargetArch)
	res, err := builder.BuildAndPack(cmd.Context(), m, opts)
	if err != nil {
		return fmt.Errorf("packaging error: %w", err)
	}
	_, _ = fmt.Fprintf(out, "Successfully packaged %d variants into '%s':\n", len(res.Index.Variants), res.OutputPath)
	printPackResultDetails(out, res.Index, nil, res.V3PruneReport)
	printPostPackVerifySummary(out, res.VerifyReport)
	if err := printABIReport(out, res.ABIReport); err != nil {
		return fmt.Errorf("artifact published successfully to %s, but printing ABI report failed: %w", res.OutputPath, err)
	}
	return nil
}

func runDirectPack(
	cmd *cobra.Command,
	flags builder.BuildOptions,
	appName, targetOS, targetArch, variantDir string,
	rawVariants, rawCompression []string,
) error {
	targetOS, err := pack.NormalizeTargetOS(targetOS)
	if err != nil {
		return err
	}
	if targetArch == "" {
		targetArch = microarch.ArchAMD64
	}
	targetArch, err = pack.NormalizeTargetArch(targetArch)
	if err != nil {
		return err
	}
	if err := validateDirectPackVariantFlags(cmd, variantDir, rawVariants, flags.SkipELFValidation); err != nil {
		return err
	}
	var variants map[string]string
	if variantDir == "" && len(rawVariants) > 0 {
		variants, flags.VariantCompression, err = parseDirectVariantOverrides(rawVariants, rawCompression, targetArch)
		if err != nil {
			return err
		}
	}
	if err := codec.ValidateCompression(flags.Profile, flags.Compression, flags.CompressionLevel); err != nil {
		return fmt.Errorf("invalid compression options: %w", err)
	}
	actualStubPath, err := builder.ResolveStubWithOptions(builder.ResolveStubOptions{
		CLIStub:    flags.StubPath,
		CLIProfile: flags.StubProfile,
		TargetArch: targetArch,
		WarnFunc:   cmdWarnFunc(cmd),
	})
	if err != nil {
		return fmt.Errorf("launcher stub resolution failed: %w (provide --stub flag or specify --manifest)", err)
	}
	if flags.StubPath == "" {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(),
			"Using auto-discovered launcher stub: %s\n", actualStubPath)
	}
	if flags.OutputPath == "" {
		return errors.New("required flag(s) \"output\" not set (or specify --manifest)")
	}
	if variants == nil {
		variants, err = resolveDirectPackVariants(cmd, variantDir, targetOS, targetArch, actualStubPath, flags.OutputPath)
		if err != nil {
			return err
		}
		flags.VariantCompression, err = parseVariantsCompressionForMap(rawCompression, targetArch, variants)
		if err != nil {
			return err
		}
	}

	opts := pack.DefaultOptions()
	opts.StubPath = actualStubPath
	opts.OutputPath = flags.OutputPath
	opts.AppName = appName
	if targetOS != "" {
		opts.TargetOS = targetOS
	}
	if targetArch != "" {
		opts.TargetArch = targetArch
	}
	opts.Variants = variants
	opts.VariantCompression = flags.VariantCompression
	opts.CreatedUnix = flags.CreatedUnix
	opts.SkipELFValidation = flags.SkipELFValidation
	opts.AllowMixedABI = flags.AllowMixedABI
	opts.AllowTierMismatch = flags.AllowTierMismatch
	opts.VerifyOutput = flags.VerifyOutput
	var artifactABIReport *pack.ArtifactABIReport
	opts.ABIReportCallback = func(report *pack.ArtifactABIReport) {
		artifactABIReport = report
	}
	var pruneReport *pack.V3PruneReport
	opts.V3PruneReportCallback = func(report *pack.V3PruneReport) {
		pruneReport = report
	}
	var verifyReport *pack.PostPackVerifyReport
	opts.VerifyReportCallback = func(report *pack.PostPackVerifyReport) {
		verifyReport = report
	}
	flags.V3ChunkSize = explicitV3ChunkSize(cmd, flags.V3ChunkSize)
	applyDirectPackFlags(&opts, flags)
	if opts.V3AvgChunkSize != 0 && opts.FormatVersion != format.FormatVersion3 {
		return fmt.Errorf("--%s is only supported with Format v3 (--%s 3)", flagNameV3ChunkSize, flagNameFormatVersion)
	}
	if opts.FsVerity && opts.FormatVersion != format.FormatVersion3 {
		return fmt.Errorf("--%s requires --%s 3", flagNameFsVerity, flagNameFormatVersion)
	}
	opts.WarnFunc = func(format string, args ...any) {
		var msg string
		if len(args) == 0 {
			msg = format
		} else {
			msg = fmt.Sprintf(format, args...)
		}
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "[microfat:warn] %s\n", msg)
	}

	out := cmd.OutOrStdout()
	_, _ = fmt.Fprintf(out, "Packaging fat binary '%s'...\n", flags.OutputPath)
	idx, err := pack.Pack(opts)
	if err != nil {
		return fmt.Errorf("packaging error: %w", err)
	}

	_, _ = fmt.Fprintf(out, "Successfully packaged %d variants into '%s':\n", len(idx.Variants), flags.OutputPath)
	printPackResultDetails(out, idx, nil, pruneReport)
	printPostPackVerifySummary(out, verifyReport)
	if err := printABIReport(out, artifactABIReport); err != nil {
		return fmt.Errorf("artifact published successfully to %s, but printing ABI report failed: %w", flags.OutputPath, err)
	}
	return nil
}

// Copy flag values before applying per-invocation streams and manifest defaults.
// An omitted dictionary size must not overwrite the manifest's explicit value.
func manifestBuildOptions(cmd *cobra.Command, flags builder.BuildOptions) builder.BuildOptions {
	flags.DictSize = explicitDictionarySize(cmd, flags.DictSize)
	flags.FormatVersion = explicitFormatVersion(cmd, flags.FormatVersion)
	flags.V3ChunkSize = explicitV3ChunkSize(cmd, flags.V3ChunkSize)
	flags.PruneMinUniqueBlocks = explicitPruneMinUniqueBlocks(cmd, flags.PruneMinUniqueBlocks)
	flags.Stdout = cmd.OutOrStdout()
	flags.Stderr = cmd.ErrOrStderr()
	if flags.WarnFunc == nil {
		flags.WarnFunc = cmdWarnFunc(cmd)
	}
	return flags
}

func bindManifestBuildFlags(cmd *cobra.Command, flags *builder.BuildOptions, rawCompression *[]string) {
	cmd.Flags().StringVar(&flags.StubProfile, "stub-profile", "", "Launcher stub profile: minimal (default) or full")
	cmd.Flags().StringVar(&flags.Profile, "profile", "", "Compression profile preset: latency, balanced, size")
	cmd.Flags().StringVar(&flags.Compression, "compression", "", "Compression algorithm: lz4, zstd, none (e.g. lz4 or zstd:11)")
	cmd.Flags().StringVar(&flags.CompressionLevel, "compression-level", "",
		"Compression level override: fastest, default, better, best, or number")
	cmd.Flags().StringArrayVar(rawCompression, "variant-compression", nil,
		"Per-variant override in level=codec[:level] format (repeat for each variant; e.g. v1=none or v3=zstd:best)")
	cmd.Flags().BoolVar(&flags.EnableDict, "dict", false, "Enable shared Zstandard dictionary compression across variants")
	cmd.Flags().BoolVar(&flags.EnableDict, "zstd-dict", false, "Alias for --dict")
	cmd.Flags().BoolVar(&flags.DictProfitable, "dict-profitable", false,
		"Embed a shared Zstandard dictionary only when it strictly reduces complete artifact bytes")
	cmd.Flags().IntVar(&flags.DictSize, "dict-size", codec.DefaultDictSize,
		"Target shared Zstandard dictionary size in bytes (default: 112 KB)")
	cmd.Flags().IntVar(&flags.FormatVersion, flagNameFormatVersion, format.FormatVersionCurrent,
		"Binary format specification version (2 = compact binary table, 3 = block-deduplicated container; Format v1 was removed in v0.4.0)")
	cmd.Flags().IntVar(&flags.V3ChunkSize, flagNameV3ChunkSize, pack.V3DefaultAvgChunkSize,
		"Format v3 FastCDC average chunk size in bytes (16384..2097152, default: 131072)")
	cmd.Flags().BoolVar(&flags.PruneRedundant, flagNamePruneRedundant, false,
		"Statically alias higher Format v3 variants with insufficient unique blocks to compatible predecessors")
	cmd.Flags().IntVar(&flags.PruneMinUniqueBlocks, flagNamePruneMinUniqueBlocks, 0,
		"Minimum unique blocks required to retain a higher Format v3 tier under --prune-redundant (default: 1)")
	cmd.Flags().BoolVar(&flags.FsVerity, flagNameFsVerity, false,
		"Compute and embed Format v3 fs-verity Merkle root digests for O(1) warm-cache verification (requires --format-version 3)")
	cmd.Flags().BoolVar(&flags.SkipELFValidation, "skip-elf-validation", false,
		"Skip ELF platform, architecture and executable structure validation")
	cmd.Flags().BoolVar(&flags.AllowMixedABI, "allow-mixed-abi", false,
		"Allow packaging variants with differing declared ABI requirements (interpreters, dependencies, symbol versions)")
	cmd.Flags().BoolVar(&flags.AllowTierMismatch, "allow-tier-mismatch", false,
		"Allow packaging ELF variants or stubs whose microarchitecture tier metadata mismatches the declared tier")
	cmd.Flags().BoolVar(&flags.VerifyOutput, "verify", false,
		"Atomically verify SHA-256 payload integrity and cross-variant buildinfo dependency drift before publishing output")
	cmd.Flags().BoolVar(&flags.KeepIntermediates, "keep-intermediates", false, "Keep intermediate compiled variant ELF binaries")
	cmd.Flags().StringVar(&flags.GoBinary, "go-binary", "", "Path to Go toolchain binary (defaults to $GO or 'go')")
	cmd.Flags().StringVar(&flags.CargoBinary, "cargo-binary", "",
		"Path to Cargo toolchain binary for toolchain: cargo manifests (defaults to $CARGO or 'cargo')")
}

func newPgoPackCmd() *cobra.Command {
	var flags builder.BuildOptions
	var rawCompression []string

	cmd := &cobra.Command{
		Use:   "pgo-pack --manifest <manifest-file> [-o <output>]",
		Short: "Compile and package microarchitecture variants with Profile-Guided Optimization (PGO)",
		Long: `pgo-pack automates concurrent compilation across multiple microarchitecture levels
(e.g., v1, v3, v4 on AMD64 or v8.0, v8.2 on ARM64) for Go (default), Rust (toolchain: cargo),
or generic (toolchain: exec) manifests with optional Profile-Guided Optimization profiles,
then packages them into a self-dispatching microfat binary.
Set SOURCE_DATE_EPOCH to signed integer Unix seconds to supply reproducible creation metadata.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			epoch, err := sourceDateEpoch()
			if err != nil {
				return err
			}
			flags.CreatedUnix = epoch
			if err := validatePackBuildFlags(cmd, flags); err != nil {
				return err
			}
			if flags.SkipELFValidation {
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(),
					"[microfat] Warning: ELF platform, architecture and declared ABI validation explicitly skipped via --skip-elf-validation")
			}
			if cmd.Flags().Changed("manifest") && strings.TrimSpace(flags.ManifestPath) == "" {
				return errors.New("flag --manifest cannot be empty")
			}
			manifestPath := flags.ManifestPath
			if manifestPath == "" && len(args) > 0 {
				manifestPath = args[0]
			}
			if strings.TrimSpace(manifestPath) == "" {
				return errors.New("manifest file path is required (use --manifest <file> or specify as first argument)")
			}

			m, err := builder.LoadManifest(manifestPath)
			if err != nil {
				return err
			}
			flags.VariantCompression, err = manifestVariantCompression(m, rawCompression)
			if err != nil {
				return err
			}

			opts := manifestBuildOptions(cmd, flags)
			out := cmd.OutOrStdout()

			_, _ = fmt.Fprintf(out, "Compiling and packaging PGO matrix for '%s' (%s/%s)...\n", m.AppName, m.TargetOS, m.TargetArch)
			res, err := builder.BuildAndPack(cmd.Context(), m, opts)
			if err != nil {
				return fmt.Errorf("PGO matrix packaging failed: %w", err)
			}

			_, _ = fmt.Fprintf(out, "\nSuccessfully built and packaged %d variants into '%s':\n", len(res.Index.Variants), res.OutputPath)
			printPackResultDetails(out, res.Index, res.VariantPGOApplied, res.V3PruneReport)
			printPostPackVerifySummary(out, res.VerifyReport)
			if err := printABIReport(out, res.ABIReport); err != nil {
				return fmt.Errorf("artifact published successfully to %s, but printing ABI report failed: %w", res.OutputPath, err)
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&flags.ManifestPath, "manifest", "m", "", "Path to YAML or JSON build manifest file")
	cmd.Flags().StringVarP(&flags.OutputPath, "output", "o", "", "Destination output path for the fat binary (overrides manifest)")
	cmd.Flags().StringVar(&flags.StubPath, "stub", "", "Path to microfat launcher stub binary (overrides manifest)")
	cmd.Flags().IntVarP(&flags.Concurrency, "concurrency", "j", 0, "Number of concurrent compiler workers (defaults to NumCPU)")

	bindManifestBuildFlags(cmd, &flags, &rawCompression)
	return cmd
}

func printABIReport(out io.Writer, report *pack.ArtifactABIReport) error {
	return pack.RenderABIReport(out, report)
}

func formatVersionName(version int) string {
	switch version {
	case format.FormatVersion2:
		return "compact binary table"
	case format.FormatVersion3:
		return "block-deduplicated container"
	default:
		return "unknown"
	}
}

func detectBoundedStubEngine(r io.ReaderAt, idx *format.Index, totalSize int64) string {
	if r == nil {
		return format.StubEngineUnknown
	}
	stubEnd, err := idx.StubEndOffset(totalSize)
	if err != nil {
		return format.StubEngineUnknown
	}
	return format.DetectStubEngineFromReader(io.NewSectionReader(r, 0, stubEnd))
}
