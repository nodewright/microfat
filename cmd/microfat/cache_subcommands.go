package main

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/nodewright/microfat/internal/cache"
	"github.com/nodewright/microfat/internal/cgroup"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/inputfile"
	"github.com/spf13/cobra"
)

type cacheStatusCommandOptions struct {
	cacheDir   string
	jsonOutput bool
}

type cacheGCCommandOptions struct {
	cacheDir    string
	keepFor     []string
	maxAgeRaw   string
	maxBytesRaw string
	dryRun      bool
	jsonOutput  bool
}

func newCacheStatusCmd() *cobra.Command {
	var opts cacheStatusCommandOptions
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Inspect cache directory status, mount exec capability, and per-entry integrity",
		Args:  cobra.NoArgs,
		RunE:  opts.run,
	}
	cmd.Flags().StringVar(&opts.cacheDir, "cache-dir", "", "Custom cache directory path")
	cmd.Flags().BoolVar(&opts.jsonOutput, "json", false, "Output results in JSON format")
	return cmd
}

func newCacheGCCmd() *cobra.Command {
	var opts cacheGCCommandOptions
	cmd := &cobra.Command{
		Use:   "gc",
		Short: "Prune stale, superseded, or oversized cache entries",
		Args:  cobra.NoArgs,
		RunE:  opts.run,
	}
	cmd.Flags().StringVar(&opts.cacheDir, "cache-dir", "", "Custom cache directory path")
	cmd.Flags().StringArrayVar(&opts.keepFor, "keep-for", nil,
		"Path to active fat binary whose embedded variant digests must be kept (repeatable)")
	cmd.Flags().StringVar(&opts.maxAgeRaw, "max-age", "",
		"Maximum age for unretained entries (e.g. 24h, 7d, 2w, 0)")
	cmd.Flags().StringVar(&opts.maxBytesRaw, "max-bytes", "",
		"Target maximum total cache bytes (e.g. 512MiB, 1GB, 0)")
	cmd.Flags().BoolVar(&opts.dryRun, "dry-run", false, "Report candidate removals without deleting any files")
	cmd.Flags().BoolVar(&opts.jsonOutput, "json", false, "Output results in JSON format")
	return cmd
}

func (opts *cacheStatusCommandOptions) run(cmd *cobra.Command, _ []string) error {
	if cmd.Flags().Changed("cache-dir") && strings.TrimSpace(opts.cacheDir) == "" {
		return errors.New("flag --cache-dir cannot be empty")
	}
	report, err := cache.Status(opts.cacheDir)
	if err != nil {
		return fmt.Errorf("inspecting cache status: %w", err)
	}
	if opts.jsonOutput {
		return writeCLIJSON(cmd.OutOrStdout(), report, "cache status")
	}
	return printCacheStatusReport(cmd.OutOrStdout(), report)
}

func (opts *cacheGCCommandOptions) run(cmd *cobra.Command, _ []string) error {
	if cmd.Flags().Changed("cache-dir") && strings.TrimSpace(opts.cacheDir) == "" {
		return errors.New("flag --cache-dir cannot be empty")
	}
	maxAgeSet := cmd.Flags().Changed("max-age")
	maxBytesSet := cmd.Flags().Changed("max-bytes")
	if len(opts.keepFor) == 0 && !maxAgeSet && !maxBytesSet {
		return errors.New("specify at least one of --keep-for, --max-age, or --max-bytes")
	}
	for _, path := range opts.keepFor {
		if strings.TrimSpace(path) == "" {
			return errors.New("flag --keep-for cannot contain empty paths")
		}
	}

	var (
		maxAge   time.Duration
		maxBytes int64
		err      error
	)
	if maxAgeSet {
		maxAge, err = cache.ParseMaxAge(opts.maxAgeRaw)
		if err != nil {
			return fmt.Errorf("invalid --max-age: %w", err)
		}
	}
	if maxBytesSet {
		maxBytes, err = cgroup.ParseByteSize(opts.maxBytesRaw)
		if err != nil {
			return fmt.Errorf("invalid --max-bytes: %w", err)
		}
	}

	keptDigests, err := collectKeepDigestsFromBinaries(opts.keepFor)
	if err != nil {
		return err
	}

	report, gcErr := cache.GC(cache.GCOptions{
		CacheDir:    opts.cacheDir,
		KeepDigests: keptDigests,
		MaxAge:      maxAge,
		MaxAgeSet:   maxAgeSet,
		MaxBytes:    maxBytes,
		MaxBytesSet: maxBytesSet,
		DryRun:      opts.dryRun,
	})
	if report != nil {
		if opts.jsonOutput {
			if writeErr := writeCLIJSON(cmd.OutOrStdout(), report, "cache gc"); writeErr != nil {
				if gcErr != nil {
					return fmt.Errorf("cache gc failed (%w) and writing json failed: %w", gcErr, writeErr)
				}
				return writeErr
			}
		} else if writeErr := printCacheGCReport(cmd.OutOrStdout(), report); writeErr != nil {
			if gcErr != nil {
				return fmt.Errorf("cache gc failed (%w) and writing report failed: %w", gcErr, writeErr)
			}
			return writeErr
		}
	}
	if gcErr != nil {
		return fmt.Errorf("cache gc failed: %w", gcErr)
	}
	return nil
}

func collectKeepDigestsFromBinaries(paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	var rawDigests []string
	for _, rawPath := range paths {
		cleanPath := filepath.Clean(rawPath)
		digests, err := readBinaryVariantDigests(cleanPath)
		if err != nil {
			return nil, err
		}
		rawDigests = append(rawDigests, digests...)
	}
	return cache.NormalizeKeepDigests(rawDigests)
}

func readBinaryVariantDigests(path string) ([]string, error) {
	// #nosec G304 -- user-supplied fat binary path via --keep-for
	f, err := inputfile.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening --keep-for binary %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	stat, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat --keep-for binary %s: %w", path, err)
	}
	if !format.IsFatBinary(f, stat.Size()) {
		return nil, fmt.Errorf("'%s' is not a valid microfat fat binary (missing magic trailer)", path)
	}
	idx, err := format.ReadTrailerAndIndex(f, stat.Size())
	if err != nil {
		return nil, fmt.Errorf("reading manifest from --keep-for binary %s: %w", path, err)
	}
	return collectIndexVariantDigests(idx), nil
}

func printCacheStatusReport(out io.Writer, report *format.CacheStatusReport) error {
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "Cache Directory: %s\n", report.CacheDir)
	_, _ = fmt.Fprintf(&b, "Exists:          %t\n", report.Exists)
	_, _ = fmt.Fprintf(&b, "Mount Exec:      %s\n", report.MountExec)
	if !report.Exists {
		b.WriteString("Entries:         0 (cache directory does not exist)\n")
	} else {
		_, _ = fmt.Fprintf(&b, "Entries:         %d (%d bytes total, staging: %d, unsafe: %d, untracked: %d)\n",
			report.EntryCount, report.TotalBytes, report.StagingCount, report.UnsafeCount, report.UntrackedCount)
		for _, entry := range report.Entries {
			if entry.Error != "" {
				_, _ = fmt.Fprintf(&b, "  • %s [%s] size: %d B | mode: %s | mtime: %s | validity: %s (%s)\n",
					entry.Name, entry.Kind, entry.SizeBytes, entry.Mode, entry.Mtime, entry.Validity, entry.Error)
			} else {
				_, _ = fmt.Fprintf(&b, "  • %s [%s] size: %d B | mode: %s | mtime: %s | validity: %s\n",
					entry.Name, entry.Kind, entry.SizeBytes, entry.Mode, entry.Mtime, entry.Validity)
			}
		}
	}
	if _, err := io.WriteString(out, b.String()); err != nil {
		return fmt.Errorf("writing cache status output: %w", err)
	}
	return nil
}

func printCacheGCReport(out io.Writer, report *format.CacheGCReport) error {
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "Cache Directory: %s\n", report.CacheDir)
	_, _ = fmt.Fprintf(&b, "Exists:          %t\n", report.Exists)
	_, _ = fmt.Fprintf(&b, "Dry Run:         %t\n", report.DryRun)
	if !report.Exists {
		b.WriteString("Result:          Cache directory does not exist; nothing to prune.\n")
	} else {
		_, _ = fmt.Fprintf(&b, "Kept:            %d entries (%d bytes)\n", report.KeptCount, report.KeptBytes)
		_, _ = fmt.Fprintf(&b, "Removed:         %d entries (%d bytes reclaimed)\n", report.RemovedCount, report.ReclaimedBytes)
		_, _ = fmt.Fprintf(&b, "Remaining:       %d entries (%d bytes)\n", report.RemainingCount, report.RemainingBytes)
		_, _ = fmt.Fprintf(&b, "Skipped:         %d unsafe, %d other\n", report.SkippedUnsafeCount, report.SkippedOtherCount)
		for _, item := range report.Removed {
			_, _ = fmt.Fprintf(&b, "  • %s [%s] size: %d B | reason: %s\n",
				item.Name, item.Kind, item.SizeBytes, item.Reason)
		}
	}
	if _, err := io.WriteString(out, b.String()); err != nil {
		return fmt.Errorf("writing cache gc output: %w", err)
	}
	return nil
}
