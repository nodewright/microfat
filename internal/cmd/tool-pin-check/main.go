// Command tool-pin-check validates .config/tool-versions.env, installer pins,
// and Renovate invariants, and optionally verifies or refreshes upstream digests.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/nodewright/microfat/internal/toolpins"
)

const defaultCommandTimeout = 5 * time.Minute

func run(args []string, stdout, stderr io.Writer) int {
	return runWithOptions(args, stdout, stderr, toolpins.ClientOptions{})
}

func runWithOptions(args []string, stdout, stderr io.Writer, opts toolpins.ClientOptions) int {
	fs := flag.NewFlagSet("tool-pin-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rootDir := fs.String("root", ".", "Repository root directory")
	verifyUpstream := fs.Bool("verify-upstream", false, "Verify pinned release digests against upstream GitHub releases")
	changedFrom := fs.String("changed-from", "", "With --verify-upstream, verify only tools whose pins changed compared to PATH")
	includeCosign := fs.Bool("include-cosign", false, "With --verify-upstream --changed-from, also verify cosign pins")
	toolFilter := fs.String("tool", "", "Comma-separated tool filter for --verify-upstream or single tool for --check-updates")
	refreshTool := fs.String("refresh", "", "Fetch upstream release assets and print copy-ready pin lines for TOOL")
	refreshVer := fs.String("version", "", "Optional release tag/version override when using --refresh")
	writePins := fs.Bool("write", false, "Atomically update .config/tool-versions.env in place when using --refresh")
	checkUpdatesDir := fs.String("check-updates", "", "Check paired-digest managed tools for updates and write report to DIR")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr,
			"usage: tool-pin-check [--root DIR] [--verify-upstream [--changed-from PATH] [--include-cosign] [--tool CSV] | "+
				"--refresh TOOL [--version TAG] [--write] | --check-updates DIR [--tool TOOL]]")
		return 1
	}

	hasRefresh := strings.TrimSpace(*refreshTool) != ""
	hasCheckUpdates := strings.TrimSpace(*checkUpdatesDir) != ""
	if err := validateFlagCombinations(*verifyUpstream, hasRefresh, hasCheckUpdates,
		*writePins, strings.TrimSpace(*changedFrom) != "", *includeCosign, strings.TrimSpace(*toolFilter) != ""); err != nil {
		_, _ = fmt.Fprintf(stderr, "tool-pin-check error: %v\n", err)
		return 1
	}

	if hasRefresh {
		return runRefresh(*rootDir, *refreshTool, *refreshVer, *writePins, stdout, stderr, opts)
	}
	if hasCheckUpdates {
		return runCheckUpdates(*rootDir, *checkUpdatesDir, *toolFilter, stdout, stderr, opts)
	}

	if err := toolpins.CheckStatic(*rootDir); err != nil {
		_, _ = fmt.Fprintf(stderr, "tool-pin-check failed:\n%v\n", err)
		return 1
	}
	if !*verifyUpstream {
		_, _ = fmt.Fprintln(stdout, "tool-pin-check: OK (static pins, installers, and Renovate contracts verified)")
		return 0
	}
	return runVerifyUpstream(*rootDir, *changedFrom, *includeCosign, *toolFilter, stdout, stderr, opts)
}

func validateFlagCombinations(
	verifyUpstream, hasRefresh, hasCheckUpdates, writePins, hasChangedFrom, includeCosign, hasToolFilter bool,
) error {
	modeCount := 0
	if verifyUpstream {
		modeCount++
	}
	if hasRefresh {
		modeCount++
	}
	if hasCheckUpdates {
		modeCount++
	}
	if modeCount > 1 {
		return errors.New("--verify-upstream, --refresh, and --check-updates cannot be combined")
	}
	if writePins && !hasRefresh {
		return errors.New("--write requires --refresh")
	}
	if (hasChangedFrom || includeCosign) && !verifyUpstream {
		return errors.New("--changed-from and --include-cosign require --verify-upstream")
	}
	if hasToolFilter && !verifyUpstream && !hasCheckUpdates {
		return errors.New("--tool requires --verify-upstream or --check-updates")
	}
	if hasToolFilter && hasChangedFrom {
		return errors.New("--tool cannot be combined with --changed-from")
	}
	return nil
}

func runRefresh(
	rootDir, toolName, version string,
	writePins bool,
	stdout, stderr io.Writer,
	opts toolpins.ClientOptions,
) int {
	ctx, cancel := commandContext()
	var (
		out string
		err error
	)
	if writePins {
		out, err = toolpins.RefreshToolWrite(ctx, rootDir, toolName, version, opts)
	} else {
		out, err = toolpins.RefreshTool(ctx, rootDir, toolName, version, opts)
	}
	cancel()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "tool-pin-check refresh error: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprint(stdout, out)
	return 0
}

func runCheckUpdates(
	rootDir, outDir, toolFilter string,
	stdout, stderr io.Writer,
	opts toolpins.ClientOptions,
) int {
	ctx, cancel := commandContext()
	hasUpdates, err := toolpins.CheckManagedUpdates(ctx, rootDir, outDir, toolFilter, opts)
	cancel()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "tool-pin-check update check error: %v\n", err)
		return 1
	}
	if hasUpdates {
		_, _ = fmt.Fprintf(stderr, "tool-pin-check: managed paired-digest updates available (see %s)\n", outDir)
		return 1
	}
	_, _ = fmt.Fprintln(stdout, "tool-pin-check: all managed paired-digest pins are up to date")
	return 0
}

func runVerifyUpstream(
	rootDir, changedFrom string,
	includeCosign bool,
	toolFilter string,
	stdout, stderr io.Writer,
	opts toolpins.ClientOptions,
) int {
	ctx, cancel := commandContext()
	var (
		results []toolpins.VerifyResult
		err     error
	)
	switch {
	case strings.TrimSpace(changedFrom) != "":
		results, err = toolpins.VerifyUpstreamChanged(ctx, rootDir, changedFrom, includeCosign, opts)
	case strings.TrimSpace(toolFilter) != "":
		results, err = toolpins.VerifyUpstreamTools(ctx, rootDir, strings.Split(toolFilter, ","), opts)
	default:
		results, err = toolpins.VerifyUpstream(ctx, rootDir, opts)
	}
	cancel()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "tool-pin-check upstream verification failed:\n%v\n", err)
		return 1
	}
	if strings.TrimSpace(changedFrom) != "" {
		_, _ = fmt.Fprintf(stdout, "tool-pin-check: OK (%d changed upstream release pins verified)\n", len(results))
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "tool-pin-check: OK (%d upstream release pins verified)\n", len(results))
	return 0
}

func commandContext() (context.Context, context.CancelFunc) {
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	ctx, cancel := context.WithTimeout(sigCtx, defaultCommandTimeout)
	return ctx, func() {
		cancel()
		stop()
	}
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
