// Command dist-packages generates deterministic Linux distribution packages (APT .deb, RPM .rpm/.spec,
// Nix flake, and AUR PKGBUILD/.SRCINFO) strictly from verified immutable release assets.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/nodewright/microfat/internal/distpkg"
)

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dist-packages", flag.ContinueOnError)
	fs.SetOutput(stderr)
	version := fs.String("version", "", "Release version (e.g. v0.6.0 or 0.6.0)")
	checksumsPath := fs.String("checksums", "", "Path to verified checksums.txt")
	outDir := fs.String("out-dir", "", "Output directory for generated distribution artifacts")
	repo := fs.String("repository", "", "GitHub repository override (default: nodewright/microfat)")
	epoch := fs.Int64("source-date-epoch", 0, "Reproducible Unix timestamp for generated archives")
	amd64Archive := fs.String("amd64-archive", "", "Optional verified linux/amd64 release .tar.gz for .deb/.rpm output")
	arm64Archive := fs.String("arm64-archive", "", "Optional verified linux/arm64 release .tar.gz for .deb/.rpm output")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *version == "" || *checksumsPath == "" || *outDir == "" {
		_, _ = fmt.Fprintln(stderr, "dist-packages: --version, --checksums, and --out-dir are required")
		return 1
	}

	sumsBytes, err := os.ReadFile(filepath.Clean(*checksumsPath))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "dist-packages: reading checksums: %v\n", err)
		return 1
	}
	spec, err := distpkg.LoadSpecFromChecksums(*repo, *version, sumsBytes, *epoch)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "dist-packages: %v\n", err)
		return 1
	}

	opts := distpkg.GenerateOptions{
		Spec:   spec,
		OutDir: *outDir,
	}
	if *amd64Archive != "" {
		opts.AMD64Archive, err = os.ReadFile(filepath.Clean(*amd64Archive))
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "dist-packages: reading amd64 archive: %v\n", err)
			return 1
		}
	}
	if *arm64Archive != "" {
		opts.ARM64Archive, err = os.ReadFile(filepath.Clean(*arm64Archive))
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "dist-packages: reading arm64 archive: %v\n", err)
			return 1
		}
	}

	res, err := distpkg.GenerateAll(opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "dist-packages: %v\n", err)
		return 1
	}
	for _, art := range res.Artifacts {
		_, _ = fmt.Fprintf(stdout, "%s  %s\n", art.SHA256, art.RelPath)
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
