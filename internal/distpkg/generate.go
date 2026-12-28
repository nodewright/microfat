package distpkg

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	outDirMode  = 0o755
	outFileMode = 0o644
)

// GenerateOptions configures deterministic generation of distribution package artifacts.
type GenerateOptions struct {
	Spec         ReleaseSpec
	OutDir       string
	AMD64Archive []byte
	ARM64Archive []byte
}

// GeneratedArtifact identifies one written output file and its SHA-256 digest.
type GeneratedArtifact struct {
	RelPath string
	SHA256  string
}

// GenerateResult summarizes every generated distribution artifact and its checksums manifest.
type GenerateResult struct {
	Artifacts []GeneratedArtifact
}

// GenerateAll renders deterministic Nix, AUR, RPM spec, and optional .deb/.rpm packages
// alongside a sorted SHA256SUMS manifest in opts.OutDir.
func GenerateAll(opts GenerateOptions) (*GenerateResult, error) {
	spec, err := Validate(opts.Spec)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.OutDir) == "" {
		return nil, fmt.Errorf("output directory must not be empty")
	}

	nixFlake, err := renderNixFlakeValidated(spec)
	if err != nil {
		return nil, err
	}

	files := map[string][]byte{
		"nix/flake.nix":     nixFlake,
		"aur/PKGBUILD":      renderAURPKGBUILDValidated(spec),
		"aur/.SRCINFO":      renderAURSRCINFOValidated(spec),
		"rpm/microfat.spec": renderRPMSpecValidated(spec),
	}

	for _, entry := range []struct {
		arch string
		data []byte
	}{
		{archAMD64, opts.AMD64Archive},
		{archARM64, opts.ARM64Archive},
	} {
		if len(entry.data) == 0 {
			continue
		}
		deb, err := buildDebValidated(spec, entry.arch, entry.data)
		if err != nil {
			return nil, fmt.Errorf("building %s .deb: %w", entry.arch, err)
		}
		rpm, err := buildRPMValidated(spec, entry.arch, entry.data)
		if err != nil {
			return nil, fmt.Errorf("building %s .rpm: %w", entry.arch, err)
		}
		rpmArch, _ := rpmArchFor(entry.arch)
		files[fmt.Sprintf("deb/microfat_%s_%s.deb", spec.Version, entry.arch)] = deb
		files[fmt.Sprintf("rpm/microfat-%s-1.%s.rpm", spec.Version, rpmArch)] = rpm
	}

	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	var sums strings.Builder
	artifacts := make([]GeneratedArtifact, 0, len(keys))
	for _, rel := range keys {
		full := filepath.Join(opts.OutDir, filepath.FromSlash(rel))
		// #nosec G301 -- public distribution package output directory.
		if err := os.MkdirAll(filepath.Dir(full), outDirMode); err != nil {
			return nil, fmt.Errorf("creating directory for %s: %w", rel, err)
		}
		// #nosec G306 -- public distribution package artifact (readable by _apt and rpm).
		if err := os.WriteFile(full, files[rel], outFileMode); err != nil {
			return nil, fmt.Errorf("writing %s: %w", rel, err)
		}
		sum := sha256Hex(files[rel])
		artifacts = append(artifacts, GeneratedArtifact{RelPath: rel, SHA256: sum})
		_, _ = fmt.Fprintf(&sums, "%s  %s\n", sum, rel)
	}

	sumsPath := filepath.Join(opts.OutDir, "SHA256SUMS")
	// #nosec G306 -- public distribution checksums manifest (readable by package managers).
	if err := os.WriteFile(sumsPath, []byte(sums.String()), outFileMode); err != nil {
		return nil, fmt.Errorf("writing SHA256SUMS: %w", err)
	}
	return &GenerateResult{Artifacts: artifacts}, nil
}
