// Package distpkg generates deterministic Linux distribution packages (APT .deb, RPM .rpm/.spec,
// Nix flake, and AUR PKGBUILD/.SRCINFO) strictly from verified immutable release assets without
// modifying or stripping embedded executables.
package distpkg

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/nodewright/microfat/internal/installrelease"
	"github.com/nodewright/microfat/internal/releaseaudit"
)

const (
	// DefaultRepository is the canonical upstream GitHub repository for immutable releases.
	DefaultRepository = releaseaudit.Repository
	// DefaultMaintainer is the default package maintainer metadata string.
	DefaultMaintainer = "nodewright <maintainers@nodewright.invalid>"
	// DefaultHomepage is the canonical project homepage URL.
	DefaultHomepage = "https://github.com/nodewright/microfat"
	// DefaultDescription is the concise single-line package summary.
	DefaultDescription = "Dynamic CPU microarchitecture packaging toolkit for Linux ELF binaries"
	// DefaultLicense is the SPDX license identifier for microfat packages.
	DefaultLicense = "Apache-2.0"

	archAMD64           = "amd64"
	archARM64           = "arm64"
	rpmArchAMD64        = "x86_64"
	rpmArchARM64        = "aarch64"
	firstSupportedVer   = "0.3.0"
	maxArchiveFileBytes = 256 * 1024 * 1024
	executableMode      = 0o755
	dirMode             = 0o755
	checksumPartsCount  = 2
	sha256ByteLen       = 32
	packageOwnerRoot    = "root"
)

var (
	sha256HexRe      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	expectedBinaries = []string{"microfat", "microfat-stub", "microfat-stub-minimal"}
)

// ReleaseSpec describes a verified immutable release used to render deterministic packages.
type ReleaseSpec struct {
	Repository  string
	Version     string
	AMD64SHA256 string
	ARM64SHA256 string
	CreatedUnix int64
	Maintainer  string
	Homepage    string
	Description string
	License     string
}

// PackagedFile holds one unmodified executable extracted from a checksum-verified release archive.
type PackagedFile struct {
	Name   string
	Data   []byte
	SHA256 string
}

// Validate normalizes defaults and rejects invalid versions, repositories, digests, or timestamps.
func Validate(spec ReleaseSpec) (ReleaseSpec, error) {
	ver := strings.TrimPrefix(strings.TrimSpace(spec.Version), "v")
	parsed, err := installrelease.ParseVersion("v" + ver)
	if err != nil {
		return ReleaseSpec{}, fmt.Errorf("invalid release version %q: %w", spec.Version, err)
	}
	if installrelease.CompareVersions(parsed, firstSupportedVer) < 0 {
		return ReleaseSpec{}, fmt.Errorf("release version %s must be >= %s", parsed, firstSupportedVer)
	}
	spec.Version = parsed

	if spec.Repository == "" {
		spec.Repository = releaseaudit.RepositoryForVersion(parsed)
	}
	if spec.Repository != releaseaudit.Repository && spec.Repository != releaseaudit.LegacyRepository {
		return ReleaseSpec{}, fmt.Errorf("unsupported release repository %q", spec.Repository)
	}
	if !sha256HexRe.MatchString(spec.AMD64SHA256) {
		return ReleaseSpec{}, errors.New("amd64 archive SHA-256 must be 64 lowercase hex characters")
	}
	if !sha256HexRe.MatchString(spec.ARM64SHA256) {
		return ReleaseSpec{}, errors.New("arm64 archive SHA-256 must be 64 lowercase hex characters")
	}
	if spec.CreatedUnix < 0 {
		return ReleaseSpec{}, fmt.Errorf("created Unix timestamp must be >= 0 (got %d)", spec.CreatedUnix)
	}
	if strings.TrimSpace(spec.Maintainer) == "" {
		spec.Maintainer = DefaultMaintainer
	}
	if strings.TrimSpace(spec.Homepage) == "" {
		spec.Homepage = DefaultHomepage
	}
	if strings.TrimSpace(spec.Description) == "" {
		spec.Description = DefaultDescription
	}
	if strings.TrimSpace(spec.License) == "" {
		spec.License = DefaultLicense
	}
	return spec, nil
}

// ArchiveName returns the canonical immutable release archive filename for version and arch.
func ArchiveName(version, arch string) string {
	return "microfat_" + strings.TrimPrefix(version, "v") + "_linux_" + arch + ".tar.gz"
}

// ArchiveURL returns the HTTPS download URL for an immutable GitHub release archive.
func ArchiveURL(spec ReleaseSpec, arch string) string {
	return fmt.Sprintf("https://github.com/%s/releases/download/v%s/%s",
		spec.Repository, spec.Version, ArchiveName(spec.Version, arch))
}

func digestForArch(spec ReleaseSpec, arch string) (string, error) {
	switch arch {
	case archAMD64:
		return spec.AMD64SHA256, nil
	case archARM64:
		return spec.ARM64SHA256, nil
	default:
		return "", fmt.Errorf("unsupported architecture %q (expected amd64 or arm64)", arch)
	}
}

// LoadSpecFromChecksums parses a signed checksums.txt manifest for both Linux release archives.
func LoadSpecFromChecksums(repo, version string, checksums []byte, createdUnix int64) (ReleaseSpec, error) {
	ver := strings.TrimPrefix(strings.TrimSpace(version), "v")
	wantAMD64 := ArchiveName(ver, archAMD64)
	wantARM64 := ArchiveName(ver, archARM64)
	var amd64Sum, arm64Sum string

	for rawLine := range strings.SplitSeq(string(checksums), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != checksumPartsCount {
			return ReleaseSpec{}, fmt.Errorf("malformed checksum line %q", line)
		}
		sum, name := fields[0], strings.TrimPrefix(fields[1], "*")
		switch name {
		case wantAMD64:
			if amd64Sum != "" {
				return ReleaseSpec{}, fmt.Errorf("duplicate checksum entry for %s", wantAMD64)
			}
			amd64Sum = sum
		case wantARM64:
			if arm64Sum != "" {
				return ReleaseSpec{}, fmt.Errorf("duplicate checksum entry for %s", wantARM64)
			}
			arm64Sum = sum
		}
	}
	if amd64Sum == "" || arm64Sum == "" {
		return ReleaseSpec{}, fmt.Errorf("checksums manifest missing required archives (%s and %s)", wantAMD64, wantARM64)
	}
	return Validate(ReleaseSpec{
		Repository:  repo,
		Version:     ver,
		AMD64SHA256: amd64Sum,
		ARM64SHA256: arm64Sum,
		CreatedUnix: createdUnix,
	})
}

// ExtractVerifiedBinaries verifies archiveTarGz against expectedSHA256 before reading entries
// and returns the three unmodified executables sorted deterministically by name.
func ExtractVerifiedBinaries(archiveTarGz []byte, expectedSHA256 string) ([]PackagedFile, error) {
	if !sha256HexRe.MatchString(expectedSHA256) {
		return nil, errors.New("expected SHA-256 must be 64 lowercase hex characters")
	}
	actual := sha256Hex(archiveTarGz)
	if actual != expectedSHA256 {
		return nil, fmt.Errorf("archive SHA-256 mismatch: expected %s, got %s", expectedSHA256, actual)
	}

	gz, err := gzip.NewReader(bytes.NewReader(archiveTarGz))
	if err != nil {
		return nil, fmt.Errorf("opening gzip archive: %w", err)
	}
	defer func() { _ = gz.Close() }()

	tr := tar.NewReader(gz)
	found := make(map[string]PackagedFile, len(expectedBinaries))
	for {
		hdr, nextErr := tr.Next()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			return nil, fmt.Errorf("reading tar entry: %w", nextErr)
		}
		base, ok := cleanArchiveEntryName(hdr.Name)
		if !ok {
			return nil, fmt.Errorf("unsafe archive entry path %q", hdr.Name)
		}
		if !slices.Contains(expectedBinaries, base) {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("archive binary %q must be a regular file", base)
		}
		if _, dup := found[base]; dup {
			return nil, fmt.Errorf("duplicate archive binary %q", base)
		}
		data, readErr := io.ReadAll(io.LimitReader(tr, maxArchiveFileBytes+1))
		if readErr != nil {
			return nil, fmt.Errorf("reading archive binary %q: %w", base, readErr)
		}
		if len(data) > maxArchiveFileBytes {
			return nil, fmt.Errorf("archive binary %q exceeds %d bytes", base, maxArchiveFileBytes)
		}
		found[base] = PackagedFile{
			Name:   base,
			Data:   data,
			SHA256: sha256Hex(data),
		}
	}

	files := make([]PackagedFile, 0, len(expectedBinaries))
	for _, name := range expectedBinaries {
		pf, ok := found[name]
		if !ok {
			return nil, fmt.Errorf("archive missing required binary %q", name)
		}
		files = append(files, pf)
	}
	return files, nil
}

func cleanArchiveEntryName(raw string) (string, bool) {
	if raw == "" || strings.HasPrefix(raw, "/") || strings.Contains(raw, `\`) {
		return "", false
	}
	cleaned := path.Clean(raw)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", false
	}
	return path.Base(cleaned), true
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
