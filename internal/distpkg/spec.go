// Package distpkg generates deterministic Linux distribution packages (APT .deb, RPM .rpm/.spec,
// Nix flake, and AUR PKGBUILD/.SRCINFO) strictly from verified immutable release assets without
// modifying or stripping embedded executables.
package distpkg

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/nodewright/microfat/internal/installrelease"
	"github.com/nodewright/microfat/internal/releaseaudit"
)

const (
	// DefaultRepository is the canonical upstream GitHub repository for immutable releases.
	DefaultRepository = releaseaudit.Repository
	// DefaultMaintainer is the default package maintainer metadata string.
	DefaultMaintainer = "nodewright <microfat@users.noreply.github.com>"
	// DefaultHomepage is the canonical project homepage URL.
	DefaultHomepage = "https://github.com/nodewright/microfat"
	// DefaultDescription is the concise single-line package summary.
	DefaultDescription = "Dynamic CPU microarchitecture packaging toolkit for Linux ELF binaries"
	// DefaultLicense is the SPDX license identifier for microfat packages.
	DefaultLicense = "Apache-2.0"

	archAMD64                 = "amd64"
	archARM64                 = "arm64"
	rpmArchAMD64              = "x86_64"
	rpmArchARM64              = "aarch64"
	firstSupportedVer         = "0.3.0"
	maxArchiveDecompressedLen = int64(500 * 1024 * 1024)
	maxArchiveEntries         = 1024
	maxArchiveFileBytes       = 256 * 1024 * 1024
	maxLicenseFileBytes       = 1 * 1024 * 1024
	licenseFileName           = "LICENSE"
	executableMode            = 0o755
	regularFileMode           = 0o644
	dirMode                   = 0o755
	checksumPartsCount        = 2
	sha256ByteLen             = 32
	packageOwnerRoot          = "root"
	elfHeaderBytes            = 64
	elfTypeOffset             = 16
	elfMachineOffset          = 18
	elfVersionOffset          = 20
	elfEhsizeOffset           = 52
	drainBlockSize            = 4096
)

var (
	sha256HexRe      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	licenseIdentRe   = regexp.MustCompile(`^[A-Za-z0-9.+-]+$`)
	expectedBinaries = []string{"microfat", "microfat-stub", "microfat-stub-minimal"}
)

const forbiddenMetaChars = "%$`'\"\\"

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

// PackagedFile holds one unmodified file extracted from a checksum-verified release archive.
type PackagedFile struct {
	Name   string
	Data   []byte
	SHA256 string
}

// ExtractedRelease holds the three unmodified ELF binaries and root LICENSE from a verified archive.
type ExtractedRelease struct {
	Binaries []PackagedFile
	License  PackagedFile
}

// Validate normalizes defaults and rejects invalid versions, repositories, digests, timestamps, or metadata.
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
	if err := validateMetadataFields(spec); err != nil {
		return ReleaseSpec{}, err
	}
	return spec, nil
}

func validateMetadataFields(spec ReleaseSpec) error {
	for _, field := range []struct {
		name string
		val  string
	}{
		{"maintainer", spec.Maintainer},
		{"description", spec.Description},
		{"homepage", spec.Homepage},
		{"license", spec.License},
	} {
		if err := validatePrintableSafe(field.name, field.val); err != nil {
			return err
		}
	}
	if !strings.HasPrefix(spec.Homepage, "https://") || strings.ContainsFunc(spec.Homepage, unicode.IsSpace) {
		return fmt.Errorf("homepage %q must start with https:// and contain no whitespace", spec.Homepage)
	}
	if !licenseIdentRe.MatchString(spec.License) {
		return fmt.Errorf("license %q must match %s", spec.License, licenseIdentRe.String())
	}
	return nil
}

func validatePrintableSafe(name, val string) error {
	for _, r := range val {
		if unicode.IsControl(r) || r == '\n' || r == '\r' || r == 0 {
			return fmt.Errorf("%s contains control or newline characters", name)
		}
	}
	if strings.ContainsAny(val, forbiddenMetaChars) {
		return fmt.Errorf("%s contains disallowed shell or template metacharacters", name)
	}
	return nil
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

// ExtractVerifiedBinaries verifies archiveTarGz against expectedSHA256 and arch, returning the three
// unmodified executables sorted deterministically by name.
func ExtractVerifiedBinaries(archiveTarGz []byte, expectedSHA256, arch string) ([]PackagedFile, error) {
	rel, err := ExtractVerifiedRelease(archiveTarGz, expectedSHA256, arch)
	if err != nil {
		return nil, err
	}
	return rel.Binaries, nil
}

// ExtractVerifiedRelease verifies archiveTarGz against expectedSHA256 before reading entries,
// enforcing bounded decompression, exact root matching, executable permissions, ELF64 architecture
// matching for arch, and presence of the root LICENSE file.
func ExtractVerifiedRelease(archiveTarGz []byte, expectedSHA256, arch string) (*ExtractedRelease, error) {
	if !sha256HexRe.MatchString(expectedSHA256) {
		return nil, errors.New("expected SHA-256 must be 64 lowercase hex characters")
	}
	if _, err := expectedELFMachine(arch); err != nil {
		return nil, err
	}
	if actual := sha256Hex(archiveTarGz); actual != expectedSHA256 {
		return nil, fmt.Errorf("archive SHA-256 mismatch: expected %s, got %s", expectedSHA256, actual)
	}

	gz, err := gzip.NewReader(bytes.NewReader(archiveTarGz))
	if err != nil {
		return nil, fmt.Errorf("opening gzip archive: %w", err)
	}
	defer func() { _ = gz.Close() }()

	bounded := &io.LimitedReader{R: gz, N: maxArchiveDecompressedLen + 1}
	tr := tar.NewReader(bounded)
	seen := make(map[string]bool)
	foundBins := make(map[string]PackagedFile, len(expectedBinaries))
	var licenseFile *PackagedFile

	for {
		hdr, nextErr := tr.Next()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			return nil, fmt.Errorf("reading tar entry: %w", nextErr)
		}
		cleaned, ok := cleanArchiveEntryPath(hdr.Name)
		if !ok || seen[cleaned] {
			return nil, fmt.Errorf("unsafe or duplicate archive entry path %q", hdr.Name)
		}
		if len(seen) >= maxArchiveEntries {
			return nil, fmt.Errorf("archive entry count exceeds %d", maxArchiveEntries)
		}
		seen[cleaned] = true

		if slices.Contains(expectedBinaries, cleaned) {
			pf, err := readVerifiedBinaryEntry(tr, hdr, cleaned, arch)
			if err != nil {
				return nil, err
			}
			foundBins[cleaned] = pf
			continue
		}
		if cleaned == licenseFileName {
			lf, err := readVerifiedLicenseEntry(tr, hdr)
			if err != nil {
				return nil, err
			}
			licenseFile = &lf
		}
	}

	if err := drainTarPadding(bounded); err != nil {
		return nil, err
	}
	binaries := make([]PackagedFile, 0, len(expectedBinaries))
	for _, name := range expectedBinaries {
		pf, ok := foundBins[name]
		if !ok {
			return nil, fmt.Errorf("archive missing required binary %q", name)
		}
		binaries = append(binaries, pf)
	}
	if licenseFile == nil {
		return nil, fmt.Errorf("archive missing required %s file", licenseFileName)
	}
	return &ExtractedRelease{Binaries: binaries, License: *licenseFile}, nil
}

func readVerifiedBinaryEntry(tr *tar.Reader, hdr *tar.Header, name, arch string) (PackagedFile, error) {
	if hdr.Typeflag != tar.TypeReg {
		return PackagedFile{}, fmt.Errorf("archive binary %q must be a regular file", name)
	}
	if hdr.Size <= 0 || hdr.Size > maxArchiveFileBytes || hdr.Mode&0o111 == 0 {
		return PackagedFile{}, fmt.Errorf("archive binary %q must be nonempty, bounded, and executable", name)
	}
	data, err := readExactTarPayload(tr, hdr.Size, maxArchiveFileBytes)
	if err != nil {
		return PackagedFile{}, fmt.Errorf("reading archive binary %q: %w", name, err)
	}
	if err := validateELF64ForArch(data, arch); err != nil {
		return PackagedFile{}, fmt.Errorf("validating archive binary %q: %w", name, err)
	}
	return PackagedFile{Name: name, Data: data, SHA256: sha256Hex(data)}, nil
}

func readVerifiedLicenseEntry(tr *tar.Reader, hdr *tar.Header) (PackagedFile, error) {
	if hdr.Typeflag != tar.TypeReg {
		return PackagedFile{}, fmt.Errorf("archive %s must be a regular file", licenseFileName)
	}
	if hdr.Size <= 0 || hdr.Size > maxLicenseFileBytes {
		return PackagedFile{}, fmt.Errorf("archive %s must be nonempty and <= %d bytes", licenseFileName, maxLicenseFileBytes)
	}
	data, err := readExactTarPayload(tr, hdr.Size, maxLicenseFileBytes)
	if err != nil {
		return PackagedFile{}, fmt.Errorf("reading archive %s: %w", licenseFileName, err)
	}
	return PackagedFile{Name: licenseFileName, Data: data, SHA256: sha256Hex(data)}, nil
}

func readExactTarPayload(tr *tar.Reader, expectedSize, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(tr, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit || int64(len(data)) != expectedSize {
		return nil, errors.New("tar payload length mismatch")
	}
	return data, nil
}

func expectedELFMachine(arch string) (elf.Machine, error) {
	switch arch {
	case archAMD64:
		return elf.EM_X86_64, nil
	case archARM64:
		return elf.EM_AARCH64, nil
	default:
		return 0, fmt.Errorf("unsupported architecture %q (expected amd64 or arm64)", arch)
	}
}

func validateELF64ForArch(data []byte, arch string) error {
	wantMachine, err := expectedELFMachine(arch)
	if err != nil {
		return err
	}
	if len(data) < elfHeaderBytes {
		return errors.New("ELF header truncated")
	}
	typeVal := elf.Type(binary.LittleEndian.Uint16(data[elfTypeOffset:]))
	if string(data[:len(elf.ELFMAG)]) != elf.ELFMAG ||
		data[elf.EI_CLASS] != byte(elf.ELFCLASS64) ||
		data[elf.EI_DATA] != byte(elf.ELFDATA2LSB) ||
		data[elf.EI_VERSION] != byte(elf.EV_CURRENT) ||
		binary.LittleEndian.Uint32(data[elfVersionOffset:]) != uint32(elf.EV_CURRENT) ||
		binary.LittleEndian.Uint16(data[elfEhsizeOffset:]) != elfHeaderBytes ||
		elf.Machine(binary.LittleEndian.Uint16(data[elfMachineOffset:])) != wantMachine ||
		(typeVal != elf.ET_EXEC && typeVal != elf.ET_DYN) {
		return fmt.Errorf("ELF executable architecture does not match %s", arch)
	}
	return nil
}

func drainTarPadding(reader *io.LimitedReader) error {
	buf := make([]byte, drainBlockSize)
	for {
		n, err := reader.Read(buf)
		for _, b := range buf[:n] {
			if b != 0 {
				return errors.New("unexpected data after tar archive")
			}
		}
		if reader.N == 0 {
			return errors.New("archive exceeds decompressed size limit")
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func cleanArchiveEntryPath(raw string) (string, bool) {
	if raw == "" || path.IsAbs(raw) || strings.ContainsAny(raw, "\\\x00") {
		return "", false
	}
	if slices.Contains(strings.Split(raw, "/"), "..") {
		return "", false
	}
	cleaned := path.Clean(raw)
	if cleaned == "." {
		return "", false
	}
	return cleaned, true
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
