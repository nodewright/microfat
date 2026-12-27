package distpkg

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/md5" // #nosec G501 -- Debian .deb control md5sums metadata required by dpkg/APT
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

const (
	arMagic          = "!<arch>\n"
	arMemberMode     = "100644"
	arZeroID         = "0"
	arPadByte        = '\n'
	arEvenDivisor    = 2
	bytesPerKiB      = 1024
	debBinaryContent = "2.0\n"
	debCopyrightRel  = "usr/share/doc/microfat/copyright"
)

// BuildDeb builds a deterministic Debian APT .deb package from a checksum-verified release archive
// without stripping or rewriting any embedded executable bytes.
func BuildDeb(spec ReleaseSpec, arch string, archiveTarGz []byte) ([]byte, error) {
	spec, err := Validate(spec)
	if err != nil {
		return nil, err
	}
	return buildDebValidated(spec, arch, archiveTarGz)
}

func buildDebValidated(spec ReleaseSpec, arch string, archiveTarGz []byte) ([]byte, error) {
	expectedSum, err := digestForArch(spec, arch)
	if err != nil {
		return nil, err
	}
	rel, err := ExtractVerifiedRelease(archiveTarGz, expectedSum, arch)
	if err != nil {
		return nil, err
	}

	var totalBytes int64
	md5Lines := make([]string, 0, len(rel.Binaries)+1)
	for _, f := range rel.Binaries {
		totalBytes += int64(len(f.Data))
		md5Lines = append(md5Lines, fmt.Sprintf("%s  usr/bin/%s", md5Hex(f.Data), f.Name))
	}
	totalBytes += int64(len(rel.License.Data))
	md5Lines = append(md5Lines, fmt.Sprintf("%s  %s", md5Hex(rel.License.Data), debCopyrightRel))
	slices.Sort(md5Lines)
	md5sumsData := []byte(strings.Join(md5Lines, "\n") + "\n")

	installedKiB := (totalBytes + bytesPerKiB - 1) / bytesPerKiB
	modTime := time.Unix(spec.CreatedUnix, 0).UTC()

	controlText := fmt.Sprintf(`Package: microfat
Version: %s
Architecture: %s
Maintainer: %s
Installed-Size: %d
Section: utils
Priority: optional
Homepage: %s
Description: %s
`, spec.Version, arch, spec.Maintainer, installedKiB, spec.Homepage, spec.Description)

	controlTarGz, err := buildDeterministicTarGz(modTime, func(tw *tar.Writer) error {
		if err := writeTarDir(tw, "./", modTime); err != nil {
			return err
		}
		if err := writeTarReg(tw, "./control", []byte(controlText), regularFileMode, modTime); err != nil {
			return err
		}
		return writeTarReg(tw, "./md5sums", md5sumsData, regularFileMode, modTime)
	})
	if err != nil {
		return nil, fmt.Errorf("building control.tar.gz: %w", err)
	}

	dataTarGz, err := buildDeterministicTarGz(modTime, func(tw *tar.Writer) error {
		for _, dir := range []string{
			"./",
			"./usr/",
			"./usr/bin/",
			"./usr/share/",
			"./usr/share/doc/",
			"./usr/share/doc/microfat/",
		} {
			if err := writeTarDir(tw, dir, modTime); err != nil {
				return err
			}
		}
		for _, f := range rel.Binaries {
			if err := writeTarReg(tw, "./usr/bin/"+f.Name, f.Data, executableMode, modTime); err != nil {
				return err
			}
		}
		return writeTarReg(tw, "./"+debCopyrightRel, rel.License.Data, regularFileMode, modTime)
	})
	if err != nil {
		return nil, fmt.Errorf("building data.tar.gz: %w", err)
	}

	var out bytes.Buffer
	out.WriteString(arMagic)
	writeARMember(&out, "debian-binary", []byte(debBinaryContent), spec.CreatedUnix)
	writeARMember(&out, "control.tar.gz", controlTarGz, spec.CreatedUnix)
	writeARMember(&out, "data.tar.gz", dataTarGz, spec.CreatedUnix)
	return out.Bytes(), nil
}

func md5Hex(data []byte) string {
	sum := md5.Sum(data) // #nosec G401 -- Debian .deb control md5sums metadata required by dpkg/APT
	return hex.EncodeToString(sum[:])
}

func writeTarDir(tw *tar.Writer, name string, modTime time.Time) error {
	return tw.WriteHeader(&tar.Header{
		Name:     name,
		Typeflag: tar.TypeDir,
		Mode:     dirMode,
		Uid:      0,
		Gid:      0,
		Uname:    packageOwnerRoot,
		Gname:    packageOwnerRoot,
		ModTime:  modTime,
		Format:   tar.FormatUSTAR,
	})
}

func buildDeterministicTarGz(modTime time.Time, populate func(tw *tar.Writer) error) ([]byte, error) {
	var buf bytes.Buffer
	if err := buildDeterministicTarGzTo(&buf, modTime, populate); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func buildDeterministicTarGzTo(dst io.Writer, modTime time.Time, populate func(tw *tar.Writer) error) error {
	gz, err := gzip.NewWriterLevel(dst, gzip.BestCompression)
	if err != nil {
		return err
	}
	gz.ModTime = modTime
	gz.OS = 3 // Unix

	tw := tar.NewWriter(gz)
	if err := populate(tw); err != nil {
		_ = tw.Close()
		_ = gz.Close()
		return err
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		return err
	}
	return gz.Close()
}

func writeTarReg(tw *tar.Writer, name string, data []byte, mode int64, modTime time.Time) error {
	if err := tw.WriteHeader(&tar.Header{
		Name:     name,
		Typeflag: tar.TypeReg,
		Mode:     mode,
		Size:     int64(len(data)),
		Uid:      0,
		Gid:      0,
		Uname:    packageOwnerRoot,
		Gname:    packageOwnerRoot,
		ModTime:  modTime,
		Format:   tar.FormatUSTAR,
	}); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

func writeARMember(dst *bytes.Buffer, name string, data []byte, unixTime int64) {
	_, _ = fmt.Fprintf(dst, "%-16s%-12d%-6s%-6s%-8s%-10d`\n",
		name, unixTime, arZeroID, arZeroID, arMemberMode, len(data))
	dst.Write(data)
	if len(data)%arEvenDivisor == 1 {
		dst.WriteByte(arPadByte)
	}
}
