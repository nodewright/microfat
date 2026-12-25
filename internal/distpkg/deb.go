package distpkg

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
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
	files, err := ExtractVerifiedBinaries(archiveTarGz, expectedSum)
	if err != nil {
		return nil, err
	}

	var totalBytes int64
	for _, f := range files {
		totalBytes += int64(len(f.Data))
	}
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
		return writeTarReg(tw, "./control", []byte(controlText), 0o644, modTime)
	})
	if err != nil {
		return nil, fmt.Errorf("building control.tar.gz: %w", err)
	}

	dataTarGz, err := buildDeterministicTarGz(modTime, func(tw *tar.Writer) error {
		for _, dir := range []string{"./usr/", "./usr/bin/"} {
			if err := tw.WriteHeader(&tar.Header{
				Name:     dir,
				Typeflag: tar.TypeDir,
				Mode:     dirMode,
				Uid:      0,
				Gid:      0,
				Uname:    packageOwnerRoot,
				Gname:    packageOwnerRoot,
				ModTime:  modTime,
				Format:   tar.FormatUSTAR,
			}); err != nil {
				return err
			}
		}
		for _, f := range files {
			if err := writeTarReg(tw, "./usr/bin/"+f.Name, f.Data, executableMode, modTime); err != nil {
				return err
			}
		}
		return nil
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

func writeARMember(out *bytes.Buffer, name string, data []byte, mtime int64) {
	_, _ = fmt.Fprintf(out, "%-16s%-12d%-6s%-6s%-8s%-10d`\n",
		name, mtime, arZeroID, arZeroID, arMemberMode, len(data))
	out.Write(data)
	if len(data)%arEvenDivisor == 1 {
		out.WriteByte(arPadByte)
	}
}
