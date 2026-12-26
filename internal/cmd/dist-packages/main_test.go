package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/nodewright/microfat/internal/distpkg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	flagVersion    = "--version"
	flagChecksums  = "--checksums"
	flagOutDir     = "--out-dir"
	testPkgVersion = "0.6.0"
)

func makeArchiveFile(t *testing.T, dir, name string, machine elf.Machine) (path string, sum string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, bin := range []string{"microfat", "microfat-stub", "microfat-stub-minimal"} {
		data := make([]byte, 64+len(bin))
		copy(data[:4], elf.ELFMAG)
		data[elf.EI_CLASS] = byte(elf.ELFCLASS64)
		data[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
		data[elf.EI_VERSION] = byte(elf.EV_CURRENT)
		binary.LittleEndian.PutUint16(data[16:], uint16(elf.ET_EXEC))
		binary.LittleEndian.PutUint16(data[18:], uint16(machine))
		binary.LittleEndian.PutUint32(data[20:], uint32(elf.EV_CURRENT))
		binary.LittleEndian.PutUint16(data[52:], 64)
		copy(data[64:], bin)
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: bin, Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(data))}))
		_, err := tw.Write(data)
		require.NoError(t, err)
	}
	lic := []byte("Apache-2.0\n")
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "LICENSE", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(lic))}))
	_, err := tw.Write(lic)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	raw := buf.Bytes()
	digest := sha256.Sum256(raw)
	path = filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	return path, hex.EncodeToString(digest[:])
}

func TestRun(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	amdPath, amdSum := makeArchiveFile(t, dir, distpkg.ArchiveName(testPkgVersion, "amd64"), elf.EM_X86_64)
	armPath, armSum := makeArchiveFile(t, dir, distpkg.ArchiveName(testPkgVersion, "arm64"), elf.EM_AARCH64)
	sumsPath := filepath.Join(dir, "checksums.txt")
	sumsRaw := amdSum + "  " + distpkg.ArchiveName(testPkgVersion, "amd64") + "\n" +
		armSum + "  " + distpkg.ArchiveName(testPkgVersion, "arm64") + "\n"
	require.NoError(t, os.WriteFile(sumsPath, []byte(sumsRaw), 0o600))

	outDir := filepath.Join(dir, "out")
	var stdout, stderr bytes.Buffer
	code := run([]string{
		flagVersion, "v" + testPkgVersion,
		flagChecksums, sumsPath,
		flagOutDir, outDir,
		"--source-date-epoch", "1787884200",
		"--amd64-archive", amdPath,
		"--arm64-archive", armPath,
	}, &stdout, &stderr)
	assert.Equal(t, 0, code, stderr.String())
	assert.Contains(t, stdout.String(), "deb/microfat_"+testPkgVersion+"_amd64.deb")
	assert.Contains(t, stdout.String(), "rpm/microfat-"+testPkgVersion+"-1.aarch64.rpm")
	assert.Contains(t, stdout.String(), "nix/flake.nix")

	stdout.Reset()
	stderr.Reset()
	metaOut := filepath.Join(dir, "meta")
	code = run([]string{flagVersion, testPkgVersion, flagChecksums, sumsPath, flagOutDir, metaOut}, &stdout, &stderr)
	assert.Equal(t, 0, code, stderr.String())
	assert.Contains(t, stdout.String(), "aur/PKGBUILD")
	assert.NotContains(t, stdout.String(), ".deb")

	for _, args := range [][]string{
		{"--unknown"},
		{flagVersion, testPkgVersion},
		{flagVersion, testPkgVersion, flagChecksums, filepath.Join(dir, "missing"), flagOutDir, outDir},
		{flagVersion, "0.2.0", flagChecksums, sumsPath, flagOutDir, outDir},
		{flagVersion, testPkgVersion, flagChecksums, sumsPath, flagOutDir, outDir, "--amd64-archive", filepath.Join(dir, "missing")},
		{flagVersion, testPkgVersion, flagChecksums, sumsPath, flagOutDir, outDir, "--arm64-archive", filepath.Join(dir, "missing")},
		{flagVersion, testPkgVersion, flagChecksums, sumsPath, flagOutDir, outDir, "--amd64-archive", sumsPath},
	} {
		stdout.Reset()
		stderr.Reset()
		assert.Equal(t, 1, run(args, &stdout, &stderr), args)
	}
}
