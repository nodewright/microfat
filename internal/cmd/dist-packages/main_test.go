package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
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

func makeArchiveFile(t *testing.T, dir, name string) (path string, sum string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, bin := range []string{"microfat", "microfat-stub", "microfat-stub-minimal"} {
		data := []byte("\x7fELF-" + bin)
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: bin, Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(data))}))
		_, err := tw.Write(data)
		require.NoError(t, err)
	}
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
	amdPath, amdSum := makeArchiveFile(t, dir, distpkg.ArchiveName(testPkgVersion, "amd64"))
	armPath, armSum := makeArchiveFile(t, dir, distpkg.ArchiveName(testPkgVersion, "arm64"))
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

	// Metadata-only mode succeeds without archives.
	stdout.Reset()
	stderr.Reset()
	metaOut := filepath.Join(dir, "meta")
	code = run([]string{flagVersion, testPkgVersion, flagChecksums, sumsPath, flagOutDir, metaOut}, &stdout, &stderr)
	assert.Equal(t, 0, code, stderr.String())
	assert.Contains(t, stdout.String(), "aur/PKGBUILD")
	assert.NotContains(t, stdout.String(), ".deb")

	// Error cases.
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
