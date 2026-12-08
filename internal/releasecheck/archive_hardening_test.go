package releasecheck

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExtractArchiveFileToDiskRejectsNegativeSize(t *testing.T) {
	t.Parallel()

	var total int64
	dest := filepath.Join(t.TempDir(), "neg.bin")
	hdr := &tar.Header{
		Name:     "neg.bin",
		Typeflag: tar.TypeReg,
		Mode:     0o755,
		Size:     -1,
	}
	_, err := extractArchiveFileToDisk(bytes.NewReader(nil), hdr, dest, false, &total)
	require.Error(t, err)
	require.ErrorContains(t, err, "negative size")
	assert.Zero(t, total)

	total = maxTotalExtractBytes - 10
	overHdr := &tar.Header{
		Name:     "overflow.bin",
		Typeflag: tar.TypeReg,
		Mode:     0o755,
		Size:     20,
	}
	_, err = extractArchiveFileToDisk(bytes.NewReader(make([]byte, 20)), overHdr, dest, false, &total)
	require.Error(t, err)
	require.ErrorContains(t, err, "total size limit")
}

func TestArchiveEntryLimitsRejectExcessiveAndRepeatedDotEntries(t *testing.T) {
	t.Parallel()

	buildManyEntriesArchive := func(t *testing.T, repeatedDot bool) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "entries.tar.gz")
		f, err := os.Create(p)
		require.NoError(t, err)
		gz := gzip.NewWriter(f)
		tw := tar.NewWriter(gz)
		for i := range maxArchiveEntries + 1 {
			if repeatedDot {
				require.NoError(t, tw.WriteHeader(&tar.Header{
					Name:     ".",
					Typeflag: tar.TypeDir,
					Mode:     0o755,
				}))
				continue
			}
			require.NoError(t, tw.WriteHeader(&tar.Header{
				Name:     fmt.Sprintf("f-%04d", i),
				Typeflag: tar.TypeReg,
				Mode:     0o644,
				Size:     0,
			}))
		}
		require.NoError(t, tw.Close())
		require.NoError(t, gz.Close())
		require.NoError(t, f.Close())
		return p
	}

	contract, err := NewReleaseContract("0.5.0")
	require.NoError(t, err)

	for _, tc := range []struct {
		name        string
		repeatedDot bool
	}{
		{name: "RepeatedDotHeaders", repeatedDot: true},
		{name: "ExcessiveDistinctFiles", repeatedDot: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			archive := buildManyEntriesArchive(t, tc.repeatedDot)

			_, valErr := ValidateArchive(archive, ArchAMD64, contract)
			require.ErrorContains(t, valErr, "entry limit")

			extErr := ExtractArchiveSafely(archive, filepath.Join(t.TempDir(), "out"))
			require.ErrorContains(t, extErr, "entry limit")

			fileErr := ExtractFileFromArchive(archive, "microfat", filepath.Join(t.TempDir(), "microfat"))
			require.ErrorContains(t, fileErr, "entry limit")
		})
	}
}

func TestExtractFileFromArchiveAtomicNoFollow(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	archive := filepath.Join(dir, "sample.tar.gz")
	f, err := os.Create(archive)
	require.NoError(t, err)
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	payload := []byte("extracted-binary-bytes")
	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name:     "microfat",
		Typeflag: tar.TypeReg,
		Mode:     0o755,
		Size:     int64(len(payload)),
	}))
	_, err = tw.Write(payload)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	require.NoError(t, f.Close())

	victim := filepath.Join(dir, "victim")
	require.NoError(t, os.WriteFile(victim, []byte("untouched"), 0o600))
	symlinkDest := filepath.Join(dir, "dest-symlink")
	require.NoError(t, os.Symlink(victim, symlinkDest))

	err = ExtractFileFromArchive(archive, "microfat", symlinkDest)
	require.Error(t, err)
	require.ErrorContains(t, err, "non-regular")

	victimBytes, readErr := os.ReadFile(victim)
	require.NoError(t, readErr)
	assert.Equal(t, "untouched", string(victimBytes))

	regularDest := filepath.Join(dir, "dest-regular")
	require.NoError(t, ExtractFileFromArchive(archive, "microfat", regularDest))
	gotBytes, readErr := os.ReadFile(regularDest)
	require.NoError(t, readErr)
	assert.Equal(t, payload, gotBytes)

	// Overwriting an existing regular file succeeds atomically.
	require.NoError(t, writeFileAtomicNoFollow(regularDest, []byte("updated-bytes"), execPerms))
	updatedBytes, readErr := os.ReadFile(regularDest)
	require.NoError(t, readErr)
	assert.Equal(t, []byte("updated-bytes"), updatedBytes)

	// Missing parent dir fails CreateTemp cleanly without leaving leftovers.
	require.Error(t, writeFileAtomicNoFollow(filepath.Join(dir, "missing-dir", "out"), payload, execPerms))

	// Overlong filename triggers a non-ErrNotExist Lstat error (ENAMETOOLONG) and cleans up temp file.
	require.Error(t, writeFileAtomicNoFollow(filepath.Join(dir, strings.Repeat("a", 300)), payload, execPerms))

	// Ensure no stale .microfat-extract-*.tmp files remain after symlink rejection.
	matches, globErr := filepath.Glob(filepath.Join(dir, ".microfat-extract-*.tmp"))
	require.NoError(t, globErr)
	assert.Empty(t, matches)
}

func TestValidateHelperRejectsSymlink(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	target := filepath.Join(dir, "real-helper")
	require.NoError(t, os.WriteFile(target, []byte("not-elf"), 0o700))
	link := filepath.Join(dir, "microfat-install_0.5.0_linux_amd64")
	require.NoError(t, os.Symlink(target, link))

	_, err := ValidateArtifact(link)
	require.Error(t, err)
}

func TestExtractFileFromArchiveRejectsTruncatedHugeHeaderWithoutOverAllocation(t *testing.T) {
	t.Parallel()

	// Construct a tiny raw tar header claiming a 200 MiB file followed immediately by EOF,
	// wrapped in gzip. Streaming io.ReadAll(io.LimitReader(tr, hdr.Size)) fails cleanly
	// without pre-allocating 200 MiB.
	var rawTar bytes.Buffer
	tw := tar.NewWriter(&rawTar)
	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name:     ReleaseProjectName,
		Typeflag: tar.TypeReg,
		Mode:     0o755,
		Size:     200 * 1024 * 1024,
	}))
	// Intentionally omit payload & tar trailer (truncated right after 512-byte header).
	archivePath := filepath.Join(t.TempDir(), "truncated-huge.tar.gz")
	f, err := os.Create(archivePath)
	require.NoError(t, err)
	gz := gzip.NewWriter(f)
	_, err = gz.Write(rawTar.Bytes())
	require.NoError(t, err)
	require.NoError(t, gz.Close())
	require.NoError(t, f.Close())

	dest := filepath.Join(t.TempDir(), "out")
	err = ExtractFileFromArchive(archivePath, ReleaseProjectName, dest)
	require.Error(t, err)
	require.NoFileExists(t, dest)
}

func TestReadBoundedTarEntryValidation(t *testing.T) {
	t.Parallel()

	_, err := readBoundedTarEntry(bytes.NewReader(nil), &tar.Header{Typeflag: tar.TypeSymlink, Size: 0}, "microfat")
	require.ErrorContains(t, err, "not a regular file")

	_, err = readBoundedTarEntry(bytes.NewReader(nil), &tar.Header{Typeflag: tar.TypeReg, Size: -5}, "microfat")
	require.ErrorContains(t, err, "negative size")

	_, err = readBoundedTarEntry(bytes.NewReader(nil), &tar.Header{Typeflag: tar.TypeReg, Size: maxSingleFileBytes + 1}, "microfat")
	require.ErrorContains(t, err, "exceeds size limit")

	_, err = readBoundedTarEntry(bytes.NewReader([]byte("short")), &tar.Header{Typeflag: tar.TypeReg, Size: 16}, "microfat")
	require.ErrorContains(t, err, "unexpected EOF")

	got, err := readBoundedTarEntry(bytes.NewReader([]byte("exact")), &tar.Header{Typeflag: tar.TypeReg, Size: 5}, "microfat")
	require.NoError(t, err)
	assert.Equal(t, []byte("exact"), got)
}

func TestArchiveEntrypointsRejectSymlinkArchiveAndUnsafeRootOrSiblingEntries(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	// 1. Symlink archive file must be rejected by ValidateArchive, ExtractArchiveSafely, and ExtractFileFromArchive.
	realArchive := filepath.Join(dir, "real.tar.gz")
	f, err := os.Create(realArchive)
	require.NoError(t, err)
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "README.md", Typeflag: tar.TypeReg, Mode: 0o644, Size: 2}))
	_, err = tw.Write([]byte("ok"))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	require.NoError(t, f.Close())

	linkArchive := filepath.Join(dir, "link.tar.gz")
	require.NoError(t, os.Symlink(realArchive, linkArchive))
	contract, err := NewReleaseContract("0.5.0")
	require.NoError(t, err)
	_, err = ValidateArchive(linkArchive, ArchAMD64, contract)
	require.Error(t, err)
	require.Error(t, ExtractArchiveSafely(linkArchive, t.TempDir()))
	require.Error(t, ExtractFileFromArchive(linkArchive, "README.md", filepath.Join(t.TempDir(), "out")))

	// 2. Archive containing a symlink named "." or sibling symlink alongside target must fail closed.
	for _, tc := range []struct {
		name    string
		entries []tar.Header
	}{
		{
			name: "SymlinkNamedDot",
			entries: []tar.Header{
				{Name: ".", Typeflag: tar.TypeSymlink, Linkname: "/tmp"},
				{Name: "README.md", Typeflag: tar.TypeReg, Mode: 0o644, Size: 0},
			},
		},
		{
			name: "RegularFileNamedDot",
			entries: []tar.Header{
				{Name: ".", Typeflag: tar.TypeReg, Mode: 0o644, Size: 0},
			},
		},
		{
			name: "SiblingSymlinkWithValidTarget",
			entries: []tar.Header{
				{Name: "README.md", Typeflag: tar.TypeReg, Mode: 0o644, Size: 0},
				{Name: "evil-link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			archPath := filepath.Join(t.TempDir(), tc.name+".tar.gz")
			af, cErr := os.Create(archPath)
			require.NoError(t, cErr)
			agz := gzip.NewWriter(af)
			atw := tar.NewWriter(agz)
			for i := range tc.entries {
				require.NoError(t, atw.WriteHeader(&tc.entries[i]))
			}
			require.NoError(t, atw.Close())
			require.NoError(t, agz.Close())
			require.NoError(t, af.Close())

			_, vErr := ValidateArchive(archPath, ArchAMD64, contract)
			require.Error(t, vErr)
			require.Error(t, ExtractArchiveSafely(archPath, t.TempDir()))
			require.Error(t, ExtractFileFromArchive(archPath, "README.md", filepath.Join(t.TempDir(), "out")))
		})
	}
}
