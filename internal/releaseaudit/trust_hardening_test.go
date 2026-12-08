package releaseaudit

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPreflightRejectsExcessiveEntriesAndRepeatedDotDirs(t *testing.T) {
	t.Parallel()

	t.Run("RepeatedDotDirectoryHeaders", func(t *testing.T) {
		t.Parallel()
		archivePath := filepath.Join(t.TempDir(), "repeated-dot.tar.gz")
		f, err := os.Create(archivePath)
		require.NoError(t, err)
		gz := gzip.NewWriter(f)
		tw := tar.NewWriter(gz)
		for range maxArchiveEntries + 1 {
			require.NoError(t, tw.WriteHeader(&tar.Header{
				Name:     ".",
				Typeflag: tar.TypeDir,
				Mode:     0o755,
			}))
		}
		require.NoError(t, tw.Close())
		require.NoError(t, gz.Close())
		require.NoError(t, f.Close())

		err = preflight(archivePath)
		require.Error(t, err)
		require.ErrorContains(t, err, "entry limit")
	})

	t.Run("ExcessiveRegularEntries", func(t *testing.T) {
		t.Parallel()
		archivePath := filepath.Join(t.TempDir(), "many-entries.tar.gz")
		f, err := os.Create(archivePath)
		require.NoError(t, err)
		gz := gzip.NewWriter(f)
		tw := tar.NewWriter(gz)
		for i := range maxArchiveEntries + 1 {
			require.NoError(t, tw.WriteHeader(&tar.Header{
				Name:     fmt.Sprintf("file-%04d", i),
				Typeflag: tar.TypeReg,
				Mode:     0o644,
				Size:     0,
			}))
		}
		require.NoError(t, tw.Close())
		require.NoError(t, gz.Close())
		require.NoError(t, f.Close())

		err = preflight(archivePath)
		require.Error(t, err)
		require.ErrorContains(t, err, "entry limit")
	})
}

func TestReadRegularBoundedFileRejectsSymlink(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	realFile := filepath.Join(dir, "bundle.json")
	linkFile := filepath.Join(dir, "link.json")
	require.NoError(t, os.WriteFile(realFile, []byte(`{"ok":true}`), 0o600))
	require.NoError(t, os.Symlink(realFile, linkFile))

	_, err := readRegularBoundedFile(linkFile, maxSLSABundleBytes)
	require.Error(t, err)

	got, err := readRegularBoundedFile(realFile, maxSLSABundleBytes)
	require.NoError(t, err)
	require.Equal(t, `{"ok":true}`, string(got))
}

func TestPreflightWithLimitRejectsDecompressionBombAndOversizedTrailer(t *testing.T) {
	t.Parallel()

	t.Run("TarStreamExceedsLimit", func(t *testing.T) {
		t.Parallel()
		archivePath := filepath.Join(t.TempDir(), "bomb.tar.gz")
		f, err := os.Create(archivePath)
		require.NoError(t, err)
		gz := gzip.NewWriter(f)
		tw := tar.NewWriter(gz)
		payload := make([]byte, 8192)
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

		err = preflightWithLimit(archivePath, 4096)
		require.ErrorContains(t, err, "exceeds extraction limits")
	})

	t.Run("TrailingGzipPaddingExceedsLimit", func(t *testing.T) {
		t.Parallel()
		archivePath := filepath.Join(t.TempDir(), "trailer-bomb.tar.gz")
		f, err := os.Create(archivePath)
		require.NoError(t, err)
		gz := gzip.NewWriter(f)
		tw := tar.NewWriter(gz)
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name:     "microfat",
			Typeflag: tar.TypeReg,
			Mode:     0o755,
			Size:     0,
		}))
		require.NoError(t, tw.Close())
		// Append extra zero padding inside gzip stream beyond the tar EOF marker.
		_, err = gz.Write(make([]byte, 4096))
		require.NoError(t, err)
		require.NoError(t, gz.Close())
		require.NoError(t, f.Close())

		err = preflightWithLimit(archivePath, 2048)
		require.ErrorContains(t, err, "trailer exceeds limit")
	})

	t.Run("RejectsSymlinksInTrustHelpers", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		realFile := filepath.Join(dir, "real")
		linkFile := filepath.Join(dir, "link")
		require.NoError(t, os.WriteFile(realFile, []byte("payload"), 0o600))
		require.NoError(t, os.Symlink(realFile, linkFile))

		require.Error(t, lowercaseChecksums(linkFile))
		require.Error(t, releaseSchema(linkFile, "0.5.1"))
		_, err := Digest(linkFile)
		require.Error(t, err)
		require.Error(t, preflightWithLimit(linkFile, 4096))
	})
}
