//go:build unix || linux || darwin || freebsd || openbsd || netbsd

package format

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func topLevelDirUnderRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	require.NoError(t, err)
	trimmed := strings.TrimPrefix(filepath.Clean(wd), string(filepath.Separator))
	if trimmed == "" {
		return "/tmp"
	}
	first, _, _ := strings.Cut(trimmed, string(filepath.Separator))
	return string(filepath.Separator) + first
}

func TestOpenAndValidateCacheDirFD_RootDotAndDotDotGuards(t *testing.T) {
	origWD, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	t.Run("dot_from_root_rejected", func(t *testing.T) {
		require.NoError(t, os.Chdir(string(filepath.Separator)))
		t.Cleanup(func() { _ = os.Chdir(origWD) })

		_, openErr := OpenAndValidateCacheDirFD(".", false)
		require.ErrorIs(t, openErr, ErrInsecureCacheDir)

		_, _, customErr := ResolveCacheDirFD(".")
		require.ErrorIs(t, customErr, ErrInsecureCacheDir)

		t.Setenv(EnvCacheDir, ".")
		_, _, envErr := ResolveCacheDirFD("")
		require.ErrorIs(t, envErr, ErrInsecureCacheDir)
	})

	t.Run("dotdot_from_top_level_dir_rejected", func(t *testing.T) {
		topDir := topLevelDirUnderRoot(t)
		require.NoError(t, os.Chdir(topDir))
		t.Cleanup(func() { _ = os.Chdir(origWD) })

		_, openErr := OpenAndValidateCacheDirFD("..", false)
		require.ErrorIs(t, openErr, ErrInsecureCacheDir)

		_, _, customErr := ResolveCacheDirFD("..")
		require.ErrorIs(t, customErr, ErrInsecureCacheDir)

		t.Setenv(EnvCacheDir, "..")
		_, _, envErr := ResolveCacheDirFD("")
		require.ErrorIs(t, envErr, ErrInsecureCacheDir)
	})

	t.Run("abs_failure_fails_closed_before_prepare", func(t *testing.T) {
		work := t.TempDir()
		require.NoError(t, os.Chdir(work))
		t.Cleanup(func() { _ = os.Chdir(origWD) })

		origAbs := absCacheDirFunc
		t.Cleanup(func() { absCacheDirFunc = origAbs })
		simErr := errors.New("simulated getwd failure")
		absCacheDirFunc = func(string) (string, error) { return "", simErr }

		_, openErr := OpenAndValidateCacheDirFD("rel-open", false)
		require.ErrorIs(t, openErr, ErrInsecureCacheDir)

		_, _, customErr := ResolveCacheDirFD("rel-custom")
		require.ErrorIs(t, customErr, ErrInsecureCacheDir)
		require.NoDirExists(t, filepath.Join(work, "rel-custom"))

		t.Setenv(EnvCacheDir, "rel-env")
		_, _, envErr := ResolveCacheDirFD("")
		require.ErrorIs(t, envErr, ErrInsecureCacheDir)
		require.NoDirExists(t, filepath.Join(work, "rel-env"))

		t.Setenv(EnvCacheDir, "")
		t.Setenv("XDG_CACHE_HOME", "rel-xdg")
		_, _, xdgErr := ResolveCacheDirFD("")
		require.ErrorIs(t, xdgErr, ErrInsecureCacheDir)
		require.NoDirExists(t, filepath.Join(work, "rel-xdg"))
	})

	t.Run("relative_xdg_cache_home_resolved_abs", func(t *testing.T) {
		work := t.TempDir()
		require.NoError(t, os.Chdir(work))
		t.Cleanup(func() { _ = os.Chdir(origWD) })

		t.Setenv(EnvCacheDir, "")
		t.Setenv("XDG_CACHE_HOME", "rel-xdg")

		fd, resolved, rErr := ResolveCacheDirFD("")
		require.NoError(t, rErr)
		t.Cleanup(func() { _ = closeDirFunc(fd) })
		require.Equal(t, filepath.Join(work, "rel-xdg", "microfat"), resolved)
	})

	t.Run("relative_xdg_cache_home_abs_to_root_rejected", func(t *testing.T) {
		origAbs := absCacheDirFunc
		t.Cleanup(func() { absCacheDirFunc = origAbs })
		absCacheDirFunc = func(string) (string, error) { return string(filepath.Separator), nil }

		t.Setenv(EnvCacheDir, "")
		t.Setenv("XDG_CACHE_HOME", "rel-xdg")

		_, _, xdgErr := ResolveCacheDirFD("")
		require.ErrorIs(t, xdgErr, ErrInsecureCacheDir)
	})

	t.Run("fstatat_parent_error_and_same_dev_ino_rejected", func(t *testing.T) {
		validDir := filepath.Join(t.TempDir(), "cache")
		require.NoError(t, os.MkdirAll(validDir, PrivateCacheDirMode))

		origFstatat := fstatatDirFunc
		t.Cleanup(func() { fstatatDirFunc = origFstatat })

		fstatatDirFunc = func(int, string, *unix.Stat_t, int) error {
			return unix.EACCES
		}
		_, err := OpenAndValidateCacheDirFD(validDir, false)
		require.ErrorIs(t, err, ErrInsecureCacheDir)

		fstatatDirFunc = func(dirFD int, path string, stat *unix.Stat_t, _ int) error {
			require.Equal(t, "..", path)
			return unix.Fstat(dirFD, stat)
		}
		_, err = OpenAndValidateCacheDirFD(validDir, false)
		require.ErrorIs(t, err, ErrInsecureCacheDir)
	})
}
