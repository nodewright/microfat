//go:build linux

package pack

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestTryReflinkInputHookedAndUIDMismatch(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "src")
	dstPath := filepath.Join(dir, "dst")
	require.NoError(t, os.WriteFile(srcPath, []byte("clone-payload"), 0o600))

	src, err := os.Open(srcPath)
	require.NoError(t, err)
	defer func() { _ = src.Close() }()

	dst, err := os.Create(dstPath)
	require.NoError(t, err)
	defer func() { _ = dst.Close() }()

	orig := ioctlFileClone
	t.Cleanup(func() { ioctlFileClone = orig })

	// 1. Success path returns (true, nil).
	ioctlFileClone = func(_, _ int) error { return nil }
	cloned, err := tryReflinkInput(dst, src)
	require.NoError(t, err)
	require.True(t, cloned)

	// 2. Non-fallback error returns (false, err).
	ioctlFileClone = func(_, _ int) error { return unix.EIO }
	cloned, err = tryReflinkInput(dst, src)
	require.ErrorIs(t, err, unix.EIO)
	require.False(t, cloned)

	// 3. verifyOwnedDirUID rejects mismatched UID.
	const uidOffset = 1
	euid := os.Geteuid()
	require.GreaterOrEqual(t, euid, 0)
	mismatchFI := statBackedFileInfo{
		stat: &syscall.Stat_t{Uid: uint32(euid) + uidOffset},
	}
	err = verifyOwnedDirUID(mismatchFI)
	require.ErrorContains(t, err, "does not match effective uid")
}

type statBackedFileInfo struct {
	stubFileInfo
	stat *syscall.Stat_t
}

func (s statBackedFileInfo) Sys() any { return s.stat }
