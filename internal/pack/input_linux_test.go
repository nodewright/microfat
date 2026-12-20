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

func TestTryReflinkInput_EINTRRetriesAndSyscallConn(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "src")
	dstPath := filepath.Join(dir, "dst")
	require.NoError(t, os.WriteFile(srcPath, []byte("clone-eintr-payload"), 0o600))

	src, err := os.Open(srcPath)
	require.NoError(t, err)
	defer func() { _ = src.Close() }()

	dst, err := os.Create(dstPath)
	require.NoError(t, err)
	defer func() { _ = dst.Close() }()

	orig := ioctlFileClone
	t.Cleanup(func() { ioctlFileClone = orig })

	// 1. Transient EINTR retries succeed on the third attempt.
	attempts := 0
	ioctlFileClone = func(_, _ int) error {
		attempts++
		if attempts <= 2 {
			return unix.EINTR
		}
		return nil
	}
	cloned, err := tryReflinkInput(dst, src)
	require.NoError(t, err)
	require.True(t, cloned)
	require.Equal(t, 3, attempts)

	// 2. EINTR followed by a fallback errno returns (false, nil).
	attempts = 0
	ioctlFileClone = func(_, _ int) error {
		attempts++
		if attempts == 1 {
			return unix.EINTR
		}
		return unix.EOPNOTSUPP
	}
	cloned, err = tryReflinkInput(dst, src)
	require.NoError(t, err)
	require.False(t, cloned)
	require.Equal(t, 2, attempts)

	// 3. Persistent EINTR stops at a bounded retry limit and surfaces unix.EINTR.
	attempts = 0
	ioctlFileClone = func(_, _ int) error {
		attempts++
		return unix.EINTR
	}
	cloned, err = tryReflinkInput(dst, src)
	require.ErrorIs(t, err, unix.EINTR)
	require.False(t, cloned)
	require.Greater(t, attempts, 1)

	// 4. Nil or closed descriptors fail cleanly through SyscallConn/Control.
	cloned, err = tryReflinkInput(nil, src)
	require.ErrorIs(t, err, os.ErrInvalid)
	require.False(t, cloned)

	cloned, err = tryReflinkInput(dst, nil)
	require.ErrorIs(t, err, os.ErrInvalid)
	require.False(t, cloned)

	closedDst, err := os.Create(filepath.Join(dir, "closed-dst"))
	require.NoError(t, err)
	require.NoError(t, closedDst.Close())
	cloned, err = tryReflinkInput(closedDst, src)
	require.Error(t, err)
	require.False(t, cloned)

	closedSrc, err := os.Open(srcPath)
	require.NoError(t, err)
	require.NoError(t, closedSrc.Close())
	cloned, err = tryReflinkInput(dst, closedSrc)
	require.Error(t, err)
	require.False(t, cloned)
}
