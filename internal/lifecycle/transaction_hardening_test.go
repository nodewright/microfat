//go:build linux

package lifecycle

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestExecute_ReplaceSourcePreservesSymlinkDestPath(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	realPath := filepath.Join(dir, "app.real")
	linkPath := filepath.Join(dir, "app.link")
	require.NoError(t, os.WriteFile(realPath, []byte("original-payload"), 0o755))
	require.NoError(t, os.Symlink(realPath, linkPath))

	err := Execute(Transaction{
		SrcPath:  realPath,
		DestPath: linkPath,
		Intent:   IntentReplaceSource,
		Opts:     Options{Policy: PolicyStrip},
		Transform: func(staged *os.File) error {
			_, writeErr := staged.WriteString("updated-payload")
			return writeErr
		},
	})
	require.NoError(t, err)

	linkInfo, lstatErr := os.Lstat(linkPath)
	require.NoError(t, lstatErr)
	assert.NotZero(t, linkInfo.Mode()&os.ModeSymlink, "DestPath symlink must not be clobbered into a regular file")

	got, readErr := os.ReadFile(realPath)
	require.NoError(t, readErr)
	assert.Equal(t, "updated-payload", string(got))
}

func TestExecute_RejectsPrePublishSymlinkSwap(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	targetPath := filepath.Join(dir, "app")
	movedPath := filepath.Join(dir, "app.orig")
	require.NoError(t, os.WriteFile(targetPath, []byte("original-payload"), 0o755))

	err := Execute(Transaction{
		SrcPath: targetPath,
		Intent:  IntentReplaceSource,
		Opts:    Options{Policy: PolicyStrip},
		Transform: func(staged *os.File) error {
			if _, writeErr := staged.WriteString("updated-payload"); writeErr != nil {
				return writeErr
			}
			// Simulate concurrent attacker moving target aside and placing symlink to the original inode.
			if renameErr := os.Rename(targetPath, movedPath); renameErr != nil {
				return renameErr
			}
			return os.Symlink(movedPath, targetPath)
		},
	})
	require.ErrorIs(t, err, ErrSourceModified)

	linkInfo, lstatErr := os.Lstat(targetPath)
	require.NoError(t, lstatErr)
	assert.NotZero(t, linkInfo.Mode()&os.ModeSymlink, "pre-publish symlink swap must fail closed without clobbering symlink")

	origBytes, readErr := os.ReadFile(movedPath)
	require.NoError(t, readErr)
	assert.Equal(t, "original-payload", string(origBytes))
}

func TestAcquireAdvisoryLock_RejectsSymlinkAndFIFO(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	realPath := filepath.Join(dir, "real")
	require.NoError(t, os.WriteFile(realPath, []byte("payload"), 0o700))

	linkPath := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(realPath, linkPath))
	_, err := acquireAdvisoryLock(linkPath)
	require.ErrorIs(t, err, ErrSourceModified)

	fifoPath := filepath.Join(dir, "pipe")
	require.NoError(t, unix.Mkfifo(fifoPath, 0o600))
	_, err = acquireAdvisoryLock(fifoPath)
	require.ErrorIs(t, err, ErrSourceModified)

	_, err = acquireAdvisoryLock(filepath.Join(dir, "missing"))
	require.Error(t, err)
}

func TestAcquireAdvisoryLock_UnlocksWhenTargetSwappedDuringFlock(t *testing.T) {
	dir := t.TempDir()
	targetPath := filepath.Join(dir, "target")
	replacementPath := filepath.Join(dir, "replacement")
	require.NoError(t, os.WriteFile(targetPath, []byte("old"), 0o700))
	require.NoError(t, os.WriteFile(replacementPath, []byte("new"), 0o700))

	origFlock := flockFunc
	t.Cleanup(func() { flockFunc = origFlock })
	var unlockCalled bool
	flockFunc = func(fd, how int) error {
		if how&unix.LOCK_UN != 0 {
			unlockCalled = true
			return origFlock(fd, how)
		}
		if err := origFlock(fd, how); err != nil {
			return err
		}
		return os.Rename(replacementPath, targetPath)
	}

	_, err := acquireAdvisoryLock(targetPath)
	require.ErrorIs(t, err, ErrSourceModified)
	assert.True(t, unlockCalled, "post-flock identity mismatch must release advisory lock")
}

func TestExecute_ReverifiesSrcFileInodeUnderLock(t *testing.T) {
	dir := t.TempDir()
	targetPath := filepath.Join(dir, "app")
	replacementPath := filepath.Join(dir, "app.new")
	require.NoError(t, os.WriteFile(targetPath, []byte("original-payload"), 0o755))
	require.NoError(t, os.WriteFile(replacementPath, []byte("other-inode"), 0o755))

	srcFile, openErr := os.Open(targetPath)
	require.NoError(t, openErr)
	t.Cleanup(func() { _ = srcFile.Close() })

	origLock := acquireLockFunc
	t.Cleanup(func() { acquireLockFunc = origLock })
	acquireLockFunc = func(path string) (func(), error) {
		// Swap destination inode right before lock acquisition completes.
		if err := os.Rename(replacementPath, path); err != nil {
			return nil, err
		}
		return origLock(path)
	}

	err := Execute(Transaction{
		SrcPath: targetPath,
		SrcFile: srcFile,
		Intent:  IntentReplaceSource,
		Opts:    Options{Policy: PolicyStrip},
		Transform: func(staged *os.File) error {
			_, writeErr := staged.WriteString("updated-payload")
			return writeErr
		},
	})
	require.ErrorIs(t, err, ErrSourceModified)
}

func TestExecute_RejectsPreLockSameInodeModification(t *testing.T) {
	dir := t.TempDir()
	targetPath := filepath.Join(dir, "app")
	require.NoError(t, os.WriteFile(targetPath, []byte("original-payload"), 0o755))

	srcFile, openErr := os.Open(targetPath)
	require.NoError(t, openErr)
	t.Cleanup(func() { _ = srcFile.Close() })

	origLock := acquireLockFunc
	t.Cleanup(func() { acquireLockFunc = origLock })
	acquireLockFunc = func(path string) (func(), error) {
		// Modify target in-place on the SAME inode (size/mtime change) before flock completes.
		f, wErr := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
		if wErr != nil {
			return nil, wErr
		}
		_, writeErr := f.WriteString("-concurrent-edit")
		closeErr := f.Close()
		if writeErr != nil {
			return nil, writeErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		return origLock(path)
	}

	err := Execute(Transaction{
		SrcPath: targetPath,
		SrcFile: srcFile,
		Intent:  IntentReplaceSource,
		Opts:    Options{Policy: PolicyStrip},
		Transform: func(staged *os.File) error {
			_, writeErr := staged.WriteString("updated-payload")
			return writeErr
		},
	})
	require.ErrorIs(t, err, ErrSourceModified)

	// Verify concurrent edit was NOT overwritten.
	got, readErr := os.ReadFile(targetPath)
	require.NoError(t, readErr)
	assert.Equal(t, "original-payload-concurrent-edit", string(got))
}

func TestExecute_LockedSnapshotHardeningBranches(t *testing.T) {
	t.Run("NilSrcFileRejectsPreLockInodeSwap", func(t *testing.T) {
		dir := t.TempDir()
		targetPath := filepath.Join(dir, "app")
		replacementPath := filepath.Join(dir, "app.new")
		require.NoError(t, os.WriteFile(targetPath, []byte("original"), 0o755))
		require.NoError(t, os.WriteFile(replacementPath, []byte("swapped"), 0o755))

		origLock := acquireLockFunc
		t.Cleanup(func() { acquireLockFunc = origLock })
		acquireLockFunc = func(path string) (func(), error) {
			if err := os.Rename(replacementPath, path); err != nil {
				return nil, err
			}
			return origLock(path)
		}

		err := Execute(Transaction{
			SrcPath: targetPath,
			Intent:  IntentReplaceSource,
			Opts:    Options{Policy: PolicyStrip},
			Transform: func(staged *os.File) error {
				_, writeErr := staged.WriteString("updated")
				return writeErr
			},
		})
		require.ErrorIs(t, err, ErrSourceModified)
	})

	t.Run("RejectsDanglingSymlinkDestPath", func(t *testing.T) {
		dir := t.TempDir()
		realPath := filepath.Join(dir, "app.real")
		danglingLink := filepath.Join(dir, "app.dangling")
		require.NoError(t, os.WriteFile(realPath, []byte("original"), 0o755))
		require.NoError(t, os.Symlink(filepath.Join(dir, "nonexistent"), danglingLink))

		err := Execute(Transaction{
			SrcPath:  realPath,
			DestPath: danglingLink,
			Intent:   IntentReplaceSource,
			Opts:     Options{Policy: PolicyStrip},
			Transform: func(staged *os.File) error {
				_, writeErr := staged.WriteString("updated")
				return writeErr
			},
		})
		require.Error(t, err)
		require.ErrorContains(t, err, "not a regular file")
	})

	t.Run("RejectsRemovedAndSymlinkSwappedUnderLock", func(t *testing.T) {
		for _, withSrcFile := range []bool{false, true} {
			for _, mode := range []string{"removed", "symlink"} {
				name := mode
				if withSrcFile {
					name += "_with_srcfile"
				}
				t.Run(name, func(t *testing.T) {
					dir := t.TempDir()
					targetPath := filepath.Join(dir, "app")
					decoy := filepath.Join(dir, "decoy")
					require.NoError(t, os.WriteFile(targetPath, []byte("original"), 0o755))
					require.NoError(t, os.WriteFile(decoy, []byte("decoy"), 0o755))

					var srcFile *os.File
					if withSrcFile {
						var openErr error
						srcFile, openErr = os.Open(targetPath)
						require.NoError(t, openErr)
						t.Cleanup(func() { _ = srcFile.Close() })
					}

					origLock := acquireLockFunc
					t.Cleanup(func() { acquireLockFunc = origLock })
					acquireLockFunc = func(path string) (func(), error) {
						if err := os.Remove(path); err != nil {
							return nil, err
						}
						if mode == "symlink" {
							if err := os.Symlink(decoy, path); err != nil {
								return nil, err
							}
						}
						return func() {}, nil
					}

					err := Execute(Transaction{
						SrcPath: targetPath,
						SrcFile: srcFile,
						Intent:  IntentReplaceSource,
						Opts:    Options{Policy: PolicyStrip},
						Transform: func(staged *os.File) error {
							_, writeErr := staged.WriteString("updated")
							return writeErr
						},
					})
					require.ErrorIs(t, err, ErrSourceModified)
				})
			}
		}
	})

	t.Run("RejectsHardlinkAndStrictPolicyAddedBeforeLock", func(t *testing.T) {
		dir := t.TempDir()
		targetPath := filepath.Join(dir, "app")
		hardlinkPath := filepath.Join(dir, "app.hardlink")
		require.NoError(t, os.WriteFile(targetPath, []byte("original"), 0o755))

		origLock := acquireLockFunc
		t.Cleanup(func() { acquireLockFunc = origLock })
		acquireLockFunc = func(path string) (func(), error) {
			if err := os.Link(path, hardlinkPath); err != nil {
				return nil, err
			}
			return origLock(path)
		}

		err := Execute(Transaction{
			SrcPath: targetPath,
			Intent:  IntentReplaceSource,
			Opts:    Options{Policy: PolicyStrip},
			Transform: func(staged *os.File) error {
				_, writeErr := staged.WriteString("updated")
				return writeErr
			},
		})
		require.ErrorIs(t, err, ErrHardLinkDetected)

		require.NoError(t, os.Remove(hardlinkPath))
		acquireLockFunc = origLock
		origReadFd := readFdXattrsFunc
		t.Cleanup(func() { readFdXattrsFunc = origReadFd })
		readFdXattrsFunc = func(int) (map[string][]byte, error) {
			return map[string][]byte{attrSecurityCapability: {1}}, nil
		}
		err = Execute(Transaction{
			SrcPath: targetPath,
			Intent:  IntentReplaceSource,
			Opts:    Options{Policy: PolicyStrict},
			Transform: func(staged *os.File) error {
				_, writeErr := staged.WriteString("updated")
				return writeErr
			},
		})
		require.ErrorIs(t, err, ErrUnsafeCapabilities)

		// Snapshot read failure under lock propagates cleanly.
		readFdXattrsFunc = func(int) (map[string][]byte, error) {
			return nil, unix.EIO
		}
		err = Execute(Transaction{
			SrcPath: targetPath,
			Intent:  IntentReplaceSource,
			Opts:    Options{Policy: PolicyStrip},
			Transform: func(staged *os.File) error {
				_, writeErr := staged.WriteString("updated")
				return writeErr
			},
		})
		require.ErrorIs(t, err, unix.EIO)
	})
}
