//go:build linux

package cache

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/nodewright/microfat/internal/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func installFsVerityHooks(
	t *testing.T,
	measureHook func(fd int) (uint16, uint16, [format.HashLen]byte, bool, error),
	enableHook func(fd int, arg *fsverityEnableArg) (bool, error),
) {
	t.Helper()
	origMeasure := fsVerityMeasureHookFunc
	origEnable := fsVerityEnableHookFunc
	t.Cleanup(func() {
		fsVerityMeasureHookFunc = origMeasure
		fsVerityEnableHookFunc = origEnable
	})
	fsVerityMeasureHookFunc = measureHook
	fsVerityEnableHookFunc = enableHook
}

func makeVerityTestEntry(payload []byte) *format.VariantEntry {
	orig := sha256.Sum256(payload)
	verity := format.ComputeFsVeritySHA256(payload)
	return &format.VariantEntry{
		Level:            "v1",
		SHA256:           hex.EncodeToString(orig[:]),
		FsVeritySHA256:   hex.EncodeToString(verity[:]),
		UncompressedSize: int64(len(payload)),
	}
}

func TestDecodeSHA256HexStack(t *testing.T) {
	t.Parallel()

	var out [format.HashLen]byte
	assert.False(t, decodeSHA256HexStack("short", &out))
	assert.False(t, decodeSHA256HexStack(strings.Repeat("z", 64), &out))
	assert.False(t, decodeSHA256HexStack("0"+strings.Repeat("a", 62)+"g", &out))

	sample := "0123456789abcdefABCDEF0123456789abcdef0123456789abcdef0123456789"
	require.True(t, decodeSHA256HexStack(sample, &out))
	want, err := hex.DecodeString(sample)
	require.NoError(t, err)
	assert.Equal(t, want, out[:])
}

func TestVerifyCachedVariantFD_VerityStateMachine(t *testing.T) {
	origHashStarted := VerifyHashStartedFunc
	t.Cleanup(func() { VerifyHashStartedFunc = origHashStarted })

	payload := []byte("fs-verity-warm-cache-verification-payload-0123456789")
	entry := makeVerityTestEntry(payload)
	var expectedVerity [format.HashLen]byte
	require.True(t, decodeSHA256HexStack(entry.FsVeritySHA256, &expectedVerity))

	dir := t.TempDir()
	path := filepath.Join(dir, entry.SHA256)
	require.NoError(t, os.WriteFile(path, payload, 0o700))

	f, err := os.Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })
	fd := int(f.Fd())

	t.Run("O1_VerityHit_SkipsLinearHash", func(t *testing.T) {
		linearCalls := 0
		VerifyHashStartedFunc = func() { linearCalls++ }
		installFsVerityHooks(t, func(int) (uint16, uint16, [format.HashLen]byte, bool, error) {
			return uint16(fsVerityHashAlgSHA256), fsVerityDigestLen, expectedVerity, true, nil
		}, nil)

		assert.True(t, verifyCachedVariantFD(fd, entry.SHA256, entry.FsVeritySHA256))
		assert.Zero(t, linearCalls, "O(1) fs-verity hit must skip linear SHA-256")
	})

	t.Run("VerityMismatch_FailsClosedWithoutLinearFallback", func(t *testing.T) {
		linearCalls := 0
		VerifyHashStartedFunc = func() { linearCalls++ }
		wrong := expectedVerity
		wrong[0] ^= 0xff
		installFsVerityHooks(t, func(int) (uint16, uint16, [format.HashLen]byte, bool, error) {
			return uint16(fsVerityHashAlgSHA256), fsVerityDigestLen, wrong, true, nil
		}, nil)

		// Even though the file on disk has valid linear SHA-256, verity mismatch MUST fail closed.
		assert.False(t, verifyCachedVariantFD(fd, entry.SHA256, entry.FsVeritySHA256))
		assert.Zero(t, linearCalls, "verity digest mismatch must NOT fall back to linear SHA-256")
	})

	t.Run("UnexpectedAlgOrSize_FailsClosedWithoutLinearFallback", func(t *testing.T) {
		linearCalls := 0
		VerifyHashStartedFunc = func() { linearCalls++ }
		installFsVerityHooks(t, func(int) (uint16, uint16, [format.HashLen]byte, bool, error) {
			return 2, fsVerityDigestLen, expectedVerity, true, nil // SHA-512 alg
		}, nil)
		assert.False(t, verifyCachedVariantFD(fd, entry.SHA256, entry.FsVeritySHA256))
		assert.Zero(t, linearCalls)

		installFsVerityHooks(t, func(int) (uint16, uint16, [format.HashLen]byte, bool, error) {
			return uint16(fsVerityHashAlgSHA256), 64, expectedVerity, true, nil // wrong digest size
		}, nil)
		assert.False(t, verifyCachedVariantFD(fd, entry.SHA256, entry.FsVeritySHA256))
		assert.Zero(t, linearCalls)
	})

	t.Run("FallbackErrnos_UseLinearHash", func(t *testing.T) {
		fallbackErrnos := []unix.Errno{
			unix.ENODATA,
			unix.ENOTTY,
			unix.EOPNOTSUPP,
			unix.ENOSYS,
			unix.EINVAL,
			unix.EPERM,
			unix.EACCES,
		}
		for _, errno := range fallbackErrnos {
			t.Run(errno.Error(), func(t *testing.T) {
				linearCalls := 0
				VerifyHashStartedFunc = func() { linearCalls++ }
				installFsVerityHooks(t, func(int) (uint16, uint16, [format.HashLen]byte, bool, error) {
					return 0, 0, [format.HashLen]byte{}, true, errno
				}, nil)
				assert.True(t, verifyCachedVariantFD(fd, entry.SHA256, entry.FsVeritySHA256))
				assert.Equal(t, 1, linearCalls)
			})
		}
	})

	t.Run("UnexpectedErrnos_FailClosedWithoutLinearFallback", func(t *testing.T) {
		for _, errno := range []unix.Errno{unix.EIO, unix.EOVERFLOW, unix.EBADF} {
			t.Run(errno.Error(), func(t *testing.T) {
				linearCalls := 0
				VerifyHashStartedFunc = func() { linearCalls++ }
				installFsVerityHooks(t, func(int) (uint16, uint16, [format.HashLen]byte, bool, error) {
					return 0, 0, [format.HashLen]byte{}, true, errno
				}, nil)
				assert.False(t, verifyCachedVariantFD(fd, entry.SHA256, entry.FsVeritySHA256))
				assert.Zero(t, linearCalls)
			})
		}
	})

	t.Run("InvalidExpectedHex_FailsClosed", func(t *testing.T) {
		assert.False(t, verifyCachedVariantFD(fd, entry.SHA256, "not-hex"))
	})

	t.Run("IsFsVerityMissingOnFD", func(t *testing.T) {
		assert.False(t, IsFsVerityMissingOnFD(-1))
		installFsVerityHooks(t, func(int) (uint16, uint16, [format.HashLen]byte, bool, error) {
			return 0, 0, [format.HashLen]byte{}, true, unix.ENODATA
		}, nil)
		assert.True(t, IsFsVerityMissingOnFD(fd))

		installFsVerityHooks(t, func(int) (uint16, uint16, [format.HashLen]byte, bool, error) {
			return 0, 0, [format.HashLen]byte{}, true, unix.ENOTTY
		}, nil)
		assert.False(t, IsFsVerityMissingOnFD(fd))

		installFsVerityHooks(t, func(int) (uint16, uint16, [format.HashLen]byte, bool, error) {
			return uint16(fsVerityHashAlgSHA256), fsVerityDigestLen, expectedVerity, true, nil
		}, nil)
		assert.False(t, IsFsVerityMissingOnFD(fd))
	})
}

func TestMaterializeVariantAtFD_FsVerityEnableAndFallback(t *testing.T) {
	payload := []byte("materialize-fsverity-lifecycle-test-payload-0123456789")
	entry := makeVerityTestEntry(payload)
	var expectedVerity [format.HashLen]byte
	require.True(t, decodeSHA256HexStack(entry.FsVeritySHA256, &expectedVerity))

	openDir := func(t *testing.T, dir string) int {
		t.Helper()
		require.NoError(t, os.Chmod(dir, 0o700))
		fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		t.Cleanup(func() { _ = unix.Close(fd) })
		return fd
	}

	writeFn := func(w io.Writer) error {
		_, err := w.Write(payload)
		return err
	}

	t.Run("EnableAndMeasureMatch_Succeeds", func(t *testing.T) {
		dir := t.TempDir()
		dirFD := openDir(t, dir)
		enableCalled := false
		measureCalled := false
		installFsVerityHooks(t,
			func(int) (uint16, uint16, [format.HashLen]byte, bool, error) {
				measureCalled = true
				return uint16(fsVerityHashAlgSHA256), fsVerityDigestLen, expectedVerity, true, nil
			},
			func(_ int, arg *fsverityEnableArg) (bool, error) {
				enableCalled = true
				assert.Equal(t, fsVerityVersion, arg.Version)
				assert.Equal(t, fsVerityHashAlgSHA256, arg.HashAlgorithm)
				assert.Equal(t, fsVerityBlockSize, arg.BlockSize)
				assert.Zero(t, arg.SaltSize)
				return true, nil
			},
		)

		cachedPath, err := MaterializeVariantAtFD(dirFD, dir, entry, writeFn)
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(dir, entry.SHA256), cachedPath)
		assert.True(t, enableCalled)
		assert.True(t, measureCalled)

		// Also test MaterializeAndOpenVariantAtFD on same happy path.
		cachedPath2, vfd, err := MaterializeAndOpenVariantAtFD(dirFD, dir, entry, writeFn)
		require.NoError(t, err)
		assert.Equal(t, cachedPath, cachedPath2)
		require.NoError(t, closeFD(vfd))
	})

	t.Run("EnableSuccess_MeasureMismatch_FailsClosedAndCleansTemp", func(t *testing.T) {
		dir := t.TempDir()
		dirFD := openDir(t, dir)
		wrong := expectedVerity
		wrong[0] ^= 0xff
		installFsVerityHooks(t,
			func(int) (uint16, uint16, [format.HashLen]byte, bool, error) {
				return uint16(fsVerityHashAlgSHA256), fsVerityDigestLen, wrong, true, nil
			},
			func(int, *fsverityEnableArg) (bool, error) { return true, nil },
		)

		_, err := MaterializeVariantAtFD(dirFD, dir, entry, writeFn)
		require.ErrorIs(t, err, format.ErrCacheWrite)
		entries, rErr := os.ReadDir(dir)
		require.NoError(t, rErr)
		assert.Empty(t, entries, "failed verity enable must clean .tmp without publishing")
	})

	t.Run("EnableSuccess_MeasureError_FailsClosedAndCleansTemp", func(t *testing.T) {
		dir := t.TempDir()
		dirFD := openDir(t, dir)
		installFsVerityHooks(t,
			func(int) (uint16, uint16, [format.HashLen]byte, bool, error) {
				return 0, 0, [format.HashLen]byte{}, true, unix.EIO
			},
			func(int, *fsverityEnableArg) (bool, error) { return true, nil },
		)

		_, err := MaterializeVariantAtFD(dirFD, dir, entry, writeFn)
		require.ErrorIs(t, err, format.ErrCacheWrite)
		entries, rErr := os.ReadDir(dir)
		require.NoError(t, rErr)
		assert.Empty(t, entries)
	})

	t.Run("EnableUnsupportedErrnos_FallbackPublishesLinearVerifiedFile", func(t *testing.T) {
		for _, errno := range []unix.Errno{
			unix.ENOTTY, unix.EOPNOTSUPP, unix.ENOSYS, unix.EINVAL, unix.EROFS, unix.EPERM, unix.EACCES,
		} {
			t.Run(errno.Error(), func(t *testing.T) {
				dir := t.TempDir()
				dirFD := openDir(t, dir)
				installFsVerityHooks(t,
					func(int) (uint16, uint16, [format.HashLen]byte, bool, error) {
						return 0, 0, [format.HashLen]byte{}, true, unix.ENODATA
					},
					func(int, *fsverityEnableArg) (bool, error) { return true, errno },
				)

				cachedPath, err := MaterializeVariantAtFD(dirFD, dir, entry, writeFn)
				require.NoError(t, err)
				got, rErr := os.ReadFile(cachedPath)
				require.NoError(t, rErr)
				assert.Equal(t, payload, got)
			})
		}
	})

	t.Run("EnableFatalErrnos_FailClosedAndCleanTemp", func(t *testing.T) {
		for _, errno := range []unix.Errno{unix.ETXTBSY, unix.ENOSPC, unix.EDQUOT, unix.EFBIG, unix.EIO} {
			t.Run(errno.Error(), func(t *testing.T) {
				dir := t.TempDir()
				dirFD := openDir(t, dir)
				installFsVerityHooks(t, nil, func(int, *fsverityEnableArg) (bool, error) {
					return true, errno
				})

				_, err := MaterializeVariantAtFD(dirFD, dir, entry, writeFn)
				require.ErrorIs(t, err, format.ErrCacheWrite)
				require.ErrorIs(t, err, errno)
				entries, rErr := os.ReadDir(dir)
				require.NoError(t, rErr)
				assert.Empty(t, entries)
			})
		}
	})

	t.Run("ReadOnlyDescriptorInodeMismatch_FailsClosed", func(t *testing.T) {
		dir := t.TempDir()
		dirFD := openDir(t, dir)
		decoy := filepath.Join(dir, "decoy")
		require.NoError(t, os.WriteFile(decoy, payload, 0o700))

		origOpenAt := OpenFileAtFunc
		t.Cleanup(func() { OpenFileAtFunc = origOpenAt })
		OpenFileAtFunc = func(d int, name string) (int, error) {
			if strings.HasPrefix(name, ".exec-") {
				return origOpenAt(d, "decoy")
			}
			return origOpenAt(d, name)
		}

		_, err := MaterializeVariantAtFD(dirFD, dir, entry, writeFn)
		require.ErrorIs(t, err, format.ErrCacheWrite)
		assert.Contains(t, err.Error(), "identity changed")
	})

	t.Run("ValidatePublishedNonExecAtFD_NotSameInodeChecksVerity", func(t *testing.T) {
		dir := t.TempDir()
		dirFD := openDir(t, dir)
		// Write a swapped file with same payload at target so post-rename opens a different inode than stagedStat.
		targetPath := filepath.Join(dir, entry.SHA256)
		require.NoError(t, os.WriteFile(targetPath, payload, 0o700))

		wrong := expectedVerity
		wrong[0] ^= 0xff
		installFsVerityHooks(t,
			func(int) (uint16, uint16, [format.HashLen]byte, bool, error) {
				return uint16(fsVerityHashAlgSHA256), fsVerityDigestLen, wrong, true, nil
			},
			func(int, *fsverityEnableArg) (bool, error) { return true, unix.ENOTTY },
		)

		pub, err := stageAndPublishVariantAtFD(dirFD, dir, entry, writeFn, defaultMaterializeFileOps())
		require.NoError(t, err)
		pub.stagedStat.Ino++ // Force !same_inode branch.

		err = validatePublishedNonExecAtFD(dirFD, pub, entry, nil)
		require.ErrorIs(t, err, ErrChecksumMismatch)
		_, statErr := os.Stat(targetPath)
		require.True(t, os.IsNotExist(statErr), "corrupt swapped target must be unlinked")
	})
}

func TestOpenAndObserveAndVerifyVariant_WithFsVerity(t *testing.T) {
	payload := []byte("open-observe-verify-fsverity-payload-0123456789")
	entry := makeVerityTestEntry(payload)
	var expectedVerity [format.HashLen]byte
	require.True(t, decodeSHA256HexStack(entry.FsVeritySHA256, &expectedVerity))

	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))
	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = unix.Close(dirFD) })

	targetPath := filepath.Join(dir, entry.SHA256)
	require.NoError(t, os.WriteFile(targetPath, payload, 0o700))

	// 1. Valid O(1) hit across OpenAndValidateVariant*, ObserveVariant*, VerifyVariantAtFD.
	installFsVerityHooks(t, func(int) (uint16, uint16, [format.HashLen]byte, bool, error) {
		return uint16(fsVerityHashAlgSHA256), fsVerityDigestLen, expectedVerity, true, nil
	}, nil)

	fd, err := OpenAndValidateVariantFD(targetPath, entry, false)
	require.NoError(t, err)
	require.NoError(t, closeFD(fd))

	fd2, err := OpenAndValidateVariantAtFD(dirFD, entry.SHA256, entry, false)
	require.NoError(t, err)
	require.NoError(t, closeFD(fd2))

	obs := ObserveVariantAtFD(dirFD, dir, entry)
	assert.Equal(t, ObservationValid, obs.Status)

	verRes := VerifyVariantAtFD(dirFD, dir, entry)
	assert.True(t, verRes.Valid)
	assert.Equal(t, format.PrewarmStatusValid, verRes.Status)

	// 2. Verity mismatch reports ObservationCorruptSafe / PrewarmStatusCorrupted / ErrChecksumMismatch.
	wrong := expectedVerity
	wrong[0] ^= 0x01
	installFsVerityHooks(t, func(int) (uint16, uint16, [format.HashLen]byte, bool, error) {
		return uint16(fsVerityHashAlgSHA256), fsVerityDigestLen, wrong, true, nil
	}, nil)

	obsBad := ObserveVariantAtFD(dirFD, dir, entry)
	assert.Equal(t, ObservationCorruptSafe, obsBad.Status)

	verBad := VerifyVariantAtFD(dirFD, dir, entry)
	assert.False(t, verBad.Valid)
	assert.Equal(t, format.PrewarmStatusCorrupted, verBad.Status)

	_, err = OpenAndValidateVariantAtFD(dirFD, entry.SHA256, entry, true)
	require.ErrorIs(t, err, ErrChecksumMismatch)
	_, statErr := os.Stat(targetPath)
	assert.True(t, os.IsNotExist(statErr), "removeOnCorrupt=true must unlink verity-corrupt file")

	// 3. Invalid FsVeritySHA256 rejected cleanly.
	badEntry := *entry
	badEntry.FsVeritySHA256 = "invalid-hex"
	_, err = OpenAndValidateVariantFD(targetPath, &badEntry, false)
	require.ErrorIs(t, err, format.ErrInvalidChecksum)
	_, err = OpenAndValidateVariantAtFD(dirFD, entry.SHA256, &badEntry, false)
	require.ErrorIs(t, err, format.ErrInvalidChecksum)
	assert.Equal(t, ObservationUnavailable, ObserveVariant(&badEntry, dir).Status)
	assert.Equal(t, format.PrewarmStatusCorrupted, VerifyVariantAtFD(dirFD, dir, &badEntry).Status)
	_, err = MaterializeVariantAtFD(dirFD, dir, &badEntry, func(io.Writer) error { return nil })
	require.ErrorIs(t, err, format.ErrInvalidChecksum)
}

func TestRealKernelFsVerity_LiveOrFallback(t *testing.T) {
	t.Parallel()

	payload := bytes.Repeat([]byte("kernel-fsverity-parity-check-0123456789abcdef\n"), 256)
	entry := makeVerityTestEntry(payload)
	var expectedVerity [format.HashLen]byte
	require.True(t, decodeSHA256HexStack(entry.FsVeritySHA256, &expectedVerity))

	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))
	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = unix.Close(dirFD) })

	// Real MaterializeAndOpenVariantAtFD exercises real kernel ioctls (succeeds on verity FS, falls back cleanly on tmpfs/ext4).
	cachedPath, vfd, err := MaterializeAndOpenVariantAtFD(dirFD, dir, entry, func(w io.Writer) error {
		_, wErr := w.Write(payload)
		return wErr
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = closeFD(vfd) })

	alg, size, measured, measErr := measureFsVerityFD(vfd)
	if measErr == nil {
		// Filesystem supports fs-verity (e.g. btrfs / ext4 -O verity): assert exact kernel parity!
		assert.Equal(t, uint16(fsVerityHashAlgSHA256), alg)
		assert.Equal(t, fsVerityDigestLen, size)
		assert.Equal(t, expectedVerity, measured)
	} else {
		assert.True(t, isFsVerityMeasureFallbackErr(measErr), "unexpected kernel measure error: %v", measErr)
	}
	assert.FileExists(t, cachedPath)
}

func TestEnableFsVerityBeforePublish_ErrorBranches(t *testing.T) {
	payload := []byte("fsverity-enable-error-branches-payload-0123456789")
	entry := makeVerityTestEntry(payload)
	var expectedVerity [format.HashLen]byte
	require.True(t, decodeSHA256HexStack(entry.FsVeritySHA256, &expectedVerity))

	openStaged := func(t *testing.T) (dir string, dirFD int, tmpName, tmpPath string, tmpFile *os.File, stat unix.Stat_t) {
		t.Helper()
		dir = t.TempDir()
		require.NoError(t, os.Chmod(dir, 0o700))
		var err error
		dirFD, err = unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		t.Cleanup(func() { _ = unix.Close(dirFD) })

		tmpName = ".exec-test.tmp"
		tmpPath = filepath.Join(dir, tmpName)
		tmpFile, err = os.OpenFile(tmpPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o700)
		require.NoError(t, err)
		t.Cleanup(func() {
			if tmpFile != nil {
				_ = tmpFile.Close()
			}
		})
		_, err = tmpFile.Write(payload)
		require.NoError(t, err)
		require.NoError(t, unix.Fstat(int(tmpFile.Fd()), &stat))
		return dir, dirFD, tmpName, tmpPath, tmpFile, stat
	}

	t.Run("InvalidFsVerityHex", func(t *testing.T) {
		_, dirFD, tmpName, tmpPath, tmpFile, stat := openStaged(t)
		bad := *entry
		bad.FsVeritySHA256 = "not-hex"
		err := enableFsVerityBeforePublish(dirFD, tmpName, tmpPath, &tmpFile, stat, true, defaultMaterializeFileOps(), &bad)
		require.ErrorIs(t, err, format.ErrInvalidChecksum)
	})

	t.Run("MissingStagedID", func(t *testing.T) {
		_, dirFD, tmpName, tmpPath, tmpFile, stat := openStaged(t)
		err := enableFsVerityBeforePublish(dirFD, tmpName, tmpPath, &tmpFile, stat, false, defaultMaterializeFileOps(), entry)
		require.ErrorIs(t, err, format.ErrCacheWrite)
	})

	t.Run("OpenReadOnlyError", func(t *testing.T) {
		_, dirFD, tmpName, tmpPath, tmpFile, stat := openStaged(t)
		origOpenAt := OpenFileAtFunc
		t.Cleanup(func() { OpenFileAtFunc = origOpenAt })
		OpenFileAtFunc = func(int, string) (int, error) { return -1, unix.EACCES }

		err := enableFsVerityBeforePublish(dirFD, tmpName, tmpPath, &tmpFile, stat, true, defaultMaterializeFileOps(), entry)
		require.ErrorIs(t, err, format.ErrCacheWrite)
		require.ErrorIs(t, err, unix.EACCES)
	})

	t.Run("FstatReadOnlyError", func(t *testing.T) {
		_, dirFD, tmpName, tmpPath, tmpFile, stat := openStaged(t)
		origOpenAt := OpenFileAtFunc
		t.Cleanup(func() { OpenFileAtFunc = origOpenAt })
		OpenFileAtFunc = func(int, string) (int, error) { return -1, nil }

		err := enableFsVerityBeforePublish(dirFD, tmpName, tmpPath, &tmpFile, stat, true, defaultMaterializeFileOps(), entry)
		require.ErrorIs(t, err, format.ErrCacheWrite)
	})

	t.Run("InvalidStagedMetadata", func(t *testing.T) {
		_, dirFD, tmpName, tmpPath, tmpFile, stat := openStaged(t)
		require.NoError(t, unix.Fchmod(int(tmpFile.Fd()), 0o600))

		err := enableFsVerityBeforePublish(dirFD, tmpName, tmpPath, &tmpFile, stat, true, defaultMaterializeFileOps(), entry)
		require.ErrorIs(t, err, format.ErrCacheWrite)
		assert.Contains(t, err.Error(), "metadata invalid")
	})

	t.Run("CloseWritableError", func(t *testing.T) {
		_, dirFD, tmpName, tmpPath, tmpFile, stat := openStaged(t)
		ops := defaultMaterializeFileOps()
		ops.close = func(f *os.File) error {
			_ = f.Close()
			return unix.EIO
		}

		err := enableFsVerityBeforePublish(dirFD, tmpName, tmpPath, &tmpFile, stat, true, ops, entry)
		require.ErrorIs(t, err, format.ErrCacheWrite)
		require.ErrorIs(t, err, unix.EIO)
		tmpFile = nil
	})

	t.Run("CloseReadOnlyErrorAfterEnableSuccess", func(t *testing.T) {
		_, dirFD, tmpName, tmpPath, tmpFile, stat := openStaged(t)
		installFsVerityHooks(t,
			func(roFD int) (uint16, uint16, [format.HashLen]byte, bool, error) {
				_ = unix.Close(roFD)
				return uint16(fsVerityHashAlgSHA256), fsVerityDigestLen, expectedVerity, true, nil
			},
			func(int, *fsverityEnableArg) (bool, error) { return true, nil },
		)

		err := enableFsVerityBeforePublish(dirFD, tmpName, tmpPath, &tmpFile, stat, true, defaultMaterializeFileOps(), entry)
		require.ErrorIs(t, err, format.ErrCacheWrite)
		assert.Contains(t, err.Error(), "closing read-only fs-verity descriptor")
	})

	t.Run("CloseReadOnlyErrorAfterEnableFallback", func(t *testing.T) {
		_, dirFD, tmpName, tmpPath, tmpFile, stat := openStaged(t)
		installFsVerityHooks(t, nil, func(roFD int, _ *fsverityEnableArg) (bool, error) {
			_ = unix.Close(roFD)
			return true, unix.ENOTTY
		})

		err := enableFsVerityBeforePublish(dirFD, tmpName, tmpPath, &tmpFile, stat, true, defaultMaterializeFileOps(), entry)
		require.ErrorIs(t, err, format.ErrCacheWrite)
		assert.Contains(t, err.Error(), "closing read-only descriptor")
	})
}

func TestOpenAndValidateVariant_NilEntry(t *testing.T) {
	t.Parallel()

	_, err := OpenAndValidateVariantFDWithOpener("/nonexistent", nil, false, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nil variant entry")

	_, err = OpenAndValidateVariantAtFDWithOpener(-1, "entry", nil, false, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nil variant entry")
}

func TestDirSupportsFsVerityEnable(t *testing.T) {
	assert.False(t, DirSupportsFsVerityEnable(-1))

	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))
	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = unix.Close(dirFD) })

	for _, mode := range []struct {
		name           string
		disableTmpfile bool
	}{
		{name: "tmpfile_or_fallback", disableTmpfile: false},
		{name: "named_probe_fallback", disableTmpfile: true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			if mode.disableTmpfile {
				origTmp := openVerityProbeTmpfileFunc
				t.Cleanup(func() { openVerityProbeTmpfileFunc = origTmp })
				openVerityProbeTmpfileFunc = nil
			}

			t.Run("supported_returns_true", func(t *testing.T) {
				installFsVerityHooks(t, nil, func(fd int, arg *fsverityEnableArg) (bool, error) {
					assert.GreaterOrEqual(t, fd, 0)
					assert.Equal(t, fsVerityVersion, arg.Version)
					assert.Equal(t, fsVerityHashAlgSHA256, arg.HashAlgorithm)
					assert.Equal(t, fsVerityBlockSize, arg.BlockSize)
					return true, nil
				})
				assert.True(t, DirSupportsFsVerityEnable(dirFD))
				entries, rErr := os.ReadDir(dir)
				require.NoError(t, rErr)
				assert.Empty(t, entries, "probe must not leave hidden files behind")
			})

			for _, errno := range []unix.Errno{
				unix.EOPNOTSUPP, unix.ENOTTY, unix.EPERM, unix.EINVAL, unix.EROFS, unix.EACCES, unix.ENOSYS,
			} {
				t.Run("unsupported_"+errno.Error(), func(t *testing.T) {
					installFsVerityHooks(t, nil, func(int, *fsverityEnableArg) (bool, error) {
						return true, errno
					})
					assert.False(t, DirSupportsFsVerityEnable(dirFD))
					entries, rErr := os.ReadDir(dir)
					require.NoError(t, rErr)
					assert.Empty(t, entries, "probe must unlink staging file on unsupported errno")
				})
			}
		})
	}

	// Real kernel probe on tmpfs/ext4 leaves directory clean without panics or dangling files.
	_ = DirSupportsFsVerityEnable(dirFD)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries)

	// Non-directory FD deterministically fails openVerityProbeRO with ENOTDIR without using a closed FD.
	notDirPath := filepath.Join(dir, "not-a-dir")
	require.NoError(t, os.WriteFile(notDirPath, []byte("x"), verityProbeFileMode))
	notDirFD, err := unix.Open(notDirPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = unix.Close(notDirFD) })
	assert.False(t, DirSupportsFsVerityEnable(notDirFD))
}

func countOpenFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)
	return len(entries)
}

func TestVerityProbeHelpers_ErrorPaths(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))
	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = unix.Close(dirFD) })

	t.Run("tmpfile_openat_error", func(t *testing.T) {
		fdsBefore := countOpenFDs(t)
		ops := defaultVerityProbeOps()
		ops.openat = func(int, string, int, uint32) (int, error) { return -1, unix.EOPNOTSUPP }
		fd, ok := openTmpfileVerityProbeROWithOps(dirFD, ops)
		assert.False(t, ok)
		assert.Equal(t, -1, fd)
		assert.Equal(t, fdsBefore, countOpenFDs(t))
	})

	t.Run("tmpfile_finalize_write_fstat_openro_and_inode_errors", func(t *testing.T) {
		openUnlinked := func(dFD int, _ string, _ int, mode uint32) (int, error) {
			name := ".unlinked-probe.tmp"
			fd, oErr := unix.Openat(dFD, name, unix.O_RDWR|unix.O_CREAT|unix.O_TRUNC|unix.O_CLOEXEC, mode)
			if oErr != nil {
				return -1, oErr
			}
			_ = unix.Unlinkat(dFD, name, 0)
			return fd, nil
		}

		// Happy path works even if host filesystem lacks O_TMPFILE.
		fdsBefore := countOpenFDs(t)
		okOps := defaultVerityProbeOps()
		okOps.openat = openUnlinked
		okFD, ok := openTmpfileVerityProbeROWithOps(dirFD, okOps)
		require.True(t, ok)
		require.GreaterOrEqual(t, okFD, 0)
		require.NoError(t, closeFD(okFD))
		assert.Equal(t, fdsBefore, countOpenFDs(t))

		for _, tc := range []struct {
			name   string
			mutate func(*verityProbeOps)
		}{
			{
				name: "write_error",
				mutate: func(o *verityProbeOps) {
					o.write = func(int, []byte) (int, error) { return 0, unix.ENOSPC }
				},
			},
			{
				name: "short_write",
				mutate: func(o *verityProbeOps) {
					o.write = func(int, []byte) (int, error) { return 0, nil }
				},
			},
			{
				name: "first_fstat_error",
				mutate: func(o *verityProbeOps) {
					o.fstat = func(int, *unix.Stat_t) error { return unix.EIO }
				},
			},
			{
				name: "open_ro_error",
				mutate: func(o *verityProbeOps) {
					o.openRO = func(string) (int, error) { return -1, unix.EACCES }
				},
			},
			{
				name: "second_fstat_error",
				mutate: func(o *verityProbeOps) {
					calls := 0
					o.fstat = func(fd int, st *unix.Stat_t) error {
						calls++
						if calls == 2 {
							return unix.EIO
						}
						return unix.Fstat(fd, st)
					}
				},
			},
			{
				name: "second_fstat_inode_mismatch",
				mutate: func(o *verityProbeOps) {
					calls := 0
					o.fstat = func(fd int, st *unix.Stat_t) error {
						calls++
						if fErr := unix.Fstat(fd, st); fErr != nil {
							return fErr
						}
						if calls == 2 {
							st.Ino++
						}
						return nil
					}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				subFDsBefore := countOpenFDs(t)
				ops := defaultVerityProbeOps()
				ops.openat = openUnlinked
				tc.mutate(&ops)
				fd, ok := openTmpfileVerityProbeROWithOps(dirFD, ops)
				assert.False(t, ok)
				assert.Equal(t, -1, fd)
				assert.Equal(t, subFDsBefore, countOpenFDs(t), "probe failure must not leak FDs")
			})
		}
	})

	t.Run("named_probe_rand_eexist_openat_and_finalize_errors", func(t *testing.T) {
		fdsBefore := countOpenFDs(t)
		origRand := cryptoRandReader
		t.Cleanup(func() { cryptoRandReader = origRand })
		cryptoRandReader = iotest.ErrReader(errors.New("entropy unavailable"))
		_, _, rErr := openNamedVerityProbeROWithOps(dirFD, defaultVerityProbeOps())
		require.ErrorContains(t, rErr, "generating verity probe suffix")
		cryptoRandReader = origRand

		// EEXIST retry followed by exhaustion.
		eexistOps := defaultVerityProbeOps()
		eexistOps.openat = func(int, string, int, uint32) (int, error) { return -1, unix.EEXIST }
		_, _, exErr := openNamedVerityProbeROWithOps(dirFD, eexistOps)
		require.ErrorContains(t, exErr, "failed to create verity probe file")

		// Non-EEXIST openat error returns immediately.
		permOps := defaultVerityProbeOps()
		permOps.openat = func(int, string, int, uint32) (int, error) { return -1, unix.EACCES }
		_, _, pErr := openNamedVerityProbeROWithOps(dirFD, permOps)
		require.ErrorIs(t, pErr, unix.EACCES)

		// Finalize write error unlinks the named staging file cleanly and closes tmpFD.
		failWriteOps := defaultVerityProbeOps()
		failWriteOps.write = func(int, []byte) (int, error) { return 0, unix.EIO }
		_, _, wErr := openNamedVerityProbeROWithOps(dirFD, failWriteOps)
		require.ErrorIs(t, wErr, unix.EIO)

		// Finalize short write unlinks the named staging file cleanly and returns io.ErrShortWrite.
		shortWriteOps := defaultVerityProbeOps()
		shortWriteOps.write = func(int, []byte) (int, error) { return 0, nil }
		_, _, swErr := openNamedVerityProbeROWithOps(dirFD, shortWriteOps)
		require.ErrorIs(t, swErr, io.ErrShortWrite)

		// Finalize inode mismatch closes roFD and unlinks the named staging file cleanly.
		mismatchCalls := 0
		mismatchOps := defaultVerityProbeOps()
		mismatchOps.fstat = func(fd int, st *unix.Stat_t) error {
			mismatchCalls++
			if fErr := unix.Fstat(fd, st); fErr != nil {
				return fErr
			}
			if mismatchCalls == 2 {
				st.Ino++
			}
			return nil
		}
		_, _, mErr := openNamedVerityProbeROWithOps(dirFD, mismatchOps)
		require.ErrorContains(t, mErr, "inode changed")

		// Named probe uses a GC-compatible staging name (`.exec-verity-probe-*.tmp`).
		var capturedProbeName string
		captureOps := defaultVerityProbeOps()
		captureOps.openat = func(dFD int, name string, flags int, mode uint32) (int, error) {
			capturedProbeName = name
			return unix.Openat(dFD, name, flags, mode)
		}
		probeFD, probeCleanup, probeErr := openNamedVerityProbeROWithOps(dirFD, captureOps)
		require.NoError(t, probeErr)
		probeCleanup()
		require.GreaterOrEqual(t, probeFD, 0)
		assert.True(t, strings.HasPrefix(capturedProbeName, ".exec-verity-probe-"), "got %q", capturedProbeName)
		assert.True(t, strings.HasSuffix(capturedProbeName, ".tmp"), "got %q", capturedProbeName)
		assert.True(t, IsStagingName(capturedProbeName), "probe temp name %q must satisfy IsStagingName", capturedProbeName)

		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Empty(t, entries)
		assert.Equal(t, fdsBefore, countOpenFDs(t), "named probe failures must not leak FDs")
	})
}
