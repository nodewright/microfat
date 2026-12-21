//go:build linux

package cache

import (
	"errors"
	"fmt"
	"os"
	"unsafe"

	"github.com/nodewright/microfat/internal/format"
	"golang.org/x/sys/unix"
)

const (
	fsVerityVersion        uint32 = 1
	fsVerityHashAlgSHA256  uint32 = 1
	fsVerityBlockSize      uint32 = 4096
	fsVerityDigestMaxBytes        = 64
	fsVerityDigestLen      uint16 = 32
	fsVerityReservedWords         = 11
	fsVerityIoctlEnable    uint   = 0x40806685
	fsVerityIoctlMeasure   uint   = 0xC0046686
	hexNibbleShift                = 4
	hexDecimalBase                = 10
	hexByteChars                  = 2
)

type fsverityEnableArg struct {
	Version       uint32
	HashAlgorithm uint32
	BlockSize     uint32
	SaltSize      uint32
	SaltPtr       uint64
	SigSize       uint32
	Reserved1     uint32
	SigPtr        uint64
	Reserved2     [fsVerityReservedWords]uint64
}

type fsverityDigest struct {
	DigestAlgorithm uint16
	DigestSize      uint16
	Digest          [fsVerityDigestMaxBytes]byte
}

var (
	fsVerityMeasureHookFunc func(fd int) (alg uint16, size uint16, digest [format.HashLen]byte, handled bool, err error)
	fsVerityEnableHookFunc  func(fd int, arg *fsverityEnableArg) (handled bool, err error)
)

func ioctlFsVerityEnable(fd int, arg *fsverityEnableArg) error {
	for {
		// #nosec G103 -- kernel FS_IOC_ENABLE_VERITY ioctl struct pointer
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(fsVerityIoctlEnable), uintptr(unsafe.Pointer(arg)))
		if errno == 0 {
			return nil
		}
		if errno == unix.EINTR {
			continue
		}
		return errno
	}
}

func ioctlFsVerityMeasure(fd int, digest *fsverityDigest) error {
	for {
		// #nosec G103 -- kernel FS_IOC_MEASURE_VERITY ioctl struct pointer
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(fsVerityIoctlMeasure), uintptr(unsafe.Pointer(digest)))
		if errno == 0 {
			return nil
		}
		if errno == unix.EINTR {
			continue
		}
		return errno
	}
}

func measureFsVerityFD(fd int) (alg, size uint16, measured [format.HashLen]byte, err error) {
	if fsVerityMeasureHookFunc != nil {
		var handled bool
		alg, size, measured, handled, err = fsVerityMeasureHookFunc(fd)
		if handled {
			return alg, size, measured, err
		}
	}
	var digest fsverityDigest
	digest.DigestSize = fsVerityDigestMaxBytes
	if err = ioctlFsVerityMeasure(fd, &digest); err != nil {
		return 0, 0, measured, err
	}
	copy(measured[:], digest.Digest[:format.HashLen])
	return digest.DigestAlgorithm, digest.DigestSize, measured, nil
}

func enableFsVerityFD(fd int, arg *fsverityEnableArg) error {
	if fsVerityEnableHookFunc != nil {
		handled, err := fsVerityEnableHookFunc(fd, arg)
		if handled {
			return err
		}
	}
	return ioctlFsVerityEnable(fd, arg)
}

func isFsVerityEnableFallbackErr(err error) bool {
	return errors.Is(err, unix.ENOTTY) ||
		errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ENOSYS) ||
		errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.EROFS) ||
		errors.Is(err, unix.EPERM) ||
		errors.Is(err, unix.EACCES)
}

func isFsVerityMeasureFallbackErr(err error) bool {
	return errors.Is(err, unix.ENODATA) ||
		errors.Is(err, unix.ENOTTY) ||
		errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ENOSYS) ||
		errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.EPERM) ||
		errors.Is(err, unix.EACCES)
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + hexDecimalBase, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + hexDecimalBase, true
	default:
		return 0, false
	}
}

func decodeSHA256HexStack(hexStr string, out *[format.HashLen]byte) bool {
	if len(hexStr) != format.HashLen*hexByteChars {
		return false
	}
	for i := range format.HashLen {
		hi, ok1 := hexNibble(hexStr[i*hexByteChars])
		lo, ok2 := hexNibble(hexStr[i*hexByteChars+1])
		if !ok1 || !ok2 {
			return false
		}
		out[i] = (hi << hexNibbleShift) | lo
	}
	return true
}

func verifyCachedVariantFD(fd int, expectedSHA256, expectedFsVeritySHA256 string) bool {
	if expectedFsVeritySHA256 == "" {
		return verifyCachedFD(fd, expectedSHA256)
	}
	var expected [format.HashLen]byte
	if !decodeSHA256HexStack(expectedFsVeritySHA256, &expected) {
		return false
	}
	alg, size, measured, err := measureFsVerityFD(fd)
	if err == nil {
		if alg != uint16(fsVerityHashAlgSHA256) || size != fsVerityDigestLen {
			return false
		}
		return measured == expected
	}
	if isFsVerityMeasureFallbackErr(err) {
		return verifyCachedFD(fd, expectedSHA256)
	}
	return false
}

// IsFsVerityMissingOnFD reports whether fd resides on a verity-capable mount without fs-verity enabled (ENODATA).
func IsFsVerityMissingOnFD(fd int) bool {
	if fd < 0 {
		return false
	}
	_, _, _, err := measureFsVerityFD(fd)
	return errors.Is(err, unix.ENODATA)
}

func enableFsVerityBeforePublish(
	dirFD int,
	tmpName, tmpPath string,
	tmpFile **os.File,
	stagedStat unix.Stat_t,
	hasStagedID bool,
	fileOps materializeFileOps,
	entry *format.VariantEntry,
) error {
	if entry.FsVeritySHA256 == "" {
		if err := fileOps.close(*tmpFile); err != nil {
			return fmt.Errorf("%w: closing temp cache file %s: %w", format.ErrCacheWrite, tmpPath, err)
		}
		*tmpFile = nil
		return nil
	}

	var expected [format.HashLen]byte
	if !decodeSHA256HexStack(entry.FsVeritySHA256, &expected) {
		return fmt.Errorf("%w: invalid fs-verity checksum %q", format.ErrInvalidChecksum, entry.FsVeritySHA256)
	}
	if !hasStagedID {
		return fmt.Errorf("%w: capturing staged inode metadata on %s", format.ErrCacheWrite, tmpPath)
	}

	roFD, openErr := OpenFileAtFunc(dirFD, tmpName)
	if openErr != nil {
		return fmt.Errorf("%w: opening read-only descriptor for fs-verity on %s: %w", format.ErrCacheWrite, tmpPath, openErr)
	}

	var roStat unix.Stat_t
	if fstatErr := unix.Fstat(roFD, &roStat); fstatErr != nil {
		_ = closeFD(roFD)
		return fmt.Errorf("%w: fstat read-only fs-verity descriptor on %s: %w", format.ErrCacheWrite, tmpPath, fstatErr)
	}
	if roStat.Dev != stagedStat.Dev || roStat.Ino != stagedStat.Ino {
		_ = closeFD(roFD)
		return fmt.Errorf("%w: staged temp file identity changed before fs-verity enable on %s", format.ErrCacheWrite, tmpPath)
	}
	if fieldErr := checkCacheEntryFields(
		roStat.Uid,
		roStat.Mode&unix.S_IFMT == unix.S_IFREG,
		roStat.Mode&cacheUnsafeModeBits != 0,
		roStat.Mode&unix.S_IXUSR != 0,
		roStat.Size,
		os.Geteuid(),
		stagedStat.Size,
		true,
		true,
	); fieldErr != nil {
		_ = closeFD(roFD)
		return fmt.Errorf("%w: staged temp file metadata invalid before fs-verity enable on %s: %w",
			format.ErrCacheWrite, tmpPath, fieldErr)
	}

	// Close writable tmpFD while roFD pins the exact staged inode so kernel i_writecount drops to 0.
	closeErr := fileOps.close(*tmpFile)
	if closeErr != nil {
		_ = closeFD(roFD)
		return fmt.Errorf("%w: closing temp cache file %s: %w", format.ErrCacheWrite, tmpPath, closeErr)
	}
	*tmpFile = nil

	arg := fsverityEnableArg{
		Version:       fsVerityVersion,
		HashAlgorithm: fsVerityHashAlgSHA256,
		BlockSize:     fsVerityBlockSize,
	}
	enableErr := enableFsVerityFD(roFD, &arg)
	if enableErr == nil {
		alg, size, measured, measErr := measureFsVerityFD(roFD)
		roCloseErr := closeFD(roFD)
		if measErr != nil {
			return fmt.Errorf("%w: measuring enabled fs-verity on %s: %w", format.ErrCacheWrite, tmpPath, measErr)
		}
		if alg != uint16(fsVerityHashAlgSHA256) || size != fsVerityDigestLen || measured != expected {
			return fmt.Errorf("%w: enabled fs-verity digest mismatch on %s", format.ErrCacheWrite, tmpPath)
		}
		if roCloseErr != nil {
			return fmt.Errorf("%w: closing read-only fs-verity descriptor on %s: %w", format.ErrCacheWrite, tmpPath, roCloseErr)
		}
		return nil
	}

	roCloseErr := closeFD(roFD)
	if isFsVerityEnableFallbackErr(enableErr) {
		if roCloseErr != nil {
			return fmt.Errorf("%w: closing read-only descriptor on %s: %w", format.ErrCacheWrite, tmpPath, roCloseErr)
		}
		return nil
	}
	return fmt.Errorf("%w: enabling fs-verity on %s: %w", format.ErrCacheWrite, tmpPath, enableErr)
}
