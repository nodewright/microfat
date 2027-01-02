//go:build linux

package cache

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"syscall"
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
	fsVerityIoctlEnable    uint   = unix.FS_IOC_ENABLE_VERITY
	fsVerityIoctlMeasure   uint   = unix.FS_IOC_MEASURE_VERITY
	verityProbeFileMode           = 0o600
	verityProbeRandBytes          = 8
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
	fsVerityMeasureHookFunc    func(fd int) (alg uint16, size uint16, digest [format.HashLen]byte, handled bool, err error)
	fsVerityEnableHookFunc     func(fd int, arg *fsverityEnableArg) (handled bool, err error)
	openVerityProbeTmpfileFunc = openTmpfileVerityProbeRO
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

type verityProbeOps struct {
	openat func(dirFD int, path string, flags int, mode uint32) (int, error)
	write  func(fd int, p []byte) (int, error)
	fstat  func(fd int, st *unix.Stat_t) error
	openRO func(path string) (int, error)
}

func defaultVerityProbeOps() verityProbeOps {
	return verityProbeOps{
		openat: unix.Openat,
		write:  unix.Write,
		fstat:  unix.Fstat,
		openRO: func(path string) (int, error) {
			// #nosec G304 -- /proc/self/fd/<fd> targets strictly our private unlinked O_TMPFILE descriptor
			return unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		},
	}
}

func finalizeVerityProbeFD(tmpFD int, ops verityProbeOps, openReadOnly func() (int, error)) (int, error) {
	var one [1]byte
	if n, wErr := ops.write(tmpFD, one[:]); wErr != nil || n != len(one) {
		_ = closeFD(tmpFD)
		if wErr != nil {
			return -1, wErr
		}
		return -1, io.ErrShortWrite
	}
	var tmpStat unix.Stat_t
	if fErr := ops.fstat(tmpFD, &tmpStat); fErr != nil {
		_ = closeFD(tmpFD)
		return -1, fErr
	}
	roFD, oErr := openReadOnly()
	_ = closeFD(tmpFD)
	if oErr != nil {
		return -1, oErr
	}
	var roStat unix.Stat_t
	if fErr := ops.fstat(roFD, &roStat); fErr != nil || roStat.Dev != tmpStat.Dev || roStat.Ino != tmpStat.Ino {
		_ = closeFD(roFD)
		return -1, errors.New("verity probe inode changed")
	}
	return roFD, nil
}

func openTmpfileVerityProbeRO(dirFD int) (int, bool) {
	return openTmpfileVerityProbeROWithOps(dirFD, defaultVerityProbeOps())
}

func openTmpfileVerityProbeROWithOps(dirFD int, ops verityProbeOps) (int, bool) {
	tmpFD, err := ops.openat(dirFD, ".", unix.O_RDWR|unix.O_TMPFILE|unix.O_EXCL|unix.O_CLOEXEC, verityProbeFileMode)
	if err != nil {
		return -1, false
	}
	roFD, err := finalizeVerityProbeFD(tmpFD, ops, func() (int, error) {
		return ops.openRO("/proc/self/fd/" + strconv.Itoa(tmpFD))
	})
	if err != nil {
		return -1, false
	}
	return roFD, true
}

func openNamedVerityProbeRO(dirFD int) (int, func(), error) {
	return openNamedVerityProbeROWithOps(dirFD, defaultVerityProbeOps())
}

func openNamedVerityProbeROWithOps(dirFD int, ops verityProbeOps) (int, func(), error) {
	var rnd [verityProbeRandBytes]byte
	for range maxTempFileAttempts {
		if _, err := io.ReadFull(cryptoRandReader, rnd[:]); err != nil {
			return -1, nil, fmt.Errorf("generating verity probe suffix: %w", err)
		}
		name := ".exec-verity-probe-" + hex.EncodeToString(rnd[:]) + ".tmp"
		tmpFD, err := ops.openat(dirFD, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, verityProbeFileMode)
		if err != nil {
			if errors.Is(err, unix.EEXIST) || errors.Is(err, syscall.EEXIST) {
				continue
			}
			return -1, nil, err
		}
		roFD, err := finalizeVerityProbeFD(tmpFD, ops, func() (int, error) {
			return OpenFileAtFunc(dirFD, name)
		})
		if err != nil {
			_ = unlinkAtFunc(dirFD, name, 0)
			return -1, nil, err
		}
		cleanup := func() {
			_ = closeFD(roFD)
			_ = unlinkAtFunc(dirFD, name, 0)
		}
		return roFD, cleanup, nil
	}
	return -1, nil, errors.New("failed to create verity probe file")
}

func openVerityProbeRO(dirFD int) (int, func(), error) {
	if openVerityProbeTmpfileFunc != nil {
		if roFD, ok := openVerityProbeTmpfileFunc(dirFD); ok {
			return roFD, func() { _ = closeFD(roFD) }, nil
		}
	}
	return openNamedVerityProbeRO(dirFD)
}

// DirSupportsFsVerityEnable probes whether dirFD resides on a mount where FS_IOC_ENABLE_VERITY succeeds.
func DirSupportsFsVerityEnable(dirFD int) bool {
	if dirFD < 0 {
		return false
	}
	roFD, cleanup, err := openVerityProbeRO(dirFD)
	if err != nil {
		return false
	}
	defer cleanup()

	arg := fsverityEnableArg{
		Version:       fsVerityVersion,
		HashAlgorithm: fsVerityHashAlgSHA256,
		BlockSize:     fsVerityBlockSize,
	}
	return enableFsVerityFD(roFD, &arg) == nil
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
