//go:build unix || linux || darwin || freebsd || openbsd || netbsd

package format

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	// InsecureCacheWriteBits identifies group and world write permission bits that are forbidden on cache directories.
	InsecureCacheWriteBits = 0o022

	// InsecureCacheSpecialBits identifies setuid, setgid, and sticky bits forbidden on cache directories.
	InsecureCacheSpecialBits = unix.S_ISUID | unix.S_ISGID | unix.S_ISVTX

	// InsecureCacheModeBits identifies all forbidden write and special mode bits on cache directories.
	InsecureCacheModeBits = InsecureCacheWriteBits | InsecureCacheSpecialBits

	// PermissionMask extracts standard Unix permission bits (0777).
	PermissionMask = 0o777

	// FullPermissionMask extracts Unix permission and special mode bits (07777).
	FullPermissionMask = 0o7777
)

var (
	openDirFunc = func(path string) (int, error) {
		return unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	fstatDirFunc   = unix.Fstat
	fstatatDirFunc = unix.Fstatat
	fchmodDirFunc  = unix.Fchmod
	closeDirFunc   = unix.Close
	geteuidFunc    = os.Geteuid
)

// OpenAndValidateCacheDirFD opens dir with O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC and asserts:
//  1. Target is a regular directory and NOT a symlink.
//  2. Target is owned by the current process effective UID (os.Geteuid()).
//  3. Target does not grant group or world write access (mode & 0o022 == 0).
//
// Cache ownership follows the effective UID of an ordinary, non-elevated process.
// The launcher rejects setuid/setgid and secure execution before cache access.
//
// If allowRemediate is true and the directory is owned by the current effective UID but has group/world
// write bits, it remediates the descriptor directly via fchmod to 0700, completely eliminating pathname TOCTOU.
// On success, returns the open pinned directory descriptor (fd >= 0). The caller is responsible for closing it.
func OpenAndValidateCacheDirFD(dir string, allowRemediate bool) (int, error) {
	dir = filepath.Clean(dir)
	if err := checkCacheDirNotRoot(dir); err != nil {
		return -1, err
	}
	fd, err := openDirFunc(dir)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, syscall.ELOOP) {
			return -1, fmt.Errorf("%w: cache directory root cannot be a symlink: %s", ErrInsecureCacheDir, dir)
		}
		if errors.Is(err, unix.ENOTDIR) || errors.Is(err, syscall.ENOTDIR) {
			// #nosec G703 -- diagnostic only after a failed no-follow open; both paths reject the directory.
			if fi, lerr := os.Lstat(dir); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
				return -1, fmt.Errorf("%w: cache directory root cannot be a symlink: %s", ErrInsecureCacheDir, dir)
			}
			return -1, fmt.Errorf("%w: cache path is not a directory: %s", ErrInsecureCacheDir, dir)
		}
		return -1, fmt.Errorf("%w: unable to open cache directory %s: %w", ErrInsecureCacheDir, dir, err)
	}

	var stat unix.Stat_t
	if fstatErr := fstatDirFunc(fd, &stat); fstatErr != nil {
		_ = closeDirFunc(fd)
		return -1, fmt.Errorf("%w: unable to fstat cache directory descriptor for %s: %w",
			ErrInsecureCacheDir, dir, fstatErr)
	}

	if (stat.Mode & unix.S_IFMT) != unix.S_IFDIR {
		_ = closeDirFunc(fd)
		return -1, fmt.Errorf("%w: cache path %s is not a directory", ErrInsecureCacheDir, dir)
	}

	var parentStat unix.Stat_t
	if parentErr := fstatatDirFunc(fd, "..", &parentStat, 0); parentErr != nil {
		_ = closeDirFunc(fd)
		return -1, fmt.Errorf("%w: unable to stat parent of cache directory %s: %w",
			ErrInsecureCacheDir, dir, parentErr)
	}
	if stat.Dev == parentStat.Dev && stat.Ino == parentStat.Ino {
		_ = closeDirFunc(fd)
		return -1, fmt.Errorf("%w: cache directory cannot be filesystem root: %s", ErrInsecureCacheDir, dir)
	}

	euid := geteuidFunc()
	if euid < 0 || stat.Uid != uint32(euid) { // #nosec G115 -- non-negative UID conversion
		_ = closeDirFunc(fd)
		return -1, fmt.Errorf("%w: cache directory %s owned by foreign UID %d, expected %d",
			ErrInsecureCacheDir, dir, stat.Uid, euid)
	}

	if !allowRemediate && stat.Mode&InsecureCacheModeBits != 0 {
		_ = closeDirFunc(fd)
		return -1, fmt.Errorf("%w: cache directory %s has insecure permissions: %04o (write/special bits not allowed)",
			ErrInsecureCacheDir, dir, stat.Mode&FullPermissionMask)
	}

	if mountErr := checkCacheDirExecMount(fd, dir); mountErr != nil {
		_ = closeDirFunc(fd)
		return -1, mountErr
	}

	if stat.Mode&InsecureCacheModeBits != 0 {
		if chmodErr := fchmodDirFunc(fd, PrivateCacheDirMode); chmodErr != nil {
			_ = closeDirFunc(fd)
			return -1, fmt.Errorf("%w: failed to tighten cache directory %s permissions: %w",
				ErrInsecureCacheDir, dir, chmodErr)
		}

		if fstatErr := fstatDirFunc(fd, &stat); fstatErr != nil {
			_ = closeDirFunc(fd)
			return -1, fmt.Errorf("%w: unable to re-fstat cache directory %s after chmod: %w",
				ErrInsecureCacheDir, dir, fstatErr)
		}

		if stat.Mode&InsecureCacheModeBits != 0 {
			_ = closeDirFunc(fd)
			return -1, fmt.Errorf("%w: cache directory %s still insecure after chmod: %04o",
				ErrInsecureCacheDir, dir, stat.Mode&FullPermissionMask)
		}
	}

	return fd, nil
}

func prepareCacheDirPlatform(dir string) error {
	if dir == string(filepath.Separator) {
		return nil
	}
	// #nosec G703 -- caller-selected cache location; existence probe before private creation and descriptor validation.
	_, lerr := os.Lstat(dir)
	existedBefore := lerr == nil
	// Cache paths intentionally come from the caller or environment of the non-elevated process.
	// On Unix, callers validate the no-follow directory descriptor, ownership and permissions before cache use.
	// #nosec G703 -- caller-selected cache location; private creation followed by descriptor validation.
	if err := os.MkdirAll(dir, PrivateCacheDirMode); err != nil {
		return err
	}
	if existedBefore {
		return nil
	}
	// Strip kernel-inherited special bits (e.g. S_ISGID from a setgid parent directory) on a freshly created dir.
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	defer func() { _ = unix.Close(fd) }()
	var stat unix.Stat_t
	euid := os.Geteuid()
	if unix.Fstat(fd, &stat) == nil &&
		(stat.Mode&unix.S_IFMT) == unix.S_IFDIR &&
		euid >= 0 && stat.Uid == uint32(euid) && // #nosec G115 -- non-negative UID conversion
		stat.Mode&InsecureCacheModeBits != 0 {
		_ = unix.Fchmod(fd, PrivateCacheDirMode)
	}
	return nil
}

func validateCacheDirSecurity(dir string) error {
	fd, err := OpenAndValidateCacheDirFD(dir, false)
	if err != nil {
		return err
	}
	_ = closeDirFunc(fd)
	return nil
}

// isDirOwnedByCurrentUID reports whether the file info is owned by the current process effective UID.
func isDirOwnedByCurrentUID(fi os.FileInfo) bool {
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	euid := geteuidFunc()
	if euid < 0 {
		return false
	}
	return stat.Uid == uint32(euid) // #nosec G115 -- non-negative UID conversion
}
