//go:build linux

package pack

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

var ioctlFileClone = unix.IoctlFileClone

func tryReflinkInput(output, input *os.File) (bool, error) {
	err := ioctlFileClone(int(output.Fd()), int(input.Fd()))
	if err == nil {
		return true, nil
	}
	if isReflinkFallbackErr(err) {
		return false, nil
	}
	return false, err
}

func isReflinkFallbackErr(err error) bool {
	return errors.Is(err, unix.EXDEV) ||
		errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ENOTSUP) ||
		errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.ENOSYS) ||
		errors.Is(err, unix.EPERM) ||
		errors.Is(err, unix.EACCES) ||
		errors.Is(err, unix.ENOTTY) ||
		errors.Is(err, unix.ETXTBSY) ||
		errors.Is(err, unix.ENODEV) ||
		errors.Is(err, unix.EISDIR)
}

func verifyOwnedDirUID(fi os.FileInfo) error {
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return errors.New("unable to verify directory owner UID")
	}
	euid := os.Geteuid()
	if euid < 0 || stat.Uid != uint32(euid) { // #nosec G115 -- euid checked >= 0
		return fmt.Errorf("directory owner uid %d does not match effective uid %d", stat.Uid, euid)
	}
	return nil
}
