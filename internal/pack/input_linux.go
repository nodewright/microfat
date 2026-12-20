//go:build linux

package pack

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

const maxReflinkEINTRRetries = 64

var ioctlFileClone = unix.IoctlFileClone

func tryReflinkInput(output, input *os.File) (bool, error) {
	if output == nil || input == nil {
		return false, errors.New("nil file for reflink")
	}
	rawOut, err := output.SyscallConn()
	if err != nil {
		return false, err
	}
	rawIn, err := input.SyscallConn()
	if err != nil {
		return false, err
	}

	var ioctlErr error
	var inCtrlErr error
	outCtrlErr := rawOut.Control(func(outFD uintptr) {
		inCtrlErr = rawIn.Control(func(inFD uintptr) {
			for range maxReflinkEINTRRetries {
				ioctlErr = ioctlFileClone(int(outFD), int(inFD)) // #nosec G115 -- valid file descriptor from SyscallConn
				if !errors.Is(ioctlErr, unix.EINTR) {
					return
				}
			}
		})
	})
	if outCtrlErr != nil {
		return false, outCtrlErr
	}
	if inCtrlErr != nil {
		return false, inCtrlErr
	}
	if ioctlErr == nil {
		return true, nil
	}
	if isReflinkFallbackErr(ioctlErr) {
		return false, nil
	}
	return false, ioctlErr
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
