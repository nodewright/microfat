//go:build unix || linux || darwin || freebsd || openbsd || netbsd

package runtimeinfo

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const cacheDirInsecureWriteMask = 0o022

func defaultValidateCacheDirSecurity(dir string, euid int) bool {
	if strings.TrimSpace(dir) == "" {
		return false
	}
	cleanDir := filepath.Clean(dir)
	if cleanDir == string(filepath.Separator) {
		return false
	}
	fi, err := os.Lstat(cleanDir)
	if err != nil {
		return false
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return false
	}
	if fi.Mode().Perm()&cacheDirInsecureWriteMask != 0 {
		return false
	}
	if fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || euid < 0 || st.Uid != uint32(euid) { // #nosec G115 -- euid checked >= 0
		return false
	}
	return true
}
