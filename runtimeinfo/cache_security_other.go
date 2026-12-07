//go:build !unix && !linux && !darwin && !freebsd && !openbsd && !netbsd

package runtimeinfo

import (
	"os"
	"path/filepath"
	"strings"
)

func defaultValidateCacheDirSecurity(dir string, _ int) bool {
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
	return fi.Mode()&os.ModeSymlink == 0 && fi.IsDir()
}
