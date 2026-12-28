//go:build !linux && (unix || darwin || freebsd || openbsd || netbsd)

package cache

import (
	"fmt"
	"os"

	"github.com/nodewright/microfat/internal/format"
	"golang.org/x/sys/unix"
)

func verifyCachedVariantFD(fd int, expectedSHA256, _ string) bool {
	return verifyCachedFD(fd, expectedSHA256)
}

// IsFsVerityMissingOnFD reports false on non-Linux platforms without kernel fs-verity.
func IsFsVerityMissingOnFD(_ int) bool {
	return false
}

// DirSupportsFsVerityEnable reports false on non-Linux platforms without kernel fs-verity.
func DirSupportsFsVerityEnable(_ int) bool {
	return false
}

func enableFsVerityBeforePublish(
	_ int,
	_, tmpPath string,
	tmpFile **os.File,
	_ unix.Stat_t,
	_ bool,
	fileOps materializeFileOps,
	_ *format.VariantEntry,
) error {
	err := fileOps.close(*tmpFile)
	if err != nil {
		return fmt.Errorf("%w: closing temp cache file %s: %w", format.ErrCacheWrite, tmpPath, err)
	}
	*tmpFile = nil
	return nil
}
