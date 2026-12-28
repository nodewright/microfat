//go:build !unix && !linux && !darwin && !freebsd && !openbsd && !netbsd

package cache

// DirSupportsFsVerityEnable reports false on non-Unix platforms without kernel fs-verity.
func DirSupportsFsVerityEnable(_ int) bool {
	return false
}
