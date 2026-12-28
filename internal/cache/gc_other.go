//go:build !unix && !linux && !darwin && !freebsd && !openbsd && !netbsd

package cache

import (
	"fmt"

	"github.com/nodewright/microfat/internal/format"
)

// SupportsGC reports whether cache status inspection and garbage collection are supported on this platform.
func SupportsGC() bool {
	return false
}

func statusImpl(_ string) (*format.CacheStatusReport, error) {
	return nil, fmt.Errorf("%w: cache status is Unix-specific", ErrUnsupportedPlatform)
}

func statusAtFDImpl(_ int, _ string) (*format.CacheStatusReport, error) {
	return nil, fmt.Errorf("%w: cache status is Unix-specific", ErrUnsupportedPlatform)
}

func gcImpl(_ GCOptions) (*format.CacheGCReport, error) {
	return nil, fmt.Errorf("%w: cache gc is Unix-specific", ErrUnsupportedPlatform)
}

func gcAtFDImpl(_ int, _ string, _ GCOptions) (*format.CacheGCReport, error) {
	return nil, fmt.Errorf("%w: cache gc is Unix-specific", ErrUnsupportedPlatform)
}
