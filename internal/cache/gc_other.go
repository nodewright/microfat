//go:build !unix && !linux && !darwin && !freebsd && !openbsd && !netbsd

package cache

import (
	"fmt"

	"github.com/nodewright/microfat/internal/format"
)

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
