package cache

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/nodewright/microfat/internal/format"
)

// ObservationStatus describes a read-only snapshot of a selected cache entry.
type ObservationStatus string

const (
	// ObservationValid means the opened descriptor passed the canonical metadata, size and SHA-256 checks.
	ObservationValid ObservationStatus = "valid"
	// ObservationMissing means an explicit directory or entry was absent when observed.
	ObservationMissing ObservationStatus = "missing"
	// ObservationCorruptSafe means a safe regular entry failed executable, size or content validation.
	ObservationCorruptSafe ObservationStatus = "corrupt_safe"
	// ObservationUnsafe means the directory or entry violates cache security requirements.
	ObservationUnsafe ObservationStatus = "unsafe"
	// ObservationUnavailable means a directory or entry could not be inspected or securely discovered.
	ObservationUnavailable ObservationStatus = "unavailable"
)

// VariantObservation describes existing cache state without authorizing a future cache hit.
// CachedPath is empty when automatic discovery cannot identify an existing secure directory.
type VariantObservation struct {
	Status     ObservationStatus
	CachedPath string
	Error      string
}

// OpenCacheDirForObserve opens an existing secure cache directory read-only for batch observation.
// If opening fails, dirFD is -1 and failure describes the observation status and requested path.
func OpenCacheDirForObserve(cacheDir string) (dirFD int, resolvedDir string, failure *VariantObservation) {
	var fallbackPath string
	requestedDir := cacheDir
	if requestedDir == "" {
		requestedDir = strings.TrimSpace(os.Getenv(format.EnvCacheDir))
	}
	if requestedDir != "" {
		fallbackPath = filepath.Clean(requestedDir)
	}
	fd, dir, err := format.ResolveExistingCacheDirFD(cacheDir)
	if err != nil {
		return -1, fallbackPath, &VariantObservation{
			Status:     classifyObservationError(err),
			CachedPath: fallbackPath,
			Error:      fmt.Sprintf("observing cache directory: %v", err),
		}
	}
	return fd, dir, nil
}

// ObserveVariant reads and hashes an existing entry using descriptor-bound validation.
// It never creates directories, repairs permissions, removes entries or materializes payloads.
// Automatic discovery follows the existing read-only fallback cascade, which can differ
// from a later mutating resolution. A later cache hit must validate its own descriptor.
func ObserveVariant(entry *format.VariantEntry, cacheDir string) VariantObservation {
	return observeVariantWithOpener(entry, cacheDir, nil)
}

// ObserveVariantAtFD observes a variant entry relative to a pre-validated directory descriptor.
func ObserveVariantAtFD(dirFD int, resolvedDir string, entry *format.VariantEntry) VariantObservation {
	return observeVariantAtFDWithOpener(dirFD, resolvedDir, entry, nil)
}

// ObserveVariantDirError maps a directory-level observation failure onto a variant entry path.
func ObserveVariantDirError(dirFailure VariantObservation, entry *format.VariantEntry) VariantObservation {
	res := VariantObservation{
		Status: dirFailure.Status,
		Error:  dirFailure.Error,
	}
	if entry != nil && dirFailure.CachedPath != "" {
		res.CachedPath = filepath.Join(dirFailure.CachedPath, entry.SHA256)
	}
	return res
}

func observeVariantWithOpener(
	entry *format.VariantEntry,
	cacheDir string,
	opener func(int, string) (int, error),
) VariantObservation {
	if entry == nil || entry.SHA256 == "" || !format.ValidateChecksum(entry.SHA256) ||
		!format.ValidateChecksum(entry.FsVeritySHA256) || entry.UncompressedSize < 0 {
		return invalidObserveVariant(entry)
	}

	dirFD, resolvedDir, dirFailure := OpenCacheDirForObserve(cacheDir)
	if dirFailure != nil {
		return ObserveVariantDirError(*dirFailure, entry)
	}
	defer func() { _ = CloseFD(dirFD) }()

	return observeVariantAtFDWithOpener(dirFD, resolvedDir, entry, opener)
}

func invalidObserveVariant(entry *format.VariantEntry) VariantObservation {
	res := VariantObservation{Status: ObservationUnavailable}
	if entry == nil {
		res.Error = "cannot observe a nil variant entry"
		return res
	}
	res.Error = "variant must declare a valid SHA-256 identity and nonnegative raw size"
	return res
}

func observeVariantAtFDWithOpener(
	dirFD int,
	resolvedDir string,
	entry *format.VariantEntry,
	opener func(int, string) (int, error),
) VariantObservation {
	if entry == nil || entry.SHA256 == "" || !format.ValidateChecksum(entry.SHA256) ||
		!format.ValidateChecksum(entry.FsVeritySHA256) || entry.UncompressedSize < 0 {
		return invalidObserveVariant(entry)
	}
	if resolvedDir == "" || (requiresCacheDirFD && dirFD < 0 && opener == nil) {
		return VariantObservation{
			Status: ObservationUnavailable,
			Error:  "invalid cache directory descriptor",
		}
	}

	res := VariantObservation{
		Status:     ObservationUnavailable,
		CachedPath: filepath.Join(resolvedDir, entry.SHA256),
	}

	fd, err := OpenAndValidateVariantAtFDWithOpener(dirFD, entry.SHA256, entry, false, opener)
	if err != nil {
		res.Status = classifyObservationError(err)
		res.Error = err.Error()
		return res
	}
	_ = CloseFD(fd)
	res.Status = ObservationValid
	return res
}

func classifyObservationError(err error) ObservationStatus {
	switch {
	case errors.Is(err, ErrNonRegularFile), errors.Is(err, ErrUnsafeFile), IsSymlinkErr(err):
		return ObservationUnsafe
	case isNotExistErr(err):
		return ObservationMissing
	case errors.Is(err, ErrNotExecutable), errors.Is(err, ErrSizeMismatch), errors.Is(err, ErrChecksumMismatch):
		return ObservationCorruptSafe
	case errors.Is(err, format.ErrInsecureCacheDir):
		// Directory metadata refusals have no underlying errno. Operational failures
		// such as EACCES or EMFILE are unavailable observations, not metadata proof.
		var errno syscall.Errno
		if !errors.As(err, &errno) {
			return ObservationUnsafe
		}
		return ObservationUnavailable
	default:
		return ObservationUnavailable
	}
}
