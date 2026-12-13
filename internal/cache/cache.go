// Package cache provides canonical, descriptor-bound cache file verification and lifecycle management.
// It establishes a single unified security primitive for all cache-backed execution, prewarming, and verification paths.
package cache

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/nodewright/microfat/internal/format"
)

// Common cache validation errors.
var (
	// ErrChecksumMismatch indicates that the cache file SHA-256 payload digest failed verification.
	ErrChecksumMismatch = format.ErrPayloadCorrupted

	// ErrUnsupportedPlatform indicates that descriptor-bound cache operations are not supported on non-Unix platforms.
	ErrUnsupportedPlatform = errors.New("descriptor-bound cache operations are not supported on non-Unix platforms")
)

const (
	verifyBufferSize   = 64 * 1024
	verifyHexDigestLen = 64
)

func newBasePrewarmResult(entry *format.VariantEntry) format.PrewarmResult {
	if entry == nil {
		return format.PrewarmResult{}
	}
	return format.PrewarmResult{
		Level:            entry.Level,
		SHA256:           entry.SHA256,
		UncompressedSize: entry.UncompressedSize,
	}
}

// VerifyVariant inspects the cache directory for an existing variant binary, validating
// its existence, uncompressed size, and SHA-256 checksum without modifying disk state.
func VerifyVariant(entry *format.VariantEntry, cacheDir string) format.PrewarmResult {
	res := newBasePrewarmResult(entry)
	if entry == nil {
		res.Status = format.PrewarmStatusCorrupted
		res.Error = "nil variant entry"
		return res
	}

	dirFD, cleanDir, dirErr := OpenCacheDirForVerify(cacheDir)
	if dirErr != nil {
		return VerifyVariantDirError(entry, cacheDir, dirErr)
	}
	defer func() { _ = CloseFD(dirFD) }()

	return VerifyVariantAtFD(dirFD, cleanDir, entry)
}

// OpenCacheDirForVerify opens and validates an existing cache directory read-only for batch verification.
func OpenCacheDirForVerify(cacheDir string) (int, string, error) {
	if cacheDir == "" {
		return format.ResolveExistingCacheDirFD("")
	}
	cleanDir := filepath.Clean(cacheDir)
	dirFD, err := format.OpenAndValidateCacheDirFD(cleanDir, false)
	if err != nil {
		return -1, cleanDir, err
	}
	return dirFD, cleanDir, nil
}

// VerifyVariantDirError maps a cache-directory resolution or validation error to a PrewarmResult.
func VerifyVariantDirError(entry *format.VariantEntry, cacheDir string, dirErr error) format.PrewarmResult {
	res := newBasePrewarmResult(entry)
	if cacheDir == "" {
		res.Status = format.PrewarmStatusMissing
		res.Error = fmt.Sprintf("resolving cache directory: %v", dirErr)
		return res
	}
	if isNotExistErr(dirErr) {
		res.Status = format.PrewarmStatusMissing
	} else {
		res.Status = format.PrewarmStatusCorrupted
	}
	res.Error = fmt.Sprintf("validating cache directory %s: %v", cacheDir, dirErr)
	return res
}
