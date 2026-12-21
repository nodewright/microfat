//go:build linux

package e2e_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nodewright/microfat/internal/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const (
	cacheGCCmd                 = "cache"
	cacheGCStatusSubcmd        = "status"
	cacheGCSubcmd              = "gc"
	cacheGCCacheDirFlag        = "--cache-dir"
	cacheGCKeepForFlag         = "--keep-for"
	cacheGCMaxAgeFlag          = "--max-age"
	cacheGCMaxBytesFlag        = "--max-bytes"
	cacheGCDryRunFlag          = "--dry-run"
	cacheGCPruneFlag           = "--prune"
	cacheGCVerifyFlag          = "--verify"
	cacheGCPlanFlag            = "--plan"
	cacheGCExecMode            = os.FileMode(0o700)
	cacheGCNonExecMode         = os.FileMode(0o600)
	cacheGCUnsafeGroupWMode    = os.FileMode(0o620)
	cacheGCUnsafeWorldWMode    = os.FileMode(0o622)
	cacheGCInsecureDirMode     = os.FileMode(0o775)
	cacheGCFIFOFileMode        = uint32(0o600)
	cacheGCStaleStagingAge     = 10 * time.Minute
	cacheGCFreshStagingAge     = 30 * time.Second
	cacheGCOldDigestAge        = 48 * time.Hour
	cacheGCNewDigestAge        = 2 * time.Hour
	cacheGCLRUOlderAge         = 5 * time.Hour
	cacheGCSizeSmall           = 128
	cacheGCSizeMedium          = 256
	cacheGCSizeLarge           = 512
	cacheGCMissingSubdirName   = "missing-cache"
	cacheGCUntrackedFileName   = "README.txt"
	cacheGCUntrackedDirName    = "extra-subdir"
	cacheGCUntrackedLinkName   = "extra-symlink"
	cacheGCStaleStagingName    = ".exec-stale-12345.tmp"
	cacheGCFreshStagingName    = ".exec-fresh-67890.tmp"
	cacheGCExpectedPruneText   = "stale cache entries"
	cacheGCDigestLen           = 64
	cacheGCFillByteCorrupt     = byte(0xAA)
	cacheGCFillByteNonExec     = byte(0xBB)
	cacheGCFillByteUnsafe      = byte(0xCC)
	cacheGCFillByteSupersededA = byte(0x11)
	cacheGCFillByteSupersededB = byte(0x22)
	cacheGCFillByteSupersededC = byte(0x33)
)

func runCacheGCCLICommand(t *testing.T, env []string, args ...string) (string, string, int, error) {
	t.Helper()
	return executeFatBinary(t, cliPath, env, args...)
}

func isolatedCLIEnv(extra ...string) []string {
	env := make([]string, 0, len(os.Environ())+len(extra))
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "MICROFAT_") || key == "XDG_CACHE_HOME" {
			continue
		}
		env = append(env, entry)
	}
	return append(env, extra...)
}

func unmarshalCacheStatusJSON(t *testing.T, stdout string) format.CacheStatusReport {
	t.Helper()
	var report format.CacheStatusReport
	require.NoError(t, json.Unmarshal([]byte(stdout), &report), "decoding CacheStatusReport JSON:\n%s", stdout)
	return report
}

func unmarshalCacheGCJSON(t *testing.T, stdout string) format.CacheGCReport {
	t.Helper()
	var report format.CacheGCReport
	require.NoError(t, json.Unmarshal([]byte(stdout), &report), "decoding CacheGCReport JSON:\n%s", stdout)
	return report
}

func writeDigestFile(t *testing.T, dir, digest string, payload []byte, mode os.FileMode, age time.Duration) string {
	t.Helper()
	path := filepath.Join(dir, digest)
	require.NoError(t, os.WriteFile(path, payload, mode))
	// Ensure exact mode despite umask.
	require.NoError(t, os.Chmod(path, mode))
	if age != 0 {
		mtime := time.Now().Add(-age)
		require.NoError(t, os.Chtimes(path, mtime, mtime))
	}
	return path
}

func writeValidDigestEntry(t *testing.T, dir string, fill byte, size int, age time.Duration) (string, string) {
	t.Helper()
	payload := make([]byte, size)
	for i := range payload {
		payload[i] = fill
	}
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	path := writeDigestFile(t, dir, digest, payload, cacheGCExecMode, age)
	return digest, path
}

func makeSyntheticDigest(fill byte) string {
	return strings.Repeat(fmt.Sprintf("%02x", fill), cacheGCDigestLen/2)
}

func writeNamedFileWithAge(t *testing.T, dir, name string, payload []byte, mode os.FileMode, age time.Duration) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, payload, mode))
	require.NoError(t, os.Chmod(path, mode))
	if age != 0 {
		mtime := time.Now().Add(-age)
		require.NoError(t, os.Chtimes(path, mtime, mtime))
	}
	return path
}

func packFormatFatWithFullStub(t *testing.T, stub, name string, formatVersion int, variants map[string]string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), name)
	require.NoError(t, packBinaryWithFormat(cliPath, stub, name, out, formatVersion, variants))
	verifyFatIntegrity(t, out)
	return out
}

func collectIndexDigestsSorted(t *testing.T, fatPath string) []string {
	t.Helper()
	_, idx := readTrailerAndIndex(t, fatPath)
	seen := make(map[string]struct{}, len(idx.Variants))
	out := make([]string, 0, len(idx.Variants))
	for _, v := range idx.Variants {
		if _, ok := seen[v.SHA256]; ok {
			continue
		}
		seen[v.SHA256] = struct{}{}
		out = append(out, v.SHA256)
	}
	slices.Sort(out)
	return out
}

func requirePathExists(t *testing.T, path string) {
	t.Helper()
	_, err := os.Lstat(path)
	require.NoError(t, err, "expected path to remain on disk: %s", path)
}

func requirePathRemoved(t *testing.T, path string) {
	t.Helper()
	_, err := os.Lstat(path)
	require.True(t, os.IsNotExist(err), "expected path to be removed: %s (err=%v)", path, err)
}

func TestCacheGCCacheStatus(t *testing.T) {
	t.Parallel()

	t.Run("MissingCacheDirReturnsExistsFalseAndDoesNotCreateDir", func(t *testing.T) {
		t.Parallel()
		absentDir := filepath.Join(t.TempDir(), cacheGCMissingSubdirName)

		out, errOut, code, err := runCacheGCCLICommand(
			t, isolatedCLIEnv(), cacheGCCmd, cacheGCStatusSubcmd, cacheGCCacheDirFlag, absentDir, cacheExecutableJSON,
		)
		require.NoError(t, err, errOut)
		require.Equal(t, defaultExitCode, code)

		report := unmarshalCacheStatusJSON(t, out)
		require.Equal(t, format.EventCacheStatus, report.Event)
		require.Equal(t, absentDir, report.CacheDir)
		require.False(t, report.Exists)
		require.Equal(t, format.MountExecUnknown, report.MountExec)
		require.Zero(t, report.EntryCount)
		require.Zero(t, report.TotalBytes)
		require.Zero(t, report.StagingCount)
		require.Zero(t, report.UnsafeCount)
		require.Zero(t, report.UntrackedCount)
		require.NotNil(t, report.Entries)
		require.Empty(t, report.Entries)

		_, statErr := os.Stat(absentDir)
		require.True(t, os.IsNotExist(statErr), "status must be read-only and never create missing dir")

		textOut, textErr, textCode, err := runCacheGCCLICommand(
			t, isolatedCLIEnv(), cacheGCCmd, cacheGCStatusSubcmd, cacheGCCacheDirFlag, absentDir,
		)
		require.NoError(t, err, textErr)
		require.Equal(t, defaultExitCode, textCode)
		require.Contains(t, textOut, "Exists:          false")
		require.Contains(t, textOut, "cache directory does not exist")
	})

	t.Run("PopulatedDirectoryReportsAllValiditiesAndUntracked", func(t *testing.T) {
		t.Parallel()
		cacheDir := filepath.Join(t.TempDir(), "status-populated")
		require.NoError(t, os.MkdirAll(cacheDir, privateDirPerm))
		require.NoError(t, os.Chmod(cacheDir, privateDirPerm))

		validDigest, _ := writeValidDigestEntry(t, cacheDir, cacheGCFillByteSupersededA, cacheGCSizeSmall, 0)

		corruptDigest := makeSyntheticDigest(cacheGCFillByteCorrupt)
		writeDigestFile(t, cacheDir, corruptDigest, []byte("corrupt-payload-bytes"), cacheGCExecMode, 0)

		nonExecDigest := makeSyntheticDigest(cacheGCFillByteNonExec)
		writeDigestFile(t, cacheDir, nonExecDigest, make([]byte, cacheGCSizeMedium), cacheGCNonExecMode, 0)

		unsafeModeDigest := makeSyntheticDigest(cacheGCFillByteUnsafe)
		writeDigestFile(t, cacheDir, unsafeModeDigest, make([]byte, cacheGCSizeSmall), cacheGCUnsafeGroupWMode, 0)

		unsafeSymlinkDigest := makeSyntheticDigest(byte(0xDD))
		require.NoError(t, os.Symlink("/bin/sh", filepath.Join(cacheDir, unsafeSymlinkDigest)))

		unsafeFIFODigest := makeSyntheticDigest(byte(0xEE))
		require.NoError(t, unix.Mkfifo(filepath.Join(cacheDir, unsafeFIFODigest), cacheGCFIFOFileMode))

		stagingPath := writeNamedFileWithAge(
			t, cacheDir, cacheGCFreshStagingName, []byte("staging-data"), cacheGCNonExecMode, cacheGCFreshStagingAge,
		)
		_ = stagingPath

		// Untracked items must only increment UntrackedCount and never appear in Entries.
		writeNamedFileWithAge(t, cacheDir, cacheGCUntrackedFileName, []byte("keep"), cacheGCNonExecMode, 0)
		require.NoError(t, os.Mkdir(filepath.Join(cacheDir, cacheGCUntrackedDirName), privateDirPerm))
		require.NoError(t, os.Symlink("/bin/true", filepath.Join(cacheDir, cacheGCUntrackedLinkName)))

		out, errOut, code, err := runCacheGCCLICommand(
			t, isolatedCLIEnv(), cacheGCCmd, cacheGCStatusSubcmd, cacheGCCacheDirFlag, cacheDir, cacheExecutableJSON,
		)
		require.NoError(t, err, errOut)
		require.Equal(t, defaultExitCode, code)

		report := unmarshalCacheStatusJSON(t, out)
		require.Equal(t, format.EventCacheStatus, report.Event)
		require.True(t, report.Exists)
		require.Equal(t, cacheDir, report.CacheDir)
		require.Contains(t, []string{format.MountExecExec, format.MountExecNoExec}, report.MountExec)
		require.Equal(t, 7, report.EntryCount)
		require.Equal(t, 1, report.StagingCount)
		require.Equal(t, 3, report.UnsafeCount)
		require.Equal(t, 3, report.UntrackedCount)

		expectedBytes := int64(cacheGCSizeSmall + len("corrupt-payload-bytes") +
			cacheGCSizeMedium + cacheGCSizeSmall + len("staging-data"))
		require.Equal(t, expectedBytes, report.TotalBytes)

		byName := make(map[string]format.CacheStatusEntry, len(report.Entries))
		names := make([]string, 0, len(report.Entries))
		for _, entry := range report.Entries {
			byName[entry.Name] = entry
			names = append(names, entry.Name)
		}
		require.True(t, slices.IsSorted(names), "entries must be sorted by name ascending: %v", names)

		validEntry := byName[validDigest]
		require.Equal(t, format.CacheEntryKindDigest, validEntry.Kind)
		require.Equal(t, format.CacheValidityValid, validEntry.Validity)
		require.True(t, validEntry.Valid)
		require.Empty(t, validEntry.Error)

		corruptEntry := byName[corruptDigest]
		require.Equal(t, format.CacheEntryKindDigest, corruptEntry.Kind)
		require.Equal(t, format.CacheValidityCorrupt, corruptEntry.Validity)
		require.False(t, corruptEntry.Valid)
		require.NotEmpty(t, corruptEntry.Error)

		nonExecEntry := byName[nonExecDigest]
		require.Equal(t, format.CacheEntryKindDigest, nonExecEntry.Kind)
		require.Equal(t, format.CacheValidityNonExecutable, nonExecEntry.Validity)
		require.False(t, nonExecEntry.Valid)

		stagingEntry := byName[cacheGCFreshStagingName]
		require.Equal(t, format.CacheEntryKindStaging, stagingEntry.Kind)
		require.Equal(t, format.CacheValidityStaging, stagingEntry.Validity)
		require.False(t, stagingEntry.Valid)

		unsafeModeEntry := byName[unsafeModeDigest]
		require.Equal(t, format.CacheValidityUnsafe, unsafeModeEntry.Validity)
		require.False(t, unsafeModeEntry.Valid)

		unsafeLinkEntry := byName[unsafeSymlinkDigest]
		require.Equal(t, format.CacheValidityUnsafe, unsafeLinkEntry.Validity)
		require.Zero(t, unsafeLinkEntry.SizeBytes, "non-regular symlink must report size_bytes=0")

		unsafeFIFOEntry := byName[unsafeFIFODigest]
		require.Equal(t, format.CacheValidityUnsafe, unsafeFIFOEntry.Validity)
		require.Zero(t, unsafeFIFOEntry.SizeBytes, "non-regular FIFO must report size_bytes=0")

		textOut, textErr, textCode, err := runCacheGCCLICommand(
			t, isolatedCLIEnv(), cacheGCCmd, cacheGCStatusSubcmd, cacheGCCacheDirFlag, cacheDir,
		)
		require.NoError(t, err, textErr)
		require.Equal(t, defaultExitCode, textCode)
		require.Contains(t, textOut, validDigest)
		require.Contains(t, textOut, "validity: valid")
		require.Contains(t, textOut, "validity: unsafe")
	})

	t.Run("AutoDiscoveryEnvPrecedenceAndSecurityFailClosed", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		xdgHome := filepath.Join(root, "xdg")
		xdgCache := filepath.Join(xdgHome, "microfat")
		require.NoError(t, os.MkdirAll(xdgCache, privateDirPerm))
		require.NoError(t, os.Chmod(xdgCache, privateDirPerm))

		out, errOut, code, err := runCacheGCCLICommand(
			t, isolatedCLIEnv("XDG_CACHE_HOME="+xdgHome), cacheGCCmd, cacheGCStatusSubcmd, cacheExecutableJSON,
		)
		require.NoError(t, err, errOut)
		require.Equal(t, defaultExitCode, code)
		report := unmarshalCacheStatusJSON(t, out)
		require.True(t, report.Exists)
		require.Equal(t, xdgCache, report.CacheDir)

		// Symlink cache dir fails closed (exit 1).
		realDir := filepath.Join(root, "real-dir")
		require.NoError(t, os.MkdirAll(realDir, privateDirPerm))
		symlinkDir := filepath.Join(root, "symlink-cache")
		require.NoError(t, os.Symlink(realDir, symlinkDir))

		// File instead of directory fails closed (exit 1).
		regularFile := filepath.Join(root, "file-not-dir")
		require.NoError(t, os.WriteFile(regularFile, []byte("x"), cacheGCNonExecMode))

		// Insecure mode cache dir (0o775) fails closed (exit 1).
		insecureDir := filepath.Join(root, "insecure-cache")
		require.NoError(t, os.MkdirAll(insecureDir, privateDirPerm))
		require.NoError(t, os.Chmod(insecureDir, cacheGCInsecureDirMode))

		badCases := [][]string{
			{cacheGCCmd, cacheGCStatusSubcmd, cacheGCCacheDirFlag, symlinkDir, cacheExecutableJSON},
			{cacheGCCmd, cacheGCStatusSubcmd, cacheGCCacheDirFlag, regularFile},
			{cacheGCCmd, cacheGCStatusSubcmd, cacheGCCacheDirFlag, insecureDir},
			{cacheGCCmd, cacheGCStatusSubcmd, cacheGCCacheDirFlag, "/"},
			{cacheGCCmd, cacheGCStatusSubcmd, cacheGCCacheDirFlag + "="},
			{cacheGCCmd, cacheGCStatusSubcmd, "unexpected-arg"},
		}
		for _, args := range badCases {
			_, _, badCode, badErr := runCacheGCCLICommand(t, isolatedCLIEnv(), args...)
			require.Error(t, badErr, "expected error for args %v", args)
			require.Equal(t, exitCodeUnknownError, badCode, "expected exit 1 for args %v", args)
		}
	})
}

func TestCacheGCGarbageCollection(t *testing.T) {
	t.Parallel()

	t.Run("ValidationAndMissingDirContracts", func(t *testing.T) {
		t.Parallel()
		cacheDir := filepath.Join(t.TempDir(), "gc-validate-cache")
		require.NoError(t, os.MkdirAll(cacheDir, privateDirPerm))
		require.NoError(t, os.Chmod(cacheDir, privateDirPerm))
		keepDigest, keepPath := writeValidDigestEntry(t, cacheDir, cacheGCFillByteSupersededA, cacheGCSizeSmall, cacheGCOldDigestAge)

		nonFatFile := filepath.Join(t.TempDir(), "not-a-fat-bin")
		require.NoError(t, os.WriteFile(nonFatFile, []byte("plain file"), cacheGCExecMode))

		badCases := [][]string{
			{cacheGCCmd, cacheGCSubcmd, cacheGCCacheDirFlag, cacheDir},
			{cacheGCCmd, cacheGCSubcmd, cacheGCCacheDirFlag + "=", cacheGCMaxAgeFlag, "1h"},
			{cacheGCCmd, cacheGCSubcmd, cacheGCCacheDirFlag, cacheDir, cacheGCKeepForFlag + "="},
			{cacheGCCmd, cacheGCSubcmd, cacheGCCacheDirFlag, cacheDir, cacheGCMaxAgeFlag, "-5m"},
			{cacheGCCmd, cacheGCSubcmd, cacheGCCacheDirFlag, cacheDir, cacheGCMaxBytesFlag, "-1"},
			{cacheGCCmd, cacheGCSubcmd, cacheGCCacheDirFlag, cacheDir, cacheGCKeepForFlag, filepath.Join(t.TempDir(), "absent.fat")},
			{cacheGCCmd, cacheGCSubcmd, cacheGCCacheDirFlag, cacheDir, cacheGCKeepForFlag, nonFatFile},
		}
		for _, args := range badCases {
			_, _, code, err := runCacheGCCLICommand(t, isolatedCLIEnv(), args...)
			require.Error(t, err, "expected failure for %v", args)
			require.Equal(t, exitCodeUnknownError, code)
			requirePathExists(t, keepPath)
		}
		_ = keepDigest

		// Missing cache dir succeeds with exists: false and does not create directory.
		absentDir := filepath.Join(t.TempDir(), cacheGCMissingSubdirName)
		out, errOut, code, err := runCacheGCCLICommand(
			t, isolatedCLIEnv(), cacheGCCmd, cacheGCSubcmd, cacheGCCacheDirFlag, absentDir, cacheGCMaxAgeFlag, "1h", cacheExecutableJSON,
		)
		require.NoError(t, err, errOut)
		require.Equal(t, defaultExitCode, code)
		report := unmarshalCacheGCJSON(t, out)
		require.Equal(t, format.EventCacheGC, report.Event)
		require.False(t, report.Exists)
		require.Zero(t, report.RemovedCount)
		require.Zero(t, report.ReclaimedBytes)
		require.NotNil(t, report.Removed)
		require.Empty(t, report.Removed)
		_, statErr := os.Stat(absentDir)
		require.True(t, os.IsNotExist(statErr))
	})

	t.Run("KeepForFormatV2AndV3RetainsEmbeddedAndPrunesSuperseded", func(t *testing.T) {
		t.Parallel()
		fatV2 := packFormatFatWithFullStub(t, stubPath, "gc-keep-v2.fat", format.FormatVersion2, goldenVariantBins)
		fatV3 := packFormatFatWithFullStub(t, stubPath, "gc-keep-v3.fat", format.FormatVersion3, goldenVariantBins)

		for _, tc := range []struct {
			name    string
			fatPath string
		}{
			{name: "ContainerV2", fatPath: fatV2},
			{name: "ContainerV3", fatPath: fatV3},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				cacheDir := filepath.Join(t.TempDir(), "keep-cache")
				require.NoError(t, os.MkdirAll(cacheDir, privateDirPerm))
				require.NoError(t, os.Chmod(cacheDir, privateDirPerm))

				// Prewarm selected host variant so an authentic cached executable exists.
				_, preErr, preCode, err := runCacheGCCLICommand(
					t, isolatedCLIEnv(), cacheExecutablePrewarm, tc.fatPath, cacheGCCacheDirFlag, cacheDir, cacheExecutableJSON,
				)
				require.NoError(t, err, preErr)
				require.Equal(t, defaultExitCode, preCode)

				// Place superseded digests, stale staging, fresh staging, and protected unsafe/unrelated items.
				supersededDigestA, supersededPathA := writeValidDigestEntry(
					t, cacheDir, cacheGCFillByteSupersededA, cacheGCSizeSmall, cacheGCOldDigestAge,
				)
				supersededDigestB, supersededPathB := writeValidDigestEntry(
					t, cacheDir, cacheGCFillByteSupersededB, cacheGCSizeMedium, cacheGCNewDigestAge,
				)
				staleStagingPath := writeNamedFileWithAge(
					t, cacheDir, cacheGCStaleStagingName, []byte("stale-tmp"), cacheGCNonExecMode, cacheGCStaleStagingAge,
				)
				freshStagingPath := writeNamedFileWithAge(
					t, cacheDir, cacheGCFreshStagingName, []byte("fresh-tmp"), cacheGCNonExecMode, cacheGCFreshStagingAge,
				)

				// Protected unsafe and untracked files that MUST NEVER be unlinked.
				unsafeModePath := writeDigestFile(
					t, cacheDir, makeSyntheticDigest(cacheGCFillByteUnsafe),
					make([]byte, cacheGCSizeSmall), cacheGCUnsafeWorldWMode, cacheGCOldDigestAge,
				)
				unsafeSymlinkInside := filepath.Join(cacheDir, makeSyntheticDigest(byte(0x77)))
				require.NoError(t, os.Symlink(supersededPathA, unsafeSymlinkInside))
				unsafeSymlinkOutside := filepath.Join(cacheDir, makeSyntheticDigest(byte(0x88)))
				require.NoError(t, os.Symlink("/bin/sh", unsafeSymlinkOutside))
				unsafeSubdirDigest := filepath.Join(cacheDir, makeSyntheticDigest(byte(0x99)))
				require.NoError(t, os.Mkdir(unsafeSubdirDigest, privateDirPerm))
				unsafeFIFODigest := filepath.Join(cacheDir, makeSyntheticDigest(byte(0xAA)))
				require.NoError(t, unix.Mkfifo(unsafeFIFODigest, cacheGCFIFOFileMode))
				unrelatedPath := writeNamedFileWithAge(
					t, cacheDir, cacheGCUntrackedFileName, []byte("operator-note"), cacheGCNonExecMode, cacheGCOldDigestAge,
				)

				// Dry-run must plan removals without deleting any files.
				dryOut, dryErr, dryCode, err := runCacheGCCLICommand(
					t, isolatedCLIEnv(),
					cacheGCCmd, cacheGCSubcmd,
					cacheGCCacheDirFlag, cacheDir,
					cacheGCKeepForFlag, tc.fatPath,
					cacheGCDryRunFlag, cacheExecutableJSON,
				)
				require.NoError(t, err, dryErr)
				require.Equal(t, defaultExitCode, dryCode)
				dryReport := unmarshalCacheGCJSON(t, dryOut)
				require.True(t, dryReport.DryRun)
				require.Equal(t, 3, dryReport.RemovedCount)
				requirePathExists(t, supersededPathA)
				requirePathExists(t, supersededPathB)
				requirePathExists(t, staleStagingPath)

				// Real run removes superseded digests + stale staging only.
				gcOut, gcErr, gcCode, err := runCacheGCCLICommand(
					t, isolatedCLIEnv(),
					cacheGCCmd, cacheGCSubcmd,
					cacheGCCacheDirFlag, cacheDir,
					cacheGCKeepForFlag, tc.fatPath,
					cacheExecutableJSON,
				)
				require.NoError(t, err, gcErr)
				require.Equal(t, defaultExitCode, gcCode)
				gcReport := unmarshalCacheGCJSON(t, gcOut)
				require.Equal(t, format.EventCacheGC, gcReport.Event)
				require.True(t, gcReport.Exists)
				require.False(t, gcReport.DryRun)
				require.Equal(t, collectIndexDigestsSorted(t, tc.fatPath), gcReport.KeptDigests)
				require.Equal(t, 1, gcReport.KeptCount)
				require.Positive(t, gcReport.KeptBytes)
				require.Equal(t, 3, gcReport.RemovedCount)
				require.Equal(t, int64(cacheGCSizeSmall+cacheGCSizeMedium+len("stale-tmp")), gcReport.ReclaimedBytes)
				require.Equal(t, 5, gcReport.SkippedUnsafeCount)
				require.Equal(t, 2, gcReport.SkippedOtherCount)

				removedReasons := make(map[string]string, len(gcReport.Removed))
				for _, r := range gcReport.Removed {
					removedReasons[r.Name] = r.Reason
				}
				require.Equal(t, format.CacheGCReasonSuperseded, removedReasons[supersededDigestA])
				require.Equal(t, format.CacheGCReasonSuperseded, removedReasons[supersededDigestB])
				require.Equal(t, format.CacheGCReasonStaleStaging, removedReasons[cacheGCStaleStagingName])

				requirePathRemoved(t, supersededPathA)
				requirePathRemoved(t, supersededPathB)
				requirePathRemoved(t, staleStagingPath)

				requirePathExists(t, freshStagingPath)
				requirePathExists(t, unsafeModePath)
				requirePathExists(t, unsafeSymlinkInside)
				requirePathExists(t, unsafeSymlinkOutside)
				requirePathExists(t, unsafeSubdirDigest)
				requirePathExists(t, unsafeFIFODigest)
				requirePathExists(t, unrelatedPath)

				// Retained entry still executes cleanly via MICROFAT_EXEC_MODE=cache.
				runOut, runErr, runCode, err := executeFatBinary(
					t, tc.fatPath,
					stubInfoProcessEnvironment(cacheDir, envExecCache, "MICROFAT_LOG=json"),
				)
				require.NoError(t, err, runErr)
				require.Equal(t, defaultExitCode, runCode)
				require.Contains(t, runOut, rustStubPayloadTag+currentHostLevel)
				require.Equal(t, execModeCache, parseDispatchExecMode(t, runErr))
			})
		}
	})

	t.Run("MaxAgeAndMaxBytesDeterministicLRUEviction", func(t *testing.T) {
		t.Parallel()
		fatV3 := packFormatFatWithFullStub(t, stubPath, "gc-lru-v3.fat", format.FormatVersion3, goldenVariantBins)
		cacheDir := filepath.Join(t.TempDir(), "lru-cache")
		require.NoError(t, os.MkdirAll(cacheDir, privateDirPerm))
		require.NoError(t, os.Chmod(cacheDir, privateDirPerm))

		// Prewarm host variant and mark its mtime very old: --keep-for must still protect it!
		_, preErr, _, err := runCacheGCCLICommand(
			t, isolatedCLIEnv(), cacheExecutablePrewarm, fatV3, cacheGCCacheDirFlag, cacheDir, cacheExecutableJSON,
		)
		require.NoError(t, err, preErr)
		entries, err := os.ReadDir(cacheDir)
		require.NoError(t, err)
		require.Len(t, entries, 1)
		keptPath := filepath.Join(cacheDir, entries[0].Name())
		keptStat, err := os.Stat(keptPath)
		require.NoError(t, err)
		veryOld := time.Now().Add(-7 * 24 * time.Hour)
		require.NoError(t, os.Chtimes(keptPath, veryOld, veryOld))

		// Create 4 unretained entries:
		// 1. agedOut (48h old) -> evicted by --max-age=24h
		// 2. tieA & tieB (identical mtime 5h old, name tie-break: lexicographically smaller name evicted first)
		// 3. newest (2h old) -> retained when max-bytes allows kept + newest
		agedDigest, agedPath := writeValidDigestEntry(t, cacheDir, cacheGCFillByteSupersededA, cacheGCSizeSmall, cacheGCOldDigestAge)

		sharedTieTime := time.Now().Add(-cacheGCLRUOlderAge)
		tieSmallDigest := "0000" + strings.Repeat("a", cacheGCDigestLen-4)
		tieLargeDigest := "ffff" + strings.Repeat("b", cacheGCDigestLen-4)
		tieSmallPath := writeDigestFile(t, cacheDir, tieSmallDigest, make([]byte, cacheGCSizeSmall), cacheGCExecMode, 0)
		tieLargePath := writeDigestFile(t, cacheDir, tieLargeDigest, make([]byte, cacheGCSizeSmall), cacheGCExecMode, 0)
		require.NoError(t, os.Chtimes(tieSmallPath, sharedTieTime, sharedTieTime))
		require.NoError(t, os.Chtimes(tieLargePath, sharedTieTime, sharedTieTime))

		newestDigest, newestPath := writeValidDigestEntry(
			t, cacheDir, cacheGCFillByteSupersededC, cacheGCSizeSmall, cacheGCNewDigestAge,
		)

		// Target max-bytes = keptStat.Size() + tieLarge + newest (so agedDigest evicted by max-age, tieSmall evicted by max-bytes).
		targetMaxBytes := keptStat.Size() + int64(2*cacheGCSizeSmall)
		gcOut, gcErr, gcCode, err := runCacheGCCLICommand(
			t, isolatedCLIEnv(),
			cacheGCCmd, cacheGCSubcmd,
			cacheGCCacheDirFlag, cacheDir,
			cacheGCKeepForFlag, fatV3,
			cacheGCMaxAgeFlag, "24h",
			cacheGCMaxBytesFlag, fmt.Sprintf("%d", targetMaxBytes),
			cacheExecutableJSON,
		)
		require.NoError(t, err, gcErr)
		require.Equal(t, defaultExitCode, gcCode)

		report := unmarshalCacheGCJSON(t, gcOut)
		require.Equal(t, 1, report.KeptCount)
		require.Equal(t, 2, report.RemovedCount)
		require.LessOrEqual(t, report.RemainingBytes, targetMaxBytes)
		require.Len(t, report.Removed, 2)
		require.Equal(t, agedDigest, report.Removed[0].Name)
		require.Equal(t, format.CacheGCReasonMaxAge, report.Removed[0].Reason)
		require.Equal(t, tieSmallDigest, report.Removed[1].Name)
		require.Equal(t, format.CacheGCReasonMaxBytes, report.Removed[1].Reason)

		requirePathRemoved(t, agedPath)
		requirePathRemoved(t, tieSmallPath)
		requirePathExists(t, tieLargePath)
		requirePathExists(t, newestPath)
		requirePathExists(t, keptPath)

		// Even with --max-bytes=0, --keep-for retains the active binary's variant and evicts all unretained entries.
		zeroOut, zeroErr, zeroCode, err := runCacheGCCLICommand(
			t, isolatedCLIEnv(),
			cacheGCCmd, cacheGCSubcmd,
			cacheGCCacheDirFlag, cacheDir,
			cacheGCKeepForFlag, fatV3,
			cacheGCMaxBytesFlag, "0",
			cacheExecutableJSON,
		)
		require.NoError(t, err, zeroErr)
		require.Equal(t, defaultExitCode, zeroCode)
		zeroReport := unmarshalCacheGCJSON(t, zeroOut)
		require.Equal(t, 1, zeroReport.KeptCount)
		require.Equal(t, 2, zeroReport.RemovedCount)
		for _, r := range zeroReport.Removed {
			require.Equal(t, format.CacheGCReasonMaxBytes, r.Reason)
			require.Contains(t, []string{tieLargeDigest, newestDigest}, r.Name)
		}
		requirePathExists(t, keptPath)
		requirePathRemoved(t, tieLargePath)
		requirePathRemoved(t, newestPath)
	})

	t.Run("UnsafeCacheDirFailsClosedOnGC", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		realDir := filepath.Join(root, "real")
		require.NoError(t, os.MkdirAll(realDir, privateDirPerm))
		symlinkDir := filepath.Join(root, "link")
		require.NoError(t, os.Symlink(realDir, symlinkDir))

		insecureDir := filepath.Join(root, "insecure")
		require.NoError(t, os.MkdirAll(insecureDir, privateDirPerm))
		require.NoError(t, os.Chmod(insecureDir, cacheGCInsecureDirMode))

		for _, dir := range []string{symlinkDir, insecureDir} {
			_, _, code, err := runCacheGCCLICommand(
				t, isolatedCLIEnv(), cacheGCCmd, cacheGCSubcmd, cacheGCCacheDirFlag, dir, cacheGCMaxAgeFlag, "0",
			)
			require.Error(t, err)
			require.Equal(t, exitCodeUnknownError, code)
		}
	})
}

func runPrewarmPruneParitySuite(t *testing.T, fullStub string) {
	t.Helper()
	fatV2 := packFormatFatWithFullStub(t, fullStub, "prewarm-prune-v2.fat", format.FormatVersion2, goldenVariantBins)
	fatV3 := packFormatFatWithFullStub(t, fullStub, "prewarm-prune-v3.fat", format.FormatVersion3, goldenVariantBins)

	for _, tc := range []struct {
		name    string
		fatPath string
	}{
		{name: "ContainerV2", fatPath: fatV2},
		{name: "ContainerV3", fatPath: fatV3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			expectedKept := collectIndexDigestsSorted(t, tc.fatPath)

			t.Run("CLIPrewarmPruneJSONAndText", func(t *testing.T) {
				t.Parallel()
				cacheDir := filepath.Join(t.TempDir(), "cli-prewarm-prune")
				require.NoError(t, os.MkdirAll(cacheDir, privateDirPerm))
				require.NoError(t, os.Chmod(cacheDir, privateDirPerm))

				supDigest, supPath := writeValidDigestEntry(
					t, cacheDir, cacheGCFillByteSupersededA, cacheGCSizeSmall, cacheGCNewDigestAge,
				)
				stalePath := writeNamedFileWithAge(
					t, cacheDir, cacheGCStaleStagingName, []byte("stale"), cacheGCNonExecMode, cacheGCStaleStagingAge,
				)
				freshPath := writeNamedFileWithAge(
					t, cacheDir, cacheGCFreshStagingName, []byte("fresh"), cacheGCNonExecMode, cacheGCFreshStagingAge,
				)
				unsafeModePath := writeDigestFile(
					t, cacheDir, makeSyntheticDigest(cacheGCFillByteUnsafe),
					make([]byte, cacheGCSizeSmall), cacheGCUnsafeWorldWMode, 0,
				)
				symlinkPath := filepath.Join(cacheDir, makeSyntheticDigest(byte(0xAB)))
				require.NoError(t, os.Symlink("/bin/sh", symlinkPath))
				unrelatedPath := writeNamedFileWithAge(
					t, cacheDir, cacheGCUntrackedFileName, []byte("keep"), cacheGCNonExecMode, 0,
				)

				out, errOut, code, err := runCacheGCCLICommand(
					t, isolatedCLIEnv(),
					cacheExecutablePrewarm, tc.fatPath, cacheGCCacheDirFlag, cacheDir, cacheGCPruneFlag, cacheExecutableJSON,
				)
				require.NoError(t, err, errOut)
				require.Equal(t, defaultExitCode, code)

				telem := unmarshalPrewarmJSON(t, out)
				require.Equal(t, format.EventPrewarm, telem.Event)
				require.Len(t, telem.Results, 1)
				require.True(t, telem.Results[0].Valid)
				require.NotNil(t, telem.Prune)
				require.Equal(t, format.EventCacheGC, telem.Prune.Event)
				require.Equal(t, expectedKept, telem.Prune.KeptDigests)
				require.Equal(t, 1, telem.Prune.KeptCount)
				require.Equal(t, 2, telem.Prune.RemovedCount)
				require.Equal(t, int64(cacheGCSizeSmall+len("stale")), telem.Prune.ReclaimedBytes)
				require.Equal(t, 2, telem.Prune.SkippedUnsafeCount)
				require.Equal(t, 2, telem.Prune.SkippedOtherCount)

				removedNames := []string{telem.Prune.Removed[0].Name, telem.Prune.Removed[1].Name}
				require.Contains(t, removedNames, supDigest)
				require.Contains(t, removedNames, cacheGCStaleStagingName)

				requirePathRemoved(t, supPath)
				requirePathRemoved(t, stalePath)
				requirePathExists(t, freshPath)
				requirePathExists(t, unsafeModePath)
				requirePathExists(t, symlinkPath)
				requirePathExists(t, unrelatedPath)

				// Text mode second run (already cached, 0 removed).
				textOut, textErr, textCode, err := runCacheGCCLICommand(
					t, isolatedCLIEnv(),
					cacheExecutablePrewarm, tc.fatPath, cacheGCCacheDirFlag, cacheDir, cacheGCPruneFlag,
				)
				require.NoError(t, err, textErr)
				require.Equal(t, defaultExitCode, textCode)
				require.Contains(t, textOut, "Pruned 0 "+cacheGCExpectedPruneText)

				// Post-prune execution check via MICROFAT_EXEC_MODE=cache.
				execOut, execErr, execCode, err := executeFatBinary(
					t, tc.fatPath, stubInfoProcessEnvironment(cacheDir, envExecCache, "MICROFAT_LOG=json"),
				)
				require.NoError(t, err, execErr)
				require.Equal(t, defaultExitCode, execCode)
				require.Contains(t, execOut, rustStubPayloadTag+currentHostLevel)
				require.Equal(t, execModeCache, parseDispatchExecMode(t, execErr))
			})

			t.Run("RustStubPrewarmPruneFlagsAndCommaDirective", func(t *testing.T) {
				t.Parallel()
				for _, form := range []struct {
					name        string
					args        []string
					expectCount int
				}{
					{
						name:        "SeparateFlags",
						args:        []string{rustStubPrewarmFlag, cacheGCPruneFlag, cacheExecutableJSON},
						expectCount: 1,
					},
					{
						name:        "CommaAllPruneJSON",
						args:        []string{rustStubPrewarmFlag + "=all,prune,json"},
						expectCount: len(goldenVariantBins),
					},
				} {
					t.Run(form.name, func(t *testing.T) {
						t.Parallel()
						cacheDir := filepath.Join(t.TempDir(), "stub-prewarm-prune")
						require.NoError(t, os.MkdirAll(cacheDir, privateDirPerm))
						require.NoError(t, os.Chmod(cacheDir, privateDirPerm))

						supDigest, supPath := writeValidDigestEntry(
							t, cacheDir, cacheGCFillByteSupersededB, cacheGCSizeMedium, cacheGCNewDigestAge,
						)
						stalePath := writeNamedFileWithAge(
							t, cacheDir, cacheGCStaleStagingName, []byte("old-stage"), cacheGCNonExecMode, cacheGCStaleStagingAge,
						)
						freshPath := writeNamedFileWithAge(
							t, cacheDir, cacheGCFreshStagingName, []byte("new-stage"), cacheGCNonExecMode, cacheGCFreshStagingAge,
						)
						unsafeModePath := writeDigestFile(
							t, cacheDir, makeSyntheticDigest(cacheGCFillByteUnsafe),
							make([]byte, cacheGCSizeSmall), cacheGCUnsafeWorldWMode, 0,
						)
						symlinkPath := filepath.Join(cacheDir, makeSyntheticDigest(byte(0xBC)))
						require.NoError(t, os.Symlink("/bin/sh", symlinkPath))
						unrelatedPath := writeNamedFileWithAge(
							t, cacheDir, cacheGCUntrackedFileName, []byte("keep"), cacheGCNonExecMode, 0,
						)

						env := stubInfoProcessEnvironment(cacheDir)
						out, errOut, code, err := executeFatBinary(t, tc.fatPath, env, form.args...)
						require.NoError(t, err, errOut)
						require.Equal(t, defaultExitCode, code)

						telem := unmarshalPrewarmJSON(t, out)
						require.Equal(t, format.EventPrewarm, telem.Event)
						require.Len(t, telem.Results, form.expectCount)
						for _, r := range telem.Results {
							require.True(t, r.Valid)
						}
						require.NotNil(t, telem.Prune)
						require.Equal(t, format.EventCacheGC, telem.Prune.Event)
						require.Equal(t, expectedKept, telem.Prune.KeptDigests)
						require.Equal(t, 2, telem.Prune.RemovedCount)
						require.Equal(t, int64(cacheGCSizeMedium+len("old-stage")), telem.Prune.ReclaimedBytes)
						require.Equal(t, 2, telem.Prune.SkippedUnsafeCount)
						require.Equal(t, 2, telem.Prune.SkippedOtherCount)

						removedNames := []string{telem.Prune.Removed[0].Name, telem.Prune.Removed[1].Name}
						require.Contains(t, removedNames, supDigest)
						require.Contains(t, removedNames, cacheGCStaleStagingName)

						requirePathRemoved(t, supPath)
						requirePathRemoved(t, stalePath)
						requirePathExists(t, freshPath)
						requirePathExists(t, unsafeModePath)
						requirePathExists(t, symlinkPath)
						requirePathExists(t, unrelatedPath)

						// Text mode output check.
						textOut, textErr, textCode, err := executeFatBinary(
							t, tc.fatPath, env, rustStubPrewarmFlag, cacheGCPruneFlag,
						)
						require.NoError(t, err, textErr)
						require.Equal(t, defaultExitCode, textCode)
						require.Contains(t, textOut, "[microfat] Pruned 0 "+cacheGCExpectedPruneText)

						// Post-prune execution check via MICROFAT_EXEC_MODE=cache.
						execOut, execErr, execCode, err := executeFatBinary(
							t, tc.fatPath, stubInfoProcessEnvironment(cacheDir, envExecCache, "MICROFAT_LOG=json"),
						)
						require.NoError(t, err, execErr)
						require.Equal(t, defaultExitCode, execCode)
						require.Contains(t, execOut, rustStubPayloadTag+currentHostLevel)
						require.Equal(t, execModeCache, parseDispatchExecMode(t, execErr))
					})
				}
			})

			t.Run("MutualExclusionAndPrewarmFailurePreservesCache", func(t *testing.T) {
				t.Parallel()
				cacheDir := filepath.Join(t.TempDir(), "prewarm-fail-preserve")
				require.NoError(t, os.MkdirAll(cacheDir, privateDirPerm))
				require.NoError(t, os.Chmod(cacheDir, privateDirPerm))

				_, supPath := writeValidDigestEntry(
					t, cacheDir, cacheGCFillByteSupersededC, cacheGCSizeLarge, cacheGCNewDigestAge,
				)

				// Go CLI mutual exclusions (--verify --prune, --plan --prune).
				for _, conflict := range [][]string{
					{cacheExecutablePrewarm, tc.fatPath, cacheGCCacheDirFlag, cacheDir, cacheGCVerifyFlag, cacheGCPruneFlag},
					{cacheExecutablePrewarm, tc.fatPath, cacheGCCacheDirFlag, cacheDir, cacheGCPlanFlag, cacheGCPruneFlag},
				} {
					_, _, code, err := runCacheGCCLICommand(t, isolatedCLIEnv(), conflict...)
					require.Error(t, err, "expected mutual exclusion failure for %v", conflict)
					require.Equal(t, exitCodeUnknownError, code)
					requirePathExists(t, supPath)
				}

				// Rust stub mutual exclusions (--verify --prune, =verify,prune).
				env := stubInfoProcessEnvironment(cacheDir)
				for _, stubConflict := range [][]string{
					{rustStubPrewarmFlag, cacheGCVerifyFlag, cacheGCPruneFlag},
					{rustStubPrewarmFlag + "=verify,prune"},
				} {
					_, errOut, code, err := executeFatBinary(t, tc.fatPath, env, stubConflict...)
					require.Error(t, err, "expected mutual exclusion failure for %v", stubConflict)
					require.NotEqual(t, defaultExitCode, code)
					require.Contains(t, errOut, "mutually exclusive")
					requirePathExists(t, supPath)
				}

				// When prewarming fails (symlink blocking selected host digest), neither Go nor Rust prunes supPath.
				_, idx := readTrailerAndIndex(t, tc.fatPath)
				hostEntry, found := idx.FindVariant(currentHostLevel)
				require.True(t, found)
				blockerPath := filepath.Join(cacheDir, hostEntry.SHA256)
				require.NoError(t, os.Symlink("/bin/sh", blockerPath))

				_, _, cliFailCode, cliFailErr := runCacheGCCLICommand(
					t, isolatedCLIEnv(), cacheExecutablePrewarm, tc.fatPath, cacheGCCacheDirFlag, cacheDir, cacheGCPruneFlag,
				)
				require.Error(t, cliFailErr)
				require.NotEqual(t, defaultExitCode, cliFailCode)
				assert.FileExists(t, supPath, "failed Go prewarm must not prune existing cache entries")

				_, _, stubFailCode, stubFailErr := executeFatBinary(
					t, tc.fatPath, env, rustStubPrewarmFlag, cacheGCPruneFlag,
				)
				require.Error(t, stubFailErr)
				require.NotEqual(t, defaultExitCode, stubFailCode)
				requirePathExists(t, supPath)
			})
		})
	}
}

func TestCacheGCPrewarmPruneParity(t *testing.T) {
	t.Parallel()
	runPrewarmPruneParitySuite(t, stubPath)
}

func TestRustStubFullPrewarmPrune(t *testing.T) {
	t.Parallel()
	fullStub := requireRustFullStubPath(t)
	runPrewarmPruneParitySuite(t, fullStub)
}

func TestCacheGCNonUTF8JSONIntegrity(t *testing.T) {
	t.Parallel()

	const (
		nonUTF8StagingName = ".exec-\xff\xfe.tmp"
		nonUTF8DirSuffix   = "cache-\xff\xfe"
	)

	t.Run("CacheStatusAndGCRejectNonUTF8StagingFileWithoutTruncatedJSON", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			args func(dir string) []string
		}{
			{
				name: "Status",
				args: func(dir string) []string {
					return []string{cacheGCCmd, cacheGCStatusSubcmd, cacheGCCacheDirFlag, dir, cacheExecutableJSON}
				},
			},
			{
				name: "GC",
				args: func(dir string) []string {
					return []string{
						cacheGCCmd, cacheGCSubcmd, cacheGCCacheDirFlag, dir, cacheGCMaxAgeFlag, "1m", cacheExecutableJSON,
					}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				cacheDir := filepath.Join(t.TempDir(), "nonutf8-staging")
				require.NoError(t, os.MkdirAll(cacheDir, privateDirPerm))
				require.NoError(t, os.Chmod(cacheDir, privateDirPerm))
				writeNamedFileWithAge(
					t, cacheDir, nonUTF8StagingName, []byte("stale-nonutf8"), cacheGCNonExecMode, cacheGCStaleStagingAge,
				)

				out, _, code, err := runCacheGCCLICommand(t, isolatedCLIEnv(), tc.args(cacheDir)...)
				require.Error(t, err)
				require.Equal(t, exitCodeUnknownError, code)
				require.True(t, out == "" || json.Valid([]byte(out)),
					"stdout must be empty or complete valid JSON, never truncated:\n%s", out)
			})
		}
	})

	t.Run("CacheStatusAndGCRejectNonUTF8CacheDirWithoutTruncatedJSON", func(t *testing.T) {
		t.Parallel()
		badDir := filepath.Join(t.TempDir(), nonUTF8DirSuffix)
		require.NoError(t, os.MkdirAll(badDir, privateDirPerm))
		require.NoError(t, os.Chmod(badDir, privateDirPerm))

		for _, args := range [][]string{
			{cacheGCCmd, cacheGCStatusSubcmd, cacheGCCacheDirFlag, badDir, cacheExecutableJSON},
			{cacheGCCmd, cacheGCSubcmd, cacheGCCacheDirFlag, badDir, cacheGCMaxAgeFlag, "1m", cacheExecutableJSON},
		} {
			out, _, code, err := runCacheGCCLICommand(t, isolatedCLIEnv(), args...)
			require.Error(t, err, "args=%v", args)
			require.Equal(t, exitCodeUnknownError, code, "args=%v", args)
			require.True(t, out == "" || json.Valid([]byte(out)),
				"stdout must be empty or complete valid JSON for args %v:\n%s", args, out)
		}
	})

	t.Run("PrewarmPruneEmitsValidPrewarmJSONWithoutPruneOnNonUTF8StagingParity", func(t *testing.T) {
		t.Parallel()
		fatV3 := packFormatFatWithFullStub(t, stubPath, "nonutf8-prewarm-v3.fat", format.FormatVersion3, goldenVariantBins)

		for _, runner := range []struct {
			name string
			exec func(t *testing.T, cacheDir string) (string, string, int, error)
		}{
			{
				name: "GoCLI",
				exec: func(t *testing.T, cacheDir string) (string, string, int, error) {
					t.Helper()
					return runCacheGCCLICommand(
						t, isolatedCLIEnv(),
						cacheExecutablePrewarm, fatV3, cacheGCCacheDirFlag, cacheDir, cacheGCPruneFlag, cacheExecutableJSON,
					)
				},
			},
			{
				name: "RustStub",
				exec: func(t *testing.T, cacheDir string) (string, string, int, error) {
					t.Helper()
					return executeFatBinary(
						t, fatV3, stubInfoProcessEnvironment(cacheDir),
						rustStubPrewarmFlag, cacheGCPruneFlag, cacheExecutableJSON,
					)
				},
			},
		} {
			t.Run(runner.name, func(t *testing.T) {
				t.Parallel()
				cacheDir := filepath.Join(t.TempDir(), "nonutf8-prewarm-prune")
				require.NoError(t, os.MkdirAll(cacheDir, privateDirPerm))
				require.NoError(t, os.Chmod(cacheDir, privateDirPerm))
				writeNamedFileWithAge(
					t, cacheDir, nonUTF8StagingName, []byte("stale-nonutf8"), cacheGCNonExecMode, cacheGCStaleStagingAge,
				)

				out, errOut, code, err := runner.exec(t, cacheDir)
				require.Error(t, err, "expected non-zero exit on non-UTF-8 prune entry (stderr=%s)", errOut)
				require.Equal(t, exitCodeUnknownError, code)
				require.True(t, json.Valid([]byte(out)),
					"stdout must contain valid complete PrewarmTelemetry JSON:\n%s", out)

				telem := unmarshalPrewarmJSON(t, out)
				require.Equal(t, format.EventPrewarm, telem.Event)
				require.Len(t, telem.Results, 1)
				require.True(t, telem.Results[0].Valid)
				require.Nil(t, telem.Prune, "Prune field must be omitted when prune JSON encoding fails")
			})
		}
	})
}
