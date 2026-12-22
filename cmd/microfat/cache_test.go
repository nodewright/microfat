package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	json "encoding/json/v2"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/pack"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func cacheTestDigestHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func makeCacheTestFatBinary(
	t *testing.T,
	dir string,
	name string,
	formatVersion int,
	variants map[string][]byte,
) (string, *format.Index) {
	t.Helper()
	stub := filepath.Join(dir, name+".stub")
	fakeStub := make([]byte, 64)
	copy(fakeStub, "\x7fELF\x02\x01\x01")
	require.NoError(t, os.WriteFile(stub, fakeStub, 0o700))

	variantPaths := make(map[string]string, len(variants))
	for lvl, data := range variants {
		p := filepath.Join(dir, fmt.Sprintf("%s_%s", name, lvl))
		require.NoError(t, os.WriteFile(p, data, 0o700))
		variantPaths[lvl] = p
	}

	outPath := filepath.Join(dir, name)
	idx, err := pack.Pack(pack.Options{
		StubPath:          stub,
		OutputPath:        outPath,
		AppName:           name,
		TargetArch:        testArchAMD64,
		FormatVersion:     formatVersion,
		SkipELFValidation: true,
		Variants:          variantPaths,
	})
	require.NoError(t, err)
	return outPath, idx
}

func runRootCacheCLI(args ...string) (string, error) {
	cmd := newRootCmd()
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(append([]string{"cache"}, args...))
	err := cmd.Execute()
	return out.String(), err
}

func TestCLICacheCommandHelp(t *testing.T) {
	t.Parallel()
	out, err := runRootCacheCLI()
	require.NoError(t, err)
	assert.Contains(t, out, "status")
	assert.Contains(t, out, "gc")
}

func TestCLICacheStatusValidationAndReports(t *testing.T) {
	t.Parallel()

	t.Run("rejects_positional_args_and_empty_cache_dir", func(t *testing.T) {
		t.Parallel()
		_, err := runRootCacheCLI("status", "extra")
		require.Error(t, err)

		_, err = runRootCacheCLI("status", flagCacheDir, "")
		require.ErrorContains(t, err, "flag --cache-dir cannot be empty")

		_, err = runRootCacheCLI("status", flagCacheDir, "   ")
		require.ErrorContains(t, err, "flag --cache-dir cannot be empty")
	})

	t.Run("missing_cache_dir_exits_zero", func(t *testing.T) {
		t.Parallel()
		missing := filepath.Join(t.TempDir(), "does-not-exist")

		out, err := runRootCacheCLI("status", flagCacheDir, missing, flagJSON)
		require.NoError(t, err)
		var report format.CacheStatusReport
		require.NoError(t, json.Unmarshal([]byte(out), &report))
		assert.Equal(t, format.EventCacheStatus, report.Event)
		assert.Equal(t, missing, report.CacheDir)
		assert.False(t, report.Exists)
		assert.Equal(t, format.MountExecUnknown, report.MountExec)
		assert.Zero(t, report.EntryCount)
		assert.Zero(t, report.TotalBytes)
		assert.NotNil(t, report.Entries)
		assert.Empty(t, report.Entries)

		textOut, err := runRootCacheCLI("status", flagCacheDir, missing)
		require.NoError(t, err)
		assert.Contains(t, textOut, "Exists:          false")
		assert.Contains(t, textOut, "Mount Exec:      unknown")
		assert.Contains(t, textOut, "cache directory does not exist")
	})

	t.Run("populated_cache_status_json_and_text", func(t *testing.T) {
		t.Parallel()
		cacheDir := filepath.Join(t.TempDir(), "cache")
		require.NoError(t, os.MkdirAll(cacheDir, 0o700))

		validPayload := []byte("valid-cache-entry-payload")
		validName := cacheTestDigestHex(validPayload)
		require.NoError(t, os.WriteFile(filepath.Join(cacheDir, validName), validPayload, 0o700))

		corruptPayload := []byte("corrupt-bytes")
		corruptName := cacheTestDigestHex([]byte("expected-different-content"))
		require.NoError(t, os.WriteFile(filepath.Join(cacheDir, corruptName), corruptPayload, 0o700))

		nonExecPayload := []byte("non-executable-digest")
		nonExecName := cacheTestDigestHex(nonExecPayload)
		require.NoError(t, os.WriteFile(filepath.Join(cacheDir, nonExecName), nonExecPayload, 0o600))

		unsafePayload := []byte("world-writable-digest")
		unsafeName := cacheTestDigestHex(unsafePayload)
		unsafePath := filepath.Join(cacheDir, unsafeName)
		require.NoError(t, os.WriteFile(unsafePath, unsafePayload, 0o700))
		require.NoError(t, os.Chmod(unsafePath, 0o777))

		stagingName := ".exec-active-1234.tmp"
		require.NoError(t, os.WriteFile(filepath.Join(cacheDir, stagingName), []byte("staging"), 0o600))

		symlinkName := cacheTestDigestHex([]byte("symlink-entry"))
		require.NoError(t, os.Symlink(filepath.Join(cacheDir, validName), filepath.Join(cacheDir, symlinkName)))

		require.NoError(t, os.WriteFile(filepath.Join(cacheDir, "README.txt"), []byte("untracked"), 0o600))

		out, err := runRootCacheCLI("status", flagCacheDir, cacheDir, flagJSON)
		require.NoError(t, err)

		var report format.CacheStatusReport
		require.NoError(t, json.Unmarshal([]byte(out), &report))
		assert.Equal(t, format.EventCacheStatus, report.Event)
		assert.True(t, report.Exists)
		assert.Equal(t, cacheDir, report.CacheDir)
		assert.Equal(t, 6, report.EntryCount)
		assert.Equal(t, 1, report.StagingCount)
		assert.Equal(t, 2, report.UnsafeCount)
		assert.Equal(t, 1, report.UntrackedCount)

		byName := make(map[string]format.CacheStatusEntry, len(report.Entries))
		for _, e := range report.Entries {
			byName[e.Name] = e
		}
		assert.True(t, byName[validName].Valid)
		assert.Equal(t, format.CacheValidityValid, byName[validName].Validity)
		assert.False(t, byName[corruptName].Valid)
		assert.Equal(t, format.CacheValidityCorrupt, byName[corruptName].Validity)
		assert.Equal(t, format.CacheValidityNonExecutable, byName[nonExecName].Validity)
		assert.Equal(t, format.CacheValidityUnsafe, byName[unsafeName].Validity)
		assert.Equal(t, format.CacheValidityStaging, byName[stagingName].Validity)
		assert.Equal(t, format.CacheValidityUnsafe, byName[symlinkName].Validity)
		assert.Zero(t, byName[symlinkName].SizeBytes)

		textOut, err := runRootCacheCLI("status", flagCacheDir, cacheDir)
		require.NoError(t, err)
		assert.Contains(t, textOut, "Exists:          true")
		assert.Contains(t, textOut, "validity: valid")
		assert.Contains(t, textOut, "validity: corrupt")
		assert.Contains(t, textOut, "validity: non_executable")
		assert.Contains(t, textOut, "validity: staging")
		assert.Contains(t, textOut, "validity: unsafe")
	})

	t.Run("unsafe_cache_dir_fails_closed", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		realDir := filepath.Join(base, "real")
		require.NoError(t, os.MkdirAll(realDir, 0o700))
		symDir := filepath.Join(base, "symlink-cache")
		require.NoError(t, os.Symlink(realDir, symDir))

		_, err := runRootCacheCLI("status", flagCacheDir, symDir)
		require.ErrorIs(t, err, format.ErrInsecureCacheDir)

		permDir := filepath.Join(base, "perm-775")
		require.NoError(t, os.MkdirAll(permDir, 0o700))
		require.NoError(t, os.Chmod(permDir, 0o775))
		_, err = runRootCacheCLI("status", flagCacheDir, permDir)
		require.ErrorIs(t, err, format.ErrInsecureCacheDir)

		_, err = runRootCacheCLI("status", flagCacheDir, string(filepath.Separator))
		require.ErrorIs(t, err, format.ErrInsecureCacheDir)
	})

	t.Run("writer_errors_propagate", func(t *testing.T) {
		t.Parallel()
		missing := filepath.Join(t.TempDir(), "missing")
		for _, args := range [][]string{
			{"status", flagCacheDir, missing},
			{"status", flagCacheDir, missing, flagJSON},
		} {
			cmd := newRootCmd()
			cmd.SilenceErrors, cmd.SilenceUsage = true, true
			cmd.SetOut(prewarmErrorWriter{})
			cmd.SetErr(io.Discard)
			cmd.SetArgs(append([]string{"cache"}, args...))
			require.ErrorIs(t, cmd.Execute(), io.ErrClosedPipe)
		}
	})
}

func TestCLICacheStatusAutoDiscoveryEnv(t *testing.T) {
	cacheDir := filepath.Join(t.TempDir(), "env-cache")
	require.NoError(t, os.MkdirAll(cacheDir, 0o700))
	t.Setenv(format.EnvCacheDir, cacheDir)

	out, err := runRootCacheCLI("status", flagJSON)
	require.NoError(t, err)
	var report format.CacheStatusReport
	require.NoError(t, json.Unmarshal([]byte(out), &report))
	assert.True(t, report.Exists)
	assert.Equal(t, cacheDir, report.CacheDir)
}

func TestCLICacheGCValidationAndPolicies(t *testing.T) {
	t.Parallel()

	t.Run("validation_errors_before_mutation", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		cacheDir := filepath.Join(dir, "cache")
		require.NoError(t, os.MkdirAll(cacheDir, 0o700))
		sentinel := filepath.Join(cacheDir, cacheTestDigestHex([]byte("keep-untouched")))
		require.NoError(t, os.WriteFile(sentinel, []byte("keep-untouched"), 0o700))

		cases := []struct {
			name string
			args []string
			want string
		}{
			{name: "positional_arg", args: []string{"gc", "extra"}, want: "unknown command"},
			{name: "empty_cache_dir", args: []string{"gc", flagCacheDir, "", flagMaxAge, "1h"}, want: "flag --cache-dir cannot be empty"},
			{name: "missing_policy", args: []string{"gc", flagCacheDir, cacheDir}, want: "specify at least one of --keep-for"},
			{name: "empty_keep_for", args: []string{"gc", flagCacheDir, cacheDir, "--keep-for", ""}, want: "cannot contain empty paths"},
			{name: "negative_max_age", args: []string{"gc", flagCacheDir, cacheDir, flagMaxAge, "-1s"}, want: "invalid --max-age"},
			{name: "bad_max_bytes", args: []string{"gc", flagCacheDir, cacheDir, "--max-bytes", "not-a-size"}, want: "invalid --max-bytes"},
			{
				name: "missing_keep_for_bin",
				args: []string{"gc", flagCacheDir, cacheDir, "--keep-for", filepath.Join(dir, "missing.fat")},
				want: "opening --keep-for",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				_, err := runRootCacheCLI(tc.args...)
				require.Error(t, err)
				if tc.name != "positional_arg" {
					require.ErrorContains(t, err, tc.want)
				}
				assert.FileExists(t, sentinel)
			})
		}

		nonFat := filepath.Join(dir, "plain.bin")
		require.NoError(t, os.WriteFile(nonFat, []byte("not-a-fat-binary"), 0o700))
		_, err := runRootCacheCLI("gc", flagCacheDir, cacheDir, "--keep-for", nonFat)
		require.ErrorContains(t, err, "not a valid microfat fat binary")
		assert.FileExists(t, sentinel)
	})

	t.Run("keep_for_v2_and_v3_with_safety_immunities", func(t *testing.T) {
		t.Parallel()
		work := t.TempDir()
		v2Payload1 := bytes.Repeat([]byte("v2-p1-"), 32)
		v2Payload2 := bytes.Repeat([]byte("v2-p2-"), 32)
		v3Payload := bytes.Repeat([]byte("v3-p1-"), 256)

		fatV2, idxV2 := makeCacheTestFatBinary(t, work, "app-v2.fat", format.FormatVersion2, map[string][]byte{
			"v1": v2Payload1,
			"v2": v2Payload2,
		})
		fatV3, idxV3 := makeCacheTestFatBinary(t, work, "app-v3.fat", format.FormatVersion3, map[string][]byte{
			"v3": v3Payload,
		})

		cacheDir := filepath.Join(work, "cache")
		require.NoError(t, os.MkdirAll(cacheDir, 0o700))

		keepV2A := idxV2.Variants[0].SHA256
		keepV2B := idxV2.Variants[1].SHA256
		keepV3 := idxV3.Variants[0].SHA256
		require.NoError(t, os.WriteFile(filepath.Join(cacheDir, keepV2A), v2Payload1, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(cacheDir, keepV2B), v2Payload2, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(cacheDir, keepV3), v3Payload, 0o700))

		supersededName := cacheTestDigestHex([]byte("old-superseded-binary"))
		require.NoError(t, os.WriteFile(filepath.Join(cacheDir, supersededName), []byte("old-superseded-binary"), 0o700))

		staleStaging := ".exec-stale-1.tmp"
		stalePath := filepath.Join(cacheDir, staleStaging)
		require.NoError(t, os.WriteFile(stalePath, []byte("stale"), 0o600))
		oldTime := time.Now().Add(-10 * time.Minute)
		require.NoError(t, os.Chtimes(stalePath, oldTime, oldTime))

		freshStaging := ".exec-fresh-1.tmp"
		require.NoError(t, os.WriteFile(filepath.Join(cacheDir, freshStaging), []byte("fresh"), 0o600))

		symlinkDigest := cacheTestDigestHex([]byte("symlink-protected"))
		require.NoError(t, os.Symlink(filepath.Join(cacheDir, keepV2A), filepath.Join(cacheDir, symlinkDigest)))

		subdirDigest := cacheTestDigestHex([]byte("subdir-protected"))
		require.NoError(t, os.Mkdir(filepath.Join(cacheDir, subdirDigest), 0o700))

		unsafeDigest := cacheTestDigestHex([]byte("unsafe-0777"))
		unsafePath := filepath.Join(cacheDir, unsafeDigest)
		require.NoError(t, os.WriteFile(unsafePath, []byte("unsafe"), 0o700))
		require.NoError(t, os.Chmod(unsafePath, 0o777))

		unrelatedPath := filepath.Join(cacheDir, "notes.txt")
		require.NoError(t, os.WriteFile(unrelatedPath, []byte("keep-unrelated"), 0o600))

		// Dry run must leave everything intact.
		dryOut, err := runRootCacheCLI(
			"gc", flagCacheDir, cacheDir,
			"--keep-for", fatV2,
			"--keep-for", fatV3,
			"--dry-run", flagJSON,
		)
		require.NoError(t, err)
		var dryReport format.CacheGCReport
		require.NoError(t, json.Unmarshal([]byte(dryOut), &dryReport))
		assert.True(t, dryReport.DryRun)
		assert.Equal(t, 2, dryReport.RemovedCount)
		assert.FileExists(t, filepath.Join(cacheDir, supersededName))
		assert.FileExists(t, stalePath)

		// Real run prunes superseded + stale staging, preserves everything else.
		out, err := runRootCacheCLI(
			"gc", flagCacheDir, cacheDir,
			"--keep-for", fatV2,
			"--keep-for", fatV3,
			flagJSON,
		)
		require.NoError(t, err)
		var report format.CacheGCReport
		require.NoError(t, json.Unmarshal([]byte(out), &report))
		assert.Equal(t, format.EventCacheGC, report.Event)
		assert.True(t, report.Exists)
		assert.False(t, report.DryRun)
		assert.Equal(t, 3, report.KeptCount)
		assert.Equal(t, 2, report.RemovedCount)
		assert.Equal(t, 3, report.SkippedUnsafeCount)
		assert.Equal(t, 2, report.SkippedOtherCount)

		assert.NoFileExists(t, filepath.Join(cacheDir, supersededName))
		assert.NoFileExists(t, stalePath)
		assert.FileExists(t, filepath.Join(cacheDir, keepV2A))
		assert.FileExists(t, filepath.Join(cacheDir, keepV2B))
		assert.FileExists(t, filepath.Join(cacheDir, keepV3))
		assert.FileExists(t, filepath.Join(cacheDir, freshStaging))
		assert.FileExists(t, unsafePath)
		assert.FileExists(t, unrelatedPath)
		assert.DirExists(t, filepath.Join(cacheDir, subdirDigest))
		_, lstatErr := os.Lstat(filepath.Join(cacheDir, symlinkDigest))
		require.NoError(t, lstatErr)
	})

	t.Run("max_age_and_max_bytes_lru_ordering", func(t *testing.T) {
		t.Parallel()
		work := t.TempDir()
		keptData := []byte("kept-protected")
		fatV2, _ := makeCacheTestFatBinary(t, work, "keep.fat", format.FormatVersion2, map[string][]byte{
			"v1": keptData,
		})

		cacheDir := filepath.Join(work, "cache")
		require.NoError(t, os.MkdirAll(cacheDir, 0o700))

		keptPath := filepath.Join(cacheDir, cacheTestDigestHex(keptData))
		require.NoError(t, os.WriteFile(keptPath, keptData, 0o700))
		veryOld := time.Now().Add(-72 * time.Hour)
		require.NoError(t, os.Chtimes(keptPath, veryOld, veryOld))

		oldAged := cacheTestDigestHex([]byte("aged-out"))
		oldAgedPath := filepath.Join(cacheDir, oldAged)
		require.NoError(t, os.WriteFile(oldAgedPath, bytes.Repeat([]byte("a"), 50), 0o700))
		agedTime := time.Now().Add(-48 * time.Hour)
		require.NoError(t, os.Chtimes(oldAgedPath, agedTime, agedTime))

		lruOldest := cacheTestDigestHex([]byte("lru-oldest"))
		lruOldestPath := filepath.Join(cacheDir, lruOldest)
		require.NoError(t, os.WriteFile(lruOldestPath, bytes.Repeat([]byte("b"), 40), 0o700))
		t1 := time.Now().Add(-2 * time.Hour)
		require.NoError(t, os.Chtimes(lruOldestPath, t1, t1))

		lruNewer := cacheTestDigestHex([]byte("lru-newer"))
		lruNewerPath := filepath.Join(cacheDir, lruNewer)
		require.NoError(t, os.WriteFile(lruNewerPath, bytes.Repeat([]byte("c"), 40), 0o700))
		t2 := time.Now().Add(-1 * time.Hour)
		require.NoError(t, os.Chtimes(lruNewerPath, t2, t2))

		// MaxBytes allows keptData (14B) + lruNewer (40B) = 54B <= 60B, forcing lruOldest out after agedTime.
		out, err := runRootCacheCLI(
			"gc", flagCacheDir, cacheDir,
			"--keep-for", fatV2,
			flagMaxAge, "1d",
			"--max-bytes", "60B",
			flagJSON,
		)
		require.NoError(t, err)
		var report format.CacheGCReport
		require.NoError(t, json.Unmarshal([]byte(out), &report))
		require.Len(t, report.Removed, 2)
		assert.Equal(t, oldAged, report.Removed[0].Name)
		assert.Equal(t, format.CacheGCReasonMaxAge, report.Removed[0].Reason)
		assert.Equal(t, lruOldest, report.Removed[1].Name)
		assert.Equal(t, format.CacheGCReasonMaxBytes, report.Removed[1].Reason)
		assert.FileExists(t, keptPath)
		assert.FileExists(t, lruNewerPath)
		assert.NoFileExists(t, oldAgedPath)
		assert.NoFileExists(t, lruOldestPath)
	})

	t.Run("missing_cache_dir_and_text_output", func(t *testing.T) {
		t.Parallel()
		missing := filepath.Join(t.TempDir(), "missing")
		textOut, err := runRootCacheCLI("gc", flagCacheDir, missing, flagMaxAge, "7d")
		require.NoError(t, err)
		assert.Contains(t, textOut, "Exists:          false")
		assert.Contains(t, textOut, "nothing to prune")
	})

	t.Run("text_output_with_removals", func(t *testing.T) {
		t.Parallel()
		cacheDir := filepath.Join(t.TempDir(), "cache")
		require.NoError(t, os.MkdirAll(cacheDir, 0o700))
		victim := cacheTestDigestHex([]byte("victim"))
		require.NoError(t, os.WriteFile(filepath.Join(cacheDir, victim), []byte("victim"), 0o700))

		textOut, err := runRootCacheCLI("gc", flagCacheDir, cacheDir, "--max-bytes", "0")
		require.NoError(t, err)
		assert.Contains(t, textOut, "Removed:         1 entries (6 bytes reclaimed)")
		assert.Contains(t, textOut, victim)
		assert.Contains(t, textOut, "reason: max_bytes")
	})

	t.Run("writer_errors_propagate", func(t *testing.T) {
		t.Parallel()
		missing := filepath.Join(t.TempDir(), "missing")
		for _, args := range [][]string{
			{"gc", flagCacheDir, missing, flagMaxAge, "1h"},
			{"gc", flagCacheDir, missing, flagMaxAge, "1h", flagJSON},
		} {
			cmd := newRootCmd()
			cmd.SilenceErrors, cmd.SilenceUsage = true, true
			cmd.SetOut(prewarmErrorWriter{})
			cmd.SetErr(io.Discard)
			cmd.SetArgs(append([]string{"cache"}, args...))
			require.ErrorIs(t, cmd.Execute(), io.ErrClosedPipe)
		}
	})
}

func TestCLICacheGCUnlinkFailureEmitsPartialJSON(t *testing.T) {
	t.Parallel()
	if os.PathSeparator == '\\' || os.Geteuid() == 0 {
		t.Skip("requires non-root Unix chmod 0500 unlink denial")
	}

	cacheDir := filepath.Join(t.TempDir(), "ro-cache")
	require.NoError(t, os.MkdirAll(cacheDir, 0o700))
	victim := cacheTestDigestHex([]byte("cannot-unlink"))
	require.NoError(t, os.WriteFile(filepath.Join(cacheDir, victim), []byte("cannot-unlink"), 0o700))
	require.NoError(t, os.Chmod(cacheDir, 0o500))
	t.Cleanup(func() {
		_ = os.Chmod(cacheDir, 0o700)
	})

	out, err := runRootCacheCLI("gc", flagCacheDir, cacheDir, flagMaxAge, "0", flagJSON)
	require.Error(t, err)
	require.ErrorContains(t, err, "cache gc failed")

	var report format.CacheGCReport
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(out)), &report))
	assert.Equal(t, format.EventCacheGC, report.Event)
	assert.True(t, report.Exists)
	assert.Zero(t, report.RemovedCount)
	assert.FileExists(t, filepath.Join(cacheDir, victim))
}

func TestCLICacheNonUTF8JSONNeverEmitsTruncatedOutput(t *testing.T) {
	t.Parallel()
	if os.PathSeparator == '\\' {
		t.Skip("requires POSIX byte-arbitrary filenames")
	}

	t.Run("non_utf8_staging_filename", func(t *testing.T) {
		t.Parallel()
		cacheDir := filepath.Join(t.TempDir(), "cache")
		require.NoError(t, os.MkdirAll(cacheDir, 0o700))

		badStaging := filepath.Join(cacheDir, ".exec-\xff\xfe.tmp")
		require.NoError(t, os.WriteFile(badStaging, []byte("bad"), 0o600))
		oldTime := time.Now().Add(-10 * time.Minute)
		require.NoError(t, os.Chtimes(badStaging, oldTime, oldTime))

		statusOut, err := runRootCacheCLI("status", flagCacheDir, cacheDir, flagJSON)
		require.ErrorContains(t, err, "encoding cache status json")
		assert.Empty(t, statusOut)

		gcOut, err := runRootCacheCLI("gc", flagCacheDir, cacheDir, flagMaxAge, "0", "--dry-run", flagJSON)
		require.ErrorContains(t, err, "encoding cache gc json")
		assert.Empty(t, gcOut)
	})

	t.Run("non_utf8_cache_dir", func(t *testing.T) {
		t.Parallel()
		badDir := filepath.Join(t.TempDir(), "cache-\xff\xfe")
		require.NoError(t, os.MkdirAll(badDir, 0o700))

		statusOut, err := runRootCacheCLI("status", flagCacheDir, badDir, flagJSON)
		require.ErrorContains(t, err, "encoding cache status json")
		assert.Empty(t, statusOut)

		gcOut, err := runRootCacheCLI("gc", flagCacheDir, badDir, flagMaxAge, "0", flagJSON)
		require.ErrorContains(t, err, "encoding cache gc json")
		assert.Empty(t, gcOut)
	})
}

func TestCLICacheHelpersAndErrorBranches(t *testing.T) {
	t.Parallel()

	assert.Nil(t, collectIndexVariantDigests(nil))
	assert.Nil(t, collectIndexVariantDigests(&format.Index{}))

	err := writeCLIJSON(&prewarmNewlineErrorWriter{}, map[string]string{"ok": "1"}, "cache test")
	require.ErrorIs(t, err, io.ErrClosedPipe)

	// Corrupt index with valid 56-byte trailer fails inside ReadTrailerAndIndex on --keep-for.
	tmpDir := t.TempDir()
	corruptFat, _ := makeCacheTestFatBinary(t, tmpDir, "corrupt.fat", format.FormatVersion2, map[string][]byte{
		"v1": []byte("payload"),
	})
	rawFat, err := os.ReadFile(corruptFat)
	require.NoError(t, err)
	rawFat[len(rawFat)-format.TrailerSize-1] ^= 0xff
	require.NoError(t, os.WriteFile(corruptFat, rawFat, 0o600))
	_, err = readBinaryVariantDigests(corruptFat)
	require.ErrorContains(t, err, "reading manifest from --keep-for binary")

	if os.PathSeparator != '\\' && os.Geteuid() != 0 {
		roCache := filepath.Join(t.TempDir(), "ro-write-fail")
		require.NoError(t, os.MkdirAll(roCache, 0o700))
		victim := cacheTestDigestHex([]byte("victim"))
		require.NoError(t, os.WriteFile(filepath.Join(roCache, victim), []byte("victim"), 0o700))
		require.NoError(t, os.Chmod(roCache, 0o500))
		t.Cleanup(func() { _ = os.Chmod(roCache, 0o700) })

		for _, args := range [][]string{
			{"gc", flagCacheDir, roCache, flagMaxAge, "0", flagJSON},
			{"gc", flagCacheDir, roCache, flagMaxAge, "0"},
		} {
			cmd := newRootCmd()
			cmd.SilenceErrors, cmd.SilenceUsage = true, true
			cmd.SetOut(prewarmErrorWriter{})
			cmd.SetErr(io.Discard)
			cmd.SetArgs(append([]string{"cache"}, args...))
			runErr := cmd.Execute()
			require.ErrorContains(t, runErr, "cache gc failed")
			require.ErrorIs(t, runErr, io.ErrClosedPipe)
		}
	}
}
