package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	json "encoding/json/v2"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nodewright/microfat/internal/cache"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/pack"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParsePrewarmLimit(t *testing.T) {
	t.Parallel()
	opts, err := parsePrewarmLimit("ignored", false)
	require.NoError(t, err)
	assert.Nil(t, opts.MaxPayloadBytes)
	for _, raw := range []string{"0", "0001", "18446744073709551615"} {
		t.Run(raw, func(t *testing.T) {
			t.Parallel()
			opts, err := parsePrewarmLimit(raw, true)
			require.NoError(t, err)
			require.NotNil(t, opts.MaxPayloadBytes)
			want, err := strconv.ParseUint(raw, 10, 64)
			require.NoError(t, err)
			assert.Equal(t, want, *opts.MaxPayloadBytes)
		})
	}
	for _, raw := range []string{"", "-1", "+1", " 1", "1\n", "1.0", "1e3", "0x10", "1_000", "１２", "18446744073709551616"} {
		t.Run(strconv.QuoteToASCII(raw), func(t *testing.T) {
			t.Parallel()
			cmd := newPrewarmCmd()
			cmd.SilenceErrors, cmd.SilenceUsage = true, true
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{"missing-input", "--max-payload-bytes=" + raw})
			require.ErrorContains(t, cmd.Execute(), "invalid --max-payload-bytes")
		})
	}
}

func TestCLIPrewarmPlanningAndAdmission(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stub, payload := filepath.Join(dir, "stub"), filepath.Join(dir, "payload")
	require.NoError(t, os.WriteFile(stub, []byte("stub"), 0o700))
	data := []byte("selected logical payload")
	require.NoError(t, os.WriteFile(payload, data, 0o700))
	source := filepath.Join(dir, "packed")
	_, err := pack.Pack(pack.Options{
		StubPath: stub, OutputPath: source, TargetArch: testArchAMD64, SkipELFValidation: true,
		Variants: map[string]string{"v1": payload, "v2": payload},
	})
	require.NoError(t, err)
	cacheDir := filepath.Join(dir, "missing-cache")
	execute := func(flags ...string) (string, error) {
		t.Helper()
		cmd := newPrewarmCmd()
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(append([]string{source, "--all", "--cache-dir", cacheDir}, flags...))
		err := cmd.Execute()
		return out.String(), err
	}
	out, err := execute("--plan", "--json")
	require.NoError(t, err)
	var report struct {
		Event string `json:"event"`
		pack.PrewarmPlan
	}
	require.NoError(t, json.Unmarshal([]byte(out), &report))
	assert.Equal(t, "prewarm_plan", report.Event)
	assert.Equal(t, uint64(len(data)), report.UniquePayloadBytes)
	assert.Equal(t, report.UniquePayloadBytes, report.NeedsMaterializationBytes)
	assert.Len(t, report.Entries, 2)
	assert.NoDirExists(t, cacheDir)
	out, err = execute("--plan")
	require.NoError(t, err)
	assert.Contains(t, out, "Unique selected payload bytes:")
	assert.Contains(t, out, "Read-only snapshot")
	for _, mode := range [][]string{{}, {"--plan"}, {"--verify"}} {
		_, err := execute(append(mode, "--max-payload-bytes=0")...)
		require.ErrorIs(t, err, pack.ErrPrewarmPayloadLimit)
		assert.NoDirExists(t, cacheDir)
	}
	_, err = execute("--max-payload-bytes=" + strconv.Itoa(len(data)))
	require.NoError(t, err)
	_, err = execute("--plan", "--verify")
	require.ErrorContains(t, err, "none of the others")
	_, err = execute("--level=v1")
	require.ErrorContains(t, err, "none of the others")
	_, err = execute("--plan", "--max-payload-bytes="+strconv.FormatUint(math.MaxUint64, 10))
	require.NoError(t, err)

	for _, blank := range []string{"", " ", "  ", "\t\n "} {
		t.Run("rejects_blank_cache_dir_"+strconv.QuoteToASCII(blank), func(t *testing.T) {
			t.Parallel()
			for _, extra := range [][]string{{}, {"--plan"}, {"--verify"}, {"--prune"}} {
				cmd := newPrewarmCmd()
				cmd.SilenceErrors, cmd.SilenceUsage = true, true
				cmd.SetOut(io.Discard)
				cmd.SetErr(io.Discard)
				cmd.SetArgs(append([]string{source, flagCacheDir, blank}, extra...))
				err := cmd.Execute()
				require.ErrorContains(t, err, "flag --cache-dir cannot be empty")
			}
		})
	}
}

type prewarmErrorWriter struct{}

func (prewarmErrorWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestPrintPrewarmPlan(t *testing.T) {
	t.Parallel()
	idx := &format.Index{AppName: "test", TargetOS: "linux", TargetArch: testArchAMD64}
	plan := &pack.PrewarmPlan{Entries: []pack.PrewarmPlanEntry{{
		Level: "v1", CacheStatus: cache.ObservationUnsafe, CacheError: "unsafe permissions", DecoderError: "unavailable",
	}}}
	for _, asJSON := range []bool{false, true} {
		var out bytes.Buffer
		require.ErrorContains(t, printPrewarmPlan(&out, idx, plan, asJSON), "unsafe, unavailable, or undecodable")
		assert.Contains(t, out.String(), "unsafe permissions")
		assert.Contains(t, out.String(), "unavailable")
	}
	require.ErrorIs(t, printPrewarmPlan(prewarmErrorWriter{}, idx, plan, true), io.ErrClosedPipe)
	require.ErrorIs(t, printPrewarmPlan(prewarmErrorWriter{}, idx, plan, false), io.ErrClosedPipe)

	var bufferedOut bytes.Buffer
	badIdx := &format.Index{AppName: "bad-\xff\xfe", TargetOS: testOSLinux, TargetArch: testArchAMD64}
	badPlan := &pack.PrewarmPlan{Entries: []pack.PrewarmPlanEntry{{
		Level: "v1", CacheStatus: cache.ObservationMissing, CachePath: "/tmp/cache-\xff\xfe", CanPrewarm: true,
	}}}
	err := printPrewarmPlan(&bufferedOut, badIdx, badPlan, true)
	require.ErrorContains(t, err, "encoding prewarm plan json")
	assert.Empty(t, bufferedOut.String(), "buffered plan JSON must emit nothing on encode error")
}

func TestCLIPrewarmDuplicateDigestAndVerify(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stub, payload := filepath.Join(dir, "stub"), filepath.Join(dir, "payload")
	require.NoError(t, os.WriteFile(stub, []byte("stub"), 0o700))
	require.NoError(t, os.WriteFile(payload, []byte("cli-shared-prewarm-payload"), 0o700))
	source := filepath.Join(dir, "packed")
	_, err := pack.Pack(pack.Options{
		StubPath: stub, OutputPath: source, TargetArch: testArchAMD64, SkipELFValidation: true,
		Variants: map[string]string{"v1": payload, "v3": payload},
	})
	require.NoError(t, err)

	cacheDir := filepath.Join(dir, "cache")
	run := func(flags ...string) (string, error) {
		cmd := newPrewarmCmd()
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(append([]string{source, flagAll, flagCacheDir, cacheDir}, flags...))
		err := cmd.Execute()
		return out.String(), err
	}

	// Verify against nonexistent cache directory fails fast before verification.
	_, err = run(flagVerify)
	require.ErrorContains(t, err, "resolving cache directory")

	// Cold prewarm materializes once and deduplicates second variant.
	out, err := run(flagJSON)
	require.NoError(t, err)
	var prewarmReport format.PrewarmTelemetry
	require.NoError(t, json.Unmarshal([]byte(out), &prewarmReport))
	require.Len(t, prewarmReport.Results, 2)
	assert.False(t, prewarmReport.Results[0].AlreadyCached)
	assert.True(t, prewarmReport.Results[1].AlreadyCached)

	// Verify against populated cache reports both valid in text and JSON.
	out, err = run(flagVerify)
	require.NoError(t, err)
	assert.Contains(t, out, "All specified cache entries are valid")

	out, err = run(flagVerify, flagJSON)
	require.NoError(t, err)
	var verReport format.PrewarmTelemetry
	require.NoError(t, json.Unmarshal([]byte(out), &verReport))
	require.Len(t, verReport.Results, 2)
	assert.True(t, verReport.Results[0].Valid && verReport.Results[1].Valid)
}

const flagPrune = "--prune"

func TestCLIPrewarmPrune(t *testing.T) {
	t.Parallel()

	t.Run("mutual_exclusions", func(t *testing.T) {
		t.Parallel()
		for _, flags := range [][]string{{"--plan", flagPrune}, {flagVerify, flagPrune}} {
			cmd := newPrewarmCmd()
			cmd.SilenceErrors, cmd.SilenceUsage = true, true
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.SetArgs(append([]string{"ignored-binary"}, flags...))
			require.ErrorContains(t, cmd.Execute(), "none of the others")
		}
	})

	t.Run("prunes_stale_entries_and_retains_all_binary_variants_json_and_text", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		p1 := []byte("prewarm-prune-v1")
		p3 := []byte("prewarm-prune-v3")
		source, idx := makeCacheTestFatBinary(t, dir, "app-prune.fat", format.FormatVersion2, map[string][]byte{
			"v1": p1,
			"v3": p3,
		})

		cacheDir := filepath.Join(dir, "cache")
		require.NoError(t, os.MkdirAll(cacheDir, 0o700))

		// Pre-populate v3 (sibling variant not targeted by --level v1) so we verify it is retained.
		v3Digest := idx.Variants[1].SHA256
		require.NoError(t, os.WriteFile(filepath.Join(cacheDir, v3Digest), p3, 0o700))

		staleSum := sha256.Sum256([]byte("superseded-version"))
		staleDigest := hex.EncodeToString(staleSum[:])
		require.NoError(t, os.WriteFile(filepath.Join(cacheDir, staleDigest), []byte("superseded-version"), 0o700))

		staleStaging := filepath.Join(cacheDir, ".exec-old.tmp")
		require.NoError(t, os.WriteFile(staleStaging, []byte("orphan"), 0o600))
		oldTime := time.Now().Add(-10 * time.Minute)
		require.NoError(t, os.Chtimes(staleStaging, oldTime, oldTime))

		freshStaging := filepath.Join(cacheDir, ".exec-fresh.tmp")
		require.NoError(t, os.WriteFile(freshStaging, []byte("active"), 0o600))

		unrelated := filepath.Join(cacheDir, "keep.txt")
		require.NoError(t, os.WriteFile(unrelated, []byte("keep"), 0o600))

		cmd := newPrewarmCmd()
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{source, flagLevel, "v1", flagCacheDir, cacheDir, flagPrune, flagJSON})
		require.NoError(t, cmd.Execute())

		var report format.PrewarmTelemetry
		require.NoError(t, json.Unmarshal(out.Bytes(), &report))
		assert.Equal(t, format.EventPrewarm, report.Event)
		require.Len(t, report.Results, 1)
		require.NotNil(t, report.Prune)
		assert.Equal(t, format.EventCacheGC, report.Prune.Event)
		assert.Equal(t, 2, report.Prune.KeptCount)
		assert.Equal(t, 2, report.Prune.RemovedCount)
		assert.Equal(t, int64(len("superseded-version")+len("orphan")), report.Prune.ReclaimedBytes)
		assert.NoFileExists(t, filepath.Join(cacheDir, staleDigest))
		assert.NoFileExists(t, staleStaging)
		assert.FileExists(t, filepath.Join(cacheDir, idx.Variants[0].SHA256))
		assert.FileExists(t, filepath.Join(cacheDir, v3Digest))
		assert.FileExists(t, freshStaging)
		assert.FileExists(t, unrelated)

		// Second run in text mode reports 0 pruned entries cleanly.
		cmdText := newPrewarmCmd()
		cmdText.SilenceErrors, cmdText.SilenceUsage = true, true
		var textOut bytes.Buffer
		cmdText.SetOut(&textOut)
		cmdText.SetErr(io.Discard)
		cmdText.SetArgs([]string{source, flagAll, flagCacheDir, cacheDir, flagPrune})
		require.NoError(t, cmdText.Execute())
		assert.Contains(t, textOut.String(), "Result: Cache prewarming complete.")
		assert.Contains(t, textOut.String(), "Pruned 0 stale cache entries (0 bytes reclaimed)")
	})

	t.Run("does_not_prune_when_prewarm_fails", func(t *testing.T) {
		t.Parallel()
		fixture := makePrewarmReportingFixture(t, nil)
		mutatePrewarmReportingByte(t, fixture.source, fixture.index.Variants[1].Offset)

		cacheDir := filepath.Join(t.TempDir(), "cache")
		require.NoError(t, os.MkdirAll(cacheDir, 0o700))
		staleSum := sha256.Sum256([]byte("must-survive-failed-prewarm"))
		staleDigest := hex.EncodeToString(staleSum[:])
		stalePath := filepath.Join(cacheDir, staleDigest)
		require.NoError(t, os.WriteFile(stalePath, []byte("must-survive-failed-prewarm"), 0o700))

		var out bytes.Buffer
		err := runPrewarmReportingCommand(t, &out, fixture.source, cacheDir, flagPrune, flagJSON)
		require.ErrorIs(t, err, format.ErrPayloadCorrupted)
		require.ErrorContains(t, err, "prewarming variant v2")
		assert.FileExists(t, stalePath, "existing cache entry must be preserved when prewarming fails")

		var report format.PrewarmTelemetry
		require.NoError(t, json.Unmarshal(out.Bytes(), &report))
		assert.Nil(t, report.Prune)
		require.Len(t, report.Results, 1)
	})

	t.Run("prune_failure_after_materialization_emits_prewarm_results", func(t *testing.T) {
		t.Parallel()
		if os.PathSeparator == '\\' || os.Geteuid() == 0 {
			t.Skip("requires non-root Unix chmod 0500 unlink denial")
		}
		dir := t.TempDir()
		payload := []byte("cached-before-ro-prune")
		source, idx := makeCacheTestFatBinary(t, dir, "ro-prune.fat", format.FormatVersion2, map[string][]byte{
			"v1": payload,
		})
		cacheDir := filepath.Join(dir, "cache")
		require.NoError(t, os.MkdirAll(cacheDir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(cacheDir, idx.Variants[0].SHA256), payload, 0o700))

		staleSum := sha256.Sum256([]byte("stale-unremovable"))
		stalePath := filepath.Join(cacheDir, hex.EncodeToString(staleSum[:]))
		require.NoError(t, os.WriteFile(stalePath, []byte("stale-unremovable"), 0o700))
		require.NoError(t, os.Chmod(cacheDir, 0o500))
		t.Cleanup(func() {
			_ = os.Chmod(cacheDir, 0o700)
		})

		cmd := newPrewarmCmd()
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{source, flagAll, flagCacheDir, cacheDir, flagPrune, flagJSON})
		err := cmd.Execute()
		require.ErrorContains(t, err, "pruning stale cache entries")

		var report format.PrewarmTelemetry
		require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(out.String())), &report))
		assert.Equal(t, format.EventPrewarm, report.Event)
		require.Len(t, report.Results, 1)
		assert.True(t, report.Results[0].Valid)
		assert.Nil(t, report.Prune)
	})

	t.Run("prewarm_binary_at_fd_with_index_guards", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		payload := []byte("at-fd-direct")
		source, idx := makeCacheTestFatBinary(t, dir, "atfd.fat", format.FormatVersion2, map[string][]byte{
			"v1": payload,
		})
		f, err := os.Open(source)
		require.NoError(t, err)
		defer func() { _ = f.Close() }()

		_, err = pack.PrewarmBinaryAtFDWithIndex(nil, idx, nil, -1, dir, pack.PrewarmOptions{})
		require.ErrorContains(t, err, "nil binary reader")

		_, err = pack.PrewarmBinaryAtFDWithIndex(f, idx, nil, -1, "   ", pack.PrewarmOptions{})
		require.ErrorIs(t, err, format.ErrCacheWrite)
	})

	t.Run("rejects_prune_before_materializing_when_gc_unsupported", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		payload := []byte("unsupported-gc-prewarm")
		source, idx := makeCacheTestFatBinary(t, dir, "unsupported-gc.fat", format.FormatVersion2, map[string][]byte{
			"v1": payload,
		})
		f, err := os.Open(source)
		require.NoError(t, err)
		defer func() { _ = f.Close() }()

		uncreatedCache := filepath.Join(dir, "uncreated-cache")
		var out bytes.Buffer
		opts := &prewarmCommandOptions{
			allVariants: true,
			cacheDir:    uncreatedCache,
			prune:       true,
			supportsGC:  func() bool { return false },
		}
		err = opts.runMaterialize(&out, source, f, idx, idx.VariantLevels(), pack.PrewarmOptions{})
		require.ErrorIs(t, err, cache.ErrUnsupportedPlatform)
		require.ErrorContains(t, err, "prune:")
		assert.NoDirExists(t, uncreatedCache, "cache directory must not be created when GC is unsupported")
		assert.Empty(t, out.String())
	})
}

func TestCLIPrewarmNonUTF8JSONNeverEmitsTruncatedOutput(t *testing.T) {
	t.Parallel()

	t.Run("direct_helper_non_utf8_prune_falls_back_to_valid_prewarm_json", func(t *testing.T) {
		t.Parallel()
		idx := &format.Index{AppName: "utf8-test", TargetOS: testOSLinux, TargetArch: testArchAMD64}
		results := []format.PrewarmResult{{
			Level: "v1", SHA256: strings.Repeat("a", 64), UncompressedSize: 10,
			CachedPath: "/tmp/cache/" + strings.Repeat("a", 64), Valid: true, Status: format.PrewarmStatusExtracted,
		}}
		prune := &format.CacheGCReport{
			Event:    format.EventCacheGC,
			CacheDir: "/tmp/cache",
			Exists:   true,
			Removed: []format.CacheGCEntry{{
				Name: ".exec-\xff\xfe.tmp", Kind: format.CacheEntryKindStaging, SizeBytes: 3, Reason: format.CacheGCReasonStaleStaging,
			}},
		}

		var out bytes.Buffer
		err := printPrewarmJSONWithPrune(&out, idx, results, "/tmp/cache", prune)
		require.ErrorContains(t, err, "encoding json")

		var decoded format.PrewarmTelemetry
		require.NoError(t, json.Unmarshal(out.Bytes(), &decoded), "fallback output must be valid JSON")
		assert.Equal(t, format.EventPrewarm, decoded.Event)
		assert.Nil(t, decoded.Prune)
		assert.Equal(t, results, decoded.Results)

		var badDirOut bytes.Buffer
		err = printPrewarmJSONWithPrune(&badDirOut, idx, results, "/tmp/cache-\xff\xfe", prune)
		require.ErrorContains(t, err, "encoding json")
		assert.Empty(t, badDirOut.String())

		var badDirNoPruneOut bytes.Buffer
		err = printPrewarmJSONWithPrune(&badDirNoPruneOut, idx, results, "/tmp/cache-\xff\xfe", nil)
		require.ErrorContains(t, err, "encoding json")
		assert.Empty(t, badDirNoPruneOut.String())

		// Fallback newline write failure preserves error and still writes JSON body first.
		nlWriter := &prewarmNewlineErrorWriter{}
		err = printPrewarmJSONWithPrune(nlWriter, idx, results, "/tmp/cache", prune)
		require.ErrorIs(t, err, io.ErrClosedPipe)
		var nlDecoded format.PrewarmTelemetry
		require.NoError(t, json.Unmarshal(nlWriter.Bytes(), &nlDecoded))
		assert.Nil(t, nlDecoded.Prune)
	})

	t.Run("cli_prewarm_prune_non_utf8_staging_and_cache_dir", func(t *testing.T) {
		t.Parallel()
		if os.PathSeparator == '\\' {
			t.Skip("requires POSIX byte-arbitrary filenames")
		}
		dir := t.TempDir()
		payload := []byte("utf8-cli-prewarm")
		source, idx := makeCacheTestFatBinary(t, dir, "utf8.fat", format.FormatVersion2, map[string][]byte{
			"v1": payload,
		})

		cacheDir := filepath.Join(dir, "cache")
		require.NoError(t, os.MkdirAll(cacheDir, 0o700))
		badStaging := filepath.Join(cacheDir, ".exec-\xff\xfe.tmp")
		require.NoError(t, os.WriteFile(badStaging, []byte("bad"), 0o600))
		oldTime := time.Now().Add(-10 * time.Minute)
		require.NoError(t, os.Chtimes(badStaging, oldTime, oldTime))

		cmd := newPrewarmCmd()
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{source, flagAll, flagCacheDir, cacheDir, flagPrune, flagJSON})
		err := cmd.Execute()
		require.ErrorContains(t, err, "encoding json")
		assert.NoFileExists(t, badStaging)
		assert.FileExists(t, filepath.Join(cacheDir, idx.Variants[0].SHA256))

		var decoded format.PrewarmTelemetry
		require.NoError(t, json.Unmarshal(out.Bytes(), &decoded))
		assert.Equal(t, format.EventPrewarm, decoded.Event)
		require.Len(t, decoded.Results, 1)
		assert.Nil(t, decoded.Prune)

		badDir := filepath.Join(dir, "cache-\xff\xfe")
		require.NoError(t, os.MkdirAll(badDir, 0o700))
		cmdBadDir := newPrewarmCmd()
		cmdBadDir.SilenceErrors, cmdBadDir.SilenceUsage = true, true
		var badOut bytes.Buffer
		cmdBadDir.SetOut(&badOut)
		cmdBadDir.SetErr(io.Discard)
		cmdBadDir.SetArgs([]string{source, flagAll, flagCacheDir, badDir, flagPrune, flagJSON})
		err = cmdBadDir.Execute()
		require.ErrorContains(t, err, "encoding json")
		assert.Empty(t, badOut.String())
	})

	t.Run("cli_prewarm_additional_error_paths", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		source, idx := makeCacheTestFatBinary(t, dir, "extra.fat", format.FormatVersion2, map[string][]byte{
			"v1": []byte("extra-prewarm-payload"),
		})

		// Valid rank missing from manifest.
		opts := &prewarmCommandOptions{targetLevel: "v3"}
		_, err := opts.selectLevels(idx)
		require.ErrorContains(t, err, "not found in binary manifest")

		// --prune failing to resolve cache directory.
		cmd := newPrewarmCmd()
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{source, flagAll, flagCacheDir, "/dev/null/invalid-cache", flagPrune})
		err = cmd.Execute()
		require.ErrorContains(t, err, "resolving cache directory")

		// printPrewarmJSONWithPrune fallback body write error.
		prune := &format.CacheGCReport{
			Event:    format.EventCacheGC,
			CacheDir: "/tmp/cache-\xff\xfe",
			Removed:  []format.CacheGCEntry{},
			DryRun:   false,
			Exists:   true,
		}
		err = printPrewarmJSONWithPrune(prewarmErrorWriter{}, idx, nil, "/tmp/cache", prune)
		require.ErrorIs(t, err, io.ErrClosedPipe)
		require.ErrorContains(t, err, "writing fallback prewarm json")
	})
}
