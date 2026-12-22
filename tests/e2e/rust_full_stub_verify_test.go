package e2e_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nodewright/microfat"
	"github.com/nodewright/microfat/internal/format"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const (
	rustVerifyScopeSelected        = "selected"
	rustVerifyScopeAll             = "all"
	rustVerifyFormatV2             = "v2"
	rustVerifyFormatV3             = "v3"
	rustVerifyDictMismatchErr      = "shared dictionary SHA-256 checksum mismatch"
	rustVerifyTightCgroupBytes     = 70 * 1024 * 1024
	rustVerifyLargePayloadPadBytes = 72 * 1024 * 1024
	rustVerifySHA256HexLen         = 64
	rustVerifySentinelExitCode     = 42
	rustVerifyCorruptFlipByte      = 0xFF
)

type verifyVariantJSON struct {
	Level            string `json:"level"`
	CompressedSize   uint64 `json:"compressed_size"`
	UncompressedSize uint64 `json:"uncompressed_size"`
	SHA256           string `json:"sha256"`
	Compression      string `json:"compression"`
	Valid            bool   `json:"valid"`
	Error            string `json:"error,omitempty"`
}

type verifyReportJSON struct {
	AppName                string              `json:"app_name"`
	Valid                  bool                `json:"valid"`
	ContainerFormat        string              `json:"container_format"`
	StubEngine             string              `json:"stub_engine"`
	Scope                  string              `json:"scope"`
	TotalBlockCount        uint64              `json:"total_block_count,omitempty"`
	UniqueBlockCount       uint64              `json:"unique_block_count,omitempty"`
	DeduplicatedBlockCount uint64              `json:"deduplicated_block_count,omitempty"`
	ElfFilterVersion       string              `json:"elffilter_version,omitempty"`
	Error                  string              `json:"error,omitempty"`
	Variants               []verifyVariantJSON `json:"variants"`
}

func unmarshalVerifyJSON(t *testing.T, stdout string) verifyReportJSON {
	t.Helper()
	var rep verifyReportJSON
	require.NoError(t, json.Unmarshal([]byte(stdout), &rep), "decoding verify JSON:\n%s", stdout)
	return rep
}

func packV2MixedDictFixture(t *testing.T, fullStub, dir string) string {
	t.Helper()
	levels := creationEpochLevels()
	algos := []string{creationEpochNone, creationEpochLZ4, mountCodecZstd, mountCodecZstd}
	if len(levels) < len(algos) {
		algos = []string{creationEpochNone, creationEpochLZ4, mountCodecZstd}
	}

	fatPath := filepath.Join(dir, "verify-v2-mixed-dict.fat")
	args := []string{
		inputPackCommand,
		mountArchFlag, currentHostArch,
		inputStubFlag, fullStub,
		creationEpochNameFlag, "verify-v2-mixed",
		telemetryFormatFlag, "2",
		"--dict",
		"-o", fatPath,
	}
	for i, lvl := range levels {
		args = append(args, "-v", lvl+"="+goldenVariantBins[lvl])
		args = append(args, "--variant-compression", lvl+"="+algos[i%len(algos)])
	}
	creationEpochCommand(t, nil, args...)
	verifyFatIntegrity(t, fatPath)
	return fatPath
}

func buildV3WithUnreferencedBlock(t *testing.T, srcV3Path, dstPath string, corruptOrphan bool) int {
	t.Helper()
	origBytes, err := os.ReadFile(srcV3Path)
	require.NoError(t, err)
	v3Idx := readV3TrailerAndIndex(t, srcV3Path)

	v3Copy := *v3Idx
	v3Copy.Blocks = append([]format.V3BlockMeta(nil), v3Idx.Blocks...)
	orphanRaw := []byte("orphaned-unreferenced-verify-block-0123456789abcdef")
	orphanSum := sha256.Sum256(orphanRaw)
	storedBytes := orphanRaw
	if corruptOrphan {
		storedBytes = bytes.Repeat([]byte{rustVerifyCorruptFlipByte}, len(orphanRaw))
	}

	indexOff := binary.LittleEndian.Uint64(origBytes[len(origBytes)-format.TrailerSize : len(origBytes)-format.TrailerSize+format.OffsetLen])
	prefix := append([]byte(nil), origBytes[:indexOff]...)
	orphanOff := uint64(len(prefix))
	prefix = append(prefix, storedBytes...)
	orphanIdx := len(v3Copy.Blocks)
	v3Copy.Blocks = append(v3Copy.Blocks, format.V3BlockMeta{
		Offset:         orphanOff,
		CompressedSize: uint32(len(storedBytes)),
		RawSize:        uint32(len(orphanRaw)),
		Codec:          format.V3CodecNone,
		SHA256:         orphanSum,
	})

	var outBuf bytes.Buffer
	outBuf.Write(prefix)
	_, err = format.WriteV3IndexAndTrailer(&outBuf, &v3Copy, int64(len(prefix)))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(dstPath, outBuf.Bytes(), rustFullFileModeExec))
	return orphanIdx
}

func assertVerifyReportValid(t *testing.T, rep verifyReportJSON, wantFormat, wantScope string, wantCount int) {
	t.Helper()
	require.True(t, rep.Valid, "expected valid=true, error=%q", rep.Error)
	require.Empty(t, rep.Error)
	require.Equal(t, wantFormat, rep.ContainerFormat)
	require.Equal(t, format.StubEngineRustFull, rep.StubEngine)
	require.Equal(t, wantScope, rep.Scope)
	require.Len(t, rep.Variants, wantCount)
	for _, v := range rep.Variants {
		require.True(t, v.Valid, "variant %s expected valid=true, error=%q", v.Level, v.Error)
		require.Empty(t, v.Error)
		require.Len(t, v.SHA256, rustVerifySHA256HexLen)
		require.Positive(t, v.UncompressedSize)
		require.Positive(t, v.CompressedSize)
	}
}

func TestRustStubFullVerify(t *testing.T) {
	t.Parallel()
	fullStub := requireRustFullStubPath(t)
	fixtureDir := t.TempDir()
	fatV2 := packV2MixedDictFixture(t, fullStub, fixtureDir)
	fatV3 := packRustStubGoldenV3(t, fullStub, fixtureDir, "verify-v3-dict-filter.fat", true, mountCodecZstd)

	t.Run("HelpMentionsVerify", func(t *testing.T) {
		t.Parallel()
		out, errOut, code, err := executeFatBinary(t, fatV3, stubInfoProcessEnvironment(t.TempDir()), rustFullFlagHelp)
		require.NoError(t, err, errOut)
		require.Equal(t, defaultExitCode, code)
		require.Contains(t, out, rustFullFlagVerify)
	})

	t.Run("FormatV2MixedDictAndFormatV3FilterDedupDict", func(t *testing.T) {
		t.Parallel()
		_, v2HeaderIdx := readTrailerAndIndex(t, fatV2)
		v3Idx := readV3TrailerAndIndex(t, fatV3)

		cases := []struct {
			name        string
			fatPath     string
			wantFormat  string
			wantAllCnt  int
			wantFilter  bool
			wantMixCode bool
		}{
			{
				name:        "ContainerV2",
				fatPath:     fatV2,
				wantFormat:  rustVerifyFormatV2,
				wantAllCnt:  len(v2HeaderIdx.Variants),
				wantMixCode: true,
			},
			{
				name:       "ContainerV3",
				fatPath:    fatV3,
				wantFormat: rustVerifyFormatV3,
				wantAllCnt: len(v3Idx.Variants),
				wantFilter: true,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				env := stubInfoProcessEnvironment(t.TempDir())

				// 1. Default human-readable (--microfat:verify)
				txtOut, txtErr, txtCode, err := executeFatBinary(t, tc.fatPath, env, rustFullFlagVerify)
				require.NoError(t, err, txtErr)
				require.Equal(t, defaultExitCode, txtCode)
				require.Contains(t, txtOut, "scope="+rustVerifyScopeSelected)
				require.Contains(t, txtOut, "[PASS] Variant "+currentHostLevel)
				require.Contains(t, txtOut, "Result: Verified 1 variant(s) successfully with matching SHA-256 checksums.")
				require.NotContains(t, txtOut, rustStubPayloadTag)
				require.NotContains(t, txtOut, "manifest payload")

				// 2. Selected JSON (--microfat:verify --json and --microfat:verify=json)
				for _, jsonArgs := range [][]string{
					{rustFullFlagVerify, cacheExecutableJSON},
					{rustFullFlagVerify + "=json"},
				} {
					jOut, jErr, jCode, execErr := executeFatBinary(t, tc.fatPath, env, jsonArgs...)
					require.NoError(t, execErr, jErr)
					require.Equal(t, defaultExitCode, jCode)
					rep := unmarshalVerifyJSON(t, jOut)
					assertVerifyReportValid(t, rep, tc.wantFormat, rustVerifyScopeSelected, rustFullSingleVariantLen)
					require.Equal(t, currentHostLevel, rep.Variants[0].Level)
					if tc.wantFilter {
						require.Positive(t, rep.TotalBlockCount)
						require.Positive(t, rep.UniqueBlockCount)
						require.Greater(t, rep.TotalBlockCount, rep.UniqueBlockCount)
						require.Positive(t, rep.DeduplicatedBlockCount)
						require.NotEmpty(t, rep.ElfFilterVersion)
					} else {
						require.Zero(t, rep.TotalBlockCount)
						require.Empty(t, rep.ElfFilterVersion)
					}
				}

				// 3. All variants human-readable (--microfat:verify=all and --microfat:verify --all)
				for _, allArgs := range [][]string{
					{rustFullFlagVerify + "=all"},
					{rustFullFlagVerify, "--all"},
				} {
					allOut, allErr, allCode, execErr := executeFatBinary(t, tc.fatPath, env, allArgs...)
					require.NoError(t, execErr, allErr)
					require.Equal(t, defaultExitCode, allCode)
					require.Contains(t, allOut, "scope="+rustVerifyScopeAll)
					require.Contains(t, allOut, "Result: Verified "+strconv.Itoa(tc.wantAllCnt)+" variant(s) successfully")
				}

				// 4. All variants JSON (--microfat:verify --all --json, =all,json, =json,all)
				for _, allJSONArgs := range [][]string{
					{rustFullFlagVerify, "--all", cacheExecutableJSON},
					{rustFullFlagVerify + "=all,json"},
					{rustFullFlagVerify + "=json,all"},
				} {
					ajOut, ajErr, ajCode, execErr := executeFatBinary(t, tc.fatPath, env, allJSONArgs...)
					require.NoError(t, execErr, ajErr)
					require.Equal(t, defaultExitCode, ajCode)
					rep := unmarshalVerifyJSON(t, ajOut)
					assertVerifyReportValid(t, rep, tc.wantFormat, rustVerifyScopeAll, tc.wantAllCnt)
					if tc.wantMixCode {
						seen := make(map[string]bool, len(rep.Variants))
						for _, v := range rep.Variants {
							seen[v.Compression] = true
						}
						require.True(t, seen[creationEpochNone], "expected none codec in %+v", rep.Variants)
						require.True(t, seen[creationEpochLZ4], "expected lz4 codec in %+v", rep.Variants)
						require.True(t, seen[mountCodecZstd], "expected zstd codec in %+v", rep.Variants)
					}
				}
			})
		}
	})

	t.Run("ReadOnlyAndNonExecutingInvariants", func(t *testing.T) {
		t.Parallel()
		workDir := t.TempDir()
		// Pack a sentinel binary whose execution creates a marker file and fails with exit code 42.
		sentinelDir := filepath.Join(workDir, "sentinel-pkg")
		markerPath := filepath.Join(workDir, "executed.marker")
		require.NoError(t, os.MkdirAll(sentinelDir, defaultFilePerm))
		require.NoError(t, os.WriteFile(filepath.Join(sentinelDir, "go.mod"),
			[]byte("module sentinelfixture\ngo "+microfat.GoVersion()+"\n"), privateFilePerm))
		sentinelSrc := "package main\nimport (\"os\")\nfunc main() {\n" +
			"\t_ = os.WriteFile(" + strconv.Quote(markerPath) + ", []byte(\"ran\"), 0o600)\n" +
			"\tos.Exit(" + strconv.Itoa(rustVerifySentinelExitCode) + ")\n" +
			"}\n"
		require.NoError(t, os.WriteFile(filepath.Join(sentinelDir, "main.go"), []byte(sentinelSrc), privateFilePerm))
		sentinelBin := filepath.Join(workDir, "sentinel-bin")
		buildCmd := exec.Command("go", "build", "-buildvcs=false", "-ldflags=-s -w", "-o", sentinelBin, ".")
		buildCmd.Dir = sentinelDir
		buildCmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", envStatic, envBaselineAMD64, "GOARM64="+manifestARM64Base)
		buildOut, buildErr := buildCmd.CombinedOutput()
		require.NoError(t, buildErr, "building sentinel binary failed: %s", string(buildOut))

		fatCopy := packRustStubVariantsWithVersion(t, fullStub, currentHostArch, workDir, "readonly-verify.fat",
			false, mountCodecZstd, "3", map[string]string{rustStubBaseLevel(): sentinelBin})

		// Record binary inode, mtime, and SHA-256 before verify.
		var stBefore unix.Stat_t
		require.NoError(t, unix.Stat(fatCopy, &stBefore))
		rawBefore, err := os.ReadFile(fatCopy)
		require.NoError(t, err)
		hashBefore := sha256.Sum256(rawBefore)

		// Absent cache directory must stay non-existent.
		absentCache := filepath.Join(workDir, "absent-cache")
		absentEnv := stubInfoProcessEnvironment(workDir, "MICROFAT_CACHE_DIR="+absentCache)
		_, absErr, absCode, err := executeFatBinary(t, fatCopy, absentEnv, rustFullFlagVerify+"=all,json")
		require.NoError(t, err, absErr)
		require.Equal(t, defaultExitCode, absCode)
		_, statErr := os.Stat(absentCache)
		require.True(t, os.IsNotExist(statErr), "verify must not create absent MICROFAT_CACHE_DIR")

		// Populated cache directory must remain completely untouched.
		popCache := filepath.Join(workDir, "populated-cache")
		require.NoError(t, os.MkdirAll(popCache, format.PrivateCacheDirMode))
		sentinelFile := filepath.Join(popCache, "existing-entry")
		sentinelContent := []byte("untouched-cache-entry")
		require.NoError(t, os.WriteFile(sentinelFile, sentinelContent, rustFullFileModeExec))
		oldTime := time.Unix(rustFullPinnedEpoch, 0)
		require.NoError(t, os.Chtimes(sentinelFile, oldTime, oldTime))
		popEnv := stubInfoProcessEnvironment(workDir, "MICROFAT_CACHE_DIR="+popCache)

		_, popErr, popCode, err := executeFatBinary(t, fatCopy, popEnv, rustFullFlagVerify)
		require.NoError(t, err, popErr)
		require.Equal(t, defaultExitCode, popCode)

		entries, err := os.ReadDir(popCache)
		require.NoError(t, err)
		require.Len(t, entries, rustFullSingleVariantLen)
		gotContent, err := os.ReadFile(sentinelFile)
		require.NoError(t, err)
		require.Equal(t, sentinelContent, gotContent)
		fiCache, err := os.Stat(sentinelFile)
		require.NoError(t, err)
		require.Equal(t, oldTime.Unix(), fiCache.ModTime().Unix())

		// Fat binary itself and marker file must remain untouched.
		var stAfter unix.Stat_t
		require.NoError(t, unix.Stat(fatCopy, &stAfter))
		require.Equal(t, stBefore.Ino, stAfter.Ino)
		require.Equal(t, stBefore.Mtim, stAfter.Mtim)
		rawAfter, err := os.ReadFile(fatCopy)
		require.NoError(t, err)
		require.Equal(t, hashBefore, sha256.Sum256(rawAfter))
		_, markerErr := os.Stat(markerPath)
		require.True(t, os.IsNotExist(markerErr), "verify must never execute embedded payload")
	})

	t.Run("CorruptionDetection", func(t *testing.T) {
		t.Parallel()

		t.Run("FormatV2PayloadBitFlip", func(t *testing.T) {
			t.Parallel()
			corrupt := filepath.Join(t.TempDir(), "v2-corrupt-payload.fat")
			_ = copyFile(t, fatV2, corrupt)
			_, idx := readTrailerAndIndex(t, corrupt)
			entry, found := idx.FindVariant(currentHostLevel)
			require.True(t, found)
			flipFixtureByte(t, corrupt, entry.Offset+tamperedPayloadOffsetPadding)

			out, errOut, code, execErr := executeFatBinary(t, corrupt, stubInfoProcessEnvironment(t.TempDir()),
				rustFullFlagVerify+"=all,json")
			require.Error(t, execErr)
			require.NotEqual(t, defaultExitCode, code)
			require.Contains(t, errOut, "payload verification failed")
			rep := unmarshalVerifyJSON(t, out)
			require.False(t, rep.Valid)
			var failedCount int
			for _, v := range rep.Variants {
				if v.Level == currentHostLevel {
					require.False(t, v.Valid)
					require.NotEmpty(t, v.Error)
					failedCount++
				} else {
					require.True(t, v.Valid, "uncorrupted variant %s should still pass under --all", v.Level)
				}
			}
			require.Equal(t, rustFullSingleVariantLen, failedCount)
		})

		t.Run("FormatV3BlockBitFlip", func(t *testing.T) {
			t.Parallel()
			corrupt := filepath.Join(t.TempDir(), "v3-corrupt-block.fat")
			_ = copyFile(t, fatV3, corrupt)
			v3Idx := readV3TrailerAndIndex(t, corrupt)
			variant, found := v3Idx.FindVariant(currentHostLevel)
			require.True(t, found)
			require.NotEmpty(t, variant.Extents)
			blk := v3Idx.Blocks[variant.Extents[0].BlockIdx]
			flipFixtureByte(t, corrupt, int64(blk.Offset)+format.OffsetLen) // #nosec G115 -- valid file offset

			out, errOut, code, execErr := executeFatBinary(t, corrupt, stubInfoProcessEnvironment(t.TempDir()),
				rustFullFlagVerify, cacheExecutableJSON)
			require.Error(t, execErr)
			require.NotEqual(t, defaultExitCode, code)
			require.Contains(t, errOut, "payload verification failed")
			rep := unmarshalVerifyJSON(t, out)
			require.False(t, rep.Valid)
			require.Len(t, rep.Variants, rustFullSingleVariantLen)
			require.False(t, rep.Variants[0].Valid)
			require.NotEmpty(t, rep.Variants[0].Error)
		})

		t.Run("FormatV3UnreferencedBlock", func(t *testing.T) {
			t.Parallel()
			corruptUnref := filepath.Join(t.TempDir(), "v3-corrupt-unref.fat")
			orphanIdx := buildV3WithUnreferencedBlock(t, fatV3, corruptUnref, true)
			env := stubInfoProcessEnvironment(t.TempDir())

			// Default selected mode ignores unreferenced pool blocks.
			selOut, selErr, selCode, err := executeFatBinary(t, corruptUnref, env, rustFullFlagVerify, cacheExecutableJSON)
			require.NoError(t, err, selErr)
			require.Equal(t, defaultExitCode, selCode)
			selRep := unmarshalVerifyJSON(t, selOut)
			assertVerifyReportValid(t, selRep, rustVerifyFormatV3, rustVerifyScopeSelected, rustFullSingleVariantLen)

			// --all detects corrupted unreferenced block in both text and JSON modes.
			txtOut, txtErr, txtCode, txtExecErr := executeFatBinary(t, corruptUnref, env, rustFullFlagVerify+"=all")
			require.Error(t, txtExecErr)
			require.NotEqual(t, defaultExitCode, txtCode)
			require.Contains(t, txtOut, "[FAIL] Unreferenced Block "+strconv.Itoa(orphanIdx)+":")
			require.Contains(t, txtErr, "verifying unreferenced Format v3 block "+strconv.Itoa(orphanIdx))

			allOut, allErr, allCode, allExecErr := executeFatBinary(t, corruptUnref, env, rustFullFlagVerify, "--all", cacheExecutableJSON)
			require.Error(t, allExecErr)
			require.NotEqual(t, defaultExitCode, allCode)
			require.Contains(t, allErr, "payload verification failed")
			allRep := unmarshalVerifyJSON(t, allOut)
			require.False(t, allRep.Valid)
			require.Contains(t, allRep.Error, "verifying unreferenced Format v3 block "+strconv.Itoa(orphanIdx))
			for _, v := range allRep.Variants {
				require.True(t, v.Valid, "referenced variant %s should remain valid", v.Level)
			}
		})

		t.Run("FormatV3DictionaryBitFlip", func(t *testing.T) {
			t.Parallel()
			corrupt := filepath.Join(t.TempDir(), "v3-corrupt-dict.fat")
			_ = copyFile(t, fatV3, corrupt)
			v3Idx := readV3TrailerAndIndex(t, corrupt)
			require.True(t, v3Idx.HasDict)
			require.Positive(t, v3Idx.DictSize)
			flipFixtureByte(t, corrupt, int64(v3Idx.DictOffset)+tamperedDictOffsetPadding) // #nosec G115 -- valid file offset

			out, errOut, code, execErr := executeFatBinary(t, corrupt, stubInfoProcessEnvironment(t.TempDir()),
				rustFullFlagVerify+"=all,json")
			require.Error(t, execErr)
			require.NotEqual(t, defaultExitCode, code)
			require.Contains(t, errOut, rustVerifyDictMismatchErr)
			rep := unmarshalVerifyJSON(t, out)
			require.False(t, rep.Valid)
			require.Equal(t, rustVerifyDictMismatchErr, rep.Error)
			require.Len(t, rep.Variants, len(v3Idx.Variants))
			for _, v := range rep.Variants {
				require.False(t, v.Valid)
				require.Equal(t, rustVerifyDictMismatchErr, v.Error)
			}
		})

		t.Run("FormatV2IndexAndTrailerBitFlips", func(t *testing.T) {
			t.Parallel()
			corruptIndex := filepath.Join(t.TempDir(), "v2-corrupt-index.fat")
			_ = copyFile(t, fatV2, corruptIndex)
			trailer, _ := readTrailerAndIndex(t, corruptIndex)
			flipFixtureByte(t, corruptIndex, trailer.IndexOffset+tamperedIndexOffsetPadding)

			idxOut, idxErr, idxCode, idxExecErr := executeFatBinary(t, corruptIndex,
				stubInfoProcessEnvironment(t.TempDir()), rustFullFlagVerify+"=all,json")
			require.Error(t, idxExecErr)
			require.NotEqual(t, defaultExitCode, idxCode)
			require.Empty(t, strings.TrimSpace(idxOut), "corrupt index must abort before emitting JSON")
			require.Contains(t, idxErr, "index SHA-256 checksum mismatch")

			corruptTrailer := filepath.Join(t.TempDir(), "v2-corrupt-trailer.fat")
			fileSize := copyFile(t, fatV2, corruptTrailer)
			mutateFileBytes(t, corruptTrailer, fileSize-trailerMagicSizeBytes, []byte(bogusMagicString))

			trOut, trErr, trCode, trExecErr := executeFatBinary(t, corruptTrailer,
				stubInfoProcessEnvironment(t.TempDir()), rustFullFlagVerify)
			require.Error(t, trExecErr)
			require.NotEqual(t, defaultExitCode, trCode)
			require.Empty(t, strings.TrimSpace(trOut))
			require.Contains(t, trErr, "missing magic trailer")
		})
	})

	t.Run("LogJSONKeepsStdoutHumanReadable", func(t *testing.T) {
		t.Parallel()
		okEnv := stubInfoProcessEnvironment(t.TempDir(), rustFullEnvLogJSON)
		okOut, okErr, okCode, err := executeFatBinary(t, fatV3, okEnv, rustFullFlagVerify)
		require.NoError(t, err, okErr)
		require.Equal(t, defaultExitCode, okCode)
		require.Contains(t, okOut, "Verifying '")
		require.Contains(t, okOut, "[PASS] Variant "+currentHostLevel)
		require.False(t, strings.HasPrefix(strings.TrimSpace(okOut), "{"))

		// On verification failure, stdout remains human-readable while stderr emits dispatch_error JSON.
		corrupt := filepath.Join(t.TempDir(), "v3-log-json-corrupt.fat")
		_ = copyFile(t, fatV3, corrupt)
		v3Idx := readV3TrailerAndIndex(t, corrupt)
		variant, found := v3Idx.FindVariant(currentHostLevel)
		require.True(t, found)
		blk := v3Idx.Blocks[variant.Extents[0].BlockIdx]
		flipFixtureByte(t, corrupt, int64(blk.Offset)+format.OffsetLen) // #nosec G115 -- valid file offset

		failOut, failErr, failCode, execErr := executeFatBinary(t, corrupt, okEnv, rustFullFlagVerify)
		require.Error(t, execErr)
		require.NotEqual(t, defaultExitCode, failCode)
		require.Contains(t, failOut, "Verifying '")
		require.Contains(t, failOut, "[FAIL] Variant "+currentHostLevel)
		require.False(t, strings.HasPrefix(strings.TrimSpace(failOut), "{"))
		require.Contains(t, failErr, `"event":"dispatch_error"`)
	})

	t.Run("MinimalStubIsolationAndSizeBudget", func(t *testing.T) {
		t.Parallel()
		minimalStub := requireRustStubPath(t)
		minStat, err := os.Stat(minimalStub)
		require.NoError(t, err)
		require.Less(t, minStat.Size(), int64(rustStubMinimalMaxBytes),
			"microfat-stub-minimal (%d bytes) must remain under %d bytes", minStat.Size(), rustStubMinimalMaxBytes)

		minFat := packRustStubGoldenV3(t, minimalStub, t.TempDir(), "minimal-verify-refusal.fat", false, mountCodecZstd)
		for _, args := range [][]string{
			{rustFullFlagVerify},
			{rustFullFlagVerify + "=all,json"},
		} {
			for _, extraEnv := range [][]string{nil, {rustStubForceLevelEnvPrefix + "v99"}} {
				env := stubInfoProcessEnvironment(t.TempDir(), extraEnv...)
				stdout, stderr, code, execErr := executeFatBinary(t, minFat, env, args...)
				require.Error(t, execErr)
				require.NotEqual(t, defaultExitCode, code)
				require.NotContains(t, stdout, rustStubPayloadTag)
				require.Contains(t, stderr, rustStubMinimalRefusalMsg)
			}
		}
	})

	t.Run("TightCgroupStreamingVerification", func(t *testing.T) {
		t.Parallel()
		if _, err := exec.LookPath("unshare"); err != nil {
			t.Skip("unshare unavailable; skipping tight-cgroup streaming test")
		}
		probe := exec.Command("unshare", "--user", "--map-root-user", "--mount",
			"sh", "-c", "mount -t tmpfs tmpfs /sys/fs/cgroup")
		if probeOut, probeErr := probe.CombinedOutput(); probeErr != nil {
			t.Skipf("userns cgroup mount unavailable: %v: %s", probeErr, string(probeOut))
		}

		workDir := t.TempDir()
		baseBin := goldenVariantBins[currentHostLevel]
		require.NotEmpty(t, baseBin)
		rawELF, err := os.ReadFile(baseBin)
		require.NoError(t, err)
		largeELF := filepath.Join(workDir, "large-static-elf")
		largeBuf := make([]byte, len(rawELF)+rustVerifyLargePayloadPadBytes)
		copy(largeBuf, rawELF)
		require.NoError(t, os.WriteFile(largeELF, largeBuf, rustFullFileModeExec))

		fatLargeV2None := packRustStubVariantsWithVersion(t, fullStub, currentHostArch, workDir,
			"large-v2-none.fat", false, creationEpochNone, "2", map[string]string{currentHostLevel: largeELF})
		fatLargeV3Zstd := packRustStubVariantsWithVersion(t, fullStub, currentHostArch, workDir,
			"large-v3-zstd.fat", false, mountCodecZstd, "3", map[string]string{currentHostLevel: largeELF})

		script := `set -eu
mount -t tmpfs tmpfs /sys/fs/cgroup
rel="$(sed -n 's/^0:://p' /proc/self/cgroup | head -n 1)"
mkdir -p "/sys/fs/cgroup${rel}"
printf '%s\n' "$1" > /sys/fs/cgroup/memory.max
if MICROFAT_EXEC_MODE=memfd "$2" >/dev/null 2>&1; then
  echo "expected memfd exec to fail under tight cgroup" >&2
  exit 91
fi
"$2" --microfat:verify --json
"$3" --microfat:verify --json
`
		cmd := exec.Command("unshare", "--user", "--map-root-user", "--mount", "sh", "-c", script,
			"tight-cgroup-verify",
			strconv.FormatInt(rustVerifyTightCgroupBytes, 10),
			fatLargeV2None,
			fatLargeV3Zstd,
		)
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout, cmd.Stderr = &outBuf, &errBuf
		require.NoError(t, cmd.Run(), "tight cgroup verification failed: stderr=%s stdout=%s", errBuf.String(), outBuf.String())

		lines := strings.Split(strings.TrimSpace(outBuf.String()), "\n}\n")
		require.Len(t, lines, rustFullDuplicateVariantLen, "expected 2 JSON reports, got:\n%s", outBuf.String())
		repV2 := unmarshalVerifyJSON(t, lines[0]+"\n}\n")
		assertVerifyReportValid(t, repV2, rustVerifyFormatV2, rustVerifyScopeSelected, rustFullSingleVariantLen)
		repV3 := unmarshalVerifyJSON(t, lines[1])
		assertVerifyReportValid(t, repV3, rustVerifyFormatV3, rustVerifyScopeSelected, rustFullSingleVariantLen)
	})
}
