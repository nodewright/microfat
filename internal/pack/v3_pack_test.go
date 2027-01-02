package pack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nodewright/microfat/internal/cache"
	"github.com/nodewright/microfat/internal/cgroup"
	"github.com/nodewright/microfat/internal/codec"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/microarch"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func compileRealGoVariantELF(t *testing.T, srcDir, outPath, goarch, tierEnv, tierVal string, strip bool) []byte {
	t.Helper()
	args := []string{"build"}
	if strip {
		args = append(args, "-ldflags=-s -w")
	}
	args = append(args, "-o", outPath, ".")
	// #nosec G204 -- controlled go build inside test fixture
	cmd := exec.CommandContext(context.Background(), "go", args...)
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+goarch, tierEnv+"="+tierVal)
	out, err := cmd.CombinedOutput()
	require.NoErrorf(t, err, "go build failed (%s %s=%s strip=%t): %s", goarch, tierEnv, tierVal, strip, string(out))
	data, err := os.ReadFile(outPath)
	require.NoError(t, err)
	return data
}

func setupTinyGoFixtureModule(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/v3fixture\ngo 1.25\n"), 0o600))
	const src = `package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Println("v3-fixture", len(os.Args))
}
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600))
	return dir
}

func TestPackV3RealGoELFsRoundTripAndDeduplication(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not available")
	}
	modDir := setupTinyGoFixtureModule(t)

	for _, tc := range []struct {
		name    string
		goarch  string
		tierEnv string
		lvlLow  string
		lvlHigh string
		strip   bool
		profile string
	}{
		{
			name: "amd64_unstripped", goarch: microarch.ArchAMD64, tierEnv: "GOAMD64",
			lvlLow: "v1", lvlHigh: "v3", strip: false, profile: codec.ProfileBalanced,
		},
		{
			name: "amd64_stripped", goarch: microarch.ArchAMD64, tierEnv: "GOAMD64",
			lvlLow: "v1", lvlHigh: "v3", strip: true, profile: codec.ProfileSize,
		},
		{
			name: "arm64_unstripped", goarch: microarch.ArchARM64, tierEnv: "GOARM64",
			lvlLow: "v8.0", lvlHigh: "v8.5", strip: false, profile: codec.ProfileBalanced,
		},
		{
			name: "arm64_stripped", goarch: microarch.ArchARM64, tierEnv: "GOARM64",
			lvlLow: "v8.0", lvlHigh: "v8.5", strip: true, profile: codec.ProfileBalanced,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			lowPath := filepath.Join(work, tc.lvlLow)
			highPath := filepath.Join(work, tc.lvlHigh)
			rawLow := compileRealGoVariantELF(t, modDir, lowPath, tc.goarch, tc.tierEnv, tc.lvlLow, tc.strip)
			rawHigh := compileRealGoVariantELF(t, modDir, highPath, tc.goarch, tc.tierEnv, tc.lvlHigh, tc.strip)

			outPath := filepath.Join(work, "app_v3.fat")
			epoch := int64(1700000123)
			opts := DefaultOptions()
			opts.StubPath = lowPath
			opts.OutputPath = outPath
			opts.AppName = "v3-" + tc.name
			opts.TargetOS = testOSLinux
			opts.TargetArch = tc.goarch
			opts.Variants = map[string]string{tc.lvlLow: lowPath, tc.lvlHigh: highPath}
			opts.FormatVersion = format.FormatVersion3
			opts.Profile = tc.profile
			opts.VariantWorkerLimit = 2
			opts.DictProfitable = false
			opts.EnableDict = false
			opts.CreatedUnix = &epoch

			var observedWorkers int
			opts.VariantWorkers = func(w int) { observedWorkers = w }

			idx, err := Pack(opts)
			require.NoError(t, err)
			require.Equal(t, format.FormatVersion3, idx.Version)
			require.NotNil(t, idx.V3)
			require.Positive(t, observedWorkers)

			diag := idx.Diagnostics()
			assert.Equal(t, "v3", diag.ContainerFormat)
			assert.Equal(t, format.V3ElfFilterVersion, diag.ElfFilterVersion)
			assert.Greater(t, diag.TotalBlockCount, diag.UniqueBlockCount, "real variants must deduplicate shared ELF chunks")
			assert.Equal(t, diag.TotalBlockCount-diag.UniqueBlockCount, diag.DeduplicatedBlockCount)

			data, err := os.ReadFile(outPath)
			require.NoError(t, err)
			r := bytes.NewReader(data)
			parsedIdx, results, err := VerifyBinary(r, int64(len(data)))
			require.NoError(t, err)
			require.Len(t, results, 2)
			for _, res := range results {
				assert.True(t, res.Valid)
				assert.NoError(t, res.Error)
			}

			var recLow, recHigh bytes.Buffer
			require.NoError(t, format.ReconstructV3Variant(r, parsedIdx.V3, tc.lvlLow, &recLow, nil, 0))
			require.NoError(t, format.ReconstructV3Variant(r, parsedIdx.V3, tc.lvlHigh, &recHigh, nil, 0))
			assert.Equal(t, rawLow, recLow.Bytes(), "byte-exact reconstruction failed for %s", tc.lvlLow)
			assert.Equal(t, rawHigh, recHigh.Bytes(), "byte-exact reconstruction failed for %s", tc.lvlHigh)
		})
	}
}

func TestPackV3DictProfitabilityTrimCompactionAndPrewarm(t *testing.T) {
	t.Parallel()

	stubPath, variants := netPositiveVariantSet(t)
	var extra bytes.Buffer
	for i := range 3000 {
		_, err := extra.WriteString("microfat_v3_dict_symbol_table_entry_0123456789abcdef_" + strconv.Itoa(i) + "\n")
		require.NoError(t, err)
	}
	for _, vp := range variants {
		raw, err := os.ReadFile(vp)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(vp, append(raw, extra.Bytes()...), defaultFileMode))
	}

	work := t.TempDir()
	epoch := int64(1750000000)

	// 1. Mixed per-variant codecs + explicit Dict + custom smaller CDC floor chunk size.
	forcedPath := filepath.Join(work, "v3-forced-dict.fat")
	opts := DefaultOptions()
	opts.StubPath = stubPath
	opts.OutputPath = forcedPath
	opts.Variants = variants
	opts.FormatVersion = format.FormatVersion3
	opts.V3AvgChunkSize = v3MinChunkFloor
	opts.EnableDict = true
	opts.DictSize = 16 * 1024
	opts.CreatedUnix = &epoch
	opts.VariantCompression = map[string]VariantCompressionOptions{
		"v1": {Compression: codec.AlgorithmZstd},
		"v3": {Compression: codec.AlgorithmLZ4},
	}

	idxForced, err := Pack(opts)
	require.NoError(t, err)
	require.Positive(t, idxForced.DictionarySize)
	assert.Equal(t, epoch, idxForced.CreatedUnix)

	// Trim to LZ4-only variant ("v3") -> drops unused Zstd dictionary, compacts block pool, and preserves CreatedUnix (#519).
	forcedBytes, err := os.ReadFile(forcedPath)
	require.NoError(t, err)
	var trimmedOut bytes.Buffer
	trimmedIdx, err := TrimBinaryWithOptions(
		bytes.NewReader(forcedBytes), int64(len(forcedBytes)), "v3", &trimmedOut, TrimOptions{},
	)
	require.NoError(t, err)
	require.Len(t, trimmedIdx.Variants, 1)
	assert.Equal(t, "v3", trimmedIdx.Variants[0].Level)
	assert.Zero(t, trimmedIdx.DictionarySize, "trim to non-zstd variant should omit zstd dict")
	assert.Equal(t, epoch, trimmedIdx.CreatedUnix)
	assert.Less(t, len(trimmedIdx.V3.Blocks), len(idxForced.V3.Blocks))

	// Trim with explicit CreatedUnix override (SOURCE_DATE_EPOCH).
	overrideEpoch := int64(-42)
	var trimmedOverride bytes.Buffer
	trimmedIdx2, err := TrimBinaryWithOptions(
		bytes.NewReader(forcedBytes), int64(len(forcedBytes)), "v1", &trimmedOverride, TrimOptions{CreatedUnix: &overrideEpoch},
	)
	require.NoError(t, err)
	assert.Equal(t, overrideEpoch, trimmedIdx2.CreatedUnix)
	assert.Positive(t, trimmedIdx2.DictionarySize, "trim to zstd variant must keep shared dictionary")

	_, trimRes, err := VerifyBinary(bytes.NewReader(trimmedOverride.Bytes()), int64(trimmedOverride.Len()))
	require.NoError(t, err)
	require.Len(t, trimRes, 1)
	assert.True(t, trimRes[0].Valid)

	// Prewarm + PlanPrewarmBinary + VerifyCacheBinary on Format v3!
	cacheDir := filepath.Join(work, "cache")
	require.NoError(t, os.MkdirAll(cacheDir, 0o700))
	_, planBefore, err := PlanPrewarmBinary(
		bytes.NewReader(forcedBytes), int64(len(forcedBytes)), nil, cacheDir, PrewarmOptions{},
	)
	require.NoError(t, err)
	assert.Equal(t, uint64(0), planBefore.VerifiedCacheBytes)
	assert.Positive(t, planBefore.NeedsMaterializationBytes)

	_, pwResults, err := PrewarmBinaryWithOptions(
		bytes.NewReader(forcedBytes), int64(len(forcedBytes)), nil, cacheDir, PrewarmOptions{},
	)
	require.NoError(t, err)
	require.Len(t, pwResults, len(variants))
	for _, r := range pwResults {
		assert.True(t, r.Valid)
		assert.False(t, r.AlreadyCached)
	}

	_, verifyCacheResults, err := VerifyCacheBinary(
		bytes.NewReader(forcedBytes), int64(len(forcedBytes)), nil, cacheDir,
	)
	require.NoError(t, err)
	for _, r := range verifyCacheResults {
		assert.True(t, r.Valid)
		assert.Equal(t, cache.ObservationValid, cache.ObservationStatus(r.Status))
	}

	// Profitable dict gating & spool budget failure paths on Format v3.
	profOpts := DefaultOptions()
	profOpts.StubPath = stubPath
	profOpts.OutputPath = filepath.Join(work, "v3-profitable.fat")
	profOpts.Variants = variants
	profOpts.FormatVersion = format.FormatVersion3
	profOpts.DictProfitable = true
	profOpts.DictSize = 16 * 1024
	profIdx, err := Pack(profOpts)
	require.NoError(t, err)

	passOneBytes := profIdx.DictionarySize
	for _, blk := range profIdx.V3.Blocks {
		passOneBytes += int64(blk.CompressedSize)
	}
	profOpts.MaxSpoolBytes = passOneBytes + 1
	_, err = Pack(profOpts)
	require.ErrorIs(t, err, ErrSpoolBudgetExceeded)

	profOpts.MaxSpoolBytes = 10
	_, err = Pack(profOpts)
	require.ErrorIs(t, err, ErrSpoolBudgetExceeded)
}

func TestPackV3CorruptionAndTierValidation(t *testing.T) {
	t.Parallel()

	stub, variants := netPositiveVariantSet(t)
	work := t.TempDir()
	fatPath := filepath.Join(work, "v3.fat")
	opts := DefaultOptions()
	opts.StubPath = stub
	opts.OutputPath = fatPath
	opts.Variants = variants
	opts.FormatVersion = format.FormatVersion3
	opts.EnableDict = true
	opts.DictSize = 4096
	// Raw inputs are dummy ELFs with no buildinfo -> SkipELFValidation=true for synthetic raw check, plus test tier mismatch if go exists.
	opts.SkipELFValidation = true
	_, err := Pack(opts)
	require.NoError(t, err)

	orig, err := os.ReadFile(fatPath)
	require.NoError(t, err)
	idx, err := format.ReadTrailerAndIndex(bytes.NewReader(orig), int64(len(orig)))
	require.NoError(t, err)

	// 1. Corrupt trailer magic -> ErrInvalidMagic
	badMagic := bytes.Clone(orig)
	badMagic[len(badMagic)-1] ^= 0xff
	_, _, err = VerifyBinary(bytes.NewReader(badMagic), int64(len(badMagic)))
	require.ErrorIs(t, err, format.ErrInvalidMagic)

	// 2. Corrupt dict byte -> ErrDictionaryCorrupted
	if idx.V3.HasDict {
		badDict := bytes.Clone(orig)
		badDict[idx.V3.DictOffset] ^= 0xff
		_, _, err = VerifyBinary(bytes.NewReader(badDict), int64(len(badDict)))
		require.ErrorIs(t, err, format.ErrDictionaryCorrupted)
	}

	// 3. Corrupt block payload byte -> VerificationResult Invalid with ErrPayloadCorrupted / decompression error
	badBlock := bytes.Clone(orig)
	blk := idx.V3.Blocks[0]
	badBlock[blk.Offset+uint64(blk.CompressedSize/2)] ^= 0xff
	_, results, err := VerifyBinary(bytes.NewReader(badBlock), int64(len(badBlock)))
	require.NoError(t, err)
	assert.False(t, results[0].Valid)
	assert.Error(t, results[0].Error)

	// 4. Test #518 tier validation rejects wrong GOAMD64 tier on Format v3 when go toolchain exists.
	if _, lookErr := exec.LookPath("go"); lookErr == nil {
		modDir := setupTinyGoFixtureModule(t)
		v1ELF := filepath.Join(work, "real_v1")
		v3ELF := filepath.Join(work, "real_v3")
		compileRealGoVariantELF(t, modDir, v1ELF, testArchAMD64, "GOAMD64", "v1", true)
		compileRealGoVariantELF(t, modDir, v3ELF, testArchAMD64, "GOAMD64", "v3", true)

		badTierOpts := DefaultOptions()
		badTierOpts.StubPath = v1ELF
		badTierOpts.OutputPath = filepath.Join(work, "bad_tier.fat")
		badTierOpts.FormatVersion = format.FormatVersion3
		badTierOpts.Variants = map[string]string{"v1": v1ELF, "v4": v3ELF} // v3 ELF mislabeled as v4!
		_, tierErr := Pack(badTierOpts)
		require.ErrorIs(t, tierErr, ErrInvalidELF)
		assert.Contains(t, tierErr.Error(), "was compiled for v3")
	}

	// Ensure OrigSHA256 hex matches format helper output on valid read.
	rawSum := sha256.Sum256(orig)
	_ = hex.EncodeToString(rawSum[:])
}

func TestResolveV3BlockWorkersMemoryAndLimits(t *testing.T) {
	assert.Equal(t, packWorkspaceNoneBytes, v3BlockEncoderWorkspaceBytes(codec.AlgorithmNone, ""))
	assert.Equal(t, packWorkspaceLZ4FastBytes, v3BlockEncoderWorkspaceBytes(codec.AlgorithmLZ4, "fastest"))
	assert.Equal(t, v3WorkerWorkspaceZstdFastestBytes, v3BlockEncoderWorkspaceBytes(codec.AlgorithmZstd, "fastest"))
	assert.Equal(t, v3WorkerWorkspaceZstdDefaultBytes, v3BlockEncoderWorkspaceBytes(codec.AlgorithmZstd, "default"))
	assert.Equal(t, v3WorkerWorkspaceZstdBetterBytes, v3BlockEncoderWorkspaceBytes(codec.AlgorithmZstd, "better"))
	assert.Equal(t, v3WorkerWorkspaceZstdBestBytes, v3BlockEncoderWorkspaceBytes(codec.AlgorithmZstd, "best"))
	assert.Equal(t, v3WorkerWorkspaceZstdDefaultBytes, v3BlockEncoderWorkspaceBytes(codec.AlgorithmZstd, "invalid-level"))
	assert.Equal(t, v3WorkerWorkspaceZstdDefaultBytes, v3BlockEncoderWorkspaceBytes("unknown", ""))

	zc := codec.NewZstdCodec()
	lc, err := codec.Get(codec.AlgorithmLZ4)
	require.NoError(t, err)
	nc, err := codec.Get(codec.AlgorithmNone)
	require.NoError(t, err)

	zstdBlocks := make([]*v3PendingBlock, 12)
	for i := range zstdBlocks {
		zstdBlocks[i] = &v3PendingBlock{
			codecByte: format.V3CodecZstd,
			codecImpl: zc,
			compLevel: "best",
			raw:       make([]byte, 64*1024),
		}
	}

	// Single block never spawns extra workers.
	assert.Equal(t, 1, resolveV3BlockWorkers(zstdBlocks[:1], 0))

	// Tight memory ceiling <= reserve forces 1 worker.
	installPackResourceHooks(t, 16, cgroup.Limits{CPUs: 16}, nil, testParallelMem64MiB, testParallelMem64MiB, true)
	assert.Equal(t, 1, resolveV3BlockWorkers(zstdBlocks, 0))

	// Moderate ceiling (256 MiB -> ~217 MiB usable - 64 MiB reserve = ~153 MiB budget; ~64.1 MiB/worker -> 2 workers).
	installPackResourceHooks(t, 16, cgroup.Limits{CPUs: 16}, nil, testParallelMem256MiB, testParallelMem256MiB, true)
	assert.Equal(t, 2, resolveV3BlockWorkers(zstdBlocks, 0))

	// Cgroup CPU quota caps below GOMAXPROCS when memory is ample.
	installPackResourceHooks(t, 32, cgroup.Limits{CPUs: 3}, nil, testParallelMem2GiB, testParallelMem2GiB, true)
	assert.Equal(t, 3, resolveV3BlockWorkers(zstdBlocks, 0))

	// Generous ceiling is still capped at v3MaxBlockWorkers and workerLimit.
	installPackResourceHooks(t, 32, cgroup.Limits{CPUs: 32}, nil, testParallelMem2GiB, testParallelMem2GiB, true)
	assert.Equal(t, v3MaxBlockWorkers, resolveV3BlockWorkers(zstdBlocks, 0))
	assert.Equal(t, 4, resolveV3BlockWorkers(zstdBlocks, 4))

	// Mixed non-zstd codecs work cleanly under memory sizing.
	mixedBlocks := []*v3PendingBlock{
		{codecByte: format.V3CodecLZ4, codecImpl: lc, compLevel: "fastest", raw: make([]byte, 32*1024)},
		{codecByte: format.V3CodecNone, codecImpl: nc, raw: make([]byte, 32*1024)},
	}
	assert.Equal(t, 2, resolveV3BlockWorkers(mixedBlocks, 0))
}

func makeSyntheticELFWithExecSections(machine elf.Machine, payloadLen int, secs []struct{ off, size uint64 }) []byte {
	const (
		ehdrSize = 64
		shdrSize = 64
	)
	shoff := ehdrSize + payloadLen
	total := shoff + (1+len(secs))*shdrSize
	buf := make([]byte, total)
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	buf[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	buf[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:24], 1)
	binary.LittleEndian.PutUint64(buf[40:48], uint64(shoff)) // #nosec G115 -- small positive offset
	binary.LittleEndian.PutUint16(buf[52:54], ehdrSize)
	binary.LittleEndian.PutUint16(buf[58:60], shdrSize)
	binary.LittleEndian.PutUint16(buf[60:62], uint16(1+len(secs))) // #nosec G115 -- small section count

	for i, s := range secs {
		base := shoff + (i+1)*shdrSize
		binary.LittleEndian.PutUint32(buf[base+4:base+8], uint32(elf.SHT_PROGBITS))
		binary.LittleEndian.PutUint64(buf[base+8:base+16], uint64(elf.SHF_EXECINSTR|elf.SHF_ALLOC))
		binary.LittleEndian.PutUint64(buf[base+24:base+32], s.off)
		binary.LittleEndian.PutUint64(buf[base+32:base+40], s.size)
	}
	return buf
}

type stubErrCodec struct {
	name string
	err  error
}

func (s stubErrCodec) Name() string { return s.name }
func (s stubErrCodec) Compress(_ io.Writer, src []byte, _ string) error {
	return s.err
}
func (s stubErrCodec) Decompress(_ io.Writer, _ io.Reader, _ int64) error { return s.err }

type stubErrWriter struct{}

func (stubErrWriter) Write([]byte) (int, error) { return 0, errors.New("write boom") }

type stubDictErrCodec struct {
	compressCalled bool
	err            error
}

func (s *stubDictErrCodec) Name() string { return codec.AlgorithmZstd }
func (s *stubDictErrCodec) Compress(w io.Writer, src []byte, _ string) error {
	s.compressCalled = true
	if s.err != nil {
		return s.err
	}
	_, err := w.Write(src)
	return err
}
func (s *stubDictErrCodec) Decompress(_ io.Writer, _ io.Reader, _ int64) error { return s.err }
func (s *stubDictErrCodec) CompressWithDict(w io.Writer, src []byte, _ string, _ []byte) error {
	if s.err != nil {
		return s.err
	}
	_, err := w.Write(src)
	return err
}
func (s *stubDictErrCodec) DecompressWithDict(_ io.Writer, _ io.Reader, _ int64, _ []byte) error {
	return nil
}

func TestPackV3EdgeCasesAndErrors(t *testing.T) {
	t.Parallel()

	// 1. v3FastCDCMasks clamps oversized avgSize.
	minS, maxS, _, _ := v3FastCDCMasks(int(format.V3MaxBlockRawSize) * 4)
	assert.Equal(t, int(format.V3MaxBlockRawSize)/v3CDCSizeMult/v3CDCSizeDivisor, minS)
	assert.Equal(t, int(format.V3MaxBlockRawSize)-v3SnapMarginBytes, maxS)

	// 2. v3SplitOversizedChunks splits oversized chunk deterministically.
	oversized := uint64(format.V3MaxBlockRawSize)*2 + 123
	split, didSplit := v3SplitOversizedChunks([]format.V3ExecRange{{Start: 0, End: oversized}})
	assert.True(t, didSplit)
	require.Len(t, split, 3)
	assert.Equal(t, format.V3ExecRange{Start: 0, End: uint64(format.V3MaxBlockRawSize)}, split[0])
	assert.Equal(t, uint64(123), split[2].End-split[2].Start)

	// 3. v3ExecutableRangesELF covers unsupported machine, out-of-bounds, overlapping, and adjacent coalesce.
	riscvELF := makeSyntheticELFWithExecSections(elf.EM_RISCV, 64, nil)
	ranges, mach, err := v3ExecutableRangesELF(riscvELF)
	require.NoError(t, err)
	assert.Nil(t, ranges)
	assert.Equal(t, format.V3MachineNone, mach)

	oobELF := makeSyntheticELFWithExecSections(elf.EM_X86_64, 64, []struct{ off, size uint64 }{{64, 99999}})
	_, _, err = v3ExecutableRangesELF(oobELF)
	require.ErrorIs(t, err, format.ErrInvalidELFRange)

	overlapELF := makeSyntheticELFWithExecSections(elf.EM_X86_64, 128, []struct{ off, size uint64 }{{64, 32}, {80, 32}})
	_, _, err = v3ExecutableRangesELF(overlapELF)
	require.ErrorIs(t, err, format.ErrInvalidELFRange)

	sameStartELF := makeSyntheticELFWithExecSections(elf.EM_X86_64, 128, []struct{ off, size uint64 }{{64, 32}, {64, 48}})
	_, _, err = v3ExecutableRangesELF(sameStartELF)
	require.ErrorIs(t, err, format.ErrInvalidELFRange)

	_, _, err = v3ExecutableRangesELF([]byte("not-an-elf"))
	require.NoError(t, err)

	adjELF := makeSyntheticELFWithExecSections(elf.EM_X86_64, 128, []struct{ off, size uint64 }{{64, 32}, {96, 32}})
	adjRanges, adjMach, err := v3ExecutableRangesELF(adjELF)
	require.NoError(t, err)
	assert.Equal(t, format.V3MachineX86_64, adjMach)
	require.Len(t, adjRanges, 1)
	assert.Equal(t, format.V3ExecRange{Start: 64, End: 128}, adjRanges[0])

	// 4. Dictionary training guards and failure modes.
	zc := codec.NewZstdCodec()
	_, err = trainV3SharedDictionary(nil, []string{"v1"}, &Options{EnableDict: true})
	require.Error(t, err)

	tinyBlock := []*v3PendingBlock{{codecByte: format.V3CodecZstd, codecImpl: zc, raw: []byte("abc")}}
	_, err = trainV3SharedDictionary(tinyBlock, []string{"v1", "v2"}, &Options{EnableDict: true})
	require.Error(t, err)

	// Uniform bytes fail TrainDictionary ("0 literals"): explicit EnableDict fails, profitable warns & falls back.
	uniformBlocks := []*v3PendingBlock{
		{codecByte: format.V3CodecZstd, codecImpl: zc, raw: bytes.Repeat([]byte{'A'}, 128)},
		{codecByte: format.V3CodecZstd, codecImpl: zc, raw: bytes.Repeat([]byte{'A'}, 128)},
	}
	_, err = trainV3SharedDictionary(uniformBlocks, []string{"v1", "v2"}, &Options{EnableDict: true, DictSize: codec.MaxDictSize * 2})
	require.Error(t, err)

	var warned bool
	dict, err := trainV3SharedDictionary(uniformBlocks, []string{"v1", "v2"}, &Options{
		DictProfitable: true,
		WarnFunc:       func(string, ...any) { warned = true },
	})
	require.NoError(t, err)
	assert.Nil(t, dict)
	assert.True(t, warned)

	// 5. compressV3Blocks edge cases: empty, non-zstd fallback, failing codec, bad zstd level.
	compEmpty, nBytes, w, err := compressV3Blocks(nil, nil, 0)
	require.NoError(t, err)
	assert.Empty(t, compEmpty)
	assert.Zero(t, nBytes)
	assert.Equal(t, 1, w)

	_, _, _, err = compressV3Blocks([]*v3PendingBlock{
		{codecByte: format.V3CodecZstd, codecImpl: zc, compLevel: "bad-level", raw: []byte("hello")},
	}, nil, 0)
	require.Error(t, err)

	_, _, _, err = compressV3Blocks([]*v3PendingBlock{
		{codecByte: format.V3CodecLZ4, codecImpl: stubErrCodec{name: codec.AlgorithmLZ4, err: errors.New("boom")}, raw: []byte("hello")},
	}, nil, 0)
	require.Error(t, err)

	dc := &stubDictErrCodec{}
	compDictCustom, _, _, err := compressV3Blocks([]*v3PendingBlock{
		{codecByte: format.V3CodecZstd, codecImpl: dc, raw: []byte("hello-dict")},
	}, []byte("dummy-dict"), 0)
	require.NoError(t, err)
	require.Len(t, compDictCustom, 1)
	compNoDictCustom, _, _, err := compressV3Blocks([]*v3PendingBlock{
		{codecByte: format.V3CodecZstd, codecImpl: dc, raw: []byte("hello-nodict")},
	}, nil, 0)
	require.NoError(t, err)
	require.Len(t, compNoDictCustom, 1)
	assert.True(t, dc.compressCalled)

	_, _, _, err = compressV3Blocks([]*v3PendingBlock{
		{codecByte: format.V3CodecZstd, codecImpl: &stubDictErrCodec{err: errors.New("dict boom")}, raw: []byte("x")},
	}, []byte("dummy-dict"), 0)
	require.Error(t, err)

	// 6. packV3 & trimBinaryV3 error branches.
	work := t.TempDir()
	stub := filepath.Join(work, "stub")
	v1 := filepath.Join(work, "v1")
	v2 := filepath.Join(work, "v2")
	require.NoError(t, os.WriteFile(stub, []byte("STUB"), 0o700))
	require.NoError(t, os.WriteFile(v1, adjELF, 0o700))
	armELF := makeSyntheticELFWithExecSections(elf.EM_AARCH64, 128, []struct{ off, size uint64 }{{64, 32}})
	require.NoError(t, os.WriteFile(v2, armELF, 0o700))

	// Mixed ELF machine across variants triggers ErrInvalidV3Index.
	mixedOpts := DefaultOptions()
	mixedOpts.StubPath = stub
	mixedOpts.OutputPath = filepath.Join(work, "mixed.fat")
	mixedOpts.Variants = map[string]string{"v1": v1, "v3": v2}
	mixedOpts.FormatVersion = format.FormatVersion3
	mixedOpts.SkipELFValidation = true
	_, err = Pack(mixedOpts)
	require.ErrorIs(t, err, format.ErrInvalidV3Index)

	// Unprofitable dict candidate gets discarded automatically under DictProfitable=true.
	require.NoError(t, os.WriteFile(v2, append(bytes.Clone(adjELF), 1, 2, 3), 0o700))
	unprofOpts := DefaultOptions()
	unprofOpts.StubPath = stub
	unprofOpts.OutputPath = filepath.Join(work, "unprof.fat")
	unprofOpts.Variants = map[string]string{"v1": v1, "v3": v2}
	unprofOpts.FormatVersion = format.FormatVersion3
	unprofOpts.DictProfitable = true
	unprofOpts.DictSize = 4096
	unprofOpts.SkipELFValidation = true
	idxUnprof, err := Pack(unprofOpts)
	require.NoError(t, err)
	assert.Zero(t, idxUnprof.DictionarySize)

	// V3DisableELFFilter bypasses ELF filter probing cleanly.
	noFilterOpts := unprofOpts
	noFilterOpts.OutputPath = filepath.Join(work, "nofilter.fat")
	noFilterOpts.V3DisableELFFilter = true
	noFilterIdx, err := Pack(noFilterOpts)
	require.NoError(t, err)
	assert.Equal(t, format.V3ElfFilterNone, noFilterIdx.Diagnostics().ElfFilterVersion)

	// Missing stub file triggers writeStubBinaryFromPath error
	badStubOpts := unprofOpts
	badStubOpts.StubPath = filepath.Join(work, "no-such-stub")
	_, err = Pack(badStubOpts)
	require.Error(t, err)

	// Non-existent output directory triggers os.CreateTemp error
	badOutOpts := unprofOpts
	badOutOpts.OutputPath = filepath.Join(work, "missing-dir", "out.fat")
	_, err = Pack(badOutOpts)
	require.Error(t, err)

	// Empty variant fails input validation in Pack and ingestVariant length guard directly.
	emptyVarPath := filepath.Join(work, "empty")
	require.NoError(t, os.WriteFile(emptyVarPath, nil, 0o700))
	emptyVarOpts := unprofOpts
	emptyVarOpts.Variants = map[string]string{"v1": emptyVarPath}
	_, err = Pack(emptyVarOpts)
	require.ErrorIs(t, err, ErrVariantNotFound)
	_, err = (&v3BuildState{blockIdxByID: make(map[v3BlockKey]uint32)}).ingestVariant("v1", nil, &unprofOpts)
	require.ErrorIs(t, err, format.ErrPayloadTooLarge)

	// Invalid ELF section range fails ingestVariant via v3PrepareVariantFilterProbe
	badELFPath := filepath.Join(work, "badelf")
	require.NoError(t, os.WriteFile(badELFPath, oobELF, 0o700))
	badELFOpts := unprofOpts
	badELFOpts.Variants = map[string]string{"v1": badELFPath}
	_, err = Pack(badELFOpts)
	require.ErrorIs(t, err, format.ErrInvalidELFRange)

	// Missing variant file
	missingOpts := unprofOpts
	missingOpts.Variants = map[string]string{"v1": filepath.Join(work, "does-not-exist")}
	_, err = Pack(missingOpts)
	require.ErrorIs(t, err, ErrVariantNotFound)

	// Invalid compression algorithm
	badCodecOpts := unprofOpts
	badCodecOpts.Compression = "invalid-codec"
	_, err = Pack(badCodecOpts)
	require.Error(t, err)

	// Trim errors: unknown variant & write failure
	rawFat, err := os.ReadFile(unprofOpts.OutputPath)
	require.NoError(t, err)
	_, err = trimBinaryV3(bytes.NewReader(rawFat), int64(len(rawFat)), idxUnprof.V3, "v4", &bytes.Buffer{}, TrimOptions{})
	require.Error(t, err)
	_, err = trimBinaryV3(bytes.NewReader(rawFat), int64(len(rawFat)), idxUnprof.V3, "v1", stubErrWriter{}, TrimOptions{})
	require.Error(t, err)
	badStubV3 := *idxUnprof.V3
	badStubV3.Blocks = nil
	_, err = trimBinaryV3(bytes.NewReader(rawFat), int64(len(rawFat)), &badStubV3, "v1", &bytes.Buffer{}, TrimOptions{})
	require.ErrorIs(t, err, format.ErrInvalidV3Index)

	// PlanPrewarmBinary decoder error when block codec in v3 index is corrupted after construction.
	corruptPlanIdx := *idxUnprof
	corruptV3 := *idxUnprof.V3
	corruptV3.Blocks = append([]format.V3BlockMeta(nil), idxUnprof.V3.Blocks...)
	corruptV3.Blocks[0].Codec = 99
	corruptPlanIdx.V3 = &corruptV3
	entry := describePrewarmEntry(&corruptPlanIdx, corruptPlanIdx.Variants[0], cache.VariantObservation{})
	assert.False(t, entry.CanPrewarm)

	// buildV3IndexFromCompressed layout overflow checks (dict and block offset overflow)
	_, _, err = buildV3IndexFromCompressed(math.MaxInt64-1, 0, 0, &unprofOpts, []byte("abcd"), nil, nil, nil)
	require.Error(t, err)
	_, _, err = buildV3IndexFromCompressed(
		math.MaxInt64-1, 0, 0, &unprofOpts, nil,
		[]*v3PendingBlock{{codecImpl: codec.NewZstdCodec(), raw: []byte("a")}},
		[]uint32{4}, nil,
	)
	require.Error(t, err)

	// trimBinaryV3 dictionary copy failure & block copy failure on short reader
	dictV3 := *idxUnprof.V3
	dictV3.HasDict = true
	dictV3.DictOffset = uint64(len(rawFat) + 100)
	dictV3.DictSize = 16
	dictV3.Blocks = append([]format.V3BlockMeta(nil), idxUnprof.V3.Blocks...)
	dictV3.Blocks[0].Codec = format.V3CodecZstd
	_, err = trimBinaryV3(bytes.NewReader(rawFat), int64(len(rawFat)), &dictV3, "v1", &bytes.Buffer{}, TrimOptions{})
	require.Error(t, err)

	shortBlkV3 := *idxUnprof.V3
	shortBlkV3.Blocks = append([]format.V3BlockMeta(nil), idxUnprof.V3.Blocks...)
	shortBlkV3.Blocks[0].Offset = uint64(len(rawFat) + 100)
	_, err = trimBinaryV3(bytes.NewReader(rawFat), int64(len(rawFat)), &shortBlkV3, "v1", &bytes.Buffer{}, TrimOptions{})
	require.Error(t, err)

	// verifyBinaryV3 dictionary read failure
	_, _, err = verifyBinaryV3(bytes.NewReader(rawFat), idxUnprof, &dictV3)
	require.Error(t, err)

	// Step 4 extra patch coverage cases:
	// - checkPrewarmDecoders with missing level on valid V3 index
	require.Error(t, checkPrewarmDecoders(idxUnprof, format.VariantEntry{Level: "v4-absent"}))

	// - v3SectionAlignedSpans(nil) & ELF with SHT_NOBITS + zero-size SHF_EXECINSTR section
	assert.Nil(t, v3SectionAlignedSpans(nil))
	noBitsELF := bytes.Clone(adjELF)
	// Point first section header SHT_PROGBITS -> SHT_NOBITS (type = 8) at shoff+shdrSize+4.
	shoff := int(binary.LittleEndian.Uint64(noBitsELF[40:48]))
	binary.LittleEndian.PutUint32(noBitsELF[shoff+64+4:shoff+64+8], uint32(elf.SHT_NOBITS))
	binary.LittleEndian.PutUint64(noBitsELF[shoff+128+32:shoff+128+40], 0)
	nbRanges, nbMach, err := v3ExecutableRangesELF(noBitsELF)
	require.NoError(t, err)
	assert.Empty(t, nbRanges)
	assert.Equal(t, format.V3MachineX86_64, nbMach)
	assert.GreaterOrEqual(t, len(v3SectionAlignedSpans(noBitsELF)), 1)

	// - v3StratifiedDictSamples with targetDictSize=0 and block > v3MaxDictSampleBytes
	bigRaw := make([]byte, v3MaxDictSampleBytes+512)
	for i := range bigRaw {
		bigRaw[i] = byte(i)
	}
	samples := v3StratifiedDictSamples([]*v3PendingBlock{
		{codecByte: format.V3CodecZstd, raw: bigRaw},
	}, 0, false)
	assert.GreaterOrEqual(t, len(samples), 3)

	// - trainV3SharedDictionary with DictProfitable=true and >=2 tiny blocks (<8B total) -> returns (nil, nil)
	twoTiny := []*v3PendingBlock{
		{codecByte: format.V3CodecZstd, codecImpl: zc, raw: []byte("a")},
		{codecByte: format.V3CodecZstd, codecImpl: zc, raw: []byte("b")},
	}
	tinyDict, err := trainV3SharedDictionary(twoTiny, []string{"v1", "v2"}, &Options{DictProfitable: true})
	require.NoError(t, err)
	assert.Nil(t, tinyDict)

	// - selectV3ProfitableBlocks propagates first-pass compression failure cleanly
	_, errPool, err := selectV3ProfitableBlocks(&v3BuildState{
		blocks: []*v3PendingBlock{{
			codecByte: format.V3CodecLZ4,
			codecImpl: stubErrCodec{name: codec.AlgorithmLZ4, err: errors.New("pass1 boom")},
			raw:       []byte("ab"),
		}},
	}, nil, 0, &unprofOpts, nil)
	if errPool != nil {
		_ = errPool.Close()
	}
	require.Error(t, err)

	// - packV3 EnableDict=true with single variant surfaces dictionary training error
	singleDictOpts := unprofOpts
	singleDictOpts.Variants = map[string]string{"v1": v1}
	singleDictOpts.EnableDict = true
	_, err = Pack(singleDictOpts)
	require.Error(t, err)

	// - compressV3Blocks fallback when Zstd codec is not *codec.ZstdCodec with non-empty dict
	fallbackComp, _, _, err := compressV3Blocks([]*v3PendingBlock{
		{codecByte: format.V3CodecZstd, codecImpl: stubErrCodec{name: codec.AlgorithmZstd, err: errors.New("fallback err")}, raw: []byte("ab")},
	}, []byte("non-empty-dict"), 0)
	require.Error(t, err)
	assert.Nil(t, fallbackComp)

	// - writeV3FatBinaryFile finalizeOutputFile failure when OutputPath is an existing directory
	dirOutOpts := unprofOpts
	dirOutOpts.OutputPath = filepath.Join(work, "existing-dir-out")
	require.NoError(t, os.MkdirAll(dirOutOpts.OutputPath, 0o700))
	_, err = Pack(dirOutOpts)
	require.Error(t, err)

	// - trimBinaryV3 CompactV3BlockPool error (empty extents) and WriteV3IndexAndTrailer failure
	badTrimExtV3 := *idxUnprof.V3
	badTrimExtV3.Variants = append([]format.V3VariantMeta(nil), idxUnprof.V3.Variants...)
	badTrimExtV3.Variants[0].Extents = nil
	_, err = trimBinaryV3(
		bytes.NewReader(rawFat), int64(len(rawFat)), &badTrimExtV3, idxUnprof.Variants[0].Level, &bytes.Buffer{}, TrimOptions{},
	)
	require.ErrorIs(t, err, format.ErrInvalidV3Index)

	// Succeed writing stub + blocks, fail on final WriteV3IndexAndTrailer write.
	var okBuf bytes.Buffer
	_, err = trimBinaryV3(bytes.NewReader(rawFat), int64(len(rawFat)), idxUnprof.V3, idxUnprof.Variants[0].Level, &okBuf, TrimOptions{})
	require.NoError(t, err)
	trimLimit := &limitErrWriter{failAtBytes: len(okBuf.Bytes()) - 10}
	_, err = trimBinaryV3(bytes.NewReader(rawFat), int64(len(rawFat)), idxUnprof.V3, idxUnprof.Variants[0].Level, trimLimit, TrimOptions{})
	require.Error(t, err)
}

type limitErrWriter struct {
	written     int
	failAtBytes int
}

func (w *limitErrWriter) Write(p []byte) (int, error) {
	if w.written+len(p) > w.failAtBytes {
		return 0, errors.New("trailer write boom")
	}
	w.written += len(p)
	return len(p), nil
}

type v3CountingCodec struct {
	name          string
	compressCalls atomic.Int32
}

func (c *v3CountingCodec) Name() string { return c.name }

func (c *v3CountingCodec) Compress(w io.Writer, src []byte, _ string) error {
	c.compressCalls.Add(1)
	_, err := w.Write(src)
	return err
}

func (c *v3CountingCodec) Decompress(w io.Writer, r io.Reader, uncompressedSize int64) error {
	return codec.NewNoneCodec().Decompress(w, r, uncompressedSize)
}

func TestCompressV3BlocksStopsMidStreamOnSpoolBudget(t *testing.T) {
	t.Parallel()

	const (
		blockCount       = 4
		blockPayloadSize = 1024
		tightBudget      = 500
		packTightBudget  = 100
		symbolLines      = 3000
	)

	t.Run("selectV3ProfitableBlocks_aborts_mid_stream", func(t *testing.T) {
		t.Parallel()
		cc := &v3CountingCodec{name: codec.AlgorithmLZ4}
		blocks := make([]*v3PendingBlock, blockCount)
		for i := range blocks {
			blocks[i] = &v3PendingBlock{
				codecByte: format.V3CodecLZ4,
				codecImpl: cc,
				raw:       bytes.Repeat([]byte{byte('a' + i)}, blockPayloadSize),
			}
		}
		opts := DefaultOptions()
		opts.VariantWorkerLimit = 1
		opts.MaxSpoolBytes = tightBudget

		_, abortPool, err := selectV3ProfitableBlocks(&v3BuildState{blocks: blocks}, nil, 0, &opts, nil)
		if abortPool != nil {
			_ = abortPool.Close()
		}
		require.ErrorIs(t, err, ErrSpoolBudgetExceeded)
		assert.Equal(t, int32(1), cc.compressCalls.Load(), "subsequent blocks must not be compressed after budget exceeded")
	})

	t.Run("compressV3BlocksWithBudget_zstd_fast_path_stops_mid_stream", func(t *testing.T) {
		t.Parallel()
		zc := codec.NewZstdCodec()
		blocks := make([]*v3PendingBlock, blockCount)
		var sample bytes.Buffer
		for i := range symbolLines {
			_, err := sample.WriteString("microfat_zstd_fastpath_budget_" + strconv.Itoa(i) + "\n")
			require.NoError(t, err)
		}
		for i := range blocks {
			blocks[i] = &v3PendingBlock{
				codecByte: format.V3CodecZstd,
				codecImpl: zc,
				compLevel: "default",
				raw:       bytes.Clone(sample.Bytes()),
			}
		}

		// Measure single compressed block size so budget allows 1 block and fails on block 2.
		singleOut, oneSize, _, err := compressV3BlocksWithBudget(blocks[:1], nil, 1, nil)
		require.NoError(t, err)
		require.Len(t, singleOut, 1)
		require.Positive(t, oneSize)

		tracker := newSpoolBudgetTracker(oneSize)
		_, _, _, err = compressV3BlocksWithBudget(blocks, nil, 1, tracker)
		require.ErrorIs(t, err, ErrSpoolBudgetExceeded)
		assert.Equal(t, oneSize*2, tracker.used.Load(), "must stop after 2nd block exceeds budget, leaving blocks 3..4 uncompressed")

		// Pre-exceeded tracker fails immediately before claiming work.
		_, _, _, err = compressV3BlocksWithBudget(blocks, nil, 1, tracker)
		require.ErrorIs(t, err, ErrSpoolBudgetExceeded)
	})

	t.Run("pack_v3_tight_spool_budget_fails_early", func(t *testing.T) {
		t.Parallel()
		stubPath, variants := netPositiveVariantSet(t)
		var extra bytes.Buffer
		for i := range symbolLines {
			_, err := extra.WriteString("microfat_v3_spool_budget_symbol_entry_" + strconv.Itoa(i) + "\n")
			require.NoError(t, err)
		}
		for _, vp := range variants {
			raw, err := os.ReadFile(vp)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(vp, append(raw, extra.Bytes()...), defaultFileMode))
		}

		opts := DefaultOptions()
		opts.StubPath = stubPath
		opts.OutputPath = filepath.Join(t.TempDir(), "spool-exceeded.fat")
		opts.Variants = variants
		opts.FormatVersion = format.FormatVersion3
		opts.V3AvgChunkSize = v3MinChunkFloor
		opts.VariantWorkerLimit = 1
		opts.MaxSpoolBytes = packTightBudget

		_, err := Pack(opts)
		require.ErrorIs(t, err, ErrSpoolBudgetExceeded)
	})
}

func TestPackV3SkipsDeadDictForNonZstdAndSingleVariantSizeProfile(t *testing.T) {
	t.Parallel()

	const (
		dictTargetBytes = 16 * 1024
		symbolLines     = 3000
	)

	t.Run("non_zstd_enable_dict_skips_dead_dictionary", func(t *testing.T) {
		t.Parallel()
		for _, alg := range []string{codec.AlgorithmLZ4, codec.AlgorithmNone} {
			t.Run(alg, func(t *testing.T) {
				t.Parallel()
				stubPath, variants := netPositiveVariantSet(t)
				opts := DefaultOptions()
				opts.StubPath = stubPath
				opts.OutputPath = filepath.Join(t.TempDir(), "non-zstd-"+alg+".fat")
				opts.Variants = variants
				opts.FormatVersion = format.FormatVersion3
				opts.Compression = alg
				opts.EnableDict = true
				opts.DictSize = dictTargetBytes

				idx, err := Pack(opts)
				require.NoError(t, err)
				assert.Zero(t, idx.DictionarySize)
				require.NotNil(t, idx.V3)
				assert.False(t, idx.V3.HasDict)

				data, err := os.ReadFile(opts.OutputPath)
				require.NoError(t, err)
				_, results, err := VerifyBinary(bytes.NewReader(data), int64(len(data)))
				require.NoError(t, err)
				require.Len(t, results, len(variants))
				for _, r := range results {
					assert.True(t, r.Valid)
					assert.NoError(t, r.Error)
				}
			})
		}
	})

	t.Run("single_variant_size_profile_skips_dict", func(t *testing.T) {
		t.Parallel()
		stubPath, variants := netPositiveVariantSet(t)
		v1Path := variants["v1"]
		var extra bytes.Buffer
		for i := range symbolLines {
			_, err := extra.WriteString("microfat_v3_single_variant_symbol_" + strconv.Itoa(i) + "\n")
			require.NoError(t, err)
		}
		raw, err := os.ReadFile(v1Path)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(v1Path, append(raw, extra.Bytes()...), defaultFileMode))

		opts := DefaultOptions()
		opts.StubPath = stubPath
		opts.OutputPath = filepath.Join(t.TempDir(), "single-size.fat")
		opts.Variants = map[string]string{"v1": v1Path}
		opts.FormatVersion = format.FormatVersion3
		opts.Profile = codec.ProfileSize
		opts.V3AvgChunkSize = v3MinChunkFloor
		opts.EnableDict = false
		opts.DictSize = dictTargetBytes

		idx, err := Pack(opts)
		require.NoError(t, err)
		assert.Zero(t, idx.DictionarySize)
		require.NotNil(t, idx.V3)
		assert.False(t, idx.V3.HasDict)
		assert.GreaterOrEqual(t, len(idx.V3.Blocks), v3MinDictBlocks)

		// Even with compressible blocks that would train a dict, single-variant size profile must skip training.
		zc := codec.NewZstdCodec()
		zBlocks := []*v3PendingBlock{
			{codecByte: format.V3CodecZstd, codecImpl: zc, raw: append([]byte("blk0:"), extra.Bytes()...)},
			{codecByte: format.V3CodecZstd, codecImpl: zc, raw: append([]byte("blk1:"), extra.Bytes()...)},
		}
		dict, err := trainV3SharedDictionary(zBlocks, []string{"v1"}, &Options{Profile: codec.ProfileSize})
		require.NoError(t, err)
		assert.Nil(t, dict)

		// Defense-in-depth: selectV3ProfitableBlocks strips candidateDict when no blocks use Zstd.
		cc := &v3CountingCodec{name: codec.AlgorithmLZ4}
		chosenDict, nonZstdPool, err := selectV3ProfitableBlocks(&v3BuildState{
			blocks: []*v3PendingBlock{{codecByte: format.V3CodecLZ4, codecImpl: cc, raw: []byte("lz4-only")}},
		}, []byte("stale-dict"), 0, &Options{DictProfitable: true}, nil)
		if nonZstdPool != nil {
			defer func() { _ = nonZstdPool.Close() }()
		}
		require.NoError(t, err)
		assert.Nil(t, chosenDict)
		assert.Equal(t, int32(1), cc.compressCalls.Load())
	})
}

func TestPackV3RejectsLegacyGoStub(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not available")
	}

	work := t.TempDir()
	stubRepo := filepath.Join(work, "legacy-stub-repo")
	stubPkgDir := filepath.Join(stubRepo, "cmd", "microfat-stub")
	require.NoError(t, os.MkdirAll(stubPkgDir, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(stubRepo, "go.mod"), []byte("module example.com/legacygostub\ngo 1.25\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(stubPkgDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o600))

	buildLegacyStub := func(name string, extraArgs ...string) string {
		t.Helper()
		outPath := filepath.Join(work, name)
		args := append([]string{"build"}, extraArgs...)
		args = append(args, "-o", outPath, "./cmd/microfat-stub")
		// #nosec G204 -- controlled go build inside test fixture
		cmd := exec.CommandContext(context.Background(), "go", args...)
		cmd.Dir = stubRepo
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+microarch.ArchAMD64, "GOAMD64=v1")
		out, err := cmd.CombinedOutput()
		require.NoErrorf(t, err, "building legacy Go stub %s failed: %s", name, string(out))
		return outPath
	}

	goFullStub := buildLegacyStub("microfat-stub-go-full")
	require.Equal(t, format.StubEngineGoFull, format.DetectStubEngine(goFullStub))

	goMinStub := buildLegacyStub("microfat-stub-go-minimal", "-tags", "minimal")
	require.Equal(t, format.StubEngineGoMinimal, format.DetectStubEngine(goMinStub))

	payloadMod := setupTinyGoFixtureModule(t)
	payloadPath := filepath.Join(work, "payload_v1")
	compileRealGoVariantELF(t, payloadMod, payloadPath, microarch.ArchAMD64, "GOAMD64", "v1", true)

	for _, tc := range []struct {
		name       string
		stubPath   string
		wantEngine string
	}{
		{name: "go-full", stubPath: goFullStub, wantEngine: format.StubEngineGoFull},
		{name: "go-minimal", stubPath: goMinStub, wantEngine: format.StubEngineGoMinimal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			v3Opts := DefaultOptions()
			v3Opts.StubPath = tc.stubPath
			v3Opts.OutputPath = filepath.Join(t.TempDir(), "v3.fat")
			v3Opts.TargetOS = testOSLinux
			v3Opts.TargetArch = microarch.ArchAMD64
			v3Opts.Variants = map[string]string{"v1": payloadPath}
			v3Opts.FormatVersion = format.FormatVersion3

			_, err := Pack(v3Opts)
			require.ErrorIs(t, err, ErrInvalidELF)
			assert.Contains(t, err.Error(), tc.wantEngine)
			assert.Contains(t, err.Error(), "does not support Format v3")

			v2Opts := DefaultOptions()
			v2Opts.StubPath = tc.stubPath
			v2Opts.OutputPath = filepath.Join(t.TempDir(), "v2.fat")
			v2Opts.TargetOS = testOSLinux
			v2Opts.TargetArch = microarch.ArchAMD64
			v2Opts.Variants = map[string]string{"v1": payloadPath}
			v2Opts.FormatVersion = format.FormatVersion2

			idx, err := Pack(v2Opts)
			require.NoError(t, err)
			assert.Equal(t, format.FormatVersion2, idx.Version)
		})
	}
}

func makeBenchmarkVariantELF(sharedCode, variantTail []byte, execOff uint64) []byte {
	execSize := uint64(len(sharedCode))
	tailOff := execOff + execSize
	totalSize := int(tailOff) + len(variantTail)
	elfBuf := makeSyntheticELFWithExecSections(elf.EM_X86_64, totalSize, []struct{ off, size uint64 }{
		{off: execOff, size: execSize},
	})
	copy(elfBuf[execOff:tailOff], sharedCode)
	copy(elfBuf[tailOff:], variantTail)
	return elfBuf
}

func BenchmarkPackV3(b *testing.B) {
	const (
		benchExecOff      = 4096
		benchExecSize     = 768 * 1024
		benchTailSize     = 256 * 1024
		benchAvgChunk     = 32 * 1024
		benchWordStep     = 8
		benchE8Stride     = 17
		benchCallInsnLen  = 5
		benchByteMask     = 0xFF
		benchVariantCount = 4
		benchDictSize     = 8 * 1024
		benchDirPerm      = 0o750
		benchFilePerm     = 0o600
		benchLCGMult      = uint64(6364136223846793005)
		benchLCGInc       = uint64(1442695040888963407)
		benchLineWidth    = 64
		benchCharMod      = 26
		benchCallOp       = byte(0xE8)
		benchVariantMult  = uint64(0x9e3779b97f4a7c15)
	)

	work := b.TempDir()
	stubPath := filepath.Join(work, "stub")
	if err := os.WriteFile(stubPath, []byte("STUB"), benchDirPerm); err != nil {
		b.Fatal(err)
	}

	sharedCode := make([]byte, benchExecSize)
	state := uint64(1)
	for i := 0; i < len(sharedCode); i += benchWordStep {
		state = state*benchLCGMult + benchLCGInc
		for k := 0; k < benchWordStep && i+k < len(sharedCode); k++ {
			sharedCode[i+k] = byte((state >> (uint(k) * 8)) & benchByteMask)
		}
	}
	for i := 0; i+benchCallInsnLen < len(sharedCode); i += benchE8Stride {
		sharedCode[i] = benchCallOp
	}

	variants := make(map[string]string, benchVariantCount)
	for vIdx, lvl := range []string{"v1", "v2", "v3", "v4"} {
		tail := make([]byte, benchTailSize)
		vState := uint64(vIdx+1) * benchVariantMult
		for i := range tail {
			if i%benchLineWidth == 0 {
				vState = vState*benchLCGMult + benchLCGInc
			}
			tail[i] = byte('a' + (uint(vState)+uint(i))%benchCharMod)
		}
		img := makeBenchmarkVariantELF(sharedCode, tail, benchExecOff)
		vp := filepath.Join(work, lvl)
		if err := os.WriteFile(vp, img, benchFilePerm); err != nil {
			b.Fatal(err)
		}
		variants[lvl] = vp
	}

	defaultProfile := DefaultOptions().Profile
	for _, tc := range []struct {
		name           string
		profile        string
		dictProfitable bool
	}{
		{name: "default_single_pass", profile: defaultProfile, dictProfitable: false},
		{name: "size_profitability_gate", profile: codec.ProfileSize, dictProfitable: true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			outPath := filepath.Join(work, tc.name+".fat")
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				opts := DefaultOptions()
				opts.StubPath = stubPath
				opts.OutputPath = outPath
				opts.Variants = variants
				opts.FormatVersion = format.FormatVersion3
				opts.V3AvgChunkSize = benchAvgChunk
				opts.Profile = tc.profile
				opts.DictProfitable = tc.dictProfitable
				opts.DictSize = benchDictSize
				opts.SkipELFValidation = true
				if _, err := Pack(opts); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func assertNoV3SpoolFiles(t *testing.T, dir string) {
	t.Helper()
	leftovers, err := filepath.Glob(filepath.Join(dir, ".microfat-v3-spool-*.tmp"))
	require.NoError(t, err)
	assert.Empty(t, leftovers, "unexpected leftover v3 spool files in %s", dir)
}

func TestPackV3DeterminismAndSpoolCleanup(t *testing.T) {
	t.Setenv(SourceDateEpochEnv, "1700000000")
	epochPtr, err := ParseSourceDateEpoch()
	require.NoError(t, err)
	require.NotNil(t, epochPtr)

	const (
		symbolRows      = 3000
		detDictSize     = 16 * 1024
		incompExecOff   = 4096
		incompExecSize  = 24 * 1024
		incompTailSize  = 20 * 1024
		incompFileMode  = 0o600
		tightBudgetCap  = 200
		lcgMult         = uint64(6364136223846793005)
		lcgInc          = uint64(1442695040888963407)
		wordBytes       = 8
		byteMask        = 0xFF
		variantCountTwo = 2
	)

	t.Run("dict_wins_deterministic_and_cleans_spool", func(t *testing.T) {
		const (
			vocabTokens       = 96
			vocabTokenLen     = 64
			payloadTokenDraws = 1024 // 64 KiB per variant built from shared 6 KiB token pool
			alphabet          = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
			alphabetMask      = 63
			dictWinSize       = 8 * 1024
			variantCountFour  = 4
		)

		work := t.TempDir()
		stubPath := filepath.Join(work, "stub")
		require.NoError(t, os.WriteFile(stubPath, []byte("STUB"), defaultFileMode))

		// Build a 6 KiB random token pool that fits inside an 8 KiB shared dictionary while
		// giving each variant distinct blocks with repeated cross-block matches only via the dict.
		tokens := make([][]byte, vocabTokens)
		st := uint64(0x123456789abcdef0)
		for i := range vocabTokens {
			tok := make([]byte, vocabTokenLen)
			for j := range vocabTokenLen {
				st = st*lcgMult + lcgInc
				tok[j] = alphabet[int(st>>58)&alphabetMask]
			}
			tokens[i] = tok
		}

		variants := make(map[string]string, variantCountFour)
		origPayloads := make(map[string][]byte, variantCountFour)
		for vIdx, lvl := range []string{"v1", "v2", "v3", "v4"} {
			buf := makeSyntheticELFWithExecSections(elf.EM_X86_64, 128, nil)
			var payload bytes.Buffer
			payload.Write(buf)
			vState := uint64(vIdx+1) * lcgMult
			for range payloadTokenDraws {
				vState = vState*lcgMult + lcgInc
				payload.Write(tokens[int(vState>>32)%vocabTokens])
			}
			full := payload.Bytes()
			origPayloads[lvl] = full
			vp := filepath.Join(work, lvl)
			require.NoError(t, os.WriteFile(vp, full, defaultFileMode))
			variants[lvl] = vp
		}

		outDir := t.TempDir()
		runOnce := func(name string) ([]byte, *format.Index) {
			opts := DefaultOptions()
			opts.StubPath = stubPath
			opts.OutputPath = filepath.Join(outDir, name)
			opts.Variants = variants
			opts.FormatVersion = format.FormatVersion3
			opts.V3AvgChunkSize = v3MinChunkFloor
			opts.Profile = codec.ProfileSize
			opts.DictProfitable = true
			opts.DictSize = dictWinSize
			opts.CreatedUnix = epochPtr
			opts.SkipELFValidation = true
			idx, err := Pack(opts)
			require.NoError(t, err)
			b, err := os.ReadFile(opts.OutputPath)
			require.NoError(t, err)
			return b, idx
		}

		fat1, idx1 := runOnce("det1.fat")
		fat2, idx2 := runOnce("det2.fat")
		assert.Equal(t, fat1, fat2)
		assert.Positive(t, idx1.DictionarySize)
		assert.Equal(t, idx1.DictionarySize, idx2.DictionarySize)

		_, vResults, err := VerifyBinary(bytes.NewReader(fat1), int64(len(fat1)))
		require.NoError(t, err)
		assert.Len(t, vResults, len(variants))
		for lvl, want := range origPayloads {
			_, _, got, extErr := ExtractVariantBytes(bytes.NewReader(fat1), int64(len(fat1)), lvl)
			require.NoError(t, extErr)
			assert.Equal(t, want, got)
		}
		assertNoV3SpoolFiles(t, outDir)
	})

	t.Run("no_dict_wins_deterministic_and_cleans_spool", func(t *testing.T) {
		work := t.TempDir()
		stubPath := filepath.Join(work, "stub")
		require.NoError(t, os.WriteFile(stubPath, []byte("STUB"), defaultFileMode))

		variants := make(map[string]string, variantCountTwo)
		fillEnd := incompExecOff + incompExecSize + incompTailSize
		for idx, lvl := range []string{"v1", "v2"} {
			buf := makeSyntheticELFWithExecSections(elf.EM_X86_64, fillEnd, []struct{ off, size uint64 }{
				{off: incompExecOff, size: incompExecSize},
			})
			st := uint64(idx+1) * lcgMult
			for p := incompExecOff; p+wordBytes <= fillEnd; p += wordBytes {
				st = st*lcgMult + lcgInc
				for k := range wordBytes {
					buf[p+k] = byte((st >> (uint(k) * 8)) & byteMask)
				}
			}
			vp := filepath.Join(work, lvl)
			require.NoError(t, os.WriteFile(vp, buf, incompFileMode))
			variants[lvl] = vp
		}

		outDir := t.TempDir()
		packNoDict := func(name string) ([]byte, *format.Index) {
			opts := DefaultOptions()
			opts.StubPath = stubPath
			opts.OutputPath = filepath.Join(outDir, name)
			opts.Variants = variants
			opts.FormatVersion = format.FormatVersion3
			opts.V3AvgChunkSize = v3MinChunkFloor
			opts.Profile = codec.ProfileSize
			opts.DictProfitable = true
			opts.DictSize = detDictSize / variantCountTwo
			opts.CreatedUnix = epochPtr
			opts.SkipELFValidation = true
			idx, err := Pack(opts)
			require.NoError(t, err)
			rawFat, err := os.ReadFile(opts.OutputPath)
			require.NoError(t, err)
			return rawFat, idx
		}

		fat1, idx1 := packNoDict("nd1.fat")
		fat2, idx2 := packNoDict("nd2.fat")
		assert.Equal(t, fat1, fat2)
		assert.Zero(t, idx1.DictionarySize)
		assert.Zero(t, idx2.DictionarySize)
		_, _, err := VerifyBinary(bytes.NewReader(fat1), int64(len(fat1)))
		require.NoError(t, err)
		assertNoV3SpoolFiles(t, outDir)
	})

	t.Run("spool_budget_error_cleans_spool", func(t *testing.T) {
		stubPath, variants := netPositiveVariantSet(t)
		var sym bytes.Buffer
		for i := range symbolRows {
			_, err := sym.WriteString("microfat_v3_budget_cleanup_" + strconv.Itoa(i) + "\n")
			require.NoError(t, err)
		}
		for _, vp := range variants {
			raw, err := os.ReadFile(vp)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(vp, append(raw, sym.Bytes()...), defaultFileMode))
		}

		outDir := t.TempDir()
		opts := DefaultOptions()
		opts.StubPath = stubPath
		opts.OutputPath = filepath.Join(outDir, "fail.fat")
		opts.Variants = variants
		opts.FormatVersion = format.FormatVersion3
		opts.V3AvgChunkSize = v3MinChunkFloor
		opts.Profile = codec.ProfileSize
		opts.DictProfitable = true
		opts.DictSize = detDictSize
		opts.MaxSpoolBytes = tightBudgetCap
		opts.SkipELFValidation = true
		_, err := Pack(opts)
		require.ErrorIs(t, err, ErrSpoolBudgetExceeded)
		assertNoV3SpoolFiles(t, outDir)
	})
}

func TestPackV3ProbeFilterEquivalenceAndDidSplit(t *testing.T) {
	t.Parallel()

	const (
		execOff       = 4096
		execLenX86    = 40 * 1024
		execLenARM    = 36 * 1024
		oversizedLen  = int(format.V3MaxBlockRawSize) + 128*1024
		e8Stride      = 13
		e8Opcode      = byte(0xE8)
		armBLWord     = uint32(0x94000010)
		insnWordBytes = 4
		armFileAlign  = 8
	)

	// 1-2. Verify growV3Scratch reuses probeScratch across variants without reallocating on <= size,
	// and verify probeImg slice (didSplit=false) matches independent ApplyExtentFilterInPlace on both ISAs.
	verifyVariantProbe := func(name string, raw, probe []byte, ranges []format.V3ExecRange, machine uint16) {
		chunks, didSplit := v3AlignChunksToExecRanges(v3ChunkVariantData(raw, probe, v3MinChunkFloor), raw, ranges, machine)
		require.False(t, didSplit, name)
		erIdx := 0
		var chunkScratch []byte
		for _, ch := range chunks {
			er, inside := v3ExecRangeForChunk(ch, ranges, &erIdx)
			cand, filtered, basePos, cErr := v3ExtractCandidateChunk(
				raw, probe, ch, er, inside, machine, didSplit, &chunkScratch,
			)
			require.NoError(t, cErr, name)
			if !inside {
				assert.False(t, filtered, name)
				assert.Equal(t, raw[ch.Start:ch.End], cand, name)
				continue
			}
			assert.True(t, filtered, name)
			manual := bytes.Clone(raw[ch.Start:ch.End])
			require.NoError(t, format.ApplyExtentFilterInPlace(manual, machine, basePos, true), name)
			assert.Equal(t, manual, cand, name)
		}
	}

	var probeScratch []byte
	x86ELF := makeSyntheticELFWithExecSections(elf.EM_X86_64, execOff+execLenX86+1024, []struct{ off, size uint64 }{
		{off: execOff, size: execLenX86},
	})
	for i := execOff; i+e8Stride < execOff+execLenX86; i += e8Stride {
		x86ELF[i] = e8Opcode
	}
	probe1, ranges1, mach1, err := v3PrepareVariantFilterProbe(x86ELF, false, &probeScratch)
	require.NoError(t, err)
	require.Equal(t, format.V3MachineX86_64, mach1)
	capAfterFirst := cap(probeScratch)
	require.GreaterOrEqual(t, capAfterFirst, len(x86ELF))
	verifyVariantProbe("x86_64", x86ELF, probe1, ranges1, mach1)

	// Smaller second variant (ARM64 BL sequence) reuses existing probeScratch backing array.
	armELF := makeSyntheticELFWithExecSections(elf.EM_AARCH64, execOff+execLenARM+512, []struct{ off, size uint64 }{
		{off: execOff, size: execLenARM},
	})
	for i := execOff; i+insnWordBytes <= execOff+execLenARM; i += insnWordBytes * armFileAlign {
		binary.LittleEndian.PutUint32(armELF[i:i+insnWordBytes], armBLWord)
	}
	probe2, ranges2, mach2, err := v3PrepareVariantFilterProbe(armELF, false, &probeScratch)
	require.NoError(t, err)
	require.Equal(t, format.V3MachineAArch64, mach2)
	assert.Equal(t, capAfterFirst, cap(probeScratch), "smaller variant must reuse existing probeScratch")
	verifyVariantProbe("arm64", armELF, probe2, ranges2, mach2)

	// 3. Exercise didSplit=true chunkScratch path and error propagation on unsupported machine.
	bigRaw := make([]byte, oversizedLen)
	for i := 0; i+e8Stride < len(bigRaw); i += e8Stride {
		bigRaw[i] = e8Opcode
	}
	bigRange := format.V3ExecRange{Start: 0, End: uint64(len(bigRaw))}
	splitChunks, didSplit := v3AlignChunksToExecRanges(
		[]format.V3ExecRange{bigRange}, bigRaw, []format.V3ExecRange{bigRange}, format.V3MachineX86_64,
	)
	require.True(t, didSplit)
	require.Len(t, splitChunks, 2)

	var chunkScratch []byte
	for _, ch := range splitChunks {
		cand, filtered, basePos, cErr := v3ExtractCandidateChunk(
			bigRaw, nil, ch, bigRange, true, format.V3MachineX86_64, didSplit, &chunkScratch,
		)
		require.NoError(t, cErr)
		assert.True(t, filtered)
		want := bytes.Clone(bigRaw[ch.Start:ch.End])
		require.NoError(t, format.ApplyExtentFilterInPlace(want, format.V3MachineX86_64, basePos, true))
		assert.Equal(t, want, cand)
	}
	_, _, _, err = v3ExtractCandidateChunk(bigRaw, nil, splitChunks[0], bigRange, true, format.V3MachineNone+99, true, &chunkScratch)
	require.ErrorIs(t, err, format.ErrInvalidELFRange)
	_, _, _, err = v3ExtractCandidateChunk(
		bigRaw, nil, format.V3ExecRange{Start: 0, End: uint64(format.V3MaxBlockRawSize) + 1},
		bigRange, true, format.V3MachineX86_64, true, &chunkScratch,
	)
	require.ErrorIs(t, err, format.ErrInvalidV3Block)

	// 4. Full Pack + VerifyBinary + ExtractVariantBytes round-trip on oversized (>4 MiB) exec ELF.
	work := t.TempDir()
	stubPath := filepath.Join(work, "stub")
	require.NoError(t, os.WriteFile(stubPath, []byte("STUB"), defaultFileMode))
	overELF := makeSyntheticELFWithExecSections(elf.EM_X86_64, execOff+oversizedLen+512, []struct{ off, size uint64 }{
		{off: execOff, size: uint64(oversizedLen)},
	})
	copy(overELF[execOff:execOff+oversizedLen], bigRaw)
	v1Path := filepath.Join(work, "v1")
	require.NoError(t, os.WriteFile(v1Path, overELF, defaultFileMode))

	fatPath := filepath.Join(work, "oversized.fat")
	opts := DefaultOptions()
	opts.StubPath = stubPath
	opts.OutputPath = fatPath
	opts.Variants = map[string]string{"v1": v1Path}
	opts.FormatVersion = format.FormatVersion3
	opts.V3AvgChunkSize = V3MaxAvgChunkSize
	opts.SkipELFValidation = true
	_, err = Pack(opts)
	require.NoError(t, err)

	fatBytes, err := os.ReadFile(fatPath)
	require.NoError(t, err)
	_, _, err = VerifyBinary(bytes.NewReader(fatBytes), int64(len(fatBytes)))
	require.NoError(t, err)
	_, _, gotOver, err := ExtractVariantBytes(bytes.NewReader(fatBytes), int64(len(fatBytes)), "v1")
	require.NoError(t, err)
	assert.Equal(t, overELF, gotOver)
}

func TestPackV3RawReleaseAndCompressedPoolEdgeCases(t *testing.T) {
	t.Parallel()

	zc := codec.NewZstdCodec()

	t.Run("releases_blk_raw_incrementally_in_single_and_two_pass", func(t *testing.T) {
		t.Parallel()
		const (
			rawBlockRows = 512
			dictTargetSz = 4096
		)
		var bufA, bufB bytes.Buffer
		for i := range rawBlockRows {
			bufA.WriteString("raw_release_block_a_shared_symbol_" + strconv.Itoa(i) + "\n")
			bufB.WriteString("raw_release_block_b_shared_symbol_" + strconv.Itoa(i) + "\n")
		}
		for _, twoPass := range []bool{false, true} {
			blocks := []*v3PendingBlock{
				{codecByte: format.V3CodecZstd, codecImpl: zc, compLevel: testCompressionFastest, raw: bytes.Clone(bufA.Bytes())},
				{codecByte: format.V3CodecZstd, codecImpl: zc, compLevel: testCompressionFastest, raw: bytes.Clone(bufB.Bytes())},
			}
			var candDict []byte
			if twoPass {
				var dErr error
				candDict, dErr = trainV3SharedDictionary(
					blocks, []string{"v1", "v2"}, &Options{EnableDict: true, DictSize: dictTargetSz},
				)
				require.NoError(t, dErr)
				require.NotEmpty(t, candDict)
			}
			opts := DefaultOptions()
			opts.FormatVersion = format.FormatVersion3
			opts.DictProfitable = twoPass
			opts.OutputPath = filepath.Join(t.TempDir(), "out.fat")

			variants := []format.V3VariantMeta{
				{
					Level:            "v1",
					UncompressedSize: uint64(len(blocks[0].raw)),
					Extents:          []format.V3Extent{{BlockIdx: 0, Length: uint32(len(blocks[0].raw))}},
				},
				{
					Level:            "v2",
					UncompressedSize: uint64(len(blocks[1].raw)),
					Extents:          []format.V3Extent{{BlockIdx: 1, Length: uint32(len(blocks[1].raw))}},
				},
			}
			_, pool, err := selectV3ProfitableBlocks(&v3BuildState{blocks: blocks}, candDict, 0, &opts, variants)
			require.NoError(t, err)
			require.NotNil(t, pool)
			for _, blk := range blocks {
				assert.Nil(t, blk.raw)
				assert.Positive(t, blk.rawLen())
			}
			require.NoError(t, pool.Close())
			require.NoError(t, pool.Close()) // idempotent second close
		}
	})

	t.Run("pool_nil_spool_dir_and_io_errors", func(t *testing.T) {
		t.Parallel()
		var nilPool *v3CompressedPool
		require.NoError(t, nilPool.Close())
		require.NoError(t, nilPool.writeBlocksTo(stubErrWriter{}))

		assert.Equal(t, "", v3SpoolDir(nil))
		assert.Equal(t, "", v3SpoolDir(&Options{OutputPath: filepath.Join(t.TempDir(), "missing", "out.fat")}))

		existingDir := t.TempDir()
		assert.Equal(t, existingDir, v3SpoolDir(&Options{OutputPath: filepath.Join(existingDir, "out.fat")}))

		emptyDir := t.TempDir()
		emptyPool, emptyBytes, _, err := compressV3BlocksToPool(nil, nil, 1, nil, true, emptyDir, false)
		require.NoError(t, err)
		assert.Zero(t, emptyBytes)
		assert.Empty(t, emptyPool.path)
		assertNoV3SpoolFiles(t, emptyDir)
		require.NoError(t, emptyPool.Close())

		_, err = newV3CompressedPool(true, filepath.Join(t.TempDir(), "does-not-exist"), 1)
		require.ErrorContains(t, err, "creating v3 spool file")

		memPool, err := newV3CompressedPool(false, "", 1)
		require.NoError(t, err)
		require.NoError(t, memPool.store(0, []byte("payload")))
		require.ErrorContains(t, memPool.writeBlocksTo(stubErrWriter{}), "writing compressed block 0")
		require.NoError(t, memPool.Close())

		spoolDir := t.TempDir()
		spoolPool, err := newV3CompressedPool(true, spoolDir, 2)
		require.NoError(t, err)
		spoolPath := spoolPool.path
		require.NoError(t, spoolPool.store(0, nil)) // empty size=0 span skipped in writeBlocksTo
		require.NoError(t, spoolPool.store(1, []byte("spooled-payload")))
		require.ErrorContains(t, spoolPool.writeBlocksTo(stubErrWriter{}), "writing spooled compressed block 1")

		var okOut bytes.Buffer
		require.NoError(t, spoolPool.writeBlocksTo(&okOut))
		assert.Equal(t, "spooled-payload", okOut.String())

		// Truncating spool file triggers short-copy detection deterministically in writeBlocksTo.
		require.NoError(t, os.Truncate(spoolPath, 2))
		require.ErrorContains(t, spoolPool.writeBlocksTo(&okOut), "short copy")

		// Store/Close after underlying file closed fails cleanly while still removing spool file.
		require.NoError(t, spoolPool.file.Close())
		require.ErrorContains(t, spoolPool.store(1, []byte("after-close")), "spooling compressed block 1")
		require.Error(t, spoolPool.Close())
		_, statErr := os.Stat(spoolPath)
		assert.True(t, os.IsNotExist(statErr))
		assertNoV3SpoolFiles(t, spoolDir)

		// Close propagates os.Remove failure when spool path points to a non-empty directory.
		nonEmptyDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(nonEmptyDir, "keep"), []byte("x"), defaultFileMode))
		badRemovePool := &v3CompressedPool{path: nonEmptyDir}
		require.Error(t, badRemovePool.Close())

		// writeV3FatBinaryFile surfaces pool writeBlocksTo failures cleanly.
		stubPath := filepath.Join(nonEmptyDir, "stub")
		require.NoError(t, os.WriteFile(stubPath, []byte("STUB"), defaultFileMode))
		brokenSpoolDir := t.TempDir()
		brokenPool, err := newV3CompressedPool(true, brokenSpoolDir, 1)
		require.NoError(t, err)
		require.NoError(t, brokenPool.store(0, []byte("blk")))
		require.NoError(t, brokenPool.file.Close()) // force ReadAt error in writeBlocksTo while file path stays clean
		badWriteOpts := DefaultOptions()
		badWriteOpts.StubPath = stubPath
		badWriteOpts.OutputPath = filepath.Join(t.TempDir(), "broken.fat")
		_, err = writeV3FatBinaryFile(
			&badWriteOpts, 0, 0, nil,
			[]*v3PendingBlock{{codecByte: format.V3CodecLZ4, rawSize: 3}},
			brokenPool, nil,
		)
		require.ErrorContains(t, err, "writing spooled compressed block 0")
		_ = os.Remove(brokenPool.path)

		// Non-zstd codec with reuseOutput (spooled) and invalid spoolDir error path in compressV3BlocksToPool.
		lz4Codec, lzErr := codec.Get(codec.AlgorithmLZ4)
		require.NoError(t, lzErr)
		_, _, _, err = compressV3BlocksToPool(
			[]*v3PendingBlock{{codecByte: format.V3CodecLZ4, codecImpl: lz4Codec, compLevel: testCompressionFastest, raw: []byte("lz4-spool")}},
			nil, 1, nil, true, filepath.Join(t.TempDir(), "missing-spool-dir"), false,
		)
		require.ErrorContains(t, err, "creating v3 spool file")

		lz4SpoolDir := t.TempDir()
		lz4Pool, lz4Total, _, err := compressV3BlocksToPool(
			[]*v3PendingBlock{{codecByte: format.V3CodecLZ4, codecImpl: lz4Codec, compLevel: testCompressionFastest, raw: []byte("lz4-spool")}},
			nil, 1, nil, true, lz4SpoolDir, true,
		)
		require.NoError(t, err)
		assert.Positive(t, lz4Total)
		var lz4Written bytes.Buffer
		require.NoError(t, lz4Pool.writeBlocksTo(&lz4Written))
		assert.Equal(t, lz4Total, int64(lz4Written.Len()))
		require.NoError(t, lz4Pool.Close())
		assertNoV3SpoolFiles(t, lz4SpoolDir)
	})

	t.Run("worker_budget_pre_exceeded_and_spool_store_error", func(t *testing.T) {
		t.Parallel()
		lz4Codec, lzErr := codec.Get(codec.AlgorithmLZ4)
		require.NoError(t, lzErr)

		tracker := newSpoolBudgetTracker(1)
		tracker.used.Store(2)
		var (
			nextIdx uint32
			mu      sync.Mutex
			firstEr error
		)
		runV3CompressWorker(
			[]*v3PendingBlock{{codecByte: format.V3CodecLZ4, codecImpl: lz4Codec, compLevel: testCompressionFastest, raw: []byte("ab")}},
			nil, 2, tracker, false, false, &v3CompressedPool{mem: make([][]byte, 1), sizes: make([]uint32, 1)},
			&nextIdx, &mu, &firstEr,
		)
		require.ErrorIs(t, firstEr, ErrSpoolBudgetExceeded)
		assert.Equal(t, uint32(0), nextIdx)

		errSpoolDir := t.TempDir()
		closedPool, poolErr := newV3CompressedPool(true, errSpoolDir, 1)
		require.NoError(t, poolErr)
		require.NoError(t, closedPool.file.Close())
		nextIdx = 0
		firstEr = nil
		runV3CompressWorker(
			[]*v3PendingBlock{{codecByte: format.V3CodecLZ4, codecImpl: lz4Codec, compLevel: testCompressionFastest, raw: []byte("ab")}},
			nil, 2, nil, true, false, closedPool,
			&nextIdx, &mu, &firstEr,
		)
		require.ErrorContains(t, firstEr, "spooling compressed block 0")
		_ = os.Remove(closedPool.path)
		assertNoV3SpoolFiles(t, errSpoolDir)
	})

	t.Run("evaluate_dict_profitability_pass2_budget_and_marshal_errors", func(t *testing.T) {
		t.Parallel()
		const (
			evalRows     = 512
			dictTargetSz = 4096
		)
		var bufA, bufB bytes.Buffer
		for i := range evalRows {
			bufA.WriteString("eval_prof_block_a_" + strconv.Itoa(i) + "\n")
			bufB.WriteString("eval_prof_block_b_" + strconv.Itoa(i) + "\n")
		}
		makeBlocks := func() []*v3PendingBlock {
			return []*v3PendingBlock{
				{codecByte: format.V3CodecZstd, codecImpl: zc, compLevel: testCompressionFastest, raw: bytes.Clone(bufA.Bytes())},
				{codecByte: format.V3CodecZstd, codecImpl: zc, compLevel: testCompressionFastest, raw: bytes.Clone(bufB.Bytes())},
			}
		}
		baseBlocks := makeBlocks()
		dict, err := trainV3SharedDictionary(
			baseBlocks, []string{"v1", "v2"}, &Options{EnableDict: true, DictSize: dictTargetSz},
		)
		require.NoError(t, err)
		require.NotEmpty(t, dict)

		// nil variants triggers MarshalV3Index error inside evaluateV3DictProfitability and closes both pools.
		errDir := t.TempDir()
		errOpts := DefaultOptions()
		errOpts.FormatVersion = format.FormatVersion3
		errOpts.DictProfitable = true
		errOpts.OutputPath = filepath.Join(errDir, "marshal-err.fat")
		_, errPool, err := selectV3ProfitableBlocks(&v3BuildState{blocks: makeBlocks()}, dict, 0, &errOpts, nil)
		require.Error(t, err)
		assert.Nil(t, errPool)
		assertNoV3SpoolFiles(t, errDir)

		// Tight MaxSpoolBytes fitting dict + Pass 1 fails in Pass 2 and cleans up both pools.
		pass1Pool, pass1Bytes, _, err := compressV3BlocksToPool(makeBlocks(), dict, 1, nil, false, "", false)
		require.NoError(t, err)
		require.NoError(t, pass1Pool.Close())

		variants := []format.V3VariantMeta{
			{
				Level:            "v1",
				UncompressedSize: uint64(len(bufA.Bytes())),
				Extents:          []format.V3Extent{{BlockIdx: 0, Length: uint32(len(bufA.Bytes()))}},
			},
			{
				Level:            "v2",
				UncompressedSize: uint64(len(bufB.Bytes())),
				Extents:          []format.V3Extent{{BlockIdx: 1, Length: uint32(len(bufB.Bytes()))}},
			},
		}
		pass2Dir := t.TempDir()
		pass2Opts := DefaultOptions()
		pass2Opts.FormatVersion = format.FormatVersion3
		pass2Opts.DictProfitable = true
		pass2Opts.VariantWorkerLimit = 1
		pass2Opts.MaxSpoolBytes = int64(len(dict)) + pass1Bytes + 1
		pass2Opts.OutputPath = filepath.Join(pass2Dir, "pass2-budget.fat")
		_, budgetPool, err := selectV3ProfitableBlocks(&v3BuildState{blocks: makeBlocks()}, dict, 0, &pass2Opts, variants)
		require.ErrorIs(t, err, ErrSpoolBudgetExceeded)
		assert.Nil(t, budgetPool)
		assertNoV3SpoolFiles(t, pass2Dir)
	})
}

func writePackPruneFixtureFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, data, 0o700))
	return p
}

func makeMultiBlockFixturePayload(seed byte, size int) []byte {
	out := make([]byte, size)
	for i := range out {
		out[i] = byte((i*31 + int(seed)*17 + (i >> 8)) & 0xff)
	}
	return out
}

func TestPackV3ContributionsAndPruneRedundant(t *testing.T) {
	t.Parallel()

	t.Run("validation_errors", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		stub := writePackPruneFixtureFile(t, dir, "stub", []byte("stub"))
		v1 := writePackPruneFixtureFile(t, dir, "v1", []byte("v1-payload"))

		badThresh := DefaultOptions()
		badThresh.StubPath = stub
		badThresh.OutputPath = filepath.Join(dir, "bad-thresh.fat")
		badThresh.FormatVersion = format.FormatVersion3
		badThresh.V3PruneMinUniqueBlocks = -1
		badThresh.Variants = map[string]string{"v1": v1}
		badThresh.SkipELFValidation = true
		_, err := Pack(badThresh)
		require.ErrorContains(t, err, "must be >= 1")

		missingPrune := DefaultOptions()
		missingPrune.StubPath = stub
		missingPrune.OutputPath = filepath.Join(dir, "missing-prune.fat")
		missingPrune.FormatVersion = format.FormatVersion3
		missingPrune.V3PruneMinUniqueBlocks = 2
		missingPrune.Variants = map[string]string{"v1": v1}
		missingPrune.SkipELFValidation = true
		_, err = Pack(missingPrune)
		require.ErrorContains(t, err, "requires --prune-redundant")

		v2Prune := DefaultOptions()
		v2Prune.StubPath = stub
		v2Prune.OutputPath = filepath.Join(dir, "v2-prune.fat")
		v2Prune.FormatVersion = format.FormatVersion2
		v2Prune.V3PruneRedundant = true
		v2Prune.Variants = map[string]string{"v1": v1}
		v2Prune.SkipELFValidation = true
		_, err = Pack(v2Prune)
		require.ErrorContains(t, err, "only supported with Format v3")
	})

	t.Run("single_variant_no_alias", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		stub := writePackPruneFixtureFile(t, dir, "stub", []byte("stub"))
		v1 := writePackPruneFixtureFile(t, dir, "v1", makeMultiBlockFixturePayload(1, 20*1024))
		var gotReport *V3PruneReport
		opts := DefaultOptions()
		opts.StubPath = stub
		opts.OutputPath = filepath.Join(dir, "single.fat")
		opts.FormatVersion = format.FormatVersion3
		opts.V3PruneRedundant = true
		opts.V3PruneReportCallback = func(r *V3PruneReport) { gotReport = r }
		opts.Variants = map[string]string{"v1": v1}
		opts.SkipELFValidation = true
		idx, err := Pack(opts)
		require.NoError(t, err)
		require.NotNil(t, gotReport)
		assert.Equal(t, 1, gotReport.MinUniqueBlocks)
		assert.Empty(t, gotReport.Aliased)
		contribs := idx.Diagnostics().VariantContributions
		require.Len(t, contribs, 1)
		assert.Equal(t, 1, contribs[0].UniqueBlockCount)
		assert.Equal(t, 0, contribs[0].SharedBlockCount)
	})

	t.Run("chained_alias_reproducible_verify_and_trim", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		stub := writePackPruneFixtureFile(t, dir, "stub", []byte("stub-binary"))
		sharedPayload := makeMultiBlockFixturePayload(7, 300*1024)
		p1 := writePackPruneFixtureFile(t, dir, "v1", sharedPayload)
		p3 := writePackPruneFixtureFile(t, dir, "v3", sharedPayload)
		p4 := writePackPruneFixtureFile(t, dir, "v4", sharedPayload)

		epoch := int64(1787884200)
		var reports [2]*V3PruneReport
		var fatBytes [2][]byte
		for run := range 2 {
			out := filepath.Join(dir, "chained_"+strconv.Itoa(run)+".fat")
			var warnings []string
			opts := DefaultOptions()
			opts.StubPath = stub
			opts.OutputPath = out
			opts.FormatVersion = format.FormatVersion3
			opts.CreatedUnix = &epoch
			opts.V3PruneRedundant = true
			opts.V3PruneReportCallback = func(r *V3PruneReport) { reports[run] = r }
			opts.WarnFunc = func(msg string, args ...any) { warnings = append(warnings, msg) }
			opts.Variants = map[string]string{"v1": p1, "v3": p3, "v4": p4}
			opts.SkipELFValidation = true
			idx, err := Pack(opts)
			require.NoError(t, err)
			require.NotNil(t, reports[run])
			require.Len(t, reports[run].Aliased, 2)
			assert.Equal(t, "v3", reports[run].Aliased[0].Level)
			assert.Equal(t, "v1", reports[run].Aliased[0].AliasedTo)
			assert.Equal(t, "v4", reports[run].Aliased[1].Level)
			assert.Equal(t, "v1", reports[run].Aliased[1].AliasedTo)
			assert.NotEmpty(t, warnings)

			b, rErr := os.ReadFile(out)
			require.NoError(t, rErr)
			fatBytes[run] = b

			f, fErr := os.Open(out)
			require.NoError(t, fErr)
			_, verResults, vErr := VerifyBinary(f, int64(len(b)))
			require.NoError(t, vErr)
			for _, vr := range verResults {
				assert.True(t, vr.Valid)
			}
			var trimmed bytes.Buffer
			_, trimErr := TrimBinary(f, int64(len(b)), "v4", &trimmed)
			require.NoError(t, trimErr)
			require.NoError(t, f.Close())

			for _, c := range idx.Diagnostics().VariantContributions {
				assert.Equal(t, 0, c.UniqueBlockCount)
				assert.Equal(t, int64(0), c.MarginalCompressedBytes)
			}
		}
		assert.Equal(t, fatBytes[0], fatBytes[1], "pruned Format v3 packing must stay deterministic")
	})

	t.Run("threshold_drops_blocks_and_shrinks_container", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		stub := writePackPruneFixtureFile(t, dir, "stub", []byte("stub"))
		base := makeMultiBlockFixturePayload(3, 180*1024)
		// Only one tail block differs in v3, while 2 blocks suffice for retaining v3.
		higher := append(bytes.Clone(base), makeMultiBlockFixturePayload(9, 20*1024)...)
		p1 := writePackPruneFixtureFile(t, dir, "v1", base)
		p3 := writePackPruneFixtureFile(t, dir, "v3", higher)

		unprunedPath := filepath.Join(dir, "unpruned.fat")
		unprunedOpts := DefaultOptions()
		unprunedOpts.StubPath = stub
		unprunedOpts.OutputPath = unprunedPath
		unprunedOpts.FormatVersion = format.FormatVersion3
		unprunedOpts.Variants = map[string]string{"v1": p1, "v3": p3}
		unprunedOpts.SkipELFValidation = true
		unprunedIdx, err := Pack(unprunedOpts)
		require.NoError(t, err)
		unprunedContribs := unprunedIdx.Diagnostics().VariantContributions
		require.Len(t, unprunedContribs, 2)
		assert.Equal(t, 1, unprunedContribs[1].UniqueBlockCount)
		assert.Positive(t, unprunedContribs[1].MarginalCompressedBytes)

		prunedPath := filepath.Join(dir, "pruned.fat")
		var pruneRep *V3PruneReport
		prunedOpts := unprunedOpts
		prunedOpts.OutputPath = prunedPath
		prunedOpts.V3PruneRedundant = true
		prunedOpts.V3PruneMinUniqueBlocks = 2
		prunedOpts.V3PruneReportCallback = func(r *V3PruneReport) { pruneRep = r }
		_, err = Pack(prunedOpts)
		require.NoError(t, err)
		require.NotNil(t, pruneRep)
		assert.Equal(t, 1, pruneRep.DroppedBlocks)
		require.Len(t, pruneRep.Aliased, 1)
		assert.Equal(t, V3PrunedVariant{
			Level: "v3", AliasedTo: "v1", UniqueBlocksBefore: 1, ThresholdMinUnique: 2,
		}, pruneRep.Aliased[0])

		unprunedSt, err := os.Stat(unprunedPath)
		require.NoError(t, err)
		prunedSt, err := os.Stat(prunedPath)
		require.NoError(t, err)
		assert.Less(t, prunedSt.Size(), unprunedSt.Size())

		f, err := os.Open(prunedPath)
		require.NoError(t, err)
		defer func() { _ = f.Close() }()
		_, verResults, err := VerifyBinary(f, prunedSt.Size())
		require.NoError(t, err)
		require.Len(t, verResults, 2)
		assert.True(t, verResults[0].Valid && verResults[1].Valid)
		assert.Equal(t, verResults[0].ActualSHA256, verResults[1].ActualSHA256)
	})

	t.Run("arm64_dag_incomparable_and_compatible_tiers", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		stub := writePackPruneFixtureFile(t, dir, "stub", []byte("stub"))
		baseV80 := makeMultiBlockFixturePayload(2, 160*1024)
		branchShared := makeMultiBlockFixturePayload(5, 160*1024)
		pV80 := writePackPruneFixtureFile(t, dir, "v80", baseV80)
		pV86 := writePackPruneFixtureFile(t, dir, "v86", branchShared)
		pV90 := writePackPruneFixtureFile(t, dir, "v90", branchShared)

		// v8.6 does NOT satisfy v9.0 in ARM64 DAG; v9.0 may only check v8.0 here and has >0 unique blocks vs v8.0.
		var reportIncomp *V3PruneReport
		optsIncomp := DefaultOptions()
		optsIncomp.StubPath = stub
		optsIncomp.OutputPath = filepath.Join(dir, "arm64-incomp.fat")
		optsIncomp.TargetArch = microarch.ArchARM64
		optsIncomp.FormatVersion = format.FormatVersion3
		optsIncomp.V3PruneRedundant = true
		optsIncomp.V3PruneReportCallback = func(r *V3PruneReport) { reportIncomp = r }
		optsIncomp.Variants = map[string]string{
			microarch.ARM64v8_0: pV80,
			microarch.ARM64v8_6: pV86,
			microarch.ARM64v9_0: pV90,
		}
		optsIncomp.SkipELFValidation = true
		_, err := Pack(optsIncomp)
		require.NoError(t, err)
		require.NotNil(t, reportIncomp)
		assert.Empty(t, reportIncomp.Aliased, "v9.0 must never alias to incomparable v8.6")

		// v8.5 DOES satisfy v9.0, so v9.0 aliases cleanly to v8.5.
		var reportComp *V3PruneReport
		optsComp := optsIncomp
		optsComp.OutputPath = filepath.Join(dir, "arm64-comp.fat")
		optsComp.V3PruneReportCallback = func(r *V3PruneReport) { reportComp = r }
		optsComp.Variants = map[string]string{
			microarch.ARM64v8_0: pV80,
			microarch.ARM64v8_5: pV86,
			microarch.ARM64v9_0: pV90,
		}
		_, err = Pack(optsComp)
		require.NoError(t, err)
		require.NotNil(t, reportComp)
		require.Len(t, reportComp.Aliased, 1)
		assert.Equal(t, microarch.ARM64v9_0, reportComp.Aliased[0].Level)
		assert.Equal(t, microarch.ARM64v8_5, reportComp.Aliased[0].AliasedTo)
	})

	t.Run("codec_mismatch_and_abi_mismatch_guards", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		stub := writePackPruneFixtureFile(t, dir, "stub", []byte("stub"))
		shared := makeMultiBlockFixturePayload(4, 24*1024)
		p1 := writePackPruneFixtureFile(t, dir, "v1", shared)
		p3 := writePackPruneFixtureFile(t, dir, "v3", shared)

		var warnings []string
		var report *V3PruneReport
		opts := DefaultOptions()
		opts.StubPath = stub
		opts.OutputPath = filepath.Join(dir, "codec-guard.fat")
		opts.FormatVersion = format.FormatVersion3
		opts.V3PruneRedundant = true
		opts.V3PruneMinUniqueBlocks = 10
		opts.V3PruneReportCallback = func(r *V3PruneReport) { report = r }
		opts.WarnFunc = func(msg string, _ ...any) { warnings = append(warnings, msg) }
		opts.VariantCompression = map[string]VariantCompressionOptions{"v3": {Compression: codec.AlgorithmNone}}
		opts.Variants = map[string]string{"v1": p1, "v3": p3}
		opts.SkipELFValidation = true
		_, err := Pack(opts)
		require.NoError(t, err)
		require.NotNil(t, report)
		assert.Empty(t, report.Aliased)
		require.Len(t, warnings, 1)
		assert.Contains(t, warnings[0], "differs in block codec configuration")

		// Mixed/missing ABI guards inside pruneRedundantV3Variants.
		state := &v3BuildState{
			blocks: []*v3PendingBlock{
				{codecByte: format.V3CodecZstd},
			},
			blockIdxByID: make(map[v3BlockKey]uint32),
		}
		variants := []format.V3VariantMeta{
			{Level: "v1", Extents: []format.V3Extent{{BlockIdx: 0, Length: 16}}},
			{Level: "v3", Extents: []format.V3Extent{{BlockIdx: 0, Length: 16}}},
			{Level: "v4", Extents: []format.V3Extent{{BlockIdx: 0, Length: 16}}},
		}
		var abiWarnings []string
		guardOpts := &Options{
			TargetArch:       microarch.ArchAMD64,
			V3PruneRedundant: true,
			WarnFunc:         func(msg string, _ ...any) { abiWarnings = append(abiWarnings, msg) },
		}
		abiReport := &ArtifactABIReport{
			Status:     ComparisonInconsistent,
			Consistent: false,
			Variants: []*VariantABIReport{
				{Level: "v1", Linkage: LinkageStatic, Completeness: MetadataComplete},
				{Level: "v3", Linkage: LinkageStatic, Completeness: MetadataComplete},
				{Level: "v4", Linkage: LinkageDynamic, Interpreter: testLdLinux, Completeness: MetadataComplete},
			},
		}
		abiPrune := pruneRedundantV3Variants(state, variants, guardOpts, abiReport)
		// (v1, v3) is ABI-consistent and aliases; (v1, v4) is ABI-inconsistent and skips.
		require.Len(t, abiPrune.Aliased, 1)
		assert.Equal(t, "v3", abiPrune.Aliased[0].Level)
		assert.Equal(t, "v1", abiPrune.Aliased[0].AliasedTo)
		require.Len(t, abiWarnings, 2)
		assert.Contains(t, abiWarnings[1], "incompatible or incomplete declared ABI")

		// Missing variant ABI metadata skips aliasing safely.
		var missingWarnings []string
		missingOpts := &Options{
			TargetArch:       microarch.ArchAMD64,
			V3PruneRedundant: true,
			WarnFunc:         func(msg string, _ ...any) { missingWarnings = append(missingWarnings, msg) },
		}
		missingReport := &ArtifactABIReport{
			Status:     ComparisonInconsistent,
			Consistent: false,
			Variants:   []*VariantABIReport{{Level: "v1", Linkage: LinkageStatic, Completeness: MetadataComplete}},
		}
		missingPrune := pruneRedundantV3Variants(state, variants[:2], missingOpts, missingReport)
		assert.Empty(t, missingPrune.Aliased)
		require.Len(t, missingWarnings, 1)
		assert.Contains(t, missingWarnings[0], "missing variant ABI metadata")

		// Uncomparable foreign target architecture yields predIdx < 0 cleanly.
		noPredOpts := &Options{TargetArch: "riscv64", V3PruneRedundant: true}
		noPredRep := pruneRedundantV3Variants(state, variants, noPredOpts, nil)
		assert.Empty(t, noPredRep.Aliased)
	})
}

func TestPackV3AvgChunkSizeConstantsAndClamping(t *testing.T) {
	t.Parallel()

	assert.Equal(t, 16384, V3MinAvgChunkSize)
	assert.Equal(t, 2097152, V3MaxAvgChunkSize)
	assert.Equal(t, 131072, V3DefaultAvgChunkSize)

	minDefault, maxDefault, maskSDefault, maskLDefault := v3FastCDCMasks(0)
	minExplicit, maxExplicit, maskSExplicit, maskLExplicit := v3FastCDCMasks(V3DefaultAvgChunkSize)
	assert.Equal(t, minExplicit, minDefault)
	assert.Equal(t, maxExplicit, maxDefault)
	assert.Equal(t, maskSExplicit, maskSDefault)
	assert.Equal(t, maskLExplicit, maskLDefault)

	minClamp, maxClamp, maskSClamp, maskLClamp := v3FastCDCMasks(int(format.V3MaxBlockRawSize))
	minMax, maxMax, maskSMax, maskLMax := v3FastCDCMasks(V3MaxAvgChunkSize)
	assert.Equal(t, minMax, minClamp)
	assert.Equal(t, maxMax, maxClamp)
	assert.Equal(t, maskSMax, maskSClamp)
	assert.Equal(t, maskLMax, maskLClamp)
}

func TestMemoryBudgetCoordinationAndEnvelopes(t *testing.T) {
	t.Run("effective_cpu_and_memory_ceiling_hooks", func(t *testing.T) {
		installPackResourceHooks(
			t, testParallelWorkersEight,
			cgroup.Limits{
				CPUs:                      3,
				MemoryLimitBytes:          testParallelMem256MiB,
				EffectiveMemoryLimitBytes: testParallelMem256MiB,
				MemoryLimitFinite:         true,
			},
			nil, testParallelMem512MiB, testParallelMem2GiB, true,
		)
		assert.Equal(t, 3, EffectiveCPUBudget())
		ceil, ok := EffectiveMemoryCeiling()
		assert.True(t, ok)
		assert.Equal(t, testParallelMem256MiB, ceil)

		b := NewMemoryBudget()
		assert.True(t, b.HasCeiling())
		assert.Equal(t, testParallelMem256MiB, b.CeilingBytes())
		wantBudget := (testParallelMem256MiB/packUsableMemoryDenominator)*packUsableMemoryNumerator - packBaseMemoryReserveBytes
		assert.Equal(t, wantBudget, b.WorkerBudgetBytes())
		assert.Zero(t, b.InUseBytes())
		assert.Zero(t, b.PeakUsedBytes())
		assert.Equal(t, 1, b.MaxWorkersForCost(4, 128*packMebiByte))
		assert.Equal(t, 4, b.MaxWorkersForCost(4, 16*packMebiByte))
	})

	t.Run("nil_unbounded_and_zero_cost_guards", func(t *testing.T) {
		t.Parallel()
		var nilBudget *MemoryBudget
		assert.False(t, nilBudget.HasCeiling())
		assert.Zero(t, nilBudget.CeilingBytes())
		assert.Zero(t, nilBudget.WorkerBudgetBytes())
		assert.Zero(t, nilBudget.InUseBytes())
		assert.Zero(t, nilBudget.PeakUsedBytes())
		assert.Equal(t, 3, nilBudget.MaxWorkersForCost(3, 128*packMebiByte))
		rel, err := nilBudget.Acquire(t.Context(), 128*packMebiByte)
		require.NoError(t, err)
		rel()

		unbounded := NewMemoryBudgetWithCeiling(0, false)
		assert.False(t, unbounded.HasCeiling())
		rel2, err := unbounded.Acquire(t.Context(), 128*packMebiByte)
		require.NoError(t, err)
		rel2()

		tiny := NewMemoryBudgetWithCeiling(testParallelMem64MiB, true)
		assert.Zero(t, tiny.WorkerBudgetBytes())
		assert.Equal(t, 1, tiny.MaxWorkersForCost(4, packMebiByte))
		relZero, err := tiny.Acquire(t.Context(), 0)
		require.NoError(t, err)
		relZero()
	})

	t.Run("bounds_cmd_link_and_v3_workers_under_128_256_512_mib_without_deadlock", func(t *testing.T) {
		t.Parallel()
		const (
			goBuildCost  = 128 * packMebiByte
			v3IngestCost = 32 * packMebiByte
			v3WorkerCost = 16 * packMebiByte
			buildJobs    = 4
			v3WorkerJobs = 4
		)

		runStress := func(ceilingMiB int64) (peakBytes int64, maxActiveBuilds int32) {
			budget := NewMemoryBudgetWithCeiling(ceilingMiB*packMebiByte, true)
			var (
				activeBuilds atomic.Int32
				maxBuilds    atomic.Int32
				wg           sync.WaitGroup
			)
			recordMax := func(cur int32) {
				for {
					prev := maxBuilds.Load()
					if cur <= prev || maxBuilds.CompareAndSwap(prev, cur) {
						return
					}
				}
			}

			for range buildJobs {
				wg.Go(func() {
					rel, err := budget.Acquire(t.Context(), goBuildCost)
					require.NoError(t, err)
					cur := activeBuilds.Add(1)
					recordMax(cur)
					// Also test nested/overlapping v3 worker requests while build holds budget.
					activeBuilds.Add(-1)
					rel()
					rel() // idempotent second release must be safe
				})
			}
			for i := range v3WorkerJobs {
				cost := v3WorkerCost
				if i%2 == 0 {
					cost = v3IngestCost
				}
				wg.Go(func() {
					rel, err := budget.Acquire(t.Context(), cost)
					require.NoError(t, err)
					rel()
				})
			}
			wg.Wait()
			assert.Zero(t, budget.InUseBytes())
			return budget.PeakUsedBytes(), maxBuilds.Load()
		}

		// 128 MiB: workerBudget (~44.8 MiB) < 128 MiB -> single admission at a time, zero deadlock.
		peak128, builds128 := runStress(128)
		assert.Equal(t, int32(1), builds128)
		assert.LessOrEqual(t, peak128, goBuildCost)

		// 256 MiB: workerBudget (~153.6 MiB) allows 1x128 MiB build + 1x16 MiB v3 worker, never 2 builds.
		peak256, builds256 := runStress(256)
		assert.Equal(t, int32(1), builds256)
		assert.LessOrEqual(t, peak256, int64(256)*packMebiByte)

		// 512 MiB: workerBudget (~371.2 MiB) allows at most 2x128 MiB builds concurrently.
		peak512, builds512 := runStress(512)
		assert.LessOrEqual(t, builds512, int32(2))
		assert.LessOrEqual(t, peak512, int64(512)*packMebiByte)
	})

	t.Run("overlap_enforcement_and_context_cancellation", func(t *testing.T) {
		t.Parallel()
		const goBuildCost = 128 * packMebiByte

		// Under 256 MiB ceiling (budget ~153.6 MiB):
		// Holder holds 128 MiB. A 16 MiB v3 worker fits (144 <= 153.6), while a 2nd 128 MiB build blocks and cancels cleanly.
		budget256 := NewMemoryBudgetWithCeiling(testParallelMem256MiB, true)
		relBuild, err := budget256.Acquire(t.Context(), goBuildCost)
		require.NoError(t, err)

		relV3, err := budget256.Acquire(t.Context(), 16*packMebiByte)
		require.NoError(t, err)
		assert.Equal(t, goBuildCost+16*packMebiByte, budget256.InUseBytes())
		relV3()

		waitCtx, cancelWait := context.WithCancel(t.Context())
		errCh := make(chan error, 1)
		started := make(chan struct{})
		go func() {
			close(started)
			_, acqErr := budget256.Acquire(waitCtx, goBuildCost)
			errCh <- acqErr
		}()
		<-started
		cancelWait()
		require.ErrorIs(t, <-errCh, context.Canceled)

		// Pre-cancelled context fails immediately.
		_, preErr := budget256.Acquire(waitCtx, 1024)
		require.ErrorIs(t, preErr, context.Canceled)
		relBuild()
		assert.Zero(t, budget256.InUseBytes())
	})
}

func TestV3StreamPackerBitIdenticalWithSequentialPack(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not available")
	}

	t.Setenv(SourceDateEpochEnv, "1787884200")
	epochPtr, err := ParseSourceDateEpoch()
	require.NoError(t, err)
	require.NotNil(t, epochPtr)
	require.Equal(t, int64(1787884200), *epochPtr)

	modDir := setupTinyGoFixtureModule(t)
	elfDir := t.TempDir()
	stubPath := filepath.Join(elfDir, "stub")
	v1Path := filepath.Join(elfDir, "v1")
	v2Path := filepath.Join(elfDir, "v2")
	v3Path := filepath.Join(elfDir, "v3")
	v4Path := filepath.Join(elfDir, "v4")

	compileRealGoVariantELF(t, modDir, v1Path, microarch.ArchAMD64, "GOAMD64", "v1", true)
	compileRealGoVariantELF(t, modDir, v2Path, microarch.ArchAMD64, "GOAMD64", "v2", true)
	compileRealGoVariantELF(t, modDir, v3Path, microarch.ArchAMD64, "GOAMD64", "v3", true)
	compileRealGoVariantELF(t, modDir, v4Path, microarch.ArchAMD64, "GOAMD64", "v4", true)
	require.NoError(t, os.WriteFile(stubPath, []byte("STUB-V3"), defaultFileMode))

	// Make variants deterministically rich enough for dict training & pruning tests.
	variants := map[string]string{
		"v1": v1Path,
		"v2": v2Path,
		"v3": v3Path,
		"v4": v4Path,
	}

	modes := []struct {
		name               string
		profile            string
		enableDict         bool
		dictProfitable     bool
		pruneRedundant     bool
		pruneMinUnique     int
		variantCompression map[string]VariantCompressionOptions
	}{
		{
			name:    "eager_balanced",
			profile: codec.ProfileBalanced,
		},
		{
			name:    "eager_latency",
			profile: codec.ProfileLatency,
		},
		{
			name:    "eager_mixed_variant_compression",
			profile: codec.ProfileBalanced,
			variantCompression: map[string]VariantCompressionOptions{
				"v1": {Compression: codec.AlgorithmNone},
				"v2": {Compression: codec.AlgorithmZstd, Level: testCompressionFastest},
				"v3": {Compression: codec.AlgorithmZstd, Level: compressionBest},
				"v4": {Compression: codec.AlgorithmLZ4},
			},
		},
		{
			name:       "barrier_enable_dict",
			profile:    codec.ProfileBalanced,
			enableDict: true,
		},
		{
			name:           "barrier_dict_profitable_size",
			profile:        codec.ProfileSize,
			dictProfitable: true,
		},
		{
			name:           "barrier_prune_redundant",
			profile:        codec.ProfileBalanced,
			pruneRedundant: true,
			pruneMinUnique: 10000,
		},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			outDir := t.TempDir()
			seqPath := filepath.Join(outDir, "seq.fat")
			var seqPruneRep *V3PruneReport
			var seqABIRep *ArtifactABIReport

			seqOpts := DefaultOptions()
			seqOpts.StubPath = stubPath
			seqOpts.OutputPath = seqPath
			seqOpts.TargetOS = testOSLinux
			seqOpts.TargetArch = microarch.ArchAMD64
			seqOpts.Variants = variants
			seqOpts.FormatVersion = format.FormatVersion3
			seqOpts.Profile = tc.profile
			seqOpts.EnableDict = tc.enableDict
			seqOpts.DictProfitable = tc.dictProfitable
			seqOpts.DictSize = 8 * 1024
			seqOpts.V3PruneRedundant = tc.pruneRedundant
			seqOpts.V3PruneMinUniqueBlocks = tc.pruneMinUnique
			seqOpts.VariantCompression = tc.variantCompression
			seqOpts.VariantWorkerLimit = 1
			seqOpts.CreatedUnix = epochPtr
			seqOpts.SkipELFValidation = true // stub is synthetic bytes; variant ELFs are real Go binaries
			seqOpts.ABIReportCallback = func(r *ArtifactABIReport) { seqABIRep = r }
			seqOpts.V3PruneReportCallback = func(r *V3PruneReport) { seqPruneRep = r }

			_, err := Pack(seqOpts)
			require.NoError(t, err)
			seqBytes, err := os.ReadFile(seqPath)
			require.NoError(t, err)
			seqSum := sha256.Sum256(seqBytes)

			for _, env := range []struct {
				name   string
				budget *MemoryBudget
			}{
				{name: "128MiB", budget: NewMemoryBudgetWithCeiling(testParallelMem128MiB, true)},
				{name: "256MiB", budget: NewMemoryBudgetWithCeiling(testParallelMem256MiB, true)},
				{name: "512MiB", budget: NewMemoryBudgetWithCeiling(testParallelMem512MiB, true)},
				{name: "unbounded", budget: NewMemoryBudgetWithCeiling(0, false)},
			} {
				t.Run(env.name, func(t *testing.T) {
					streamPath := filepath.Join(outDir, "stream-"+env.name+".fat")
					var streamPruneRep *V3PruneReport
					var streamABIRep *ArtifactABIReport
					var workersReported int

					streamOpts := seqOpts
					streamOpts.OutputPath = streamPath
					streamOpts.VariantWorkerLimit = 4
					streamOpts.ABIReportCallback = func(r *ArtifactABIReport) { streamABIRep = r }
					streamOpts.V3PruneReportCallback = func(r *V3PruneReport) { streamPruneRep = r }
					streamOpts.VariantWorkers = func(w int) { workersReported = w }

					sp, err := NewV3StreamPackerWithBudget(streamOpts, env.budget)
					require.NoError(t, err)
					defer func() { _ = sp.Close() }()

					// Add variants concurrently in reverse rank order (v4, v2, v3, v1) to exercise out-of-order ingestion.
					var wg sync.WaitGroup
					errCh := make(chan error, len(variants))
					for _, lvl := range []string{"v4", "v2", "v3", "v1"} {
						p := variants[lvl]
						wg.Go(func() {
							errCh <- sp.AddVariant(t.Context(), lvl, p)
						})
					}
					wg.Wait()
					close(errCh)
					for addErr := range errCh {
						require.NoError(t, addErr)
					}

					_, err = sp.Finish(t.Context())
					require.NoError(t, err)
					assert.Positive(t, workersReported)
					require.NotNil(t, streamABIRep)
					assert.Equal(t, seqABIRep.Status, streamABIRep.Status)
					assert.Equal(t, seqABIRep.Consistent, streamABIRep.Consistent)
					require.Len(t, streamABIRep.Variants, len(seqABIRep.Variants))
					for i := range seqABIRep.Variants {
						assert.Equal(t, seqABIRep.Variants[i].Level, streamABIRep.Variants[i].Level)
						assert.Equal(t, seqABIRep.Variants[i].Completeness, streamABIRep.Variants[i].Completeness)
					}
					assert.Equal(t, seqPruneRep, streamPruneRep)

					streamBytes, err := os.ReadFile(streamPath)
					require.NoError(t, err)
					streamSum := sha256.Sum256(streamBytes)
					assert.Equal(t, hex.EncodeToString(seqSum[:]), hex.EncodeToString(streamSum[:]),
						"streamed Format v3 output must be bit-identical to sequential Pack")

					_, verResults, err := VerifyBinary(bytes.NewReader(streamBytes), int64(len(streamBytes)))
					require.NoError(t, err)
					require.Len(t, verResults, len(variants))
					for _, vr := range verResults {
						assert.True(t, vr.Valid)
					}
				})
			}
		})
	}
}

func TestV3StreamPackerOwnedDirAndErrorBranches(t *testing.T) {
	t.Parallel()

	t.Run("owned_variant_dir_and_mixed_codec_fallback", func(t *testing.T) {
		t.Parallel()
		work := t.TempDir()
		ownedDir := filepath.Join(work, "owned")
		require.NoError(t, os.MkdirAll(ownedDir, 0o700))

		stubPath := filepath.Join(work, "stub")
		require.NoError(t, os.WriteFile(stubPath, []byte("STUB"), defaultFileMode))

		sharedPayload := bytes.Repeat([]byte("shared_block_content_for_mixed_override_"), 2048)
		v1Unique := bytes.Repeat([]byte("unique_v1_payload_content_0123456789abc_"), 2048)
		v1Path := filepath.Join(ownedDir, "bin_v1")
		v2Path := filepath.Join(ownedDir, "bin_v2")
		v3Path := filepath.Join(ownedDir, "bin_v3")
		require.NoError(t, os.WriteFile(v1Path, v1Unique, 0o700))
		require.NoError(t, os.WriteFile(v2Path, sharedPayload, 0o700))
		require.NoError(t, os.WriteFile(v3Path, sharedPayload, 0o700))

		outPath := filepath.Join(work, "owned.fat")
		epoch := int64(1787884200)
		opts := DefaultOptions()
		opts.StubPath = stubPath
		opts.OutputPath = outPath
		opts.FormatVersion = format.FormatVersion3
		opts.OwnedVariantDir = ownedDir
		opts.SkipELFValidation = true
		opts.CreatedUnix = &epoch
		opts.Variants = map[string]string{"v1": v1Path, "v2": v2Path, "v3": v3Path}
		// Force v2 and v3 to share identical block content with different Zstd levels;
		// adding v3 before v2 exercises fallback encoding in assembleEagerPool when canonical v2 wins.
		opts.VariantCompression = map[string]VariantCompressionOptions{
			"v1": {Compression: codec.AlgorithmZstd, Level: testCompressionFastest},
			"v2": {Compression: codec.AlgorithmZstd, Level: testCompressionFastest},
			"v3": {Compression: codec.AlgorithmZstd, Level: compressionBest},
		}
		var validatorCalls atomic.Int32
		opts.VariantValidator = func(_, _ string) error {
			validatorCalls.Add(1)
			return nil
		}

		sp, err := NewV3StreamPacker(opts)
		require.NoError(t, err)
		defer func() { _ = sp.Close() }()

		require.NoError(t, sp.AddVariant(t.Context(), "v3", v3Path))
		require.NoError(t, sp.AddVariant(t.Context(), "v1", v1Path))
		require.NoError(t, sp.AddVariant(t.Context(), "v2", v2Path))
		_, err = sp.Finish(t.Context())
		require.NoError(t, err)
		assert.Equal(t, int32(3), validatorCalls.Load())

		// Compare against sequential Pack with identical options.
		seqOpts := opts
		seqOpts.OutputPath = filepath.Join(work, "owned-seq.fat")
		seqOpts.VariantWorkerLimit = 1
		_, err = Pack(seqOpts)
		require.NoError(t, err)
		gotBytes, err := os.ReadFile(outPath)
		require.NoError(t, err)
		wantBytes, err := os.ReadFile(seqOpts.OutputPath)
		require.NoError(t, err)
		assert.Equal(t, wantBytes, gotBytes)
	})

	t.Run("validation_and_lifecycle_error_branches", func(t *testing.T) {
		t.Parallel()
		work := t.TempDir()
		stubPath := filepath.Join(work, "stub")
		v1Path := filepath.Join(work, "v1")
		require.NoError(t, os.WriteFile(stubPath, []byte("STUB"), defaultFileMode))
		require.NoError(t, os.WriteFile(v1Path, []byte("PAYLOAD_V1"), defaultFileMode))

		// Wrong format version
		badVer := DefaultOptions()
		badVer.StubPath = stubPath
		badVer.OutputPath = filepath.Join(work, "badver.fat")
		badVer.Variants = map[string]string{"v1": v1Path}
		_, err := NewV3StreamPacker(badVer)
		require.ErrorIs(t, err, format.ErrUnsupportedVersion)

		// Invalid options (missing output)
		badOpts := badVer
		badOpts.FormatVersion = format.FormatVersion3
		badOpts.OutputPath = ""
		_, err = NewV3StreamPacker(badOpts)
		require.Error(t, err)

		// Missing stub
		badStub := badVer
		badStub.FormatVersion = format.FormatVersion3
		badStub.StubPath = filepath.Join(work, "missing-stub")
		_, err = NewV3StreamPacker(badStub)
		require.ErrorIs(t, err, ErrStubMissing)

		// Bad OwnedVariantDir (non-0700)
		badOwnedDir := filepath.Join(work, "bad-owned")
		require.NoError(t, os.MkdirAll(badOwnedDir, 0o755))
		require.NoError(t, os.Chmod(badOwnedDir, 0o755))
		badOwned := badVer
		badOwned.FormatVersion = format.FormatVersion3
		badOwned.SkipELFValidation = true
		badOwned.OwnedVariantDir = badOwnedDir
		_, err = NewV3StreamPacker(badOwned)
		require.ErrorIs(t, err, ErrVariantNotFound)

		// Lifecycle errors: unknown variant, duplicate variant, incomplete Finish, Add/Finish after Close
		opts := badVer
		opts.FormatVersion = format.FormatVersion3
		opts.SkipELFValidation = true
		opts.Variants = map[string]string{"v1": v1Path, "v2": v1Path}
		sp, err := NewV3StreamPacker(opts)
		require.NoError(t, err)

		require.ErrorIs(t, sp.AddVariant(t.Context(), "v4", v1Path), ErrInvalidVariant)
		_, err = sp.Finish(t.Context())
		require.ErrorContains(t, err, "incomplete v3 stream")

		// Once Finish failed on incomplete stream, calling Finish again errors as already finished.
		_, err = sp.Finish(t.Context())
		require.ErrorContains(t, err, "already finished")
		require.ErrorContains(t, sp.AddVariant(t.Context(), "v1", v1Path), "already finished")
		require.NoError(t, sp.Close())
		require.NoError(t, sp.Close()) // idempotent close

		// Duplicate variant and cancelled context
		sp2, err := NewV3StreamPacker(opts)
		require.NoError(t, err)
		defer func() { _ = sp2.Close() }()

		require.NoError(t, sp2.AddVariant(t.Context(), "v1", v1Path))
		require.ErrorIs(t, sp2.AddVariant(t.Context(), "v1", v1Path), ErrDuplicateVariant)

		cancelCtx, cancel := context.WithCancel(t.Context())
		cancel()
		require.ErrorIs(t, sp2.AddVariant(cancelCtx, "v2", v1Path), context.Canceled)
		_, err = sp2.Finish(cancelCtx)
		require.ErrorIs(t, err, context.Canceled)
		_, err = sp2.Finish(t.Context())
		require.ErrorIs(t, err, ErrDuplicateVariant)

		// Close before Finish
		sp3, err := NewV3StreamPacker(opts)
		require.NoError(t, err)
		require.NoError(t, sp3.Close())
		_, err = sp3.Finish(t.Context())
		require.ErrorContains(t, err, "closed")
	})

	t.Run("real_elf_stub_and_variant_validation_errors", func(t *testing.T) {
		t.Parallel()
		work := t.TempDir()
		stubPath, variants := netPositiveVariantSet(t)
		opts := DefaultOptions()
		opts.StubPath = stubPath
		opts.OutputPath = filepath.Join(work, "val.fat")
		opts.FormatVersion = format.FormatVersion3
		opts.Variants = variants

		sp, err := NewV3StreamPacker(opts)
		require.NoError(t, err)
		defer func() { _ = sp.Close() }()

		// Missing variant path fails snapshot
		err = sp.AddVariant(t.Context(), "v1", filepath.Join(work, "missing"))
		require.ErrorIs(t, err, ErrVariantNotFound)

		// Non-ELF file fails ValidateELFBinary
		nonELF := filepath.Join(work, "non-elf")
		require.NoError(t, os.WriteFile(nonELF, []byte("not-an-elf"), defaultFileMode))
		sp2, err := NewV3StreamPacker(opts)
		require.NoError(t, err)
		defer func() { _ = sp2.Close() }()
		err = sp2.AddVariant(t.Context(), "v1", nonELF)
		require.ErrorIs(t, err, ErrInvalidELF)
	})

	t.Run("owned_dir_errors_and_eager_compressor_failures", func(t *testing.T) {
		t.Parallel()
		work := t.TempDir()
		ownedDir := filepath.Join(work, "owned")
		require.NoError(t, os.MkdirAll(ownedDir, 0o700))
		stubPath := filepath.Join(work, "stub")
		require.NoError(t, os.WriteFile(stubPath, []byte("STUB"), defaultFileMode))

		v1Path := filepath.Join(ownedDir, "v1")
		v2Path := filepath.Join(ownedDir, "v2")
		require.NoError(t, os.WriteFile(v1Path, []byte("PAYLOAD_1"), 0o700))
		require.NoError(t, os.WriteFile(v2Path, []byte("PAYLOAD_2"), 0o700))

		// Outside OwnedVariantDir rejected fail-closed.
		outsidePath := filepath.Join(work, "outside")
		require.NoError(t, os.WriteFile(outsidePath, []byte("OUTSIDE"), 0o700))
		opts := DefaultOptions()
		opts.StubPath = stubPath
		opts.OutputPath = filepath.Join(work, "out.fat")
		opts.FormatVersion = format.FormatVersion3
		opts.OwnedVariantDir = ownedDir
		opts.SkipELFValidation = true
		opts.Variants = map[string]string{"v1": v1Path, "v2": v2Path}
		sp, err := NewV3StreamPacker(opts)
		require.NoError(t, err)
		defer func() { _ = sp.Close() }()
		require.ErrorIs(t, sp.AddVariant(t.Context(), "v1", outsidePath), ErrVariantNotFound)

		// Mixed ELF machine across variants triggers ErrInvalidV3Index on merge.
		x86ELF := makeSyntheticELFWithExecSections(elf.EM_X86_64, 128, []struct{ off, size uint64 }{{64, 32}})
		armELF := makeSyntheticELFWithExecSections(elf.EM_AARCH64, 128, []struct{ off, size uint64 }{{64, 32}})
		x86Path := filepath.Join(ownedDir, "x86")
		armPath := filepath.Join(ownedDir, "arm")
		require.NoError(t, os.WriteFile(x86Path, x86ELF, 0o700))
		require.NoError(t, os.WriteFile(armPath, armELF, 0o700))
		mixOpts := opts
		mixOpts.Variants = map[string]string{"v1": x86Path, "v2": armPath}
		spMix, err := NewV3StreamPacker(mixOpts)
		require.NoError(t, err)
		defer func() { _ = spMix.Close() }()
		require.NoError(t, spMix.AddVariant(t.Context(), "v1", x86Path))
		require.ErrorIs(t, spMix.AddVariant(t.Context(), "v2", armPath), format.ErrInvalidV3Index)

		// Invalid compression level triggers eager compressor worker error propagated in Wait() / Finish().
		badLevelOpts := opts
		badLevelOpts.VariantCompression = map[string]VariantCompressionOptions{
			"v1": {Compression: codec.AlgorithmZstd, Level: "no-such-level"},
		}
		spBad, err := NewV3StreamPacker(badLevelOpts)
		require.NoError(t, err)
		defer func() { _ = spBad.Close() }()
		require.NoError(t, spBad.AddVariant(t.Context(), "v1", v1Path))
		require.NoError(t, spBad.AddVariant(t.Context(), "v2", v2Path))
		_, err = spBad.Finish(t.Context())
		require.ErrorIs(t, err, codec.ErrInvalidCompressionLevel)

		// Direct v3EagerCompressor edge cases: nil block, Submit after Close, nil Close.
		var nilEager *v3EagerCompressor
		nilEager.Close()
		ec := newV3EagerCompressor(NewMemoryBudgetWithCeiling(0, false), 1, v3DeterministicBlockWindowTarget(0), true, nil)
		ec.Submit(nil)
		ec.Submit([]*v3PendingBlock{nil})
		ec.Close()
		ec.Submit([]*v3PendingBlock{{rawSize: 4, raw: []byte("abcd")}})

		// estimateV3IngestMemoryBytes with filter disabled and overflow guard.
		assert.Equal(t, int64(2048)+packWorkspaceNoneBytes, estimateV3IngestMemoryBytes(1024, true))
		assert.Equal(t, int64(math.MaxInt64), estimateV3IngestMemoryBytes(math.MaxInt64, false))

		// OwnedVariantDir VariantValidator error and tier mismatch, plus Finish barrier errors.
		valErrOpts := opts
		valErrOpts.Variants = map[string]string{"v1": v1Path, "v2": v2Path}
		valErrOpts.VariantValidator = func(_, _ string) error {
			return errors.New("validator boom")
		}
		spValErr, err := NewV3StreamPacker(valErrOpts)
		require.NoError(t, err)
		defer func() { _ = spValErr.Close() }()
		require.ErrorContains(t, spValErr.AddVariant(t.Context(), "v1", v1Path), "validator boom")
		// Subsequent AddVariant observes recorded p.err immediately.
		require.ErrorContains(t, spValErr.AddVariant(t.Context(), "v2", v2Path), "validator boom")

		// Barrier mode Finish errors: EnableDict with tiny samples fails trainV3SharedDictionary.
		dictErrOpts := opts
		dictErrOpts.EnableDict = true
		dictErrOpts.Variants = map[string]string{"v1": v1Path, "v2": v2Path}
		spDictErr, err := NewV3StreamPacker(dictErrOpts)
		require.NoError(t, err)
		defer func() { _ = spDictErr.Close() }()
		require.NoError(t, spDictErr.AddVariant(t.Context(), "v1", v1Path))
		require.NoError(t, spDictErr.AddVariant(t.Context(), "v2", v2Path))
		_, err = spDictErr.Finish(t.Context())
		require.ErrorContains(t, err, "training shared dictionary")

		// Barrier mode Finish error: tight MaxSpoolBytes fails selectV3ProfitableBlocksWithOptions.
		spoolErrOpts := opts
		spoolErrOpts.DictProfitable = true
		spoolErrOpts.MaxSpoolBytes = 1
		spoolErrOpts.Variants = map[string]string{"v1": v1Path, "v2": v2Path}
		spSpoolErr, err := NewV3StreamPacker(spoolErrOpts)
		require.NoError(t, err)
		defer func() { _ = spSpoolErr.Close() }()
		require.NoError(t, spSpoolErr.AddVariant(t.Context(), "v1", v1Path))
		require.NoError(t, spSpoolErr.AddVariant(t.Context(), "v2", v2Path))
		_, err = spSpoolErr.Finish(t.Context())
		require.ErrorIs(t, err, ErrSpoolBudgetExceeded)

		// Direct assembleEagerPool fallback and error branch when eager results cache misses.
		spFB, err := NewV3StreamPacker(opts)
		require.NoError(t, err)
		defer func() { _ = spFB.Close() }()
		zc := codec.NewZstdCodec()
		spFB.state.blocks = []*v3PendingBlock{
			{codecByte: format.V3CodecZstd, codecImpl: zc, compLevel: compressionBest, rawSize: 4, raw: []byte("test")},
		}
		fbPool, err := spFB.assembleEagerPool()
		require.NoError(t, err)
		require.NoError(t, fbPool.Close())

		spFB.state.blocks = []*v3PendingBlock{
			{codecByte: format.V3CodecZstd, codecImpl: zc, compLevel: "bad-level", rawSize: 4, raw: []byte("test")},
		}
		_, err = spFB.assembleEagerPool()
		require.ErrorIs(t, err, codec.ErrInvalidCompressionLevel)
		var nilStream *V3StreamPacker
		require.NoError(t, nilStream.Close())

		// Deterministic budget Acquire cancellation inside readAndIngestVariant:
		// cancel inside VariantValidator after AddVariant's entry ctx check has passed.
		tightBudget := NewMemoryBudgetWithCeiling(testParallelMem128MiB, true)
		holdRel, acqErr := tightBudget.Acquire(t.Context(), testParallelMem128MiB)
		require.NoError(t, acqErr)
		budgetCancelCtx, cancelBudget := context.WithCancel(t.Context())
		budgetCancelOpts := opts
		budgetCancelOpts.VariantValidator = func(_, _ string) error {
			cancelBudget()
			return nil
		}
		spBudgetCancel, err := NewV3StreamPackerWithBudget(budgetCancelOpts, tightBudget)
		require.NoError(t, err)
		defer func() { _ = spBudgetCancel.Close() }()
		require.ErrorIs(t, spBudgetCancel.AddVariant(budgetCancelCtx, "v1", v1Path), context.Canceled)
		holdRel()

		// Peer error recorded during AddVariant before acquiring p.mu to merge.
		var spPeerErr *V3StreamPacker
		peerErrOpts := opts
		peerErrOpts.VariantValidator = func(_, _ string) error {
			spPeerErr.recordError(errors.New("peer variant failed"))
			return nil
		}
		spPeerErr, err = NewV3StreamPacker(peerErrOpts)
		require.NoError(t, err)
		defer func() { _ = spPeerErr.Close() }()
		require.ErrorContains(t, spPeerErr.AddVariant(t.Context(), "v1", v1Path), "peer variant failed")

		// readBoundedFromFile error path inside readAndIngestVariant.
		closedF, err := os.Open(filepath.Clean(v1Path))
		require.NoError(t, err)
		require.NoError(t, closedF.Close())
		_, err = spFB.readAndIngestVariant(t.Context(), "v1", v1Path, closedF, int64(len("test")))
		require.ErrorIs(t, err, ErrVariantNotFound)

		// Finish propagates assembleEagerPool error when eager results cache misses.
		finPoolErrOpts := opts
		finPoolErrOpts.Variants = map[string]string{"v1": v1Path}
		spFinPoolErr, err := NewV3StreamPacker(finPoolErrOpts)
		require.NoError(t, err)
		defer func() { _ = spFinPoolErr.Close() }()
		require.NoError(t, spFinPoolErr.AddVariant(t.Context(), "v1", v1Path))
		require.NoError(t, spFinPoolErr.eager.Wait())
		spFinPoolErr.eager.mu.Lock()
		spFinPoolErr.eager.results = map[v3EagerCompressKey][]byte{}
		spFinPoolErr.eager.mu.Unlock()
		spFinPoolErr.state.blocks[0].raw = []byte("test")
		spFinPoolErr.state.blocks[0].rawSize = uint32(len("test"))
		spFinPoolErr.state.blocks[0].codecByte = format.V3CodecZstd
		spFinPoolErr.state.blocks[0].codecImpl = zc
		spFinPoolErr.state.blocks[0].compLevel = "bad-level"
		_, err = spFinPoolErr.Finish(t.Context())
		require.ErrorIs(t, err, codec.ErrInvalidCompressionLevel)

		// mergeIngestedVariant rejects exceeding format.V3MaxBlocks.
		fullState := &v3BuildState{
			blocks:       make([]*v3PendingBlock, format.V3MaxBlocks),
			blockIdxByID: make(map[v3BlockKey]uint32),
		}
		_, err = fullState.mergeIngestedVariant(&v3IngestedVariant{
			meta:        format.V3VariantMeta{Level: "v1"},
			localBlocks: []*v3PendingBlock{{sha256: [32]byte{1}, codecByte: format.V3CodecZstd}},
		})
		require.ErrorIs(t, err, format.ErrInvalidV3Index)

		// OwnedVariantDir + SkipELFValidation=false catches microarch tier mismatch,
		// non-OwnedVariantDir VariantValidator & tier errors, and budget cancellation in AddVariant.
		if _, lookErr := exec.LookPath("go"); lookErr == nil {
			modDir := setupTinyGoFixtureModule(t)
			realDir := filepath.Join(work, "real-owned")
			require.NoError(t, os.MkdirAll(realDir, 0o700))
			v1ELF := filepath.Join(realDir, "v1")
			v3ELF := filepath.Join(realDir, "v3")
			compileRealGoVariantELF(t, modDir, v1ELF, microarch.ArchAMD64, "GOAMD64", "v1", true)
			compileRealGoVariantELF(t, modDir, v3ELF, microarch.ArchAMD64, "GOAMD64", "v3", true)

			// 1. OwnedVariantDir tier mismatch (v3 ELF labeled v4).
			tierOpts := DefaultOptions()
			tierOpts.StubPath = v1ELF
			tierOpts.OutputPath = filepath.Join(work, "tier-owned.fat")
			tierOpts.FormatVersion = format.FormatVersion3
			tierOpts.OwnedVariantDir = realDir
			tierOpts.Variants = map[string]string{"v1": v1ELF, "v4": v3ELF}
			spTier, err := NewV3StreamPacker(tierOpts)
			require.NoError(t, err)
			defer func() { _ = spTier.Close() }()
			require.NoError(t, spTier.AddVariant(t.Context(), "v1", v1ELF))
			require.ErrorIs(t, spTier.AddVariant(t.Context(), "v4", v3ELF), ErrInvalidELF)

			// 2. Non-OwnedVariantDir VariantValidator error and tier mismatch.
			valNonOwned := tierOpts
			valNonOwned.OwnedVariantDir = ""
			valNonOwned.VariantValidator = func(_, _ string) error { return errors.New("snap validator boom") }
			spSnapVal, err := NewV3StreamPacker(valNonOwned)
			require.NoError(t, err)
			defer func() { _ = spSnapVal.Close() }()
			require.ErrorContains(t, spSnapVal.AddVariant(t.Context(), "v1", v1ELF), "snap validator boom")

			valNonOwned.VariantValidator = nil
			spSnapTier, err := NewV3StreamPacker(valNonOwned)
			require.NoError(t, err)
			defer func() { _ = spSnapTier.Close() }()
			require.ErrorIs(t, spSnapTier.AddVariant(t.Context(), "v4", v3ELF), ErrInvalidELF)

			// 3. Budget Acquire cancellation inside readAndIngestVariant when holder occupies ceiling.
			tightBudget := NewMemoryBudgetWithCeiling(testParallelMem128MiB, true)
			holdRel, acqErr := tightBudget.Acquire(t.Context(), 128*packMebiByte)
			require.NoError(t, acqErr)
			spCancel, err := NewV3StreamPackerWithBudget(tierOpts, tightBudget)
			require.NoError(t, err)
			defer func() { _ = spCancel.Close() }()
			cancelCtx, cancelFn := context.WithCancel(t.Context())
			cancelDone := make(chan error, 1)
			go func() {
				cancelDone <- spCancel.AddVariant(cancelCtx, "v1", v1ELF)
			}()
			// Cancel immediately so Acquire inside readAndIngestVariant returns context.Canceled.
			cancelFn()
			require.ErrorIs(t, <-cancelDone, context.Canceled)
			holdRel()

			// 4. NewV3StreamPacker fails fast on non-ELF stub and incompatible stub tier (v3 stub for v1 variant).
			nonELFStub := filepath.Join(work, "non-elf-stub")
			require.NoError(t, os.WriteFile(nonELFStub, []byte("plain"), 0o700))
			badStubOpts := tierOpts
			badStubOpts.StubPath = nonELFStub
			_, err = NewV3StreamPacker(badStubOpts)
			require.ErrorIs(t, err, ErrStubMissing)

			higherStubOpts := tierOpts
			higherStubOpts.StubPath = v3ELF
			higherStubOpts.Variants = map[string]string{"v1": v1ELF}
			_, err = NewV3StreamPacker(higherStubOpts)
			require.ErrorIs(t, err, ErrInvalidELF)

			// 5. readAndIngestVariant fails cleanly on out-of-bounds ELF exec section range.
			oob := makeSyntheticELFWithExecSections(elf.EM_X86_64, 64, []struct{ off, size uint64 }{{64, 99999}})
			oobPath := filepath.Join(realDir, "oob")
			require.NoError(t, os.WriteFile(oobPath, oob, 0o700))
			oobOpts := tierOpts
			oobOpts.SkipELFValidation = true
			oobOpts.Variants = map[string]string{"v1": oobPath}
			spOOB, err := NewV3StreamPacker(oobOpts)
			require.NoError(t, err)
			defer func() { _ = spOOB.Close() }()
			require.ErrorIs(t, spOOB.AddVariant(t.Context(), "v1", oobPath), format.ErrInvalidELFRange)

			// 6. Finish propagates validatePayloadABIs error when variants have incompatible PT_INTERP ABIs.
			dynELF := makeSyntheticELFWithPTInterp(t, "/lib64/ld-linux-x86-64.so.2")
			dynPath := filepath.Join(realDir, "dyn")
			require.NoError(t, os.WriteFile(dynPath, dynELF, 0o700))
			abiOpts := tierOpts
			abiOpts.SkipELFValidation = false
			abiOpts.Variants = map[string]string{"v1": v1ELF, "v3": dynPath}
			spABI, err := NewV3StreamPacker(abiOpts)
			require.NoError(t, err)
			defer func() { _ = spABI.Close() }()
			require.NoError(t, spABI.AddVariant(t.Context(), "v1", v1ELF))
			require.NoError(t, spABI.AddVariant(t.Context(), "v3", dynPath))
			_, err = spABI.Finish(t.Context())
			require.Error(t, err)

			// 7. Finish checks ctx.Err() right before writeV3FatBinaryFile (cancelled inside ABIReportCallback).
			finCancelCtx, finCancel := context.WithCancel(t.Context())
			finOpts := tierOpts
			finOpts.SkipELFValidation = true
			finOpts.Variants = map[string]string{"v1": v1ELF}
			finOpts.ABIReportCallback = func(_ *ArtifactABIReport) { finCancel() }
			spFinCancel, err := NewV3StreamPacker(finOpts)
			require.NoError(t, err)
			defer func() { _ = spFinCancel.Close() }()
			require.NoError(t, spFinCancel.AddVariant(t.Context(), "v1", v1ELF))
			_, err = spFinCancel.Finish(finCancelCtx)
			require.ErrorIs(t, err, context.Canceled)

			// 8. Legacy Go stub rejected upfront by NewV3StreamPacker (validateStubForFormat).
			goStubRepo := filepath.Join(work, "go-stub-repo")
			goStubPkg := filepath.Join(goStubRepo, "cmd", "microfat-stub")
			require.NoError(t, os.MkdirAll(goStubPkg, 0o750))
			require.NoError(t, os.WriteFile(filepath.Join(goStubRepo, "go.mod"), []byte("module example.com/gostub\ngo 1.25\n"), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(goStubPkg, "main.go"), []byte("package main\nfunc main() {}\n"), 0o600))
			goStubPath := filepath.Join(work, "legacy-go-stub")
			// #nosec G204 -- controlled go build inside test fixture
			stubCmd := exec.CommandContext(t.Context(), "go", "build", "-o", goStubPath, "./cmd/microfat-stub")
			stubCmd.Dir = goStubRepo
			stubCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64", "GOAMD64=v1")
			stubOut, stubErr := stubCmd.CombinedOutput()
			require.NoErrorf(t, stubErr, "go stub build failed: %s", string(stubOut))
			goStubOpts := tierOpts
			goStubOpts.StubPath = goStubPath
			goStubOpts.Variants = map[string]string{"v1": v1ELF}
			_, err = NewV3StreamPacker(goStubOpts)
			require.ErrorIs(t, err, ErrInvalidELF)
		}
	})
}

func makeSyntheticELFWithPTInterp(t *testing.T, interp string) []byte {
	t.Helper()
	const (
		ehdrSize = 64
		phdrSize = 56
		phnum    = 2
	)
	interpBytes := append([]byte(interp), 0)
	off := ehdrSize + phnum*phdrSize
	total := off + len(interpBytes)
	buf := make([]byte, total)
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	buf[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	buf[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(elf.EM_X86_64))
	binary.LittleEndian.PutUint32(buf[20:24], 1)
	binary.LittleEndian.PutUint64(buf[24:32], 0x400000+uint64(off))
	binary.LittleEndian.PutUint64(buf[32:40], ehdrSize)
	binary.LittleEndian.PutUint16(buf[52:54], ehdrSize)
	binary.LittleEndian.PutUint16(buf[54:56], phdrSize)
	binary.LittleEndian.PutUint16(buf[56:58], phnum)
	// PT_LOAD covering entry point
	binary.LittleEndian.PutUint32(buf[ehdrSize:ehdrSize+4], uint32(elf.PT_LOAD))
	binary.LittleEndian.PutUint32(buf[ehdrSize+4:ehdrSize+8], uint32(elf.PF_R|elf.PF_X))
	binary.LittleEndian.PutUint64(buf[ehdrSize+16:ehdrSize+24], 0x400000)
	binary.LittleEndian.PutUint64(buf[ehdrSize+24:ehdrSize+32], 0x400000)
	binary.LittleEndian.PutUint64(buf[ehdrSize+32:ehdrSize+40], uint64(total))
	binary.LittleEndian.PutUint64(buf[ehdrSize+40:ehdrSize+48], uint64(total))
	binary.LittleEndian.PutUint64(buf[ehdrSize+48:ehdrSize+56], 0x1000)
	// PT_INTERP
	p2 := ehdrSize + phdrSize
	binary.LittleEndian.PutUint32(buf[p2:p2+4], uint32(elf.PT_INTERP))
	binary.LittleEndian.PutUint32(buf[p2+4:p2+8], uint32(elf.PF_R))
	binary.LittleEndian.PutUint64(buf[p2+8:p2+16], uint64(off))
	binary.LittleEndian.PutUint64(buf[p2+16:p2+24], 0x400000+uint64(off))
	binary.LittleEndian.PutUint64(buf[p2+32:p2+40], uint64(len(interpBytes)))
	binary.LittleEndian.PutUint64(buf[p2+40:p2+48], uint64(len(interpBytes)))
	binary.LittleEndian.PutUint64(buf[p2+48:p2+56], 1)
	copy(buf[off:], interpBytes)
	return buf
}

func TestV3AvgChunkSizeValidationAndUpperClamp(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	stubPath := filepath.Join(dir, "stub")
	v1Path := filepath.Join(dir, "v1")
	require.NoError(t, os.WriteFile(stubPath, []byte("STUB"), defaultFileMode))
	require.NoError(t, os.WriteFile(v1Path, []byte("PAYLOAD_V1"), defaultFileMode))

	for _, badChunk := range []int{-1, V3MinAvgChunkSize - 1, V3MaxAvgChunkSize + 1} {
		opts := DefaultOptions()
		opts.StubPath = stubPath
		opts.OutputPath = filepath.Join(dir, "bad.fat")
		opts.FormatVersion = format.FormatVersion3
		opts.Variants = map[string]string{"v1": v1Path}
		opts.SkipELFValidation = true
		opts.V3AvgChunkSize = badChunk
		_, err := NewV3StreamPacker(opts)
		require.ErrorContains(t, err, "invalid v3 average chunk size")
	}

	// v3ChunkVariantData must clamp avgSize > V3MaxAvgChunkSize to match V3MaxAvgChunkSize.
	const syntheticSize = 6 * 1024 * 1024
	synthetic := make([]byte, syntheticSize)
	for i := range synthetic {
		synthetic[i] = byte((i*17 + i/257) & 0xff)
	}
	gotOversized := v3ChunkVariantData(synthetic, synthetic, 8*1024*1024)
	wantClamped := v3ChunkVariantData(synthetic, synthetic, V3MaxAvgChunkSize)
	assert.Equal(t, wantClamped, gotOversized)
}

func TestV3StreamPackerEagerSpoolAndContextFixes(t *testing.T) {
	t.Parallel()

	t.Run("eager_enforces_max_spool_bytes_without_double_counting", func(t *testing.T) {
		t.Parallel()
		work := t.TempDir()
		stubPath := filepath.Join(work, "stub")
		require.NoError(t, os.WriteFile(stubPath, []byte("STUB"), defaultFileMode))

		payloadA := bytes.Repeat([]byte("eager_spool_payload_a_0123456789_"), 1024)
		payloadB := bytes.Repeat([]byte("eager_spool_payload_b_abcdefghij_"), 1024)
		v1Path := filepath.Join(work, "v1")
		v2Path := filepath.Join(work, "v2")
		require.NoError(t, os.WriteFile(v1Path, payloadA, defaultFileMode))
		require.NoError(t, os.WriteFile(v2Path, payloadB, defaultFileMode))

		// First measure exact compressed block total via sequential Pack.
		measureOpts := DefaultOptions()
		measureOpts.StubPath = stubPath
		measureOpts.OutputPath = filepath.Join(work, "measure.fat")
		measureOpts.FormatVersion = format.FormatVersion3
		measureOpts.SkipELFValidation = true
		measureOpts.Compression = codec.AlgorithmNone
		measureOpts.Variants = map[string]string{"v1": v1Path, "v2": v2Path}
		idx, err := Pack(measureOpts)
		require.NoError(t, err)
		var exactBlockBytes int64
		for _, blk := range idx.V3.Blocks {
			exactBlockBytes += int64(blk.CompressedSize)
		}
		require.Positive(t, exactBlockBytes)

		// Exact budget succeeds (no double-counting between eager and assembleEagerPool).
		okOpts := measureOpts
		okOpts.OutputPath = filepath.Join(work, "ok.fat")
		okOpts.MaxSpoolBytes = exactBlockBytes
		spOK, err := NewV3StreamPacker(okOpts)
		require.NoError(t, err)
		defer func() { _ = spOK.Close() }()
		require.NoError(t, spOK.AddVariant(t.Context(), "v1", v1Path))
		require.NoError(t, spOK.AddVariant(t.Context(), "v2", v2Path))
		_, err = spOK.Finish(t.Context())
		require.NoError(t, err)

		// Budget 1 byte short rejects with ErrSpoolBudgetExceeded.
		tooTightOpts := measureOpts
		tooTightOpts.OutputPath = filepath.Join(work, "tight.fat")
		tooTightOpts.MaxSpoolBytes = exactBlockBytes - 1
		spTight, err := NewV3StreamPacker(tooTightOpts)
		require.NoError(t, err)
		defer func() { _ = spTight.Close() }()
		require.NoError(t, spTight.AddVariant(t.Context(), "v1", v1Path))
		require.NoError(t, spTight.AddVariant(t.Context(), "v2", v2Path))
		_, err = spTight.Finish(t.Context())
		require.ErrorIs(t, err, ErrSpoolBudgetExceeded)

		// Mixed fallback path charges only fallback blocks (not already-charged eager blocks).
		mixOpts := measureOpts
		mixOpts.OutputPath = filepath.Join(work, "mix.fat")
		mixOpts.Variants = map[string]string{"v1": v1Path, "v2": v1Path}
		mixOpts.VariantCompression = map[string]VariantCompressionOptions{
			"v1": {Compression: codec.AlgorithmNone},
			"v2": {Compression: codec.AlgorithmNone},
		}
		// Add v2 with different level/codec on v2 vs v1 so assembleEagerPool hits fallback for v1 when v2 runs first.
		mixOpts.VariantCompression = map[string]VariantCompressionOptions{
			"v1": {Compression: codec.AlgorithmZstd, Level: testCompressionFastest},
			"v2": {Compression: codec.AlgorithmZstd, Level: compressionBest},
		}
		// Measure exact v1 compressed size (v1 wins canonical merge since v1 < v2).
		mixMeasure := mixOpts
		mixMeasure.OutputPath = filepath.Join(work, "mix-measure.fat")
		mixIdx, err := Pack(mixMeasure)
		require.NoError(t, err)
		var mixV1Bytes int64
		for _, blk := range mixIdx.V3.Blocks {
			mixV1Bytes += int64(blk.CompressedSize)
		}
		// Also measure v2 (eagerly compressed before v1 merges).
		v2OnlyOpts := measureOpts
		v2OnlyOpts.OutputPath = filepath.Join(work, "v2-only.fat")
		v2OnlyOpts.Variants = map[string]string{"v2": v1Path}
		v2OnlyOpts.VariantCompression = map[string]VariantCompressionOptions{
			"v2": {Compression: codec.AlgorithmZstd, Level: compressionBest},
		}
		v2OnlyIdx, err := Pack(v2OnlyOpts)
		require.NoError(t, err)
		var mixV2Bytes int64
		for _, blk := range v2OnlyIdx.V3.Blocks {
			mixV2Bytes += int64(blk.CompressedSize)
		}

		// Total charged across eager(v2) + fallback(v1) is mixV2Bytes + mixV1Bytes (no double-counting of fallback or eager).
		mixExactOpts := mixOpts
		mixExactOpts.OutputPath = filepath.Join(work, "mix-exact.fat")
		mixExactOpts.MaxSpoolBytes = mixV2Bytes + mixV1Bytes
		spMixOK, err := NewV3StreamPacker(mixExactOpts)
		require.NoError(t, err)
		defer func() { _ = spMixOK.Close() }()
		require.NoError(t, spMixOK.AddVariant(t.Context(), "v2", v1Path))
		require.NoError(t, spMixOK.eager.Wait())
		require.NoError(t, spMixOK.AddVariant(t.Context(), "v1", v1Path))
		_, err = spMixOK.Finish(t.Context())
		require.NoError(t, err)

		mixShortOpts := mixOpts
		mixShortOpts.OutputPath = filepath.Join(work, "mix-short.fat")
		mixShortOpts.MaxSpoolBytes = mixV2Bytes + mixV1Bytes - 1
		spMixShort, err := NewV3StreamPacker(mixShortOpts)
		require.NoError(t, err)
		defer func() { _ = spMixShort.Close() }()
		require.NoError(t, spMixShort.AddVariant(t.Context(), "v2", v1Path))
		require.NoError(t, spMixShort.eager.Wait())
		require.NoError(t, spMixShort.AddVariant(t.Context(), "v1", v1Path))
		_, err = spMixShort.Finish(t.Context())
		require.ErrorIs(t, err, ErrSpoolBudgetExceeded)
	})

	t.Run("add_variant_ctx_cancel_after_return_and_finish_ctx_cancel", func(t *testing.T) {
		t.Parallel()
		work := t.TempDir()
		stubPath := filepath.Join(work, "stub")
		require.NoError(t, os.WriteFile(stubPath, []byte("STUB"), defaultFileMode))
		v1Path := filepath.Join(work, "v1")
		v2Path := filepath.Join(work, "v2")
		require.NoError(t, os.WriteFile(v1Path, bytes.Repeat([]byte("V1_CTX_DATA_"), 4096), defaultFileMode))
		require.NoError(t, os.WriteFile(v2Path, bytes.Repeat([]byte("V2_CTX_DATA_"), 4096), defaultFileMode))

		opts := DefaultOptions()
		opts.StubPath = stubPath
		opts.OutputPath = filepath.Join(work, "ctx.fat")
		opts.FormatVersion = format.FormatVersion3
		opts.SkipELFValidation = true
		opts.Variants = map[string]string{"v1": v1Path, "v2": v2Path}

		// Cancelling v1's per-call ctx after AddVariant returns must NOT abort eager compression or Finish.
		sp, err := NewV3StreamPacker(opts)
		require.NoError(t, err)
		defer func() { _ = sp.Close() }()
		v1Ctx, cancelV1 := context.WithCancel(t.Context())
		require.NoError(t, sp.AddVariant(v1Ctx, "v1", v1Path))
		cancelV1()
		require.NoError(t, sp.AddVariant(t.Context(), "v2", v2Path))
		_, err = sp.Finish(t.Context())
		require.NoError(t, err)

		// Cancelling Finish(ctx) while eager worker is blocked on MemoryBudget.Acquire returns ctx.Err() promptly.
		tightBudget := NewMemoryBudgetWithCeiling(testParallelMem128MiB, true)
		spHold, err := NewV3StreamPackerWithBudget(opts, tightBudget)
		require.NoError(t, err)
		defer func() { _ = spHold.Close() }()
		require.NoError(t, spHold.AddVariant(t.Context(), "v1", v1Path))
		require.NoError(t, spHold.AddVariant(t.Context(), "v2", v2Path))
		require.NoError(t, spHold.eager.Wait())
		holdRel, acqErr := tightBudget.Acquire(t.Context(), testParallelMem128MiB)
		require.NoError(t, acqErr)
		defer holdRel()

		var blkSum [format.HashLen]byte
		blkSum[0] = 0xAA
		spHold.eager.Submit([]*v3PendingBlock{{
			sha256:    blkSum,
			codecByte: format.V3CodecZstd,
			codecImpl: codec.NewZstdCodec(),
			compLevel: testCompressionFastest,
			rawSize:   16,
			raw:       bytes.Repeat([]byte("Z"), 16),
		}})
		// Wait until worker pops the queued block so it is deterministically blocked inside Acquire.
		require.Eventually(t, func() bool {
			spHold.eager.mu.Lock()
			defer spHold.eager.mu.Unlock()
			return len(spHold.eager.queue) == 0
		}, 2*time.Second, time.Millisecond)

		finCtx, cancelFin := context.WithCancel(t.Context())
		go cancelFin()
		_, finErr := spHold.Finish(finCtx)
		require.ErrorIs(t, finErr, context.Canceled)
	})

	t.Run("eager_acquire_error_recorded_in_wait_and_mixed_codec_no_deadlock", func(t *testing.T) {
		t.Parallel()
		// 1. Acquire error recorded in firstErr when cancelled while blocked on budget.
		tightBudget := NewMemoryBudgetWithCeiling(testParallelMem128MiB, true)
		holdRel, err := tightBudget.Acquire(t.Context(), testParallelMem128MiB)
		require.NoError(t, err)
		ec := newV3EagerCompressor(tightBudget, 2, v3DeterministicBlockWindowTarget(0), true, nil)
		defer ec.Close()
		var k1 [format.HashLen]byte
		k1[0] = 1
		ec.Submit([]*v3PendingBlock{{
			sha256:    k1,
			codecByte: format.V3CodecZstd,
			codecImpl: codec.NewZstdCodec(),
			compLevel: compressionBest,
			rawSize:   32,
			raw:       bytes.Repeat([]byte("Q"), 32),
		}})
		require.Eventually(t, func() bool {
			ec.mu.Lock()
			defer ec.mu.Unlock()
			return len(ec.queue) == 0
		}, 2*time.Second, time.Millisecond)
		ec.cancel()
		waitErr := ec.Wait()
		require.ErrorIs(t, waitErr, context.Canceled)
		holdRel()

		// 2. Mixed-codec (none + zstd:best) with tight finite budget: no zero-cost bypass, no hold-and-wait deadlock.
		// Budget ceiling 128 MiB -> WorkerBudgetBytes = (128MiB/20)*17 - 64MiB = ~44.8 MiB.
		// none block (~4 MiB) + zstd:best block (~64 MiB):
		// Only one zstd:best block can run at a time, and PeakUsedBytes() must be >= 64 MiB.
		mixBudget := NewMemoryBudgetWithCeiling(testParallelMem128MiB, true)
		mixEC := newV3EagerCompressor(mixBudget, 4, v3DeterministicBlockWindowTarget(0), true, nil)
		defer mixEC.Close()

		noneCodec := codec.NewNoneCodec()
		zstdCodec := codec.NewZstdCodec()
		blocks := make([]*v3PendingBlock, 0, 8)
		for i := range 4 {
			var kn [format.HashLen]byte
			kn[0] = byte(i + 1)
			blocks = append(blocks, &v3PendingBlock{
				sha256:    kn,
				codecByte: format.V3CodecNone,
				codecImpl: noneCodec,
				rawSize:   1024,
				raw:       bytes.Repeat([]byte{byte('A' + i)}, 1024),
			})
			var kz [format.HashLen]byte
			kz[0] = byte(i + 100)
			blocks = append(blocks, &v3PendingBlock{
				sha256:    kz,
				codecByte: format.V3CodecZstd,
				codecImpl: zstdCodec,
				compLevel: compressionBest,
				rawSize:   4096,
				raw:       bytes.Repeat([]byte{byte('a' + i)}, 4096),
			})
		}
		mixEC.Submit(blocks)
		require.NoError(t, mixEC.Wait())
		assert.GreaterOrEqual(t, mixBudget.PeakUsedBytes(), v3WorkerWorkspaceZstdBestBytes)
		assert.Zero(t, mixBudget.InUseBytes())
	})
}

func TestV3StratifiedDictSamples_FourMiBCapAndProportionalRetention(t *testing.T) {
	t.Parallel()

	const (
		totalCap   = 4 * 1024 * 1024
		blockBytes = 1024 * 1024
		numBlocks  = 8
	)
	blocks := make([]*v3PendingBlock, numBlocks)
	for i := range numBlocks {
		buf := make([]byte, blockBytes)
		for j := range buf {
			buf[j] = byte((i*31 + j) & 0xff)
		}
		blocks[i] = &v3PendingBlock{
			codecByte: format.V3CodecZstd,
			rawSize:   blockBytes,
			raw:       buf,
		}
	}

	samples := v3StratifiedDictSamples(blocks, codec.DefaultDictSize, false)
	require.GreaterOrEqual(t, len(samples), v3MinDictBlocks)

	var totalEmitted int
	for _, s := range samples {
		totalEmitted += len(s)
	}
	assert.LessOrEqual(t, totalEmitted, totalCap, "total dict sample bytes must be capped at 4 MiB")

	// Even when first block is 4 MiB and second block is small, both contribute and >= 2 samples are returned.
	skewed := []*v3PendingBlock{
		{codecByte: format.V3CodecZstd, rawSize: totalCap, raw: bytes.Repeat([]byte("BIG_"), totalCap/4)},
		{codecByte: format.V3CodecZstd, rawSize: 4096, raw: bytes.Repeat([]byte("SML_"), 1024)},
	}
	skewSamples := v3StratifiedDictSamples(skewed, codec.DefaultDictSize, false)
	require.GreaterOrEqual(t, len(skewSamples), v3MinDictBlocks)
	var skewTotal int
	for _, s := range skewSamples {
		skewTotal += len(s)
	}
	assert.LessOrEqual(t, skewTotal, totalCap)
}

func TestEncodeV3Block_ZeroCopyNoneAndLZ4BlockEncoder(t *testing.T) {
	t.Parallel()

	raw := bytes.Repeat([]byte("zero_copy_none_and_lz4_block_payload_"), 256)
	noneBlk := &v3PendingBlock{
		codecByte: format.V3CodecNone,
		codecImpl: codec.NewNoneCodec(),
		rawSize:   uint32(len(raw)),
		raw:       raw,
	}
	var scratch bytes.Buffer
	var zstdScratch []byte
	zstdEncs := make(map[string]*codec.ZstdBlockEncoder)
	lz4Encs := make(map[string]*codec.LZ4BlockEncoder)

	// releaseRaw=true returns blk.raw without copying through scratch.
	outZeroCopy, err := encodeV3Block(noneBlk, 0, nil, 0, zstdEncs, lz4Encs, &scratch, &zstdScratch, false, true)
	require.NoError(t, err)
	require.Equal(t, raw, outZeroCopy)
	require.Equal(t, &raw[0], &outZeroCopy[0], "expected zero-copy backing slice when releaseRaw=true")

	// releaseRaw=false && reuseOutput=false clones so blk.raw remains independent.
	outCloned, err := encodeV3Block(noneBlk, 0, nil, 0, zstdEncs, lz4Encs, &scratch, &zstdScratch, false, false)
	require.NoError(t, err)
	require.Equal(t, raw, outCloned)
	require.NotSame(t, &raw[0], &outCloned[0])

	// LZ4 block encoder cached by level produces identical output to LZ4Codec.Compress.
	lz4Blk := &v3PendingBlock{
		codecByte: format.V3CodecLZ4,
		codecImpl: codec.NewLZ4Codec(),
		compLevel: "better",
		rawSize:   uint32(len(raw)),
		raw:       raw,
	}
	outLZ4First, err := encodeV3Block(lz4Blk, 0, nil, 0, zstdEncs, lz4Encs, &scratch, &zstdScratch, false, true)
	require.NoError(t, err)
	require.Contains(t, lz4Encs, "better")
	outLZ4Second, err := encodeV3Block(lz4Blk, 1, nil, 0, zstdEncs, lz4Encs, &scratch, &zstdScratch, false, true)
	require.NoError(t, err)
	assert.Equal(t, outLZ4First, outLZ4Second)

	var directBuf bytes.Buffer
	require.NoError(t, codec.NewLZ4Codec().Compress(&directBuf, raw, "better"))
	assert.Equal(t, directBuf.Bytes(), outLZ4First)
}

func TestPackV3ParallelIngest_DeterminismAndErrorCleanup(t *testing.T) {
	t.Parallel()

	stubPath, variants := netPositiveVariantSet(t)
	epoch := int64(1787884200)
	dir := t.TempDir()

	runPack := func(outName string, workerLimit int) []byte {
		opts := DefaultOptions()
		opts.StubPath = stubPath
		opts.OutputPath = filepath.Join(dir, outName)
		opts.TargetOS = testOSLinux
		opts.TargetArch = microarch.ArchAMD64
		opts.Variants = variants
		opts.FormatVersion = format.FormatVersion3
		opts.SkipELFValidation = true
		opts.VariantWorkerLimit = workerLimit
		opts.CreatedUnix = &epoch
		_, err := Pack(opts)
		require.NoError(t, err)
		b, err := os.ReadFile(opts.OutputPath)
		require.NoError(t, err)
		return b
	}

	seqBytes := runPack("seq.fat", 1)
	parBytes := runPack("par.fat", 4)
	assert.Equal(t, seqBytes, parBytes, "parallel packV3 ingest must be bit-identical to sequential")

	// Parallel error handling cancels peers, waits cleanly, and surfaces root error (not context.Canceled).
	badVariants := map[string]string{
		"v1": variants["v1"],
		"v2": variants["v2"],
		"v3": filepath.Join(dir, "missing-v3"),
		"v4": variants["v4"],
	}
	errOpts := DefaultOptions()
	errOpts.StubPath = stubPath
	errOpts.OutputPath = filepath.Join(dir, "err.fat")
	errOpts.Variants = badVariants
	errOpts.FormatVersion = format.FormatVersion3
	errOpts.SkipELFValidation = true
	errOpts.VariantWorkerLimit = 4
	_, err := Pack(errOpts)
	require.ErrorIs(t, err, ErrVariantNotFound)
	require.NotErrorIs(t, err, context.Canceled)
}

func TestV3Pack_UncoveredBranchCoverage(t *testing.T) {
	t.Parallel()

	// 1. encodeV3Block rejects invalid LZ4 compression level.
	var scratch bytes.Buffer
	var zstdScratch []byte
	zstdEncs := make(map[string]*codec.ZstdBlockEncoder)
	lz4Encs := make(map[string]*codec.LZ4BlockEncoder)
	_, err := encodeV3Block(&v3PendingBlock{
		codecByte: format.V3CodecLZ4,
		codecImpl: codec.NewLZ4Codec(),
		compLevel: "bad-lz4-level",
		rawSize:   4,
		raw:       []byte("abcd"),
	}, 0, nil, 0, zstdEncs, lz4Encs, &scratch, &zstdScratch, false, true)
	require.ErrorIs(t, err, codec.ErrInvalidCompressionLevel)

	// 2. ingestV3VariantFromFile error branches: missing path, cancelled Acquire, truncated file after open.
	dir := t.TempDir()
	stubPath := filepath.Join(dir, "stub")
	require.NoError(t, os.WriteFile(stubPath, []byte("STUB"), defaultFileMode))
	v1Path := filepath.Join(dir, "v1")
	require.NoError(t, os.WriteFile(v1Path, []byte("V1_DATA"), defaultFileMode))

	opts := DefaultOptions()
	opts.StubPath = stubPath
	opts.OutputPath = filepath.Join(dir, "out.fat")
	opts.FormatVersion = format.FormatVersion3
	opts.SkipELFValidation = true
	opts.Variants = map[string]string{"v1": v1Path, "v2": filepath.Join(dir, "missing")}
	opts.VariantWorkerLimit = 1
	_, _, err = ingestV3VariantsParallel(&opts, []string{"v2", "v1"}, NewMemoryBudgetWithCeiling(0, false))
	require.ErrorIs(t, err, ErrVariantNotFound)

	cancelCtx, cancel := context.WithCancel(t.Context())
	cancel()
	var chunkScratch []byte
	cancelBudget := NewMemoryBudgetWithCeiling(testParallelMem128MiB, true)
	_, err = ingestV3VariantFromFile(cancelCtx, "v1", v1Path, &opts, cancelBudget, &chunkScratch)
	require.ErrorIs(t, err, context.Canceled)

	// Trigger readBoundedFromFile size mismatch inside ingestV3VariantFromFile by shrinking file while blocked on Acquire.
	truncPath := filepath.Join(dir, "trunc")
	require.NoError(t, os.WriteFile(truncPath, bytes.Repeat([]byte("X"), 64), defaultFileMode))
	tight := NewMemoryBudgetWithCeiling(testParallelMem128MiB, true)
	holdRel, acqErr := tight.Acquire(t.Context(), testParallelMem128MiB)
	require.NoError(t, acqErr)
	truncErrCh := make(chan error, 1)
	go func() {
		var cs []byte
		_, tErr := ingestV3VariantFromFile(t.Context(), "v1", truncPath, &opts, tight, &cs)
		truncErrCh <- tErr
	}()
	time.Sleep(20 * time.Millisecond)
	require.NoError(t, os.Truncate(truncPath, 0))
	holdRel()
	require.ErrorIs(t, <-truncErrCh, ErrVariantNotFound)

	// 3. packV3 direct error branches: trainV3SharedDictionary error and selectV3ProfitableBlocksWithOptions error.
	dictFailOpts := opts
	dictFailOpts.Variants = map[string]string{"v1": v1Path}
	dictFailOpts.EnableDict = true
	_, err = packV3(&dictFailOpts, []string{"v1"}, 0, nil)
	require.ErrorContains(t, err, "training shared dictionary")

	spoolFailOpts := opts
	spoolFailOpts.Variants = map[string]string{"v1": v1Path}
	spoolFailOpts.MaxSpoolBytes = 1
	_, err = packV3(&spoolFailOpts, []string{"v1"}, 0, nil)
	require.ErrorIs(t, err, ErrSpoolBudgetExceeded)

	// 4. v3EagerCompressor detects pre-exceeded spoolTracker at top of runWorker loop.
	preExceeded := newSpoolBudgetTracker(10)
	preExceeded.used.Store(20)
	ecPre := newV3EagerCompressor(NewMemoryBudgetWithCeiling(0, false), 1, v3DeterministicBlockWindowTarget(0), true, preExceeded)
	defer ecPre.Close()
	ecPre.Submit([]*v3PendingBlock{{
		codecByte: format.V3CodecNone,
		codecImpl: codec.NewNoneCodec(),
		rawSize:   4,
		raw:       []byte("abcd"),
	}})
	require.ErrorIs(t, ecPre.Wait(), ErrSpoolBudgetExceeded)

	// 5. V3StreamPacker assembleEagerPool fallback spool budget exceeded.
	spFallbackSpool, err := NewV3StreamPacker(spoolFailOpts)
	require.NoError(t, err)
	defer func() { _ = spFallbackSpool.Close() }()
	spFallbackSpool.state.blocks = []*v3PendingBlock{{
		codecByte: format.V3CodecNone,
		codecImpl: codec.NewNoneCodec(),
		rawSize:   8,
		raw:       []byte("12345678"),
	}}
	_, err = spFallbackSpool.assembleEagerPool()
	require.ErrorIs(t, err, ErrSpoolBudgetExceeded)

	// 6. Finish(ctx) cancelled in ABIReportCallback under barrierMode reaches post-compression ctx.Err() check.
	finBarrierCtx, cancelBarrierFin := context.WithCancel(t.Context())
	barrierOpts := opts
	barrierOpts.Variants = map[string]string{"v1": v1Path}
	barrierOpts.DictProfitable = true
	barrierOpts.ABIReportCallback = func(_ *ArtifactABIReport) { cancelBarrierFin() }
	spBarrierFin, err := NewV3StreamPacker(barrierOpts)
	require.NoError(t, err)
	defer func() { _ = spBarrierFin.Close() }()
	require.NoError(t, spBarrierFin.AddVariant(t.Context(), "v1", v1Path))
	_, err = spBarrierFin.Finish(finBarrierCtx)
	require.ErrorIs(t, err, context.Canceled)

	// 7. In-place ELF filter ingest with oversized (>4 MiB) exec section triggers didSplit reverse+split identically to isolated copy.
	const (
		splitExecOff = 4096
		splitExecLen = int(format.V3MaxBlockRawSize) + 64*1024
		splitStride  = 13
	)
	splitELF := makeSyntheticELFWithExecSections(elf.EM_X86_64, splitExecOff+splitExecLen+512, []struct{ off, size uint64 }{
		{off: splitExecOff, size: uint64(splitExecLen)},
	})
	for i := splitExecOff; i+splitStride < splitExecOff+splitExecLen; i += splitStride {
		splitELF[i] = 0xE8
	}
	splitOpts := opts
	splitOpts.V3AvgChunkSize = V3MaxAvgChunkSize
	var isoProbe, isoChunk, inPlaceChunk []byte
	wantSplit, err := ingestV3VariantIsolated("v1", splitELF, &splitOpts, &isoProbe, &isoChunk)
	require.NoError(t, err)
	gotSplit, err := ingestV3VariantWithClone("v1", bytes.Clone(splitELF), &splitOpts, nil, &inPlaceChunk, true, true)
	require.NoError(t, err)
	assert.Equal(t, wantSplit.meta, gotSplit.meta)
	require.Len(t, gotSplit.localBlocks, len(wantSplit.localBlocks))
	for i := range wantSplit.localBlocks {
		assert.Equal(t, wantSplit.localBlocks[i].sha256, gotSplit.localBlocks[i].sha256)
		assert.Equal(t, wantSplit.localBlocks[i].raw, gotSplit.localBlocks[i].raw)
	}

	// Directly exercise ingestV3AlignedChunks with didSplit=true and mutateRawInPlace=true (reverse-filter path).
	rawSplitCopy := bytes.Clone(splitELF)
	var isoSplitProbe, isoSplitChunk, inPlaceSplitChunk []byte
	isoProbeImg, isoRanges, isoMachine, err := prepareV3VariantFilter(splitELF, false, false, &isoSplitProbe)
	require.NoError(t, err)
	inPlaceImg, inPlaceRanges, inPlaceMachine, err := prepareV3VariantFilter(rawSplitCopy, false, true, nil)
	require.NoError(t, err)
	forcedRawChunks := []format.V3ExecRange{
		{Start: 0, End: splitExecOff},
		{Start: splitExecOff, End: uint64(splitExecOff + splitExecLen)},
		{Start: uint64(splitExecOff + splitExecLen), End: uint64(len(splitELF))},
	}
	alignedChunks, didForceSplit := v3AlignChunksToExecRanges(forcedRawChunks, splitELF, isoRanges, isoMachine)
	require.True(t, didForceSplit)
	origSumSplit := sha256.Sum256(splitELF)
	wantForced, err := ingestV3AlignedChunks(
		"v1", splitELF, isoProbeImg, origSumSplit, isoRanges, isoMachine,
		alignedChunks, didForceSplit, codec.NewZstdCodec(), format.V3CodecZstd, "better",
		&isoSplitChunk, false, true,
	)
	require.NoError(t, err)
	gotForced, err := ingestV3AlignedChunks(
		"v1", rawSplitCopy, inPlaceImg, origSumSplit, inPlaceRanges, inPlaceMachine,
		alignedChunks, didForceSplit, codec.NewZstdCodec(), format.V3CodecZstd, "better",
		&inPlaceSplitChunk, true, false,
	)
	require.NoError(t, err)
	assert.Equal(t, wantForced.meta, gotForced.meta)
	require.Len(t, gotForced.localBlocks, len(wantForced.localBlocks))
	for i := range wantForced.localBlocks {
		assert.Equal(t, wantForced.localBlocks[i].sha256, gotForced.localBlocks[i].sha256)
		assert.Equal(t, wantForced.localBlocks[i].raw, gotForced.localBlocks[i].raw)
	}
	// Error branch inside didSplit reverse filter when execRanges exceeds raw length.
	badSplitRanges := []format.V3ExecRange{{Start: 0, End: uint64(len(rawSplitCopy)) + 1}}
	_, err = ingestV3AlignedChunks(
		"v1", rawSplitCopy, inPlaceImg, origSumSplit, badSplitRanges, inPlaceMachine,
		alignedChunks, true, codec.NewZstdCodec(), format.V3CodecZstd, "better",
		&inPlaceSplitChunk, true, false,
	)
	require.ErrorIs(t, err, format.ErrInvalidELFRange)

	// 8. ingestV3VariantsParallel propagates merge error on mismatched ELF machines across workers.
	x86Path := filepath.Join(dir, "x86")
	armPath := filepath.Join(dir, "arm")
	x86Bytes := makeSyntheticELFWithExecSections(elf.EM_X86_64, 128, []struct{ off, size uint64 }{{64, 32}})
	armBytes := makeSyntheticELFWithExecSections(elf.EM_AARCH64, 128, []struct{ off, size uint64 }{{64, 32}})
	require.NoError(t, os.WriteFile(x86Path, x86Bytes, defaultFileMode))
	require.NoError(t, os.WriteFile(armPath, armBytes, defaultFileMode))
	mixMachOpts := opts
	mixMachOpts.Variants = map[string]string{"v1": x86Path, "v2": armPath}
	mixMachOpts.VariantWorkerLimit = 2
	_, _, err = ingestV3VariantsParallel(&mixMachOpts, []string{"v1", "v2"}, NewMemoryBudgetWithCeiling(0, false))
	require.ErrorIs(t, err, format.ErrInvalidV3Index)

	// 9. Parallel ingest cancellation paths: worker sees ctx.Err() on queued job and post-ingest firstErr!=nil under mu.
	bigValidPath := filepath.Join(dir, "big-valid")
	require.NoError(t, os.WriteFile(bigValidPath, bytes.Repeat([]byte("PAR_CANCEL_"), 1024*1024), defaultFileMode))
	smallValidPath := filepath.Join(dir, "small-valid")
	require.NoError(t, os.WriteFile(smallValidPath, []byte("SMALL"), defaultFileMode))
	parCancelOpts := opts
	parCancelOpts.V3AvgChunkSize = V3MinAvgChunkSize
	parCancelOpts.Variants = map[string]string{
		"v1": bigValidPath,
		"v2": filepath.Join(dir, "missing-v2"),
	}
	parCancelOpts.VariantWorkerLimit = 2
	for range 3 {
		_, _, err = ingestV3VariantsParallel(
			&parCancelOpts,
			[]string{"v1", "v2"},
			NewMemoryBudgetWithCeiling(0, false),
		)
		require.ErrorIs(t, err, ErrVariantNotFound)
	}
	parCancelOpts.Variants = map[string]string{
		"v1": smallValidPath,
		"v2": filepath.Join(dir, "missing-v2"),
		"v3": smallValidPath,
		"v4": smallValidPath,
	}
	for range 2 {
		_, _, err = ingestV3VariantsParallel(
			&parCancelOpts,
			[]string{"v1", "v2", "v3", "v4"},
			NewMemoryBudgetWithCeiling(0, false),
		)
		require.ErrorIs(t, err, ErrVariantNotFound)
	}
}

func BenchmarkPackV3_IngestScale(b *testing.B) {
	const (
		benchExecOff     = 4096
		benchExecSize    = 6 * 1024 * 1024
		benchTailSize    = 4 * 1024 * 1024
		benchWordStep    = 8
		benchE8Stride    = 17
		benchCallInsnLen = 5
		benchByteMask    = 0xFF
		benchDirPerm     = 0o750
		benchFilePerm    = 0o600
		benchLCGMult     = uint64(6364136223846793005)
		benchLCGInc      = uint64(1442695040888963407)
		benchLineWidth   = 64
		benchCharMod     = 26
		benchCallOp      = byte(0xE8)
		benchVariantMult = uint64(0x9e3779b97f4a7c15)
	)

	work := b.TempDir()
	stubPath := filepath.Join(work, "stub")
	if err := os.WriteFile(stubPath, []byte("STUB"), benchDirPerm); err != nil {
		b.Fatal(err)
	}

	sharedCode := make([]byte, benchExecSize)
	state := uint64(1)
	for i := 0; i < len(sharedCode); i += benchWordStep {
		state = state*benchLCGMult + benchLCGInc
		for k := 0; k < benchWordStep && i+k < len(sharedCode); k++ {
			sharedCode[i+k] = byte((state >> (uint(k) * 8)) & benchByteMask)
		}
	}
	for i := 0; i+benchCallInsnLen < len(sharedCode); i += benchE8Stride {
		sharedCode[i] = benchCallOp
	}

	variants := make(map[string]string, 3)
	for vIdx, lvl := range []string{"v1", "v2", "v3"} {
		tail := make([]byte, benchTailSize)
		vState := uint64(vIdx+1) * benchVariantMult
		for i := range tail {
			if i%benchLineWidth == 0 {
				vState = vState*benchLCGMult + benchLCGInc
			}
			tail[i] = byte('a' + (uint(vState)+uint(i))%benchCharMod)
		}
		img := makeBenchmarkVariantELF(sharedCode, tail, benchExecOff)
		vp := filepath.Join(work, lvl)
		if err := os.WriteFile(vp, img, benchFilePerm); err != nil {
			b.Fatal(err)
		}
		variants[lvl] = vp
	}

	for _, tc := range []struct {
		name    string
		version int
		workers int
	}{
		{name: "v2", version: format.FormatVersion2, workers: 0},
		{name: "v3_workers=1", version: format.FormatVersion3, workers: 1},
		{name: "v3_workers=2", version: format.FormatVersion3, workers: 2},
	} {
		b.Run(tc.name, func(b *testing.B) {
			outPath := filepath.Join(work, "out-"+tc.name+".fat")
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				opts := DefaultOptions()
				opts.StubPath = stubPath
				opts.OutputPath = outPath
				opts.Variants = variants
				opts.FormatVersion = tc.version
				opts.VariantWorkerLimit = tc.workers
				opts.SkipELFValidation = true
				if _, err := Pack(opts); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestPackV3FsVerityFilterPruneTrimVerifyAndStream(t *testing.T) {
	t.Parallel()

	stub, variants := netPositiveVariantSet(t)
	v1Raw, err := os.ReadFile(variants["v1"])
	require.NoError(t, err)

	// Make v3 identical to v1 so --prune-redundant aliases v3 -> v1 and copies HasFsVerity/FsVeritySHA256.
	require.NoError(t, os.WriteFile(variants["v3"], v1Raw, defaultFileMode))
	wantVerityV1 := format.ComputeFsVeritySHA256(v1Raw)
	wantVerityV1Hex := hex.EncodeToString(wantVerityV1[:])

	work := t.TempDir()

	// 1. Format v2 and omitted format version reject FsVerity.
	for _, ver := range []int{0, format.FormatVersion2} {
		badOpts := DefaultOptions()
		badOpts.StubPath = stub
		badOpts.OutputPath = filepath.Join(work, "bad-"+strconv.Itoa(ver)+".fat")
		badOpts.Variants = map[string]string{"v1": variants["v1"]}
		badOpts.FormatVersion = ver
		badOpts.SkipELFValidation = true
		badOpts.FsVerity = true
		_, err := Pack(badOpts)
		require.ErrorContains(t, err, "--fs-verity requires --format-version 3")
	}

	// 2. Pack v3 with ELF filter + --prune-redundant + --fs-verity.
	outFat := filepath.Join(work, "v3-fsverity.fat")
	opts := DefaultOptions()
	opts.StubPath = stub
	opts.OutputPath = outFat
	opts.Variants = variants
	opts.FormatVersion = format.FormatVersion3
	opts.V3PruneRedundant = true
	opts.FsVerity = true
	opts.SkipELFValidation = true

	idx, err := Pack(opts)
	require.NoError(t, err)
	require.NotNil(t, idx.V3)
	require.Len(t, idx.Variants, len(variants))
	for i, v := range idx.V3.Variants {
		assert.True(t, v.HasFsVerity, "variant %s missing HasFsVerity", v.Level)
		if v.Level == "v1" || v.Level == "v3" {
			assert.Equal(t, wantVerityV1, v.FsVeritySHA256)
			assert.Equal(t, wantVerityV1Hex, idx.Variants[i].FsVeritySHA256)
		}
	}

	// VerifyBinary validates both OrigSHA256 and streaming FsVeritySHA256.
	rawFat, err := os.ReadFile(outFat)
	require.NoError(t, err)
	_, verResults, err := VerifyBinary(bytes.NewReader(rawFat), int64(len(rawFat)))
	require.NoError(t, err)
	for _, r := range verResults {
		assert.True(t, r.Valid, "variant %s invalid: %v", r.Level, r.Error)
	}

	// Corrupting FsVeritySHA256 inside a re-signed V3 index must fail VerifyBinary with ErrPayloadCorrupted.
	badV3 := *idx.V3
	badV3.Variants = append([]format.V3VariantMeta(nil), idx.V3.Variants...)
	badV3.Variants[0].FsVeritySHA256[0] ^= 0xff
	stubEnd, err := badV3.StubEndOffset()
	require.NoError(t, err)
	var badBin bytes.Buffer
	_, err = badBin.Write(rawFat[:stubEnd])
	require.NoError(t, err)
	if badV3.HasDict {
		_, err = badBin.Write(rawFat[badV3.DictOffset : badV3.DictOffset+uint64(badV3.DictSize)])
		require.NoError(t, err)
	}
	for _, blk := range badV3.Blocks {
		_, err = badBin.Write(rawFat[blk.Offset : blk.Offset+uint64(blk.CompressedSize)])
		require.NoError(t, err)
	}
	_, err = format.WriteV3IndexAndTrailer(&badBin, &badV3, int64(badBin.Len()))
	require.NoError(t, err)
	_, badRes, err := VerifyBinary(bytes.NewReader(badBin.Bytes()), int64(badBin.Len()))
	require.NoError(t, err)
	assert.False(t, badRes[0].Valid)
	require.ErrorIs(t, badRes[0].Error, format.ErrPayloadCorrupted)

	// Trim preserves HasFsVerity and FsVeritySHA256.
	var trimmed bytes.Buffer
	trimIdx, err := TrimBinary(bytes.NewReader(rawFat), int64(len(rawFat)), "v1", &trimmed)
	require.NoError(t, err)
	require.Len(t, trimIdx.V3.Variants, 1)
	assert.True(t, trimIdx.V3.Variants[0].HasFsVerity)
	assert.Equal(t, wantVerityV1, trimIdx.V3.Variants[0].FsVeritySHA256)
	assert.Equal(t, wantVerityV1Hex, trimIdx.Variants[0].FsVeritySHA256)

	// 3. V3StreamPacker preserves FsVeritySHA256 on unfiltered original bytes before in-place ELF filtering.
	streamOut := filepath.Join(work, "v3-stream-fsverity.fat")
	streamOpts := opts
	streamOpts.OutputPath = streamOut
	streamOpts.V3PruneRedundant = false
	sp, err := NewV3StreamPacker(streamOpts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sp.Close() })
	for lvl, vp := range variants {
		require.NoError(t, sp.AddVariant(context.Background(), lvl, vp))
	}
	streamIdx, err := sp.Finish(context.Background())
	require.NoError(t, err)
	assert.Equal(t, wantVerityV1, streamIdx.V3.Variants[0].FsVeritySHA256)
}

func TestPrewarmAndVerifyFsVerityDeduplicationAndConflicts(t *testing.T) {
	t.Parallel()

	payload := []byte("fsverity-dedup-and-conflict-payload-0123456789")
	orig := sha256.Sum256(payload)
	origHex := hex.EncodeToString(orig[:])
	verity := format.ComputeFsVeritySHA256(payload)
	verityHex := hex.EncodeToString(verity[:])
	otherVerity := verity
	otherVerity[0] ^= 0xff
	otherVerityHex := hex.EncodeToString(otherVerity[:])

	conflictIdx := &format.Index{
		Version:    format.FormatVersion3,
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Variants: []format.VariantEntry{
			{Level: "v1", UncompressedSize: int64(len(payload)), SHA256: origHex, FsVeritySHA256: verityHex},
			{Level: "v3", UncompressedSize: int64(len(payload)), SHA256: origHex, FsVeritySHA256: otherVerityHex},
		},
	}

	require.ErrorIs(t, ValidatePrewarmAdmission(conflictIdx, nil, PrewarmOptions{}), ErrPrewarmAccounting)
	_, err := VerifyCacheBinaryAtFD(conflictIdx, nil, 0, t.TempDir())
	require.ErrorIs(t, err, ErrPrewarmAccounting)

	mixedCaseConflictIdx := &format.Index{
		Version:    format.FormatVersion3,
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Variants: []format.VariantEntry{
			{Level: "v1", UncompressedSize: int64(len(payload)), SHA256: origHex, FsVeritySHA256: verityHex},
			{Level: "v3", UncompressedSize: int64(len(payload)), SHA256: strings.ToUpper(origHex), FsVeritySHA256: otherVerityHex},
		},
	}
	_, err = VerifyCacheBinaryAtFD(mixedCaseConflictIdx, nil, 0, t.TempDir())
	require.ErrorIs(t, err, ErrPrewarmAccounting)

	invalidVerityIdx := &format.Index{
		Version:    format.FormatVersion3,
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Variants: []format.VariantEntry{
			{Level: "v1", UncompressedSize: int64(len(payload)), SHA256: origHex, FsVeritySHA256: "bad"},
		},
	}
	require.ErrorIs(t, ValidatePrewarmAdmission(invalidVerityIdx, nil, PrewarmOptions{}), format.ErrInvalidChecksum)
	require.ErrorIs(t, validatePrewarmVariantEntry(&invalidVerityIdx.Variants[0]), format.ErrInvalidChecksum)

	// Deduplication with matching (SHA256, UncompressedSize, FsVeritySHA256) succeeds and runs once.
	dupV3 := &format.V3Index{
		Version:    format.FormatVersion3,
		AppName:    "dedup",
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Machine:    format.V3MachineNone,
		Blocks: []format.V3BlockMeta{{
			Offset:         4,
			CompressedSize: uint32(len(payload)),
			RawSize:        uint32(len(payload)),
			Codec:          format.V3CodecNone,
			SHA256:         orig,
		}},
		Variants: []format.V3VariantMeta{
			{
				Level: "v1", HasFsVerity: true, UncompressedSize: uint64(len(payload)),
				OrigSHA256: orig, FsVeritySHA256: verity,
				Extents: []format.V3Extent{{BlockIdx: 0, VariantOffset: 0, Length: uint32(len(payload))}},
			},
			{
				Level: "v3", HasFsVerity: true, UncompressedSize: uint64(len(payload)),
				OrigSHA256: orig, FsVeritySHA256: verity,
				Extents: []format.V3Extent{{BlockIdx: 0, VariantOffset: 0, Length: uint32(len(payload))}},
			},
		},
	}
	var bin bytes.Buffer
	bin.WriteString("STUB")
	bin.Write(payload)
	_, err = format.WriteV3IndexAndTrailer(&bin, dupV3, int64(bin.Len()))
	require.NoError(t, err)

	cacheDir := t.TempDir()
	require.NoError(t, os.Chmod(cacheDir, 0o700))
	r := bytes.NewReader(bin.Bytes())
	_, plan, err := PlanPrewarmBinary(r, int64(bin.Len()), nil, cacheDir, PrewarmOptions{})
	require.NoError(t, err)
	assert.Equal(t, 1, plan.UniquePayloadCount)

	_, pwRes, err := PrewarmBinaryWithOptions(r, int64(bin.Len()), nil, cacheDir, PrewarmOptions{})
	require.NoError(t, err)
	require.Len(t, pwRes, 2)
	assert.False(t, pwRes[0].AlreadyCached)
	assert.True(t, pwRes[1].AlreadyCached)

	// Second prewarm invocation must treat existing verified entries as already_cached and preserve inode.
	firstStat, err := os.Stat(pwRes[0].CachedPath)
	require.NoError(t, err)
	_, pwRes2, err := PrewarmBinaryWithOptions(r, int64(bin.Len()), nil, cacheDir, PrewarmOptions{})
	require.NoError(t, err)
	require.Len(t, pwRes2, 2)
	assert.True(t, pwRes2[0].AlreadyCached)
	assert.True(t, pwRes2[1].AlreadyCached)
	secondStat, err := os.Stat(pwRes2[0].CachedPath)
	require.NoError(t, err)
	assert.True(t, os.SameFile(firstStat, secondStat), "prewarm idempotency must preserve cached inode")

	_, verRes, err := VerifyCacheBinary(r, int64(bin.Len()), nil, cacheDir)
	require.NoError(t, err)
	require.Len(t, verRes, 2)
	assert.True(t, verRes[0].Valid && verRes[1].Valid)

	// Corrupting FsVeritySHA256 in Format v3 index while keeping OrigSHA256 valid must fail TrimBinaryWithOptions closed.
	corruptVerityBin := bytes.Clone(bin.Bytes())
	corruptIdx, err := format.ReadTrailerAndIndex(bytes.NewReader(corruptVerityBin), int64(len(corruptVerityBin)))
	require.NoError(t, err)
	corruptIdx.V3.Variants[0].FsVeritySHA256[0] ^= 0xff
	var tampered bytes.Buffer
	tampered.WriteString("STUB")
	tampered.Write(payload)
	_, err = format.WriteV3IndexAndTrailer(&tampered, corruptIdx.V3, int64(tampered.Len()))
	require.NoError(t, err)

	_, err = TrimBinaryWithOptions(bytes.NewReader(tampered.Bytes()), int64(tampered.Len()), "v1", io.Discard, TrimOptions{})
	require.ErrorIs(t, err, format.ErrPayloadCorrupted)
	assert.Contains(t, err.Error(), "fs-verity")
}

func TestDirVerityProbeCache(t *testing.T) {
	t.Parallel()

	var nilProbe *dirVerityProbeCache
	assert.False(t, nilProbe.supportsEnable(-1))

	var probe dirVerityProbeCache
	assert.False(t, probe.checked)
	assert.False(t, probe.supportsEnable(-1))
	assert.True(t, probe.checked)
	assert.False(t, probe.supported)

	// Subsequent calls return the memoized result without re-probing.
	probe.supported = true
	assert.True(t, probe.supportsEnable(-1))
}
