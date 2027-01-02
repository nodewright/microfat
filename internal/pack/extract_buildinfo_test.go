package pack

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"testing"

	"github.com/nodewright/microfat"
	"github.com/nodewright/microfat/internal/codec"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type errReaderAt struct{}

func (errReaderAt) ReadAt([]byte, int64) (int, error) {
	return 0, errors.New("synthetic read error")
}

type errReaderAtPrefix struct {
	base       []byte
	failBefore int64
}

func (f errReaderAtPrefix) ReadAt(p []byte, off int64) (int, error) {
	if off < f.failBefore {
		return 0, errors.New("injected prefix read error")
	}
	if off >= int64(len(f.base)) {
		return 0, io.EOF
	}
	n := copy(p, f.base[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func appendNoteRecord(buf *bytes.Buffer, owner string, noteType uint32, desc []byte) {
	nameBytes := append([]byte(owner), 0)
	_ = binary.Write(buf, binary.LittleEndian, uint32(len(nameBytes)))
	_ = binary.Write(buf, binary.LittleEndian, uint32(len(desc)))
	_ = binary.Write(buf, binary.LittleEndian, noteType)
	buf.Write(nameBytes)
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
	buf.Write(desc)
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
}

func buildSyntheticRustStubELF(t *testing.T, profile string) []byte {
	t.Helper()
	var stubNote bytes.Buffer
	appendNoteRecord(&stubNote, format.MicrofatNoteOwner, format.MicrofatStubNoteType, []byte(
		"stub_impl=rust\nprofile="+profile+"\nrustc_version=1.100.1\n"+
			"target_triple=x86_64-unknown-linux-musl\nbaseline_tier=v1\n"+
			"crate_version=0.5.0\ncommit=abc1234\n",
	))
	var depsNote bytes.Buffer
	appendNoteRecord(&depsNote, format.MicrofatNoteOwner, format.MicrofatDepsNoteType, []byte(
		"zrip-core=0.14.0\nlibc=0.2.183\n",
	))

	const (
		ehdrSize = 64
		phdrSize = 56
	)
	segs := [][]byte{stubNote.Bytes(), depsNote.Bytes()}
	hdrsSize := ehdrSize + len(segs)*phdrSize
	var payload bytes.Buffer
	offsets := make([]uint64, len(segs))
	for i, seg := range segs {
		offsets[i] = uint64(hdrsSize + payload.Len())
		payload.Write(seg)
	}

	out := make([]byte, hdrsSize+payload.Len())
	out[0], out[1], out[2], out[3] = elf.ELFMAG[0], elf.ELFMAG[1], elf.ELFMAG[2], elf.ELFMAG[3]
	out[4] = byte(elf.ELFCLASS64)
	out[5] = byte(elf.ELFDATA2LSB)
	out[6] = byte(elf.EV_CURRENT)
	le := binary.LittleEndian
	le.PutUint16(out[16:18], uint16(elf.ET_EXEC))
	le.PutUint16(out[18:20], uint16(elf.EM_X86_64))
	le.PutUint32(out[20:24], uint32(elf.EV_CURRENT))
	le.PutUint64(out[32:40], ehdrSize)
	le.PutUint16(out[52:54], ehdrSize)
	le.PutUint16(out[54:56], phdrSize)
	le.PutUint16(out[56:58], uint16(len(segs)))
	for i, seg := range segs {
		ph := out[ehdrSize+i*phdrSize : ehdrSize+(i+1)*phdrSize]
		le.PutUint32(ph[0:4], uint32(elf.PT_NOTE))
		le.PutUint32(ph[4:8], uint32(elf.PF_R))
		le.PutUint64(ph[8:16], offsets[i])
		le.PutUint64(ph[32:40], uint64(len(seg)))
		le.PutUint64(ph[40:48], uint64(len(seg)))
		le.PutUint64(ph[48:56], 4)
	}
	copy(out[hdrsSize:], payload.Bytes())
	return out
}

func TestExtractVariantAndBytesAcrossFormats(t *testing.T) {
	t.Parallel()

	work := t.TempDir()
	exePath, exeBytes := testutil.WriteTinyGoBinary(t, work, "tiny-go-elf")
	sum := sha256.Sum256(exeBytes)
	expectedHex := hex.EncodeToString(sum[:])

	stubPath := filepath.Join(work, "rust-stub")
	require.NoError(t, os.WriteFile(stubPath, buildSyntheticRustStubELF(t, "minimal"), 0o755))

	nonGoPath := filepath.Join(work, "non-go")
	nonGoBytes := make([]byte, 8192)
	copy(nonGoBytes, buildSyntheticRustStubELF(t, "full"))
	require.NoError(t, os.WriteFile(nonGoPath, nonGoBytes, 0o755))

	for _, formatVer := range []int{format.FormatVersion2, format.FormatVersion3} {
		outPath := filepath.Join(work, "fat-v"+string(rune('0'+formatVer)))
		opts := DefaultOptions()
		opts.StubPath = stubPath
		opts.OutputPath = outPath
		opts.AppName = "extract-test"
		opts.TargetOS = testOSLinux
		opts.TargetArch = testArchAMD64
		opts.FormatVersion = formatVer
		opts.Compression = codec.AlgorithmZstd
		opts.EnableDict = true
		opts.DictSize = 16384
		opts.SkipELFValidation = true
		opts.Variants = map[string]string{
			"v1": exePath,
			"v3": nonGoPath,
		}
		_, err := Pack(opts)
		require.NoError(t, err)

		f, err := os.Open(outPath)
		require.NoError(t, err)
		stat, err := f.Stat()
		require.NoError(t, err)

		// Extract using normalized alias ("AMD64_V1" / "V1")
		var extracted bytes.Buffer
		idx, entry, err := ExtractVariant(f, stat.Size(), "amd64_v1", &extracted)
		require.NoError(t, err)
		assert.Equal(t, formatVer, idx.Version)
		assert.Equal(t, "v1", entry.Level)
		assert.Equal(t, expectedHex, entry.SHA256)
		assert.Equal(t, exeBytes, extracted.Bytes())

		_, _, gotBytes, err := ExtractVariantBytes(f, stat.Size(), "V1")
		require.NoError(t, err)
		assert.Equal(t, exeBytes, gotBytes)

		// InspectBuildInfo reads Rust note stub + Go v1 buildinfo + non-Go v3 gracefully
		_, bi, err := InspectBuildInfo(f, stat.Size())
		require.NoError(t, err)
		assert.Len(t, bi.BinarySHA256, 64)
		assert.Equal(t, format.StubEngineRustMinimal, bi.Stub.Engine)
		assert.Equal(t, "rust", bi.Stub.Impl)
		assert.Equal(t, "minimal", bi.Stub.Profile)
		assert.Equal(t, "rustc1.100.1", bi.Stub.Toolchain)
		assert.Equal(t, "abc1234", bi.Stub.Commit)
		assert.Equal(t, []CrateDep{{Name: "libc", Version: "0.2.183"}, {Name: "zrip-core", Version: "0.14.0"}}, bi.Stub.RustDeps)
		require.Len(t, bi.Variants, 2)
		assert.True(t, bi.Variants[0].HasBuildInfo)
		assert.NotEmpty(t, bi.Variants[0].GoVersion)
		assert.False(t, bi.Variants[1].HasBuildInfo)
		assert.NotEmpty(t, bi.Variants[1].BuildInfoError)
		assert.False(t, bi.HasDrift)
		_ = f.Close()
	}
}

func TestExtractVariantErrorPaths(t *testing.T) {
	t.Parallel()

	work := t.TempDir()
	p1 := filepath.Join(work, "v1")
	p2 := filepath.Join(work, "v2")
	require.NoError(t, os.WriteFile(p1, []byte("payload-one-1234567890"), 0o755))
	require.NoError(t, os.WriteFile(p2, []byte("payload-two-abcdefghij"), 0o755))

	stubPath := filepath.Join(work, "stub")
	require.NoError(t, os.WriteFile(stubPath, []byte("stub-prefix"), 0o755))

	outPath := filepath.Join(work, "fat")
	opts := DefaultOptions()
	opts.StubPath = stubPath
	opts.OutputPath = outPath
	opts.AppName = "err-test"
	opts.TargetOS = testOSLinux
	opts.TargetArch = testArchAMD64
	opts.Compression = codec.AlgorithmNone
	opts.SkipELFValidation = true
	opts.Variants = map[string]string{"v1": p1, "v2": p2}
	idx, err := Pack(opts)
	require.NoError(t, err)

	data, err := os.ReadFile(outPath)
	require.NoError(t, err)

	// Not a fat binary
	_, _, err = ExtractVariant(bytes.NewReader([]byte("plain")), 5, "v1", io.Discard)
	require.Error(t, err)

	// Missing variant
	_, _, _, err = ExtractVariantBytes(bytes.NewReader(data), int64(len(data)), "v4")
	require.ErrorContains(t, err, "not found")

	// Corrupt payload triggers ErrChecksumMismatch and ExtractVariantBytes returns nil bytes
	corrupt := append([]byte(nil), data...)
	corrupt[idx.Variants[0].Offset+2] ^= 0xff
	_, _, got, err := ExtractVariantBytes(bytes.NewReader(corrupt), int64(len(corrupt)), "v1")
	require.ErrorIs(t, err, ErrChecksumMismatch)
	assert.Nil(t, got)

	// Direct extractVariantWithDict boundary errors
	err = extractVariantWithDict(bytes.NewReader(data), idx, format.VariantEntry{Level: "v1", SHA256: "bad"}, nil, io.Discard)
	require.ErrorIs(t, err, format.ErrInvalidChecksum)

	err = extractVariantWithDict(bytes.NewReader(data), idx, format.VariantEntry{
		Level:            "v1",
		SHA256:           idx.Variants[0].SHA256,
		UncompressedSize: 0,
	}, nil, io.Discard)
	require.ErrorIs(t, err, format.ErrPayloadTooLarge)

	err = extractVariantWithDict(bytes.NewReader(data), idx, format.VariantEntry{
		Level:            "v1",
		SHA256:           idx.Variants[0].SHA256,
		UncompressedSize: 10,
		Compression:      "unknown-codec",
	}, nil, io.Discard)
	require.ErrorContains(t, err, "lookup codec")

	err = extractVariantWithDict(bytes.NewReader([]byte("truncated")), idx, format.VariantEntry{
		Level:            "v1",
		SHA256:           idx.Variants[0].SHA256,
		UncompressedSize: idx.Variants[0].UncompressedSize,
		CompressedSize:   idx.Variants[0].CompressedSize,
		Offset:           idx.Variants[0].Offset,
		Compression:      codec.AlgorithmNone,
	}, nil, io.Discard)
	require.ErrorContains(t, err, "decompressing variant")

	// Corrupt dictionary fails both ExtractVariant and InspectBuildInfo
	dictOpts := opts
	dictOpts.OutputPath = filepath.Join(work, "fat-dict")
	dictOpts.Compression = codec.AlgorithmZstd
	dictOpts.EnableDict = true
	dictOpts.DictSize = 1024
	dictIdx, err := Pack(dictOpts)
	require.NoError(t, err)
	dictData, err := os.ReadFile(dictOpts.OutputPath)
	require.NoError(t, err)
	corruptDict := append([]byte(nil), dictData...)
	corruptDict[dictIdx.DictionaryOffset] ^= 0xff
	_, _, err = ExtractVariant(bytes.NewReader(corruptDict), int64(len(corruptDict)), "v1", io.Discard)
	require.ErrorIs(t, err, format.ErrDictionaryCorrupted)
	_, _, err = InspectBuildInfo(bytes.NewReader(corruptDict), int64(len(corruptDict)))
	require.ErrorIs(t, err, format.ErrDictionaryCorrupted)
}

func TestInspectBuildInfoStubsAndErrors(t *testing.T) {
	t.Parallel()

	work := t.TempDir()
	exePath, exeBytes := testutil.WriteTinyGoBinary(t, work, "tiny-go-elf")
	require.Greater(t, len(exeBytes), 64)

	plainStub := filepath.Join(work, "plain-stub")
	require.NoError(t, os.WriteFile(plainStub, []byte("plain-non-elf-stub"), 0o755))

	outPath := filepath.Join(work, "fat-go-stub")
	opts := DefaultOptions()
	opts.StubPath = exePath
	opts.OutputPath = outPath
	opts.AppName = "go-stub-test"
	opts.TargetOS = testOSLinux
	opts.TargetArch = testArchAMD64
	opts.Compression = codec.AlgorithmNone
	opts.SkipELFValidation = true
	opts.Variants = map[string]string{"v1": plainStub}
	_, err := Pack(opts)
	require.NoError(t, err)

	f, err := os.Open(outPath)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	stat, err := f.Stat()
	require.NoError(t, err)

	_, bi, err := InspectBuildInfo(f, stat.Size())
	require.NoError(t, err)
	assert.Equal(t, "go", bi.Stub.Impl)
	assert.Equal(t, format.StubEngineUnknown, bi.Stub.Engine)
	assert.NotEmpty(t, bi.Stub.Toolchain)
	assert.NotEmpty(t, bi.Stub.MainModule)
	assert.NotEmpty(t, bi.Stub.GoDeps)

	// Unknown non-ELF stub
	outPlain := filepath.Join(work, "fat-plain-stub")
	opts.StubPath = plainStub
	opts.OutputPath = outPlain
	_, err = Pack(opts)
	require.NoError(t, err)
	pf, err := os.Open(outPlain)
	require.NoError(t, err)
	defer func() { _ = pf.Close() }()
	pStat, err := pf.Stat()
	require.NoError(t, err)

	_, biPlain, err := InspectBuildInfo(pf, pStat.Size())
	require.NoError(t, err)
	assert.Equal(t, format.StubEngineUnknown, biPlain.Stub.Engine)
	assert.Empty(t, biPlain.Stub.Impl)

	// Error helpers coverage
	_, _, err = InspectBuildInfo(bytes.NewReader([]byte("nope")), 4)
	require.Error(t, err)

	corruptBody, err := os.ReadFile(outPlain)
	require.NoError(t, err)
	corruptBody[len(corruptBody)-60] ^= 0x00 // ensure index stays valid while corrupting payload byte below
	// Flip byte inside payload (immediately after stub)
	corruptBody[len("plain-non-elf-stub")] ^= 0xff
	_, _, err = InspectBuildInfo(bytes.NewReader(corruptBody), int64(len(corruptBody)))
	require.ErrorIs(t, err, ErrChecksumMismatch)

	_, err = inspectBuildInfoFromIndex(bytes.NewReader(corruptBody), 100, &format.Index{
		Version: format.FormatVersion3, V3: &format.V3Index{},
	})
	require.ErrorIs(t, err, format.ErrInvalidV3Index)

	_, _, err = InspectBuildInfo(errReaderAtPrefix{base: corruptBody, failBefore: 5}, int64(len(corruptBody)))
	require.ErrorContains(t, err, "hashing fat binary stub prefix")

	_, err = stubEndOffset(&format.Index{
		Version:          format.FormatVersion2,
		DictionaryOffset: 0,
		DictionarySize:   10,
		Variants:         []format.VariantEntry{{Offset: 50}},
	}, 100)
	require.ErrorContains(t, err, "invalid stub offset")

	_, _, err = hashBinaryAndStub(errReaderAt{}, 10, 20)
	require.ErrorContains(t, err, "hashing fat binary stub prefix")

	_, _, err = hashBinaryAndStub(bytes.NewReader(make([]byte, 5)), 10, 20)
	require.ErrorContains(t, err, "short read hashing fat binary stub prefix")

	_, _, err = hashBinaryAndStub(bytes.NewReader(make([]byte, 15)), 10, 20)
	require.ErrorContains(t, err, "short read hashing fat binary body")

	_, _, err = hashBinaryAndStub(&failAfterReaderAt{base: make([]byte, 20), failAt: 10}, 10, 20)
	require.ErrorContains(t, err, "hashing fat binary body")

	// Unit tests for goStubProfile, settingsFromBuildInfo, moduleDepsFromBuildInfo, and computeDependencyDrift
	assert.Equal(t, "minimal", goStubProfile(format.StubEngineGoMinimal))
	assert.Equal(t, "full", goStubProfile(format.StubEngineGoFull))
	assert.Empty(t, goStubProfile(format.StubEngineUnknown))

	assert.Nil(t, settingsFromBuildInfo(&buildinfo.BuildInfo{}))
	assert.Nil(t, moduleDepsFromBuildInfo(&buildinfo.BuildInfo{}))
	const sampleVer = "v1.0.0"
	mods := moduleDepsFromBuildInfo(&buildinfo.BuildInfo{
		Deps: []*debug.Module{
			{Path: "b.example/pkg", Version: "v2.0.0"},
			{Path: "a.example/pkg", Version: "v1.1.0", Replace: &debug.Module{Path: "local/b", Version: "v0.0.1", Sum: "h1:rep"}},
			{Path: "a.example/pkg", Version: sampleVer, Replace: &debug.Module{Path: "local/a", Version: "v0.0.1"}},
			{Path: "a.example/pkg", Version: sampleVer, Replace: &debug.Module{Path: "local/0", Version: "v0.0.1"}},
		},
	})
	require.Len(t, mods, 4)
	assert.Equal(t, "local/0", mods[0].ReplacePath)
	assert.Equal(t, "local/a", mods[1].ReplacePath)
	assert.Equal(t, "v1.1.0", mods[2].Version)

	drift := computeDependencyDrift([]VariantBuildInfo{
		{Level: "v0", HasBuildInfo: false},
		{
			Level:        "v1",
			HasBuildInfo: true,
			Deps: []ModuleDep{
				{Path: "example.com/same", Version: sampleVer, Sum: "h1:same"},
				{Path: "example.com/diff", Version: sampleVer},
				{Path: "example.com/onlyv1", Version: "v0.1.0"},
				{Path: "example.com/replaced", Version: sampleVer, ReplacePath: "example.com/fork", ReplaceVer: "v1.1.0", ReplaceSum: "h1:rep"},
			},
		},
		{
			Level:        "v3",
			HasBuildInfo: true,
			Deps: []ModuleDep{
				{Path: "example.com/same", Version: sampleVer, Sum: "h1:same"},
				{Path: "example.com/diff", Version: "v1.2.0"},
				{Path: "example.com/replaced", Version: sampleVer, ReplacePath: "example.com/fork", ReplaceVer: "v1.2.0", ReplaceSum: "h1:rep2"},
			},
		},
	})
	require.Len(t, drift, 3)
	assert.Equal(t, "example.com/diff", drift[0].Path)
	assert.Equal(t, map[string]string{"v1": "v1.0.0", "v3": "v1.2.0"}, drift[0].Variants)
	assert.Equal(t, "example.com/onlyv1", drift[1].Path)
	assert.Equal(t, absentModuleCoordinate, drift[1].Variants["v3"])
	assert.Equal(t, "example.com/replaced", drift[2].Path)
}

type failAfterReaderAt struct {
	base   []byte
	failAt int64
}

func (f *failAfterReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= f.failAt {
		return 0, errors.New("injected read error after prefix")
	}
	if off+int64(len(p)) > int64(len(f.base)) {
		n := copy(p, f.base[off:])
		return n, io.EOF
	}
	n := copy(p, f.base[off:off+int64(len(p))])
	return n, nil
}

func TestInspectBuildInfoWithIndexAndExtractWithIndexGuards(t *testing.T) {
	t.Parallel()

	work := t.TempDir()
	exePath, exeBytes := testutil.WriteTinyGoBinary(t, work, "tiny-go-elf")
	stubPath := filepath.Join(work, "rust-stub")
	require.NoError(t, os.WriteFile(stubPath, buildSyntheticRustStubELF(t, "minimal"), 0o755))

	for _, formatVer := range []int{format.FormatVersion2, format.FormatVersion3} {
		outPath := filepath.Join(work, "fat-v"+string(rune('0'+formatVer)))
		opts := DefaultOptions()
		opts.StubPath = stubPath
		opts.OutputPath = outPath
		opts.AppName = "with-index-test"
		opts.TargetOS = testOSLinux
		opts.TargetArch = testArchAMD64
		opts.FormatVersion = formatVer
		opts.Compression = codec.AlgorithmLZ4
		opts.SkipELFValidation = true
		opts.Variants = map[string]string{"v1": exePath}
		_, err := Pack(opts)
		require.NoError(t, err)

		f, err := os.Open(outPath)
		require.NoError(t, err)
		stat, err := f.Stat()
		require.NoError(t, err)

		idx, err := format.ReadTrailerAndIndex(f, stat.Size())
		require.NoError(t, err)

		var out bytes.Buffer
		entry, err := ExtractVariantWithIndex(f, idx, "v1", &out)
		require.NoError(t, err)
		assert.Equal(t, "v1", entry.Level)
		assert.Equal(t, exeBytes, out.Bytes())

		entryBytes, gotBytes, err := ExtractVariantBytesWithIndex(f, idx, "v1")
		require.NoError(t, err)
		assert.Equal(t, entry, entryBytes)
		assert.Equal(t, exeBytes, gotBytes)

		biWithIdx, err := InspectBuildInfoWithIndex(f, stat.Size(), idx)
		require.NoError(t, err)
		_, biDirect, err := InspectBuildInfo(f, stat.Size())
		require.NoError(t, err)
		assert.Equal(t, biDirect, biWithIdx)
		_ = f.Close()
	}

	// Nil and invalid guards fail closed.
	_, _, err := InspectBuildInfo(nil, 0)
	require.ErrorContains(t, err, "nil binary reader")
	_, err = InspectBuildInfoWithIndex(nil, 0, &format.Index{})
	require.ErrorContains(t, err, "nil binary reader")
	_, err = InspectBuildInfoWithIndex(bytes.NewReader([]byte("x")), 1, nil)
	require.ErrorContains(t, err, "nil binary index")
	_, err = inspectBuildInfoFromIndex(nil, 0, &format.Index{})
	require.ErrorContains(t, err, "nil binary reader")
	_, err = inspectBuildInfoFromIndex(bytes.NewReader([]byte("x")), 1, nil)
	require.ErrorContains(t, err, "nil binary index")

	_, err = ExtractVariantWithIndex(nil, &format.Index{}, "v1", io.Discard)
	require.ErrorContains(t, err, "nil binary reader")
	_, err = ExtractVariantWithIndex(bytes.NewReader([]byte("x")), nil, "v1", io.Discard)
	require.ErrorContains(t, err, "nil binary index")
	_, err = ExtractVariantWithIndex(bytes.NewReader([]byte("x")), &format.Index{}, "v1", nil)
	require.ErrorContains(t, err, "nil output writer")
	_, err = ExtractVariantWithIndex(bytes.NewReader([]byte("x")), &format.Index{}, "v1", io.Discard)
	require.ErrorContains(t, err, "not found")
	_, _, err = ExtractVariantBytesWithIndex(bytes.NewReader([]byte("x")), nil, "v1")
	require.ErrorContains(t, err, "nil binary index")
}

func TestInspectBuildInfoUncompressedZeroRAMAndLargeSpool(t *testing.T) {
	work := t.TempDir()
	spoolTmp := filepath.Join(work, "spool-tmp")
	require.NoError(t, os.MkdirAll(spoolTmp, 0o700))
	t.Setenv("TMPDIR", spoolTmp)

	_, tinyBytes := testutil.WriteTinyGoBinary(t, work, "tiny-go-elf")
	const largePaddingBytes = 5 * 1024 * 1024
	largePayload := make([]byte, len(tinyBytes)+largePaddingBytes)
	copy(largePayload, tinyBytes)
	largePath := filepath.Join(work, "large-go-elf")
	require.NoError(t, os.WriteFile(largePath, largePayload, 0o755))

	stubPath := filepath.Join(work, "rust-stub")
	require.NoError(t, os.WriteFile(stubPath, buildSyntheticRustStubELF(t, "minimal"), 0o755))

	// 1. Uncompressed Format v2 inspects via SectionReader with bounded heap allocation.
	uncompFat := filepath.Join(work, "fat-uncomp-v2")
	opts := DefaultOptions()
	opts.StubPath = stubPath
	opts.OutputPath = uncompFat
	opts.AppName = "zero-ram-inspect"
	opts.TargetOS = testOSLinux
	opts.TargetArch = testArchAMD64
	opts.FormatVersion = format.FormatVersion2
	opts.Compression = codec.AlgorithmNone
	opts.SkipELFValidation = true
	opts.Variants = map[string]string{"v1": largePath}
	uncompIdx, err := Pack(opts)
	require.NoError(t, err)

	uf, err := os.Open(uncompFat)
	require.NoError(t, err)
	defer func() { _ = uf.Close() }()
	uStat, err := uf.Stat()
	require.NoError(t, err)

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	biUncomp, err := InspectBuildInfoWithIndex(uf, uStat.Size(), uncompIdx)
	require.NoError(t, err)
	runtime.ReadMemStats(&after)
	require.Len(t, biUncomp.Variants, 1)
	assert.True(t, biUncomp.Variants[0].HasBuildInfo)
	assert.Equal(t, int64(len(largePayload)), biUncomp.Variants[0].UncompressedSize)
	const maxAllowedUncompAllocBytes = 2 * 1024 * 1024
	allocDelta := after.TotalAlloc - before.TotalAlloc
	t.Logf("InspectBuildInfoWithIndex on %d B uncompressed v2 allocated %d B total", len(largePayload), allocDelta)
	assert.Less(t, allocDelta, uint64(maxAllowedUncompAllocBytes),
		"uncompressed Format v2 inspection must not copy multi-MiB variant payload onto heap")

	// Uncompressed Format v2 negative boundary checks.
	badSizeIdx := *uncompIdx
	badSizeIdx.Variants = append([]format.VariantEntry(nil), uncompIdx.Variants...)
	badSizeIdx.Variants[0].CompressedSize++
	_, err = InspectBuildInfoWithIndex(uf, uStat.Size(), &badSizeIdx)
	require.ErrorIs(t, err, ErrSizeMismatch)

	badBoundsIdx := *uncompIdx
	badBoundsIdx.Variants = append([]format.VariantEntry(nil), uncompIdx.Variants...)
	badBoundsIdx.Variants[0].Offset = uStat.Size()
	_, err = InspectBuildInfoWithIndex(uf, uStat.Size(), &badBoundsIdx)
	require.ErrorIs(t, err, ErrSizeMismatch)

	badSumIdx := *uncompIdx
	badSumIdx.Variants = append([]format.VariantEntry(nil), uncompIdx.Variants...)
	badSumIdx.Variants[0].SHA256 = "bad"
	_, err = InspectBuildInfoWithIndex(uf, uStat.Size(), &badSumIdx)
	require.ErrorIs(t, err, format.ErrInvalidChecksum)

	badRawSizeIdx := *uncompIdx
	badRawSizeIdx.Variants = append([]format.VariantEntry(nil), uncompIdx.Variants...)
	badRawSizeIdx.Variants[0].UncompressedSize = 0
	_, err = InspectBuildInfoWithIndex(uf, uStat.Size(), &badRawSizeIdx)
	require.ErrorIs(t, err, format.ErrPayloadTooLarge)

	// 2. Large (>4 MiB) compressed Format v2 and Format v3 spool to private temp files and clean up.
	for _, formatVer := range []int{format.FormatVersion2, format.FormatVersion3} {
		compFat := filepath.Join(work, "fat-comp-v"+string(rune('0'+formatVer)))
		cOpts := opts
		cOpts.OutputPath = compFat
		cOpts.FormatVersion = formatVer
		cOpts.Compression = codec.AlgorithmZstd
		cOpts.CompressionLevel = "fastest"
		_, packErr := Pack(cOpts)
		require.NoError(t, packErr)

		cf, openErr := os.Open(compFat)
		require.NoError(t, openErr)
		cStat, statErr := cf.Stat()
		require.NoError(t, statErr)

		_, biComp, inspErr := InspectBuildInfo(cf, cStat.Size())
		require.NoError(t, inspErr)
		require.Len(t, biComp.Variants, 1)
		assert.True(t, biComp.Variants[0].HasBuildInfo)
		assert.Equal(t, int64(len(largePayload)), biComp.Variants[0].UncompressedSize)
		_ = cf.Close()

		leftovers, readErr := os.ReadDir(spoolTmp)
		require.NoError(t, readErr)
		assert.Empty(t, leftovers, "InspectBuildInfo must truncate and remove all buildinfo spool files")
	}

	// 3. Uncompressed v2 io.CopyBuffer error, short read on second pass, CreateTemp failure, and >4 MiB corrupt compressed payload.
	uncompBytes, err := os.ReadFile(uncompFat)
	require.NoError(t, err)

	// failAfterReaderAt succeeds across stub + body hash, then fails when inspecting uncompressed variant.
	failR := &failAfterNCallsReaderAt{
		base:       uncompBytes,
		failAtOff:  uncompIdx.Variants[0].Offset,
		allowFirst: 1,
	}
	_, err = InspectBuildInfoWithIndex(failR, int64(len(uncompBytes)), uncompIdx)
	require.ErrorContains(t, err, "decompressing variant")

	// Short read on second pass (EOF before UncompressedSize).
	shortR := &shortAfterNCallsReaderAt{
		base:       uncompBytes,
		shortAtOff: uncompIdx.Variants[0].Offset,
		allowFirst: 1,
	}
	_, err = InspectBuildInfoWithIndex(shortR, int64(len(uncompBytes)), uncompIdx)
	require.ErrorIs(t, err, ErrSizeMismatch)

	// Corrupted >4 MiB zstd compressed payload triggers extractVariantWithDict error in spool path.
	compV2Path := filepath.Join(work, "fat-comp-v2")
	compV2Bytes, err := os.ReadFile(compV2Path)
	require.NoError(t, err)
	compV2Idx, err := format.ReadTrailerAndIndex(bytes.NewReader(compV2Bytes), int64(len(compV2Bytes)))
	require.NoError(t, err)
	corruptCompV2 := append([]byte(nil), compV2Bytes...)
	const corruptOffsetInPayload = 16
	corruptCompV2[compV2Idx.Variants[0].Offset+corruptOffsetInPayload] ^= 0xff
	_, _, err = InspectBuildInfo(bytes.NewReader(corruptCompV2), int64(len(corruptCompV2)))
	require.Error(t, err)

	// os.CreateTemp failure when TMPDIR does not exist.
	t.Setenv("TMPDIR", filepath.Join(work, "missing-spool-dir"))
	_, err = InspectBuildInfoWithIndex(bytes.NewReader(compV2Bytes), int64(len(compV2Bytes)), compV2Idx)
	require.ErrorContains(t, err, "creating buildinfo spool file")
}

type failAfterNCallsReaderAt struct {
	base       []byte
	failAtOff  int64
	allowFirst int
	seenAtOff  int
}

func (f *failAfterNCallsReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off == f.failAtOff {
		f.seenAtOff++
		if f.seenAtOff > f.allowFirst {
			return 0, errors.New("injected variant copy error")
		}
	}
	if off >= int64(len(f.base)) {
		return 0, io.EOF
	}
	n := copy(p, f.base[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

type shortAfterNCallsReaderAt struct {
	base       []byte
	shortAtOff int64
	allowFirst int
	seenAtOff  int
}

func (s *shortAfterNCallsReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off == s.shortAtOff {
		s.seenAtOff++
		if s.seenAtOff > s.allowFirst {
			return 0, io.EOF
		}
	}
	if off >= int64(len(s.base)) {
		return 0, io.EOF
	}
	n := copy(p, s.base[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func TestExtractStubBuildInfoParityWithDetectStubEngine(t *testing.T) {
	t.Parallel()

	work := t.TempDir()
	modDir := filepath.Join(work, "stubmod")
	stubPkgDir := filepath.Join(modDir, "cmd", "microfat-stub")
	require.NoError(t, os.MkdirAll(stubPkgDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(modDir, "go.mod"),
		[]byte("module github.com/nodewright/microfat\ngo "+microfat.GoVersion()+"\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(stubPkgDir, "main.go"),
		[]byte("package main\nfunc main() {}\n"), 0o644))

	buildGoStub := func(name string, tags string) []byte {
		out := filepath.Join(work, name)
		args := []string{"build"}
		if tags != "" {
			args = append(args, "-tags="+tags)
		}
		args = append(args, "-o", out, "./cmd/microfat-stub")
		cmd := exec.Command("go", args...)
		cmd.Dir = modDir
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "build stub %s: %s", name, string(output))
		data, err := os.ReadFile(out)
		require.NoError(t, err)
		return data
	}

	goMinELF := buildGoStub("go-stub-minimal", "minimal")
	goFullELF := buildGoStub("go-stub-full", "")

	// Append a MICROFAT PT_NOTE with unknown stub_impl onto goMinELF to verify
	// extractStubBuildInfo falls through to Go buildinfo just like format.DetectStubEngineFromReader.
	const (
		elfHdrPhOff = 32
		elfHdrPhNum = 56
		elfPhdrSize = 56
	)
	origPhOff := binary.LittleEndian.Uint64(goMinELF[elfHdrPhOff : elfHdrPhOff+8])
	origPhNum := binary.LittleEndian.Uint16(goMinELF[elfHdrPhNum : elfHdrPhNum+2])
	var unknownNote bytes.Buffer
	appendNoteRecord(&unknownNote, format.MicrofatNoteOwner, format.MicrofatStubNoteType, []byte("stub_impl=experimental\n"))
	withUnknownNote := append([]byte(nil), goMinELF...)
	noteOff := uint64(len(withUnknownNote))
	withUnknownNote = append(withUnknownNote, unknownNote.Bytes()...)
	newPhOff := uint64(len(withUnknownNote))
	withUnknownNote = append(withUnknownNote,
		goMinELF[origPhOff:origPhOff+uint64(origPhNum)*elfPhdrSize]...)
	var notePhdr [elfPhdrSize]byte
	binary.LittleEndian.PutUint32(notePhdr[0:4], uint32(elf.PT_NOTE))
	binary.LittleEndian.PutUint32(notePhdr[4:8], uint32(elf.PF_R))
	binary.LittleEndian.PutUint64(notePhdr[8:16], noteOff)
	binary.LittleEndian.PutUint64(notePhdr[32:40], uint64(unknownNote.Len()))
	binary.LittleEndian.PutUint64(notePhdr[40:48], uint64(unknownNote.Len()))
	const noteAlign = 4
	binary.LittleEndian.PutUint64(notePhdr[48:56], noteAlign)
	withUnknownNote = append(withUnknownNote, notePhdr[:]...)
	binary.LittleEndian.PutUint64(withUnknownNote[elfHdrPhOff:elfHdrPhOff+8], newPhOff)
	binary.LittleEndian.PutUint16(withUnknownNote[elfHdrPhNum:elfHdrPhNum+2], origPhNum+1)

	for _, tc := range []struct {
		name        string
		stubBytes   []byte
		wantEngine  string
		wantProfile string
	}{
		{name: "go_minimal", stubBytes: goMinELF, wantEngine: format.StubEngineGoMinimal, wantProfile: "minimal"},
		{name: "go_full", stubBytes: goFullELF, wantEngine: format.StubEngineGoFull, wantProfile: "full"},
		{
			name:        "unknown_note_falls_through_to_go_minimal",
			stubBytes:   withUnknownNote,
			wantEngine:  format.StubEngineGoMinimal,
			wantProfile: "minimal",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := bytes.NewReader(tc.stubBytes)
			assert.Equal(t, tc.wantEngine, format.DetectStubEngineFromReader(r))
			info := extractStubBuildInfo(r, "deadbeef")
			assert.Equal(t, tc.wantEngine, info.Engine)
			assert.Equal(t, "go", info.Impl)
			assert.Equal(t, tc.wantProfile, info.Profile)
		})
	}
}

func BenchmarkInspectBuildInfoUncompressedV2(b *testing.B) {
	work := b.TempDir()
	_, tinyBytes := testutil.WriteTinyGoBinary(&testing.T{}, work, "tiny-go-elf")
	const largePaddingBytes = 6 * 1024 * 1024
	largePayload := make([]byte, len(tinyBytes)+largePaddingBytes)
	copy(largePayload, tinyBytes)
	largePath := filepath.Join(work, "large-go-elf")
	if err := os.WriteFile(largePath, largePayload, 0o755); err != nil {
		b.Fatal(err)
	}
	stubPath := filepath.Join(work, "rust-stub")
	if err := os.WriteFile(stubPath, buildSyntheticRustStubELF(&testing.T{}, "minimal"), 0o755); err != nil {
		b.Fatal(err)
	}

	outPath := filepath.Join(work, "fat-uncomp-v2")
	opts := DefaultOptions()
	opts.StubPath = stubPath
	opts.OutputPath = outPath
	opts.AppName = "bench-inspect"
	opts.TargetOS = testOSLinux
	opts.TargetArch = testArchAMD64
	opts.FormatVersion = format.FormatVersion2
	opts.Compression = codec.AlgorithmNone
	opts.SkipELFValidation = true
	opts.Variants = map[string]string{"v1": largePath}
	idx, err := Pack(opts)
	if err != nil {
		b.Fatal(err)
	}

	f, err := os.Open(outPath)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	stat, err := f.Stat()
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		info, err := InspectBuildInfoWithIndex(f, stat.Size(), idx)
		if err != nil {
			b.Fatal(err)
		}
		if len(info.Variants) != 1 || !info.Variants[0].HasBuildInfo {
			b.Fatalf("unexpected buildinfo result: %+v", info)
		}
	}
}

type poolReadSpy struct {
	base       []byte
	stubEnd    int64
	bodyHashed bool
	postReads  []int64
}

func (s *poolReadSpy) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(s.base)) {
		return 0, io.EOF
	}
	n := copy(p, s.base[off:])
	if s.bodyHashed {
		s.postReads = append(s.postReads, off)
	} else if off >= s.stubEnd && off+int64(n) == int64(len(s.base)) {
		s.bodyHashed = true
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (s *poolReadSpy) readsInRange(start, end int64) int {
	count := 0
	for _, off := range s.postReads {
		if off >= start && off < end {
			count++
		}
	}
	return count
}

func TestInspectBuildInfoV3BlockCacheAndAliasedOrigSHA256Dedup(t *testing.T) {
	work := t.TempDir()
	_, tinyA := testutil.WriteTinyGoBinary(t, work, "tiny-a")
	// Construct a distinct Go ELF payload B sharing the prefix (and most blocks) with tinyA.
	tinyB := append(bytes.Clone(tinyA), bytes.Repeat([]byte("variant-b-tail-0123456789abcdef"), 4096)...)
	pathA := filepath.Join(work, "a")
	pathB := filepath.Join(work, "b")
	require.NoError(t, os.WriteFile(pathA, tinyA, 0o755))
	require.NoError(t, os.WriteFile(pathB, tinyB, 0o755))

	stubPath := filepath.Join(work, "rust-stub")
	require.NoError(t, os.WriteFile(stubPath, buildSyntheticRustStubELF(t, "minimal"), 0o755))

	// Pack Format v3 with uncompressed blocks (none) so each block decode is a single ReadAt at blk.Offset,
	// and two pairs of aliased variants: v1==v2 (tinyA) and v3==v4 (tinyB) sharing common blocks.
	outPath := filepath.Join(work, "fat-v3-cache-dedup")
	opts := DefaultOptions()
	opts.StubPath = stubPath
	opts.OutputPath = outPath
	opts.AppName = "v3-buildinfo-cache"
	opts.TargetOS = testOSLinux
	opts.TargetArch = testArchAMD64
	opts.FormatVersion = format.FormatVersion3
	opts.Compression = codec.AlgorithmNone
	opts.SkipELFValidation = true
	opts.V3DisableELFFilter = true
	opts.Variants = map[string]string{
		"v1": pathA,
		"v2": pathA,
		"v3": pathB,
		"v4": pathB,
	}
	idx, err := Pack(opts)
	require.NoError(t, err)
	require.NotNil(t, idx.V3)
	require.Equal(t, idx.V3.Variants[0].OrigSHA256, idx.V3.Variants[1].OrigSHA256)
	require.Equal(t, idx.V3.Variants[2].OrigSHA256, idx.V3.Variants[3].OrigSHA256)

	fatBytes, err := os.ReadFile(outPath)
	require.NoError(t, err)
	stubEnd, err := idx.StubEndOffset(int64(len(fatBytes)))
	require.NoError(t, err)

	spy := &poolReadSpy{base: fatBytes, stubEnd: stubEnd}
	bi, err := InspectBuildInfoWithIndex(spy, int64(len(fatBytes)), idx)
	require.NoError(t, err)
	require.Len(t, bi.Variants, 4)
	for i, wantLvl := range []string{"v1", "v2", "v3", "v4"} {
		assert.Equal(t, wantLvl, bi.Variants[i].Level)
		assert.True(t, bi.Variants[i].HasBuildInfo)
		assert.NotEmpty(t, bi.Variants[i].GoVersion)
	}
	assert.Equal(t, bi.Variants[0].SHA256, bi.Variants[1].SHA256)
	assert.Equal(t, bi.Variants[2].SHA256, bi.Variants[3].SHA256)
	assert.Equal(t, bi.Variants[0].Deps, bi.Variants[1].Deps)

	// Mutating cloned Settings/Deps on v1 must not alias v2.
	if len(bi.Variants[0].Settings) > 0 {
		bi.Variants[0].Settings["__mutated__"] = "1"
		assert.NotContains(t, bi.Variants[1].Settings, "__mutated__")
	}
	if len(bi.Variants[0].Deps) > 0 {
		origPath := bi.Variants[1].Deps[0].Path
		bi.Variants[0].Deps[0].Path = "mutated.example/pkg"
		assert.Equal(t, origPath, bi.Variants[1].Deps[0].Path)
	}

	// Every unique block in the pool must be read at most once across all 4 variants
	// (shared blocks cached by V3VariantCache, aliased variants skipped via OrigSHA256 dedup).
	for i, blk := range idx.V3.Blocks {
		start := int64(blk.Offset)
		end := start + int64(blk.CompressedSize)
		reads := spy.readsInRange(start, end)
		assert.LessOrEqual(t, reads, 1, "block %d (offset=%d, size=%d) read %d times (>1)", i, start, blk.CompressedSize, reads)
	}

	// Test spooled (>4 MiB) Format v3 path with shared/aliased variants + clean temp cleanup.
	spoolTmp := filepath.Join(work, "v3-spool-tmp")
	require.NoError(t, os.MkdirAll(spoolTmp, 0o700))
	t.Setenv("TMPDIR", spoolTmp)

	const extraLargePad = 5 * 1024 * 1024
	largeA := append(bytes.Clone(tinyA), make([]byte, extraLargePad)...)
	largeB := append(bytes.Clone(largeA), []byte("tail-diff")...)
	largeAPath := filepath.Join(work, "large-a")
	largeBPath := filepath.Join(work, "large-b")
	require.NoError(t, os.WriteFile(largeAPath, largeA, 0o755))
	require.NoError(t, os.WriteFile(largeBPath, largeB, 0o755))

	largeOpts := opts
	largeOpts.OutputPath = filepath.Join(work, "fat-v3-large")
	largeOpts.Compression = codec.AlgorithmZstd
	largeOpts.CompressionLevel = "fastest"
	largeOpts.EnableDict = true
	largeOpts.DictSize = 8192
	largeOpts.V3DisableELFFilter = false
	largeOpts.Variants = map[string]string{
		"v1": largeAPath,
		"v2": largeAPath,
		"v3": largeBPath,
	}
	largeIdx, err := Pack(largeOpts)
	require.NoError(t, err)
	largeBytes, err := os.ReadFile(largeOpts.OutputPath)
	require.NoError(t, err)

	largeBI, err := InspectBuildInfoWithIndex(bytes.NewReader(largeBytes), int64(len(largeBytes)), largeIdx)
	require.NoError(t, err)
	require.Len(t, largeBI.Variants, 3)
	for i := range 3 {
		assert.True(t, largeBI.Variants[i].HasBuildInfo)
	}
	leftovers, err := os.ReadDir(spoolTmp)
	require.NoError(t, err)
	assert.Empty(t, leftovers)

	// Negative Format v3 checks in inspectBuildInfoFromIndex:
	// 1. Corrupted block triggers ErrPayloadCorrupted.
	corruptBlk := bytes.Clone(fatBytes)
	corruptBlk[idx.V3.Blocks[0].Offset] ^= 0xff
	_, err = InspectBuildInfoWithIndex(bytes.NewReader(corruptBlk), int64(len(corruptBlk)), idx)
	require.ErrorIs(t, err, format.ErrPayloadCorrupted)

	// 2. Entry SHA256 mismatch with V3 OrigSHA256 triggers ErrChecksumMismatch.
	mismatchHashIdx := *idx
	mismatchHashIdx.Variants = slicesCloneVariants(idx.Variants)
	mismatchHashIdx.Variants[0].SHA256 = hex.EncodeToString(make([]byte, format.HashLen))
	_, err = InspectBuildInfoWithIndex(bytes.NewReader(fatBytes), int64(len(fatBytes)), &mismatchHashIdx)
	require.ErrorIs(t, err, ErrChecksumMismatch)

	// 3. Entry UncompressedSize mismatch with V3 variant triggers ErrSizeMismatch.
	mismatchSizeIdx := *idx
	mismatchSizeIdx.Variants = slicesCloneVariants(idx.Variants)
	mismatchSizeIdx.Variants[0].UncompressedSize++
	_, err = InspectBuildInfoWithIndex(bytes.NewReader(fatBytes), int64(len(fatBytes)), &mismatchSizeIdx)
	require.ErrorIs(t, err, ErrSizeMismatch)

	// 4. Missing V3 variant fails with ErrInvalidVariant.
	missingV3Idx := *idx
	missingV3Idx.Variants = slicesCloneVariants(idx.Variants)
	missingV3Idx.Variants[0].Level = "v4"
	v3Copy := *idx.V3
	v3Copy.Variants = append([]format.V3VariantMeta(nil), idx.V3.Variants[:2]...)
	missingV3Idx.V3 = &v3Copy
	_, err = InspectBuildInfoWithIndex(bytes.NewReader(fatBytes), int64(len(fatBytes)), &missingV3Idx)
	require.ErrorIs(t, err, format.ErrInvalidVariant)

	// 5. Invalid checksum and zero uncompressed size fail closed.
	badHexIdx := *idx
	badHexIdx.Variants = slicesCloneVariants(idx.Variants)
	badHexIdx.Variants[0].SHA256 = "bad"
	_, err = InspectBuildInfoWithIndex(bytes.NewReader(fatBytes), int64(len(fatBytes)), &badHexIdx)
	require.ErrorIs(t, err, format.ErrInvalidChecksum)

	zeroSizeIdx := *idx
	zeroSizeIdx.Variants = slicesCloneVariants(idx.Variants)
	zeroSizeIdx.Variants[0].UncompressedSize = 0
	_, err = InspectBuildInfoWithIndex(bytes.NewReader(fatBytes), int64(len(fatBytes)), &zeroSizeIdx)
	require.ErrorIs(t, err, format.ErrPayloadTooLarge)

	// 6. Spooled >4 MiB corrupt block fails cleanly and cleans up spool file.
	corruptLarge := bytes.Clone(largeBytes)
	corruptLarge[largeIdx.V3.Blocks[0].Offset] ^= 0xff
	_, err = InspectBuildInfoWithIndex(bytes.NewReader(corruptLarge), int64(len(corruptLarge)), largeIdx)
	require.Error(t, err)
	leftovers, err = os.ReadDir(spoolTmp)
	require.NoError(t, err)
	assert.Empty(t, leftovers)

	// 7. os.CreateTemp failure in inspectSpooledV3VariantBuildInfo when TMPDIR does not exist.
	t.Setenv("TMPDIR", filepath.Join(work, "missing-v3-spool-dir"))
	_, err = InspectBuildInfoWithIndex(bytes.NewReader(largeBytes), int64(len(largeBytes)), largeIdx)
	require.ErrorContains(t, err, "creating buildinfo spool file")

	// 8. Corrupted or mismatched FsVeritySHA256 / HasFsVerity on an aliased v3 variant must fail closed.
	t.Setenv("TMPDIR", work)
	verityOpts := opts
	verityOpts.OutputPath = filepath.Join(work, "fat-v3-verity-alias")
	verityOpts.FsVerity = true
	verityOpts.Variants = map[string]string{
		"v1": pathA,
		"v2": pathA,
	}
	verityIdx, err := Pack(verityOpts)
	require.NoError(t, err)
	verityBytes, err := os.ReadFile(verityOpts.OutputPath)
	require.NoError(t, err)

	corruptAliasIdx := *verityIdx
	corruptAliasIdx.Variants = slicesCloneVariants(verityIdx.Variants)
	v3CopyCorrupt := *verityIdx.V3
	v3CopyCorrupt.Variants = append([]format.V3VariantMeta(nil), verityIdx.V3.Variants...)
	v3CopyCorrupt.Variants[1].FsVeritySHA256[0] ^= 0xff
	corruptAliasIdx.V3 = &v3CopyCorrupt
	_, err = InspectBuildInfoWithIndex(bytes.NewReader(verityBytes), int64(len(verityBytes)), &corruptAliasIdx)
	require.ErrorIs(t, err, format.ErrPayloadCorrupted)
	require.ErrorContains(t, err, "fs-verity")

	mismatchFlagIdx := *verityIdx
	mismatchFlagIdx.Variants = slicesCloneVariants(verityIdx.Variants)
	v3CopyFlag := *verityIdx.V3
	v3CopyFlag.Variants = append([]format.V3VariantMeta(nil), verityIdx.V3.Variants...)
	v3CopyFlag.Variants[1].HasFsVerity = false
	v3CopyFlag.Variants[1].FsVeritySHA256 = [format.HashLen]byte{}
	mismatchFlagIdx.V3 = &v3CopyFlag
	_, err = InspectBuildInfoWithIndex(bytes.NewReader(verityBytes), int64(len(verityBytes)), &mismatchFlagIdx)
	require.ErrorIs(t, err, format.ErrPayloadCorrupted)
	require.ErrorContains(t, err, "fs-verity")
}

func slicesCloneVariants(in []format.VariantEntry) []format.VariantEntry {
	out := make([]format.VariantEntry, len(in))
	copy(out, in)
	return out
}

func TestComputeCargoDependencyDrift_SourceAndKind(t *testing.T) {
	t.Parallel()
	const (
		cratesIO    = "crates.io"
		kindRuntime = "runtime"
		kindBuild   = "build"
	)

	t.Run("same_version_different_source_triggers_drift", func(t *testing.T) {
		t.Parallel()
		drift := computeCargoDependencyDrift([]VariantBuildInfo{
			{
				Level:       "v1",
				HasRustDeps: true,
				RustDeps:    []CrateDep{{Name: "serde", Version: "1.0.219", Source: cratesIO, Kind: kindRuntime}},
			},
			{
				Level:       "v3",
				HasRustDeps: true,
				RustDeps:    []CrateDep{{Name: "serde", Version: "1.0.219", Source: "git+https://example.com/serde", Kind: kindRuntime}},
			},
		})
		require.Len(t, drift, 1)
		assert.Equal(t, "pkg:cargo/serde", drift[0].Path)
		assert.Equal(t, "cargo", drift[0].Ecosystem)
		assert.Equal(t, "1.0.219 (source=crates.io, kind=runtime)", drift[0].Variants["v1"])
		assert.Equal(t, "1.0.219 (source=git+https://example.com/serde, kind=runtime)", drift[0].Variants["v3"])
	})

	t.Run("same_version_different_kind_triggers_drift", func(t *testing.T) {
		t.Parallel()
		drift := computeCargoDependencyDrift([]VariantBuildInfo{
			{
				Level:       "v1",
				HasRustDeps: true,
				RustDeps:    []CrateDep{{Name: "cc", Version: "1.2.0", Source: cratesIO, Kind: kindBuild}},
			},
			{
				Level:       "v3",
				HasRustDeps: true,
				RustDeps:    []CrateDep{{Name: "cc", Version: "1.2.0", Source: cratesIO, Kind: kindRuntime}},
			},
		})
		require.Len(t, drift, 1)
		assert.Equal(t, "1.2.0 (source=crates.io, kind=build)", drift[0].Variants["v1"])
		assert.Equal(t, "1.2.0 (source=crates.io, kind=runtime)", drift[0].Variants["v3"])
	})

	t.Run("empty_vs_explicit_source_and_matching_crates", func(t *testing.T) {
		t.Parallel()
		drift := computeCargoDependencyDrift([]VariantBuildInfo{
			{
				Level:       "v1",
				HasRustDeps: true,
				RustDeps: []CrateDep{
					{Name: "same", Version: "0.1.0", Source: cratesIO, Kind: kindRuntime},
					{Name: "mixed", Version: "0.2.0"},
				},
			},
			{
				Level:       "v3",
				HasRustDeps: true,
				RustDeps: []CrateDep{
					{Name: "same", Version: "0.1.0", Source: cratesIO, Kind: kindRuntime},
					{Name: "mixed", Version: "0.2.0", Source: "local"},
				},
			},
		})
		require.Len(t, drift, 1)
		assert.Equal(t, "pkg:cargo/mixed", drift[0].Path)
		assert.Equal(t, "0.2.0", drift[0].Variants["v1"])
		assert.Equal(t, "0.2.0 (source=local)", drift[0].Variants["v3"])
	})
}
