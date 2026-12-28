package format

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"math"
	"testing"

	"github.com/nodewright/microfat/internal/codec"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildTestV3Index(t *testing.T) (*bytes.Buffer, *V3Index, []byte, []byte) {
	t.Helper()

	rawNoneData := []byte("uncompressed-rodata-block-bytes!")
	sumNone := sha256.Sum256(rawNoneData)

	rawZstdOrig := bytes.Repeat([]byte("zstd-text-insn-\xE8\x10\x00\x00\x00"), 16)
	rawZstdFiltered := FilterX86_64(rawZstdOrig, 0)
	sumZstdFiltered := sha256.Sum256(rawZstdFiltered)

	samples := [][]byte{rawNoneData, rawZstdFiltered, bytes.Repeat(rawZstdFiltered, 2)}
	dictBytes, err := codec.TrainDictionary(samples, codec.DefaultDictSize, "")
	require.NoError(t, err)

	var zstdComp bytes.Buffer
	zCodec, err := codec.Get(codec.AlgorithmZstd)
	require.NoError(t, err)
	dc, ok := zCodec.(codec.DictCodec)
	require.True(t, ok)
	require.NoError(t, dc.CompressWithDict(&zstdComp, rawZstdFiltered, "default", dictBytes))

	fullVariant1 := append(append([]byte(nil), rawNoneData...), rawZstdOrig...)
	fullVariant3 := append(append([]byte(nil), rawNoneData...), rawNoneData...)

	stub := []byte("STUB_HEADER")
	var out bytes.Buffer
	out.Write(stub)
	dictOff := uint64(out.Len())
	out.Write(dictBytes)

	b0Off := uint64(out.Len())
	out.Write(rawNoneData)

	b1Off := uint64(out.Len())
	out.Write(zstdComp.Bytes())

	var b2Comp bytes.Buffer
	lzCodec, err := codec.Get(codec.AlgorithmLZ4)
	require.NoError(t, err)
	require.NoError(t, lzCodec.Compress(&b2Comp, rawNoneData, "default"))
	b2Off := uint64(out.Len())
	out.Write(b2Comp.Bytes())

	v3 := &V3Index{
		Version:     FormatVersion3,
		AppName:     "v3-unit",
		TargetOS:    "linux",
		TargetArch:  "amd64",
		CreatedUnix: -12345,
		Machine:     V3MachineX86_64,
		HasDict:     true,
		DictOffset:  dictOff,
		DictSize:    uint32(len(dictBytes)),
		DictID:      codec.DefaultDictionaryID,
		DictSHA256:  sha256.Sum256(dictBytes),
		Blocks: []V3BlockMeta{
			{
				Offset:         b0Off,
				CompressedSize: uint32(len(rawNoneData)),
				RawSize:        uint32(len(rawNoneData)),
				Codec:          V3CodecNone,
				SHA256:         sumNone,
			},
			{
				Offset:         b1Off,
				CompressedSize: uint32(zstdComp.Len()),
				RawSize:        uint32(len(rawZstdFiltered)),
				Codec:          V3CodecZstd,
				SHA256:         sumZstdFiltered,
			},
			{
				Offset:         b2Off,
				CompressedSize: uint32(b2Comp.Len()),
				RawSize:        uint32(len(rawNoneData)),
				Codec:          V3CodecLZ4,
				SHA256:         sumNone,
			},
		},
		Variants: []V3VariantMeta{
			{
				Level:            "v1",
				Filtered:         true,
				UncompressedSize: uint64(len(fullVariant1)),
				OrigSHA256:       sha256.Sum256(fullVariant1),
				ExecRanges:       []V3ExecRange{{Start: uint64(len(rawNoneData)), End: uint64(len(fullVariant1))}},
				Extents: []V3Extent{
					{BlockIdx: 0, VariantOffset: 0, Length: uint32(len(rawNoneData))},
					{BlockIdx: 1, VariantOffset: uint64(len(rawNoneData)), Length: uint32(len(rawZstdOrig)), Filtered: true},
				},
			},
			{
				Level:            "v3",
				Filtered:         false,
				UncompressedSize: uint64(len(fullVariant3)),
				OrigSHA256:       sha256.Sum256(fullVariant3),
				Extents: []V3Extent{
					{BlockIdx: 0, VariantOffset: 0, Length: uint32(len(rawNoneData))},
					{BlockIdx: 2, VariantOffset: uint64(len(rawNoneData)), Length: uint32(len(rawNoneData))},
				},
			},
		},
	}

	_, err = WriteV3IndexAndTrailer(&out, v3, int64(out.Len()))
	require.NoError(t, err)
	return &out, v3, fullVariant1, fullVariant3
}

func TestV3MarshalUnmarshalDiagnosticsAndDecode(t *testing.T) {
	t.Parallel()

	binBuf, v3, v1Payload, v3Payload := buildTestV3Index(t)
	wire, err := MarshalV3Index(v3)
	require.NoError(t, err)

	parsed, err := UnmarshalV3Index(wire)
	require.NoError(t, err)
	assert.Equal(t, v3, parsed)

	r := bytes.NewReader(binBuf.Bytes())
	idx, err := ReadTrailerAndIndex(r, int64(binBuf.Len()))
	require.NoError(t, err)
	assert.Equal(t, FormatVersion3, idx.Version)
	assert.Equal(t, "v3", idx.ContainerFormat())

	diag := idx.Diagnostics()
	assert.Equal(t, V3Diagnostics{
		ContainerFormat:        "v3",
		TotalBlockCount:        4,
		UniqueBlockCount:       3,
		DeduplicatedBlockCount: 1,
		ElfFilterVersion:       V3ElfFilterVersion,
		VariantContributions: []V3VariantContribution{
			{
				Level: "v1", ExtentCount: 2, TotalBlockCount: 2, UniqueBlockCount: 1,
				SharedBlockCount: 1, MarginalCompressedBytes: int64(v3.Blocks[1].CompressedSize),
			},
			{
				Level: "v3", ExtentCount: 2, TotalBlockCount: 2, UniqueBlockCount: 1,
				SharedBlockCount: 1, MarginalCompressedBytes: int64(v3.Blocks[2].CompressedSize),
			},
		},
	}, diag)

	// Both v1 (none+zstd) and v3 (none+lz4) report "mixed".
	require.Len(t, idx.Variants, 2)
	assert.Equal(t, "mixed", idx.Variants[0].Compression)
	assert.Equal(t, "mixed", idx.Variants[1].Compression)
	assert.Equal(t, []string{"v1", "v3"}, idx.V3.VariantLevels())

	v3Read, err := ReadTrailerAndV3Index(r, int64(binBuf.Len()))
	require.NoError(t, err)
	stubEnd, err := v3Read.StubEndOffset()
	require.NoError(t, err)
	assert.Equal(t, int64(len("STUB_HEADER")), stubEnd)

	maxWin, err := InspectV3VariantZstdMaxWindow(r, v3Read, "v1")
	require.NoError(t, err)
	assert.Greater(t, maxWin, uint64(0))

	codecsV1, err := VariantCodecSet(v3Read, "v1")
	require.NoError(t, err)
	assert.Equal(t, []uint8{V3CodecNone, V3CodecZstd}, codecsV1)

	var got1, got3 bytes.Buffer
	require.NoError(t, ReconstructV3Variant(r, v3Read, "v1", &got1, nil, maxWin))
	assert.Equal(t, v1Payload, got1.Bytes())
	require.NoError(t, ReconstructV3Variant(r, v3Read, "v3", &got3, nil, 0))
	assert.Equal(t, v3Payload, got3.Bytes())

	// Compaction for single variant drops unreferenced block 2 and reindexes extents cleanly.
	kept, exts, origIdx, err := CompactV3BlockPool(v3Read.Blocks, v3Read.Variants[0])
	require.NoError(t, err)
	assert.Equal(t, []int{0, 1}, origIdx)
	assert.Len(t, kept, 2)
	assert.Equal(t, uint32(0), exts[0].BlockIdx)
	assert.Equal(t, uint32(1), exts[1].BlockIdx)
}

func TestV3WireValidationAndCorruptionRejections(t *testing.T) {
	t.Parallel()

	binBuf, v3, _, _ := buildTestV3Index(t)
	wire, err := MarshalV3Index(v3)
	require.NoError(t, err)

	// Exhaustive truncation fuzz loop covers every truncation guard in UnmarshalV3Index.
	for cut := range wire {
		_, cutErr := UnmarshalV3Index(wire[:cut])
		require.Error(t, cutErr, "expected truncation error at cut=%d", cut)
	}

	_, err = UnmarshalV3Index(append(bytes.Clone(wire), 0x01))
	require.ErrorIs(t, err, ErrInvalidIndexSize)

	badMagic := bytes.Clone(wire)
	badMagic[0] = 0xAA
	_, err = UnmarshalV3Index(badMagic)
	require.ErrorIs(t, err, ErrInvalidMagic)

	badVer := bytes.Clone(wire)
	binary.LittleEndian.PutUint16(badVer[4:6], 99)
	_, err = UnmarshalV3Index(badVer)
	require.ErrorIs(t, err, ErrUnsupportedVersion)

	for _, cname := range []string{codec.AlgorithmNone, codec.AlgorithmZstd, codec.AlgorithmLZ4, ""} {
		cb, cErr := V3CodecFromName(cname)
		require.NoError(t, cErr)
		gotName, nErr := V3CodecName(cb)
		require.NoError(t, nErr)
		if cname == "" {
			assert.Equal(t, codec.AlgorithmZstd, gotName)
		} else {
			assert.Equal(t, cname, gotName)
		}
	}
	_, err = V3CodecName(9)
	require.ErrorIs(t, err, ErrInvalidV3Codec)
	_, err = V3CodecFromName("unknown")
	require.ErrorIs(t, err, ErrInvalidV3Codec)

	assert.ErrorIs(t, (&Index{Version: FormatVersion3}).ValidateBounds(100), ErrInvalidV3Index)

	// Exercise marshal & validate bounds guards.
	badMarshalExt := *v3
	badMarshalExt.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	badMarshalExt.Variants[1].Extents = []V3Extent{{BlockIdx: 0, Length: 32, FilterBasePos: 12}}
	_, err = MarshalV3Index(&badMarshalExt)
	require.ErrorIs(t, err, ErrInvalidV3Extent)

	badMarshalUnfilt := *v3
	badMarshalUnfilt.Machine = V3MachineNone
	badMarshalUnfilt.Variants = []V3VariantMeta{{Level: "v1", Extents: []V3Extent{{BlockIdx: 0, Length: 32, Filtered: true}}}}
	_, err = MarshalV3Index(&badMarshalUnfilt)
	require.ErrorIs(t, err, ErrInvalidV3Extent)

	badMarshalLvl := *v3
	badMarshalLvl.Variants = []V3VariantMeta{{Level: "", Extents: []V3Extent{{BlockIdx: 0, Length: 32}}}}
	_, err = MarshalV3Index(&badMarshalLvl)
	require.ErrorIs(t, err, ErrInvalidV3Index)

	badDupVar := *v3
	badDupVar.Variants = append([]V3VariantMeta{v3.Variants[0]}, v3.Variants[0])
	require.ErrorIs(t, badDupVar.ValidateBounds(10000), ErrDuplicateVariant)

	badExecRange := *v3
	badExecRange.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	badExecRange.Variants[0].ExecRanges = []V3ExecRange{{Start: 100, End: 50}}
	require.ErrorIs(t, badExecRange.ValidateBounds(10000), ErrInvalidV3Index)

	badDictOverlap := *v3
	badDictOverlap.Blocks = append([]V3BlockMeta(nil), v3.Blocks...)
	badDictOverlap.Blocks[0].Offset = 10
	require.ErrorIs(t, badDictOverlap.ValidateBounds(10000), ErrInvalidV3Block)

	// Exercise WriteV3IndexAndTrailer write errors and ReadVerifiedV3Dictionary/InspectV3 bounds errors.
	_, err = WriteV3IndexAndTrailer(failV3Writer{}, v3, 10000)
	require.Error(t, err)
	badV3Dict := *v3
	badV3Dict.DictSize = uint32(V3MaxDictionarySize + 1)
	_, err = ReadVerifiedV3Dictionary(bytes.NewReader(binBuf.Bytes()), &badV3Dict)
	require.ErrorIs(t, err, ErrInvalidDictionary)
	nilDict, err := ReadVerifiedV3Dictionary(nil, &V3Index{})
	require.NoError(t, err)
	assert.Nil(t, nilDict)

	_, err = InspectV3VariantZstdMaxWindow(nil, v3, "v1")
	require.ErrorIs(t, err, ErrInvalidV3Index)
	err = ReconstructV3Variant(bytes.NewReader(binBuf.Bytes()), v3, "v1", failV3Writer{}, nil, 0)
	require.Error(t, err)

	// Corrupt a stored block byte inside the archive and confirm per-block SHA-256 fails reconstruction.
	rawBin := binBuf.Bytes()
	corruptBlock := bytes.Clone(rawBin)
	corruptBlock[v3.Blocks[0].Offset] ^= 0xff
	err = ReconstructV3Variant(bytes.NewReader(corruptBlock), v3, "v1", &bytes.Buffer{}, nil, 0)
	require.ErrorIs(t, err, ErrPayloadCorrupted)

	// Corrupt dictionary byte and confirm ErrDictionaryCorrupted.
	corruptDict := bytes.Clone(rawBin)
	corruptDict[v3.DictOffset] ^= 0xff
	_, err = ReadVerifiedV3Dictionary(bytes.NewReader(corruptDict), v3)
	require.ErrorIs(t, err, ErrDictionaryCorrupted)

	// Pass wrong variant OrigSHA256 with matching blocks -> final OrigSHA256 mismatch detected.
	badOrig := *v3
	badOrig.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	badOrig.Variants[0].OrigSHA256[0] ^= 0xff
	err = ReconstructV3Variant(bytes.NewReader(rawBin), &badOrig, "v1", &bytes.Buffer{}, nil, 0)
	require.ErrorIs(t, err, ErrPayloadCorrupted)

	_, err = MarshalV3Index(nil)
	require.ErrorIs(t, err, ErrInvalidV3Index)
	badMVer := *v3
	badMVer.Version = 2
	_, err = MarshalV3Index(&badMVer)
	require.ErrorIs(t, err, ErrUnsupportedVersion)
	badMMach := *v3
	badMMach.Machine = 99
	_, err = MarshalV3Index(&badMMach)
	require.ErrorIs(t, err, ErrInvalidV3Index)
	badMDict := *v3
	badMDict.HasDict = false
	_, err = MarshalV3Index(&badMDict)
	require.ErrorIs(t, err, ErrInvalidV3Index)
	badMLen := *v3
	badMLen.TargetOS = ""
	_, err = MarshalV3Index(&badMLen)
	require.ErrorIs(t, err, ErrInvalidV3Index)
	badMBlks := *v3
	badMBlks.Blocks = nil
	_, err = MarshalV3Index(&badMBlks)
	require.ErrorIs(t, err, ErrInvalidV3Index)
	badMVars := *v3
	badMVars.Variants = nil
	_, err = MarshalV3Index(&badMVars)
	require.ErrorIs(t, err, ErrInvalidV3Index)
	badMCodec := *v3
	badMCodec.Blocks = append([]V3BlockMeta(nil), v3.Blocks...)
	badMCodec.Blocks[0].Codec = 9
	_, err = MarshalV3Index(&badMCodec)
	require.ErrorIs(t, err, ErrInvalidV3Codec)

	// UnmarshalV3Index reserved flags, bad machine, empty arch, missing variant extents.
	_, err = UnmarshalV3Index(make([]byte, V3MaxIndexSize+1))
	require.ErrorIs(t, err, ErrInvalidIndexSize)
	idxFlags := bytes.Clone(wire)
	// Locate Flags byte: magic(4)+ver(2)+appLen(2)+app("v3-unit"=7)+osLen(1)+os("linux"=5)+archLen(1)+arch("amd64"=5)+cu(8)+mach(2) = 37
	idxFlags[37] = 0x80
	_, err = UnmarshalV3Index(idxFlags)
	require.ErrorIs(t, err, ErrInvalidV3Index)

	badMachWire := bytes.Clone(wire)
	binary.LittleEndian.PutUint16(badMachWire[35:37], 77)
	_, err = UnmarshalV3Index(badMachWire)
	require.ErrorIs(t, err, ErrInvalidV3Index)

	// ValidateBounds edge checks
	var nilV3 *V3Index
	require.ErrorIs(t, nilV3.ValidateBounds(100), ErrInvalidV3Index)
	require.ErrorIs(t, badMVer.ValidateBounds(100), ErrUnsupportedVersion)
	require.ErrorIs(t, v3.ValidateBounds(-1), ErrInvalidV3Index)
	badArch := *v3
	badArch.TargetArch = "sparc64"
	require.ErrorIs(t, badArch.ValidateBounds(10000), ErrInvalidVariant)
	_, ok := v3.FindVariant("missing")
	assert.False(t, ok)
	_, err = nilV3.StubEndOffset()
	require.ErrorIs(t, err, ErrInvalidV3Index)

	// CompactV3BlockPool errors
	_, _, _, err = CompactV3BlockPool(nil, v3.Variants[0])
	require.ErrorIs(t, err, ErrInvalidV3Index)
	badExtVar := v3.Variants[0]
	badExtVar.Extents = []V3Extent{{BlockIdx: 99, Length: 10}}
	_, _, _, err = CompactV3BlockPool(v3.Blocks, badExtVar)
	require.ErrorIs(t, err, ErrInvalidV3Extent)

	// Container diagnostics on nil / v2 / unfiltered v3
	assert.Equal(t, "v2", (&Index{Version: FormatVersion2}).ContainerFormat())
	assert.Equal(t, "v2", (&Index{Version: FormatVersion2}).Diagnostics().ContainerFormat)
	unfilt := *v3
	unfilt.Machine = V3MachineNone
	unfilt.Variants = []V3VariantMeta{{Level: "v1", Extents: []V3Extent{{BlockIdx: 0}}}}
	assert.Equal(t, V3ElfFilterNone, unfilt.ToIndex().Diagnostics().ElfFilterVersion)

	// Decode / inspection error paths
	_, err = ReadTrailerAndV3Index(rOrEmpty(), 10)
	require.Error(t, err)
	v2Buf := bytes.NewBuffer(make([]byte, 32))
	_, err = WriteIndexAndTrailerWithVersion(v2Buf, &Index{
		Version: FormatVersion2, AppName: "a", TargetOS: "linux", TargetArch: "amd64",
		Variants: []VariantEntry{{
			Level: "v1", Offset: 0, CompressedSize: 32, UncompressedSize: 32,
			SHA256: testSHA256Sample, Compression: codec.AlgorithmNone,
		}},
	}, 32, FormatVersion2)
	require.NoError(t, err)
	_, err = ReadTrailerAndV3Index(bytes.NewReader(v2Buf.Bytes()), int64(v2Buf.Len()))
	require.ErrorIs(t, err, ErrUnsupportedVersion)

	_, err = WriteV3IndexAndTrailer(&bytes.Buffer{}, v3, -1)
	require.Error(t, err)
	_, err = ReadVerifiedV3Dictionary(nil, v3)
	require.ErrorIs(t, err, ErrInvalidDictionary)
	_, err = InspectV3VariantZstdMaxWindow(bytes.NewReader(rawBin), v3, "missing")
	require.ErrorIs(t, err, ErrInvalidVariant)
	_, err = VariantCodecSet(v3, "missing")
	require.ErrorIs(t, err, ErrInvalidVariant)
	err = ReconstructV3Variant(bytes.NewReader(rawBin), v3, "missing", &bytes.Buffer{}, nil, 0)
	require.ErrorIs(t, err, ErrInvalidVariant)

	// Test WriteIndexAndTrailerWithVersion FormatVersion3 error on nil V3
	_, err = WriteIndexAndTrailerWithVersion(&bytes.Buffer{}, &Index{Version: FormatVersion3}, 32, FormatVersion3)
	require.ErrorIs(t, err, ErrInvalidV3Index)
}

func rOrEmpty() *bytes.Reader {
	return bytes.NewReader([]byte("tiny"))
}

type failV3Writer struct{}

func (failV3Writer) Write([]byte) (int, error) { return 0, ErrTrailerRead }

type failAfterNV3Writer struct {
	failAt int
	calls  int
}

func (w *failAfterNV3Writer) Write(p []byte) (int, error) {
	w.calls++
	if w.calls >= w.failAt {
		return 0, ErrTrailerRead
	}
	return len(p), nil
}

func TestV3DecodeAndValidationEdgeCases(t *testing.T) {
	t.Parallel()

	buf, v3, _, _ := buildTestV3Index(t)
	rawBin := buf.Bytes()

	// ReadVerifiedV3Dictionary read EOF failure
	badDictOff := *v3
	badDictOff.DictOffset = uint64(len(rawBin) + 100)
	_, err := ReadVerifiedV3Dictionary(bytes.NewReader(rawBin), &badDictOff)
	require.Error(t, err)

	// InspectV3VariantZstdMaxWindow edge cases: duplicate BlockIdx, out-of-range BlockIdx, Offset > MaxInt64, bad zstd header
	dupExt := *v3
	dupExt.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	dupExt.Variants[0].Extents = []V3Extent{v3.Variants[0].Extents[1], v3.Variants[0].Extents[1]}
	win, err := InspectV3VariantZstdMaxWindow(bytes.NewReader(rawBin), &dupExt, "v1")
	require.NoError(t, err)
	assert.Positive(t, win)

	oobExt := *v3
	oobExt.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	oobExt.Variants[0].Extents = []V3Extent{{BlockIdx: 99}}
	_, err = InspectV3VariantZstdMaxWindow(bytes.NewReader(rawBin), &oobExt, "v1")
	require.ErrorIs(t, err, ErrInvalidV3Extent)

	maxOffBlk := *v3
	maxOffBlk.Blocks = append([]V3BlockMeta(nil), v3.Blocks...)
	maxOffBlk.Blocks[1].Offset = uint64(math.MaxInt64) + 1
	_, err = InspectV3VariantZstdMaxWindow(bytes.NewReader(rawBin), &maxOffBlk, "v1")
	require.ErrorIs(t, err, ErrInvalidV3Block)

	badHdr := bytes.Clone(rawBin)
	zBlk := v3.Blocks[1]
	badHdr[zBlk.Offset] ^= 0xff
	_, err = InspectV3VariantZstdMaxWindow(bytes.NewReader(badHdr), v3, "v1")
	require.Error(t, err)

	// VariantCodecSet error branches
	_, err = VariantCodecSet(nil, "v1")
	require.ErrorIs(t, err, ErrInvalidV3Index)
	_, err = VariantCodecSet(&oobExt, "v1")
	require.ErrorIs(t, err, ErrInvalidV3Extent)
	badCodecV3 := *v3
	badCodecV3.Blocks = append([]V3BlockMeta(nil), v3.Blocks...)
	badCodecV3.Blocks[0].Codec = 99
	_, err = VariantCodecSet(&badCodecV3, "v1")
	require.ErrorIs(t, err, ErrInvalidV3Codec)

	// ReconstructV3Variant guard & error branches
	err = ReconstructV3Variant(nil, v3, "v1", &bytes.Buffer{}, nil, 0)
	require.ErrorIs(t, err, ErrInvalidV3Index)
	err = ReconstructV3Variant(bytes.NewReader(rawBin), &badDictOff, "v1", &bytes.Buffer{}, nil, 0)
	require.Error(t, err)
	err = ReconstructV3Variant(bytes.NewReader(rawBin), &oobExt, "v1", &bytes.Buffer{}, nil, 0)
	require.ErrorIs(t, err, ErrInvalidV3Extent)

	hugeRaw := *v3
	hugeRaw.Blocks = append([]V3BlockMeta(nil), v3.Blocks...)
	hugeRaw.Blocks[0].RawSize = uint32(V3MaxBlockRawSize) + 1
	err = ReconstructV3Variant(bytes.NewReader(rawBin), &hugeRaw, "v1", &bytes.Buffer{}, nil, 0)
	require.ErrorIs(t, err, ErrInvalidV3Block)

	badOffBlk := *v3
	badOffBlk.Blocks = append([]V3BlockMeta(nil), v3.Blocks...)
	badOffBlk.Blocks[0].Offset = uint64(math.MaxInt64) + 1
	err = ReconstructV3Variant(bytes.NewReader(rawBin), &badOffBlk, "v1", &bytes.Buffer{}, nil, 0)
	require.ErrorIs(t, err, ErrInvalidV3Block)

	err = ReconstructV3Variant(bytes.NewReader(rawBin), &badCodecV3, "v1", &bytes.Buffer{}, nil, 0)
	require.ErrorIs(t, err, ErrInvalidV3Codec)

	// Zstd decompress error when frame corrupt
	err = ReconstructV3Variant(bytes.NewReader(badHdr), v3, "v1", &bytes.Buffer{}, nil, 0)
	require.Error(t, err)

	// Caller maxWindow smaller than inspected Zstd block window fails closed before decompression.
	err = ReconstructV3Variant(bytes.NewReader(rawBin), v3, "v1", &bytes.Buffer{}, nil, win-1)
	require.ErrorIs(t, err, codec.ErrWindowSizeExceeded)

	// Caller maxWindow >= inspected Zstd block window succeeds and tightens to inspected window.
	resolvedWin, err := resolveV3ReconstructionWindow(bytes.NewReader(rawBin), v3, "v1", win*4)
	require.NoError(t, err)
	require.Equal(t, win, resolvedWin)
	require.NoError(t, ReconstructV3Variant(bytes.NewReader(rawBin), v3, "v1", &bytes.Buffer{}, nil, win))

	// Unfilter failure when filtered extent meets EM_NONE
	badMach := *v3
	badMach.Machine = V3MachineNone
	err = ReconstructV3Variant(bytes.NewReader(rawBin), &badMach, "v1", &bytes.Buffer{}, nil, 0)
	require.ErrorIs(t, err, ErrInvalidELFRange)

	// Writer failure
	err = ReconstructV3Variant(bytes.NewReader(rawBin), v3, "v1", failV3Writer{}, nil, 0)
	require.ErrorIs(t, err, ErrTrailerRead)

	// UncompressedSize coverage mismatch with valid blocks
	badUncomp := *v3
	badUncomp.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	badUncomp.Variants[0].UncompressedSize++
	err = ReconstructV3Variant(bytes.NewReader(rawBin), &badUncomp, "v1", &bytes.Buffer{}, nil, 0)
	require.ErrorIs(t, err, ErrV3CoverageMismatch)

	// Whole-variant OrigSHA256 mismatch with valid per-block hashes
	badOrigHash := *v3
	badOrigHash.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	badOrigHash.Variants[0].OrigSHA256[0] ^= 0xff
	err = ReconstructV3Variant(bytes.NewReader(rawBin), &badOrigHash, "v1", &bytes.Buffer{}, nil, 0)
	require.ErrorIs(t, err, ErrPayloadCorrupted)

	// V3Index StubEndOffset with zero DictOffset
	zeroDictOff := *v3
	zeroDictOff.DictOffset = 0
	_, err = zeroDictOff.StubEndOffset()
	require.ErrorIs(t, err, ErrInvalidV3Index)

	// MarshalV3Index error branches: empty extents & filtered extent on EM_NONE
	emptyExts := *v3
	emptyExts.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	emptyExts.Variants[0].Extents = nil
	_, err = MarshalV3Index(&emptyExts)
	require.ErrorIs(t, err, ErrInvalidV3Index)

	filtNoMach := *v3
	filtNoMach.Machine = V3MachineNone
	_, err = MarshalV3Index(&filtNoMach)
	require.ErrorIs(t, err, ErrInvalidV3Extent)

	// ValidateBounds extra error branches
	badMachBounds := *v3
	badMachBounds.Machine = 99
	require.ErrorIs(t, badMachBounds.ValidateBounds(int64(len(rawBin))), ErrInvalidV3Index)

	noBlks := *v3
	noBlks.Blocks = nil
	require.ErrorIs(t, noBlks.ValidateBounds(int64(len(rawBin))), ErrInvalidV3Index)
	_, err = WriteV3IndexAndTrailer(&bytes.Buffer{}, &noBlks, int64(len(rawBin)))
	require.ErrorIs(t, err, ErrInvalidV3Index)

	noVars := *v3
	noVars.Variants = nil
	require.ErrorIs(t, noVars.ValidateBounds(int64(len(rawBin))), ErrInvalidV3Index)

	badDictSz := *v3
	badDictSz.DictSize = 0
	require.ErrorIs(t, badDictSz.ValidateBounds(int64(len(rawBin))), ErrInvalidV3Index)

	zeroBlkRaw := *v3
	zeroBlkRaw.Blocks = append([]V3BlockMeta(nil), v3.Blocks...)
	zeroBlkRaw.Blocks[0].RawSize = 0
	require.ErrorIs(t, zeroBlkRaw.ValidateBounds(int64(len(rawBin))), ErrInvalidV3Block)

	badVarRank := *v3
	badVarRank.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	badVarRank.Variants[0].Level = "v8.0"
	require.ErrorIs(t, badVarRank.ValidateBounds(int64(len(rawBin))), ErrInvalidVariant)

	zeroVarUncomp := *v3
	zeroVarUncomp.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	zeroVarUncomp.Variants[0].UncompressedSize = 0
	require.ErrorIs(t, zeroVarUncomp.ValidateBounds(int64(len(rawBin))), ErrV3CoverageMismatch)

	maxExtOff := *v3
	maxExtOff.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	maxExtOff.Variants[0].Extents = []V3Extent{{VariantOffset: uint64(math.MaxInt64) + 1}}
	require.ErrorIs(t, maxExtOff.ValidateBounds(int64(len(rawBin))), ErrInvalidV3Extent)

	oobStepExt := *v3
	oobStepExt.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	oobStepExt.Variants[0].Extents = []V3Extent{{BlockIdx: 99, Length: 1}}
	require.ErrorIs(t, oobStepExt.ValidateBounds(int64(len(rawBin))), ErrInvalidV3Extent)

	shortCov := *v3
	shortCov.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	shortCov.Variants[0].UncompressedSize += 50
	require.ErrorIs(t, shortCov.ValidateBounds(int64(len(rawBin))), ErrV3CoverageMismatch)

	maxDictOffBounds := *v3
	maxDictOffBounds.DictOffset = uint64(math.MaxInt64) + 1
	require.ErrorIs(t, maxDictOffBounds.ValidateBounds(int64(len(rawBin))), ErrInvalidV3Index)

	maxBlkOffBounds := *v3
	maxBlkOffBounds.Blocks = append([]V3BlockMeta(nil), v3.Blocks...)
	maxBlkOffBounds.Blocks[0].Offset = uint64(math.MaxInt64) + 1
	require.ErrorIs(t, maxBlkOffBounds.ValidateBounds(int64(len(rawBin))), ErrInvalidV3Block)

	overlapDictBlk := *v3
	overlapDictBlk.Blocks = append([]V3BlockMeta(nil), v3.Blocks...)
	overlapDictBlk.Blocks[0].Offset = v3.DictOffset
	require.ErrorIs(t, overlapDictBlk.ValidateBounds(int64(len(rawBin))), ErrInvalidV3Block)

	emptyVarLvl := *v3
	emptyVarLvl.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	emptyVarLvl.Variants[0].Level = " "
	require.ErrorIs(t, emptyVarLvl.ValidateBounds(int64(len(rawBin))), ErrInvalidVariant)

	badExecRange := *v3
	badExecRange.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	badExecRange.Variants[0].ExecRanges = []V3ExecRange{{Start: 10, End: 10}}
	require.ErrorIs(t, badExecRange.ValidateBounds(int64(len(rawBin))), ErrInvalidV3Index)

	// WriteV3IndexAndTrailer write errors
	_, err = WriteV3IndexAndTrailer(failV3Writer{}, v3, 100000)
	require.ErrorIs(t, err, ErrTrailerRead)
	_, err = WriteV3IndexAndTrailer(&failAfterNV3Writer{failAt: 2}, v3, 100000)
	require.ErrorIs(t, err, ErrTrailerRead)

	// UnmarshalV3Index malformed binary cases
	wire, err := MarshalV3Index(v3)
	require.NoError(t, err)
	for cut := 4; cut < len(wire); cut += len(wire) / 7 {
		_, err = UnmarshalV3Index(wire[:cut])
		require.Error(t, err)
	}
	// Empty targetOS length inside valid magic+ver+appName header
	shortHdr := append([]byte(IndexMagicV3), 3, 0, 1, 0, 'a', 0)
	_, err = UnmarshalV3Index(shortHdr)
	require.ErrorIs(t, err, ErrInvalidV3Index)

	// Zero blockCount and zero variantCount guards in wire header
	baseHdr := append([]byte(IndexMagicV3), 3, 0, 0, 0, 1, 'l', 1, 'a')
	baseHdr = append(baseHdr, make([]byte, 11)...) // created(8)+mach(2)+flags(1)
	blk0Wire := append(bytes.Clone(baseHdr), 0, 0, 0, 0)
	_, err = UnmarshalV3Index(blk0Wire)
	require.ErrorIs(t, err, ErrInvalidV3Index)

	oneBlkBadCodec := append(bytes.Clone(baseHdr), 1, 0, 0, 0)
	blkMeta := make([]byte, V3BlockMetaWireSize)
	blkMeta[16] = 99 // bad codec byte
	oneBlkBadCodec = append(oneBlkBadCodec, blkMeta...)
	_, err = UnmarshalV3Index(oneBlkBadCodec)
	require.ErrorIs(t, err, ErrInvalidV3Codec)

	blkMeta[16] = V3CodecNone
	oneBlkVar0 := append(append(bytes.Clone(baseHdr), 1, 0, 0, 0), blkMeta...)
	oneBlkVar0 = append(oneBlkVar0, 0, 0, 0, 0)
	_, err = UnmarshalV3Index(oneBlkVar0)
	require.ErrorIs(t, err, ErrInvalidV3Index)

	// summarizeVariant default codec on zero extents and out-of-range block guard
	emptySummary := v3.summarizeVariant(V3VariantMeta{Level: "v1"})
	assert.Equal(t, codec.AlgorithmZstd, emptySummary.Compression)
	oobSummary := v3.summarizeVariant(V3VariantMeta{Level: "v1", Extents: []V3Extent{{BlockIdx: 99}}})
	assert.Zero(t, oobSummary.CompressedSize)
}

type splitTrailerErrReader struct {
	trailer [TrailerSize]byte
	total   int64
}

func (s *splitTrailerErrReader) ReadAt(p []byte, off int64) (int, error) {
	if off == s.total-TrailerSize && len(p) == TrailerSize {
		copy(p, s.trailer[:])
		return len(p), nil
	}
	return 0, io.ErrUnexpectedEOF
}

func wrapPayloadWithTrailer(t *testing.T, prefixLen int64, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.Write(make([]byte, prefixLen))
	idxOffset := int64(buf.Len())
	buf.Write(payload)
	idxSize := int64(len(payload))
	sum := sha256.Sum256(payload)
	var trailer [TrailerSize]byte
	binary.LittleEndian.PutUint64(trailer[0:OffsetLen], uint64(idxOffset))         // #nosec G115 -- non-negative offset
	binary.LittleEndian.PutUint64(trailer[OffsetLen:OffsetLen*2], uint64(idxSize)) // #nosec G115 -- non-negative size
	copy(trailer[OffsetLen*2:OffsetLen*2+HashLen], sum[:])
	copy(trailer[OffsetLen*2+HashLen:], []byte(MagicString))
	buf.Write(trailer[:])
	return buf.Bytes()
}

func TestV3WireExhaustiveTruncationAndReaderErrors(t *testing.T) {
	t.Parallel()

	_, v3, _, _ := buildTestV3Index(t)
	wire, err := MarshalV3Index(v3)
	require.NoError(t, err)

	// Byte-by-byte truncation fails cleanly across header, dict, blocks, variants, exec ranges, and extents.
	for cut := range len(wire) {
		_, uErr := UnmarshalV3Index(wire[:cut])
		require.Error(t, uErr, "expected truncation error at cut=%d/%d", cut, len(wire))
	}

	// Targeted malformed variant/extent header mutations on exact wire layout.
	// Build minimal 1-block 1-variant wire with known exact offsets:
	// magic(4)+ver(2)+appLen=0(2)+os='l'(2)+arch='a'(2)+created(8)+mach(2)+flags(1) = 23 bytes
	// blkCount=1(4)+blkMeta(49)+varCount=1(4)+lvl='v1'(3) = +60 -> vFlags at 83
	hdr := append([]byte(IndexMagicV3), 3, 0, 0, 0, 1, 'l', 1, 'a')
	hdr = append(hdr, make([]byte, 11)...) // created(8) + mach(2)=0 + flags(1)=0
	hdr = append(hdr, 1, 0, 0, 0)          // blockCount = 1
	blk := make([]byte, V3BlockMetaWireSize)
	blk[16] = V3CodecNone
	hdr = append(hdr, blk...)
	hdr = append(hdr, 1, 0, 0, 0)  // variantCount = 1
	hdr = append(hdr, 2, 'v', '1') // lvl = "v1"

	// Reserved variant flags bit (vFlags = 0x04; 0x01 and 0x02 are filtered and fs-verity)
	badVFlags := append(bytes.Clone(hdr), 0x04)
	badVFlags = append(badVFlags, make([]byte, 40)...)
	_, err = UnmarshalV3Index(badVFlags)
	require.ErrorIs(t, err, ErrInvalidV3Index)

	// Valid vFlags + uncomp + origSHA + execRangeCount=0, then extCount=0
	varHdr := append(bytes.Clone(hdr), 0)
	varHdr = append(varHdr, make([]byte, 8+HashLen+4)...)
	ext0 := append(bytes.Clone(varHdr), 0, 0, 0, 0)
	_, err = UnmarshalV3Index(ext0)
	require.ErrorIs(t, err, ErrInvalidV3Extent)

	// extCount=1 with reserved extent flag 0x02
	extHeader := append(bytes.Clone(varHdr), 1, 0, 0, 0)
	extHeader = append(extHeader, make([]byte, 16)...) // blockIdx(4)+vOff(8)+len(4)
	extBadFlags := append(bytes.Clone(extHeader), 0x02)
	_, err = UnmarshalV3Index(extBadFlags)
	require.ErrorIs(t, err, ErrInvalidV3Extent)

	// Filtered extent flag 0x01 when Machine == EM_NONE
	extFiltNoMach := append(bytes.Clone(extHeader), V3ExtentFlagFiltered, 0, 0, 0, 0)
	_, err = UnmarshalV3Index(extFiltNoMach)
	require.ErrorIs(t, err, ErrInvalidV3Extent)

	// ReadTrailerAndIndex coverage on Format v3 and oversized v2 paths in format.go:
	// 1. V3 magic at indexOffset == 0 -> checkV3TrailerAndIndexBounds failure
	zeroOffV3 := wrapPayloadWithTrailer(t, 0, wire)
	_, err = ReadTrailerAndIndex(bytes.NewReader(zeroOffV3), int64(len(zeroOffV3)))
	require.Error(t, err)

	// 2. V3 magic with corrupt body -> UnmarshalV3Index failure
	badV3Body := wrapPayloadWithTrailer(t, 16, append([]byte(IndexMagicV3), make([]byte, v3HeaderMinLen)...))
	_, err = ReadTrailerAndIndex(bytes.NewReader(badV3Body), int64(len(badV3Body)))
	require.Error(t, err)

	// 3. Valid V3 wire with bad TargetArch ("sparc64") -> ValidateBounds failure
	badArchV3 := *v3
	badArchV3.TargetArch = "sparc64"
	badArchWire, err := MarshalV3Index(&badArchV3)
	require.NoError(t, err)
	badArchBin := wrapPayloadWithTrailer(t, 16, badArchWire)
	_, err = ReadTrailerAndIndex(bytes.NewReader(badArchBin), int64(len(badArchBin)))
	require.ErrorIs(t, err, ErrInvalidVariant)

	// 4. Non-V3 index exceeding Format v2 1 MiB MaxIndexSize limit
	oversizedV2 := wrapPayloadWithTrailer(t, 16, make([]byte, MaxIndexSize+1))
	_, err = ReadTrailerAndIndex(bytes.NewReader(oversizedV2), int64(len(oversizedV2)))
	require.ErrorIs(t, err, ErrInvalidIndexSize)

	// 5. ReaderAt succeeds for trailer but fails when reading index body
	validV3Bin := wrapPayloadWithTrailer(t, 16, wire)
	sr := &splitTrailerErrReader{total: int64(len(validV3Bin))}
	copy(sr.trailer[:], validV3Bin[len(validV3Bin)-TrailerSize:])
	_, err = ReadTrailerAndIndex(sr, sr.total)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)

	// 6. Filtered-first extent truncation & long header truncation covers every remaining wire parse error.
	filtFirstV3 := &V3Index{
		Version:    FormatVersion3,
		AppName:    "v3-long-application-name-for-hdr",
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Machine:    V3MachineX86_64,
		Blocks:     []V3BlockMeta{v3.Blocks[1], v3.Blocks[0]},
		Variants: []V3VariantMeta{{
			Level:            "v1",
			Filtered:         true,
			UncompressedSize: v3.Variants[0].UncompressedSize,
			OrigSHA256:       v3.Variants[0].OrigSHA256,
			ExecRanges:       []V3ExecRange{{Start: 0, End: 16}},
			Extents: []V3Extent{
				{BlockIdx: 0, VariantOffset: 0, Length: 16, Filtered: true, FilterBasePos: 0},
				{BlockIdx: 1, VariantOffset: 16, Length: 16, Filtered: false, FilterBasePos: 0},
			},
		}},
	}
	filtFirstWire, err := MarshalV3Index(filtFirstV3)
	require.NoError(t, err)
	for cut := range len(filtFirstWire) {
		_, uErr := UnmarshalV3Index(filtFirstWire[:cut])
		require.Error(t, uErr, "expected filtered-first truncation error at cut=%d", cut)
	}
}

func TestV3ValidateBoundsRejectsNonCanonicalLevels(t *testing.T) {
	t.Parallel()

	for _, badLevel := range []string{"V1", "amd64_v1", "AMD64_V3", "V3"} {
		t.Run(badLevel, func(t *testing.T) {
			t.Parallel()
			_, v3, _, _ := buildTestV3Index(t)
			v3.Variants[0].Level = badLevel
			err := v3.ValidateBounds(1 << 20)
			require.ErrorIs(t, err, ErrInvalidVariant)
		})
	}
}

func TestV3BlockDecoderReuseAndErrors(t *testing.T) {
	t.Parallel()

	var nilDec *V3BlockDecoder
	nilDec.Close()

	buf, v3, _, _ := buildTestV3Index(t)
	r := bytes.NewReader(buf.Bytes())
	dictBytes, err := ReadVerifiedV3Dictionary(r, v3)
	require.NoError(t, err)

	dec := NewV3BlockDecoder(dictBytes, codec.DefaultDecoderMaxWindow)
	defer dec.Close()

	var out bytes.Buffer
	require.ErrorIs(t, dec.DecodeBlock(nil, v3.Blocks[0], &out), ErrInvalidV3Index)
	require.ErrorIs(t, dec.DecodeBlock(r, v3.Blocks[0], nil), ErrInvalidV3Index)

	// Decode every block type via the same decoder.
	for _, blk := range v3.Blocks {
		require.NoError(t, dec.DecodeBlock(r, blk, &out))
		assert.Equal(t, int(blk.RawSize), out.Len())
	}

	// Oversized raw size and unknown codec fail closed.
	badBlk := v3.Blocks[0]
	badBlk.RawSize = uint32(V3MaxBlockRawSize) + 1
	require.ErrorIs(t, dec.DecodeBlock(r, badBlk, &out), ErrInvalidV3Block)

	badCodecBlk := v3.Blocks[0]
	badCodecBlk.Codec = 99
	require.ErrorIs(t, dec.DecodeBlock(r, badCodecBlk, &out), ErrInvalidV3Codec)

	// Corrupted block SHA-256 fails closed.
	badHashBlk := v3.Blocks[0]
	badHashBlk.SHA256[0] ^= 0xff
	require.ErrorIs(t, dec.DecodeBlock(r, badHashBlk, &out), ErrPayloadCorrupted)

	// V3CodecNone size mismatch and truncated backing reader fail closed.
	noneMismatch := V3BlockMeta{Codec: V3CodecNone, CompressedSize: 10, RawSize: 12}
	require.ErrorIs(t, dec.DecodeBlock(r, noneMismatch, &out), codec.ErrSizeMismatch)
	noneTrunc := V3BlockMeta{Codec: V3CodecNone, Offset: uint64(buf.Len()), CompressedSize: 12, RawSize: 12}
	require.ErrorIs(t, dec.DecodeBlock(r, noneTrunc, &out), codec.ErrDecompressionFailed)

	// V3CodecZstd window inspection error (>8 skippable frames), window cap exceeded, bad dict init, and corrupt payload.
	var skip9 bytes.Buffer
	var skipHdr [8]byte
	binary.LittleEndian.PutUint32(skipHdr[0:4], 0x184D2A50)
	for range 9 {
		skip9.Write(skipHdr[:])
	}
	skipBlk := V3BlockMeta{Codec: V3CodecZstd, Offset: 0, CompressedSize: uint32(skip9.Len()), RawSize: 16}
	require.ErrorIs(t, dec.DecodeBlock(bytes.NewReader(skip9.Bytes()), skipBlk, &out), codec.ErrDecompressionFailed)

	var zstdBlk V3BlockMeta
	var lz4Blk V3BlockMeta
	for _, blk := range v3.Blocks {
		if blk.Codec == V3CodecZstd {
			zstdBlk = blk
		}
		if blk.Codec == V3CodecLZ4 {
			lz4Blk = blk
		}
	}
	require.Equal(t, V3CodecZstd, zstdBlk.Codec)
	tinyWinDec := NewV3BlockDecoder(dictBytes, 1)
	defer tinyWinDec.Close()
	require.ErrorIs(t, tinyWinDec.DecodeBlock(r, zstdBlk, &out), codec.ErrWindowSizeExceeded)

	badDictDec := NewV3BlockDecoder([]byte("not-a-valid-zstd-dict"), codec.DefaultDecoderMaxWindow)
	defer badDictDec.Close()
	require.ErrorIs(t, badDictDec.DecodeBlock(r, zstdBlk, &out), codec.ErrDecompressionFailed)

	corruptZstd := V3BlockMeta{Codec: V3CodecZstd, Offset: 0, CompressedSize: 16, RawSize: 16}
	require.ErrorIs(t, dec.DecodeBlock(bytes.NewReader(bytes.Repeat([]byte{0xAA}, 16)), corruptZstd, &out), codec.ErrDecompressionFailed)

	// V3CodecLZ4 corrupt payload fails closed.
	corruptLZ4 := V3BlockMeta{Codec: V3CodecLZ4, Offset: 0, CompressedSize: 16, RawSize: 16}
	if lz4Blk.Codec == V3CodecLZ4 {
		corruptLZ4.RawSize = lz4Blk.RawSize
	}
	require.ErrorIs(t, dec.DecodeBlock(bytes.NewReader(bytes.Repeat([]byte{0xBB}, 16)), corruptLZ4, &out), codec.ErrDecompressionFailed)
}

func TestV3VariantContributionsAccounting(t *testing.T) {
	t.Parallel()

	var nilIdx *V3Index
	assert.Nil(t, nilIdx.VariantContributions())
	assert.Nil(t, (&V3Index{}).VariantContributions())
	assert.Nil(t, (&Index{Version: FormatVersion2}).Diagnostics().VariantContributions)

	v3 := &V3Index{
		Version:    FormatVersion3,
		AppName:    "contrib",
		TargetOS:   testOSLinux,
		TargetArch: "amd64",
		Machine:    V3MachineNone,
		Blocks: []V3BlockMeta{
			{CompressedSize: 100, RawSize: 200, Codec: V3CodecZstd},
			{CompressedSize: 250, RawSize: 500, Codec: V3CodecZstd},
			{CompressedSize: 400, RawSize: 800, Codec: V3CodecLZ4},
		},
		Variants: []V3VariantMeta{
			{
				Level:            "v1",
				UncompressedSize: 900,
				// References block 0 twice (intra-variant dedup) and block 1 once; out-of-range block 99 ignored.
				Extents: []V3Extent{
					{BlockIdx: 0, VariantOffset: 0, Length: 200},
					{BlockIdx: 0, VariantOffset: 200, Length: 200},
					{BlockIdx: 1, VariantOffset: 400, Length: 500},
					{BlockIdx: 99, VariantOffset: 900, Length: 0},
				},
			},
			{
				Level:            "v3",
				UncompressedSize: 1000,
				Extents: []V3Extent{
					{BlockIdx: 0, VariantOffset: 0, Length: 200},
					{BlockIdx: 2, VariantOffset: 200, Length: 800},
				},
			},
			{
				Level:            "v4",
				UncompressedSize: 1000,
				Extents: []V3Extent{
					{BlockIdx: 0, VariantOffset: 0, Length: 200},
					{BlockIdx: 2, VariantOffset: 200, Length: 800},
				},
			},
		},
	}

	diag := v3.ToIndex().Diagnostics()
	require.Len(t, diag.VariantContributions, 3)

	// Block 0 shared across all 3 variants; block 1 unique to v1; block 2 shared between v3 and v4 (0 unique each).
	assert.Equal(t, V3VariantContribution{
		Level: "v1", ExtentCount: 4, TotalBlockCount: 2,
		UniqueBlockCount: 1, SharedBlockCount: 1, MarginalCompressedBytes: 250,
	}, diag.VariantContributions[0])
	assert.Equal(t, V3VariantContribution{
		Level: "v3", ExtentCount: 2, TotalBlockCount: 2,
		UniqueBlockCount: 0, SharedBlockCount: 2, MarginalCompressedBytes: 0,
	}, diag.VariantContributions[1])
	assert.Equal(t, V3VariantContribution{
		Level: "v4", ExtentCount: 2, TotalBlockCount: 2,
		UniqueBlockCount: 0, SharedBlockCount: 2, MarginalCompressedBytes: 0,
	}, diag.VariantContributions[2])
}

type countingV3ReaderAt struct {
	base      io.ReaderAt
	readCalls []int64
}

func (c *countingV3ReaderAt) ReadAt(p []byte, off int64) (int, error) {
	c.readCalls = append(c.readCalls, off)
	return c.base.ReadAt(p, off)
}

func (c *countingV3ReaderAt) countAtOffset(off int64) int {
	n := 0
	for _, callOff := range c.readCalls {
		if callOff == off {
			n++
		}
	}
	return n
}

func (c *countingV3ReaderAt) countInRange(start, end int64) int {
	n := 0
	for _, off := range c.readCalls {
		if off >= start && off < end {
			n++
		}
	}
	return n
}

func TestV3VariantCacheSharedReuseEvictionAndImmutability(t *testing.T) {
	t.Parallel()

	// Build a synthetic V3 container with:
	// - block 0: filtered x86-64 bytes, shared by v1 (Filtered: true, FilterBasePos: 0),
	//            v2 (Filtered: false -> reads raw cached bytes), and v3 (Filtered: true, FilterBasePos: 0x1000)
	// - block 1: Zstd + dict block unique to v1
	// - block 2: LZ4 block shared by v2 and v3
	rawSharedOrig := bytes.Repeat([]byte("text-insn-\xE8\x10\x00\x00\x00\x48\x8D\x05\x20\x00\x00\x00"), 8)
	rawSharedFiltered := FilterX86_64(rawSharedOrig, 0)
	rawSharedUnfilt2 := bytes.Clone(rawSharedFiltered)
	require.NoError(t, ApplyExtentFilterInPlace(rawSharedUnfilt2, V3MachineX86_64, 0x1000, false))

	rawZstdOrig := bytes.Repeat([]byte("zstd-uniq-\xE9\x04\x00\x00\x00"), 12)
	rawZstdFiltered := FilterX86_64(rawZstdOrig, 0)

	rawLZ4 := []byte("lz4-shared-rodata-payload-0123456789")

	samples := [][]byte{rawSharedFiltered, rawZstdFiltered, bytes.Repeat(rawZstdFiltered, 2)}
	dictBytes, err := codec.TrainDictionary(samples, codec.DefaultDictSize, "")
	require.NoError(t, err)

	var zstdComp bytes.Buffer
	zCodec, err := codec.Get(codec.AlgorithmZstd)
	require.NoError(t, err)
	dc, ok := zCodec.(codec.DictCodec)
	require.True(t, ok)
	require.NoError(t, dc.CompressWithDict(&zstdComp, rawZstdFiltered, "default", dictBytes))

	var lz4Comp bytes.Buffer
	lzCodec, err := codec.Get(codec.AlgorithmLZ4)
	require.NoError(t, err)
	require.NoError(t, lzCodec.Compress(&lz4Comp, rawLZ4, "default"))

	var out bytes.Buffer
	out.Write([]byte("STUB"))
	dictOff := uint64(out.Len())
	out.Write(dictBytes)
	b0Off := uint64(out.Len())
	out.Write(rawSharedFiltered)
	b1Off := uint64(out.Len())
	out.Write(zstdComp.Bytes())
	b2Off := uint64(out.Len())
	out.Write(lz4Comp.Bytes())

	v1Payload := append(append([]byte(nil), rawSharedOrig...), rawZstdOrig...)
	v2Payload := append(append([]byte(nil), rawSharedFiltered...), rawLZ4...)
	v3Payload := append(append([]byte(nil), rawSharedUnfilt2...), rawLZ4...)

	v3 := &V3Index{
		Version:    FormatVersion3,
		AppName:    "v3-cache",
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Machine:    V3MachineX86_64,
		HasDict:    true,
		DictOffset: dictOff,
		DictSize:   uint32(len(dictBytes)),
		DictID:     codec.DefaultDictionaryID,
		DictSHA256: sha256.Sum256(dictBytes),
		Blocks: []V3BlockMeta{
			{
				Offset:         b0Off,
				CompressedSize: uint32(len(rawSharedFiltered)),
				RawSize:        uint32(len(rawSharedFiltered)),
				Codec:          V3CodecNone,
				SHA256:         sha256.Sum256(rawSharedFiltered),
			},
			{
				Offset:         b1Off,
				CompressedSize: uint32(zstdComp.Len()),
				RawSize:        uint32(len(rawZstdFiltered)),
				Codec:          V3CodecZstd,
				SHA256:         sha256.Sum256(rawZstdFiltered),
			},
			{
				Offset:         b2Off,
				CompressedSize: uint32(lz4Comp.Len()),
				RawSize:        uint32(len(rawLZ4)),
				Codec:          V3CodecLZ4,
				SHA256:         sha256.Sum256(rawLZ4),
			},
		},
		Variants: []V3VariantMeta{
			{
				Level:            "v1",
				Filtered:         true,
				UncompressedSize: uint64(len(v1Payload)),
				OrigSHA256:       sha256.Sum256(v1Payload),
				Extents: []V3Extent{
					{BlockIdx: 0, VariantOffset: 0, Length: uint32(len(rawSharedFiltered)), Filtered: true, FilterBasePos: 0},
					{BlockIdx: 1, VariantOffset: uint64(len(rawSharedFiltered)), Length: uint32(len(rawZstdOrig)), Filtered: true},
				},
			},
			{
				Level:            "v2",
				Filtered:         false,
				UncompressedSize: uint64(len(v2Payload)),
				OrigSHA256:       sha256.Sum256(v2Payload),
				Extents: []V3Extent{
					{BlockIdx: 0, VariantOffset: 0, Length: uint32(len(rawSharedFiltered)), Filtered: false},
					{BlockIdx: 2, VariantOffset: uint64(len(rawSharedFiltered)), Length: uint32(len(rawLZ4))},
				},
			},
			{
				Level:            "v3",
				Filtered:         true,
				UncompressedSize: uint64(len(v3Payload)),
				OrigSHA256:       sha256.Sum256(v3Payload),
				Extents: []V3Extent{
					{BlockIdx: 0, VariantOffset: 0, Length: uint32(len(rawSharedFiltered)), Filtered: true, FilterBasePos: 0x1000},
					{BlockIdx: 2, VariantOffset: uint64(len(rawSharedFiltered)), Length: uint32(len(rawLZ4))},
				},
			},
		},
	}

	rawArchive := out.Bytes()
	spy := &countingV3ReaderAt{base: bytes.NewReader(rawArchive)}

	cache, err := NewV3VariantCache(spy, v3, nil, 0)
	require.NoError(t, err)
	defer cache.Close()

	// Dictionary was read/verified once on construction; shared block 0 has remRefs=3, block 1 remRefs=1, block 2 remRefs=2.
	require.Equal(t, []int{3, 1, 2}, cache.remRefs)

	var got1, got2, got3 bytes.Buffer
	require.NoError(t, cache.ReconstructVariant("v1", &got1))
	assert.Equal(t, v1Payload, got1.Bytes())
	assert.Equal(t, 1, spy.countInRange(int64(b0Off), int64(b1Off)), "block 0 read once on v1")
	// Zstd block 1 reads at b1Off once for InspectZstdFrameWindow and once for zstd.Decoder stream start (never 3).
	assert.Equal(t, 2, spy.countAtOffset(int64(b1Off)), "zstd block 1 must not run redundant InspectZstdFrameWindow")
	// Block 0 stays cached (remRefs=2); unique block 1 was never cached (remRefs=0).
	assert.Contains(t, cache.entries, uint32(0))
	assert.NotContains(t, cache.entries, uint32(1))
	assert.Equal(t, int64(len(rawSharedFiltered)), cache.usedBytes)

	// Reconstructing v2 hits block 0 cache (0 reads!) even though v1 applied ApplyExtentFilterInPlace on extent 0.
	// Block 2 is decoded once and cached for v3.
	require.NoError(t, cache.ReconstructVariant("v2", &got2))
	assert.Equal(t, v2Payload, got2.Bytes())
	assert.Equal(t, 1, spy.countInRange(int64(b0Off), int64(b1Off)), "block 0 must be served from cache on v2")
	b2ReadsAfterV2 := spy.countInRange(int64(b2Off), int64(len(rawArchive)))
	assert.Positive(t, b2ReadsAfterV2, "block 2 decoded on v2")
	assert.Contains(t, cache.entries, uint32(0))
	assert.Contains(t, cache.entries, uint32(2))
	assert.Equal(t, int64(len(rawSharedFiltered)+len(rawLZ4)), cache.usedBytes)

	// Reconstructing v3 hits both block 0 and block 2 in cache (0 new reads) and evicts both as remRefs reaches 0.
	require.NoError(t, cache.ReconstructVariant("v3", &got3))
	assert.Equal(t, v3Payload, got3.Bytes())
	assert.Equal(t, 1, spy.countInRange(int64(b0Off), int64(b1Off)))
	assert.Equal(t, b2ReadsAfterV2, spy.countInRange(int64(b2Off), int64(len(rawArchive))), "block 2 served from cache on v3")
	assert.Empty(t, cache.entries)
	assert.Zero(t, cache.usedBytes)
	assert.Equal(t, []int{0, 0, 0}, cache.remRefs)

	// Extra reconstruction after refcount reached 0 still works cleanly without underflowing remRefs.
	var got1Again bytes.Buffer
	require.NoError(t, cache.ReconstructVariant("v1", &got1Again))
	assert.Equal(t, v1Payload, got1Again.Bytes())
	assert.Equal(t, []int{0, 0, 0}, cache.remRefs)

	// Close is idempotent.
	cache.Close()
	cache.Close()
}

func TestV3VariantCacheCapSkipAndErrors(t *testing.T) {
	t.Parallel()

	// 1. Nil / invalid constructor and method guards.
	var nilCache *V3VariantCache
	nilCache.Close()
	require.ErrorIs(t, nilCache.ReconstructVariant("v1", &bytes.Buffer{}), ErrInvalidV3Index)
	require.ErrorIs(t, nilCache.SkipVariant("v1"), ErrInvalidV3Index)

	_, err := NewV3VariantCache(nil, &V3Index{}, nil, 0)
	require.ErrorIs(t, err, ErrInvalidV3Index)
	_, err = NewV3VariantCache(bytes.NewReader(nil), nil, nil, 0)
	require.ErrorIs(t, err, ErrInvalidV3Index)

	buf, v3, v1Payload, _ := buildTestV3Index(t)
	rawBin := buf.Bytes()

	corruptDict := bytes.Clone(rawBin)
	corruptDict[v3.DictOffset] ^= 0xff
	_, err = NewV3VariantCache(bytes.NewReader(corruptDict), v3, nil, 0)
	require.ErrorIs(t, err, ErrDictionaryCorrupted)

	// 2. SkipVariant immediately evicts blocks whose remaining refs hit zero.
	cache, err := NewV3VariantCache(bytes.NewReader(rawBin), v3, nil, 0)
	require.NoError(t, err)
	defer cache.Close()
	require.NoError(t, cache.ReconstructVariant("v1", io.Discard))
	assert.Contains(t, cache.entries, uint32(0))
	require.ErrorIs(t, cache.SkipVariant("missing"), ErrInvalidVariant)
	require.NoError(t, cache.SkipVariant("v3"))
	assert.Empty(t, cache.entries)
	assert.Zero(t, cache.usedBytes)

	// 3. ReconstructVariant guard and validation failures.
	guardCache, err := NewV3VariantCache(bytes.NewReader(rawBin), v3, nil, 0)
	require.NoError(t, err)
	defer guardCache.Close()
	require.ErrorIs(t, guardCache.ReconstructVariant("v1", nil), ErrInvalidV3Index)
	require.ErrorIs(t, guardCache.ReconstructVariant("missing", io.Discard), ErrInvalidVariant)
	require.ErrorIs(t, guardCache.ReconstructVariant("v1", failV3Writer{}), ErrTrailerRead)
	// After writer failure mid-variant, remaining refs on v1's extents were released.
	assert.Zero(t, guardCache.remRefs[1])

	// 4. Shared block corruption caches error while remRefs > 0, then evicts at remRefs == 0.
	corruptBlockBin := bytes.Clone(rawBin)
	corruptBlockBin[v3.Blocks[0].Offset] ^= 0xff
	spyCorrupt := &countingV3ReaderAt{base: bytes.NewReader(corruptBlockBin)}
	errCache, err := NewV3VariantCache(spyCorrupt, v3, nil, 0)
	require.NoError(t, err)
	defer errCache.Close()
	require.ErrorIs(t, errCache.ReconstructVariant("v1", io.Discard), ErrPayloadCorrupted)
	readsAfterV1 := len(spyCorrupt.readCalls)
	assert.Contains(t, errCache.errs, uint32(0))
	require.ErrorIs(t, errCache.ReconstructVariant("v3", io.Discard), ErrPayloadCorrupted)
	assert.Empty(t, errCache.errs)
	assert.Equal(t, readsAfterV1, len(spyCorrupt.readCalls), "cached block error must not re-read corrupted block 0")

	// 5. Window cap enforcement and other preflight / variant-level errors.
	maxWin, err := InspectV3VariantZstdMaxWindow(bytes.NewReader(rawBin), v3, "v1")
	require.NoError(t, err)
	winCache, err := NewV3VariantCache(bytes.NewReader(rawBin), v3, nil, maxWin-1)
	require.NoError(t, err)
	defer winCache.Close()
	require.ErrorIs(t, winCache.ReconstructVariant("v1", io.Discard), codec.ErrWindowSizeExceeded)

	oobV3 := *v3
	oobV3.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	oobV3.Variants[0].Extents = []V3Extent{{BlockIdx: 99}}
	oobCache, err := NewV3VariantCache(bytes.NewReader(rawBin), &oobV3, nil, 0)
	require.NoError(t, err)
	defer oobCache.Close()
	require.ErrorIs(t, oobCache.ReconstructVariant("v1", io.Discard), ErrInvalidV3Extent)

	hugeV3 := *v3
	hugeV3.Blocks = append([]V3BlockMeta(nil), v3.Blocks...)
	hugeV3.Blocks[0].RawSize = uint32(V3MaxBlockRawSize) + 1
	hugeCache, err := NewV3VariantCache(bytes.NewReader(rawBin), &hugeV3, nil, 0)
	require.NoError(t, err)
	defer hugeCache.Close()
	require.ErrorIs(t, hugeCache.ReconstructVariant("v1", io.Discard), ErrInvalidV3Block)

	badOrigV3 := *v3
	badOrigV3.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	badOrigV3.Variants[0].OrigSHA256[0] ^= 0xff
	badOrigCache, err := NewV3VariantCache(bytes.NewReader(rawBin), &badOrigV3, nil, 0)
	require.NoError(t, err)
	defer badOrigCache.Close()
	require.ErrorIs(t, badOrigCache.ReconstructVariant("v1", io.Discard), ErrPayloadCorrupted)

	badSizeV3 := *v3
	badSizeV3.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	badSizeV3.Variants[0].UncompressedSize++
	badSizeCache, err := NewV3VariantCache(bytes.NewReader(rawBin), &badSizeV3, nil, 0)
	require.NoError(t, err)
	defer badSizeCache.Close()
	require.ErrorIs(t, badSizeCache.ReconstructVariant("v1", io.Discard), ErrV3CoverageMismatch)

	badMachV3 := *v3
	badMachV3.Machine = V3MachineNone
	badMachCache, err := NewV3VariantCache(bytes.NewReader(rawBin), &badMachV3, nil, 0)
	require.NoError(t, err)
	defer badMachCache.Close()
	require.ErrorIs(t, badMachCache.ReconstructVariant("v1", io.Discard), ErrInvalidELFRange)

	// Confirm v1Payload still reconstructs via normal cache.
	okCache, err := NewV3VariantCache(bytes.NewReader(rawBin), v3, nil, maxWin)
	require.NoError(t, err)
	defer okCache.Close()
	var got bytes.Buffer
	require.NoError(t, okCache.ReconstructVariant("v1", &got))
	assert.Equal(t, v1Payload, got.Bytes())

	// 6. 64 MiB cache capacity cap: 17 distinct 4 MiB blocks shared across two variants -> cap stays <= 64 MiB.
	const blockCount = 17
	const blockSize = int(V3MaxBlockRawSize)
	oneBlock := make([]byte, blockSize)
	oneBlock[0] = 0x42
	oneSum := sha256.Sum256(oneBlock)
	blocks := make([]V3BlockMeta, blockCount)
	extents := make([]V3Extent, blockCount)
	var vOff uint64
	for i := range blockCount {
		blocks[i] = V3BlockMeta{
			Offset:         0,
			CompressedSize: uint32(blockSize),
			RawSize:        uint32(blockSize),
			Codec:          V3CodecNone,
			SHA256:         oneSum,
		}
		extents[i] = V3Extent{
			BlockIdx:      uint32(i),
			VariantOffset: vOff,
			Length:        uint32(blockSize),
		}
		vOff += uint64(blockSize)
	}
	var varHash = sha256.New()
	for range blockCount {
		varHash.Write(oneBlock)
	}
	var varSum [HashLen]byte
	copy(varSum[:], varHash.Sum(nil))
	capV3 := &V3Index{
		Version:    FormatVersion3,
		AppName:    "cap-test",
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Machine:    V3MachineNone,
		Blocks:     blocks,
		Variants: []V3VariantMeta{
			{Level: "v1", UncompressedSize: vOff, OrigSHA256: varSum, Extents: extents},
			{Level: "v2", UncompressedSize: vOff, OrigSHA256: varSum, Extents: extents},
		},
	}
	capCache, err := NewV3VariantCache(bytes.NewReader(oneBlock), capV3, nil, 0)
	require.NoError(t, err)
	defer capCache.Close()
	require.NoError(t, capCache.ReconstructVariant("v1", io.Discard))
	assert.Equal(t, v3VariantCacheMaxBytes, capCache.usedBytes)
	assert.Len(t, capCache.entries, 16)
	require.NoError(t, capCache.ReconstructVariant("v2", io.Discard))
	assert.Zero(t, capCache.usedBytes)
	assert.Empty(t, capCache.entries)

	// 7. Gap 1: Intra-variant duplicate filtered block references + skipped aliased variant eviction.
	dupOrig := bytes.Repeat([]byte("dup-insn-\xE8\x10\x00\x00\x00"), 8)
	dupFiltered := FilterX86_64(dupOrig, 0)
	dupSecondUnfilt := bytes.Clone(dupFiltered)
	require.NoError(t, ApplyExtentFilterInPlace(dupSecondUnfilt, V3MachineX86_64, 0x2000, false))
	dupV1Payload := append(append([]byte(nil), dupOrig...), dupSecondUnfilt...)
	dupV3 := &V3Index{
		Version:    FormatVersion3,
		AppName:    "dup-intra",
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Machine:    V3MachineX86_64,
		Blocks: []V3BlockMeta{
			{
				Offset:         0,
				CompressedSize: uint32(len(dupFiltered)),
				RawSize:        uint32(len(dupFiltered)),
				Codec:          V3CodecNone,
				SHA256:         sha256.Sum256(dupFiltered),
			},
		},
		Variants: []V3VariantMeta{
			{
				Level:            "v1",
				Filtered:         true,
				UncompressedSize: uint64(len(dupV1Payload)),
				OrigSHA256:       sha256.Sum256(dupV1Payload),
				Extents: []V3Extent{
					{BlockIdx: 0, VariantOffset: 0, Length: uint32(len(dupFiltered)), Filtered: true, FilterBasePos: 0},
					{
						BlockIdx: 0, VariantOffset: uint64(len(dupFiltered)), Length: uint32(len(dupFiltered)),
						Filtered: true, FilterBasePos: 0x2000,
					},
				},
			},
			{
				Level:            "v2",
				Filtered:         true,
				UncompressedSize: uint64(len(dupV1Payload)),
				OrigSHA256:       sha256.Sum256(dupV1Payload),
				Extents: []V3Extent{
					{BlockIdx: 0, VariantOffset: 0, Length: uint32(len(dupFiltered)), Filtered: true, FilterBasePos: 0},
					{
						BlockIdx: 0, VariantOffset: uint64(len(dupFiltered)), Length: uint32(len(dupFiltered)),
						Filtered: true, FilterBasePos: 0x2000,
					},
				},
			},
		},
	}
	dupSpy := &countingV3ReaderAt{base: bytes.NewReader(dupFiltered)}
	dupCache, err := NewV3VariantCache(dupSpy, dupV3, nil, 0)
	require.NoError(t, err)
	defer dupCache.Close()
	require.Equal(t, []int{4}, dupCache.remRefs)
	var dupOut bytes.Buffer
	require.NoError(t, dupCache.ReconstructVariant("v1", &dupOut))
	assert.Equal(t, dupV1Payload, dupOut.Bytes())
	assert.Len(t, dupSpy.readCalls, 1, "intra-variant duplicate block must be read once")
	assert.Equal(t, []int{2}, dupCache.remRefs)
	assert.Contains(t, dupCache.entries, uint32(0))
	require.NoError(t, dupCache.SkipVariant("v2"))
	assert.Equal(t, []int{0}, dupCache.remRefs)
	assert.Empty(t, dupCache.entries)
	assert.Zero(t, dupCache.usedBytes)

	// 8. Gap 2: InspectZstdFrameWindow error in V3VariantCache.preflightVariant (>8 skippable frames).
	var skip9Buf bytes.Buffer
	var skipHdr [8]byte
	binary.LittleEndian.PutUint32(skipHdr[0:4], 0x184D2A50)
	for range 9 {
		skip9Buf.Write(skipHdr[:])
	}
	preflightErrV3 := &V3Index{
		Version:    FormatVersion3,
		AppName:    "preflight-err",
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Machine:    V3MachineNone,
		Blocks: []V3BlockMeta{
			{Offset: 0, CompressedSize: uint32(skip9Buf.Len()), RawSize: 16, Codec: V3CodecZstd},
		},
		Variants: []V3VariantMeta{
			{Level: "v1", UncompressedSize: 16, Extents: []V3Extent{{BlockIdx: 0, Length: 16}}},
		},
	}
	pfCache, err := NewV3VariantCache(bytes.NewReader(skip9Buf.Bytes()), preflightErrV3, nil, 0)
	require.NoError(t, err)
	defer pfCache.Close()
	require.ErrorIs(t, pfCache.ReconstructVariant("v1", io.Discard), codec.ErrDecompressionFailed)
	assert.Zero(t, pfCache.remRefs[0])
}

func TestV3FsVerityMarshalUnmarshalAndToIndex(t *testing.T) {
	t.Parallel()

	_, v3, v1Payload, _ := buildTestV3Index(t)
	verityV3 := *v3
	verityV3.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	verityV3.Variants[0].HasFsVerity = true
	verityV3.Variants[0].FsVeritySHA256 = ComputeFsVeritySHA256(v1Payload)

	wire, err := MarshalV3Index(&verityV3)
	require.NoError(t, err)

	parsed, err := UnmarshalV3Index(wire)
	require.NoError(t, err)
	assert.Equal(t, &verityV3, parsed)
	require.NoError(t, parsed.ValidateBounds(1<<20))

	idxView := parsed.ToIndex()
	assert.NotEmpty(t, idxView.Variants[0].FsVeritySHA256)
	assert.Empty(t, idxView.Variants[1].FsVeritySHA256)
	assert.True(t, ValidateChecksum(idxView.Variants[0].FsVeritySHA256))

	// Truncating inside the 32-byte FsVeritySHA256 field must fail cleanly.
	for cut := range len(wire) {
		_, uErr := UnmarshalV3Index(wire[:cut])
		require.Error(t, uErr, "expected truncation error at cut=%d/%d", cut, len(wire))
	}

	// Non-zero FsVeritySHA256 with HasFsVerity=false must fail MarshalV3Index.
	badDigestFlag := *v3
	badDigestFlag.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	badDigestFlag.Variants[0].HasFsVerity = false
	badDigestFlag.Variants[0].FsVeritySHA256[0] = 0xAA
	_, err = MarshalV3Index(&badDigestFlag)
	require.ErrorIs(t, err, ErrInvalidV3Index)

	// Format v2 rejects FsVeritySHA256 on VariantEntry.
	v2Bad := &Index{
		Version:    FormatVersion2,
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Variants: []VariantEntry{{
			Level: "v1", Offset: 0, CompressedSize: 10, UncompressedSize: 10,
			SHA256: testSHA256Sample, FsVeritySHA256: testSHA256Sample, Compression: codec.AlgorithmNone,
		}},
	}
	_, err = MarshalBinaryIndex(v2Bad)
	require.ErrorIs(t, err, ErrUnsupportedVersion)

	v2InvalidHex := *v2Bad
	v2InvalidHex.Variants = []VariantEntry{{
		Level: "v1", Offset: 0, CompressedSize: 10, UncompressedSize: 10,
		SHA256: testSHA256Sample, FsVeritySHA256: "bad-hex", Compression: codec.AlgorithmNone,
	}}
	require.ErrorIs(t, v2InvalidHex.ValidateBounds(100), ErrInvalidChecksum)
}

func TestV3FsVerityReconstructionVerification(t *testing.T) {
	t.Parallel()

	binBuf, v3, v1Payload, v3Payload := buildTestV3Index(t)
	verityV3 := *v3
	verityV3.Variants = append([]V3VariantMeta(nil), v3.Variants...)
	verityV3.Variants[0].HasFsVerity = true
	verityV3.Variants[0].FsVeritySHA256 = ComputeFsVeritySHA256(v1Payload)
	verityV3.Variants[1].HasFsVerity = true
	verityV3.Variants[1].FsVeritySHA256 = ComputeFsVeritySHA256(v3Payload)

	r := bytes.NewReader(binBuf.Bytes())

	// Valid fs-verity digests succeed in both ReconstructV3Variant and V3VariantCache.ReconstructVariant.
	for _, tc := range []struct {
		level string
		want  []byte
	}{
		{level: "v1", want: v1Payload},
		{level: "v3", want: v3Payload},
	} {
		t.Run("valid_"+tc.level, func(t *testing.T) {
			t.Parallel()
			var got bytes.Buffer
			require.NoError(t, ReconstructV3Variant(r, &verityV3, tc.level, &got, nil, 0))
			assert.Equal(t, tc.want, got.Bytes())
		})
	}

	cache, err := NewV3VariantCache(r, &verityV3, nil, 0)
	require.NoError(t, err)
	defer cache.Close()
	for _, tc := range []struct {
		level string
		want  []byte
	}{
		{level: "v1", want: v1Payload},
		{level: "v3", want: v3Payload},
	} {
		var got bytes.Buffer
		require.NoError(t, cache.ReconstructVariant(tc.level, &got))
		assert.Equal(t, tc.want, got.Bytes())
	}

	// Corrupted FsVeritySHA256 with intact OrigSHA256 and block hashes must fail closed with ErrPayloadCorrupted.
	corruptVerityV3 := *v3
	corruptVerityV3.Variants = append([]V3VariantMeta(nil), verityV3.Variants...)
	corruptVerityV3.Variants[0].FsVeritySHA256[0] ^= 0xff
	corruptVerityV3.Variants[1].FsVeritySHA256[HashLen-1] ^= 0xff

	for _, lvl := range []string{"v1", "v3"} {
		t.Run("corrupt_"+lvl, func(t *testing.T) {
			t.Parallel()
			err := ReconstructV3Variant(r, &corruptVerityV3, lvl, io.Discard, nil, 0)
			require.ErrorIs(t, err, ErrPayloadCorrupted)
			assert.Contains(t, err.Error(), "fs-verity")

			badCache, cErr := NewV3VariantCache(r, &corruptVerityV3, nil, 0)
			require.NoError(t, cErr)
			defer badCache.Close()
			cRecErr := badCache.ReconstructVariant(lvl, io.Discard)
			require.ErrorIs(t, cRecErr, ErrPayloadCorrupted)
			assert.Contains(t, cRecErr.Error(), "fs-verity")
		})
	}
}
