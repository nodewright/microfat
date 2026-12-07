package pack

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"math"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/nodewright/microfat/internal/codec"
	"github.com/nodewright/microfat/internal/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildSyntheticELF64WithExecAndBadShstrtab(execOff, execSize uint64) []byte {
	const (
		ehdrSize = 64
		shdrSize = 64
		shCount  = 3 // null, .text (SHF_EXECINSTR), malformed .shstrtab
	)
	shoff := execOff + execSize
	total := int(shoff + shCount*shdrSize)
	out := make([]byte, total)

	copy(out[0:4], elf.ELFMAG)
	out[4] = byte(elf.ELFCLASS64)
	out[5] = byte(elf.ELFDATA2LSB)
	out[6] = byte(elf.EV_CURRENT)
	le := binary.LittleEndian
	le.PutUint16(out[16:18], uint16(elf.ET_EXEC))
	le.PutUint16(out[18:20], uint16(elf.EM_X86_64))
	le.PutUint32(out[20:24], uint32(elf.EV_CURRENT))
	le.PutUint64(out[40:48], shoff)
	le.PutUint16(out[52:54], ehdrSize)
	le.PutUint16(out[58:60], shdrSize)
	le.PutUint16(out[60:62], shCount)
	le.PutUint16(out[62:64], 2) // e_shstrndx -> malicious .shstrtab

	// Section 1: executable SHT_PROGBITS.
	s1 := out[shoff+shdrSize : shoff+2*shdrSize]
	le.PutUint32(s1[4:8], uint32(elf.SHT_PROGBITS))
	le.PutUint64(s1[8:16], uint64(elf.SHF_ALLOC|elf.SHF_EXECINSTR))
	le.PutUint64(s1[24:32], execOff)
	le.PutUint64(s1[32:40], execSize)

	// Section 2: malformed compressed .shstrtab with 1 TiB sh_size that makes stdlib elf.NewFile fail/OOM.
	s2 := out[shoff+2*shdrSize : shoff+3*shdrSize]
	le.PutUint32(s2[4:8], uint32(elf.SHT_STRTAB))
	le.PutUint64(s2[8:16], uint64(elf.SHF_COMPRESSED))
	le.PutUint64(s2[24:32], shoff+3*shdrSize)
	le.PutUint64(s2[32:40], 1<<40)

	return out
}

func TestBoundedELFSectionParsingIgnoresMalformedShstrtab(t *testing.T) {
	t.Parallel()

	const (
		execOff  = 4096
		execSize = 8192
	)
	raw := buildSyntheticELF64WithExecAndBadShstrtab(execOff, execSize)

	// Sanity check: stdlib debug/elf.NewFile fails on this malformed .shstrtab.
	_, stdErr := elf.NewFile(bytes.NewReader(raw))
	require.Error(t, stdErr, "stdlib elf.NewFile should fail on malformed .shstrtab")

	ranges, machine, err := v3ExecutableRangesELF(raw)
	require.NoError(t, err)
	assert.Equal(t, format.V3MachineX86_64, machine)
	require.Equal(t, []format.V3ExecRange{{Start: execOff, End: execOff + execSize}}, ranges)

	spans := v3SectionAlignedSpans(raw)
	require.NotEmpty(t, spans)
	var foundExec bool
	for _, sp := range spans {
		if sp.Start == execOff && sp.End == execOff+execSize {
			foundExec = true
		}
	}
	assert.True(t, foundExec, "section-aligned spans should include executable section span")
}

func TestInspectBuildInfoBoundsStubReaderToStubEnd(t *testing.T) {
	t.Parallel()

	exePath, err := os.Executable()
	require.NoError(t, err)
	exeBytes, err := os.ReadFile(exePath)
	require.NoError(t, err)

	// Craft a 64-byte ELF64 stub prefix whose e_phoff points PAST stubEnd (into the variant payload),
	// where a synthetic Rust PT_NOTE program header + note record lives.
	// Without bounding stub reads to [0, stubEnd), ReadStubProvenanceFromReader would read past
	// stubEnd and misclassify the stub as StubEngineRustMinimal.
	stub := make([]byte, 64)
	copy(stub[0:4], elf.ELFMAG)
	stub[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	stub[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	stub[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(stub[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(stub[18:20], uint16(elf.EM_X86_64))
	binary.LittleEndian.PutUint64(stub[32:40], 64) // e_phoff == stubEnd (outside [0, stubEnd))
	binary.LittleEndian.PutUint16(stub[54:56], 56) // e_phentsize
	binary.LittleEndian.PutUint16(stub[56:58], 1)  // e_phnum

	// Build a fake payload prefix (PT_NOTE Phdr + MICROFAT note) followed by real Go binary bytes?
	// Keep the variant as a pure valid Go binary for v1, and place the deceptive PT_NOTE right at
	// stubEnd as a separate v3 variant so both v1 (Go buildinfo) and the out-of-stub PT_NOTE exist.
	var notePayload bytes.Buffer
	notePayload.Write(make([]byte, 56)) // placeholder phdr
	noteOff := uint64(64 + 56)
	noteDesc := []byte("stub_impl=rust\nprofile=minimal\nrustc_version=1.100.1\ntarget_triple=x86_64-unknown-linux-musl\n")
	var noteRec bytes.Buffer
	_ = binary.Write(&noteRec, binary.LittleEndian, uint32(len(format.MicrofatNoteOwner)+1))
	_ = binary.Write(&noteRec, binary.LittleEndian, uint32(len(noteDesc)))
	_ = binary.Write(&noteRec, binary.LittleEndian, format.MicrofatStubNoteType)
	noteRec.WriteString(format.MicrofatNoteOwner)
	noteRec.WriteByte(0)
	for noteRec.Len()%4 != 0 {
		noteRec.WriteByte(0)
	}
	noteRec.Write(noteDesc)
	for noteRec.Len()%4 != 0 {
		noteRec.WriteByte(0)
	}
	notePayload.Write(noteRec.Bytes())
	noteBytes := notePayload.Bytes()
	binary.LittleEndian.PutUint32(noteBytes[0:4], uint32(elf.PT_NOTE))
	binary.LittleEndian.PutUint64(noteBytes[8:16], noteOff)
	binary.LittleEndian.PutUint64(noteBytes[32:40], uint64(noteRec.Len()))

	var buf bytes.Buffer
	buf.Write(stub)
	decoyOff := int64(buf.Len())
	buf.Write(noteBytes)
	decoySum := sha256.Sum256(noteBytes)

	varOff := int64(buf.Len())
	buf.Write(exeBytes)
	sum := sha256.Sum256(exeBytes)

	idx := &format.Index{
		Version:    format.FormatVersion2,
		AppName:    "bounded-stub-bi",
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Variants: []format.VariantEntry{
			{
				Level:            "v1",
				Offset:           decoyOff,
				CompressedSize:   int64(len(noteBytes)),
				UncompressedSize: int64(len(noteBytes)),
				SHA256:           hex.EncodeToString(decoySum[:]),
				Compression:      codec.AlgorithmNone,
			},
			{
				Level:            "v2",
				Offset:           varOff,
				CompressedSize:   int64(len(exeBytes)),
				UncompressedSize: int64(len(exeBytes)),
				SHA256:           hex.EncodeToString(sum[:]),
				Compression:      codec.AlgorithmNone,
			},
		},
	}
	_, err = format.WriteIndexAndTrailer(&buf, idx, int64(buf.Len()))
	require.NoError(t, err)

	data := buf.Bytes()
	// Confirm that on an UNBOUNDED reader, the crafted header would have read past stubEnd and found the note.
	unboundedProv, err := format.ReadStubProvenanceFromReader(bytes.NewReader(data))
	require.NoError(t, err)
	require.NotNil(t, unboundedProv, "sanity check: unbounded reader must see decoy PT_NOTE past stubEnd")

	_, bi, err := InspectBuildInfo(bytes.NewReader(data), int64(len(data)))
	require.NoError(t, err)
	assert.Empty(t, bi.Stub.Toolchain, "stub buildinfo must not read variant payload beyond stubEnd")
	assert.Equal(t, format.StubEngineUnknown, bi.Stub.Engine, "stub provenance must not read past stubEnd")
	require.Len(t, bi.Variants, 2)
	assert.True(t, bi.Variants[1].HasBuildInfo)
	assert.NotEmpty(t, bi.Variants[1].GoVersion)
}

type blockReadCounter struct {
	base         *bytes.Reader
	reads        atomic.Int64
	watchStart   int64
	watchEnd     int64
	watchedReads atomic.Int64
}

func (c *blockReadCounter) ReadAt(p []byte, off int64) (int, error) {
	c.reads.Add(1)
	if c.watchEnd > c.watchStart && off >= c.watchStart && off < c.watchEnd {
		c.watchedReads.Add(1)
	}
	return c.base.ReadAt(p, off)
}

func TestVerifyBinaryV3RejectsCorruptedUnreferencedBlockAndDeduplicates(t *testing.T) {
	t.Parallel()

	work := t.TempDir()
	stubPath := filepath.Join(work, "rust-stub")
	require.NoError(t, os.WriteFile(stubPath, buildSyntheticRustStubELF(t, "minimal"), 0o755))

	// Construct two variants sharing an identical 1.5 MiB structured prefix so FastCDC creates
	// multiple shared blocks between v1 and v3 and exercises deduplicated verification.
	shared := makeStructuredTestPayload("shared-v3-block", 1536*1024)
	v1Bytes := append(append([]byte(nil), shared...), makeStructuredTestPayload("v1-tail", 32*1024)...)
	v3Bytes := append(append([]byte(nil), shared...), makeStructuredTestPayload("v3-tail", 32*1024)...)

	v1Path := filepath.Join(work, "v1.bin")
	v3Path := filepath.Join(work, "v3.bin")
	require.NoError(t, os.WriteFile(v1Path, v1Bytes, 0o755))
	require.NoError(t, os.WriteFile(v3Path, v3Bytes, 0o755))

	fatPath := filepath.Join(work, "shared.fat")
	opts := DefaultOptions()
	opts.StubPath = stubPath
	opts.OutputPath = fatPath
	opts.AppName = "v3-verify-test"
	opts.TargetOS = testOSLinux
	opts.TargetArch = testArchAMD64
	opts.FormatVersion = format.FormatVersion3
	opts.Compression = codec.AlgorithmZstd
	opts.EnableDict = true
	opts.DictSize = 16384
	opts.SkipELFValidation = true
	opts.Variants = map[string]string{"v1": v1Path, "v3": v3Path}

	_, err := Pack(opts)
	require.NoError(t, err)

	origBytes, err := os.ReadFile(fatPath)
	require.NoError(t, err)

	counter := &blockReadCounter{base: bytes.NewReader(origBytes)}
	idx, results, err := VerifyBinary(counter, int64(len(origBytes)))
	require.NoError(t, err)
	require.NotNil(t, idx.V3)
	require.Len(t, results, 2)
	for _, r := range results {
		assert.True(t, r.Valid, "variant %s failed: %v", r.Level, r.Error)
	}
	assert.Positive(t, counter.reads.Load())

	// Identify a block shared by both v1 and v3 and prove VerifyBinary reads it only once
	// (same read count as decoding that single block once via V3BlockDecoder).
	refCounts := make(map[uint32]int)
	for _, vm := range idx.V3.Variants {
		for _, ext := range vm.Extents {
			refCounts[ext.BlockIdx]++
		}
	}
	var sharedBlkIdx uint32
	foundShared := false
	for bi, cnt := range refCounts {
		if cnt >= 2 {
			sharedBlkIdx = bi
			foundShared = true
			break
		}
	}
	require.True(t, foundShared, "expected at least one shared block between v1 and v3")
	sharedBlk := idx.V3.Blocks[sharedBlkIdx]

	// Measure single-block decode reads vs full two-variant VerifyBinary reads on sharedBlk's range.
	singleCounter := &blockReadCounter{
		base:       bytes.NewReader(origBytes),
		watchStart: int64(sharedBlk.Offset),
		watchEnd:   int64(sharedBlk.Offset) + int64(sharedBlk.CompressedSize),
	}
	dictBytes, err := format.ReadVerifiedV3Dictionary(bytes.NewReader(origBytes), idx.V3)
	require.NoError(t, err)
	singleDec := format.NewV3BlockDecoder(dictBytes, codec.DefaultDecoderMaxWindow)
	defer singleDec.Close()
	var singleBuf bytes.Buffer
	require.NoError(t, singleDec.DecodeBlock(singleCounter, sharedBlk, &singleBuf))

	verifyCounter := &blockReadCounter{
		base:       bytes.NewReader(origBytes),
		watchStart: int64(sharedBlk.Offset),
		watchEnd:   int64(sharedBlk.Offset) + int64(sharedBlk.CompressedSize),
	}
	_, verifyRes, err := VerifyBinary(verifyCounter, int64(len(origBytes)))
	require.NoError(t, err)
	require.Len(t, verifyRes, 2)
	assert.Equal(t, singleCounter.watchedReads.Load(), verifyCounter.watchedReads.Load(),
		"shared Format v3 block must be read and verified once across both variants")

	// Build a copy with an extra unreferenced block in v3.Blocks whose payload is corrupted.
	v3Copy := *idx.V3
	v3Copy.Blocks = append([]format.V3BlockMeta(nil), idx.V3.Blocks...)
	orphanRaw := []byte("orphaned-unreferenced-block-data")
	orphanSum := sha256.Sum256(orphanRaw)
	corruptPayload := bytes.Repeat([]byte{0xFF}, len(orphanRaw))

	var trailerBuf [format.TrailerSize]byte
	copy(trailerBuf[:], origBytes[len(origBytes)-format.TrailerSize:])
	indexOff := binary.LittleEndian.Uint64(trailerBuf[0:8])
	prefix := append([]byte(nil), origBytes[:indexOff]...)
	orphanOff := uint64(len(prefix))
	prefix = append(prefix, corruptPayload...)
	v3Copy.Blocks = append(v3Copy.Blocks, format.V3BlockMeta{
		Offset:         orphanOff,
		CompressedSize: uint32(len(corruptPayload)),
		RawSize:        uint32(len(orphanRaw)),
		Codec:          format.V3CodecNone,
		SHA256:         orphanSum,
	})
	var badOrphanBuf bytes.Buffer
	badOrphanBuf.Write(prefix)
	_, err = format.WriteV3IndexAndTrailer(&badOrphanBuf, &v3Copy, int64(len(prefix)))
	require.NoError(t, err)

	badData := badOrphanBuf.Bytes()
	_, _, err = VerifyBinary(bytes.NewReader(badData), int64(len(badData)))
	require.Error(t, err)
	assert.ErrorContains(t, err, "unreferenced format v3 block")
	assert.ErrorIs(t, err, format.ErrPayloadCorrupted)

	// Confirm a valid unreferenced block passes VerifyBinary.
	validPrefix := append([]byte(nil), origBytes[:indexOff]...)
	validPrefix = append(validPrefix, orphanRaw...)
	var goodOrphanBuf bytes.Buffer
	goodOrphanBuf.Write(validPrefix)
	_, err = format.WriteV3IndexAndTrailer(&goodOrphanBuf, &v3Copy, int64(len(validPrefix)))
	require.NoError(t, err)
	goodData := goodOrphanBuf.Bytes()
	_, goodRes, err := VerifyBinary(bytes.NewReader(goodData), int64(len(goodData)))
	require.NoError(t, err)
	require.Len(t, goodRes, 2)
	assert.True(t, goodRes[0].Valid && goodRes[1].Valid)
}

func TestTrimV2PrunesUnusedDictAndRefusesCorruptedPayload(t *testing.T) {
	t.Parallel()

	work := t.TempDir()
	stubPath := filepath.Join(work, "rust-stub")
	require.NoError(t, os.WriteFile(stubPath, buildSyntheticRustStubELF(t, "full"), 0o755))

	v1Raw := bytes.Repeat([]byte("MIXED-V2-ZSTD-VARIANT-DATA-0123456789"), 256)
	v3Raw := bytes.Repeat([]byte("MIXED-V2-LZ4-VARIANT-DATA-ABCDEF01234"), 256)
	v1Path := filepath.Join(work, "v1.bin")
	v3Path := filepath.Join(work, "v3.bin")
	require.NoError(t, os.WriteFile(v1Path, v1Raw, 0o755))
	require.NoError(t, os.WriteFile(v3Path, v3Raw, 0o755))

	fatPath := filepath.Join(work, "mixed-v2.fat")
	opts := DefaultOptions()
	opts.StubPath = stubPath
	opts.OutputPath = fatPath
	opts.AppName = "mixed-v2-trim"
	opts.TargetOS = testOSLinux
	opts.TargetArch = testArchAMD64
	opts.FormatVersion = format.FormatVersion2
	opts.Compression = codec.AlgorithmZstd
	opts.EnableDict = true
	opts.DictSize = 16384
	opts.SkipELFValidation = true
	opts.VariantCompression = map[string]VariantCompressionOptions{
		"v3": {Compression: codec.AlgorithmLZ4},
	}
	opts.Variants = map[string]string{"v1": v1Path, "v3": v3Path}

	origIdx, err := Pack(opts)
	require.NoError(t, err)
	require.Greater(t, origIdx.DictionarySize, int64(0), "source bundle should embed shared zstd dictionary")

	fatBytes, err := os.ReadFile(fatPath)
	require.NoError(t, err)

	// 1. Trimming to LZ4 variant v3 must prune the unused Zstd dictionary.
	var trimmedLZ4Buf bytes.Buffer
	trimmedIdx, err := TrimBinary(bytes.NewReader(fatBytes), int64(len(fatBytes)), "v3", &trimmedLZ4Buf)
	require.NoError(t, err)
	assert.Equal(t, int64(0), trimmedIdx.DictionarySize)
	assert.Equal(t, int64(0), trimmedIdx.DictionaryOffset)
	assert.Empty(t, trimmedIdx.DictionarySHA256)

	trimmedLZ4Bytes := trimmedLZ4Buf.Bytes()
	_, verLZ4, err := VerifyBinary(bytes.NewReader(trimmedLZ4Bytes), int64(len(trimmedLZ4Bytes)))
	require.NoError(t, err)
	require.Len(t, verLZ4, 1)
	assert.True(t, verLZ4[0].Valid)

	// 2. Trimming to Zstd variant v1 must retain the Zstd dictionary.
	var trimmedZstdBuf bytes.Buffer
	trimmedZstdIdx, err := TrimBinary(bytes.NewReader(fatBytes), int64(len(fatBytes)), "v1", &trimmedZstdBuf)
	require.NoError(t, err)
	assert.Equal(t, origIdx.DictionarySize, trimmedZstdIdx.DictionarySize)

	// 3. Corrupting v3 payload must cause TrimBinary(v3) to fail BEFORE writing any output bytes.
	corruptBytes := append([]byte(nil), fatBytes...)
	v3Entry, ok := origIdx.FindVariant("v3")
	require.True(t, ok)
	corruptBytes[v3Entry.Offset+v3Entry.CompressedSize/2] ^= 0xFF

	var corruptOut bytes.Buffer
	_, err = TrimBinary(bytes.NewReader(corruptBytes), int64(len(corruptBytes)), "v3", &corruptOut)
	require.Error(t, err, "trim must refuse corrupted selected variant")
	assert.Equal(t, 0, corruptOut.Len(), "failed Format v2 trim must fail before writing output")

	// Intact v1 fallback must still extract cleanly from the un-clobbered bundle.
	_, _, gotV1, err := ExtractVariantBytes(bytes.NewReader(corruptBytes), int64(len(corruptBytes)), "v1")
	require.NoError(t, err)
	assert.Equal(t, v1Raw, gotV1)
}

func TestTrimV3RefusesCorruptedPayloadBeforeOverwrite(t *testing.T) {
	t.Parallel()

	work := t.TempDir()
	stubPath := filepath.Join(work, "rust-stub")
	require.NoError(t, os.WriteFile(stubPath, buildSyntheticRustStubELF(t, "full"), 0o755))

	v1Raw := bytes.Repeat([]byte("V3-TRIM-KEEP-A-0123456789abcdef"), 256)
	v3Raw := bytes.Repeat([]byte("V3-TRIM-CORRUPT-B-fedcba9876543210"), 256)
	v1Path := filepath.Join(work, "v1.bin")
	v3Path := filepath.Join(work, "v3.bin")
	require.NoError(t, os.WriteFile(v1Path, v1Raw, 0o755))
	require.NoError(t, os.WriteFile(v3Path, v3Raw, 0o755))

	fatPath := filepath.Join(work, "corrupt-v3.fat")
	opts := DefaultOptions()
	opts.StubPath = stubPath
	opts.OutputPath = fatPath
	opts.AppName = "v3-trim-corrupt"
	opts.TargetOS = testOSLinux
	opts.TargetArch = testArchAMD64
	opts.FormatVersion = format.FormatVersion3
	opts.Compression = codec.AlgorithmZstd
	opts.SkipELFValidation = true
	opts.Variants = map[string]string{"v1": v1Path, "v3": v3Path}

	idx, err := Pack(opts)
	require.NoError(t, err)
	require.NotNil(t, idx.V3)

	rawBundle, err := os.ReadFile(fatPath)
	require.NoError(t, err)

	// Locate a block exclusively used by v3 and corrupt one byte inside it.
	v1Blocks := make(map[uint32]bool)
	v1Meta, ok := idx.V3.FindVariant("v1")
	require.True(t, ok)
	for _, ext := range v1Meta.Extents {
		v1Blocks[ext.BlockIdx] = true
	}
	v3Meta, ok := idx.V3.FindVariant("v3")
	require.True(t, ok)
	var targetBlk *format.V3BlockMeta
	for _, ext := range v3Meta.Extents {
		if !v1Blocks[ext.BlockIdx] {
			b := idx.V3.Blocks[ext.BlockIdx]
			targetBlk = &b
			break
		}
	}
	require.NotNil(t, targetBlk)
	rawBundle[targetBlk.Offset+uint64(targetBlk.CompressedSize)/2] ^= 0xFF

	var outBuf bytes.Buffer
	_, err = TrimBinary(bytes.NewReader(rawBundle), int64(len(rawBundle)), "v3", &outBuf)
	require.Error(t, err)
	assert.Equal(t, 0, outBuf.Len(), "failed Format v3 trim must fail before writing output")

	// v1 must remain intact.
	var extracted bytes.Buffer
	_, _, err = ExtractVariant(bytes.NewReader(rawBundle), int64(len(rawBundle)), "v1", &extracted)
	require.NoError(t, err)
	assert.Equal(t, v1Raw, extracted.Bytes())
}

func TestParseELF64SectionsBoundedAndOverflowSpans(t *testing.T) {
	t.Parallel()

	// ELF32 rejected.
	elf32 := make([]byte, v3ELF64EhdrSize)
	copy(elf32[0:4], elf.ELFMAG)
	elf32[elf.EI_CLASS] = byte(elf.ELFCLASS32)
	_, _, ok := parseELF64SectionsBounded(elf32)
	assert.False(t, ok)

	// Invalid EI_DATA rejected.
	badData := append([]byte(nil), elf32...)
	badData[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	badData[elf.EI_DATA] = 99
	_, _, ok = parseELF64SectionsBounded(badData)
	assert.False(t, ok)

	// Bad shentsize rejected.
	badEnt := append([]byte(nil), badData...)
	badEnt[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	binary.LittleEndian.PutUint64(badEnt[v3ELF64ShoffOff:v3ELF64ShoffOff+8], v3ELF64EhdrSize)
	binary.LittleEndian.PutUint16(badEnt[v3ELF64ShentsizeOff:v3ELF64ShentsizeOff+2], 32)
	binary.LittleEndian.PutUint16(badEnt[v3ELF64ShnumOff:v3ELF64ShnumOff+2], 1)
	_, _, ok = parseELF64SectionsBounded(badEnt)
	assert.False(t, ok)

	// Out-of-bounds section header table rejected.
	oobShdr := append([]byte(nil), badEnt...)
	binary.LittleEndian.PutUint16(oobShdr[v3ELF64ShentsizeOff:v3ELF64ShentsizeOff+2], v3ELF64ShdrSize)
	_, _, ok = parseELF64SectionsBounded(oobShdr)
	assert.False(t, ok)

	// Big-endian ELF64 with a section whose offset+size overflows uint64 must clamp end to total without wrapping.
	beWrap := make([]byte, v3ELF64EhdrSize+v3ELF64ShdrSize+128)
	copy(beWrap[0:4], elf.ELFMAG)
	beWrap[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	beWrap[elf.EI_DATA] = byte(elf.ELFDATA2MSB)
	be := binary.BigEndian
	be.PutUint16(beWrap[v3ELF64MachineOff:v3ELF64MachineOff+2], uint16(elf.EM_X86_64))
	be.PutUint64(beWrap[v3ELF64ShoffOff:v3ELF64ShoffOff+8], v3ELF64EhdrSize)
	be.PutUint16(beWrap[v3ELF64ShentsizeOff:v3ELF64ShentsizeOff+2], v3ELF64ShdrSize)
	be.PutUint16(beWrap[v3ELF64ShnumOff:v3ELF64ShnumOff+2], 1)
	shdr := beWrap[v3ELF64EhdrSize : v3ELF64EhdrSize+v3ELF64ShdrSize]
	be.PutUint32(shdr[v3ELF64ShTypeOff:v3ELF64ShTypeOff+4], uint32(elf.SHT_PROGBITS))
	be.PutUint64(shdr[v3ELF64ShOffsetOff:v3ELF64ShOffsetOff+8], 32)
	be.PutUint64(shdr[v3ELF64ShSizeOff:v3ELF64ShSizeOff+8], math.MaxUint64)

	mach, secs, ok := parseELF64SectionsBounded(beWrap)
	require.True(t, ok)
	assert.Equal(t, elf.EM_X86_64, mach)
	require.Len(t, secs, 1)

	spans := v3SectionAlignedSpans(beWrap)
	require.Len(t, spans, 2)
	assert.Equal(t, format.V3ExecRange{Start: 0, End: 32}, spans[0])
	assert.Equal(t, format.V3ExecRange{Start: 32, End: uint64(len(beWrap))}, spans[1])
}

func TestTrimV2AndV3DictionaryIntegrityAndPruning(t *testing.T) {
	t.Parallel()

	work := t.TempDir()
	stubPath := filepath.Join(work, "rust-stub")
	require.NoError(t, os.WriteFile(stubPath, buildSyntheticRustStubELF(t, "full"), 0o755))

	v1Raw := makeStructuredTestPayload("dict-trim-zstd", 32*1024)
	v3Raw := makeStructuredTestPayload("dict-trim-lz4", 32*1024)
	v1Path := filepath.Join(work, "v1.bin")
	v3Path := filepath.Join(work, "v3.bin")
	require.NoError(t, os.WriteFile(v1Path, v1Raw, 0o755))
	require.NoError(t, os.WriteFile(v3Path, v3Raw, 0o755))

	// Format v2: corrupt dictionary must fail trim to Zstd variant before writing output.
	v2Path := filepath.Join(work, "dict-v2.fat")
	v2Opts := DefaultOptions()
	v2Opts.StubPath = stubPath
	v2Opts.OutputPath = v2Path
	v2Opts.AppName = "dict-v2"
	v2Opts.TargetOS = testOSLinux
	v2Opts.TargetArch = testArchAMD64
	v2Opts.FormatVersion = format.FormatVersion2
	v2Opts.Compression = codec.AlgorithmZstd
	v2Opts.EnableDict = true
	v2Opts.DictSize = 4096
	v2Opts.SkipELFValidation = true
	v2Opts.Variants = map[string]string{"v1": v1Path, "v3": v3Path}
	v2Idx, err := Pack(v2Opts)
	require.NoError(t, err)
	require.Greater(t, v2Idx.DictionarySize, int64(0))

	v2Bytes, err := os.ReadFile(v2Path)
	require.NoError(t, err)
	v2Bytes[v2Idx.DictionaryOffset] ^= 0xFF
	var outV2 bytes.Buffer
	_, err = TrimBinary(bytes.NewReader(v2Bytes), int64(len(v2Bytes)), "v1", &outV2)
	require.Error(t, err)
	assert.ErrorContains(t, err, "verifying dictionary before trim")
	assert.Zero(t, outV2.Len())

	// Format v3: corrupt dictionary must fail trim to Zstd variant, but succeed when trimming to LZ4 variant (!keepDict).
	v3PathOut := filepath.Join(work, "dict-v3.fat")
	v3Opts := DefaultOptions()
	v3Opts.StubPath = stubPath
	v3Opts.OutputPath = v3PathOut
	v3Opts.AppName = "dict-v3"
	v3Opts.TargetOS = testOSLinux
	v3Opts.TargetArch = testArchAMD64
	v3Opts.FormatVersion = format.FormatVersion3
	v3Opts.Compression = codec.AlgorithmZstd
	v3Opts.VariantCompression = map[string]VariantCompressionOptions{"v3": {Compression: codec.AlgorithmLZ4}}
	v3Opts.EnableDict = true
	v3Opts.DictSize = 4096
	v3Opts.SkipELFValidation = true
	v3Opts.Variants = map[string]string{"v1": v1Path, "v3": v3Path}
	v3Idx, err := Pack(v3Opts)
	require.NoError(t, err)
	require.NotNil(t, v3Idx.V3)
	require.True(t, v3Idx.V3.HasDict)

	v3Bytes, err := os.ReadFile(v3PathOut)
	require.NoError(t, err)
	v3Bytes[v3Idx.V3.DictOffset] ^= 0xFF

	var outV3Zstd bytes.Buffer
	_, err = TrimBinary(bytes.NewReader(v3Bytes), int64(len(v3Bytes)), "v1", &outV3Zstd)
	require.Error(t, err)
	assert.ErrorContains(t, err, "verifying format v3 dictionary before trim")
	assert.Zero(t, outV3Zstd.Len())

	// Trimming to LZ4 variant prunes unused dict without failing on unused dict corruption (Go/Rust parity).
	var outV3LZ4 bytes.Buffer
	trimmedV3, err := TrimBinary(bytes.NewReader(v3Bytes), int64(len(v3Bytes)), "v3", &outV3LZ4)
	require.NoError(t, err)
	require.NotNil(t, trimmedV3.V3)
	assert.False(t, trimmedV3.V3.HasDict)
}

func TestVerifyV3BlockCacheAndVariantErrorPaths(t *testing.T) {
	t.Parallel()

	payload := []byte("0123456789abcdef")
	payloadSum := sha256.Sum256(payload)
	wrongBlockSum := payloadSum
	wrongBlockSum[0] ^= 0xFF

	// 1. Two variants sharing one corrupted block exercise c.errs caching & eviction in decodeOrHit.
	v3SharedCorrupt := &format.V3Index{
		Version:    format.FormatVersion3,
		AppName:    "cache-err",
		TargetOS:   testOSLinux,
		TargetArch: testArchAMD64,
		Machine:    format.V3MachineX86_64,
		Blocks: []format.V3BlockMeta{{
			Offset:         0,
			CompressedSize: uint32(len(payload)),
			RawSize:        uint32(len(payload)),
			Codec:          format.V3CodecNone,
			SHA256:         wrongBlockSum,
		}},
		Variants: []format.V3VariantMeta{
			{
				Level: "v1", UncompressedSize: uint64(len(payload)), OrigSHA256: payloadSum,
				Extents: []format.V3Extent{{BlockIdx: 0, VariantOffset: 0, Length: uint32(len(payload))}},
			},
			{
				Level: "v2", UncompressedSize: uint64(len(payload)), OrigSHA256: payloadSum,
				Extents: []format.V3Extent{{BlockIdx: 0, VariantOffset: 0, Length: uint32(len(payload))}},
			},
		},
	}
	cache := newV3VerifyBlockCache([]int{2})
	blockDec := format.NewV3BlockDecoder(nil, codec.DefaultDecoderMaxWindow)
	defer blockDec.Close()
	var scratch bytes.Buffer
	r := bytes.NewReader(payload)

	v1Entry := format.VariantEntry{Level: "v1"}
	v2Entry := format.VariantEntry{Level: "v2"}
	res1 := verifyV3VariantWithCache(r, v3SharedCorrupt, v1Entry, v3SharedCorrupt.Variants[0], blockDec, cache, &scratch)
	require.False(t, res1.Valid)
	require.ErrorIs(t, res1.Error, format.ErrPayloadCorrupted)
	res2 := verifyV3VariantWithCache(r, v3SharedCorrupt, v2Entry, v3SharedCorrupt.Variants[1], blockDec, cache, &scratch)
	require.False(t, res2.Valid)
	require.ErrorIs(t, res2.Error, format.ErrPayloadCorrupted)
	assert.Empty(t, cache.errs, "cached error must be evicted once refcount reaches 0")

	// 2. Out-of-range BlockIdx, invalid filtered extent on EM_NONE, coverage mismatch, and OrigSHA256 mismatch.
	v3Good := *v3SharedCorrupt
	v3Good.Blocks = []format.V3BlockMeta{{
		Offset: 0, CompressedSize: uint32(len(payload)), RawSize: uint32(len(payload)),
		Codec: format.V3CodecNone, SHA256: payloadSum,
	}}
	v3Good.Machine = format.V3MachineNone

	oobVar := format.V3VariantMeta{
		Level: "v1", UncompressedSize: uint64(len(payload)), OrigSHA256: payloadSum,
		Extents: []format.V3Extent{{BlockIdx: 99, VariantOffset: 0, Length: uint32(len(payload))}},
	}
	resOOB := verifyV3VariantWithCache(
		r, &v3Good, v1Entry, oobVar, blockDec, newV3VerifyBlockCache([]int{1}), &scratch,
	)
	require.ErrorIs(t, resOOB.Error, format.ErrInvalidV3Extent)

	filtVar := format.V3VariantMeta{
		Level: "v1", UncompressedSize: uint64(len(payload)), OrigSHA256: payloadSum,
		Extents: []format.V3Extent{{BlockIdx: 0, VariantOffset: 0, Length: uint32(len(payload)), Filtered: true}},
	}
	resFilt := verifyV3VariantWithCache(
		r, &v3Good, v1Entry, filtVar, blockDec, newV3VerifyBlockCache([]int{1}), &scratch,
	)
	require.ErrorIs(t, resFilt.Error, format.ErrInvalidELFRange)

	covVar := format.V3VariantMeta{
		Level: "v1", UncompressedSize: uint64(len(payload)) + 1, OrigSHA256: payloadSum,
		Extents: []format.V3Extent{{BlockIdx: 0, VariantOffset: 0, Length: uint32(len(payload))}},
	}
	resCov := verifyV3VariantWithCache(
		r, &v3Good, v1Entry, covVar, blockDec, newV3VerifyBlockCache([]int{1}), &scratch,
	)
	require.ErrorIs(t, resCov.Error, format.ErrV3CoverageMismatch)

	badOrigVar := format.V3VariantMeta{
		Level: "v1", UncompressedSize: uint64(len(payload)), OrigSHA256: wrongBlockSum,
		Extents: []format.V3Extent{{BlockIdx: 0, VariantOffset: 0, Length: uint32(len(payload))}},
	}
	resOrig := verifyV3VariantWithCache(
		r, &v3Good, v1Entry, badOrigVar, blockDec, newV3VerifyBlockCache([]int{1}), &scratch,
	)
	require.ErrorIs(t, resOrig.Error, format.ErrPayloadCorrupted)

	// Early return in verifyV3VariantWithCache must release unvisited tail extent refs & evict cached blocks.
	tailPayload := []byte("cached-tail-block-bytes")
	tailSum := sha256.Sum256(tailPayload)
	var twoBuf bytes.Buffer
	twoBuf.Write(payload)
	tailOff := uint64(twoBuf.Len())
	twoBuf.Write(tailPayload)
	v3Two := format.V3Index{
		Machine: uint16(elf.EM_X86_64),
		Blocks: []format.V3BlockMeta{
			{Offset: 0, CompressedSize: uint32(len(payload)), RawSize: uint32(len(payload)), Codec: format.V3CodecNone, SHA256: wrongBlockSum},
			{
				Offset: tailOff, CompressedSize: uint32(len(tailPayload)), RawSize: uint32(len(tailPayload)),
				Codec: format.V3CodecNone, SHA256: tailSum,
			},
		},
	}
	evictCache := newV3VerifyBlockCache([]int{1, 2})
	// Pre-populate block 1 into cache (simulating an earlier variant consuming ref 1 of 2).
	_, popErr := evictCache.decodeOrHit(bytes.NewReader(twoBuf.Bytes()), 1, v3Two.Blocks[1], blockDec, &scratch)
	require.NoError(t, popErr)
	require.Equal(t, 1, evictCache.remRefs[1])
	require.Contains(t, evictCache.entries, uint32(1))
	require.Greater(t, evictCache.usedBytes, int64(0))
	earlyFailVar := format.V3VariantMeta{
		Level:            "v2",
		UncompressedSize: uint64(len(payload) + len(tailPayload)),
		Extents: []format.V3Extent{
			{BlockIdx: 0, VariantOffset: 0, Length: uint32(len(payload))},
			{BlockIdx: 1, VariantOffset: uint64(len(payload)), Length: uint32(len(tailPayload))},
		},
	}
	resEarly := verifyV3VariantWithCache(bytes.NewReader(twoBuf.Bytes()), &v3Two, v1Entry, earlyFailVar, blockDec, evictCache, &scratch)
	require.Error(t, resEarly.Error)
	assert.Zero(t, evictCache.remRefs[1], "unvisited tail extent ref must be decremented on early error")
	assert.NotContains(t, evictCache.entries, uint32(1), "dead tail block must be evicted from verify cache")
	assert.Zero(t, evictCache.usedBytes)

	// Nil V3BlockDecoder must return ErrInvalidV3Index instead of panicking.
	var nilV3Dec *format.V3BlockDecoder
	require.ErrorIs(t, nilV3Dec.DecodeBlock(r, v3Good.Blocks[0], &scratch), format.ErrInvalidV3Index)

	// Per-block inspected Zstd window cap: a multi-frame Zstd block where frame 1 has 1 KiB window
	// and frame 2 requires > 64 KiB window must be rejected by V3BlockDecoder even when d.maxWindow is 128 MiB.
	smallRaw := bytes.Repeat([]byte("a"), 1024)
	largeRaw := bytes.Repeat([]byte("multi-frame-zstd-window-escalation-payload-0123456789abcdef"), 4000)
	var frame1, frame2 bytes.Buffer
	zstdC := codec.NewZstdCodec()
	require.NoError(t, zstdC.Compress(&frame1, smallRaw, "default"))
	require.NoError(t, zstdC.Compress(&frame2, largeRaw, "default"))
	concatFrames := append(append([]byte(nil), frame1.Bytes()...), frame2.Bytes()...)
	combinedRaw := append(append([]byte(nil), smallRaw...), largeRaw...)
	combinedSum := sha256.Sum256(combinedRaw)
	multiFrameBlk := format.V3BlockMeta{
		Offset:         0,
		CompressedSize: uint32(len(concatFrames)),
		RawSize:        uint32(len(combinedRaw)),
		Codec:          format.V3CodecZstd,
		SHA256:         combinedSum,
	}
	wideDec := format.NewV3BlockDecoder(nil, codec.DefaultDecoderMaxWindow)
	defer wideDec.Close()
	require.ErrorIs(t, wideDec.DecodeBlock(bytes.NewReader(concatFrames), multiFrameBlk, &scratch), codec.ErrWindowSizeExceeded)
}

func makeStructuredTestPayload(tag string, size int) []byte {
	out := make([]byte, 0, size+64)
	var state uint64 = 0x9e3779b97f4a7c15
	for i := range len(tag) {
		state = state*31 + uint64(tag[i])
	}
	var line [64]byte
	for len(out) < size {
		state ^= state >> 12
		state ^= state << 25
		state ^= state >> 27
		v := state * 2685821657736338717
		n := copy(line[:], tag)
		line[n] = ':'
		n++
		for j := range 16 {
			const hexChars = "0123456789abcdef"
			line[n+j] = hexChars[(v>>(4*j))&0xf]
		}
		n += 16
		line[n] = '\n'
		out = append(out, line[:n+1]...)
	}
	return out[:size]
}

func TestResolveVariantCompressionClearInheritedLevel(t *testing.T) {
	t.Parallel()

	opts := &Options{
		Profile:          "balanced",
		Compression:      codec.AlgorithmZstd,
		CompressionLevel: compressionBest,
		VariantCompression: map[string]VariantCompressionOptions{
			"v1": {Compression: codec.AlgorithmLZ4, ClearInheritedLevel: true},
			"v3": {Compression: codec.AlgorithmLZ4, ClearInheritedLevel: false},
		},
	}

	c1, lvl1, err := resolveVariantCompression(opts, "v1", 1024*1024)
	require.NoError(t, err)
	assert.Equal(t, codec.AlgorithmLZ4, c1.Name())
	assert.Empty(t, lvl1, "ClearInheritedLevel must prevent resurrecting root level onto switched codec")

	c3, lvl3, err := resolveVariantCompression(opts, "v3", 1024*1024)
	require.NoError(t, err)
	assert.Equal(t, codec.AlgorithmLZ4, c3.Name())
	assert.Equal(t, compressionBest, lvl3, "unset variant level continues inheriting portable root level")

	// ClearInheritedLevel also strips an inline :level embedded in root Compression.
	inlineOpts := &Options{
		Profile:     "size",
		Compression: "zstd:fastest",
		VariantCompression: map[string]VariantCompressionOptions{
			"v1": {ClearInheritedLevel: true},
		},
	}
	cInline, lvlInline, err := resolveVariantCompression(inlineOpts, "v1", 1024*1024)
	require.NoError(t, err)
	assert.Equal(t, codec.AlgorithmZstd, cInline.Name())
	assert.Equal(t, compressionBest, lvlInline, "ClearInheritedLevel must strip inline root :level so profile default applies")

	// Algorithm-omitted inline root spec (":standard") is also stripped cleanly on ClearInheritedLevel.
	colonOnlyOpts := &Options{
		Compression: ":standard",
		VariantCompression: map[string]VariantCompressionOptions{
			"v1": {Profile: "latency", ClearInheritedLevel: true},
		},
	}
	cColon, lvlColon, err := resolveVariantCompression(colonOnlyOpts, "v1", 1024*1024)
	require.NoError(t, err)
	assert.Equal(t, codec.AlgorithmLZ4, cColon.Name())
	assert.Empty(t, lvlColon)
}
