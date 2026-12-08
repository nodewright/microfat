package format

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func appendELFNoteRecord(buf *bytes.Buffer, owner string, noteType uint32, desc []byte) {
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

func buildSyntheticNoteELF(machine elf.Machine, noteSegments ...[]byte) []byte {
	const (
		ehdrSize = 64
		phdrSize = 56
	)
	numPhdrs := len(noteSegments)
	hdrsSize := ehdrSize + numPhdrs*phdrSize
	for len(noteSegments) == 0 {
		break
	}

	var data bytes.Buffer
	offsets := make([]uint64, len(noteSegments))
	for i, seg := range noteSegments {
		offsets[i] = uint64(hdrsSize + data.Len())
		data.Write(seg)
	}

	out := make([]byte, hdrsSize+data.Len())
	out[0], out[1], out[2], out[3] = elf.ELFMAG[0], elf.ELFMAG[1], elf.ELFMAG[2], elf.ELFMAG[3]
	out[4] = byte(elf.ELFCLASS64)
	out[5] = byte(elf.ELFDATA2LSB)
	out[6] = byte(elf.EV_CURRENT)
	le := binary.LittleEndian
	le.PutUint16(out[16:18], uint16(elf.ET_EXEC))
	le.PutUint16(out[18:20], uint16(machine))
	le.PutUint32(out[20:24], uint32(elf.EV_CURRENT))
	if numPhdrs > 0 {
		le.PutUint64(out[32:40], ehdrSize)
	}
	le.PutUint16(out[52:54], ehdrSize)
	le.PutUint16(out[54:56], phdrSize)
	le.PutUint16(out[56:58], uint16(numPhdrs))

	for i, seg := range noteSegments {
		ph := out[ehdrSize+i*phdrSize : ehdrSize+(i+1)*phdrSize]
		le.PutUint32(ph[0:4], uint32(elf.PT_NOTE))
		le.PutUint32(ph[4:8], uint32(elf.PF_R))
		le.PutUint64(ph[8:16], offsets[i])
		le.PutUint64(ph[32:40], uint64(len(seg)))
		le.PutUint64(ph[40:48], uint64(len(seg)))
		le.PutUint64(ph[48:56], 4)
	}
	copy(out[hdrsSize:], data.Bytes())
	return out
}

func TestReadStubProvenanceAndEngine(t *testing.T) {
	t.Parallel()

	t.Run("RustMinimalAndDepsNotesAcrossSegments", func(t *testing.T) {
		t.Parallel()
		var stubNote bytes.Buffer
		appendELFNoteRecord(&stubNote, "OTHER", 9, []byte("ignored\n"))
		appendELFNoteRecord(&stubNote, MicrofatNoteOwner, MicrofatStubNoteType, []byte(
			"stub_impl=rust\nprofile=minimal\nrustc_version=1.100.1\ntarget_triple=x86_64-unknown-linux-musl\n"+
				"baseline_tier=v1\ncrate_version=0.5.0\ncommit=abc1234\n\nmalformed_line\n",
		))
		var depsNote bytes.Buffer
		appendELFNoteRecord(&depsNote, MicrofatNoteOwner, MicrofatDepsNoteType, []byte(
			"libc=0.2.183\nzrip-core=0.14.0\nbadline\n",
		))

		elfBytes := buildSyntheticNoteELF(elf.EM_X86_64, stubNote.Bytes(), depsNote.Bytes())
		path := filepath.Join(t.TempDir(), "stub-min")
		require.NoError(t, os.WriteFile(path, elfBytes, 0o755))

		prov, err := ReadStubProvenance(path)
		require.NoError(t, err)
		require.NotNil(t, prov)
		assert.Equal(t, StubEngineRustMinimal, prov.Engine())
		assert.Equal(t, "rust", prov.StubImpl)
		assert.Equal(t, "minimal", prov.Profile)
		assert.Equal(t, "1.100.1", prov.RustcVersion)
		assert.Equal(t, "x86_64-unknown-linux-musl", prov.TargetTriple)
		assert.Equal(t, "v1", prov.BaselineTier)
		assert.Equal(t, "0.5.0", prov.CrateVersion)
		assert.Equal(t, "abc1234", prov.Commit)
		assert.Equal(t, map[string]string{"libc": "0.2.183", "zrip-core": "0.14.0"}, prov.Dependencies)
		assert.Equal(t, StubEngineRustMinimal, DetectStubEngine(path))
		assert.Contains(t, FormatStubProvenanceSettings(prov), "profile=minimal")
	})

	t.Run("RustFullEngine", func(t *testing.T) {
		t.Parallel()
		var stubNote bytes.Buffer
		appendELFNoteRecord(&stubNote, MicrofatNoteOwner, MicrofatStubNoteType, []byte(
			"stub_impl=rust\nprofile=full\nrustc_version=1.100.1\ntarget_triple=aarch64-unknown-linux-musl\n"+
				"baseline_tier=v8.0\ncrate_version=0.5.0\ncommit=def5678\n",
		))
		elfBytes := buildSyntheticNoteELF(elf.EM_AARCH64, stubNote.Bytes())
		assert.Equal(t, StubEngineRustFull, DetectStubEngineFromReader(bytes.NewReader(elfBytes)))
	})

	t.Run("EdgeAndInvalidInputs", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, StubEngineUnknown, DetectStubEngineFromReader(nil))
		assert.Equal(t, StubEngineUnknown, DetectStubEngine(filepath.Join(t.TempDir(), "missing")))
		assert.Equal(t, "", FormatStubProvenanceSettings(nil))
		assert.Equal(t, StubEngineUnknown, (*StubProvenance)(nil).Engine())
		assert.Equal(t, StubEngineUnknown, (&StubProvenance{StubImpl: "rust", Profile: "other"}).Engine())

		prov, err := ReadStubProvenanceFromReader(nil)
		require.NoError(t, err)
		assert.Nil(t, prov)

		prov, err = ReadStubProvenanceFromReader(bytes.NewReader([]byte("not-an-elf")))
		require.NoError(t, err)
		assert.Nil(t, prov)
		assert.Equal(t, StubEngineUnknown, DetectStubEngineFromReader(bytes.NewReader([]byte("not-an-elf"))))

		// ELF with no PT_NOTE or truncated note segment returns (nil, nil) and unknown engine.
		emptyNoteELF := buildSyntheticNoteELF(elf.EM_X86_64, []byte{1, 2, 3, 4})
		prov, err = ReadStubProvenanceFromReader(bytes.NewReader(emptyNoteELF))
		require.NoError(t, err)
		assert.Nil(t, prov)
		assert.Equal(t, StubEngineUnknown, DetectStubEngineFromReader(bytes.NewReader(emptyNoteELF)))

		// Oversized namesz/descsz in PT_NOTE is rejected safely without OOM.
		var badNote [24]byte
		binary.LittleEndian.PutUint32(badNote[0:4], 0xfffffff0)
		binary.LittleEndian.PutUint32(badNote[4:8], 4)
		binary.LittleEndian.PutUint32(badNote[8:12], MicrofatStubNoteType)
		badNoteELF := buildSyntheticNoteELF(elf.EM_X86_64, badNote[:])
		prov, err = ReadStubProvenanceFromReader(bytes.NewReader(badNoteELF))
		require.NoError(t, err)
		assert.Nil(t, prov)

		// Missing file returns error from ReadStubProvenance.
		prov, err = ReadStubProvenance(filepath.Join(t.TempDir(), "missing"))
		require.Error(t, err)
		assert.Nil(t, prov)

		// Valid nameSize + oversized descSize rejects descPadded cleanly (line 182).
		var badDescNote [24]byte
		binary.LittleEndian.PutUint32(badDescNote[0:4], 9)
		binary.LittleEndian.PutUint32(badDescNote[4:8], 0xfffffff0)
		binary.LittleEndian.PutUint32(badDescNote[8:12], MicrofatStubNoteType)
		copy(badDescNote[12:21], "MICROFAT\x00")
		badDescELF := buildSyntheticNoteELF(elf.EM_X86_64, badDescNote[:])
		prov, err = ReadStubProvenanceFromReader(bytes.NewReader(badDescELF))
		require.NoError(t, err)
		assert.Nil(t, prov)

		// Non-PT_NOTE segment (skipped) + PT_NOTE extending past EOF (short read skipped).
		truncatedELF := buildSyntheticNoteELF(elf.EM_X86_64, []byte("short"), []byte("tiny"))
		binary.LittleEndian.PutUint32(truncatedELF[64:68], uint32(elf.PT_LOAD))
		binary.LittleEndian.PutUint64(truncatedELF[120+32:120+40], 99999)
		prov, err = ReadStubProvenanceFromReader(bytes.NewReader(truncatedELF))
		require.NoError(t, err)
		assert.Nil(t, prov)

		// Real Go test binary has buildinfo without legacy Go stub path/tags.
		exe, exeErr := os.Executable()
		require.NoError(t, exeErr)
		assert.Equal(t, StubEngineUnknown, DetectStubEngine(exe))
	})

	t.Run("MalformedShstrtabDoesNotBlockPTNote", func(t *testing.T) {
		t.Parallel()
		var stubNote bytes.Buffer
		appendELFNoteRecord(&stubNote, MicrofatNoteOwner, MicrofatStubNoteType, []byte(
			"stub_impl=rust\nprofile=minimal\nrustc_version=1.100.1\ntarget_triple=x86_64-unknown-linux-musl\n",
		))
		elfBytes := buildSyntheticNoteELF(elf.EM_X86_64, stubNote.Bytes())

		// Append a malicious .shstrtab section header claiming SHF_COMPRESSED + huge sh_size.
		// Stdlib debug/elf.NewFile would fail or OOM here; bounded PT_NOTE scanning ignores sections.
		shoff := uint64(len(elfBytes))
		var shdr [64]byte
		binary.LittleEndian.PutUint32(shdr[4:8], uint32(elf.SHT_STRTAB))
		binary.LittleEndian.PutUint64(shdr[8:16], uint64(elf.SHF_COMPRESSED))
		binary.LittleEndian.PutUint64(shdr[24:32], shoff+64)
		binary.LittleEndian.PutUint64(shdr[32:40], 1<<40)
		elfBytes = append(elfBytes, shdr[:]...)
		binary.LittleEndian.PutUint64(elfBytes[40:48], shoff)
		binary.LittleEndian.PutUint16(elfBytes[58:60], 64)
		binary.LittleEndian.PutUint16(elfBytes[60:62], 1)
		binary.LittleEndian.PutUint16(elfBytes[62:64], 0)

		prov, err := ReadStubProvenanceFromReader(bytes.NewReader(elfBytes))
		require.NoError(t, err)
		require.NotNil(t, prov)
		assert.Equal(t, StubEngineRustMinimal, prov.Engine())
		assert.Equal(t, "minimal", prov.Profile)
	})

	t.Run("BoundedELF64HeaderAndReadEdgeCases", func(t *testing.T) {
		t.Parallel()
		// Non-ELF magic.
		prov, err := ReadStubProvenanceFromReader(bytes.NewReader(make([]byte, elf64EhdrSize)))
		require.NoError(t, err)
		assert.Nil(t, prov)

		// ELF32 rejected cleanly.
		elf32 := make([]byte, elf64EhdrSize)
		copy(elf32[:4], []byte{0x7f, 'E', 'L', 'F'})
		elf32[elf.EI_CLASS] = byte(elf.ELFCLASS32)
		prov, err = ReadStubProvenanceFromReader(bytes.NewReader(elf32))
		require.NoError(t, err)
		assert.Nil(t, prov)

		// Invalid EI_DATA rejected cleanly.
		badData := append([]byte(nil), elf32...)
		badData[elf.EI_CLASS] = byte(elf.ELFCLASS64)
		badData[elf.EI_DATA] = 99
		prov, err = ReadStubProvenanceFromReader(bytes.NewReader(badData))
		require.NoError(t, err)
		assert.Nil(t, prov)

		// Zero phnum rejected cleanly.
		zeroPh := append([]byte(nil), badData...)
		zeroPh[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
		prov, err = ReadStubProvenanceFromReader(bytes.NewReader(zeroPh))
		require.NoError(t, err)
		assert.Nil(t, prov)

		// Big-endian ELF64 with truncated phTable returns nil.
		beTrunc := append([]byte(nil), zeroPh...)
		beTrunc[elf.EI_DATA] = byte(elf.ELFDATA2MSB)
		binary.BigEndian.PutUint64(beTrunc[elf64PhoffOffset:elf64PhoffOffset+8], elf64EhdrSize)
		binary.BigEndian.PutUint16(beTrunc[elf64PhentsizeOffset:elf64PhentsizeOffset+2], elf64PhdrSize)
		binary.BigEndian.PutUint16(beTrunc[elf64PhnumOffset:elf64PhnumOffset+2], 1)
		prov, err = ReadStubProvenanceFromReader(bytes.NewReader(beTrunc))
		require.NoError(t, err)
		assert.Nil(t, prov)

		// Valid phdr pointing to a truncated PT_NOTE segment continues cleanly and returns nil.
		truncNote := make([]byte, elf64EhdrSize+elf64PhdrSize)
		copy(truncNote, beTrunc)
		ph := truncNote[elf64EhdrSize:]
		binary.BigEndian.PutUint32(ph[0:4], uint32(elf.PT_NOTE))
		binary.BigEndian.PutUint64(ph[elf64PhOffStart:elf64PhOffStart+8], uint64(len(truncNote)))
		binary.BigEndian.PutUint64(ph[elf64PhFileszStart:elf64PhFileszStart+8], 64)
		prov, err = ReadStubProvenanceFromReader(bytes.NewReader(truncNote))
		require.NoError(t, err)
		assert.Nil(t, prov)

		// readFullAt maps short read with nil error to io.ErrUnexpectedEOF.
		_, rErr := readFullAt(shortNilReaderAt{}, make([]byte, 8), 0)
		require.ErrorIs(t, rErr, io.ErrUnexpectedEOF)
	})
}

type shortNilReaderAt struct{}

func (shortNilReaderAt) ReadAt(p []byte, _ int64) (int, error) {
	if len(p) > 0 {
		return 1, nil
	}
	return 0, nil
}

func TestDetectGoBuildInfoEngine(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		bi   *buildinfo.BuildInfo
		want string
	}{
		{name: "nil", bi: nil, want: StubEngineUnknown},
		{
			name: "go_minimal_tag",
			bi: &buildinfo.BuildInfo{
				Path:     "github.com/nodewright/microfat/cmd/microfat-stub",
				Settings: []debug.BuildSetting{{Key: "-tags", Value: "netgo,minimal"}},
			},
			want: StubEngineGoMinimal,
		},
		{
			name: "go_full_path",
			bi: &buildinfo.BuildInfo{
				Path:     "github.com/nodewright/microfat/cmd/microfat-stub",
				Settings: []debug.BuildSetting{{Key: "-trimpath", Value: "true"}},
			},
			want: StubEngineGoFull,
		},
		{
			name: "regular_cli",
			bi:   &buildinfo.BuildInfo{Path: "github.com/nodewright/microfat/cmd/microfat"},
			want: StubEngineUnknown,
		},
		{
			name: "non_stub_minimal_tag",
			bi: &buildinfo.BuildInfo{
				Path:     "example.com/thirdparty/service",
				Settings: []debug.BuildSetting{{Key: "-tags", Value: "minimal,netgo"}},
			},
			want: StubEngineUnknown,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, detectGoBuildInfoEngine(tc.bi))
		})
	}
}

func TestReadBuildInfoBoundedAndNoteBudgets(t *testing.T) {
	t.Parallel()

	// 1. Nil reader & truncated ELF header fail cleanly.
	_, err := ReadBuildInfoBounded(nil)
	require.Error(t, err)
	_, err = ReadBuildInfoBounded(bytes.NewReader([]byte{0x7f, 'E', 'L', 'F', 2, 1}))
	require.ErrorContains(t, err, "truncated ELF header")

	// 2. Crafted ELF64 with SHF_COMPRESSED .shstrtab claiming 1 GiB decompressed size is rejected
	// before stdlib debug/elf.NewFile can touch it.
	buildELF64WithShstrtab := func(shFlags, shSize uint64, shnum, phnum uint16) []byte {
		buf := make([]byte, elf64EhdrSize+2*elf64ShdrSize)
		copy(buf[0:4], elf.ELFMAG)
		buf[elf.EI_CLASS] = byte(elf.ELFCLASS64)
		buf[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
		buf[elf.EI_VERSION] = byte(elf.EV_CURRENT)
		le := binary.LittleEndian
		le.PutUint64(buf[elf64ShoffOffset:elf64ShoffOffset+8], elf64EhdrSize)
		le.PutUint16(buf[elf64PhnumOffset:elf64PhnumOffset+2], phnum)
		le.PutUint16(buf[elf64ShentsizeOffset:elf64ShentsizeOffset+2], elf64ShdrSize)
		le.PutUint16(buf[elf64ShnumOffset:elf64ShnumOffset+2], shnum)
		le.PutUint16(buf[elf64ShstrndxOffset:elf64ShstrndxOffset+2], 1)
		sh1 := buf[elf64EhdrSize+elf64ShdrSize:]
		le.PutUint64(sh1[elf64ShFlagsOffset:elf64ShFlagsOffset+8], shFlags)
		le.PutUint64(sh1[elf64ShSizeOffset:elf64ShSizeOffset+8], shSize)
		return buf
	}

	compELF64 := buildELF64WithShstrtab(uint64(elf.SHF_COMPRESSED), 1<<30, 2, 0)
	_, err = ReadBuildInfoBounded(bytes.NewReader(compELF64))
	require.ErrorContains(t, err, "compressed ELF .shstrtab")
	assert.Equal(t, StubEngineUnknown, DetectStubEngineFromReader(bytes.NewReader(compELF64)))

	hugeShstr64 := buildELF64WithShstrtab(0, maxBuildInfoShstrtabBytes+1, 2, 0)
	_, err = ReadBuildInfoBounded(bytes.NewReader(hugeShstr64))
	require.ErrorContains(t, err, ".shstrtab size")

	manySh64 := buildELF64WithShstrtab(0, 16, maxBuildInfoShdrs+1, 0)
	_, err = ReadBuildInfoBounded(bytes.NewReader(manySh64))
	require.ErrorContains(t, err, "section header count")

	manyPh64 := buildELF64WithShstrtab(0, 16, 2, maxBuildInfoPhdrs+1)
	_, err = ReadBuildInfoBounded(bytes.NewReader(manyPh64))
	require.ErrorContains(t, err, "program header count")

	// Invalid e_phentsize with phnum > 0 must be rejected (closes phdata allocation vector in debug/elf.NewFile).
	badPhent64 := buildELF64WithShstrtab(0, 16, 2, 1)
	binary.LittleEndian.PutUint16(badPhent64[elf64PhentsizeOffset:elf64PhentsizeOffset+2], 0xffff)
	_, err = ReadBuildInfoBounded(bytes.NewReader(badPhent64))
	require.ErrorContains(t, err, "program header entry size")

	// shoff == 0 still checks phnum and e_phentsize bounds.
	noShoffBadPhent := make([]byte, elf64EhdrSize)
	copy(noShoffBadPhent[0:4], elf.ELFMAG)
	noShoffBadPhent[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	noShoffBadPhent[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	noShoffBadPhent[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(noShoffBadPhent[elf64PhnumOffset:elf64PhnumOffset+2], 2)
	binary.LittleEndian.PutUint16(noShoffBadPhent[elf64PhentsizeOffset:elf64PhentsizeOffset+2], 128)
	_, err = ReadBuildInfoBounded(bytes.NewReader(noShoffBadPhent))
	require.ErrorContains(t, err, "program header entry size")

	// shstrndx == 0 (SHN_UNDEF) skips .shstrtab preflight cleanly without rejecting section 0.
	undefShstr := buildELF64WithShstrtab(0, 16, 2, 0)
	binary.LittleEndian.PutUint16(undefShstr[elf64ShstrndxOffset:elf64ShstrndxOffset+2], 0)
	binary.LittleEndian.PutUint64(undefShstr[elf64EhdrSize+elf64ShFlagsOffset:elf64EhdrSize+elf64ShFlagsOffset+8], uint64(elf.SHF_COMPRESSED))
	require.NoError(t, preflightELFForBuildInfo(bytes.NewReader(undefShstr), undefShstr[:elf64EhdrSize]))

	// Additional ELF preflight edge cases: unsupported byte order, unsupported class, truncated ELF64,
	// big-endian ELF64, invalid shentsize, missing sh0, missing .shstrtab header, shoff == 0 valid.
	badOrder := append([]byte(nil), noShoffBadPhent...)
	badOrder[elf.EI_DATA] = 99
	_, err = ReadBuildInfoBounded(bytes.NewReader(badOrder))
	require.ErrorContains(t, err, "unsupported ELF byte order")

	badClass := append([]byte(nil), noShoffBadPhent...)
	badClass[elf.EI_CLASS] = 99
	_, err = ReadBuildInfoBounded(bytes.NewReader(badClass))
	require.ErrorContains(t, err, "unsupported ELF class")

	trunc64 := append([]byte(nil), noShoffBadPhent[:elf32EhdrSize]...)
	_, err = ReadBuildInfoBounded(bytes.NewReader(trunc64))
	require.ErrorContains(t, err, "truncated ELF64 header")

	validNoShoffBE := make([]byte, elf64EhdrSize)
	copy(validNoShoffBE[0:4], elf.ELFMAG)
	validNoShoffBE[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	validNoShoffBE[elf.EI_DATA] = byte(elf.ELFDATA2MSB)
	validNoShoffBE[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	require.NoError(t, preflightELFForBuildInfo(bytes.NewReader(validNoShoffBE), validNoShoffBE))

	badShent := buildELF64WithShstrtab(0, 16, 2, 0)
	binary.LittleEndian.PutUint16(badShent[elf64ShentsizeOffset:elf64ShentsizeOffset+2], 16)
	_, err = ReadBuildInfoBounded(bytes.NewReader(badShent))
	require.ErrorContains(t, err, "invalid ELF section header table")

	truncSh0 := buildELF64WithShstrtab(0, 16, 0, 0)[:elf64EhdrSize]
	_, err = ReadBuildInfoBounded(bytes.NewReader(truncSh0))
	require.ErrorContains(t, err, "reading ELF section header 0")

	truncShstr := buildELF64WithShstrtab(0, 16, 2, 0)[:elf64EhdrSize+elf64ShdrSize]
	_, err = ReadBuildInfoBounded(bytes.NewReader(truncShstr))
	require.ErrorContains(t, err, "reading ELF .shstrtab header")

	// Extended ELF64 section header numbering (shnum=0, shstrndx=0xffff, phnum=0xffff -> read sh0).
	extELF64 := buildELF64WithShstrtab(uint64(elf.SHF_COMPRESSED), 64, 0, elfExtendedSentinel)
	binary.LittleEndian.PutUint16(extELF64[elf64PhentsizeOffset:elf64PhentsizeOffset+2], elf64PhdrSize)
	binary.LittleEndian.PutUint16(extELF64[elf64ShstrndxOffset:elf64ShstrndxOffset+2], elfExtendedSentinel)
	sh0 := extELF64[elf64EhdrSize : elf64EhdrSize+elf64ShdrSize]
	binary.LittleEndian.PutUint64(sh0[elf64ShSizeOffset:elf64ShSizeOffset+8], 2)
	binary.LittleEndian.PutUint32(sh0[elf64ShLinkOffset:elf64ShLinkOffset+4], 1)
	binary.LittleEndian.PutUint32(sh0[elf64ShInfoOffset:elf64ShInfoOffset+4], 1)
	_, err = ReadBuildInfoBounded(bytes.NewReader(extELF64))
	require.ErrorContains(t, err, "compressed ELF .shstrtab")

	// 3. ELF32 SHF_COMPRESSED .shstrtab, oversized .shstrtab, and invalid e_phentsize rejected.
	buildELF32WithShstrtab := func(shFlags, shSize uint32, shnum, phnum uint16) []byte {
		buf := make([]byte, elf32EhdrSize+2*elf32ShdrSize)
		copy(buf[0:4], elf.ELFMAG)
		buf[elf.EI_CLASS] = byte(elf.ELFCLASS32)
		buf[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
		buf[elf.EI_VERSION] = byte(elf.EV_CURRENT)
		le := binary.LittleEndian
		le.PutUint32(buf[elf32ShoffOffset:elf32ShoffOffset+4], elf32EhdrSize)
		le.PutUint16(buf[elf32PhentsizeOffset:elf32PhentsizeOffset+2], elf32PhdrSize)
		le.PutUint16(buf[elf32PhnumOffset:elf32PhnumOffset+2], phnum)
		le.PutUint16(buf[elf32ShentsizeOffset:elf32ShentsizeOffset+2], elf32ShdrSize)
		le.PutUint16(buf[elf32ShnumOffset:elf32ShnumOffset+2], shnum)
		le.PutUint16(buf[elf32ShstrndxOffset:elf32ShstrndxOffset+2], 1)
		sh1 := buf[elf32EhdrSize+elf32ShdrSize:]
		le.PutUint32(sh1[elf32ShFlagsOffset:elf32ShFlagsOffset+4], shFlags)
		le.PutUint32(sh1[elf32ShSizeOffset:elf32ShSizeOffset+4], shSize)
		return buf
	}
	_, err = ReadBuildInfoBounded(bytes.NewReader(buildELF32WithShstrtab(uint32(elf.SHF_COMPRESSED), 64, 2, 0)))
	require.ErrorContains(t, err, "compressed ELF .shstrtab")
	_, err = ReadBuildInfoBounded(bytes.NewReader(buildELF32WithShstrtab(0, maxBuildInfoShstrtabBytes+1, 2, 0)))
	require.ErrorContains(t, err, "ELF .shstrtab size")
	badPhent32 := buildELF32WithShstrtab(0, 16, 2, 1)
	binary.LittleEndian.PutUint16(badPhent32[elf32PhentsizeOffset:elf32PhentsizeOffset+2], 16)
	_, err = ReadBuildInfoBounded(bytes.NewReader(badPhent32))
	require.ErrorContains(t, err, "program header entry size")

	// 4. Cumulative PT_NOTE byte budget stops reading past maxTotalNoteBytes (2 MiB),
	// including when crafted PT_NOTE entries claim pFilesz past EOF (truncated reads still charge budget).
	bigPad := bytes.Repeat([]byte{'A'}, maxNoteSegmentBytes)
	var realNote bytes.Buffer
	appendELFNoteRecord(&realNote, MicrofatNoteOwner, MicrofatStubNoteType, []byte("stub_impl=rust\nprofile=full\n"))
	overBudgetELF := buildSyntheticNoteELF(elf.EM_X86_64, bigPad, bigPad, realNote.Bytes())
	prov, err := ReadStubProvenanceFromReader(bytes.NewReader(overBudgetELF))
	require.NoError(t, err)
	assert.Nil(t, prov, "PT_NOTE segment beyond cumulative 2 MiB budget must not be parsed")

	// Build an ELF with 4 truncated PT_NOTE entries pointing at the same (512 KiB - 1) payload while
	// claiming 512 KiB each, followed by a valid note. Charging short reads consumes 4*(512 KiB - 1)
	// = 2 MiB - 4 bytes, leaving 4 bytes < len(realNote), so the trailing note cannot bypass the budget.
	const truncClaim = 512 * 1024
	truncChunk := bytes.Repeat([]byte{'B'}, truncClaim-1)
	var truncBuf bytes.Buffer
	phCount := 5
	ehdr := make([]byte, elf64EhdrSize)
	copy(ehdr[:4], elf.ELFMAG)
	ehdr[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	ehdr[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	ehdr[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint64(ehdr[elf64PhoffOffset:elf64PhoffOffset+8], elf64EhdrSize)
	binary.LittleEndian.PutUint16(ehdr[elf64PhentsizeOffset:elf64PhentsizeOffset+2], elf64PhdrSize)
	binary.LittleEndian.PutUint16(ehdr[elf64PhnumOffset:elf64PhnumOffset+2], uint16(phCount))
	truncBuf.Write(ehdr)
	dataStart := uint64(elf64EhdrSize + phCount*elf64PhdrSize)
	validNoteOff := dataStart
	truncPayloadOff := dataStart + uint64(realNote.Len())
	for range 4 {
		var ph [elf64PhdrSize]byte
		binary.LittleEndian.PutUint32(ph[:4], uint32(elf.PT_NOTE))
		binary.LittleEndian.PutUint64(ph[elf64PhOffStart:elf64PhOffStart+8], truncPayloadOff)
		binary.LittleEndian.PutUint64(ph[elf64PhFileszStart:elf64PhFileszStart+8], truncClaim)
		truncBuf.Write(ph[:])
	}
	var validPh [elf64PhdrSize]byte
	binary.LittleEndian.PutUint32(validPh[:4], uint32(elf.PT_NOTE))
	binary.LittleEndian.PutUint64(validPh[elf64PhOffStart:elf64PhOffStart+8], validNoteOff)
	binary.LittleEndian.PutUint64(validPh[elf64PhFileszStart:elf64PhFileszStart+8], uint64(realNote.Len()))
	truncBuf.Write(validPh[:])
	truncBuf.Write(realNote.Bytes())
	truncBuf.Write(truncChunk)

	prov, err = ReadStubProvenanceFromReader(bytes.NewReader(truncBuf.Bytes()))
	require.NoError(t, err)
	assert.Nil(t, prov, "truncated PT_NOTE reads must charge totalNoteBytes and stop before trailing notes")

	// Skipping an intervening PT_NOTE larger than remaining budget (900 KiB when 448 KiB remains)
	// must continue scanning so a valid small trailing MICROFAT note is still parsed.
	note800K := bytes.Repeat([]byte{'X'}, 800*1024)
	note900K := bytes.Repeat([]byte{'Y'}, 900*1024)
	skipBigELF := buildSyntheticNoteELF(elf.EM_X86_64, note800K, note800K, note900K, realNote.Bytes())
	prov, err = ReadStubProvenanceFromReader(bytes.NewReader(skipBigELF))
	require.NoError(t, err)
	require.NotNil(t, prov, "trailing small MICROFAT note must still be parsed when intervening note exceeds remaining budget")
	assert.Equal(t, StubEngineRustFull, prov.Engine())

	// NewELFFileBounded & ReadBuildInfoBounded handle I/O errors, valid ELF, ELF32 truncated section headers,
	// and .shstrtab offset overflow cleanly.
	_, err = NewELFFileBounded(nil)
	require.ErrorContains(t, err, "nil ELF reader")
	_, err = NewELFFileBounded(bytes.NewReader([]byte("not-elf")))
	require.ErrorContains(t, err, "not an ELF binary")
	_, err = NewELFFileBounded(bytes.NewReader(compELF64))
	require.ErrorContains(t, err, "compressed ELF .shstrtab")
	_, err = NewELFFileBounded(errReaderAt{err: io.ErrClosedPipe})
	require.ErrorIs(t, err, io.ErrClosedPipe)
	_, err = ReadBuildInfoBounded(errReaderAt{err: io.ErrClosedPipe})
	require.ErrorIs(t, err, io.ErrClosedPipe)
	ef, err := NewELFFileBounded(bytes.NewReader(skipBigELF))
	require.NoError(t, err)
	require.NoError(t, ef.Close())

	trunc32Sh := buildELF32WithShstrtab(0, 16, 2, 0)[:elf32EhdrSize]
	_, err = ReadBuildInfoBounded(bytes.NewReader(trunc32Sh))
	require.ErrorContains(t, err, "reading ELF .shstrtab header")

	overflowSh := buildELF64WithShstrtab(0, 16, 2, 0)
	binary.LittleEndian.PutUint64(overflowSh[elf64ShoffOffset:elf64ShoffOffset+8], elf64MaxOffset)
	_, err = ReadBuildInfoBounded(bytes.NewReader(overflowSh))
	require.ErrorContains(t, err, "offset overflow")

	// 5. Index.StubEndOffset covers nil, V2 dict/variant min, invalid offsets, and V3 bounds.
	var nilIdx *Index
	_, err = nilIdx.StubEndOffset(100)
	require.Error(t, err)
	v2Idx := &Index{
		Version:          FormatVersion2,
		DictionaryOffset: 120,
		DictionarySize:   40,
		Variants:         []VariantEntry{{Offset: 200}},
	}
	stubEnd, err := v2Idx.StubEndOffset(500)
	require.NoError(t, err)
	assert.Equal(t, int64(120), stubEnd)

	v2VarMinIdx := &Index{
		Version:  FormatVersion2,
		Variants: []VariantEntry{{Offset: 80}},
	}
	stubEnd, err = v2VarMinIdx.StubEndOffset(500)
	require.NoError(t, err)
	assert.Equal(t, int64(80), stubEnd)

	_, err = (&Index{Version: FormatVersion2, Variants: []VariantEntry{{Offset: 0}}}).StubEndOffset(500)
	require.ErrorContains(t, err, "invalid stub offset")

	v3Idx := &Index{
		Version: FormatVersion3,
		V3: &V3Index{
			Blocks: []V3BlockMeta{{Offset: 256, CompressedSize: 64, RawSize: 64}},
		},
	}
	stubEnd, err = v3Idx.StubEndOffset(500)
	require.NoError(t, err)
	assert.Equal(t, int64(256), stubEnd)
	_, err = v3Idx.StubEndOffset(100)
	require.ErrorIs(t, err, ErrInvalidV3Index)
}

type errReaderAt struct{ err error }

func (e errReaderAt) ReadAt([]byte, int64) (int, error) { return 0, e.err }
