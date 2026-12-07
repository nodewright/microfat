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
