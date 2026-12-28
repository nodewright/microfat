package pack

import (
	"bytes"
	"compress/zlib"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nodewright/microfat/internal/codec"
	"github.com/nodewright/microfat/internal/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func zlibCompress(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	_, err := zw.Write(data)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

type syntheticRustELFOpts struct {
	depV0Raw      []byte
	depV0Nobits   bool
	fdoInPTNote   []byte
	fdoInSection  []byte
	badFDOType    bool
	includeShstrs bool
}

func buildSyntheticRustVariantELF(t *testing.T, opts syntheticRustELFOpts) []byte {
	t.Helper()
	const (
		ehdrSize  = 64
		phdrSize  = 56
		shdrSize  = 64
		loadVaddr = uint64(0x400000)
	)
	le := binary.LittleEndian

	var fdoPTNoteBytes []byte
	if len(opts.fdoInPTNote) > 0 {
		var nb bytes.Buffer
		nt := ntFDOPackagingMeta
		if opts.badFDOType {
			nt = 99
		}
		appendNoteRecord(&nb, fdoNoteOwner, nt, opts.fdoInPTNote)
		fdoPTNoteBytes = nb.Bytes()
	}

	var fdoSecBytes []byte
	if len(opts.fdoInSection) > 0 {
		var nb bytes.Buffer
		appendNoteRecord(&nb, fdoNoteOwner, ntFDOPackagingMeta, opts.fdoInSection)
		fdoSecBytes = nb.Bytes()
	}

	phCount := 1 // PT_LOAD
	if len(fdoPTNoteBytes) > 0 {
		phCount++
	}

	var body bytes.Buffer
	codeOff := uint64(ehdrSize + phCount*phdrSize)
	body.Write([]byte{0xc3, 0x90, 0x90, 0x90}) // tiny executable bytes

	var fdoPTOff uint64
	if len(fdoPTNoteBytes) > 0 {
		fdoPTOff = uint64(ehdrSize+phCount*phdrSize) + uint64(body.Len())
		body.Write(fdoPTNoteBytes)
	}

	type sectionSpec struct {
		name    string
		secType elf.SectionType
		offset  uint64
		size    uint64
		align   uint64
	}
	var secs []sectionSpec
	var shstrtab bytes.Buffer
	shstrtab.WriteByte(0)
	nameOff := make(map[string]uint32)
	addName := func(n string) uint32 {
		if off, ok := nameOff[n]; ok {
			return off
		}
		off := uint32(shstrtab.Len())
		shstrtab.WriteString(n)
		shstrtab.WriteByte(0)
		nameOff[n] = off
		return off
	}

	if len(opts.depV0Raw) > 0 {
		off := uint64(ehdrSize+phCount*phdrSize) + uint64(body.Len())
		secType := elf.SHT_PROGBITS
		if opts.depV0Nobits {
			secType = elf.SHT_NOBITS
		} else {
			body.Write(opts.depV0Raw)
		}
		addName(depV0SectionName)
		secs = append(secs, sectionSpec{
			name:    depV0SectionName,
			secType: secType,
			offset:  off,
			size:    uint64(len(opts.depV0Raw)),
			align:   1,
		})
	}
	if len(fdoSecBytes) > 0 {
		for body.Len()%4 != 0 {
			body.WriteByte(0)
		}
		off := uint64(ehdrSize+phCount*phdrSize) + uint64(body.Len())
		body.Write(fdoSecBytes)
		addName(fdoPackageSectionName)
		secs = append(secs, sectionSpec{
			name:    fdoPackageSectionName,
			secType: elf.SHT_NOTE,
			offset:  off,
			size:    uint64(len(fdoSecBytes)),
			align:   4,
		})
	}

	var shoff uint64
	var shnum, shstrndx uint16
	if opts.includeShstrs || len(secs) > 0 {
		addName(".shstrtab")
		shstrOff := uint64(ehdrSize+phCount*phdrSize) + uint64(body.Len())
		body.Write(shstrtab.Bytes())
		secs = append(secs, sectionSpec{
			name:    ".shstrtab",
			secType: elf.SHT_STRTAB,
			offset:  shstrOff,
			size:    uint64(shstrtab.Len()),
			align:   1,
		})
		for (ehdrSize+phCount*phdrSize+body.Len())%8 != 0 {
			body.WriteByte(0)
		}
		shoff = uint64(ehdrSize + phCount*phdrSize + body.Len())
		shnum = uint16(1 + len(secs))
		shstrndx = uint16(len(secs))
	}

	totalSize := ehdrSize + phCount*phdrSize + body.Len() + int(shnum)*shdrSize
	out := make([]byte, totalSize)
	out[0], out[1], out[2], out[3] = elf.ELFMAG[0], elf.ELFMAG[1], elf.ELFMAG[2], elf.ELFMAG[3]
	out[4] = byte(elf.ELFCLASS64)
	out[5] = byte(elf.ELFDATA2LSB)
	out[6] = byte(elf.EV_CURRENT)
	le.PutUint16(out[16:18], uint16(elf.ET_EXEC))
	le.PutUint16(out[18:20], uint16(elf.EM_X86_64))
	le.PutUint32(out[20:24], uint32(elf.EV_CURRENT))
	le.PutUint64(out[24:32], loadVaddr+codeOff)
	le.PutUint64(out[32:40], ehdrSize)
	le.PutUint64(out[40:48], shoff)
	le.PutUint16(out[52:54], ehdrSize)
	le.PutUint16(out[54:56], phdrSize)
	le.PutUint16(out[56:58], uint16(phCount))
	le.PutUint16(out[58:60], shdrSize)
	le.PutUint16(out[60:62], shnum)
	le.PutUint16(out[62:64], shstrndx)

	// PT_LOAD covering the executable bytes.
	ph := out[ehdrSize : ehdrSize+phdrSize]
	le.PutUint32(ph[0:4], uint32(elf.PT_LOAD))
	le.PutUint32(ph[4:8], uint32(elf.PF_R|elf.PF_X))
	le.PutUint64(ph[8:16], 0)
	le.PutUint64(ph[16:24], loadVaddr)
	le.PutUint64(ph[24:32], loadVaddr)
	le.PutUint64(ph[32:40], codeOff+4)
	le.PutUint64(ph[40:48], codeOff+4)
	le.PutUint64(ph[48:56], 0x1000)

	if len(fdoPTNoteBytes) > 0 {
		np := out[ehdrSize+phdrSize : ehdrSize+2*phdrSize]
		le.PutUint32(np[0:4], uint32(elf.PT_NOTE))
		le.PutUint32(np[4:8], uint32(elf.PF_R))
		le.PutUint64(np[8:16], fdoPTOff)
		le.PutUint64(np[32:40], uint64(len(fdoPTNoteBytes)))
		le.PutUint64(np[40:48], uint64(len(fdoPTNoteBytes)))
		le.PutUint64(np[48:56], 4)
	}

	copy(out[ehdrSize+phCount*phdrSize:], body.Bytes())

	for i, s := range secs {
		sh := out[int(shoff)+(i+1)*shdrSize : int(shoff)+(i+2)*shdrSize]
		le.PutUint32(sh[0:4], nameOff[s.name])
		le.PutUint32(sh[4:8], uint32(s.secType))
		le.PutUint64(sh[24:32], s.offset)
		le.PutUint64(sh[32:40], s.size)
		le.PutUint64(sh[48:56], s.align)
	}
	return out
}

func TestParseCargoAuditableDepV0AndFDOErrors(t *testing.T) {
	t.Parallel()

	t.Run("valid_with_root_and_dedup", func(t *testing.T) {
		t.Parallel()
		raw := []byte(`{"packages":[
			{"name":"myapp","version":"1.2.3","source":"local","root":true},
			{"name":"zeta","version":"0.2.0","source":"registry"},
			{"name":"alpha","version":"1.0.0","source":"registry","kind":"runtime"},
			{"name":"alpha","version":"1.0.0","source":"registry","kind":"build"},
			{"name":"alpha","version":"1.0.0","source":"registry","kind":"runtime"},
			{"name":"alpha","version":"1.0.0","source":"local","kind":"runtime"},
			{"name":"alpha","version":"0.9.0","source":"registry"}
		]}`)
		rootName, rootVer, deps, err := parseCargoAuditableDepV0(zlibCompress(t, raw))
		require.NoError(t, err)
		assert.Equal(t, "myapp", rootName)
		assert.Equal(t, "1.2.3", rootVer)
		assert.Equal(t, []CrateDep{
			{Name: "alpha", Version: "0.9.0", Source: "registry"},
			{Name: "alpha", Version: "1.0.0", Source: "local", Kind: "runtime"},
			{Name: "alpha", Version: "1.0.0", Source: "registry", Kind: "build"},
			{Name: "alpha", Version: "1.0.0", Source: "registry", Kind: "runtime"},
			{Name: "zeta", Version: "0.2.0", Source: "registry"},
		}, deps)
	})

	t.Run("valid_without_root_keeps_all", func(t *testing.T) {
		t.Parallel()
		raw := []byte(`{"packages":[{"name":"libc","version":"0.2.192"}]}`)
		rootName, rootVer, deps, err := parseCargoAuditableDepV0(zlibCompress(t, raw))
		require.NoError(t, err)
		assert.Empty(t, rootName)
		assert.Empty(t, rootVer)
		assert.Equal(t, []CrateDep{{Name: "libc", Version: "0.2.192"}}, deps)
	})

	t.Run("dep_v0_rejects_bomb_and_malformed_inputs", func(t *testing.T) {
		t.Parallel()
		// Decompression bomb > 4 MiB
		bomb := zlibCompress(t, bytes.Repeat([]byte("a"), maxDepV0DecompressedBytes+16))
		_, _, _, err := parseCargoAuditableDepV0(bomb)
		require.ErrorContains(t, err, "exceeds")

		_, _, _, err = parseCargoAuditableDepV0(nil)
		require.ErrorContains(t, err, "empty")

		_, _, _, err = parseCargoAuditableDepV0(make([]byte, maxDepV0CompressedBytes+1))
		require.ErrorContains(t, err, "compressed size")

		_, _, _, err = parseCargoAuditableDepV0([]byte("not-zlib"))
		require.ErrorContains(t, err, "zlib")

		_, _, _, err = parseCargoAuditableDepV0(zlibCompress(t, []byte{0xff, 0xfe}))
		require.ErrorContains(t, err, "UTF-8")

		_, _, _, err = parseCargoAuditableDepV0(zlibCompress(t, []byte(`{"packages":[]} {}`)))
		require.ErrorContains(t, err, "trailing")

		_, _, _, err = parseCargoAuditableDepV0(zlibCompress(t, []byte(`{}`)))
		require.ErrorContains(t, err, "missing packages array")

		_, _, _, err = parseCargoAuditableDepV0(zlibCompress(t, []byte(`{"packages":null}`)))
		require.ErrorContains(t, err, "missing packages array")

		_, _, _, err = parseCargoAuditableDepV0(zlibCompress(t, []byte(`{"packages":[{"name":"","version":"1.0.0"}]}`)))
		require.ErrorContains(t, err, "empty name or version")

		_, _, _, err = parseCargoAuditableDepV0(zlibCompress(t, []byte("{\"packages\":[{\"name\":\"a\\nb\",\"version\":\"1.0.0\"}]}")))
		require.ErrorContains(t, err, "control characters")

		_, _, _, err = parseCargoAuditableDepV0(zlibCompress(t, []byte("{\"packages\":[{\"name\":\"a\u009bb\",\"version\":\"1.0.0\"}]}")))
		require.ErrorContains(t, err, "control characters")

		_, _, _, err = parseCargoAuditableDepV0(zlibCompress(t, []byte(`{"packages":[{"name":"a b","version":"1.0.0"}]}`)))
		require.ErrorContains(t, err, "whitespace")

		_, _, _, err = parseCargoAuditableDepV0(zlibCompress(t, []byte(`{"packages":[{"name":"a","version":"1.0 0"}]}`)))
		require.ErrorContains(t, err, "whitespace")

		var pkgs strings.Builder
		pkgs.WriteString(`{"packages":[`)
		for i := range maxDepV0Packages + 1 {
			if i > 0 {
				pkgs.WriteByte(',')
			}
			_, _ = fmt.Fprintf(&pkgs, `{"name":"c%d","version":"1.0.0"}`, i)
		}
		pkgs.WriteString(`]}`)
		_, _, _, err = parseCargoAuditableDepV0(zlibCompress(t, []byte(pkgs.String())))
		require.ErrorContains(t, err, "package count")
	})

	t.Run("fdo_note_valid_and_invalid", func(t *testing.T) {
		t.Parallel()
		meta, err := parseFDOPackageNoteJSON([]byte(`{"type":"deb","name":"ripgrep","version":"14.1.0","os":"ubuntu"}\x00\x00`))
		require.Error(t, err) // literal \x00 escape is invalid trailing JSON; real NUL follows:
		assert.Nil(t, meta)

		meta, err = parseFDOPackageNoteJSON(append([]byte(`{"type":"deb","name":"ripgrep","version":"14.1.0","os":"ubuntu"}`), 0, 0))
		require.NoError(t, err)
		assert.Equal(t, "ripgrep", meta.Name)
		assert.Equal(t, "14.1.0", meta.Version)

		_, err = parseFDOPackageNoteJSON([]byte{0, 0})
		require.ErrorContains(t, err, "empty FDO")

		_, err = parseFDOPackageNoteJSON(bytes.Repeat([]byte("a"), maxFDONoteBytes+1))
		require.ErrorContains(t, err, "exceeds")

		_, err = parseFDOPackageNoteJSON([]byte(`{"name":"a\nb"}`))
		require.ErrorContains(t, err, "control characters")

		_, err = parseFDOPackageNoteJSON([]byte("{\"name\":\"a\u009bb\"}"))
		require.ErrorContains(t, err, "control characters")

		_, err = parseFDOPackageNoteJSON([]byte(`{"os":"linux"}`))
		require.ErrorContains(t, err, "non-empty name or type")

		_, err = parseFDOPackageNoteJSON([]byte(`{bad json`))
		require.ErrorContains(t, err, "decoding FDO")
	})

	t.Run("stripped_and_invalid_elfs_return_gracefully", func(t *testing.T) {
		t.Parallel()
		res := extractVariantRustAndFDOMetadata(nil, 0)
		assert.False(t, res.hasRustDeps)
		assert.Nil(t, res.fdo)

		res = extractVariantRustAndFDOMetadata(bytes.NewReader([]byte("not an elf")), 10)
		assert.False(t, res.hasRustDeps)
		assert.Nil(t, res.fdo)

		stripped := buildSyntheticRustVariantELF(t, syntheticRustELFOpts{includeShstrs: true})
		res = extractVariantRustAndFDOMetadata(bytes.NewReader(stripped), int64(len(stripped)))
		assert.False(t, res.hasRustDeps)
		assert.NoError(t, res.rustErr)
		assert.Nil(t, res.fdo)
		assert.NoError(t, res.fdoErr)

		// .dep-v0 as SHT_NOBITS is skipped, non-FDO PT_NOTE is ignored.
		nobits := buildSyntheticRustVariantELF(t, syntheticRustELFOpts{
			depV0Raw:    zlibCompress(t, []byte(`{"packages":[]}`)),
			depV0Nobits: true,
			fdoInPTNote: []byte(`{"type":"rpm","name":"ignored"}`),
			badFDOType:  true,
		})
		res = extractVariantRustAndFDOMetadata(bytes.NewReader(nobits), int64(len(nobits)))
		assert.False(t, res.hasRustDeps)
		assert.Nil(t, res.fdo)
	})
}

func TestInspectBuildInfoRustDepV0FDOAndDriftAcrossFormats(t *testing.T) {
	t.Parallel()

	work := t.TempDir()
	stubPath := filepath.Join(work, "rust-stub")
	require.NoError(t, os.WriteFile(stubPath, buildSyntheticRustStubELF(t, "minimal"), 0o755))

	v1Deps := zlibCompress(t, []byte(`{"packages":[
		{"name":"rustsvc","version":"2.0.0","root":true},
		{"name":"libc","version":"0.2.190"},
		{"name":"shared","version":"1.0.0"},
		{"name":"onlyv1","version":"0.1.0"}
	]}`))
	v3Deps := zlibCompress(t, []byte(`{"packages":[
		{"name":"rustsvc","version":"2.0.0","root":true},
		{"name":"libc","version":"0.2.192"},
		{"name":"shared","version":"1.0.0"}
	]}`))
	fdoJSON, err := json.Marshal(FDOPackageMetadata{Type: "deb", Name: "rustsvc-fdo", Version: "2.0.0", OS: "ubuntu"})
	require.NoError(t, err)

	v1Bin := buildSyntheticRustVariantELF(t, syntheticRustELFOpts{depV0Raw: v1Deps, fdoInPTNote: fdoJSON})
	v3Bin := buildSyntheticRustVariantELF(t, syntheticRustELFOpts{depV0Raw: v3Deps, fdoInSection: fdoJSON})
	v4Bin := buildSyntheticRustVariantELF(t, syntheticRustELFOpts{fdoInSection: fdoJSON})

	v1Path := filepath.Join(work, "v1")
	v3Path := filepath.Join(work, "v3")
	v4Path := filepath.Join(work, "v4")
	require.NoError(t, os.WriteFile(v1Path, v1Bin, 0o755))
	require.NoError(t, os.WriteFile(v3Path, v3Bin, 0o755))
	require.NoError(t, os.WriteFile(v4Path, v4Bin, 0o755))

	for _, fmtVer := range []int{format.FormatVersion2, format.FormatVersion3} {
		outPath := filepath.Join(work, fmt.Sprintf("rust-fat-v%d", fmtVer))
		opts := DefaultOptions()
		opts.StubPath = stubPath
		opts.OutputPath = outPath
		opts.AppName = "rustsvc"
		opts.TargetOS = testOSLinux
		opts.TargetArch = testArchAMD64
		opts.FormatVersion = fmtVer
		opts.Compression = codec.AlgorithmZstd
		opts.SkipELFValidation = true
		opts.Variants = map[string]string{"v1": v1Path, "v3": v3Path, "v4": v4Path}
		_, packErr := Pack(opts)
		require.NoError(t, packErr)

		f, openErr := os.Open(outPath)
		require.NoError(t, openErr)
		st, statErr := f.Stat()
		require.NoError(t, statErr)

		_, bi, inspErr := InspectBuildInfo(f, st.Size())
		_ = f.Close()
		require.NoError(t, inspErr)

		require.Len(t, bi.Variants, 3)
		assert.True(t, bi.HasDrift)
		require.Len(t, bi.DependencyDrift, 2)
		assert.Equal(t, "pkg:cargo/libc", bi.DependencyDrift[0].Path)
		assert.Equal(t, "cargo", bi.DependencyDrift[0].Ecosystem)
		assert.Equal(t, "0.2.190", bi.DependencyDrift[0].Variants["v1"])
		assert.Equal(t, "0.2.192", bi.DependencyDrift[0].Variants["v3"])
		assert.Equal(t, "pkg:cargo/onlyv1", bi.DependencyDrift[1].Path)
		assert.Equal(t, absentModuleCoordinate, bi.DependencyDrift[1].Variants["v3"])

		// Verify MainModule fallback for .dep-v0 root vs FDO-only variant.
		assert.Equal(t, "rustsvc", bi.Variants[0].MainModule)
		assert.Equal(t, "2.0.0", bi.Variants[0].MainVersion)
		assert.Equal(t, "rustsvc-fdo", bi.Variants[2].MainModule)
		require.NotNil(t, bi.Variants[2].FDOPackage)
		assert.Equal(t, "deb", bi.Variants[2].FDOPackage.Type)

		cloned := cloneVariantBuildInfo(bi.Variants[0], "v2", bi.Variants[0].SHA256)
		assert.Equal(t, bi.Variants[0].RustDeps, cloned.RustDeps)
		require.NotNil(t, cloned.FDOPackage)
		cloned.FDOPackage.Name = "mutated"
		assert.Equal(t, "rustsvc-fdo", bi.Variants[0].FDOPackage.Name)
	}

	// Single Rust variant has no cross-variant drift.
	assert.Nil(t, computeCargoDependencyDrift([]VariantBuildInfo{{Level: "v1", HasRustDeps: true}}))

	// Corrupt .dep-v0 and malformed FDO section populate error fields without aborting inspect.
	badDep := buildSyntheticRustVariantELF(t, syntheticRustELFOpts{depV0Raw: []byte("corrupt"), fdoInSection: []byte("{bad")})
	res := extractVariantRustAndFDOMetadata(bytes.NewReader(badDep), int64(len(badDep)))
	assert.False(t, res.hasRustDeps)
	require.Error(t, res.rustErr)
	require.Error(t, res.fdoErr)

	// Bounds checks on oversized sections.
	bigDep := buildSyntheticRustVariantELF(t, syntheticRustELFOpts{depV0Raw: make([]byte, maxDepV0CompressedBytes+1)})
	resBig := extractVariantRustAndFDOMetadata(bytes.NewReader(bigDep), int64(len(bigDep)))
	require.ErrorContains(t, resBig.rustErr, "exceeds")

	bigFDO := buildSyntheticRustVariantELF(t, syntheticRustELFOpts{fdoInSection: make([]byte, maxFDONoteBytes+1)})
	resBigFDO := extractVariantRustAndFDOMetadata(bytes.NewReader(bigFDO), int64(len(bigFDO)))
	require.ErrorContains(t, resBigFDO.fdoErr, "exceeds")

	// FDO-only note without Name still populates MainVersion on VariantBuildInfo.
	fdoVerOnly, err := json.Marshal(FDOPackageMetadata{Type: "deb", Version: "3.4.5"})
	require.NoError(t, err)
	verOnlyBin := buildSyntheticRustVariantELF(t, syntheticRustELFOpts{fdoInSection: fdoVerOnly})
	verOnlyInfo := inspectVariantPayloadBuildInfoReader(
		format.VariantEntry{Level: "v1", UncompressedSize: int64(len(verOnlyBin))},
		bytes.NewReader(verOnlyBin),
	)
	assert.Empty(t, verOnlyInfo.MainModule)
	assert.Equal(t, "3.4.5", verOnlyInfo.MainVersion)
	require.NotNil(t, verOnlyInfo.FDOPackage)
	assert.Equal(t, "deb", verOnlyInfo.FDOPackage.Type)
}

type failAtOffsetReader struct {
	data    []byte
	failOff int64
}

func (r failAtOffsetReader) ReadAt(p []byte, off int64) (int, error) {
	if off >= r.failOff {
		return 0, errors.New("injected read error")
	}
	if off >= int64(len(r.data)) {
		return 0, io.EOF
	}
	n := copy(p, r.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func TestRustMetadataBoundedELFEdgeCases(t *testing.T) {
	t.Parallel()
	le := binary.LittleEndian

	t.Run("readBoundedNamedSections_header_and_strtab_bounds", func(t *testing.T) {
		t.Parallel()
		assert.Nil(t, readBoundedNamedSections(bytes.NewReader(nil), elf64EhdrBytes-1, le, depV0SectionName))
		shortEhdr := failAtOffsetReader{data: make([]byte, elf64EhdrBytes), failOff: 0}
		assert.Nil(t, readBoundedNamedSections(shortEhdr, elf64EhdrBytes, le, depV0SectionName))

		base := make([]byte, 256)
		le.PutUint64(base[elf64ShoffOff:elf64ShoffOff+8], 64)
		le.PutUint16(base[elf64ShentsizeOff:elf64ShentsizeOff+2], elf64ShdrBytes)
		le.PutUint16(base[elf64ShnumOff:elf64ShnumOff+2], 2)
		le.PutUint16(base[elf64ShstrndxOff:elf64ShstrndxOff+2], 1)

		mut := func(fn func(b []byte)) []byte {
			cp := append([]byte(nil), base...)
			fn(cp)
			return cp
		}

		cases := []struct {
			name string
			buf  []byte
		}{
			{"shoff_zero", mut(func(b []byte) { le.PutUint64(b[elf64ShoffOff:elf64ShoffOff+8], 0) })},
			{"bad_shentsize", mut(func(b []byte) { le.PutUint16(b[elf64ShentsizeOff:elf64ShentsizeOff+2], 32) })},
			{"shnum_too_large", mut(func(b []byte) { le.PutUint16(b[elf64ShnumOff:elf64ShnumOff+2], maxELFSectionHeaders+1) })},
			{"shstrndx_zero", mut(func(b []byte) { le.PutUint16(b[elf64ShstrndxOff:elf64ShstrndxOff+2], 0) })},
			{"shstrndx_oob", mut(func(b []byte) { le.PutUint16(b[elf64ShstrndxOff:elf64ShstrndxOff+2], 2) })},
			{"shstrndx_extended", mut(func(b []byte) { le.PutUint16(b[elf64ShstrndxOff:elf64ShstrndxOff+2], elfExtendedStrndx) })},
			{"shtable_oob", mut(func(b []byte) { le.PutUint64(b[elf64ShoffOff:elf64ShoffOff+8], 200) })},
			{"strtab_wrong_type", mut(func(b []byte) {
				le.PutUint32(b[128+elf64ShTypeOff:128+elf64ShTypeEnd], uint32(elf.SHT_PROGBITS))
			})},
			{"strtab_zero_size", mut(func(b []byte) {
				le.PutUint32(b[128+elf64ShTypeOff:128+elf64ShTypeEnd], uint32(elf.SHT_STRTAB))
				le.PutUint64(b[128+elf64ShSizeOff:128+elf64ShSizeOff+8], 0)
			})},
			{"strtab_oversize", mut(func(b []byte) {
				le.PutUint32(b[128+elf64ShTypeOff:128+elf64ShTypeEnd], uint32(elf.SHT_STRTAB))
				le.PutUint64(b[128+elf64ShSizeOff:128+elf64ShSizeOff+8], maxELFShstrtabBytes+1)
			})},
			{"strtab_oob", mut(func(b []byte) {
				le.PutUint32(b[128+elf64ShTypeOff:128+elf64ShTypeEnd], uint32(elf.SHT_STRTAB))
				le.PutUint64(b[128+elf64ShOffOff:128+elf64ShOffOff+8], 240)
				le.PutUint64(b[128+elf64ShSizeOff:128+elf64ShSizeOff+8], 32)
			})},
		}
		for _, tc := range cases {
			assert.Nil(t, readBoundedNamedSections(bytes.NewReader(tc.buf), uint64(len(tc.buf)), le, depV0SectionName), tc.name)
		}

		// Read errors on section table and shstrtab.
		validHdr := mut(func(b []byte) {
			le.PutUint32(b[128+elf64ShTypeOff:128+elf64ShTypeEnd], uint32(elf.SHT_STRTAB))
			le.PutUint64(b[128+elf64ShOffOff:128+elf64ShOffOff+8], 192)
			le.PutUint64(b[128+elf64ShSizeOff:128+elf64ShSizeOff+8], 16)
		})
		assert.Nil(t, readBoundedNamedSections(failAtOffsetReader{data: validHdr, failOff: 64}, uint64(len(validHdr)), le, depV0SectionName))
		assert.Nil(t, readBoundedNamedSections(failAtOffsetReader{data: validHdr, failOff: 192}, uint64(len(validHdr)), le, depV0SectionName))

		// nameIdx >= strSize and missing NUL terminator are skipped; duplicate names keep first match.
		badNames := mut(func(b []byte) {
			le.PutUint64(b[elf64ShoffOff:elf64ShoffOff+8], 64)
			le.PutUint16(b[elf64ShnumOff:elf64ShnumOff+2], 3)
			le.PutUint16(b[elf64ShstrndxOff:elf64ShstrndxOff+2], 2)
			le.PutUint32(b[64:68], 99)
			le.PutUint32(b[128:132], 0)
			le.PutUint32(b[192+elf64ShTypeOff:192+elf64ShTypeEnd], uint32(elf.SHT_STRTAB))
			le.PutUint64(b[192+elf64ShOffOff:192+elf64ShOffOff+8], 256-4)
			le.PutUint64(b[192+elf64ShSizeOff:192+elf64ShSizeOff+8], 4)
			copy(b[256-4:], "abcd")
		})
		found := readBoundedNamedSections(bytes.NewReader(badNames), uint64(len(badNames)), le, depV0SectionName)
		assert.Empty(t, found)

		dupBuf := make([]byte, 512)
		le.PutUint64(dupBuf[elf64ShoffOff:elf64ShoffOff+8], 64)
		le.PutUint16(dupBuf[elf64ShentsizeOff:elf64ShentsizeOff+2], elf64ShdrBytes)
		le.PutUint16(dupBuf[elf64ShnumOff:elf64ShnumOff+2], 4)
		le.PutUint16(dupBuf[elf64ShstrndxOff:elf64ShstrndxOff+2], 3)
		// Section 1 and Section 2 both named ".dep-v0"; first must win.
		le.PutUint32(dupBuf[128:132], 1)
		le.PutUint64(dupBuf[128+elf64ShOffOff:128+elf64ShOffOff+8], 384)
		le.PutUint32(dupBuf[192:196], 1)
		le.PutUint64(dupBuf[192+elf64ShOffOff:192+elf64ShOffOff+8], 400)
		le.PutUint32(dupBuf[256+elf64ShTypeOff:256+elf64ShTypeEnd], uint32(elf.SHT_STRTAB))
		le.PutUint64(dupBuf[256+elf64ShOffOff:256+elf64ShOffOff+8], 320)
		le.PutUint64(dupBuf[256+elf64ShSizeOff:256+elf64ShSizeOff+8], 16)
		copy(dupBuf[321:], depV0SectionName+"\x00")
		dupFound := readBoundedNamedSections(bytes.NewReader(dupBuf), uint64(len(dupBuf)), le, depV0SectionName)
		require.Contains(t, dupFound, depV0SectionName)
		assert.Equal(t, uint64(384), dupFound[depV0SectionName].offset)
	})

	t.Run("extractDepV0_and_FDO_section_and_prog_bounds", func(t *testing.T) {
		t.Parallel()
		data := []byte("0123456789abcdef")

		_, _, _, _, err := extractDepV0Section(bytes.NewReader(data), uint64(len(data)), boundedELFSection{offset: 10, size: 10})
		require.ErrorContains(t, err, "exceeds file size")

		failReader := failAtOffsetReader{data: data, failOff: 0}
		_, _, _, _, err = extractDepV0Section(failReader, uint64(len(data)), boundedELFSection{offset: 0, size: 4})
		require.ErrorContains(t, err, "reading section")

		elfEmpty := &elf.File{FileHeader: elf.FileHeader{ByteOrder: le}}
		_, err = extractFDOPackageMetadata(bytes.NewReader(data), uint64(len(data)), elfEmpty, map[string]boundedELFSection{
			fdoPackageSectionName: {secType: elf.SHT_NOTE, offset: 10, size: 10},
		})
		require.ErrorContains(t, err, "exceeds file size")

		_, err = extractFDOPackageMetadata(failAtOffsetReader{data: data, failOff: 0}, uint64(len(data)), elfEmpty, map[string]boundedELFSection{
			fdoPackageSectionName: {secType: elf.SHT_NOTE, offset: 0, size: 4},
		})
		require.ErrorContains(t, err, "reading section")

		elfProgs := &elf.File{
			FileHeader: elf.FileHeader{ByteOrder: le},
			Progs: []*elf.Prog{
				{ProgHeader: elf.ProgHeader{Type: elf.PT_NOTE, Off: 0, Filesz: maxVariantNoteSegmentBytes + 1}},
				{ProgHeader: elf.ProgHeader{Type: elf.PT_NOTE, Off: 10, Filesz: 10}},
				{ProgHeader: elf.ProgHeader{Type: elf.PT_NOTE, Off: 0, Filesz: 4}},
			},
		}
		meta, found, err := extractFDONoteFromProgs(failAtOffsetReader{data: data, failOff: 0}, uint64(len(data)), elfProgs)
		require.NoError(t, err)
		assert.False(t, found)
		assert.Nil(t, meta)

		// Corrupt unrelated PT_NOTE, OOB huge PT_NOTE (must not starve budget), and 4-byte FDO note in p_align==8 segment.
		var goodNote bytes.Buffer
		appendNoteRecord(&goodNote, fdoNoteOwner, ntFDOPackagingMeta, []byte(`{"type":"rpm","name":"fdo-ok","version":"1.2.3"}`))
		var corruptSeg bytes.Buffer
		_ = binary.Write(&corruptSeg, le, uint32(100)) // absurd namesz causes framing error
		_ = binary.Write(&corruptSeg, le, uint32(0))
		_ = binary.Write(&corruptSeg, le, uint32(1))

		var combined bytes.Buffer
		corruptOff := uint64(combined.Len())
		combined.Write(corruptSeg.Bytes())
		goodOff := uint64(combined.Len())
		combined.Write(goodNote.Bytes())

		elfMixed := &elf.File{
			FileHeader: elf.FileHeader{ByteOrder: le},
			Progs: []*elf.Prog{
				{ProgHeader: elf.ProgHeader{Type: elf.PT_NOTE, Off: corruptOff, Filesz: uint64(corruptSeg.Len()), Align: elfNoteAlign}},
				{ProgHeader: elf.ProgHeader{Type: elf.PT_NOTE, Off: 0, Filesz: maxVariantTotalNoteBytes + 64, Align: elfNoteAlign}},
				{ProgHeader: elf.ProgHeader{Type: elf.PT_NOTE, Off: goodOff, Filesz: uint64(goodNote.Len()), Align: elfNoteAlign8}},
			},
		}
		meta, found, err = extractFDONoteFromProgs(bytes.NewReader(combined.Bytes()), uint64(combined.Len()), elfMixed)
		require.NoError(t, err)
		require.True(t, found)
		require.NotNil(t, meta)
		assert.Equal(t, "fdo-ok", meta.Name)

		// Oversized in-bounds PT_NOTE exceeds per-segment cap and is skipped safely.
		elfOversize := &elf.File{
			FileHeader: elf.FileHeader{ByteOrder: le},
			Progs: []*elf.Prog{
				{ProgHeader: elf.ProgHeader{Type: elf.PT_NOTE, Off: 0, Filesz: maxVariantNoteSegmentBytes + 1}},
			},
		}
		meta, found, err = extractFDONoteFromProgs(bytes.NewReader(data), maxVariantNoteSegmentBytes+16, elfOversize)
		require.NoError(t, err)
		assert.False(t, found)
		assert.Nil(t, meta)

		// Invalid JSON inside a genuine FDO note fails closed immediately without scanning further.
		var badFDONote bytes.Buffer
		appendNoteRecord(&badFDONote, fdoNoteOwner, ntFDOPackagingMeta, []byte(`{bad`))
		elfBadFDO := &elf.File{
			FileHeader: elf.FileHeader{ByteOrder: le},
			Progs: []*elf.Prog{
				{ProgHeader: elf.ProgHeader{Type: elf.PT_NOTE, Off: 0, Filesz: uint64(badFDONote.Len()), Align: elfNoteAlign}},
			},
		}
		_, found, err = extractFDONoteFromProgs(bytes.NewReader(badFDONote.Bytes()), uint64(badFDONote.Len()), elfBadFDO)
		require.ErrorIs(t, err, errFDONoteInvalid)
		assert.False(t, found)
	})
}

func TestParseCargoAuditableDepV0_StreamingLimitAndStrictness(t *testing.T) {
	t.Parallel()

	buildPayload := func(count int, tail string) []byte {
		var sb strings.Builder
		sb.WriteString(`{"packages":[`)
		for i := range count {
			if i > 0 {
				sb.WriteByte(',')
			}
			_, _ = fmt.Fprintf(&sb, `{"name":"c%d","version":"1.0.0"}`, i)
		}
		sb.WriteString(tail)
		sb.WriteString(`]}`)
		return zlibCompress(t, []byte(sb.String()))
	}

	t.Run("accepts_exact_max_packages_and_compatible_extra_fields", func(t *testing.T) {
		t.Parallel()
		_, _, deps, err := parseCargoAuditableDepV0(buildPayload(maxDepV0Packages, ""))
		require.NoError(t, err)
		assert.Len(t, deps, maxDepV0Packages)

		compatRaw := zlibCompress(t, []byte(
			`{"format":0,"packages":[{"name":"a","version":"1.0.0","dependencies":[0]}]}`,
		))
		_, _, compatDeps, err := parseCargoAuditableDepV0(compatRaw)
		require.NoError(t, err)
		assert.Equal(t, []CrateDep{{Name: "a", Version: "1.0.0"}}, compatDeps)
	})

	t.Run("rejects_8193rd_entry_before_decoding_and_strict_json_errors", func(t *testing.T) {
		t.Parallel()
		// 8192 valid items followed by an invalid/type-mismatched 8193rd item:
		// must fail on package count BEFORE decoding the 8193rd element.
		_, _, _, err := parseCargoAuditableDepV0(buildPayload(maxDepV0Packages, `,{"name":12345}`))
		require.ErrorContains(t, err, "package count")

		const wantDepV0DecodeErr = "decoding .dep-v0 JSON"
		for _, tc := range []struct {
			name    string
			payload string
			wantErr string
		}{
			{"empty_json", ``, wantDepV0DecodeErr},
			{"not_an_object", `[]`, "expected object"},
			{"mismatched_object_close", `{]`, wantDepV0DecodeErr},
			{"bad_object_key", `{123:[]}`, wantDepV0DecodeErr},
			{"duplicate_packages", `{"packages":[],"packages":[]}`, "duplicate packages"},
			{"truncated_packages_value", `{"packages":`, wantDepV0DecodeErr},
			{"non_array_packages", `{"packages":{}}`, "expected packages array"},
			{"non_object_package_element", `{"packages":[123]}`, wantDepV0DecodeErr},
			{"missing_closing_bracket", `{"packages":[`, wantDepV0DecodeErr},
			{"mismatched_array_close", `{"packages":[}`, wantDepV0DecodeErr},
			{"bad_unknown_field_value", `{"packages":[],"extra":{bad}}`, wantDepV0DecodeErr},
			{"missing_closing_brace", `{"packages":[]`, wantDepV0DecodeErr},
			{"trailing_token", `{"packages":[]} 123`, "trailing"},
		} {
			_, _, _, err := parseCargoAuditableDepV0(zlibCompress(t, []byte(tc.payload)))
			require.ErrorContains(t, err, tc.wantErr, tc.name)
		}
	})
}

func TestFDONoteAlignmentFallbackAndUnpaddedEOF(t *testing.T) {
	t.Parallel()
	le := binary.LittleEndian

	fdoPayload := []byte(`{"type":"deb","name":"fdo-unpadded","version":"1.2.3"}`)
	// Build a 4-byte aligned preceding note whose namesz=5 (unaligned under 8-byte rules)
	// followed by an unpadded final FDO note at EOF (no trailing padding after descsz).
	buildUnpaddedPair := func() []byte {
		var buf bytes.Buffer
		appendNoteRecord(&buf, "ABCD", 1, []byte{1, 2, 3, 4})
		nameBytes := append([]byte(fdoNoteOwner), 0)
		_ = binary.Write(&buf, le, uint32(len(nameBytes)))
		_ = binary.Write(&buf, le, uint32(len(fdoPayload)))
		_ = binary.Write(&buf, le, ntFDOPackagingMeta)
		buf.Write(nameBytes)
		for buf.Len()%4 != 0 {
			buf.WriteByte(0)
		}
		buf.Write(fdoPayload)
		return buf.Bytes()
	}

	noteData := buildUnpaddedPair()
	elfFile := &elf.File{
		FileHeader: elf.FileHeader{ByteOrder: le},
		Progs: []*elf.Prog{
			{ProgHeader: elf.ProgHeader{
				Type:   elf.PT_NOTE,
				Off:    0,
				Filesz: uint64(len(noteData)),
				Align:  elfNoteAlign8,
			}},
		},
	}
	meta, found, err := extractFDONoteFromProgs(bytes.NewReader(noteData), uint64(len(noteData)), elfFile)
	require.NoError(t, err)
	require.True(t, found)
	require.NotNil(t, meta)
	assert.Equal(t, "fdo-unpadded", meta.Name)

	// .note.package section with sh_addralign == 8 containing 4-byte-aligned + unpadded final note.
	elfNoProgs := &elf.File{FileHeader: elf.FileHeader{ByteOrder: le}}
	secMeta, err := extractFDOPackageMetadata(bytes.NewReader(noteData), uint64(len(noteData)), elfNoProgs, map[string]boundedELFSection{
		fdoPackageSectionName: {
			secType: elf.SHT_NOTE,
			offset:  0,
			size:    uint64(len(noteData)),
			align:   elfNoteAlign8,
		},
	})
	require.NoError(t, err)
	require.NotNil(t, secMeta)
	assert.Equal(t, "fdo-unpadded", secMeta.Name)

	// PT_NOTE with p_align == 8 and 4-byte preceding note + invalid FDO JSON still fails closed.
	var badPair bytes.Buffer
	appendNoteRecord(&badPair, "ABCD", 1, []byte{1, 2, 3, 4})
	appendNoteRecord(&badPair, fdoNoteOwner, ntFDOPackagingMeta, []byte(`{invalid`))
	badData := badPair.Bytes()
	badELF := &elf.File{
		FileHeader: elf.FileHeader{ByteOrder: le},
		Progs: []*elf.Prog{
			{ProgHeader: elf.ProgHeader{
				Type:   elf.PT_NOTE,
				Off:    0,
				Filesz: uint64(len(badData)),
				Align:  elfNoteAlign8,
			}},
		},
	}
	_, found, err = extractFDONoteFromProgs(bytes.NewReader(badData), uint64(len(badData)), badELF)
	require.ErrorIs(t, err, errFDONoteInvalid)
	assert.False(t, found)
}
