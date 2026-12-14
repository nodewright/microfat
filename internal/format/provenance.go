package format

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/nodewright/microfat/internal/inputfile"
)

const (
	// StubEngineRustMinimal identifies the Rust minimal launcher stub.
	StubEngineRustMinimal = "rust-minimal"
	// StubEngineRustFull identifies the Rust full launcher stub.
	StubEngineRustFull = "rust-full"
	// StubEngineGoMinimal identifies the retired Go minimal launcher stub.
	StubEngineGoMinimal = "go-minimal"
	// StubEngineGoFull identifies the retired Go full launcher stub.
	StubEngineGoFull = "go-full"
	// StubEngineUnknown indicates no recognized stub provenance was found.
	StubEngineUnknown = "unknown"

	// MicrofatNoteOwner is the ELF PT_NOTE vendor name emitted by Rust stubs.
	MicrofatNoteOwner = "MICROFAT"
	// MicrofatStubNoteType is the PT_NOTE type identifier for stub metadata.
	MicrofatStubNoteType uint32 = 1
	// MicrofatDepsNoteType is the PT_NOTE type identifier for linked crates.
	MicrofatDepsNoteType uint32 = 2

	elfNoteHeaderBytes        = 12
	elfNoteAlignMask          = 3
	maxNoteSegmentBytes       = 1024 * 1024
	maxTotalNoteBytes         = 2 * 1024 * 1024
	elf64EhdrSize             = 64
	elf64PhdrSize             = 56
	elf64ShdrSize             = 64
	elf64MaxPhnum             = 1024
	elf64PhoffOffset          = 32
	elf64ShoffOffset          = 40
	elf64PhentsizeOffset      = 54
	elf64PhnumOffset          = 56
	elf64ShentsizeOffset      = 58
	elf64ShnumOffset          = 60
	elf64ShstrndxOffset       = 62
	elf64PhTypeEnd            = 4
	elf64PhOffStart           = 8
	elf64PhFileszStart        = 32
	elf64ShFlagsOffset        = 8
	elf64ShSizeOffset         = 32
	elf64ShLinkOffset         = 40
	elf64ShInfoOffset         = 44
	elf32EhdrSize             = 52
	elf32PhdrSize             = 32
	elf32ShdrSize             = 40
	elf32ShoffOffset          = 32
	elf32PhentsizeOffset      = 42
	elf32PhnumOffset          = 44
	elf32ShentsizeOffset      = 46
	elf32ShnumOffset          = 48
	elf32ShstrndxOffset       = 50
	elf32ShFlagsOffset        = 8
	elf32ShSizeOffset         = 20
	elf32ShLinkOffset         = 24
	elf32ShInfoOffset         = 28
	elfExtendedSentinel       = 0xffff
	maxBuildInfoPhdrs         = 4096
	maxBuildInfoShdrs         = 4096
	maxBuildInfoShstrtabBytes = 4 * 1024 * 1024
	elf64MaxOffset            = uint64(1 << 62)
	stubImplRust              = "rust"
	stubProfileMin            = "minimal"
	stubProfileFull           = "full"
	legacyGoStubPkgSuffix     = "cmd/microfat-stub"
)

// StubProvenance records structured ELF PT_NOTE metadata embedded by Rust stubs.
type StubProvenance struct {
	StubImpl     string
	Profile      string
	RustcVersion string
	TargetTriple string
	BaselineTier string
	CrateVersion string
	Commit       string
	Dependencies map[string]string
}

// Engine maps embedded Rust provenance fields to a canonical stub_engine identifier.
func (p *StubProvenance) Engine() string {
	if p == nil || p.StubImpl != stubImplRust {
		return StubEngineUnknown
	}
	switch p.Profile {
	case stubProfileMin:
		return StubEngineRustMinimal
	case stubProfileFull:
		return StubEngineRustFull
	default:
		return StubEngineUnknown
	}
}

// ReadStubProvenance reads Rust stub PT_NOTE provenance from an ELF file on disk.
func ReadStubProvenance(path string) (*StubProvenance, error) {
	f, err := inputfile.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return ReadStubProvenanceFromReader(f)
}

// ReadStubProvenanceFromReader parses MICROFAT PT_NOTE provenance records from r
// using bounded ELF64 program header reads without touching section headers or .shstrtab.
// Returns (nil, nil) if r is not a supported ELF64 image or carries no MICROFAT stub note.
func ReadStubProvenanceFromReader(r io.ReaderAt) (*StubProvenance, error) {
	phTable, order, phnum, ok := readELF64ProgramHeaderTable(r)
	if !ok {
		return nil, nil
	}

	prov := &StubProvenance{}
	hasStubNote := false
	var totalNoteBytes uint64

	for i := range int(phnum) {
		ent := phTable[i*elf64PhdrSize : (i+1)*elf64PhdrSize]
		pType := elf.ProgType(order.Uint32(ent[:elf64PhTypeEnd]))
		pOff := order.Uint64(ent[elf64PhOffStart : elf64PhOffStart+8])
		pFilesz := order.Uint64(ent[elf64PhFileszStart : elf64PhFileszStart+8])
		if pType != elf.PT_NOTE || pFilesz == 0 || pFilesz > maxNoteSegmentBytes || pOff > elf64MaxOffset {
			continue
		}
		remaining := maxTotalNoteBytes - totalNoteBytes
		if remaining == 0 {
			break
		}
		if pFilesz > remaining {
			continue
		}
		// Stream incrementally via SectionReader + LimitReader and charge every byte read
		// (even on truncated/short reads) so crafted repeated PT_NOTE headers cannot churn past 2 MiB.
		// #nosec G115 -- pOff bounded <= 1<<62 and pFilesz <= remaining <= maxTotalNoteBytes
		seg, readErr := io.ReadAll(io.LimitReader(io.NewSectionReader(r, int64(pOff), int64(pFilesz)), int64(remaining)))
		totalNoteBytes += uint64(len(seg))
		if readErr != nil || uint64(len(seg)) != pFilesz {
			continue
		}
		if parseNoteSegment(seg, order, prov) {
			hasStubNote = true
		}
	}

	if !hasStubNote {
		return nil, nil
	}
	return prov, nil
}

func readELF64ProgramHeaderTable(r io.ReaderAt) ([]byte, binary.ByteOrder, uint16, bool) {
	if r == nil {
		return nil, nil, 0, false
	}
	var ehdr [elf64EhdrSize]byte
	if _, err := readFullAt(r, ehdr[:], 0); err != nil {
		return nil, nil, 0, false
	}
	if ehdr[0] != 0x7f || ehdr[1] != 'E' || ehdr[2] != 'L' || ehdr[3] != 'F' {
		return nil, nil, 0, false
	}
	if ehdr[elf.EI_CLASS] != byte(elf.ELFCLASS64) {
		return nil, nil, 0, false
	}
	var order binary.ByteOrder
	switch ehdr[elf.EI_DATA] {
	case byte(elf.ELFDATA2LSB):
		order = binary.LittleEndian
	case byte(elf.ELFDATA2MSB):
		order = binary.BigEndian
	default:
		return nil, nil, 0, false
	}

	phoff := order.Uint64(ehdr[elf64PhoffOffset : elf64PhoffOffset+8])
	phentsize := order.Uint16(ehdr[elf64PhentsizeOffset : elf64PhentsizeOffset+2])
	phnum := order.Uint16(ehdr[elf64PhnumOffset : elf64PhnumOffset+2])
	if phnum == 0 || phnum > elf64MaxPhnum || phentsize != elf64PhdrSize || phoff > elf64MaxOffset {
		return nil, nil, 0, false
	}

	phTable := make([]byte, int(phnum)*elf64PhdrSize)
	// #nosec G115 -- phoff bounded <= 1<<62 above
	if _, err := readFullAt(r, phTable, int64(phoff)); err != nil {
		return nil, nil, 0, false
	}
	return phTable, order, phnum, true
}

func readFullAt(r io.ReaderAt, buf []byte, off int64) (int, error) {
	n, err := r.ReadAt(buf, off)
	if n == len(buf) && (err == nil || err == io.EOF) {
		return n, nil
	}
	if err == nil {
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}

// DetectStubEngine inspects path and returns the launcher engine identifier.
func DetectStubEngine(path string) string {
	f, err := inputfile.Open(path)
	if err != nil {
		return StubEngineUnknown
	}
	defer func() { _ = f.Close() }()
	return DetectStubEngineFromReader(f)
}

// StubEndOffset returns the byte offset where the launcher stub prefix ends
// and the first embedded dictionary or payload/block segment begins.
func (idx *Index) StubEndOffset(totalSize int64) (int64, error) {
	if idx == nil || totalSize <= 0 {
		return 0, errors.New("invalid binary index or size")
	}
	if idx.Version == FormatVersion3 && idx.V3 != nil {
		stubEnd, err := idx.V3.StubEndOffset()
		if err != nil || stubEnd <= 0 || stubEnd > totalSize {
			return 0, fmt.Errorf("%w: invalid stub offset in format v3 index", ErrInvalidV3Index)
		}
		return stubEnd, nil
	}

	stubEnd := totalSize
	if idx.DictionarySize > 0 && idx.DictionaryOffset < stubEnd {
		stubEnd = idx.DictionaryOffset
	}
	for _, v := range idx.Variants {
		if v.Offset < stubEnd {
			stubEnd = v.Offset
		}
	}
	if stubEnd <= 0 || stubEnd > totalSize {
		return 0, errors.New("invalid stub offset in binary index")
	}
	return stubEnd, nil
}

// ReadBuildInfoBounded preflights ELF section-header and .shstrtab bounds before invoking
// debug/buildinfo.Read so crafted SHF_COMPRESSED or oversized .shstrtab tables cannot trigger
// unbounded allocations inside stdlib debug/elf.NewFile.
func ReadBuildInfoBounded(r io.ReaderAt) (*buildinfo.BuildInfo, error) {
	if r == nil {
		return nil, errors.New("nil buildinfo reader")
	}
	var ehdr [elf64EhdrSize]byte
	n, err := r.ReadAt(ehdr[:], 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if n >= 4 && ehdr[0] == 0x7f && ehdr[1] == 'E' && ehdr[2] == 'L' && ehdr[3] == 'F' {
		if preErr := preflightELFForBuildInfo(r, ehdr[:n]); preErr != nil {
			return nil, preErr
		}
	}
	return buildinfo.Read(r)
}

// NewELFFileBounded preflights ELF program/section header and .shstrtab bounds before
// invoking stdlib debug/elf.NewFile so crafted SHF_COMPRESSED or oversized tables cannot
// trigger unbounded allocations.
func NewELFFileBounded(r io.ReaderAt) (*elf.File, error) {
	if r == nil {
		return nil, errors.New("nil ELF reader")
	}
	var ehdr [elf64EhdrSize]byte
	n, err := r.ReadAt(ehdr[:], 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if n < 4 || ehdr[0] != 0x7f || ehdr[1] != 'E' || ehdr[2] != 'L' || ehdr[3] != 'F' {
		return nil, errors.New("not an ELF binary")
	}
	if preErr := preflightELFForBuildInfo(r, ehdr[:n]); preErr != nil {
		return nil, preErr
	}
	return elf.NewFile(r)
}

type elfSectionPreflight struct {
	is64      bool
	order     binary.ByteOrder
	shoff     uint64
	phentsize uint64
	phnum     uint64
	shentsize uint64
	shnum     uint64
	shstrndx  uint64
}

func preflightELFForBuildInfo(r io.ReaderAt, ehdr []byte) error {
	if len(ehdr) < elf32EhdrSize {
		return errors.New("truncated ELF header")
	}
	var order binary.ByteOrder
	switch ehdr[elf.EI_DATA] {
	case byte(elf.ELFDATA2LSB):
		order = binary.LittleEndian
	case byte(elf.ELFDATA2MSB):
		order = binary.BigEndian
	default:
		return errors.New("unsupported ELF byte order")
	}

	var meta elfSectionPreflight
	meta.order = order
	switch ehdr[elf.EI_CLASS] {
	case byte(elf.ELFCLASS64):
		if len(ehdr) < elf64EhdrSize {
			return errors.New("truncated ELF64 header")
		}
		meta.is64 = true
		meta.shoff = order.Uint64(ehdr[elf64ShoffOffset : elf64ShoffOffset+8])
		meta.phentsize = uint64(order.Uint16(ehdr[elf64PhentsizeOffset : elf64PhentsizeOffset+2]))
		meta.phnum = uint64(order.Uint16(ehdr[elf64PhnumOffset : elf64PhnumOffset+2]))
		meta.shentsize = uint64(order.Uint16(ehdr[elf64ShentsizeOffset : elf64ShentsizeOffset+2]))
		meta.shnum = uint64(order.Uint16(ehdr[elf64ShnumOffset : elf64ShnumOffset+2]))
		meta.shstrndx = uint64(order.Uint16(ehdr[elf64ShstrndxOffset : elf64ShstrndxOffset+2]))
	case byte(elf.ELFCLASS32):
		meta.shoff = uint64(order.Uint32(ehdr[elf32ShoffOffset : elf32ShoffOffset+4]))
		meta.phentsize = uint64(order.Uint16(ehdr[elf32PhentsizeOffset : elf32PhentsizeOffset+2]))
		meta.phnum = uint64(order.Uint16(ehdr[elf32PhnumOffset : elf32PhnumOffset+2]))
		meta.shentsize = uint64(order.Uint16(ehdr[elf32ShentsizeOffset : elf32ShentsizeOffset+2]))
		meta.shnum = uint64(order.Uint16(ehdr[elf32ShnumOffset : elf32ShnumOffset+2]))
		meta.shstrndx = uint64(order.Uint16(ehdr[elf32ShstrndxOffset : elf32ShstrndxOffset+2]))
	default:
		return errors.New("unsupported ELF class")
	}
	return validateELFBuildInfoTables(r, meta)
}

func readELFSectionHeaderFields(
	r io.ReaderAt, is64 bool, order binary.ByteOrder, off uint64,
) (flags, size, link, info uint64, err error) {
	if is64 {
		var sh [elf64ShdrSize]byte
		// #nosec G115 -- caller bounds off <= elf64MaxOffset
		if _, err = readFullAt(r, sh[:], int64(off)); err != nil {
			return 0, 0, 0, 0, err
		}
		return order.Uint64(sh[elf64ShFlagsOffset : elf64ShFlagsOffset+8]),
			order.Uint64(sh[elf64ShSizeOffset : elf64ShSizeOffset+8]),
			uint64(order.Uint32(sh[elf64ShLinkOffset : elf64ShLinkOffset+4])),
			uint64(order.Uint32(sh[elf64ShInfoOffset : elf64ShInfoOffset+4])),
			nil
	}
	var sh [elf32ShdrSize]byte
	// #nosec G115 -- caller bounds off <= elf64MaxOffset
	if _, err = readFullAt(r, sh[:], int64(off)); err != nil {
		return 0, 0, 0, 0, err
	}
	return uint64(order.Uint32(sh[elf32ShFlagsOffset : elf32ShFlagsOffset+4])),
		uint64(order.Uint32(sh[elf32ShSizeOffset : elf32ShSizeOffset+4])),
		uint64(order.Uint32(sh[elf32ShLinkOffset : elf32ShLinkOffset+4])),
		uint64(order.Uint32(sh[elf32ShInfoOffset : elf32ShInfoOffset+4])),
		nil
}

func validateELFBuildInfoTables(r io.ReaderAt, meta elfSectionPreflight) error {
	wantPhsz := uint64(elf32PhdrSize)
	wantShsz := uint64(elf32ShdrSize)
	if meta.is64 {
		wantPhsz = elf64PhdrSize
		wantShsz = elf64ShdrSize
	}

	if meta.shoff != 0 {
		if meta.shentsize != wantShsz || meta.shoff > elf64MaxOffset {
			return errors.New("invalid ELF section header table")
		}
		if meta.shnum == 0 || meta.shstrndx == elfExtendedSentinel || meta.phnum == elfExtendedSentinel {
			_, sh0Size, sh0Link, sh0Info, err := readELFSectionHeaderFields(r, meta.is64, meta.order, meta.shoff)
			if err != nil {
				return fmt.Errorf("reading ELF section header 0: %w", err)
			}
			if meta.shnum == 0 {
				meta.shnum = sh0Size
			}
			if meta.shstrndx == elfExtendedSentinel {
				meta.shstrndx = sh0Link
			}
			if meta.phnum == elfExtendedSentinel {
				meta.phnum = sh0Info
			}
		}
	}

	if meta.phnum > maxBuildInfoPhdrs {
		return fmt.Errorf("ELF program header count %d exceeds limit %d", meta.phnum, maxBuildInfoPhdrs)
	}
	if meta.phnum > 0 && meta.phentsize != wantPhsz {
		return fmt.Errorf("invalid ELF program header entry size %d (expected %d)", meta.phentsize, wantPhsz)
	}
	if meta.shoff == 0 {
		return nil
	}
	if meta.shnum > maxBuildInfoShdrs {
		return fmt.Errorf("ELF section header count %d exceeds limit %d", meta.shnum, maxBuildInfoShdrs)
	}
	if meta.shnum == 0 || meta.shstrndx == 0 || meta.shstrndx >= meta.shnum {
		return nil
	}
	strOff := meta.shoff + meta.shstrndx*wantShsz
	if strOff > elf64MaxOffset {
		return errors.New("ELF .shstrtab header offset overflow")
	}
	shFlags, shSize, _, _, err := readELFSectionHeaderFields(r, meta.is64, meta.order, strOff)
	if err != nil {
		return fmt.Errorf("reading ELF .shstrtab header: %w", err)
	}
	if shFlags&uint64(elf.SHF_COMPRESSED) != 0 {
		return errors.New("compressed ELF .shstrtab section is disallowed")
	}
	if shSize > maxBuildInfoShstrtabBytes {
		return fmt.Errorf("ELF .shstrtab size %d exceeds limit %d", shSize, maxBuildInfoShstrtabBytes)
	}
	return nil
}

// DetectStubEngineFromReader inspects r and returns rust-minimal, rust-full,
// go-minimal, go-full, or unknown.
func DetectStubEngineFromReader(r io.ReaderAt) string {
	if r == nil {
		return StubEngineUnknown
	}
	if prov, err := ReadStubProvenanceFromReader(r); err == nil && prov != nil {
		if engine := prov.Engine(); engine != StubEngineUnknown {
			return engine
		}
	}
	if bi, err := ReadBuildInfoBounded(r); err == nil && bi != nil {
		return DetectGoBuildInfoEngine(bi)
	}
	return StubEngineUnknown
}

// DetectGoBuildInfoEngine infers the Go launcher stub engine identifier from parsed Go buildinfo.
func DetectGoBuildInfoEngine(bi *buildinfo.BuildInfo) string {
	if bi == nil || !strings.HasSuffix(bi.Path, legacyGoStubPkgSuffix) {
		return StubEngineUnknown
	}
	for _, setting := range bi.Settings {
		if setting.Key == "-tags" {
			for tag := range strings.SplitSeq(setting.Value, ",") {
				if strings.TrimSpace(tag) == stubProfileMin {
					return StubEngineGoMinimal
				}
			}
		}
	}
	return StubEngineGoFull
}

func detectGoBuildInfoEngine(bi *buildinfo.BuildInfo) string {
	return DetectGoBuildInfoEngine(bi)
}

func alignUp4(n uint32) (int, bool) {
	sum := uint64(n) + elfNoteAlignMask
	aligned := sum &^ elfNoteAlignMask
	if aligned > uint64(maxNoteSegmentBytes) {
		return 0, false
	}
	return int(aligned), true
}

func parseNoteSegment(seg []byte, order binary.ByteOrder, prov *StubProvenance) bool {
	hasStubNote := false
	pos := 0
	for pos < len(seg) {
		if len(seg)-pos < elfNoteHeaderBytes {
			return hasStubNote
		}
		nameSize := order.Uint32(seg[pos : pos+4])
		descSize := order.Uint32(seg[pos+4 : pos+8])
		noteType := order.Uint32(seg[pos+8 : pos+12])
		pos += elfNoteHeaderBytes

		namePadded, ok := alignUp4(nameSize)
		if !ok || namePadded > len(seg)-pos || int(nameSize) > namePadded {
			return hasStubNote
		}
		rawName := seg[pos : pos+int(nameSize)]
		pos += namePadded

		descPadded, ok := alignUp4(descSize)
		if !ok || descPadded > len(seg)-pos || int(descSize) > descPadded {
			return hasStubNote
		}
		rawDesc := seg[pos : pos+int(descSize)]
		pos += descPadded

		owner := string(bytes.TrimRight(rawName, "\x00"))
		if owner != MicrofatNoteOwner {
			continue
		}
		desc := string(bytes.TrimRight(rawDesc, "\x00"))
		switch noteType {
		case MicrofatStubNoteType:
			applyStubNote(desc, prov)
			hasStubNote = true
		case MicrofatDepsNoteType:
			applyDepsNote(desc, prov)
		}
	}
	return hasStubNote
}

func applyStubNote(desc string, prov *StubProvenance) {
	for line := range strings.SplitSeq(desc, "\n") {
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "stub_impl":
			prov.StubImpl = value
		case "profile":
			prov.Profile = value
		case "rustc_version":
			prov.RustcVersion = value
		case "target_triple":
			prov.TargetTriple = value
		case "baseline_tier":
			prov.BaselineTier = value
		case "crate_version":
			prov.CrateVersion = value
		case "commit":
			prov.Commit = value
		}
	}
}

func applyDepsNote(desc string, prov *StubProvenance) {
	if prov.Dependencies == nil {
		prov.Dependencies = make(map[string]string)
	}
	for line := range strings.SplitSeq(desc, "\n") {
		if line == "" {
			continue
		}
		name, version, ok := strings.Cut(line, "=")
		if !ok || name == "" || version == "" {
			continue
		}
		prov.Dependencies[name] = version
	}
}

// FormatStubProvenanceSettings formats Rust stub metadata for build-settings diagnostics.
func FormatStubProvenanceSettings(prov *StubProvenance) string {
	if prov == nil {
		return ""
	}
	return fmt.Sprintf(
		"stub_impl=%s\nprofile=%s\nrustc_version=%s\ntarget_triple=%s\nbaseline_tier=%s\ncrate_version=%s\ncommit=%s\n",
		prov.StubImpl, prov.Profile, prov.RustcVersion, prov.TargetTriple, prov.BaselineTier, prov.CrateVersion, prov.Commit,
	)
}
