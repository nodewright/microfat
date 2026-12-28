package pack

import (
	"bytes"
	"cmp"
	"compress/zlib"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxDepV0CompressedBytes   = 1 * 1024 * 1024
	maxDepV0DecompressedBytes = 4 * 1024 * 1024
	maxDepV0Packages          = 8192
	maxFDONoteBytes           = 64 * 1024
	maxELFShstrtabBytes       = 1 * 1024 * 1024
	maxELFSectionHeaders      = 4096

	elf64EhdrBytes    = 64
	elf64ShdrBytes    = 64
	elf64ShoffOff     = 40
	elf64ShentsizeOff = 58
	elf64ShnumOff     = 60
	elf64ShstrndxOff  = 62
	elf64ShNameEnd    = 4
	elf64ShTypeOff    = 4
	elf64ShTypeEnd    = 8
	elf64ShOffOff     = 24
	elf64ShSizeOff    = 32
	elf64ShAlignOff   = 48
	elf64FieldUint64  = 8
	elf64FieldUint16  = 2
	elfExtendedShnum  = 0
	elfExtendedStrndx = 0xffff

	fdoNoteOwner          = "FDO"
	ntFDOPackagingMeta    = uint32(0xcafe1a7e)
	depV0SectionName      = ".dep-v0"
	fdoPackageSectionName = ".note.package"
)

var errFDONoteInvalid = errors.New("invalid FDO packaging metadata note")

// FDOPackageMetadata captures standard Linux NT_FDO_PACKAGING_METADATA (.note.package) fields.
type FDOPackageMetadata struct {
	Type         string `json:"type,omitempty"`
	Name         string `json:"name,omitempty"`
	Version      string `json:"version,omitempty"`
	OS           string `json:"os,omitempty"`
	OSVersion    string `json:"osVersion,omitempty"`
	Architecture string `json:"architecture,omitempty"`
	BuildID      string `json:"buildId,omitempty"`
}

type depV0Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Source  string `json:"source"`
	Kind    string `json:"kind"`
	Root    bool   `json:"root"`
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func hasWhitespace(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

func decodeStrictJSON(raw []byte, dst any) error {
	if !utf8.Valid(raw) {
		return errors.New("metadata payload is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func parseCargoAuditableDepV0(compressed []byte) (rootName, rootVersion string, deps []CrateDep, err error) {
	if len(compressed) == 0 {
		return "", "", nil, errors.New("empty cargo-auditable .dep-v0 section")
	}
	if len(compressed) > maxDepV0CompressedBytes {
		return "", "", nil, fmt.Errorf("cargo-auditable .dep-v0 compressed size %d exceeds %d bytes",
			len(compressed), maxDepV0CompressedBytes)
	}

	zr, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return "", "", nil, fmt.Errorf("opening .dep-v0 zlib stream: %w", err)
	}
	defer func() { _ = zr.Close() }()

	raw, err := io.ReadAll(io.LimitReader(zr, maxDepV0DecompressedBytes+1))
	if err != nil {
		return "", "", nil, fmt.Errorf("decompressing .dep-v0 stream: %w", err)
	}
	if len(raw) > maxDepV0DecompressedBytes {
		return "", "", nil, fmt.Errorf("cargo-auditable .dep-v0 decompressed payload exceeds %d bytes",
			maxDepV0DecompressedBytes)
	}

	return decodeDepV0Packages(raw)
}

func decodeDepV0Packages(raw []byte) (rootName, rootVersion string, deps []CrateDep, err error) {
	if !utf8.Valid(raw) {
		return "", "", nil, errors.New("decoding .dep-v0 JSON: metadata payload is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return "", "", nil, fmt.Errorf("decoding .dep-v0 JSON: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return "", "", nil, fmt.Errorf("decoding .dep-v0 JSON: expected object, got %T", tok)
	}

	sawPackagesKey := false
	hasPackagesArray := false
	for dec.More() {
		keyTok, keyErr := dec.Token()
		if keyErr != nil {
			return "", "", nil, fmt.Errorf("decoding .dep-v0 JSON: %w", keyErr)
		}
		key, ok := keyTok.(string)
		if !ok {
			return "", "", nil, fmt.Errorf("decoding .dep-v0 JSON: expected string key, got %T", keyTok)
		}
		if key != "packages" {
			var discard json.RawMessage
			if decErr := dec.Decode(&discard); decErr != nil {
				return "", "", nil, fmt.Errorf("decoding .dep-v0 JSON: %w", decErr)
			}
			continue
		}
		if sawPackagesKey {
			return "", "", nil, errors.New("decoding .dep-v0 JSON: duplicate packages field")
		}
		sawPackagesKey = true
		var arrErr error
		rootName, rootVersion, deps, hasPackagesArray, arrErr = decodeDepV0PackageArray(dec)
		if arrErr != nil {
			return "", "", nil, arrErr
		}
	}

	endTok, err := dec.Token()
	if err != nil {
		return "", "", nil, fmt.Errorf("decoding .dep-v0 JSON: %w", err)
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return "", "", nil, fmt.Errorf("decoding .dep-v0 JSON: expected closing object brace, got %T", endTok)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return "", "", nil, errors.New("decoding .dep-v0 JSON: unexpected trailing JSON data")
	}
	if !hasPackagesArray {
		return "", "", nil, errors.New("cargo-auditable .dep-v0 missing packages array")
	}
	return rootName, rootVersion, deps, nil
}

func decodeDepV0PackageArray(dec *json.Decoder) (rootName, rootVersion string, deps []CrateDep, hasArray bool, err error) {
	tok, err := dec.Token()
	if err != nil {
		return "", "", nil, false, fmt.Errorf("decoding .dep-v0 JSON: %w", err)
	}
	if tok == nil {
		return "", "", nil, false, nil
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return "", "", nil, false, fmt.Errorf("decoding .dep-v0 JSON: expected packages array, got %T", tok)
	}

	seen := make(map[CrateDep]struct{})
	deps = make([]CrateDep, 0)
	pkgCount := 0
	for dec.More() {
		if pkgCount >= maxDepV0Packages {
			return "", "", nil, false, fmt.Errorf("cargo-auditable .dep-v0 package count exceeds %d", maxDepV0Packages)
		}
		pkgCount++

		var pkg depV0Package
		if decErr := dec.Decode(&pkg); decErr != nil {
			return "", "", nil, false, fmt.Errorf("decoding .dep-v0 JSON: %w", decErr)
		}
		if valErr := validateDepV0Package(pkg); valErr != nil {
			return "", "", nil, false, valErr
		}
		if pkg.Root {
			if rootName == "" {
				rootName = pkg.Name
				rootVersion = pkg.Version
			}
			continue
		}
		dep := CrateDep{Name: pkg.Name, Version: pkg.Version, Source: pkg.Source, Kind: pkg.Kind}
		if _, dup := seen[dep]; dup {
			continue
		}
		seen[dep] = struct{}{}
		deps = append(deps, dep)
	}

	endTok, err := dec.Token()
	if err != nil {
		return "", "", nil, false, fmt.Errorf("decoding .dep-v0 JSON: %w", err)
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != ']' {
		return "", "", nil, false, fmt.Errorf("decoding .dep-v0 JSON: expected closing array bracket, got %T", endTok)
	}
	slices.SortFunc(deps, compareCrateDep)
	return rootName, rootVersion, deps, true, nil
}

func validateDepV0Package(pkg depV0Package) error {
	if strings.TrimSpace(pkg.Name) == "" || strings.TrimSpace(pkg.Version) == "" {
		return errors.New("cargo-auditable .dep-v0 package has empty name or version")
	}
	if hasControlChar(pkg.Name) || hasControlChar(pkg.Version) ||
		hasControlChar(pkg.Source) || hasControlChar(pkg.Kind) {
		return errors.New("cargo-auditable .dep-v0 package contains control characters")
	}
	if hasWhitespace(pkg.Name) || hasWhitespace(pkg.Version) {
		return errors.New("cargo-auditable .dep-v0 package contains whitespace in name or version")
	}
	return nil
}

func compareCrateDep(a, b CrateDep) int {
	if c := cmp.Compare(a.Name, b.Name); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Version, b.Version); c != 0 {
		return c
	}
	if c := cmp.Compare(a.Source, b.Source); c != 0 {
		return c
	}
	return cmp.Compare(a.Kind, b.Kind)
}

func parseFDOPackageNoteJSON(desc []byte) (*FDOPackageMetadata, error) {
	trimmed := bytes.TrimRight(desc, "\x00")
	if len(trimmed) == 0 {
		return nil, errors.New("empty FDO packaging metadata note")
	}
	if len(trimmed) > maxFDONoteBytes {
		return nil, fmt.Errorf("FDO packaging metadata note size %d exceeds %d bytes", len(trimmed), maxFDONoteBytes)
	}

	var meta FDOPackageMetadata
	if err := decodeStrictJSON(trimmed, &meta); err != nil {
		return nil, fmt.Errorf("decoding FDO packaging metadata JSON: %w", err)
	}
	for _, val := range []string{meta.Type, meta.Name, meta.Version, meta.OS, meta.OSVersion, meta.Architecture, meta.BuildID} {
		if hasControlChar(val) {
			return nil, errors.New("FDO packaging metadata contains control characters")
		}
	}
	if strings.TrimSpace(meta.Name) == "" && strings.TrimSpace(meta.Type) == "" {
		return nil, errors.New("FDO packaging metadata requires non-empty name or type")
	}
	return &meta, nil
}

type variantRustFDOResult struct {
	depRootName string
	depRootVer  string
	rustDeps    []CrateDep
	hasRustDeps bool
	rustErr     error
	fdo         *FDOPackageMetadata
	fdoErr      error
}

type boundedELFSection struct {
	secType elf.SectionType
	offset  uint64
	size    uint64
	align   uint64
}

func readBoundedNamedSections(
	r io.ReaderAt,
	fileSize uint64,
	order binary.ByteOrder,
	targets ...string,
) map[string]boundedELFSection {
	if fileSize < elf64EhdrBytes {
		return nil
	}
	ehdr, err := readExactAt(r, 0, elf64EhdrBytes)
	if err != nil {
		return nil
	}
	shoff := order.Uint64(ehdr[elf64ShoffOff : elf64ShoffOff+elf64FieldUint64])
	shentsize := uint64(order.Uint16(ehdr[elf64ShentsizeOff : elf64ShentsizeOff+elf64FieldUint16]))
	shnum := uint64(order.Uint16(ehdr[elf64ShnumOff : elf64ShnumOff+elf64FieldUint16]))
	shstrndx := uint64(order.Uint16(ehdr[elf64ShstrndxOff : elf64ShstrndxOff+elf64FieldUint16]))
	if shoff == 0 || shentsize != elf64ShdrBytes || shnum == elfExtendedShnum || shnum > maxELFSectionHeaders {
		return nil
	}
	if shstrndx == 0 || shstrndx >= shnum || shstrndx == elfExtendedStrndx {
		return nil
	}
	tableBytes := shnum * shentsize
	if shoff > fileSize || tableBytes > fileSize-shoff {
		return nil
	}
	shTable, err := readExactAt(r, shoff, tableBytes)
	if err != nil {
		return nil
	}
	strHdr := shTable[shstrndx*elf64ShdrBytes : (shstrndx+1)*elf64ShdrBytes]
	if elf.SectionType(order.Uint32(strHdr[elf64ShTypeOff:elf64ShTypeEnd])) != elf.SHT_STRTAB {
		return nil
	}
	strOff := order.Uint64(strHdr[elf64ShOffOff : elf64ShOffOff+elf64FieldUint64])
	strSize := order.Uint64(strHdr[elf64ShSizeOff : elf64ShSizeOff+elf64FieldUint64])
	if strSize == 0 || strSize > maxELFShstrtabBytes || strOff > fileSize || strSize > fileSize-strOff {
		return nil
	}
	shstrtab, err := readExactAt(r, strOff, strSize)
	if err != nil {
		return nil
	}

	want := make(map[string]struct{}, len(targets))
	for _, t := range targets {
		want[t] = struct{}{}
	}
	found := make(map[string]boundedELFSection, len(targets))
	for i := range shnum {
		ent := shTable[i*elf64ShdrBytes : (i+1)*elf64ShdrBytes]
		nameIdx := uint64(order.Uint32(ent[0:elf64ShNameEnd]))
		if nameIdx >= strSize {
			continue
		}
		tail := shstrtab[nameIdx:]
		nul := bytes.IndexByte(tail, 0)
		if nul < 0 {
			continue
		}
		name := string(tail[:nul])
		if _, ok := want[name]; !ok {
			continue
		}
		if _, exists := found[name]; exists {
			continue
		}
		found[name] = boundedELFSection{
			secType: elf.SectionType(order.Uint32(ent[elf64ShTypeOff:elf64ShTypeEnd])),
			offset:  order.Uint64(ent[elf64ShOffOff : elf64ShOffOff+elf64FieldUint64]),
			size:    order.Uint64(ent[elf64ShSizeOff : elf64ShSizeOff+elf64FieldUint64]),
			align:   order.Uint64(ent[elf64ShAlignOff : elf64ShAlignOff+elf64FieldUint64]),
		}
	}
	return found
}

func extractVariantRustAndFDOMetadata(r io.ReaderAt, fileSize int64) variantRustFDOResult {
	if r == nil || fileSize <= 0 {
		return variantRustFDOResult{}
	}
	unsignedSize := uint64(fileSize) // #nosec G115 -- checked fileSize > 0 above.
	elfFile, err := readExecutableELFReaderAt(r, unsignedSize)
	if err != nil {
		return variantRustFDOResult{}
	}

	sections := readBoundedNamedSections(r, unsignedSize, elfFile.ByteOrder, depV0SectionName, fdoPackageSectionName)
	var out variantRustFDOResult
	if sec, ok := sections[depV0SectionName]; ok && sec.secType != elf.SHT_NOBITS {
		out.depRootName, out.depRootVer, out.rustDeps, out.hasRustDeps, out.rustErr =
			extractDepV0Section(r, unsignedSize, sec)
	}
	out.fdo, out.fdoErr = extractFDOPackageMetadata(r, unsignedSize, elfFile, sections)
	return out
}

func extractDepV0Section(
	r io.ReaderAt,
	fileSize uint64,
	sec boundedELFSection,
) (rootName, rootVer string, deps []CrateDep, present bool, err error) {
	if sec.size > maxDepV0CompressedBytes {
		return "", "", nil, false, fmt.Errorf("section %s size %d exceeds %d bytes",
			depV0SectionName, sec.size, maxDepV0CompressedBytes)
	}
	if sec.offset > fileSize || sec.size > fileSize-sec.offset {
		return "", "", nil, false, fmt.Errorf("section %s (%d+%d) exceeds file size %d",
			depV0SectionName, sec.offset, sec.size, fileSize)
	}
	raw, readErr := readExactAt(r, sec.offset, sec.size)
	if readErr != nil {
		return "", "", nil, false, fmt.Errorf("reading section %s: %w", depV0SectionName, readErr)
	}
	rootName, rootVer, deps, parseErr := parseCargoAuditableDepV0(raw)
	if parseErr != nil {
		return "", "", nil, false, parseErr
	}
	return rootName, rootVer, deps, true, nil
}

func extractFDOPackageMetadata(
	r io.ReaderAt,
	fileSize uint64,
	f *elf.File,
	sections map[string]boundedELFSection,
) (*FDOPackageMetadata, error) {
	meta, found, err := extractFDONoteFromProgs(r, fileSize, f)
	if err != nil || found {
		return meta, err
	}
	sec, ok := sections[fdoPackageSectionName]
	if !ok || sec.secType != elf.SHT_NOTE || sec.size == 0 {
		return nil, nil
	}
	if sec.size > maxFDONoteBytes {
		return nil, fmt.Errorf("section %s size %d exceeds %d bytes", fdoPackageSectionName, sec.size, maxFDONoteBytes)
	}
	if sec.offset > fileSize || sec.size > fileSize-sec.offset {
		return nil, fmt.Errorf("section %s (%d+%d) exceeds file size %d",
			fdoPackageSectionName, sec.offset, sec.size, fileSize)
	}
	data, readErr := readExactAt(r, sec.offset, sec.size)
	if readErr != nil {
		return nil, fmt.Errorf("reading section %s: %w", fdoPackageSectionName, readErr)
	}
	meta, _, err = parseELFNoteWithAlignFallback(sec.align, errFDONoteInvalid, func(align uint64) (*FDOPackageMetadata, bool, error) {
		return parseFDONoteSegment(data, f.ByteOrder, align)
	})
	return meta, err
}

func extractFDONoteFromProgs(r io.ReaderAt, fileSize uint64, f *elf.File) (*FDOPackageMetadata, bool, error) {
	var totalBytes uint64
	for _, p := range f.Progs {
		if p.Type != elf.PT_NOTE || p.Filesz == 0 {
			continue
		}
		if p.Off > fileSize || p.Filesz > fileSize-p.Off {
			continue
		}
		if p.Filesz > maxVariantNoteSegmentBytes || p.Filesz > maxVariantTotalNoteBytes-totalBytes {
			continue
		}
		totalBytes += p.Filesz
		data, err := readExactAt(r, p.Off, p.Filesz)
		if err != nil {
			continue
		}
		meta, found, err := parseELFNoteWithAlignFallback(
			p.Align,
			errFDONoteInvalid,
			func(align uint64) (*FDOPackageMetadata, bool, error) {
				return parseFDONoteSegment(data, f.ByteOrder, align)
			},
		)
		if found {
			return meta, true, nil
		}
		if errors.Is(err, errFDONoteInvalid) {
			return nil, false, err
		}
		// Unrelated PT_NOTE framing errors must not abort scanning later segments or .note.package.
	}
	return nil, false, nil
}

func parseFDONoteSegment(data []byte, order binary.ByteOrder, pAlign uint64) (*FDOPackageMetadata, bool, error) {
	var parsed *FDOPackageMetadata
	found := false
	err := iterateELFNotes(data, order, pAlign, func(owner string, noteType uint32, desc []byte) (bool, error) {
		if owner == fdoNoteOwner && noteType == ntFDOPackagingMeta {
			meta, pErr := parseFDOPackageNoteJSON(desc)
			if pErr != nil {
				return false, fmt.Errorf("%w: %w", errFDONoteInvalid, pErr)
			}
			parsed = meta
			found = true
			return true, nil
		}
		return false, nil
	})
	if err != nil {
		return nil, false, err
	}
	return parsed, found, nil
}
