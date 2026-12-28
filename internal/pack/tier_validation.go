package pack

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"strings"
	"unicode/utf8"

	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/microarch"
)

const (
	goBuildInfoTargetArchKey = "GOARCH"
	goBuildInfoAMD64Key      = "GOAMD64"
	goBuildInfoARM64Key      = "GOARM64"
	defaultAMD64BuildTier    = "v1"
	defaultARM64BuildTier    = "v8.0"

	microfatStubNoteName    = "MICROFAT"
	microfatStubNoteType    = uint32(1)
	maxStubNoteSegmentBytes = 4 * 1024
	elfNoteHeaderSize       = 12
	elfNoteAlign            = 4
	elfNoteAlign8           = 8
	elfNoteKVParts          = 2

	gnuNoteOwner               = "GNU"
	ntGNUPropertyType0         = uint32(5)
	gnuPropertyX86ISA1Needed   = uint32(0xc0008002)
	gnuPropX86ISA1NeededBase   = uint32(1 << 0)
	gnuPropX86ISA1NeededV2     = uint32(1 << 1)
	gnuPropX86ISA1NeededV3     = uint32(1 << 2)
	gnuPropX86ISA1NeededV4     = uint32(1 << 3)
	gnuPropX86ISA1KnownMask    = uint32(0x0f)
	gnuPropHeaderSize          = 8
	gnuPropX86ISA1DataSize     = 4
	gnuPropTypeFieldEnd        = 4
	elfNoteNameszEnd           = 4
	elfNoteDescszEnd           = 8
	maxVariantNoteSegmentBytes = 1024 * 1024
	maxVariantTotalNoteBytes   = 2 * 1024 * 1024
)

// TierValidationOptions configures microarchitecture tier validation for ELF variants.
type TierValidationOptions struct {
	AllowMismatch         bool
	EmitAbsentNoteWarning bool
	Warn                  WarnFunc
}

var (
	errMicrofatNoteInvalid = errors.New("invalid MICROFAT stub provenance note")
	errGNUPropNoteInvalid  = errors.New("invalid GNU property note")
)

var validARM64BuildTiers = map[string]struct{}{
	"v8.0": {}, "v8.1": {}, "v8.2": {}, "v8.3": {}, "v8.4": {},
	"v8.5": {}, "v8.6": {}, "v8.7": {}, "v8.8": {}, "v8.9": {},
	"v9.0": {}, "v9.1": {}, "v9.2": {}, "v9.3": {}, "v9.4": {}, "v9.5": {},
}

func emitTierWarn(warn WarnFunc, formatStr string, args ...any) {
	if warn != nil {
		warn(formatStr, args...)
	}
}

// ValidateELFVariantTier verifies that the ELF binary at path is compatible with declaredLevel for targetArch.
func ValidateELFVariantTier(declaredLevel, path, targetArch string, opts TierValidationOptions) error {
	return validateVariantMicroarchTierWithOpener(declaredLevel, path, targetArch, opts, openBoundedReaderAt)
}

func validateInputMicroarchTiers(opts *Options, levels []string) error {
	tierOpts := TierValidationOptions{
		AllowMismatch:         opts.AllowTierMismatch,
		EmitAbsentNoteWarning: true,
		Warn:                  opts.warnf,
	}
	for _, lvl := range levels {
		if err := validateVariantMicroarchTierWithOpener(
			lvl, opts.Variants[lvl], opts.TargetArch, tierOpts, opts.openVariantBoundedReaderAt,
		); err != nil {
			return err
		}
	}
	return validateStubMicroarchTierWithOptions(opts.StubPath, opts.TargetArch, levels, opts.AllowTierMismatch, opts.warnf)
}

func validateVariantMicroarchTier(declaredLevel, path, targetArch string) error {
	return ValidateELFVariantTier(declaredLevel, path, targetArch, TierValidationOptions{})
}

func validateVariantMicroarchTierWithOpener(
	declaredLevel, path, targetArch string,
	opts TierValidationOptions,
	opener func(string, int64) (*os.File, int64, error),
) error {
	f, size, err := opener(path, format.MaxPayloadSize)
	if err != nil {
		return fmt.Errorf("%w: reading variant %s: %w", ErrInvalidELF, declaredLevel, err)
	}
	defer func() { _ = f.Close() }()

	unsignedSize := uint64(size) // #nosec G115 -- opener guarantees 0 < size <= MaxPayloadSize.
	elfFile, err := readExecutableELFReaderAt(f, unsignedSize)
	if err != nil {
		return fmt.Errorf("%w: reading variant %s ELF: %w", ErrInvalidELF, declaredLevel, err)
	}
	info, err := extractGoBuildInfoReaderAt(f, unsignedSize, elfFile)
	if err != nil {
		return fmt.Errorf("%w: inspecting variant %s buildinfo: %w", ErrInvalidELF, declaredLevel, err)
	}
	expectedTier := format.NormalizeVariant(declaredLevel)
	if info == nil {
		if canonicalArch(targetArch) != microarch.ArchAMD64 {
			return nil
		}
		return validateVariantX86GNUPropertyTier(f, unsignedSize, elfFile, declaredLevel, expectedTier, path, opts)
	}
	actualTier, extraLSE, extraCrypto, err := extractGoTierFromBuildInfo(info, targetArch)
	if err != nil {
		return fmt.Errorf("%w: variant %s: %w", ErrInvalidELF, declaredLevel, err)
	}
	if actualTier != expectedTier || extraLSE || extraCrypto {
		if opts.AllowMismatch {
			emitTierWarn(opts.Warn,
				"[OVERRIDDEN] variant %s declared as %s was compiled for %s (extra_lse=%t, extra_crypto=%t)",
				EscapeMetadata(declaredLevel), expectedTier, actualTier, extraLSE, extraCrypto)
			return nil
		}
		return fmt.Errorf("%w: variant %s declared as %s was compiled for %s (extra_lse=%t, extra_crypto=%t)",
			ErrInvalidELF, declaredLevel, expectedTier, actualTier, extraLSE, extraCrypto)
	}
	return nil
}

func validateVariantX86GNUPropertyTier(
	r readAtSizer,
	fileSize uint64,
	f *elf.File,
	declaredLevel, expectedTier, path string,
	opts TierValidationOptions,
) error {
	mask, found, err := extractX86ISA1NeededReaderAt(r, fileSize, f)
	if err != nil {
		return fmt.Errorf("%w: inspecting variant %s NT_GNU_PROPERTY_TYPE_0: %w", ErrInvalidELF, declaredLevel, err)
	}
	if !found {
		if opts.EmitAbsentNoteWarning {
			emitTierWarn(opts.Warn,
				"variant %s (%s) has no NT_GNU_PROPERTY_TYPE_0 x86 ISA tier note; "+
					"declared tier %s could not be verified from ELF metadata",
				EscapeMetadata(declaredLevel), EscapeMetadata(path), expectedTier)
		}
		return nil
	}
	if mask&^gnuPropX86ISA1KnownMask != 0 {
		if opts.AllowMismatch {
			emitTierWarn(opts.Warn,
				"[OVERRIDDEN] variant %s (%s) declared as %s has unknown NT_GNU_PROPERTY_TYPE_0 x86 ISA mask 0x%x",
				EscapeMetadata(declaredLevel), EscapeMetadata(path), expectedTier, mask)
			return nil
		}
		return fmt.Errorf("%w: variant %s declared as %s has unknown NT_GNU_PROPERTY_TYPE_0 x86 ISA mask 0x%x",
			ErrInvalidELF, declaredLevel, expectedTier, mask)
	}
	reqTier := highestX86ISA1Tier(mask)
	if !microarch.TierSatisfies(microarch.ArchAMD64, reqTier, expectedTier) {
		if opts.AllowMismatch {
			emitTierWarn(opts.Warn,
				"[OVERRIDDEN] variant %s declared as %s requires x86-64 %s per NT_GNU_PROPERTY_TYPE_0",
				EscapeMetadata(declaredLevel), expectedTier, reqTier)
			return nil
		}
		return fmt.Errorf("%w: variant %s declared as %s requires x86-64 %s per NT_GNU_PROPERTY_TYPE_0",
			ErrInvalidELF, declaredLevel, expectedTier, reqTier)
	}
	return nil
}

func validateStubMicroarchTier(stubPath, targetArch string, levels []string) error {
	return validateStubMicroarchTierWithOptions(stubPath, targetArch, levels, false, nil)
}

func validateStubMicroarchTierWithOptions(
	stubPath, targetArch string,
	levels []string,
	allowMismatch bool,
	warn WarnFunc,
) error {
	f, size, err := openBoundedReaderAt(stubPath, format.MaxPayloadSize)
	if err != nil {
		return fmt.Errorf("%w: reading stub %s: %w", ErrInvalidELF, stubPath, err)
	}
	defer func() { _ = f.Close() }()

	unsignedSize := uint64(size) // #nosec G115 -- openBoundedReaderAt guarantees 0 < size <= MaxPayloadSize.
	elfFile, err := readExecutableELFReaderAt(f, unsignedSize)
	if err != nil {
		return fmt.Errorf("%w: reading stub ELF: %w", ErrInvalidELF, err)
	}
	info, err := extractGoBuildInfoReaderAt(f, unsignedSize, elfFile)
	if err != nil {
		return fmt.Errorf("%w: inspecting stub buildinfo: %w", ErrInvalidELF, err)
	}
	if info != nil {
		return validateGoStubBuildInfoTier(info, targetArch, levels, allowMismatch, warn)
	}

	kv, found, err := extractMicrofatStubNoteReaderAt(f, unsignedSize, elfFile)
	if err != nil {
		return fmt.Errorf("%w: inspecting stub provenance note: %w", ErrInvalidELF, err)
	}
	if found {
		if err := validateStubNoteCompatibility(kv, targetArch, levels, allowMismatch, warn); err != nil {
			return err
		}
	}
	if canonicalArch(targetArch) == microarch.ArchAMD64 {
		return validateStubX86GNUPropertyTier(f, unsignedSize, elfFile, levels, allowMismatch, warn)
	}
	return nil
}

func validateStubX86GNUPropertyTier(
	r readAtSizer,
	fileSize uint64,
	f *elf.File,
	levels []string,
	allowMismatch bool,
	warn WarnFunc,
) error {
	mask, found, err := extractX86ISA1NeededReaderAt(r, fileSize, f)
	if err != nil {
		return fmt.Errorf("%w: inspecting stub NT_GNU_PROPERTY_TYPE_0: %w", ErrInvalidELF, err)
	}
	if !found {
		return nil
	}
	if mask&^gnuPropX86ISA1KnownMask != 0 {
		if allowMismatch {
			emitTierWarn(warn, "[OVERRIDDEN] launcher stub has unknown NT_GNU_PROPERTY_TYPE_0 x86 ISA mask 0x%x", mask)
			return nil
		}
		return fmt.Errorf("%w: launcher stub has unknown NT_GNU_PROPERTY_TYPE_0 x86 ISA mask 0x%x", ErrInvalidELF, mask)
	}
	reqTier := highestX86ISA1Tier(mask)
	for _, lvl := range levels {
		if !microarch.TierSatisfies(microarch.ArchAMD64, reqTier, lvl) {
			if allowMismatch {
				emitTierWarn(warn,
					"[OVERRIDDEN] launcher stub requires x86-64 %s per NT_GNU_PROPERTY_TYPE_0, "+
						"incompatible with embedded variant %s",
					reqTier, EscapeMetadata(lvl))
				continue
			}
			return fmt.Errorf(
				"%w: launcher stub requires x86-64 %s per NT_GNU_PROPERTY_TYPE_0, incompatible with embedded variant %s",
				ErrInvalidELF, reqTier, lvl)
		}
	}
	return nil
}

func validateGoStubBuildInfoTier(
	info *debug.BuildInfo,
	targetArch string,
	levels []string,
	allowMismatch bool,
	warn WarnFunc,
) error {
	stubTier, extraLSE, extraCrypto, err := extractGoTierFromBuildInfo(info, targetArch)
	if err != nil {
		return fmt.Errorf("%w: launcher stub: %w", ErrInvalidELF, err)
	}
	if extraCrypto {
		if !allowMismatch {
			return fmt.Errorf("%w: launcher stub compiled with optional crypto feature is not guaranteed by standard %s tiers",
				ErrInvalidELF, targetArch)
		}
		emitTierWarn(warn,
			"[OVERRIDDEN] launcher stub compiled with optional crypto feature is not guaranteed by standard %s tiers",
			EscapeMetadata(targetArch))
	}
	effectiveReq := stubTier
	if extraLSE && stubTier == microarch.ARM64v8_0 {
		// v8.0+lse requires hardware LSE atomics, which v8.0 does not guarantee; v8.1+ and v9.x all require LSE.
		effectiveReq = microarch.ARM64v8_1
	}
	for _, lvl := range levels {
		if !microarch.TierSatisfies(targetArch, effectiveReq, lvl) {
			if allowMismatch {
				emitTierWarn(warn,
					"[OVERRIDDEN] launcher stub compiled for %s is incompatible with embedded variant %s (must be <= every variant tier)",
					stubTier, EscapeMetadata(lvl))
				continue
			}
			return fmt.Errorf("%w: launcher stub compiled for %s is incompatible with embedded variant %s (must be <= every variant tier)",
				ErrInvalidELF, stubTier, lvl)
		}
	}
	return nil
}

func extractGoTierFromBuildInfo(info *debug.BuildInfo, targetArch string) (tier string, extraLSE, extraCrypto bool, err error) {
	settings := make(map[string]string)
	for _, s := range info.Settings {
		switch s.Key {
		case goBuildInfoAMD64Key, goBuildInfoARM64Key:
			if prev, seen := settings[s.Key]; seen && prev != s.Value {
				return "", false, false, fmt.Errorf("duplicate conflicting buildinfo setting %s (%q vs %q)", s.Key, prev, s.Value)
			}
			settings[s.Key] = s.Value
		}
	}

	arch := canonicalArch(targetArch)
	switch arch {
	case microarch.ArchAMD64:
		if val := settings[goBuildInfoARM64Key]; val != "" {
			return "", false, false, fmt.Errorf("architecture-inapplicable GOARM64=%q in %s binary", val, arch)
		}
		raw := settings[goBuildInfoAMD64Key]
		if raw == "" {
			raw = defaultAMD64BuildTier
		}
		norm := format.NormalizeVariant(raw)
		if microarch.Rank(arch, raw) < 0 {
			return "", false, false, fmt.Errorf("invalid GOAMD64 setting %q", raw)
		}
		return norm, false, false, nil
	case microarch.ArchARM64:
		if val := settings[goBuildInfoAMD64Key]; val != "" {
			return "", false, false, fmt.Errorf("architecture-inapplicable GOAMD64=%q in %s binary", val, arch)
		}
		raw := settings[goBuildInfoARM64Key]
		if raw == "" {
			raw = defaultARM64BuildTier
		}
		return parseARM64BuildSetting(raw)
	default:
		return "", false, false, fmt.Errorf("unsupported target architecture %q", targetArch)
	}
}

func canonicalArch(arch string) string {
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "aarch64":
		return microarch.ArchARM64
	case "x86_64", "x86-64":
		return microarch.ArchAMD64
	default:
		return strings.ToLower(strings.TrimSpace(arch))
	}
}

func parseARM64BuildSetting(raw string) (tier string, extraLSE, extraCrypto bool, err error) {
	parts := strings.Split(raw, ",")
	base := parts[0]
	if _, ok := validARM64BuildTiers[base]; !ok {
		return "", false, false, fmt.Errorf("invalid GOARM64 setting %q", raw)
	}
	seenSuffix := make(map[string]struct{}, len(parts)-1)
	for _, suffix := range parts[1:] {
		if suffix == "" {
			return "", false, false, fmt.Errorf("empty GOARM64 feature suffix in %q", raw)
		}
		if _, dup := seenSuffix[suffix]; dup {
			return "", false, false, fmt.Errorf("duplicate GOARM64 feature suffix %q in %q", suffix, raw)
		}
		seenSuffix[suffix] = struct{}{}
		switch suffix {
		case "lse":
			if base == "v8.0" {
				extraLSE = true
			}
		case "crypto":
			extraCrypto = true
		default:
			return "", false, false, fmt.Errorf("unknown GOARM64 feature suffix %q in %q", suffix, raw)
		}
	}
	return format.NormalizeVariant(base), extraLSE, extraCrypto, nil
}

func extractMicrofatStubNoteReaderAt(r readAtSizer, fileSize uint64, f *elf.File) (map[string]string, bool, error) {
	for _, p := range f.Progs {
		if p.Type != elf.PT_NOTE || p.Filesz == 0 {
			continue
		}
		if p.Filesz > maxStubNoteSegmentBytes {
			return nil, false, fmt.Errorf("PT_NOTE segment size %d exceeds budget %d", p.Filesz, maxStubNoteSegmentBytes)
		}
		if p.Off > fileSize || p.Filesz > fileSize-p.Off {
			return nil, false, fmt.Errorf("PT_NOTE segment (%d+%d) extends beyond file size %d", p.Off, p.Filesz, fileSize)
		}
		data, err := readExactAt(r, p.Off, p.Filesz)
		if err != nil {
			return nil, false, err
		}
		kv, found, err := parseELFNoteWithAlignFallback(
			p.Align,
			errMicrofatNoteInvalid,
			func(align uint64) (map[string]string, bool, error) {
				return parseMicrofatNoteSegment(data, f.ByteOrder, align)
			},
		)
		if err != nil || found {
			return kv, found, err
		}
	}
	return nil, false, nil
}

func extractX86ISA1NeededReaderAt(r readAtSizer, fileSize uint64, f *elf.File) (uint32, bool, error) {
	var totalBytes uint64
	var mask uint32
	found := false
	for _, p := range f.Progs {
		if p.Type != elf.PT_NOTE || p.Filesz == 0 {
			continue
		}
		if p.Filesz > maxVariantNoteSegmentBytes {
			return 0, false, fmt.Errorf("PT_NOTE segment size %d exceeds budget %d", p.Filesz, maxVariantNoteSegmentBytes)
		}
		if p.Filesz > maxVariantTotalNoteBytes-totalBytes {
			return 0, false, fmt.Errorf("aggregate PT_NOTE bytes (%d+%d) exceed budget %d",
				totalBytes, p.Filesz, maxVariantTotalNoteBytes)
		}
		totalBytes += p.Filesz
		if p.Off > fileSize || p.Filesz > fileSize-p.Off {
			return 0, false, fmt.Errorf("PT_NOTE segment (%d+%d) extends beyond file size %d", p.Off, p.Filesz, fileSize)
		}
		data, err := readExactAt(r, p.Off, p.Filesz)
		if err != nil {
			return 0, false, err
		}
		segMask, segFound, err := parseELFNoteWithAlignFallback(
			p.Align,
			errGNUPropNoteInvalid,
			func(align uint64) (uint32, bool, error) {
				return parseNoteSegmentX86ISA1Needed(data, f.ByteOrder, align)
			},
		)
		if err != nil {
			return 0, false, err
		}
		if segFound {
			mask |= segMask
			found = true
		}
	}
	return mask, found, nil
}

type readAtSizer interface {
	ReadAt(p []byte, off int64) (n int, err error)
}

func alignUp4(n uint64) uint64 {
	return (n + elfNoteAlign - 1) &^ (elfNoteAlign - 1)
}

func alignUp8(n uint64) uint64 {
	return (n + elfNoteAlign8 - 1) &^ (elfNoteAlign8 - 1)
}

func parseELFNoteWithAlignFallback[T any](
	pAlign uint64,
	invalidErr error,
	parse func(align uint64) (T, bool, error),
) (T, bool, error) {
	val, found, err := parse(pAlign)
	if (err != nil || !found) && !errors.Is(err, invalidErr) && pAlign == elfNoteAlign8 {
		fbVal, fbFound, fbErr := parse(elfNoteAlign)
		if (fbErr == nil && (fbFound || err != nil)) || errors.Is(fbErr, invalidErr) {
			return fbVal, fbFound, fbErr
		}
	}
	return val, found, err
}

func iterateELFNotes(
	data []byte,
	order binary.ByteOrder,
	pAlign uint64,
	visit func(owner string, noteType uint32, desc []byte) (bool, error),
) error {
	pos := uint64(0)
	total := uint64(len(data))
	for pos < total {
		if total-pos < elfNoteHeaderSize {
			return fmt.Errorf("truncated ELF note header at offset %d", pos)
		}
		hdr := data[pos : pos+elfNoteHeaderSize]
		namesz := order.Uint32(hdr[0:elfNoteNameszEnd])
		descsz := order.Uint32(hdr[elfNoteNameszEnd:elfNoteDescszEnd])
		noteType := order.Uint32(hdr[elfNoteDescszEnd:elfNoteHeaderSize])
		pos += elfNoteHeaderSize

		var nameStep, descStep uint64
		if pAlign == elfNoteAlign8 {
			nameStep = alignUp8(elfNoteHeaderSize+uint64(namesz)) - elfNoteHeaderSize
			descStep = alignUp8(uint64(descsz))
		} else {
			nameStep = alignUp4(uint64(namesz))
			descStep = alignUp4(uint64(descsz))
		}

		if uint64(namesz) > total-pos || nameStep > total-pos {
			return fmt.Errorf("truncated ELF note name (%d bytes)", namesz)
		}
		nameBytes := data[pos : pos+uint64(namesz)]
		pos += nameStep

		if uint64(descsz) > total-pos {
			return fmt.Errorf("truncated ELF note descriptor (%d bytes)", descsz)
		}
		descBytes := data[pos : pos+uint64(descsz)]
		switch {
		case descStep <= total-pos:
			pos += descStep
		case uint64(descsz) == total-pos:
			// Final note descriptor in a section or segment may omit trailing alignment padding at EOF.
			pos = total
		default:
			return fmt.Errorf("truncated ELF note descriptor (%d bytes)", descsz)
		}

		trimmedName := string(bytes.TrimRight(nameBytes, "\x00"))
		stop, err := visit(trimmedName, noteType, descBytes)
		if err != nil {
			return err
		}
		if stop {
			return nil
		}
	}
	return nil
}

func parseNoteSegmentX86ISA1Needed(data []byte, order binary.ByteOrder, pAlign uint64) (uint32, bool, error) {
	var mask uint32
	found := false
	err := iterateELFNotes(data, order, pAlign, func(owner string, noteType uint32, desc []byte) (bool, error) {
		if owner == gnuNoteOwner && noteType == ntGNUPropertyType0 {
			noteMask, noteFound, err := parseGNUPropertyX86ISA1Needed(desc, order)
			if err != nil {
				return false, fmt.Errorf("%w: %w", errGNUPropNoteInvalid, err)
			}
			if noteFound {
				mask |= noteMask
				found = true
			}
		}
		return false, nil
	})
	if err != nil {
		return 0, false, err
	}
	return mask, found, nil
}

func parseGNUPropertyX86ISA1Needed(desc []byte, order binary.ByteOrder) (uint32, bool, error) {
	pos := uint64(0)
	total := uint64(len(desc))
	var mask uint32
	found := false
	for pos < total {
		if total-pos < gnuPropHeaderSize {
			return 0, false, fmt.Errorf("truncated GNU property header at offset %d", pos)
		}
		prType := order.Uint32(desc[pos : pos+gnuPropTypeFieldEnd])
		prDatasz := order.Uint32(desc[pos+gnuPropTypeFieldEnd : pos+gnuPropHeaderSize])
		rem := total - pos - gnuPropHeaderSize
		if uint64(prDatasz) > rem {
			return 0, false, fmt.Errorf("truncated GNU property data (%d bytes)", prDatasz)
		}
		dataStart := pos + gnuPropHeaderSize
		dataEnd := dataStart + uint64(prDatasz)
		if prType == gnuPropertyX86ISA1Needed {
			if prDatasz != gnuPropX86ISA1DataSize {
				return 0, false, fmt.Errorf("invalid GNU_PROPERTY_X86_ISA_1_NEEDED size %d (expected %d)",
					prDatasz, gnuPropX86ISA1DataSize)
			}
			mask |= order.Uint32(desc[dataStart:dataEnd])
			found = true
		}
		pos += alignUp8(gnuPropHeaderSize + uint64(prDatasz))
	}
	return mask, found, nil
}

func highestX86ISA1Tier(mask uint32) string {
	switch {
	case mask&gnuPropX86ISA1NeededV4 != 0:
		return microarch.AMD64v4
	case mask&gnuPropX86ISA1NeededV3 != 0:
		return microarch.AMD64v3
	case mask&gnuPropX86ISA1NeededV2 != 0:
		return microarch.AMD64v2
	default:
		return microarch.AMD64v1
	}
}

func parseMicrofatNoteSegment(data []byte, order binary.ByteOrder, pAlign uint64) (map[string]string, bool, error) {
	var kv map[string]string
	found := false
	err := iterateELFNotes(data, order, pAlign, func(owner string, noteType uint32, desc []byte) (bool, error) {
		if owner == microfatStubNoteName && noteType == microfatStubNoteType {
			parsed, err := parseMicrofatStubNoteDesc(desc)
			if err != nil {
				return false, fmt.Errorf("%w: %w", errMicrofatNoteInvalid, err)
			}
			kv = parsed
			found = true
			return true, nil
		}
		return false, nil
	})
	if err != nil {
		return nil, false, err
	}
	return kv, found, nil
}

func parseMicrofatStubNoteDesc(desc []byte) (map[string]string, error) {
	trimmed := bytes.TrimRight(desc, "\x00")
	if !utf8.Valid(trimmed) {
		return nil, fmt.Errorf("invalid UTF-8 in %s stub provenance note", microfatStubNoteName)
	}
	kv := make(map[string]string)
	for _, rawLine := range strings.Split(string(trimmed), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !ok || k == "" || len(strings.SplitN(line, "=", elfNoteKVParts+1)) != elfNoteKVParts {
			return nil, fmt.Errorf("malformed key=value line %q in stub provenance note", line)
		}
		if prev, dup := kv[k]; dup && prev != v {
			return nil, fmt.Errorf("duplicate conflicting key %q in stub provenance note", k)
		}
		kv[k] = v
	}
	return kv, nil
}

func validateStubNoteCompatibility(
	kv map[string]string,
	targetArch string,
	levels []string,
	allowMismatch bool,
	warn WarnFunc,
) error {
	arch := canonicalArch(targetArch)
	if triple := kv["target_triple"]; triple != "" {
		wantPrefix := "x86_64-"
		if arch == microarch.ArchARM64 {
			wantPrefix = "aarch64-"
		}
		if !strings.HasPrefix(triple, wantPrefix) {
			return fmt.Errorf("%w: stub provenance note target_triple %q conflicts with target arch %s", ErrInvalidELF, triple, arch)
		}
	}
	if baseTier := kv["baseline_tier"]; baseTier != "" {
		norm := format.NormalizeVariant(baseTier)
		if microarch.Rank(arch, baseTier) < 0 {
			return fmt.Errorf("%w: stub provenance note invalid baseline_tier %q for %s", ErrInvalidELF, baseTier, arch)
		}
		for _, lvl := range levels {
			if !microarch.TierSatisfies(arch, norm, lvl) {
				if allowMismatch {
					emitTierWarn(warn,
						"[OVERRIDDEN] stub provenance baseline_tier %s is incompatible with embedded variant %s",
						norm, EscapeMetadata(lvl))
					continue
				}
				return fmt.Errorf("%w: stub provenance baseline_tier %s is incompatible with embedded variant %s", ErrInvalidELF, norm, lvl)
			}
		}
	}
	return nil
}
