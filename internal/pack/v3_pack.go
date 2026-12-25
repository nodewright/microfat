package pack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nodewright/microfat/internal/codec"
	"github.com/nodewright/microfat/internal/format"
	"github.com/nodewright/microfat/internal/microarch"
)

const (
	v3MinChunkFloor            = 16 * 1024
	v3DefaultChunkSize         = 128 * 1024
	v3MaskShiftExtra           = 1
	v3CDCSizeDivisor           = 2
	v3CDCSizeMult              = 2
	v3PreallocHalfDiv          = 2
	v3GearSlots                = 256
	v3MinDictHistoryBytes      = 64
	v3MinDictBlocks            = 2
	v3MaxDictSampleBytes       = 128 * 1024
	v3MaxDictTotalSampleBytes  = 4 * packMebiByte
	v3DictHistoryFraction      = 4
	v3DictRetryAttempts        = 2
	v3MinRawDictHistBytes      = 8
	v3DefaultMaxZstdWindow     = 0
	v3ProfitabilityProbeOffset = int64(1)
	v3SnapMarginBytes          = 16

	v3MaxBlockWorkers                 = 8
	v3MaxParallelIngestWorkers        = 2
	v3WorkerWorkspaceZstdFastestBytes = 8 * packMebiByte
	v3WorkerWorkspaceZstdDefaultBytes = 16 * packMebiByte
	v3WorkerWorkspaceZstdBetterBytes  = 32 * packMebiByte
	v3WorkerWorkspaceZstdBestBytes    = 64 * packMebiByte
	v3EncodeCapDivisor                = 2
	v3EncodeCapOverhead               = 64

	v3SplitMixGamma uint64 = 0x9E3779B97F4A7C15
	v3SplitMixMult1 uint64 = 0xBF58476D1CE4E5B9
	v3SplitMixMult2 uint64 = 0x94D049BB133111EB
	v3SplitMixS1           = 30
	v3SplitMixS2           = 27
	v3SplitMixS3           = 31

	v3ELF64EhdrSize           = 64
	v3ELF64ShdrSize           = 64
	v3ELF64MachineOff         = 18
	v3ELF64ShoffOff           = 40
	v3ELF64ShentsizeOff       = 58
	v3ELF64ShnumOff           = 60
	v3ELF64ShTypeOff          = 4
	v3ELF64ShFlagsOff         = 8
	v3ELF64ShOffsetOff        = 24
	v3ELF64ShSizeOff          = 32
	v3VerifyBlockCacheMaxByte = 64 * packMebiByte
	v3SpoolCopyBufSize        = 64 * 1024
	v3DefaultPruneMinUnique   = 1
	v3IngestFilterMultiplier  = 3
	v3IngestPlainMultiplier   = 2
)

func v3DeterministicBlockWindowTarget(avgSize int) int {
	_, maxSize, _, _ := v3FastCDCMasks(avgSize)
	return min(maxSize*v3CDCSizeMult, int(format.V3MaxBlockRawSize))
}

// V3PrunedVariant records a higher Format v3 variant statically aliased to a compatible predecessor.
type V3PrunedVariant struct {
	Level              string `json:"level"`
	AliasedTo          string `json:"aliased_to"`
	UniqueBlocksBefore int    `json:"unique_blocks_before"`
	ThresholdMinUnique int    `json:"threshold_min_unique"`
}

// V3PruneReport summarizes Format v3 static recipe aliasing performed during packing.
type V3PruneReport struct {
	MinUniqueBlocks int               `json:"min_unique_blocks"`
	DroppedBlocks   int               `json:"dropped_blocks"`
	Aliased         []V3PrunedVariant `json:"aliased,omitempty"`
}

var v3GearTable = buildV3GearTable()

func buildV3GearTable() [v3GearSlots]uint64 {
	var table [v3GearSlots]uint64
	for i := range v3GearSlots {
		z := uint64(i+1) * v3SplitMixGamma
		z = (z ^ (z >> v3SplitMixS1)) * v3SplitMixMult1
		z = (z ^ (z >> v3SplitMixS2)) * v3SplitMixMult2
		table[i] = z ^ (z >> v3SplitMixS3)
	}
	return table
}

type v3BlockKey struct {
	sha256 [format.HashLen]byte
	codec  uint8
}

type v3PendingBlock struct {
	sha256    [format.HashLen]byte
	codecByte uint8
	codecImpl codec.Codec
	compLevel string
	rawSize   uint32
	raw       []byte
}

func (b *v3PendingBlock) rawLen() uint32 {
	if b.rawSize > 0 {
		return b.rawSize
	}
	return uint32(len(b.raw)) // #nosec G115 -- bounded by V3MaxBlockRawSize
}

type v3BuildState struct {
	blocks       []*v3PendingBlock
	blockIdxByID map[v3BlockKey]uint32
	machine      uint16
	probeScratch []byte
	chunkScratch []byte
}

func growV3Scratch(buf *[]byte, n int) []byte {
	if cap(*buf) < n {
		*buf = make([]byte, n)
		return *buf
	}
	return (*buf)[:n]
}

func v3FastCDCMasks(avgSize int) (minSize, maxSize int, maskS, maskL uint64) {
	if avgSize < v3MinChunkFloor {
		avgSize = v3DefaultChunkSize
	}
	maxAvg := int(format.V3MaxBlockRawSize) / v3CDCSizeMult
	if avgSize > maxAvg {
		avgSize = maxAvg
	}
	pow2 := max(bits.Len(uint(avgSize))-1, 1) // #nosec G115 -- avgSize >= v3MinChunkFloor
	minSize = avgSize / v3CDCSizeDivisor
	maxSize = min(avgSize*v3CDCSizeMult, int(format.V3MaxBlockRawSize)-v3SnapMarginBytes)
	maskS = (uint64(1) << (pow2 + v3MaskShiftExtra)) - 1
	maskL = (uint64(1) << (pow2 - v3MaskShiftExtra)) - 1
	return minSize, maxSize, maskS, maskL
}

type v3ELF64Section struct {
	shType elf.SectionType
	flags  uint64
	offset uint64
	size   uint64
}

// parseELF64SectionsBounded parses only ELF64 section header bounds/flags directly from data,
// avoiding stdlib debug/elf.NewFile which eagerly allocates and decompresses .shstrtab.
func parseELF64SectionsBounded(data []byte) (elf.Machine, []v3ELF64Section, bool) {
	if len(data) < v3ELF64EhdrSize {
		return 0, nil, false
	}
	if data[0] != 0x7f || data[1] != 'E' || data[2] != 'L' || data[3] != 'F' {
		return 0, nil, false
	}
	if data[elf.EI_CLASS] != byte(elf.ELFCLASS64) {
		return 0, nil, false
	}
	var order binary.ByteOrder
	switch data[elf.EI_DATA] {
	case byte(elf.ELFDATA2LSB):
		order = binary.LittleEndian
	case byte(elf.ELFDATA2MSB):
		order = binary.BigEndian
	default:
		return 0, nil, false
	}

	machine := elf.Machine(order.Uint16(data[v3ELF64MachineOff : v3ELF64MachineOff+2]))
	shoff := order.Uint64(data[v3ELF64ShoffOff : v3ELF64ShoffOff+8])
	shentsize := order.Uint16(data[v3ELF64ShentsizeOff : v3ELF64ShentsizeOff+2])
	shnum := order.Uint16(data[v3ELF64ShnumOff : v3ELF64ShnumOff+2])
	if shnum == 0 || shoff == 0 {
		return machine, nil, true
	}
	if shentsize != v3ELF64ShdrSize {
		return 0, nil, false
	}
	tableBytes := uint64(shnum) * v3ELF64ShdrSize
	totalLen := uint64(len(data))
	if shoff > totalLen || tableBytes > totalLen-shoff {
		return 0, nil, false
	}

	sections := make([]v3ELF64Section, 0, shnum)
	for i := range uint64(shnum) {
		base := shoff + i*v3ELF64ShdrSize
		ent := data[base : base+v3ELF64ShdrSize]
		sections = append(sections, v3ELF64Section{
			shType: elf.SectionType(order.Uint32(ent[v3ELF64ShTypeOff : v3ELF64ShTypeOff+4])),
			flags:  order.Uint64(ent[v3ELF64ShFlagsOff : v3ELF64ShFlagsOff+8]),
			offset: order.Uint64(ent[v3ELF64ShOffsetOff : v3ELF64ShOffsetOff+8]),
			size:   order.Uint64(ent[v3ELF64ShSizeOff : v3ELF64ShSizeOff+8]),
		})
	}
	return machine, sections, true
}

func v3ExecutableRangesELF(elfBytes []byte) ([]format.V3ExecRange, uint16, error) {
	elfMachine, sections, ok := parseELF64SectionsBounded(elfBytes)
	if !ok {
		return nil, format.V3MachineNone, nil
	}

	var machine uint16
	switch elfMachine {
	case elf.EM_X86_64:
		machine = format.V3MachineX86_64
	case elf.EM_AARCH64:
		machine = format.V3MachineAArch64
	default:
		return nil, format.V3MachineNone, nil
	}

	totalLen := uint64(len(elfBytes))
	var ranges []format.V3ExecRange
	for i, s := range sections {
		if s.shType == elf.SHT_NOBITS || (s.flags&uint64(elf.SHF_EXECINSTR)) == 0 || s.size == 0 {
			continue
		}
		if s.offset > totalLen || s.size > totalLen-s.offset {
			return nil, machine, fmt.Errorf("%w: section %d [%d,+%d) outside %d",
				format.ErrInvalidELFRange, i, s.offset, s.size, totalLen)
		}
		ranges = append(ranges, format.V3ExecRange{Start: s.offset, End: s.offset + s.size})
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].Start == ranges[j].Start {
			return ranges[i].End < ranges[j].End
		}
		return ranges[i].Start < ranges[j].Start
	})
	merged := make([]format.V3ExecRange, 0, len(ranges))
	for _, r := range ranges {
		if len(merged) == 0 {
			merged = append(merged, r)
			continue
		}
		last := &merged[len(merged)-1]
		if r.Start < last.End {
			return nil, machine, fmt.Errorf("%w: overlapping executable ranges [%d,%d) and [%d,%d)",
				format.ErrInvalidELFRange, last.Start, last.End, r.Start, r.End)
		}
		if r.Start == last.End {
			last.End = r.End
			continue
		}
		merged = append(merged, r)
	}
	return merged, machine, nil
}

func v3SectionAlignedSpans(raw []byte) []format.V3ExecRange {
	total := uint64(len(raw))
	if total == 0 {
		return nil
	}
	_, sections, ok := parseELF64SectionsBounded(raw)
	if !ok {
		return []format.V3ExecRange{{Start: 0, End: total}}
	}

	cuts := make([]uint64, 0, v3CDCSizeMult+len(sections)*v3CDCSizeMult)
	cuts = append(cuts, 0, total)
	for _, s := range sections {
		if s.shType == elf.SHT_NOBITS || s.size == 0 || s.offset >= total {
			continue
		}
		end := total
		if s.size < total-s.offset {
			end = s.offset + s.size
		}
		cuts = append(cuts, s.offset, end)
	}
	sort.Slice(cuts, func(i, j int) bool { return cuts[i] < cuts[j] })
	var spans []format.V3ExecRange
	prev := cuts[0]
	for _, c := range cuts[1:] {
		if c > prev {
			spans = append(spans, format.V3ExecRange{Start: prev, End: c})
			prev = c
		}
	}
	return spans
}

func v3ChunkVariantData(raw, probeImg []byte, avgSize int) []format.V3ExecRange {
	return v3ChunkVariantDataWithSpans(raw, probeImg, avgSize, v3SectionAlignedSpans(raw))
}

func v3ChunkVariantDataWithSpans(raw, probeImg []byte, avgSize int, spans []format.V3ExecRange) []format.V3ExecRange {
	minSize, maxSize, maskS, maskL := v3FastCDCMasks(avgSize)
	maxAvg := int(format.V3MaxBlockRawSize) / v3CDCSizeMult
	if avgSize < v3MinChunkFloor {
		avgSize = v3DefaultChunkSize
	} else if avgSize > maxAvg {
		avgSize = maxAvg
	}
	var out []format.V3ExecRange
	for _, sp := range spans {
		off := int(sp.Start)   // #nosec G115 -- bounded by len(raw) <= V3MaxPayloadSize
		spanEnd := int(sp.End) // #nosec G115 -- bounded by len(raw) <= V3MaxPayloadSize
		for off < spanEnd {
			if spanEnd-off <= minSize {
				out = append(out, format.V3ExecRange{
					Start: uint64(off),     // #nosec G115 -- non-negative index
					End:   uint64(spanEnd), // #nosec G115 -- non-negative index
				})
				off = spanEnd
				continue
			}
			norm := min(off+avgSize, spanEnd)
			lim := min(off+maxSize, spanEnd)
			cut := v3FindCDCCut(probeImg, off, minSize, norm, lim, maskS, maskL)
			out = append(out, format.V3ExecRange{
				Start: uint64(off), // #nosec G115 -- non-negative index
				End:   uint64(cut), // #nosec G115 -- non-negative index
			})
			off = cut
		}
	}
	return out
}

func v3FindCDCCut(img []byte, off, minSize, norm, lim int, maskS, maskL uint64) int {
	cut := off + minSize
	var fp uint64
	for cut < norm {
		fp = (fp << 1) + v3GearTable[img[cut]]
		cut++
		if (fp & maskS) == 0 {
			return cut
		}
	}
	for cut < lim {
		fp = (fp << 1) + v3GearTable[img[cut]]
		cut++
		if (fp & maskL) == 0 {
			return cut
		}
	}
	return cut
}

func v3AlignChunksToExecRanges(
	rawChunks []format.V3ExecRange,
	raw []byte,
	execRanges []format.V3ExecRange,
	machine uint16,
) ([]format.V3ExecRange, bool) {
	return v3SplitOversizedChunks(format.AlignChunksToExecRanges(rawChunks, raw, execRanges, machine))
}

// v3SplitOversizedChunks guarantees no chunk exceeds V3MaxBlockRawSize even if snapping merged adjacent cuts.
func v3SplitOversizedChunks(chunks []format.V3ExecRange) ([]format.V3ExecRange, bool) {
	maxBlock := uint64(format.V3MaxBlockRawSize)
	needSplit := false
	for _, ch := range chunks {
		if ch.End-ch.Start > maxBlock {
			needSplit = true
			break
		}
	}
	if !needSplit {
		return chunks, false
	}
	out := make([]format.V3ExecRange, 0, len(chunks))
	for _, ch := range chunks {
		cur := ch.Start
		for ch.End-cur > maxBlock {
			next := cur + maxBlock
			out = append(out, format.V3ExecRange{Start: cur, End: next})
			cur = next
		}
		if cur < ch.End {
			out = append(out, format.V3ExecRange{Start: cur, End: ch.End})
		}
	}
	return out, true
}

func v3ExecRangeForChunk(ch format.V3ExecRange, execRanges []format.V3ExecRange, idx *int) (format.V3ExecRange, bool) {
	for *idx < len(execRanges) && execRanges[*idx].End <= ch.Start {
		*idx++
	}
	if *idx < len(execRanges) {
		er := execRanges[*idx]
		if ch.Start >= er.Start && ch.End <= er.End {
			return er, true
		}
	}
	return format.V3ExecRange{}, false
}

func v3PrepareVariantFilterProbe(
	raw []byte,
	disableFilter bool,
	scratch *[]byte,
) ([]byte, []format.V3ExecRange, uint16, error) {
	return prepareV3VariantFilter(raw, disableFilter, false, scratch)
}

type v3IngestedVariant struct {
	meta        format.V3VariantMeta
	machine     uint16
	localBlocks []*v3PendingBlock
}

func estimateV3IngestMemoryBytes(rawSize int64, disableELFFilter bool) int64 {
	size := max(rawSize, int64(0))
	mult := int64(v3IngestFilterMultiplier)
	if disableELFFilter {
		mult = int64(v3IngestPlainMultiplier)
	}
	if size > (math.MaxInt64-packWorkspaceNoneBytes)/mult {
		return math.MaxInt64
	}
	return size*mult + packWorkspaceNoneBytes
}

func ingestV3VariantIsolated(
	normLevel string,
	raw []byte,
	opts *Options,
	probeScratch *[]byte,
	chunkScratch *[]byte,
) (*v3IngestedVariant, error) {
	return ingestV3VariantWithClone(normLevel, raw, opts, probeScratch, chunkScratch, false, true)
}

func prepareV3VariantFilter(
	raw []byte,
	disableELFFilter, mutateRawInPlace bool,
	probeScratch *[]byte,
) ([]byte, []format.V3ExecRange, uint16, error) {
	if disableELFFilter {
		return raw, nil, format.V3MachineNone, nil
	}
	execRanges, vMachine, err := v3ExecutableRangesELF(raw)
	if err != nil {
		return nil, nil, format.V3MachineNone, err
	}
	if len(execRanges) == 0 || vMachine == format.V3MachineNone {
		return raw, nil, vMachine, nil
	}
	target := raw
	if !mutateRawInPlace {
		target = growV3Scratch(probeScratch, len(raw))
		copy(target, raw)
	}
	if err := format.ApplyELFFilter(target, execRanges, vMachine, true); err != nil {
		return nil, nil, vMachine, err
	}
	return target, execRanges, vMachine, nil
}

func ingestV3VariantWithClone(
	normLevel string,
	raw []byte,
	opts *Options,
	probeScratch *[]byte,
	chunkScratch *[]byte,
	mutateRawInPlace bool,
	cloneBlocks bool,
) (*v3IngestedVariant, error) {
	if len(raw) == 0 || int64(len(raw)) > format.V3MaxPayloadSize {
		return nil, fmt.Errorf("%w: variant %s length %d out of range", format.ErrPayloadTooLarge, normLevel, len(raw))
	}

	c, resolvedLevel, err := resolveVariantCompression(opts, normLevel, int64(len(raw)))
	if err != nil {
		return nil, err
	}
	codecByte, err := format.V3CodecFromName(c.Name())
	if err != nil {
		return nil, err
	}

	origSum := sha256.Sum256(raw)
	hasFsVerity := opts != nil && opts.FsVerity
	var fsVeritySum [format.HashLen]byte
	if hasFsVerity {
		// Compute fs-verity Merkle root on original ELF bytes before ApplyELFFilter mutates raw in place.
		fsVeritySum = format.ComputeFsVeritySHA256(raw)
	}
	spans := v3SectionAlignedSpans(raw)

	probeImg, execRanges, vMachine, err := prepareV3VariantFilter(raw, opts.V3DisableELFFilter, mutateRawInPlace, probeScratch)
	if err != nil {
		return nil, fmt.Errorf("prepare filter probe for %s: %w", normLevel, err)
	}

	chunks, didSplit := v3AlignChunksToExecRanges(
		v3ChunkVariantDataWithSpans(raw, probeImg, opts.V3AvgChunkSize, spans),
		raw, execRanges, vMachine,
	)
	iv, err := ingestV3AlignedChunks(
		normLevel, raw, probeImg, origSum, execRanges, vMachine,
		chunks, didSplit, c, codecByte, resolvedLevel,
		chunkScratch, mutateRawInPlace, cloneBlocks,
	)
	if err != nil {
		return nil, err
	}
	iv.meta.HasFsVerity = hasFsVerity
	iv.meta.FsVeritySHA256 = fsVeritySum
	return iv, nil
}

func ingestV3AlignedChunks(
	normLevel string,
	raw, probeImg []byte,
	origSum [format.HashLen]byte,
	execRanges []format.V3ExecRange,
	vMachine uint16,
	chunks []format.V3ExecRange,
	didSplit bool,
	c codec.Codec,
	codecByte uint8,
	resolvedLevel string,
	chunkScratch *[]byte,
	mutateRawInPlace, cloneBlocks bool,
) (*v3IngestedVariant, error) {
	if mutateRawInPlace && didSplit && len(execRanges) > 0 && vMachine != format.V3MachineNone {
		if err := format.ApplyELFFilter(raw, execRanges, vMachine, false); err != nil {
			return nil, fmt.Errorf("prepare filter probe for %s: %w", normLevel, err)
		}
		probeImg = nil
	}
	extents := make([]format.V3Extent, 0, len(chunks))
	localBlocks := make([]*v3PendingBlock, 0, len(chunks))
	localIdxByID := make(map[v3BlockKey]uint32, len(chunks))
	erIdx := 0
	for _, ch := range chunks {
		if int64(len(extents)) >= format.V3MaxExtentsPerVariant {
			return nil, fmt.Errorf("%w: variant %s exceeds %d extents",
				format.ErrInvalidV3Extent, normLevel, format.V3MaxExtentsPerVariant)
		}
		chunkLen := ch.End - ch.Start

		er, inside := v3ExecRangeForChunk(ch, execRanges, &erIdx)
		candidate, filtered, filterBasePos, extErr := v3ExtractCandidateChunk(
			raw, probeImg, ch, er, inside, vMachine, didSplit, chunkScratch,
		)
		if extErr != nil {
			return nil, fmt.Errorf("filter variant %s extent [%d,%d): %w", normLevel, ch.Start, ch.End, extErr)
		}

		blkSum := sha256.Sum256(candidate)
		key := v3BlockKey{sha256: blkSum, codec: codecByte}
		localIdx, exists := localIdxByID[key]
		if !exists {
			if int64(len(localBlocks)) >= format.V3MaxBlocks {
				return nil, fmt.Errorf("%w: block count exceeds %d", format.ErrInvalidV3Index, format.V3MaxBlocks)
			}
			localIdx = uint32(len(localBlocks)) // #nosec G115 -- checked < format.V3MaxBlocks
			localIdxByID[key] = localIdx
			blkRaw := candidate
			if cloneBlocks || (didSplit && inside && vMachine != format.V3MachineNone) {
				blkRaw = bytes.Clone(candidate)
			}
			localBlocks = append(localBlocks, &v3PendingBlock{
				sha256:    blkSum,
				codecByte: codecByte,
				codecImpl: c,
				compLevel: resolvedLevel,
				rawSize:   uint32(chunkLen), // #nosec G115 -- bounded by V3MaxBlockRawSize
				raw:       blkRaw,
			})
		}
		extents = append(extents, format.V3Extent{
			BlockIdx:      localIdx,
			VariantOffset: ch.Start,
			Length:        uint32(chunkLen), // #nosec G115 -- bounded by V3MaxBlockRawSize
			Filtered:      filtered,
			FilterBasePos: filterBasePos,
		})
	}

	return &v3IngestedVariant{
		meta: format.V3VariantMeta{
			Level:            normLevel,
			Filtered:         vMachine != format.V3MachineNone && len(execRanges) > 0,
			UncompressedSize: uint64(len(raw)),
			OrigSHA256:       origSum,
			ExecRanges:       execRanges,
			Extents:          extents,
		},
		machine:     vMachine,
		localBlocks: localBlocks,
	}, nil
}

func (s *v3BuildState) mergeIngestedVariant(iv *v3IngestedVariant) (format.V3VariantMeta, error) {
	return s.mergeIngestedVariantWithCompact(iv, false)
}

func (s *v3BuildState) mergeIngestedVariantWithCompact(
	iv *v3IngestedVariant,
	compactPartialAliased bool,
) (format.V3VariantMeta, error) {
	if s.machine == format.V3MachineNone && iv.machine != format.V3MachineNone {
		s.machine = iv.machine
	} else if s.machine != format.V3MachineNone && iv.machine != format.V3MachineNone && s.machine != iv.machine {
		return format.V3VariantMeta{}, fmt.Errorf("%w: variant %s machine %d mismatches %d",
			format.ErrInvalidV3Index, iv.meta.Level, iv.machine, s.machine)
	}

	localToGlobal := make([]uint32, len(iv.localBlocks))
	var (
		newBlocks  []*v3PendingBlock
		totalBytes uint64
		newBytes   uint64
	)
	for li, blk := range iv.localBlocks {
		if compactPartialAliased {
			totalBytes += uint64(len(blk.raw))
		}
		key := v3BlockKey{sha256: blk.sha256, codec: blk.codecByte}
		blkIdx, exists := s.blockIdxByID[key]
		if !exists {
			if int64(len(s.blocks)) >= format.V3MaxBlocks {
				return format.V3VariantMeta{}, fmt.Errorf("%w: block count exceeds %d", format.ErrInvalidV3Index, format.V3MaxBlocks)
			}
			blkIdx = uint32(len(s.blocks)) // #nosec G115 -- checked < format.V3MaxBlocks
			s.blockIdxByID[key] = blkIdx
			s.blocks = append(s.blocks, blk)
			if compactPartialAliased {
				newBlocks = append(newBlocks, blk)
				newBytes += uint64(len(blk.raw))
			}
		}
		localToGlobal[li] = blkIdx
	}
	// Release the variant's backing raw buffer when <= 50% of its block bytes are unique.
	if compactPartialAliased && len(newBlocks) > 0 && newBytes < totalBytes && newBytes*v3CDCSizeMult <= totalBytes {
		for _, blk := range newBlocks {
			blk.raw = bytes.Clone(blk.raw)
		}
	}

	for ei := range iv.meta.Extents {
		localIdx := iv.meta.Extents[ei].BlockIdx
		if int(localIdx) < len(localToGlobal) {
			iv.meta.Extents[ei].BlockIdx = localToGlobal[localIdx]
		}
	}
	iv.localBlocks = nil
	return iv.meta, nil
}

func (s *v3BuildState) ingestVariant(
	normLevel string,
	raw []byte,
	opts *Options,
) (format.V3VariantMeta, error) {
	iv, err := ingestV3VariantIsolated(normLevel, raw, opts, &s.probeScratch, &s.chunkScratch)
	if err != nil {
		return format.V3VariantMeta{}, err
	}
	return s.mergeIngestedVariant(iv)
}

func v3StratifiedDictSamples(blocks []*v3PendingBlock, targetDictSize int, includeAll bool) [][]byte {
	var sampleBlocks []*v3PendingBlock
	totalRaw := 0
	for _, b := range blocks {
		if len(b.raw) > 0 && (includeAll || b.codecByte == format.V3CodecZstd) {
			sampleBlocks = append(sampleBlocks, b)
			totalRaw += len(b.raw)
		}
	}
	if len(sampleBlocks) == 0 || totalRaw < v3MinRawDictHistBytes {
		return nil
	}
	if targetDictSize <= 0 {
		targetDictSize = codec.DefaultDictSize
	}
	if targetDictSize > codec.MaxDictSize {
		targetDictSize = codec.MaxDictSize
	}

	histCap := max(min(targetDictSize, totalRaw/v3DictHistoryFraction), v3MinRawDictHistBytes)
	var hist bytes.Buffer
	hist.Grow(histCap)
	perBlock := max(histCap/len(sampleBlocks), v3MinDictHistoryBytes)
	for _, b := range sampleBlocks {
		if hist.Len() >= histCap {
			break
		}
		want := min(perBlock, len(b.raw), histCap-hist.Len())
		if want > 0 {
			hist.Write(b.raw[:want])
		}
	}

	samples := make([][]byte, 0, len(sampleBlocks)+1)
	histBytes := 0
	if hist.Len() >= v3MinRawDictHistBytes {
		histSlice := hist.Bytes()
		histBytes = len(histSlice)
		samples = append(samples, histSlice)
	}

	sampleBudget := max(int(v3MaxDictTotalSampleBytes)-histBytes, 0)
	if totalRaw <= sampleBudget {
		for _, b := range sampleBlocks {
			samples = appendV3DictChunks(samples, b.raw)
		}
		return samples
	}

	reserve := 0
	if sampleBudget >= len(sampleBlocks) {
		reserve = 1
	}
	distributable := sampleBudget - reserve*len(sampleBlocks)
	remaining := sampleBudget
	for _, b := range sampleBlocks {
		share := int((int64(len(b.raw)) * int64(distributable)) / int64(totalRaw))
		want := min(reserve+share, len(b.raw), remaining)
		if want > 0 {
			remaining -= want
			samples = appendV3DictChunks(samples, b.raw[:want])
		}
	}
	return samples
}

func appendV3DictChunks(samples [][]byte, src []byte) [][]byte {
	for len(src) > v3MaxDictSampleBytes {
		samples = append(samples, src[:v3MaxDictSampleBytes])
		src = src[v3MaxDictSampleBytes:]
	}
	if len(src) > 0 {
		samples = append(samples, src)
	}
	return samples
}

func v3HasZstdBlock(blocks []*v3PendingBlock) bool {
	for _, b := range blocks {
		if b.codecByte == format.V3CodecZstd {
			return true
		}
	}
	return false
}

func trainV3SharedDictionary(blocks []*v3PendingBlock, levels []string, opts *Options) ([]byte, error) {
	if opts.EnableDict && len(levels) < minVariantsForDict {
		return nil, fmt.Errorf("training shared dictionary: requires at least two variants")
	}
	if !v3HasZstdBlock(blocks) {
		return nil, nil
	}
	autoCandidate := opts.DictProfitable || isSizeProfile(opts.Profile)
	if !opts.EnableDict && (!autoCandidate || len(levels) < minVariantsForDict || len(blocks) < v3MinDictBlocks) {
		return nil, nil
	}

	samples := v3StratifiedDictSamples(blocks, opts.DictSize, false)
	if len(samples) < v3MinDictBlocks {
		if opts.EnableDict {
			return nil, fmt.Errorf("training shared dictionary: insufficient zstd block samples")
		}
		return nil, nil
	}

	dictSize := opts.DictSize
	if dictSize <= 0 {
		dictSize = codec.DefaultDictSize
	}
	if dictSize > codec.MaxDictSize {
		dictSize = codec.MaxDictSize
	}

	dict, err := codec.TrainDictionary(samples, dictSize, opts.CompressionLevel)
	if err != nil {
		if opts.EnableDict {
			return nil, fmt.Errorf("training shared dictionary: %w", err)
		}
		opts.warnf("shared dictionary training failed (%v); proceeding with independent block compression", err)
		return nil, nil
	}
	if len(dict) == 0 || int64(len(dict)) > format.V3MaxDictionarySize {
		if opts.EnableDict {
			return nil, fmt.Errorf("training shared dictionary: produced invalid dictionary size %d", len(dict))
		}
		return nil, nil
	}
	return dict, nil
}

func v3BlockEncoderWorkspaceBytes(codecName, resolvedLevel string) int64 {
	switch codecName {
	case codec.AlgorithmNone:
		return packWorkspaceNoneBytes
	case codec.AlgorithmLZ4:
		return encoderWorkspaceBytes(codecName, resolvedLevel)
	case codec.AlgorithmZstd:
		lvl, err := codec.NewZstdCodec().MapLevel(resolvedLevel)
		if err != nil {
			return v3WorkerWorkspaceZstdDefaultBytes
		}
		lower := strings.ToLower(lvl.String())
		switch {
		case strings.Contains(lower, "fastest"):
			return v3WorkerWorkspaceZstdFastestBytes
		case strings.Contains(lower, "better"):
			return v3WorkerWorkspaceZstdBetterBytes
		case strings.Contains(lower, "best"):
			return v3WorkerWorkspaceZstdBestBytes
		default:
			return v3WorkerWorkspaceZstdDefaultBytes
		}
	default:
		return v3WorkerWorkspaceZstdDefaultBytes
	}
}

func resolveV3BlockWorkers(blocks []*v3PendingBlock, workerLimit int) int {
	return resolveV3BlockWorkersWithBudget(blocks, workerLimit, nil)
}

func resolveV3BlockWorkersWithBudget(blocks []*v3PendingBlock, workerLimit int, budget *MemoryBudget) int {
	if len(blocks) <= 1 {
		return 1
	}
	cpuBudget := EffectiveCPUBudget()
	maxWorkers := min(cpuBudget, len(blocks), v3MaxBlockWorkers)
	if workerLimit > 0 && workerLimit < maxWorkers {
		maxWorkers = workerLimit
	}

	worstWorkerBytes := worstV3BlockWorkerBytes(blocks)
	if budget != nil {
		if !budget.HasCeiling() {
			return max(maxWorkers, 1)
		}
		return budget.MaxWorkersForCost(maxWorkers, worstWorkerBytes)
	}

	memCeiling, hasCeiling := EffectiveMemoryCeiling()
	if hasCeiling {
		usableBytes := (memCeiling / packUsableMemoryDenominator) * packUsableMemoryNumerator
		if usableBytes <= packBaseMemoryReserveBytes {
			return 1
		}
		workerBudget := usableBytes - packBaseMemoryReserveBytes
		memWorkers := max(int(workerBudget/max(worstWorkerBytes, int64(1))), 1)
		maxWorkers = min(maxWorkers, memWorkers)
	}
	return max(maxWorkers, 1)
}

func v3BlockCost(blk *v3PendingBlock) int64 {
	if blk == nil {
		return 0
	}
	codecName := ""
	if blk.codecImpl != nil {
		codecName = blk.codecImpl.Name()
	}
	rawCost := int64(blk.rawLen()) * packRawPayloadGCFactor
	ws := v3BlockEncoderWorkspaceBytes(codecName, blk.compLevel)
	if rawCost > math.MaxInt64-ws {
		return math.MaxInt64
	}
	return rawCost + ws
}

func worstV3BlockWorkerBytes(blocks []*v3PendingBlock) int64 {
	var worstWorkerBytes int64
	for _, b := range blocks {
		if est := v3BlockCost(b); est > worstWorkerBytes {
			worstWorkerBytes = est
		}
	}
	return worstWorkerBytes
}

func recordV3SpoolBytes(tracker *spoolBudgetTracker, n int) error {
	if tracker == nil {
		return nil
	}
	if total := tracker.used.Add(int64(n)); total > tracker.limit {
		return fmt.Errorf("%w: staged bytes %d exceed limit %d", ErrSpoolBudgetExceeded, total, tracker.limit)
	}
	return nil
}

func setV3FirstError(mu *sync.Mutex, firstEr *error, err error) {
	mu.Lock()
	if *firstEr == nil {
		*firstEr = err
	}
	mu.Unlock()
}

type v3SpoolSpan struct {
	offset int64
	size   uint32
}

type v3CompressedPool struct {
	mem      [][]byte
	file     *os.File
	path     string
	spans    []v3SpoolSpan
	sizes    []uint32
	writeMu  sync.Mutex
	writeOff int64
	closed   bool
}

func newV3CompressedPool(useSpool bool, spoolDir string, blockCount int) (*v3CompressedPool, error) {
	if !useSpool || blockCount == 0 {
		return &v3CompressedPool{
			mem:   make([][]byte, blockCount),
			sizes: make([]uint32, blockCount),
		}, nil
	}
	f, err := os.CreateTemp(spoolDir, ".microfat-v3-spool-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("creating v3 spool file: %w", err)
	}
	return &v3CompressedPool{
		file:  f,
		path:  f.Name(),
		spans: make([]v3SpoolSpan, blockCount),
		sizes: make([]uint32, blockCount),
	}, nil
}

func (p *v3CompressedPool) store(idx int, data []byte) error {
	size := uint32(len(data)) // #nosec G115 -- compressed block size bounded
	p.sizes[idx] = size
	if p.file == nil {
		p.mem[idx] = data
		return nil
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	off := p.writeOff
	if len(data) > 0 {
		n, err := p.file.Write(data)
		if err != nil {
			return fmt.Errorf("spooling compressed block %d: %w", idx, err)
		}
		p.writeOff += int64(n)
	}
	p.spans[idx] = v3SpoolSpan{offset: off, size: size}
	return nil
}

func (p *v3CompressedPool) writeBlocksTo(w io.Writer) error {
	if p == nil {
		return nil
	}
	if p.file == nil {
		for i, cBytes := range p.mem {
			if _, err := w.Write(cBytes); err != nil {
				return fmt.Errorf("writing compressed block %d: %w", i, err)
			}
		}
		return nil
	}
	copyBuf := make([]byte, v3SpoolCopyBufSize)
	for i, sp := range p.spans {
		if sp.size == 0 {
			continue
		}
		sr := io.NewSectionReader(p.file, sp.offset, int64(sp.size))
		n, err := io.CopyBuffer(w, sr, copyBuf)
		if err != nil {
			return fmt.Errorf("writing spooled compressed block %d: %w", i, err)
		}
		if n != int64(sp.size) {
			return fmt.Errorf("writing spooled compressed block %d: short copy (%d of %d)", i, n, sp.size)
		}
	}
	return nil
}

func (p *v3CompressedPool) Close() error {
	if p == nil || p.closed {
		return nil
	}
	p.closed = true
	p.mem = nil
	var errs []error
	if p.file != nil {
		if err := p.file.Close(); err != nil {
			errs = append(errs, err)
		}
		p.file = nil
	}
	if p.path != "" {
		if err := os.Remove(p.path); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
		}
		p.path = ""
	}
	return errors.Join(errs...)
}

func v3SpoolDir(opts *Options) string {
	if opts != nil && strings.TrimSpace(opts.OutputPath) != "" {
		dir := filepath.Dir(opts.OutputPath)
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return dir
		}
	}
	return ""
}

func encodeV3Block(
	blk *v3PendingBlock,
	idx int,
	dict []byte,
	maxBlockBytes int,
	zstdEncs map[string]*codec.ZstdBlockEncoder,
	lz4Encs map[string]*codec.LZ4BlockEncoder,
	scratch *bytes.Buffer,
	zstdScratch *[]byte,
	reuseOutput bool,
	releaseRaw bool,
) ([]byte, error) {
	if blk.codecByte == format.V3CodecNone {
		if _, isNone := blk.codecImpl.(*codec.NoneCodec); isNone {
			if releaseRaw || reuseOutput {
				return blk.raw, nil
			}
			return bytes.Clone(blk.raw), nil
		}
	}
	if blk.codecByte == format.V3CodecZstd {
		if _, isZstd := blk.codecImpl.(*codec.ZstdCodec); isZstd {
			enc, ok := zstdEncs[blk.compLevel]
			if !ok {
				var initErr error
				enc, initErr = codec.NewZstdBlockEncoder(blk.compLevel, dict, maxBlockBytes)
				if initErr != nil {
					return nil, fmt.Errorf("compressing block %d: %w", idx, initErr)
				}
				zstdEncs[blk.compLevel] = enc
			}
			needCap := len(blk.raw)/v3EncodeCapDivisor + v3EncodeCapOverhead
			if reuseOutput && zstdScratch != nil {
				if cap(*zstdScratch) < needCap {
					*zstdScratch = make([]byte, 0, needCap)
				} else {
					*zstdScratch = (*zstdScratch)[:0]
				}
				out := enc.Encode(*zstdScratch, blk.raw)
				*zstdScratch = out[:0]
				return out, nil
			}
			dst := make([]byte, 0, needCap)
			return enc.Encode(dst, blk.raw), nil
		}
	}
	if blk.codecByte == format.V3CodecLZ4 {
		if _, isLZ4 := blk.codecImpl.(*codec.LZ4Codec); isLZ4 {
			enc, ok := lz4Encs[blk.compLevel]
			if !ok {
				var initErr error
				enc, initErr = codec.NewLZ4BlockEncoder(blk.compLevel)
				if initErr != nil {
					return nil, fmt.Errorf("compressing block %d: %w", idx, initErr)
				}
				lz4Encs[blk.compLevel] = enc
			}
			scratch.Reset()
			if err := enc.Encode(scratch, blk.raw); err != nil {
				return nil, fmt.Errorf("compressing block %d: %w", idx, err)
			}
			if reuseOutput {
				return scratch.Bytes(), nil
			}
			out := make([]byte, scratch.Len())
			copy(out, scratch.Bytes())
			return out, nil
		}
	}

	scratch.Reset()
	var err error
	if blk.codecByte == format.V3CodecZstd && len(dict) > 0 {
		if dc, ok := blk.codecImpl.(codec.DictCodec); ok {
			err = dc.CompressWithDict(scratch, blk.raw, blk.compLevel, dict)
		} else {
			err = blk.codecImpl.Compress(scratch, blk.raw, blk.compLevel)
		}
	} else {
		err = blk.codecImpl.Compress(scratch, blk.raw, blk.compLevel)
	}
	if err != nil {
		return nil, fmt.Errorf("compressing block %d: %w", idx, err)
	}
	if reuseOutput {
		return scratch.Bytes(), nil
	}
	out := make([]byte, scratch.Len())
	copy(out, scratch.Bytes())
	return out, nil
}

func compressV3Blocks(blocks []*v3PendingBlock, dict []byte, workerLimit int) ([][]byte, int64, int, error) {
	return compressV3BlocksWithBudget(blocks, dict, workerLimit, nil)
}

func compressV3BlocksWithBudget(
	blocks []*v3PendingBlock,
	dict []byte,
	workerLimit int,
	tracker *spoolBudgetTracker,
) ([][]byte, int64, int, error) {
	pool, totalBytes, workers, err := compressV3BlocksToPool(blocks, dict, workerLimit, tracker, false, "", false)
	if err != nil {
		return nil, 0, workers, err
	}
	return pool.mem, totalBytes, workers, nil
}

func compressV3BlocksToPool(
	blocks []*v3PendingBlock,
	dict []byte,
	workerLimit int,
	tracker *spoolBudgetTracker,
	useSpool bool,
	spoolDir string,
	releaseRaw bool,
) (*v3CompressedPool, int64, int, error) {
	return compressV3BlocksToPoolWithOptions(blocks, dict, workerLimit, tracker, useSpool, spoolDir, releaseRaw, 0, nil)
}

func compressV3BlocksToPoolWithOptions(
	blocks []*v3PendingBlock,
	dict []byte,
	workerLimit int,
	tracker *spoolBudgetTracker,
	useSpool bool,
	spoolDir string,
	releaseRaw bool,
	windowTargetBytes int,
	budget *MemoryBudget,
) (*v3CompressedPool, int64, int, error) {
	pool, err := newV3CompressedPool(useSpool, spoolDir, len(blocks))
	if err != nil {
		return nil, 0, 1, err
	}
	if len(blocks) == 0 {
		return pool, 0, 1, nil
	}
	if tracker != nil {
		if used := tracker.used.Load(); used > tracker.limit {
			_ = pool.Close()
			return nil, 0, 1, fmt.Errorf("%w: staged bytes %d exceed limit %d", ErrSpoolBudgetExceeded, used, tracker.limit)
		}
	}
	workers := resolveV3BlockWorkersWithBudget(blocks, workerLimit, budget)
	maxBlockBytes := 0
	for _, blk := range blocks {
		if blk.rawSize == 0 && len(blk.raw) > 0 {
			blk.rawSize = uint32(len(blk.raw)) // #nosec G115 -- bounded by V3MaxBlockRawSize
		}
		if rawLen := int(blk.rawLen()); rawLen > maxBlockBytes {
			maxBlockBytes = rawLen
		}
	}
	if windowTargetBytes > maxBlockBytes {
		maxBlockBytes = windowTargetBytes
	}
	workerCost := worstV3BlockWorkerBytes(blocks)

	var (
		nextIdx uint32
		mu      sync.Mutex
		wg      sync.WaitGroup
		firstEr error
	)
	for range workers {
		wg.Go(func() {
			if budget != nil {
				release, _ := budget.Acquire(context.Background(), workerCost)
				defer release()
			}
			runV3CompressWorker(
				blocks, dict, maxBlockBytes, tracker, useSpool, releaseRaw, pool,
				&nextIdx, &mu, &firstEr,
			)
		})
	}
	wg.Wait()
	if firstEr != nil {
		_ = pool.Close()
		return nil, 0, workers, firstEr
	}

	var totalBytes int64
	for _, sz := range pool.sizes {
		totalBytes += int64(sz)
	}
	return pool, totalBytes, workers, nil
}

func runV3CompressWorker(
	blocks []*v3PendingBlock,
	dict []byte,
	maxBlockBytes int,
	tracker *spoolBudgetTracker,
	useSpool bool,
	releaseRaw bool,
	pool *v3CompressedPool,
	nextIdx *uint32,
	mu *sync.Mutex,
	firstEr *error,
) {
	var (
		scratch     bytes.Buffer
		zstdScratch []byte
	)
	zstdEncs := make(map[string]*codec.ZstdBlockEncoder)
	lz4Encs := make(map[string]*codec.LZ4BlockEncoder)
	defer func() {
		for _, enc := range zstdEncs {
			_ = enc.Close()
		}
	}()
	for {
		var blk *v3PendingBlock
		mu.Lock()
		if *firstEr == nil && tracker != nil {
			if used := tracker.used.Load(); used > tracker.limit {
				*firstEr = fmt.Errorf("%w: staged bytes %d exceed limit %d", ErrSpoolBudgetExceeded, used, tracker.limit)
			}
		}
		idx := int(*nextIdx)
		if *firstEr == nil && idx >= 0 && idx < len(blocks) {
			blk = blocks[idx]
			*nextIdx++
		}
		mu.Unlock()
		if blk == nil {
			return
		}

		out, encErr := encodeV3Block(blk, idx, dict, maxBlockBytes, zstdEncs, lz4Encs, &scratch, &zstdScratch, useSpool, releaseRaw)
		if encErr != nil {
			setV3FirstError(mu, firstEr, encErr)
			return
		}
		if bErr := recordV3SpoolBytes(tracker, len(out)); bErr != nil {
			setV3FirstError(mu, firstEr, bErr)
			return
		}
		if sErr := pool.store(idx, out); sErr != nil {
			setV3FirstError(mu, firstEr, sErr)
			return
		}
		if releaseRaw {
			blk.raw = nil
		}
	}
}

func v3ExtractCandidateChunk(
	raw, probeImg []byte,
	ch, er format.V3ExecRange,
	inside bool,
	vMachine uint16,
	didSplit bool,
	chunkScratch *[]byte,
) (candidate []byte, filtered bool, filterBasePos uint32, err error) {
	if !inside || vMachine == format.V3MachineNone {
		return raw[ch.Start:ch.End], false, 0, nil
	}
	filterBasePos = uint32(ch.Start - er.Start) // #nosec G115 -- deliberate mod-2^32 section offset
	if !didSplit {
		// AlignChunksToExecRanges snapped cuts at instruction boundaries within er, so
		// probeImg[ch.Start:ch.End] matches ApplyExtentFilterInPlace from filterBasePos.
		return probeImg[ch.Start:ch.End], true, filterBasePos, nil
	}
	chunkSize := ch.End - ch.Start
	if chunkSize > uint64(format.V3MaxBlockRawSize) {
		return nil, false, 0, fmt.Errorf("%w: chunk size %d exceeds %d",
			format.ErrInvalidV3Block, chunkSize, format.V3MaxBlockRawSize)
	}
	candidate = growV3Scratch(chunkScratch, int(chunkSize)) // #nosec G115 -- bounded by V3MaxBlockRawSize above
	copy(candidate, raw[ch.Start:ch.End])
	if fErr := format.ApplyExtentFilterInPlace(candidate, vMachine, filterBasePos, true); fErr != nil {
		return nil, false, 0, fErr
	}
	return candidate, true, filterBasePos, nil
}

func buildV3IndexFromCompressed(
	stubSize int64,
	createdUnix int64,
	machine uint16,
	opts *Options,
	dict []byte,
	blocks []*v3PendingBlock,
	compSizes []uint32,
	variants []format.V3VariantMeta,
) (*format.V3Index, int64, error) {
	v3Idx := &format.V3Index{
		Version:     format.FormatVersion3,
		AppName:     opts.AppName,
		TargetOS:    opts.TargetOS,
		TargetArch:  opts.TargetArch,
		CreatedUnix: createdUnix,
		Machine:     machine,
		HasDict:     len(dict) > 0,
		Blocks:      make([]format.V3BlockMeta, len(blocks)),
		Variants:    variants,
	}

	curOff := stubSize
	if len(dict) > 0 {
		dictNext, err := advanceLayoutOffset(curOff, int64(len(dict)))
		if err != nil {
			return nil, 0, err
		}
		v3Idx.DictOffset = uint64(curOff)  // #nosec G115 -- curOff > 0
		v3Idx.DictSize = uint32(len(dict)) // #nosec G115 -- bounded by V3MaxDictionarySize
		v3Idx.DictID = codec.DefaultDictionaryID
		v3Idx.DictSHA256 = sha256.Sum256(dict)
		curOff = dictNext
	}

	for i, blk := range blocks {
		compLen := int64(compSizes[i])
		nextOff, err := advanceLayoutOffset(curOff, compLen)
		if err != nil {
			return nil, 0, err
		}
		v3Idx.Blocks[i] = format.V3BlockMeta{
			Offset:         uint64(curOff), // #nosec G115 -- curOff > 0
			CompressedSize: compSizes[i],
			RawSize:        blk.rawLen(),
			Codec:          blk.codecByte,
			SHA256:         blk.sha256,
		}
		curOff = nextOff
	}
	return v3Idx, curOff, nil
}

func resolveV3IngestWorkers(levels []string, opts *Options, budget *MemoryBudget) int {
	if len(levels) <= 1 {
		return 1
	}
	maxWorkers := min(EffectiveCPUBudget(), len(levels))
	if opts != nil && opts.VariantWorkerLimit > 0 {
		maxWorkers = min(maxWorkers, opts.VariantWorkerLimit)
	} else {
		maxWorkers = min(maxWorkers, v3MaxParallelIngestWorkers)
	}
	if budget != nil && budget.HasCeiling() {
		var worstIngest int64
		for _, lvl := range levels {
			cleanPath := filepath.Clean(opts.Variants[lvl])
			if size, err := opts.statVariantSize(cleanPath); err == nil {
				cost := estimateV3IngestMemoryBytes(size, opts.V3DisableELFFilter)
				if cost > worstIngest {
					worstIngest = cost
				}
			}
		}
		if worstIngest > 0 {
			maxWorkers = budget.MaxWorkersForCost(maxWorkers, worstIngest)
		}
	}
	return max(maxWorkers, 1)
}

func ingestV3VariantFromFile(
	ctx context.Context,
	normLevel, cleanPath string,
	opts *Options,
	budget *MemoryBudget,
	chunkScratch *[]byte,
) (*v3IngestedVariant, error) {
	f, size, err := opts.openVariantBoundedReaderAt(cleanPath, format.V3MaxPayloadSize)
	if err != nil {
		return nil, fmt.Errorf("%w: %s (%w)", ErrVariantNotFound, cleanPath, err)
	}
	ingestCost := estimateV3IngestMemoryBytes(size, opts.V3DisableELFFilter)
	release, acqErr := budget.Acquire(ctx, ingestCost)
	if acqErr != nil {
		_ = f.Close()
		return nil, acqErr
	}
	defer release()

	raw, readErr := readBoundedFromFile(f, size, format.V3MaxPayloadSize)
	_ = f.Close()
	if readErr != nil {
		return nil, fmt.Errorf("%w: %s (%w)", ErrVariantNotFound, cleanPath, readErr)
	}

	return ingestV3VariantWithClone(normLevel, raw, opts, nil, chunkScratch, true, false)
}

func ingestV3VariantsParallel(
	opts *Options,
	levels []string,
	budget *MemoryBudget,
) (*v3BuildState, []format.V3VariantMeta, error) {
	state := &v3BuildState{
		blockIdxByID: make(map[v3BlockKey]uint32),
	}
	variants := make([]format.V3VariantMeta, len(levels))
	ingested := make([]*v3IngestedVariant, len(levels))
	workers := resolveV3IngestWorkers(levels, opts, budget)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	jobs := make(chan int, len(levels))
	for i := range levels {
		jobs <- i
	}
	close(jobs)

	var (
		mu        sync.Mutex
		nextMerge int
		firstErr  error
		wg        sync.WaitGroup
	)
	recordErr := func(err error) {
		mu.Lock()
		if firstErr == nil || (errors.Is(firstErr, context.Canceled) && !errors.Is(err, context.Canceled)) {
			firstErr = err
		}
		mu.Unlock()
		cancel()
	}

	for range workers {
		wg.Go(func() {
			var chunkScratch []byte
			for idx := range jobs {
				if ctx.Err() != nil {
					return
				}
				lvl := levels[idx]
				norm := format.NormalizeVariant(lvl)
				cleanPath := filepath.Clean(opts.Variants[lvl])
				iv, err := ingestV3VariantFromFile(ctx, norm, cleanPath, opts, budget, &chunkScratch)
				if err != nil {
					recordErr(err)
					return
				}

				mu.Lock()
				if firstErr != nil {
					mu.Unlock()
					return
				}
				ingested[idx] = iv
				for nextMerge < len(levels) && ingested[nextMerge] != nil {
					ready := ingested[nextMerge]
					ingested[nextMerge] = nil
					meta, mergeErr := state.mergeIngestedVariantWithCompact(ready, true)
					if mergeErr != nil {
						if firstErr == nil || errors.Is(firstErr, context.Canceled) {
							firstErr = mergeErr
						}
						mu.Unlock()
						cancel()
						return
					}
					variants[nextMerge] = meta
					nextMerge++
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()

	if firstErr != nil {
		return nil, nil, firstErr
	}
	return state, variants, nil
}

func packV3(opts *Options, levels []string, createdUnix int64, abiReport *ArtifactABIReport) (*format.Index, error) {
	budget := NewMemoryBudget()
	state, variants, err := ingestV3VariantsParallel(opts, levels, budget)
	if err != nil {
		return nil, err
	}

	if opts.V3PruneRedundant {
		pruneReport := pruneRedundantV3Variants(state, variants, opts, abiReport)
		if opts.V3PruneReportCallback != nil {
			opts.V3PruneReportCallback(pruneReport)
		}
	}

	candidateDict, err := trainV3SharedDictionary(state.blocks, levels, opts)
	if err != nil {
		return nil, err
	}

	chosenDict, chosenPool, err := selectV3ProfitableBlocksWithOptions(
		state, candidateDict, createdUnix, opts, variants, v3DeterministicBlockWindowTarget(opts.V3AvgChunkSize), budget,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = chosenPool.Close() }()

	return writeV3FatBinaryFile(opts, state.machine, createdUnix, chosenDict, state.blocks, chosenPool, variants)
}

func v3VariantBlockSet(extents []format.V3Extent) map[uint32]struct{} {
	set := make(map[uint32]struct{}, len(extents))
	for _, ext := range extents {
		set[ext.BlockIdx] = struct{}{}
	}
	return set
}

func v3BlockCodecMask(blocks []*v3PendingBlock, blockSet map[uint32]struct{}) uint8 {
	var mask uint8
	for idx := range blockSet {
		if int(idx) < len(blocks) {
			mask |= uint8(1) << blocks[idx].codecByte
		}
	}
	return mask
}

func v3UniqueBlocksRelativeTo(curr, pred map[uint32]struct{}) int {
	unique := 0
	for blkIdx := range curr {
		if _, shared := pred[blkIdx]; !shared {
			unique++
		}
	}
	return unique
}

func v3BestCompatiblePredecessor(targetArch string, variants []format.V3VariantMeta, currIdx int) int {
	bestIdx := -1
	bestRank := -1
	currLevel := variants[currIdx].Level
	for j := range currIdx {
		if !microarch.TierSatisfies(targetArch, variants[j].Level, currLevel) {
			continue
		}
		rank := microarch.Rank(targetArch, variants[j].Level)
		if rank >= bestRank {
			bestRank = rank
			bestIdx = j
		}
	}
	return bestIdx
}

func v3PrunePairABICompatible(
	opts *Options,
	abiByLevel map[string]*VariantABIReport,
	predLevel, currLevel string,
) bool {
	if len(abiByLevel) == 0 {
		return true
	}
	predABI := abiByLevel[format.NormalizeVariant(predLevel)]
	currABI := abiByLevel[format.NormalizeVariant(currLevel)]
	if predABI == nil || currABI == nil {
		opts.warnf("skipping --prune-redundant alias for %s -> %s: missing variant ABI metadata", currLevel, predLevel)
		return false
	}
	pair, err := CompareVariantABIs([]*VariantABIReport{predABI, currABI}, false)
	if err != nil || !pair.Consistent {
		opts.warnf("skipping --prune-redundant alias for %s -> %s: incompatible or incomplete declared ABI", currLevel, predLevel)
		return false
	}
	return true
}

func compactV3PendingBlocks(state *v3BuildState, variants []format.V3VariantMeta) int {
	before := len(state.blocks)
	referenced := make([]bool, before)
	for _, v := range variants {
		for _, ext := range v.Extents {
			if int(ext.BlockIdx) < before {
				referenced[ext.BlockIdx] = true
			}
		}
	}
	oldToNew := make([]uint32, before)
	compacted := make([]*v3PendingBlock, 0, before)
	newIdxByID := make(map[v3BlockKey]uint32, before)
	for oldIdx, keep := range referenced {
		if !keep {
			continue
		}
		newIdx := uint32(len(compacted)) // #nosec G115 -- bounded <= len(state.blocks) < format.V3MaxBlocks
		oldToNew[oldIdx] = newIdx
		blk := state.blocks[oldIdx]
		compacted = append(compacted, blk)
		newIdxByID[v3BlockKey{sha256: blk.sha256, codec: blk.codecByte}] = newIdx
	}
	for vi := range variants {
		for ei := range variants[vi].Extents {
			oldIdx := variants[vi].Extents[ei].BlockIdx
			if int(oldIdx) < len(oldToNew) {
				variants[vi].Extents[ei].BlockIdx = oldToNew[oldIdx]
			}
		}
	}
	state.blocks = compacted
	state.blockIdxByID = newIdxByID
	return before - len(compacted)
}

func pruneRedundantV3Variants(
	state *v3BuildState,
	variants []format.V3VariantMeta,
	opts *Options,
	abiReport *ArtifactABIReport,
) *V3PruneReport {
	minUnique := opts.V3PruneMinUniqueBlocks
	if minUnique <= 0 {
		minUnique = v3DefaultPruneMinUnique
	}
	report := &V3PruneReport{MinUniqueBlocks: minUnique}
	if len(variants) < minVariantsForDict {
		return report
	}

	var abiByLevel map[string]*VariantABIReport
	if abiReport != nil && abiReport.Status != ComparisonSkipped && !abiReport.Consistent {
		abiByLevel = make(map[string]*VariantABIReport, len(abiReport.Variants))
		for _, rep := range abiReport.Variants {
			if rep != nil {
				abiByLevel[format.NormalizeVariant(rep.Level)] = rep
			}
		}
	}

	distinctBlocks := make([]map[uint32]struct{}, len(variants))
	canonicalIdx := make([]int, len(variants))
	for i, v := range variants {
		distinctBlocks[i] = v3VariantBlockSet(v.Extents)
		canonicalIdx[i] = i
	}

	for i := 1; i < len(variants); i++ {
		predIdx := v3BestCompatiblePredecessor(opts.TargetArch, variants, i)
		if predIdx < 0 {
			continue
		}
		targetIdx := canonicalIdx[predIdx]
		if !v3PrunePairABICompatible(opts, abiByLevel, variants[targetIdx].Level, variants[i].Level) {
			continue
		}
		if v3BlockCodecMask(state.blocks, distinctBlocks[i]) != v3BlockCodecMask(state.blocks, distinctBlocks[targetIdx]) {
			opts.warnf("skipping --prune-redundant alias for %s -> %s: differs in block codec configuration",
				variants[i].Level, variants[targetIdx].Level)
			continue
		}
		uniqueRel := v3UniqueBlocksRelativeTo(distinctBlocks[i], distinctBlocks[targetIdx])
		if uniqueRel >= minUnique {
			continue
		}
		variants[i].Filtered = variants[targetIdx].Filtered
		variants[i].HasFsVerity = variants[targetIdx].HasFsVerity
		variants[i].UncompressedSize = variants[targetIdx].UncompressedSize
		variants[i].OrigSHA256 = variants[targetIdx].OrigSHA256
		variants[i].FsVeritySHA256 = variants[targetIdx].FsVeritySHA256
		variants[i].ExecRanges = slices.Clone(variants[targetIdx].ExecRanges)
		variants[i].Extents = slices.Clone(variants[targetIdx].Extents)
		canonicalIdx[i] = targetIdx
		distinctBlocks[i] = distinctBlocks[targetIdx]
		report.Aliased = append(report.Aliased, V3PrunedVariant{
			Level:              variants[i].Level,
			AliasedTo:          variants[targetIdx].Level,
			UniqueBlocksBefore: uniqueRel,
			ThresholdMinUnique: minUnique,
		})
		opts.warnf("Format v3 --prune-redundant: aliased %s -> %s (%d unique block(s) < %d)",
			variants[i].Level, variants[targetIdx].Level, uniqueRel, minUnique)
	}

	if len(report.Aliased) > 0 {
		report.DroppedBlocks = compactV3PendingBlocks(state, variants)
	}
	return report
}

func selectV3ProfitableBlocks(
	state *v3BuildState,
	candidateDict []byte,
	createdUnix int64,
	opts *Options,
	variants []format.V3VariantMeta,
) ([]byte, *v3CompressedPool, error) {
	return selectV3ProfitableBlocksWithOptions(state, candidateDict, createdUnix, opts, variants, 0, nil)
}

func selectV3ProfitableBlocksWithOptions(
	state *v3BuildState,
	candidateDict []byte,
	createdUnix int64,
	opts *Options,
	variants []format.V3VariantMeta,
	windowTargetBytes int,
	budget *MemoryBudget,
) ([]byte, *v3CompressedPool, error) {
	chosenDict := candidateDict
	if !v3HasZstdBlock(state.blocks) {
		chosenDict = nil
	}
	tracker := newSpoolBudgetTracker(opts.MaxSpoolBytes)
	if len(chosenDict) > 0 {
		if err := recordV3SpoolBytes(tracker, len(chosenDict)); err != nil {
			return nil, nil, err
		}
	}

	useProfitableGate := !opts.EnableDict && (opts.DictProfitable || isSizeProfile(opts.Profile))
	spoolPass1 := useProfitableGate && len(chosenDict) > 0
	chosenPool, payloadBytes, workersUsed, err := compressV3BlocksToPoolWithOptions(
		state.blocks, chosenDict, opts.VariantWorkerLimit, tracker, spoolPass1, v3SpoolDir(opts), !spoolPass1,
		windowTargetBytes, budget,
	)
	if err != nil {
		return nil, nil, err
	}
	if opts.VariantWorkers != nil {
		opts.VariantWorkers(workersUsed)
	}
	if !spoolPass1 {
		return chosenDict, chosenPool, nil
	}

	dictWins, noDictPool, cmpErr := evaluateV3DictProfitabilityWithOptions(
		state, createdUnix, opts, variants, tracker, chosenDict, chosenPool.sizes, payloadBytes, windowTargetBytes, budget,
	)
	if cmpErr != nil {
		_ = chosenPool.Close()
		_ = noDictPool.Close()
		return nil, nil, cmpErr
	}
	if !dictWins {
		_ = chosenPool.Close()
		return nil, noDictPool, nil
	}
	_ = noDictPool.Close()
	return chosenDict, chosenPool, nil
}

func evaluateV3DictProfitabilityWithOptions(
	state *v3BuildState,
	createdUnix int64,
	opts *Options,
	variants []format.V3VariantMeta,
	tracker *spoolBudgetTracker,
	chosenDict []byte,
	withDictSizes []uint32,
	withDictPayloadBytes int64,
	windowTargetBytes int,
	budget *MemoryBudget,
) (dictWins bool, noDictPool *v3CompressedPool, err error) {
	noDictPool, noDictBytes, _, noErr := compressV3BlocksToPoolWithOptions(
		state.blocks, nil, opts.VariantWorkerLimit, tracker, false, "", true, windowTargetBytes, budget,
	)
	if noErr != nil {
		return false, nil, noErr
	}
	withDictIdx, _, wErr := buildV3IndexFromCompressed(
		v3ProfitabilityProbeOffset, createdUnix, state.machine, opts, chosenDict, state.blocks, withDictSizes, variants,
	)
	if wErr != nil {
		return false, noDictPool, wErr
	}
	withoutDictIdx, _, nErr := buildV3IndexFromCompressed(
		v3ProfitabilityProbeOffset, createdUnix, state.machine, opts, nil, state.blocks, noDictPool.sizes, variants,
	)
	if nErr != nil {
		return false, noDictPool, nErr
	}
	withDictWire, wMErr := format.MarshalV3Index(withDictIdx)
	if wMErr != nil {
		return false, noDictPool, wMErr
	}
	withoutDictWire, nMErr := format.MarshalV3Index(withoutDictIdx)
	if nMErr != nil {
		return false, noDictPool, nMErr
	}
	withDictTotal := int64(len(chosenDict)) + withDictPayloadBytes + int64(len(withDictWire))
	withoutDictTotal := noDictBytes + int64(len(withoutDictWire))
	return withDictTotal < withoutDictTotal, noDictPool, nil
}

func writeV3FatBinaryFile(
	opts *Options,
	machine uint16,
	createdUnix int64,
	chosenDict []byte,
	blocks []*v3PendingBlock,
	chosenPool *v3CompressedPool,
	variants []format.V3VariantMeta,
) (*format.Index, error) {
	if !v3HasZstdBlock(blocks) {
		chosenDict = nil
	}
	outDir := filepath.Dir(opts.OutputPath)
	tmpFile, err := os.CreateTemp(outDir, ".microfat-pack-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("creating temporary output file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}()

	stubSize, err := writeStubBinaryFromPath(tmpFile, opts.StubPath)
	if err != nil {
		return nil, err
	}
	if len(chosenDict) > 0 {
		if _, err := tmpFile.Write(chosenDict); err != nil {
			return nil, fmt.Errorf("writing shared dictionary: %w", err)
		}
	}
	if err := chosenPool.writeBlocksTo(tmpFile); err != nil {
		return nil, err
	}

	v3Idx, currentOffset, err := buildV3IndexFromCompressed(
		stubSize, createdUnix, machine, opts, chosenDict, blocks, chosenPool.sizes, variants,
	)
	if err != nil {
		return nil, err
	}
	if _, err := format.WriteV3IndexAndTrailer(tmpFile, v3Idx, currentOffset); err != nil {
		return nil, fmt.Errorf("writing format v3 index and trailer: %w", err)
	}
	if err := finalizeOutputFile(tmpFile, tmpPath, opts.OutputPath, opts.Permissions); err != nil {
		return nil, err
	}
	return v3Idx.ToIndex(), nil
}

func trimBinaryV3(
	r io.ReaderAt,
	totalSize int64,
	v3 *format.V3Index,
	targetLevel string,
	out io.Writer,
	opts TrimOptions,
) (*format.Index, error) {
	selected, found := v3.FindVariant(targetLevel)
	if !found {
		return nil, fmt.Errorf("variant level %q not found in binary manifest", targetLevel)
	}
	stubSize, err := v3.StubEndOffset()
	if err != nil || stubSize > totalSize {
		return nil, fmt.Errorf("%w: invalid stub offset in format v3 index", format.ErrInvalidV3Index)
	}
	keptBlocks, reindexedExtents, origIndices, err := format.CompactV3BlockPool(v3.Blocks, *selected)
	if err != nil {
		return nil, err
	}

	keepDict := false
	if v3.HasDict && v3.DictSize > 0 {
		for _, blk := range keptBlocks {
			if blk.Codec == format.V3CodecZstd {
				keepDict = true
				break
			}
		}
	}

	var dictBytes []byte
	verifyV3 := v3
	if keepDict {
		dictBytes, err = format.ReadVerifiedV3Dictionary(r, v3)
		if err != nil {
			return nil, fmt.Errorf("verifying format v3 dictionary before trim: %w", err)
		}
	} else if v3.HasDict {
		v3NoDict := *v3
		v3NoDict.HasDict = false
		verifyV3 = &v3NoDict
	}
	if err := format.ReconstructV3Variant(r, verifyV3, selected.Level, io.Discard, dictBytes, 0); err != nil {
		return nil, fmt.Errorf("verifying selected variant %q before trim: %w", selected.Level, err)
	}

	if _, err := io.Copy(out, io.NewSectionReader(r, 0, stubSize)); err != nil {
		return nil, fmt.Errorf("copying stub binary: %w", err)
	}

	currentOffset := stubSize
	var dictOffset int64
	if keepDict {
		var dictErr error
		// #nosec G115 -- validated by ReadTrailerAndIndex bounds check
		dictOffset, currentOffset, dictErr = copyTrimmedSegment(
			out, r, int64(v3.DictOffset), int64(v3.DictSize), currentOffset, "dictionary",
		)
		if dictErr != nil {
			return nil, dictErr
		}
	}

	newBlocks := make([]format.V3BlockMeta, len(keptBlocks))
	for i, origIdx := range origIndices {
		blk := keptBlocks[i]
		src := v3.Blocks[origIdx]
		// #nosec G115 -- validated by ReadTrailerAndIndex bounds check
		newOff, nextOff, copyErr := copyTrimmedSegment(
			out, r, int64(src.Offset), int64(src.CompressedSize), currentOffset, "block",
		)
		if copyErr != nil {
			return nil, copyErr
		}
		blk.Offset = uint64(newOff) // #nosec G115 -- non-negative offset
		newBlocks[i] = blk
		currentOffset = nextOff
	}

	createdUnix := v3.CreatedUnix
	if opts.CreatedUnix != nil {
		createdUnix = *opts.CreatedUnix
	}
	newVariant := *selected
	newVariant.Extents = reindexedExtents
	newV3 := &format.V3Index{
		Version:     format.FormatVersion3,
		AppName:     v3.AppName,
		TargetOS:    v3.TargetOS,
		TargetArch:  v3.TargetArch,
		CreatedUnix: createdUnix,
		Machine:     v3.Machine,
		HasDict:     keepDict,
		Blocks:      newBlocks,
		Variants:    []format.V3VariantMeta{newVariant},
	}
	if keepDict {
		newV3.DictOffset = uint64(dictOffset) // #nosec G115 -- non-negative offset
		newV3.DictSize = v3.DictSize
		newV3.DictID = v3.DictID
		newV3.DictSHA256 = v3.DictSHA256
	}

	if _, err := format.WriteV3IndexAndTrailer(out, newV3, currentOffset); err != nil {
		return nil, fmt.Errorf("writing trimmed format v3 index and trailer: %w", err)
	}
	return newV3.ToIndex(), nil
}

func verifyBinaryV3(r io.ReaderAt, idx *format.Index, v3 *format.V3Index) (*format.Index, []VerificationResult, error) {
	dictBytes, err := format.ReadVerifiedV3Dictionary(r, v3)
	if err != nil {
		return nil, nil, err
	}

	remRefs := make([]int, len(v3.Blocks))
	for _, v := range v3.Variants {
		for _, ext := range v.Extents {
			if int(ext.BlockIdx) < len(remRefs) {
				remRefs[ext.BlockIdx]++
			}
		}
	}

	blockDec := format.NewV3BlockDecoder(dictBytes, codec.DefaultDecoderMaxWindow)
	defer blockDec.Close()

	var scratchBuf bytes.Buffer
	for i, blk := range v3.Blocks {
		if remRefs[i] > 0 {
			continue
		}
		if blkErr := blockDec.DecodeBlock(r, blk, &scratchBuf); blkErr != nil {
			return nil, nil, fmt.Errorf("verifying unreferenced format v3 block %d: %w", i, blkErr)
		}
	}

	cache := newV3VerifyBlockCache(remRefs)
	results := make([]VerificationResult, 0, len(v3.Variants))
	for i, v := range v3.Variants {
		results = append(results, verifyV3VariantWithCache(r, v3, idx.Variants[i], v, blockDec, cache, &scratchBuf))
	}
	return idx, results, nil
}

type v3VerifyBlockCache struct {
	remRefs   []int
	entries   map[uint32][]byte
	errs      map[uint32]error
	usedBytes int64
	workBuf   []byte
}

func newV3VerifyBlockCache(remRefs []int) *v3VerifyBlockCache {
	return &v3VerifyBlockCache{
		remRefs: remRefs,
		entries: make(map[uint32][]byte),
		errs:    make(map[uint32]error),
	}
}

func (c *v3VerifyBlockCache) decodeOrHit(
	r io.ReaderAt,
	blkIdx uint32,
	blk format.V3BlockMeta,
	blockDec *format.V3BlockDecoder,
	scratchBuf *bytes.Buffer,
) ([]byte, error) {
	if cachedErr, failed := c.errs[blkIdx]; failed {
		c.remRefs[blkIdx]--
		if c.remRefs[blkIdx] <= 0 {
			delete(c.errs, blkIdx)
		}
		return nil, cachedErr
	}
	if cached, ok := c.entries[blkIdx]; ok {
		c.remRefs[blkIdx]--
		if c.remRefs[blkIdx] <= 0 {
			delete(c.entries, blkIdx)
			c.usedBytes -= int64(len(cached))
		}
		return cached, nil
	}
	if err := blockDec.DecodeBlock(r, blk, scratchBuf); err != nil {
		c.remRefs[blkIdx]--
		if c.remRefs[blkIdx] > 0 {
			c.errs[blkIdx] = err
		}
		return nil, err
	}
	raw := scratchBuf.Bytes()
	c.remRefs[blkIdx]--
	if c.remRefs[blkIdx] > 0 && c.usedBytes+int64(len(raw)) <= v3VerifyBlockCacheMaxByte {
		cp := make([]byte, len(raw))
		copy(cp, raw)
		c.entries[blkIdx] = cp
		c.usedBytes += int64(len(cp))
		return cp, nil
	}
	return raw, nil
}

func (c *v3VerifyBlockCache) releaseRemaining(extents []format.V3Extent) {
	for _, ext := range extents {
		if int(ext.BlockIdx) >= len(c.remRefs) {
			continue
		}
		c.remRefs[ext.BlockIdx]--
		if c.remRefs[ext.BlockIdx] <= 0 {
			if cached, ok := c.entries[ext.BlockIdx]; ok {
				delete(c.entries, ext.BlockIdx)
				c.usedBytes -= int64(len(cached))
			}
			delete(c.errs, ext.BlockIdx)
		}
	}
}

func verifyV3VariantWithCache(
	r io.ReaderAt,
	v3 *format.V3Index,
	entry format.VariantEntry,
	v format.V3VariantMeta,
	blockDec *format.V3BlockDecoder,
	cache *v3VerifyBlockCache,
	scratchBuf *bytes.Buffer,
) VerificationResult {
	res := VerificationResult{
		Level:            entry.Level,
		CompressedSize:   entry.CompressedSize,
		UncompressedSize: entry.UncompressedSize,
		ExpectedSHA256:   entry.SHA256,
	}
	origHasher := sha256.New()
	var verityHasher *format.FsVerityHasher
	if v.HasFsVerity {
		verityHasher = format.NewFsVerityHasher()
	}
	var emitted uint64
	nextExtent := 0
	defer func() {
		cache.releaseRemaining(v.Extents[nextExtent:])
	}()
	for ei, ext := range v.Extents {
		if int(ext.BlockIdx) >= len(v3.Blocks) {
			res.Error = format.ErrInvalidV3Extent
			res.ErrorString = res.Error.Error()
			return res
		}
		blk := v3.Blocks[ext.BlockIdx]
		raw, dErr := cache.decodeOrHit(r, ext.BlockIdx, blk, blockDec, scratchBuf)
		nextExtent = ei + 1
		if dErr != nil {
			res.Error = fmt.Errorf("decompressing block %d (extent %d): %w", ext.BlockIdx, ei, dErr)
			res.ErrorString = res.Error.Error()
			return res
		}
		toHash := raw
		if ext.Filtered {
			if cap(cache.workBuf) < len(raw) {
				cache.workBuf = make([]byte, len(raw))
			}
			work := cache.workBuf[:len(raw)]
			copy(work, raw)
			if fErr := format.ApplyExtentFilterInPlace(work, v3.Machine, ext.FilterBasePos, false); fErr != nil {
				res.Error = fmt.Errorf("unfiltering extent %d: %w", ei, fErr)
				res.ErrorString = res.Error.Error()
				return res
			}
			toHash = work
		}
		_, _ = origHasher.Write(toHash)
		if verityHasher != nil {
			_, _ = verityHasher.Write(toHash)
		}
		emitted += uint64(len(toHash))
	}
	if emitted != v.UncompressedSize {
		res.Error = fmt.Errorf("%w: emitted %d bytes, expected %d", format.ErrV3CoverageMismatch, emitted, v.UncompressedSize)
		res.ErrorString = res.Error.Error()
		return res
	}
	var sum [format.HashLen]byte
	origSum := origHasher.Sum(sum[:0])
	res.ActualSHA256 = hex.EncodeToString(origSum)
	if !bytes.Equal(origSum, v.OrigSHA256[:]) {
		res.Error = fmt.Errorf("%w: variant %s expected %s, got %s",
			format.ErrPayloadCorrupted,
			v.Level,
			hex.EncodeToString(v.OrigSHA256[:]),
			res.ActualSHA256)
		res.ErrorString = res.Error.Error()
		return res
	}
	if verityHasher != nil {
		veritySum := verityHasher.Sum()
		if !bytes.Equal(veritySum[:], v.FsVeritySHA256[:]) {
			res.Error = fmt.Errorf("%w: variant %s fs-verity expected %s, got %s",
				format.ErrPayloadCorrupted,
				v.Level,
				hex.EncodeToString(v.FsVeritySHA256[:]),
				hex.EncodeToString(veritySum[:]))
			res.ErrorString = res.Error.Error()
			return res
		}
	}
	res.Valid = true
	return res
}

type v3EagerCompressKey struct {
	sha256    [format.HashLen]byte
	codec     uint8
	compLevel string
}

type v3EagerCompressor struct {
	ctx          context.Context
	cancel       context.CancelFunc
	budget       *MemoryBudget
	tracker      *spoolBudgetTracker
	maxWorkers   int
	windowTarget int
	releaseRaw   bool

	mu            sync.Mutex
	submitted     map[v3EagerCompressKey]struct{}
	results       map[v3EagerCompressKey][]byte
	queue         []*v3PendingBlock
	activeWorkers int
	closed        bool
	firstErr      error
	wg            sync.WaitGroup
}

func newV3EagerCompressor(
	budget *MemoryBudget,
	maxWorkers, windowTarget int,
	releaseRaw bool,
	tracker *spoolBudgetTracker,
) *v3EagerCompressor {
	ctx, cancel := context.WithCancel(context.Background())
	return &v3EagerCompressor{
		ctx:          ctx,
		cancel:       cancel,
		budget:       budget,
		tracker:      tracker,
		maxWorkers:   max(maxWorkers, 1),
		windowTarget: windowTarget,
		releaseRaw:   releaseRaw,
		submitted:    make(map[v3EagerCompressKey]struct{}),
		results:      make(map[v3EagerCompressKey][]byte),
	}
}

func resolveV3EagerWorkers(opts *Options, budget *MemoryBudget) int {
	cpuBudget := EffectiveCPUBudget()
	maxWorkers := min(cpuBudget, v3MaxBlockWorkers)
	if opts != nil && opts.VariantWorkerLimit > 0 {
		maxWorkers = min(maxWorkers, opts.VariantWorkerLimit)
	}
	if budget != nil && budget.HasCeiling() {
		estWorkspace := v3WorkerWorkspaceZstdDefaultBytes
		if opts != nil {
			if c, lvl, err := resolveVariantCompression(opts, "", v3DefaultChunkSize); err == nil {
				estWorkspace = v3BlockEncoderWorkspaceBytes(c.Name(), lvl)
			}
		}
		estCost := int64(v3DefaultChunkSize)*packRawPayloadGCFactor + estWorkspace
		maxWorkers = budget.MaxWorkersForCost(maxWorkers, estCost)
	}
	return max(maxWorkers, 1)
}

func (c *v3EagerCompressor) Submit(blocks []*v3PendingBlock) {
	if len(blocks) == 0 {
		return
	}
	c.mu.Lock()
	if c.closed || c.firstErr != nil {
		c.mu.Unlock()
		return
	}
	for _, blk := range blocks {
		if blk == nil {
			continue
		}
		key := v3EagerCompressKey{
			sha256:    blk.sha256,
			codec:     blk.codecByte,
			compLevel: blk.compLevel,
		}
		if _, seen := c.submitted[key]; seen {
			continue
		}
		c.submitted[key] = struct{}{}
		c.queue = append(c.queue, blk)
	}
	wantWorkers := min(c.maxWorkers, c.activeWorkers+len(c.queue))
	for c.activeWorkers < wantWorkers {
		c.activeWorkers++
		c.wg.Go(c.runWorker)
	}
	c.mu.Unlock()
}

func (c *v3EagerCompressor) runWorker() {
	var (
		scratch     bytes.Buffer
		zstdScratch []byte
	)
	zstdEncs := make(map[string]*codec.ZstdBlockEncoder)
	lz4Encs := make(map[string]*codec.LZ4BlockEncoder)
	defer func() {
		for _, enc := range zstdEncs {
			_ = enc.Close()
		}
	}()

	for {
		c.mu.Lock()
		if c.firstErr == nil && c.tracker != nil {
			if used := c.tracker.used.Load(); used > c.tracker.limit {
				c.firstErr = fmt.Errorf("%w: staged bytes %d exceed limit %d", ErrSpoolBudgetExceeded, used, c.tracker.limit)
				c.cancel()
			}
		}
		if c.firstErr == nil && c.ctx.Err() != nil {
			c.firstErr = c.ctx.Err()
		}
		if c.closed || c.firstErr != nil || len(c.queue) == 0 {
			c.activeWorkers--
			c.mu.Unlock()
			return
		}
		blk := c.queue[0]
		c.queue[0] = nil
		c.queue = c.queue[1:]
		if len(c.queue) == 0 {
			c.queue = nil
		}
		c.mu.Unlock()

		var release func()
		if c.budget != nil && c.budget.HasCeiling() {
			var acqErr error
			release, acqErr = c.budget.Acquire(c.ctx, v3BlockCost(blk))
			if acqErr != nil {
				c.mu.Lock()
				if c.firstErr == nil {
					c.firstErr = acqErr
				}
				c.cancel()
				c.activeWorkers--
				c.mu.Unlock()
				return
			}
		}

		out, encErr := encodeV3Block(
			blk, 0, nil, c.windowTarget, zstdEncs, lz4Encs, &scratch, &zstdScratch, false, c.releaseRaw,
		)
		if release != nil {
			release()
		}
		if encErr != nil {
			c.mu.Lock()
			if c.firstErr == nil {
				c.firstErr = encErr
				c.cancel()
			}
			c.activeWorkers--
			c.mu.Unlock()
			return
		}
		if bErr := recordV3SpoolBytes(c.tracker, len(out)); bErr != nil {
			c.mu.Lock()
			if c.firstErr == nil {
				c.firstErr = bErr
				c.cancel()
			}
			c.activeWorkers--
			c.mu.Unlock()
			return
		}
		key := v3EagerCompressKey{
			sha256:    blk.sha256,
			codec:     blk.codecByte,
			compLevel: blk.compLevel,
		}
		if c.releaseRaw && blk.rawSize > 0 {
			blk.raw = nil
		}

		c.mu.Lock()
		c.results[key] = out
		c.mu.Unlock()
	}
}

func (c *v3EagerCompressor) abort() {
	c.mu.Lock()
	c.closed = true
	c.queue = nil
	c.mu.Unlock()
	c.cancel()
}

func (c *v3EagerCompressor) Wait() error {
	return c.WaitContext(context.Background())
}

func (c *v3EagerCompressor) WaitContext(ctx context.Context) error {
	if ctx != nil && ctx.Done() != nil {
		stop := context.AfterFunc(ctx, c.abort)
		defer stop()
	}
	c.wg.Wait()
	c.mu.Lock()
	err := c.firstErr
	c.mu.Unlock()
	if err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func (c *v3EagerCompressor) Close() {
	if c == nil {
		return
	}
	c.abort()
	c.wg.Wait()
}

// V3StreamPacker incrementally ingests compiled Format v3 variants in parallel
// while preserving canonical sorted variant/block ordering and SPEC-0010 determinism.
type V3StreamPacker struct {
	opts            Options
	budget          *MemoryBudget
	spoolTracker    *spoolBudgetTracker
	tempDir         string
	ownedRoot       *ownedVariantRoot
	ownedMu         sync.Mutex
	levels          []string
	levelIndex      map[string]int
	barrierMode     bool
	createdUnix     int64
	reportedWorkers int
	eager           *v3EagerCompressor

	mu        sync.Mutex
	activeWG  sync.WaitGroup
	closeMu   sync.Mutex
	state     *v3BuildState
	started   []bool
	ingested  []*v3IngestedVariant
	variants  []format.V3VariantMeta
	nextMerge int
	err       error
	finished  bool
	closed    bool
}

func safeWarnFunc(fn WarnFunc) WarnFunc {
	if fn == nil {
		return nil
	}
	var mu sync.Mutex
	return func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		fn(format, args...)
	}
}

// NewV3StreamPacker initializes a streaming Format v3 packager using EffectiveMemoryCeiling.
func NewV3StreamPacker(opts Options) (*V3StreamPacker, error) {
	return NewV3StreamPackerWithBudget(opts, nil)
}

// NewV3StreamPackerWithBudget initializes a streaming Format v3 packager coordinated
// against the provided shared MemoryBudget (or NewMemoryBudget when nil).
func NewV3StreamPackerWithBudget(opts Options, budget *MemoryBudget) (*V3StreamPacker, error) {
	if opts.FormatVersion != format.FormatVersion3 {
		return nil, fmt.Errorf("%w: streaming v3 packer requires format version %d",
			format.ErrUnsupportedVersion, format.FormatVersion3)
	}
	opts.WarnFunc = safeWarnFunc(opts.WarnFunc)
	var createdUnix int64
	if opts.CreatedUnix == nil {
		createdUnix = time.Now().Unix()
	} else {
		createdUnix = *opts.CreatedUnix
	}

	validateELF := !opts.SkipELFValidation
	opts.SkipELFValidation = true
	opts.Variants = maps.Clone(opts.Variants)
	if err := validateOptions(&opts); err != nil {
		return nil, err
	}
	opts.SkipELFValidation = !validateELF
	opts.ownedRoot = nil

	tempDir, err := os.MkdirTemp("", "microfat-v3stream-*")
	if err != nil {
		return nil, fmt.Errorf("creating v3 stream staging directory: %w", err)
	}
	cleanupDir := true
	defer func() {
		if cleanupDir {
			_ = os.RemoveAll(tempDir)
		}
	}()

	stubSnap := filepath.Join(tempDir, "stub")
	if snapErr := snapshotInput(filepath.Clean(opts.StubPath), stubSnap, format.MaxPayloadSize); snapErr != nil {
		return nil, fmt.Errorf("%w: snapshot stub: %w", ErrStubMissing, snapErr)
	}
	if !opts.SkipELFValidation {
		if elfErr := ValidateELFBinary(stubSnap, opts.TargetOS, opts.TargetArch); elfErr != nil {
			return nil, fmt.Errorf("%w: snapshot stub: %w", ErrStubMissing, elfErr)
		}
	}
	opts.StubPath = stubSnap

	levels := sortVariantLevels(opts.Variants, opts.TargetArch)
	if !opts.SkipELFValidation {
		if err := validateStubForFormat(&opts); err != nil {
			return nil, err
		}
		if err := validateStubMicroarchTierWithOptions(
			opts.StubPath, opts.TargetArch, levels, opts.AllowTierMismatch, opts.warnf,
		); err != nil {
			return nil, err
		}
	}

	var ownedRoot *ownedVariantRoot
	if opts.OwnedVariantDir != "" {
		ownedRoot, err = openOwnedVariantRoot(opts.OwnedVariantDir, verifyOwnedDirUID)
		if err != nil {
			return nil, err
		}
		ownedRoot.entries = make(map[string]os.FileInfo, len(levels))
		opts.ownedRoot = ownedRoot
	}

	levelIndex := make(map[string]int, len(levels)*v3CDCSizeMult)
	for i, lvl := range levels {
		levelIndex[lvl] = i
		levelIndex[format.NormalizeVariant(lvl)] = i
	}

	if budget == nil {
		budget = NewMemoryBudget()
	}

	barrierMode := opts.EnableDict || opts.DictProfitable || isSizeProfile(opts.Profile) || opts.V3PruneRedundant
	spoolTracker := newSpoolBudgetTracker(opts.MaxSpoolBytes)
	var eager *v3EagerCompressor
	reportedWorkers := 1
	if !barrierMode {
		reportedWorkers = resolveV3EagerWorkers(&opts, budget)
		eager = newV3EagerCompressor(
			budget, reportedWorkers, v3DeterministicBlockWindowTarget(opts.V3AvgChunkSize),
			len(opts.VariantCompression) == 0, spoolTracker,
		)
	}

	cleanupDir = false
	return &V3StreamPacker{
		opts:            opts,
		budget:          budget,
		spoolTracker:    spoolTracker,
		tempDir:         tempDir,
		ownedRoot:       ownedRoot,
		levels:          levels,
		levelIndex:      levelIndex,
		barrierMode:     barrierMode,
		createdUnix:     createdUnix,
		reportedWorkers: reportedWorkers,
		eager:           eager,
		state: &v3BuildState{
			blockIdxByID: make(map[v3BlockKey]uint32),
		},
		started:  make([]bool, len(levels)),
		ingested: make([]*v3IngestedVariant, len(levels)),
		variants: make([]format.V3VariantMeta, len(levels)),
	}, nil
}

// AddVariant validates, reads, chunks, and ingests one compiled variant into the streaming Format v3 session.
func (p *V3StreamPacker) AddVariant(ctx context.Context, level, path string) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}

	canonicalIdx, ok := p.levelIndex[level]
	if !ok {
		canonicalIdx, ok = p.levelIndex[format.NormalizeVariant(level)]
	}
	if !ok {
		return fmt.Errorf("%w: unknown variant level %q", ErrInvalidVariant, level)
	}
	mapKey := p.levels[canonicalIdx]
	normLevel := format.NormalizeVariant(mapKey)

	p.mu.Lock()
	if p.closed || p.finished {
		p.mu.Unlock()
		return errors.New("v3 stream packer already finished or closed")
	}
	if p.err != nil {
		err := p.err
		p.mu.Unlock()
		return err
	}
	if p.started[canonicalIdx] || p.ingested[canonicalIdx] != nil {
		dupErr := fmt.Errorf("%w: variant %s already ingested", ErrDuplicateVariant, mapKey)
		p.err = dupErr
		p.mu.Unlock()
		if p.eager != nil {
			p.eager.abort()
		}
		return dupErr
	}
	p.started[canonicalIdx] = true
	p.activeWG.Add(1)
	p.mu.Unlock()
	defer p.activeWG.Done()

	f, size, err := p.openAndValidateVariant(canonicalIdx, mapKey, path)
	if err != nil {
		p.recordError(err)
		return err
	}
	defer func() { _ = f.Close() }()

	iv, err := p.readAndIngestVariant(ctx, normLevel, path, f, size)
	if err != nil {
		p.recordError(err)
		return err
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.finished {
		return errors.New("v3 stream packer already finished or closed")
	}
	if p.err != nil {
		return p.err
	}
	toSubmit := iv.localBlocks
	p.ingested[canonicalIdx] = iv
	if mergeErr := p.mergeReadyLocked(); mergeErr != nil {
		p.err = mergeErr
		if p.eager != nil {
			p.eager.abort()
		}
		return mergeErr
	}
	if !p.barrierMode && p.eager != nil {
		p.eager.Submit(toSubmit)
	}
	return nil
}

func (p *V3StreamPacker) readAndIngestVariant(
	ctx context.Context,
	normLevel, path string,
	f *os.File,
	size int64,
) (*v3IngestedVariant, error) {
	ingestCost := estimateV3IngestMemoryBytes(size, p.opts.V3DisableELFFilter)
	releaseIngest, err := p.budget.Acquire(ctx, ingestCost)
	if err != nil {
		return nil, err
	}
	defer releaseIngest()

	raw, readErr := readBoundedFromFile(f, size, format.V3MaxPayloadSize)
	_ = f.Close()
	if readErr != nil {
		return nil, fmt.Errorf("%w: %s (%w)", ErrVariantNotFound, path, readErr)
	}

	var chunkScratch []byte
	return ingestV3VariantWithClone(normLevel, raw, &p.opts, nil, &chunkScratch, true, true)
}

func (p *V3StreamPacker) openAndValidateVariant(canonicalIdx int, mapKey, path string) (*os.File, int64, error) {
	tierOpts := TierValidationOptions{
		AllowMismatch:         p.opts.AllowTierMismatch,
		EmitAbsentNoteWarning: true,
		Warn:                  p.opts.warnf,
	}
	if p.ownedRoot != nil {
		p.ownedMu.Lock()
		defer p.ownedMu.Unlock()

		cleanPath, err := validateOwnedVariantEntry(&p.opts, p.ownedRoot, mapKey, path)
		if err != nil {
			return nil, 0, err
		}
		p.opts.Variants[mapKey] = cleanPath
		if !p.opts.SkipELFValidation {
			if err := validateVariantMicroarchTierWithOpener(
				mapKey, cleanPath, p.opts.TargetArch, tierOpts, p.ownedRoot.openBoundedReaderAt,
			); err != nil {
				return nil, 0, err
			}
		}
		return p.ownedRoot.openBoundedReaderAt(cleanPath, format.V3MaxPayloadSize)
	}

	snapPath := filepath.Join(p.tempDir, fmt.Sprintf("variant-%d", canonicalIdx))
	if err := snapshotInput(filepath.Clean(path), snapPath, format.V3MaxPayloadSize); err != nil {
		return nil, 0, fmt.Errorf("%w: snapshot variant %s: %w", ErrVariantNotFound, mapKey, err)
	}
	if !p.opts.SkipELFValidation {
		if err := ValidateELFBinary(snapPath, p.opts.TargetOS, p.opts.TargetArch); err != nil {
			return nil, 0, fmt.Errorf("%w: snapshot variant %s: %w", ErrVariantNotFound, mapKey, err)
		}
	}
	if p.opts.VariantValidator != nil {
		if err := p.opts.VariantValidator(mapKey, snapPath); err != nil {
			return nil, 0, err
		}
	}
	if !p.opts.SkipELFValidation {
		if err := validateVariantMicroarchTierWithOpener(
			mapKey, snapPath, p.opts.TargetArch, tierOpts, openBoundedReaderAt,
		); err != nil {
			return nil, 0, err
		}
	}
	p.ownedMu.Lock()
	p.opts.Variants[mapKey] = snapPath
	p.ownedMu.Unlock()
	return openBoundedReaderAt(snapPath, format.V3MaxPayloadSize)
}

func (p *V3StreamPacker) recordError(err error) {
	p.mu.Lock()
	if p.err == nil {
		p.err = err
	}
	p.mu.Unlock()
	if p.eager != nil {
		p.eager.abort()
	}
}

func (p *V3StreamPacker) mergeReadyLocked() error {
	for p.nextMerge < len(p.levels) && p.ingested[p.nextMerge] != nil {
		iv := p.ingested[p.nextMerge]
		p.ingested[p.nextMerge] = nil
		meta, err := p.state.mergeIngestedVariant(iv)
		if err != nil {
			return err
		}
		p.variants[p.nextMerge] = meta
		p.nextMerge++
	}
	return nil
}

// Finish completes ABI validation, barrier pruning/dictionary training (when active),
// and atomic Format v3 container output emission.
func (p *V3StreamPacker) Finish(ctx context.Context) (*format.Index, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, errors.New("v3 stream packer closed")
	}
	if p.finished {
		p.mu.Unlock()
		return nil, errors.New("v3 stream packer already finished")
	}
	p.finished = true
	if p.err != nil {
		err := p.err
		p.mu.Unlock()
		return nil, err
	}
	if p.nextMerge != len(p.levels) {
		merged := p.nextMerge
		total := len(p.levels)
		p.mu.Unlock()
		return nil, fmt.Errorf("incomplete v3 stream: merged %d of %d variants", merged, total)
	}
	p.activeWG.Add(1)
	p.mu.Unlock()
	defer p.activeWG.Done()

	var abiReport *ArtifactABIReport
	if p.opts.V3PruneRedundant {
		userABICB := p.opts.ABIReportCallback
		p.opts.ABIReportCallback = func(report *ArtifactABIReport) {
			abiReport = report
			if userABICB != nil {
				userABICB(report)
			}
		}
		defer func() {
			p.opts.ABIReportCallback = userABICB
		}()
	}

	if err := validatePayloadABIs(&p.opts, p.levels); err != nil {
		return nil, err
	}

	var (
		chosenDict []byte
		chosenPool *v3CompressedPool
		err        error
	)
	if p.barrierMode {
		if p.opts.V3PruneRedundant {
			pruneReport := pruneRedundantV3Variants(p.state, p.variants, &p.opts, abiReport)
			if p.opts.V3PruneReportCallback != nil {
				p.opts.V3PruneReportCallback(pruneReport)
			}
		}
		var candidateDict []byte
		candidateDict, err = trainV3SharedDictionary(p.state.blocks, p.levels, &p.opts)
		if err != nil {
			return nil, err
		}
		chosenDict, chosenPool, err = selectV3ProfitableBlocksWithOptions(
			p.state, candidateDict, p.createdUnix, &p.opts, p.variants,
			v3DeterministicBlockWindowTarget(p.opts.V3AvgChunkSize), p.budget,
		)
		if err != nil {
			return nil, err
		}
	} else {
		if err := p.eager.WaitContext(ctx); err != nil {
			return nil, err
		}
		chosenPool, err = p.assembleEagerPool()
		if err != nil {
			return nil, err
		}
		if p.opts.VariantWorkers != nil {
			p.opts.VariantWorkers(p.reportedWorkers)
		}
	}
	defer func() { _ = chosenPool.Close() }()

	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	return writeV3FatBinaryFile(&p.opts, p.state.machine, p.createdUnix, chosenDict, p.state.blocks, chosenPool, p.variants)
}

func (p *V3StreamPacker) assembleEagerPool() (*v3CompressedPool, error) {
	pool := &v3CompressedPool{
		mem:   make([][]byte, len(p.state.blocks)),
		sizes: make([]uint32, len(p.state.blocks)),
	}
	var (
		scratch     bytes.Buffer
		zstdScratch []byte
	)
	zstdEncs := make(map[string]*codec.ZstdBlockEncoder)
	lz4Encs := make(map[string]*codec.LZ4BlockEncoder)
	defer func() {
		for _, enc := range zstdEncs {
			_ = enc.Close()
		}
	}()

	p.eager.mu.Lock()
	results := p.eager.results
	p.eager.results = nil
	p.eager.mu.Unlock()

	for i, blk := range p.state.blocks {
		key := v3EagerCompressKey{
			sha256:    blk.sha256,
			codec:     blk.codecByte,
			compLevel: blk.compLevel,
		}
		compBytes, ok := results[key]
		if !ok {
			var encErr error
			compBytes, encErr = encodeV3Block(
				blk, i, nil, v3DeterministicBlockWindowTarget(p.opts.V3AvgChunkSize),
				zstdEncs, lz4Encs, &scratch, &zstdScratch, false, true,
			)
			if encErr != nil {
				_ = pool.Close()
				return nil, encErr
			}
			if bErr := recordV3SpoolBytes(p.spoolTracker, len(compBytes)); bErr != nil {
				_ = pool.Close()
				return nil, bErr
			}
		}
		_ = pool.store(i, compBytes)
		blk.raw = nil
	}
	return pool, nil
}

// Close releases all staging directories, open roots, and background compression workers.
func (p *V3StreamPacker) Close() error {
	if p == nil {
		return nil
	}
	p.closeMu.Lock()
	defer p.closeMu.Unlock()

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	p.mu.Unlock()

	p.activeWG.Wait()

	if p.eager != nil {
		p.eager.Close()
	}
	var errs []error
	if p.ownedRoot != nil {
		if err := p.ownedRoot.Close(); err != nil {
			errs = append(errs, err)
		}
		p.ownedRoot = nil
		p.opts.ownedRoot = nil
	}
	if p.tempDir != "" {
		if err := os.RemoveAll(p.tempDir); err != nil {
			errs = append(errs, err)
		}
		p.tempDir = ""
	}
	return errors.Join(errs...)
}
