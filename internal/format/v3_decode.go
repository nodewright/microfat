package format

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math"

	"github.com/nodewright/microfat/internal/codec"
)

// ReadVerifiedV3Dictionary reads and verifies the optional Format v3 shared Zstd dictionary.
func ReadVerifiedV3Dictionary(r io.ReaderAt, v3 *V3Index) ([]byte, error) {
	if v3 == nil || !v3.HasDict || v3.DictSize == 0 {
		return nil, nil
	}
	if r == nil {
		return nil, fmt.Errorf("%w: nil reader for dictionary", ErrInvalidDictionary)
	}
	if int64(v3.DictSize) > V3MaxDictionarySize || v3.DictOffset > math.MaxInt64 {
		return nil, fmt.Errorf("%w: dictionary size %d or offset %d out of bounds",
			ErrInvalidDictionary, v3.DictSize, v3.DictOffset)
	}
	dictBytes := make([]byte, v3.DictSize)
	// #nosec G115 -- checked <= math.MaxInt64 above
	if _, err := r.ReadAt(dictBytes, int64(v3.DictOffset)); err != nil {
		return nil, fmt.Errorf("reading shared dictionary: %w", err)
	}
	actual := sha256.Sum256(dictBytes)
	if !bytes.Equal(actual[:], v3.DictSHA256[:]) {
		return nil, fmt.Errorf("%w: expected %s, got %s",
			ErrDictionaryCorrupted,
			hex.EncodeToString(v3.DictSHA256[:]),
			hex.EncodeToString(actual[:]))
	}
	return dictBytes, nil
}

// InspectV3VariantZstdMaxWindow inspects unique Zstd blocks referenced by level and enforces window caps.
func InspectV3VariantZstdMaxWindow(r io.ReaderAt, v3 *V3Index, level string) (uint64, error) {
	if r == nil || v3 == nil {
		return 0, ErrInvalidV3Index
	}
	variant, found := v3.FindVariant(level)
	if !found {
		return 0, fmt.Errorf("%w: variant %q not found", ErrInvalidVariant, level)
	}
	var maxWin uint64
	seen := make(map[uint32]struct{}, len(variant.Extents))
	for _, ext := range variant.Extents {
		if int(ext.BlockIdx) >= len(v3.Blocks) {
			return 0, ErrInvalidV3Extent
		}
		if _, dup := seen[ext.BlockIdx]; dup {
			continue
		}
		seen[ext.BlockIdx] = struct{}{}
		blk := v3.Blocks[ext.BlockIdx]
		if blk.Codec != V3CodecZstd {
			continue
		}
		if blk.Offset > math.MaxInt64 {
			return 0, ErrInvalidV3Block
		}
		// #nosec G115 -- checked <= math.MaxInt64 above
		win, err := codec.InspectZstdFrameWindow(r, int64(blk.Offset), int64(blk.CompressedSize))
		if err != nil {
			return win, err
		}
		if win > maxWin {
			maxWin = win
		}
	}
	return maxWin, nil
}

// VariantCodecSet returns the distinct codec enums referenced by a Format v3 variant.
func VariantCodecSet(v3 *V3Index, level string) ([]uint8, error) {
	if v3 == nil {
		return nil, ErrInvalidV3Index
	}
	variant, found := v3.FindVariant(level)
	if !found {
		return nil, fmt.Errorf("%w: variant %q not found", ErrInvalidVariant, level)
	}
	var codecs []uint8
	var seen [V3CodecLZ4 + 1]bool
	for _, ext := range variant.Extents {
		if int(ext.BlockIdx) >= len(v3.Blocks) {
			return nil, ErrInvalidV3Extent
		}
		c := v3.Blocks[ext.BlockIdx].Codec
		if c > V3CodecLZ4 {
			return nil, ErrInvalidV3Codec
		}
		if !seen[c] {
			seen[c] = true
			codecs = append(codecs, c)
		}
	}
	return codecs, nil
}

func resolveV3ReconstructionWindow(r io.ReaderAt, v3 *V3Index, level string, maxWindow uint64) (uint64, error) {
	inspectedWin, err := InspectV3VariantZstdMaxWindow(r, v3, level)
	if err != nil {
		return 0, err
	}
	if inspectedWin == 0 {
		return maxWindow, nil
	}
	if maxWindow > 0 && inspectedWin > maxWindow {
		return 0, fmt.Errorf("%w: inspected zstd window %d exceeds limit %d", codec.ErrWindowSizeExceeded, inspectedWin, maxWindow)
	}
	return inspectedWin, nil
}

// V3BlockDecoder reuses single-threaded Zstd and LZ4 decoders across Format v3 blocks,
// eliminating per-extent decoder goroutine churn and repeated dictionary parsing.
type V3BlockDecoder struct {
	dict      []byte
	maxWindow uint64
	zstdDec   *codec.ZstdBlockDecoder
	lz4Dec    *codec.LZ4BlockDecoder
}

// NewV3BlockDecoder initializes a reusable Format v3 block decoder. Callers must call Close.
func NewV3BlockDecoder(dict []byte, maxWindow uint64) *V3BlockDecoder {
	return &V3BlockDecoder{
		dict:      dict,
		maxWindow: maxWindow,
	}
}

// Close releases all decoder resources held by d.
func (d *V3BlockDecoder) Close() {
	if d == nil {
		return
	}
	if d.zstdDec != nil {
		d.zstdDec.Close()
		d.zstdDec = nil
	}
}

// DecodeBlock streams, decompresses, and SHA-256 verifies a single Format v3 block into dst.
func (d *V3BlockDecoder) DecodeBlock(r io.ReaderAt, blk V3BlockMeta, dst *bytes.Buffer) error {
	if d == nil || r == nil || dst == nil {
		return ErrInvalidV3Index
	}
	if blk.Offset > math.MaxInt64 || int64(blk.RawSize) > V3MaxBlockRawSize {
		return ErrInvalidV3Block
	}
	dst.Reset()
	// #nosec G115 -- blk.Offset checked <= math.MaxInt64 and compressedSize is uint32
	sec := io.NewSectionReader(r, int64(blk.Offset), int64(blk.CompressedSize))
	switch blk.Codec {
	case V3CodecNone:
		if blk.CompressedSize != blk.RawSize {
			return fmt.Errorf("%w: uncompressed block size mismatch (%d != %d)", codec.ErrSizeMismatch, blk.CompressedSize, blk.RawSize)
		}
		if _, err := io.CopyN(dst, sec, int64(blk.RawSize)); err != nil {
			return fmt.Errorf("%w: %w", codec.ErrDecompressionFailed, err)
		}
	case V3CodecZstd:
		// #nosec G115 -- blk.Offset checked <= math.MaxInt64 and compressedSize is uint32
		win, winErr := codec.InspectZstdFrameWindow(r, int64(blk.Offset), int64(blk.CompressedSize))
		if winErr != nil {
			return winErr
		}
		if d.maxWindow > 0 && win > d.maxWindow {
			return fmt.Errorf("%w: inspected zstd window %d exceeds limit %d", codec.ErrWindowSizeExceeded, win, d.maxWindow)
		}
		if d.zstdDec == nil {
			dec, err := codec.NewZstdBlockDecoder(d.dict, win)
			if err != nil {
				return err
			}
			d.zstdDec = dec
		}
		if err := d.zstdDec.DecodeWithWindow(dst, sec, int64(blk.RawSize), win); err != nil {
			return err
		}
	case V3CodecLZ4:
		if d.lz4Dec == nil {
			d.lz4Dec = codec.NewLZ4BlockDecoder()
		}
		if err := d.lz4Dec.Decode(dst, sec, int64(blk.RawSize)); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w: unknown block codec %d", ErrInvalidV3Codec, blk.Codec)
	}

	raw := dst.Bytes()
	if uint32(len(raw)) != blk.RawSize { // #nosec G115 -- bounded by V3MaxBlockRawSize
		return fmt.Errorf("%w: block raw length %d != %d", codec.ErrSizeMismatch, len(raw), blk.RawSize)
	}
	blkSum := sha256.Sum256(raw)
	if !bytes.Equal(blkSum[:], blk.SHA256[:]) {
		return fmt.Errorf("%w: block expected %s, got %s",
			ErrPayloadCorrupted,
			hex.EncodeToString(blk.SHA256[:]),
			hex.EncodeToString(blkSum[:]))
	}
	return nil
}

// ReconstructV3Variant streams, verifies per-block SHA-256 hashes, unfilters, and verifies the
// full reconstructed variant payload against OrigSHA256.
func ReconstructV3Variant(
	r io.ReaderAt,
	v3 *V3Index,
	level string,
	w io.Writer,
	dict []byte,
	maxWindow uint64,
) error {
	if r == nil || v3 == nil || w == nil {
		return ErrInvalidV3Index
	}
	variant, found := v3.FindVariant(level)
	if !found {
		return fmt.Errorf("%w: variant %q not found", ErrInvalidVariant, level)
	}

	var err error
	maxWindow, err = resolveV3ReconstructionWindow(r, v3, level, maxWindow)
	if err != nil {
		return err
	}
	if v3.HasDict && len(dict) == 0 {
		dict, err = ReadVerifiedV3Dictionary(r, v3)
		if err != nil {
			return err
		}
	}

	var maxRaw uint32
	for _, ext := range variant.Extents {
		if int(ext.BlockIdx) >= len(v3.Blocks) {
			return ErrInvalidV3Extent
		}
		if blkRaw := v3.Blocks[ext.BlockIdx].RawSize; blkRaw > maxRaw {
			maxRaw = blkRaw
		}
	}
	if int64(maxRaw) > V3MaxBlockRawSize {
		return ErrInvalidV3Block
	}

	blockDec := NewV3BlockDecoder(dict, maxWindow)
	defer blockDec.Close()

	var blockBuf bytes.Buffer
	blockBuf.Grow(int(maxRaw))
	origHasher := sha256.New()
	out := io.MultiWriter(w, origHasher)

	var emitted uint64
	for ei, ext := range variant.Extents {
		blk := v3.Blocks[ext.BlockIdx]
		if dErr := blockDec.DecodeBlock(r, blk, &blockBuf); dErr != nil {
			return fmt.Errorf("decompressing block %d (extent %d): %w", ext.BlockIdx, ei, dErr)
		}
		raw := blockBuf.Bytes()
		if ext.Filtered {
			if fErr := ApplyExtentFilterInPlace(raw, v3.Machine, ext.FilterBasePos, false); fErr != nil {
				return fmt.Errorf("unfiltering extent %d: %w", ei, fErr)
			}
		}
		if _, wErr := out.Write(raw); wErr != nil {
			return wErr
		}
		emitted += uint64(len(raw))
	}

	if emitted != variant.UncompressedSize {
		return fmt.Errorf("%w: emitted %d bytes, expected %d", ErrV3CoverageMismatch, emitted, variant.UncompressedSize)
	}
	var sum [HashLen]byte
	origSum := origHasher.Sum(sum[:0])
	if !bytes.Equal(origSum, variant.OrigSHA256[:]) {
		return fmt.Errorf("%w: variant %s expected %s, got %s",
			ErrPayloadCorrupted,
			variant.Level,
			hex.EncodeToString(variant.OrigSHA256[:]),
			hex.EncodeToString(origSum))
	}
	return nil
}
