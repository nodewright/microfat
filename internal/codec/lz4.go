package codec

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/pierrec/lz4/v4"
)

// LZ4Codec implements the Codec interface for pure-Go LZ4 frame compression.
type LZ4Codec struct{}

// NewLZ4Codec returns a new instance of LZ4Codec.
func NewLZ4Codec() *LZ4Codec {
	return &LZ4Codec{}
}

// Name returns the unique identifier "lz4".
func (c *LZ4Codec) Name() string {
	return AlgorithmLZ4
}

var lz4Levels = [...]lz4.CompressionLevel{
	lz4.Fast,
	lz4.Level1,
	lz4.Level2,
	lz4.Level3,
	lz4.Level4,
	lz4.Level5,
	lz4.Level6,
	lz4.Level7,
	lz4.Level8,
	lz4.Level9,
}

// MapLevel maps a level string to lz4.CompressionLevel.
func (c *LZ4Codec) MapLevel(level string) (lz4.CompressionLevel, error) {
	cleanLevel := strings.ToLower(strings.TrimSpace(level))
	switch cleanLevel {
	case "", "default", "fast", "fastest":
		return lz4.Fast, nil
	case "better":
		return lz4.Level5, nil
	case "best", "max":
		return lz4.Level9, nil
	}

	num, err := ParseLevelInt(level, 0)
	if err != nil {
		return lz4.Fast, err
	}
	if num <= 0 {
		return lz4.Fast, nil
	}
	if num < len(lz4Levels) {
		return lz4Levels[num], nil
	}
	return lz4.Level9, nil
}

// Compress compresses src bytes using LZ4 with the specified level.
func (c *LZ4Codec) Compress(w io.Writer, src []byte, level string) error {
	encLevel, err := c.MapLevel(level)
	if err != nil {
		return err
	}

	concurrency := resolveLZ4Concurrency(len(src))
	writer := lz4.NewWriter(w)
	if err := writer.Apply(lz4.CompressionLevelOption(encLevel), lz4.ConcurrencyOption(concurrency)); err != nil {
		return fmt.Errorf("applying lz4 compression options: %w", err)
	}

	if _, err := writer.Write(src); err != nil {
		_ = writer.Close()
		return fmt.Errorf("compressing lz4 payload: %w", err)
	}

	if err := writer.Close(); err != nil {
		return fmt.Errorf("closing lz4 writer: %w", err)
	}

	return nil
}

// Decompress decompresses an LZ4 stream from r into w.
func (c *LZ4Codec) Decompress(w io.Writer, r io.Reader, uncompressedSize int64) error {
	if uncompressedSize < 0 {
		return fmt.Errorf("%w: invalid negative uncompressed size %d", ErrSizeMismatch, uncompressedSize)
	}
	if uncompressedSize > DefaultMaxPayloadSize {
		return fmt.Errorf("%w: uncompressed size %d exceeds safety limit %d", ErrSizeMismatch, uncompressedSize, DefaultMaxPayloadSize)
	}

	reader := lz4.NewReader(r)

	bw := newBoundedWriter(w, uncompressedSize)
	_, copyErr := io.Copy(bw, reader)
	if copyErr != nil {
		if errors.Is(copyErr, ErrSizeMismatch) {
			return copyErr
		}
		return fmt.Errorf("%w: %w", ErrDecompressionFailed, copyErr)
	}

	if bw.written != uncompressedSize {
		return fmt.Errorf("%w: expected %d bytes, got %d", ErrSizeMismatch, uncompressedSize, bw.written)
	}

	return nil
}

// LZ4BlockDecoder reuses a single lz4.Reader across multiple bounded blocks.
type LZ4BlockDecoder struct {
	r *lz4.Reader
}

// NewLZ4BlockDecoder creates a reusable LZ4 block decoder.
func NewLZ4BlockDecoder() *LZ4BlockDecoder {
	return &LZ4BlockDecoder{r: lz4.NewReader(nil)}
}

// Decode decompresses an LZ4 stream from r into w, enforcing exact uncompressedSize.
func (d *LZ4BlockDecoder) Decode(w io.Writer, r io.Reader, uncompressedSize int64) error {
	if d == nil || d.r == nil {
		return fmt.Errorf("%w: lz4 block decoder is nil", ErrDecompressionFailed)
	}
	if uncompressedSize < 0 {
		return fmt.Errorf("%w: invalid negative uncompressed size %d", ErrSizeMismatch, uncompressedSize)
	}
	if uncompressedSize > DefaultMaxPayloadSize {
		return fmt.Errorf("%w: uncompressed size %d exceeds safety limit %d", ErrSizeMismatch, uncompressedSize, DefaultMaxPayloadSize)
	}
	d.r.Reset(r)
	bw := newBoundedWriter(w, uncompressedSize)
	if _, copyErr := io.Copy(bw, d.r); copyErr != nil {
		if errors.Is(copyErr, ErrSizeMismatch) {
			return copyErr
		}
		return fmt.Errorf("%w: %w", ErrDecompressionFailed, copyErr)
	}
	if bw.written != uncompressedSize {
		return fmt.Errorf("%w: expected %d bytes, got %d", ErrSizeMismatch, uncompressedSize, bw.written)
	}
	return nil
}

// LZ4BlockEncoder reuses one single-threaded lz4.Writer across multiple bounded blocks.
type LZ4BlockEncoder struct {
	w *lz4.Writer
}

// NewLZ4BlockEncoder initializes a reusable single-threaded LZ4 block encoder.
func NewLZ4BlockEncoder(level string) (*LZ4BlockEncoder, error) {
	encLevel, err := NewLZ4Codec().MapLevel(level)
	if err != nil {
		return nil, err
	}
	writer := lz4.NewWriter(nil)
	if err := writer.Apply(lz4.CompressionLevelOption(encLevel), lz4.ConcurrencyOption(singleThreadConcurrency)); err != nil {
		return nil, fmt.Errorf("applying lz4 compression options: %w", err)
	}
	return &LZ4BlockEncoder{w: writer}, nil
}

// Encode compresses src as an LZ4 frame into w, unconditionally resetting writer state before each block.
func (e *LZ4BlockEncoder) Encode(w io.Writer, src []byte) error {
	if e == nil || e.w == nil {
		return errors.New("lz4 block encoder is nil")
	}
	if w == nil {
		return errors.New("lz4 destination writer is nil")
	}
	e.w.Reset(w)
	if _, err := e.w.Write(src); err != nil {
		_ = e.w.Close()
		return fmt.Errorf("compressing lz4 payload: %w", err)
	}
	if err := e.w.Close(); err != nil {
		return fmt.Errorf("closing lz4 writer: %w", err)
	}
	return nil
}
