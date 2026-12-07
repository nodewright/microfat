package codec

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestZstdBlockWindowSize(t *testing.T) {
	t.Parallel()

	assert.Equal(t, zstd.MinWindowSize, zstdBlockWindowSize(-1))
	assert.Equal(t, zstd.MinWindowSize, zstdBlockWindowSize(0))
	assert.Equal(t, zstd.MinWindowSize, zstdBlockWindowSize(zstd.MinWindowSize-1))
	assert.Equal(t, zstd.MinWindowSize, zstdBlockWindowSize(zstd.MinWindowSize))
	assert.Equal(t, 2048, zstdBlockWindowSize(zstd.MinWindowSize+1))
	assert.Equal(t, 64*1024, zstdBlockWindowSize(64*1024))
	assert.Equal(t, 128*1024, zstdBlockWindowSize(64*1024+1))
	assert.Equal(t, int(DefaultDecoderMaxWindow), zstdBlockWindowSize(int(DefaultDecoderMaxWindow)))
	assert.Equal(t, int(DefaultDecoderMaxWindow), zstdBlockWindowSize(int(DefaultDecoderMaxWindow)*2))
}

func TestZstdBlockEncoderRoundTripAndDict(t *testing.T) {
	t.Parallel()

	var nilEnc *ZstdBlockEncoder
	require.NoError(t, nilEnc.Close())
	require.NoError(t, (&ZstdBlockEncoder{}).Close())

	_, err := NewZstdBlockEncoder("not-a-valid-level", nil, 64*1024)
	require.Error(t, err)

	_, err = NewZstdBlockEncoder("best", []byte("corrupt-dict"), 64*1024)
	require.Error(t, err)

	zc := NewZstdCodec()

	enc, err := NewZstdBlockEncoder("best", nil, 128*1024)
	require.NoError(t, err)
	defer func() { _ = enc.Close() }()

	emptyCompressed := enc.Encode(nil, nil)
	require.NotEmpty(t, emptyCompressed, "WithZeroFrames should emit valid frame for empty block")
	var emptyOut bytes.Buffer
	require.NoError(t, DecompressWithOptionalDictAndWindow(zc, &emptyOut, bytes.NewReader(emptyCompressed), 0, nil, 0))
	assert.Empty(t, emptyOut.Bytes())

	var sampleA, sampleB bytes.Buffer
	for i := range 300 {
		_, writeErr := fmt.Fprintf(&sampleA, "block_encoder_alpha_%04d_val_%x\n", i, (i*17)^0x3c)
		require.NoError(t, writeErr)
		_, writeErr = fmt.Fprintf(&sampleB, "block_encoder_beta_%04d_val_%x\n", i, (i*29)^0x5a)
		require.NoError(t, writeErr)
	}

	for _, payload := range [][]byte{sampleA.Bytes(), sampleB.Bytes()} {
		comp := enc.Encode(make([]byte, 0, len(payload)/2+64), payload)
		var out bytes.Buffer
		require.NoError(t, DecompressWithOptionalDictAndWindow(zc, &out, bytes.NewReader(comp), int64(len(payload)), nil, 0))
		assert.Equal(t, payload, out.Bytes())
	}

	samples := make([][]byte, 0, 8)
	for i := range 8 {
		var s bytes.Buffer
		for j := range 64 {
			_, writeErr := fmt.Fprintf(&s, "dict_train_%02d_%03d_%x\n", i, j, (i+1)*(j+3))
			require.NoError(t, writeErr)
		}
		samples = append(samples, s.Bytes())
	}
	dict, err := TrainDictionary(samples, 4096, "best")
	require.NoError(t, err)

	dictEnc, err := NewZstdBlockEncoder("best", dict, 64*1024)
	require.NoError(t, err)
	defer func() { _ = dictEnc.Close() }()

	for _, s := range samples[:2] {
		comp := dictEnc.Encode(nil, s)
		var out bytes.Buffer
		require.NoError(t, DecompressWithOptionalDictAndWindow(zc, &out, bytes.NewReader(comp), int64(len(s)), dict, 0))
		assert.Equal(t, s, out.Bytes())
	}
}

func TestZstdAndLZ4BlockDecoderReuse(t *testing.T) {
	t.Parallel()

	// ZstdBlockDecoder construction error paths, nil/closed Decode guards & nil close safety.
	var nilZstd *ZstdBlockDecoder
	nilZstd.Close()
	(&ZstdBlockDecoder{}).Close()
	require.ErrorIs(t, nilZstd.Decode(&bytes.Buffer{}, bytes.NewReader(nil), 0), ErrDecompressionFailed)
	require.ErrorIs(t, (&ZstdBlockDecoder{}).Decode(&bytes.Buffer{}, bytes.NewReader(nil), 0), ErrDecompressionFailed)

	var nilLZ4 *LZ4BlockDecoder
	require.ErrorIs(t, nilLZ4.Decode(&bytes.Buffer{}, bytes.NewReader(nil), 0), ErrDecompressionFailed)
	require.ErrorIs(t, (&LZ4BlockDecoder{}).Decode(&bytes.Buffer{}, bytes.NewReader(nil), 0), ErrDecompressionFailed)

	_, err := NewZstdBlockDecoder(nil, DefaultDecoderMaxWindow+1)
	require.ErrorIs(t, err, ErrWindowSizeExceeded)
	_, err = NewZstdBlockDecoder([]byte("corrupt-dict"), 0)
	require.ErrorIs(t, err, ErrDecompressionFailed)

	// Train dictionary and encode multiple distinct blocks, then decode all via one reusable decoder.
	samples := make([][]byte, 0, 6)
	for i := range 6 {
		var s bytes.Buffer
		for j := range 48 {
			_, wErr := fmt.Fprintf(&s, "reuse_block_%02d_entry_%03d_%x\n", i, j, (i+3)*(j+7))
			require.NoError(t, wErr)
		}
		samples = append(samples, s.Bytes())
	}
	dict, err := TrainDictionary(samples, 4096, "default")
	require.NoError(t, err)

	enc, err := NewZstdBlockEncoder("default", dict, 64*1024)
	require.NoError(t, err)
	defer func() { _ = enc.Close() }()

	dec, err := NewZstdBlockDecoder(dict, 64*1024)
	require.NoError(t, err)
	defer dec.Close()

	for _, raw := range samples {
		comp := enc.Encode(nil, raw)
		var out bytes.Buffer
		require.NoError(t, dec.Decode(&out, bytes.NewReader(comp), int64(len(raw))))
		assert.Equal(t, raw, out.Bytes())
	}

	// Error paths do not poison subsequent reuse.
	var errOut bytes.Buffer
	require.ErrorIs(t, dec.Decode(&errOut, bytes.NewReader(nil), -1), ErrSizeMismatch)
	require.ErrorIs(t, dec.Decode(&errOut, bytes.NewReader(nil), DefaultMaxPayloadSize+1), ErrSizeMismatch)
	require.ErrorIs(t, dec.Decode(&errOut, bytes.NewReader([]byte("not-zstd")), 10), ErrDecompressionFailed)
	comp0 := enc.Encode(nil, samples[0])
	require.ErrorIs(t, dec.Decode(&errOut, bytes.NewReader(comp0), int64(len(samples[0])-1)), ErrSizeMismatch)
	require.ErrorIs(t, dec.Decode(&errOut, bytes.NewReader(comp0), int64(len(samples[0])+1)), ErrSizeMismatch)

	errOut.Reset()
	require.NoError(t, dec.Decode(&errOut, bytes.NewReader(comp0), int64(len(samples[0]))))
	assert.Equal(t, samples[0], errOut.Bytes())

	// ZstdBlockDecoder enforces maxWindow and wraps ErrWindowSizeExceeded.
	largeRaw := bytes.Repeat([]byte("zstd-window-exceeded-check-0123456789abcdef"), 4000)
	var largeComp bytes.Buffer
	zstdCodec := NewZstdCodec()
	require.NoError(t, zstdCodec.Compress(&largeComp, largeRaw, "default"))
	tightDec, err := NewZstdBlockDecoder(nil, 1024)
	require.NoError(t, err)
	defer tightDec.Close()
	errOut.Reset()
	require.ErrorIs(t, tightDec.Decode(&errOut, bytes.NewReader(largeComp.Bytes()), int64(len(largeRaw))), ErrWindowSizeExceeded)

	// DecodeWithWindow updates the per-block window cap in-place while preserving pre-parsed dictionaries.
	require.ErrorIs(t, nilZstd.DecodeWithWindow(&errOut, bytes.NewReader(nil), 0, 1024), ErrDecompressionFailed)
	require.ErrorIs(t, dec.DecodeWithWindow(&errOut, bytes.NewReader(comp0), int64(len(samples[0])), DefaultDecoderMaxWindow+1),
		ErrWindowSizeExceeded)
	var winOut bytes.Buffer
	require.NoError(t, dec.DecodeWithWindow(&winOut, bytes.NewReader(comp0), int64(len(samples[0])), 4096))
	assert.Equal(t, samples[0], winOut.Bytes())
	winOut.Reset()
	require.NoError(t, dec.DecodeWithWindow(&winOut, bytes.NewReader(comp0), int64(len(samples[0])), 0))
	assert.Equal(t, samples[0], winOut.Bytes())
	winOut.Reset()
	require.ErrorIs(t, dec.DecodeWithWindow(&winOut, bytes.NewReader(largeComp.Bytes()), int64(len(largeRaw)), 1024),
		ErrWindowSizeExceeded)
	winOut.Reset()
	require.NoError(t, dec.DecodeWithWindow(&winOut, bytes.NewReader(comp0), int64(len(samples[0])), 64*1024))
	assert.Equal(t, samples[0], winOut.Bytes())

	// LZ4BlockDecoder reuse across valid blocks and error recovery.
	lz4Codec := NewLZ4Codec()
	lz4Dec := NewLZ4BlockDecoder()
	for _, raw := range samples[:3] {
		var comp bytes.Buffer
		require.NoError(t, lz4Codec.Compress(&comp, raw, "default"))
		var out bytes.Buffer
		require.NoError(t, lz4Dec.Decode(&out, bytes.NewReader(comp.Bytes()), int64(len(raw))))
		assert.Equal(t, raw, out.Bytes())
	}
	errOut.Reset()
	require.ErrorIs(t, lz4Dec.Decode(&errOut, bytes.NewReader(nil), -1), ErrSizeMismatch)
	require.ErrorIs(t, lz4Dec.Decode(&errOut, bytes.NewReader(nil), DefaultMaxPayloadSize+1), ErrSizeMismatch)
	require.ErrorIs(t, lz4Dec.Decode(&errOut, bytes.NewReader([]byte("bad-lz4")), 16), ErrDecompressionFailed)

	var compLZ4 bytes.Buffer
	require.NoError(t, lz4Codec.Compress(&compLZ4, samples[1], "default"))
	require.ErrorIs(t, lz4Dec.Decode(&errOut, bytes.NewReader(compLZ4.Bytes()), int64(len(samples[1])-1)), ErrSizeMismatch)
	require.ErrorIs(t, lz4Dec.Decode(&errOut, bytes.NewReader(compLZ4.Bytes()), int64(len(samples[1])+5)), ErrSizeMismatch)
	errOut.Reset()
	require.NoError(t, lz4Dec.Decode(&errOut, bytes.NewReader(compLZ4.Bytes()), int64(len(samples[1]))))
	assert.Equal(t, samples[1], errOut.Bytes())
}
