package pack

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/nodewright/microfat/internal/codec"
	"github.com/nodewright/microfat/internal/format"
	"github.com/stretchr/testify/require"
)

const (
	testZstdSkippableMagic    uint32 = 0x184D2A50
	testZstdMaxSkippableOK           = 8
	testZstdExcessiveSkip            = 9
	testZstdPayloadBytes             = 4096
	testZstdCreatedUnix       int64  = 1_700_000_000
	testZstdStubFill                 = 0x90
	testZstdStubLen                  = 64
	testZstdSkippableFrameLen        = 8
)

func prependEmptyZstdSkippableFrames(zstdFrame []byte, count int) []byte {
	out := make([]byte, 0, count*testZstdSkippableFrameLen+len(zstdFrame))
	var hdr [testZstdSkippableFrameLen]byte
	binary.LittleEndian.PutUint32(hdr[0:4], testZstdSkippableMagic)
	binary.LittleEndian.PutUint32(hdr[4:8], 0)
	for range count {
		out = append(out, hdr[:]...)
	}
	return append(out, zstdFrame...)
}

func buildCraftedV2ZstdBundle(t *testing.T, skipCount int) ([]byte, []byte) {
	t.Helper()
	raw := bytes.Repeat([]byte("microfat-v2-zstd-skippable-regression-payload!"), testZstdPayloadBytes/46+1)[:testZstdPayloadBytes]
	rawSum := sha256.Sum256(raw)

	var zstdBuf bytes.Buffer
	zstdCodec, err := codec.Get(codec.AlgorithmZstd)
	require.NoError(t, err)
	require.NoError(t, zstdCodec.Compress(&zstdBuf, raw, "default"))

	payload := prependEmptyZstdSkippableFrames(zstdBuf.Bytes(), skipCount)

	var bundle bytes.Buffer
	bundle.Write(bytes.Repeat([]byte{testZstdStubFill}, testZstdStubLen))
	payloadOff := int64(bundle.Len())
	bundle.Write(payload)

	idx := &format.Index{
		Version:     format.FormatVersion2,
		AppName:     "skippable-v2-test",
		TargetOS:    testOSLinux,
		TargetArch:  testArchAMD64,
		CreatedUnix: testZstdCreatedUnix,
		Variants: []format.VariantEntry{
			{
				Level:            "v1",
				Offset:           payloadOff,
				CompressedSize:   int64(len(payload)),
				UncompressedSize: int64(len(raw)),
				SHA256:           hex.EncodeToString(rawSum[:]),
				Compression:      codec.AlgorithmZstd,
			},
		},
	}
	_, err = format.WriteIndexAndTrailer(&bundle, idx, int64(bundle.Len()))
	require.NoError(t, err)
	return bundle.Bytes(), raw
}

func buildCraftedV3ZstdBundle(t *testing.T, skipCount int) ([]byte, []byte) {
	t.Helper()
	raw := bytes.Repeat([]byte("microfat-v3-zstd-skippable-regression-payload!"), testZstdPayloadBytes/46+1)[:testZstdPayloadBytes]
	rawSum := sha256.Sum256(raw)

	var zstdBuf bytes.Buffer
	zstdCodec, err := codec.Get(codec.AlgorithmZstd)
	require.NoError(t, err)
	require.NoError(t, zstdCodec.Compress(&zstdBuf, raw, "default"))

	blockComp := prependEmptyZstdSkippableFrames(zstdBuf.Bytes(), skipCount)

	var bundle bytes.Buffer
	bundle.Write(bytes.Repeat([]byte{testZstdStubFill}, testZstdStubLen))
	blkOff := uint64(bundle.Len())
	bundle.Write(blockComp)

	v3 := &format.V3Index{
		Version:     format.FormatVersion3,
		AppName:     "skippable-v3-test",
		TargetOS:    testOSLinux,
		TargetArch:  testArchAMD64,
		CreatedUnix: testZstdCreatedUnix,
		Machine:     format.V3MachineX86_64,
		Blocks: []format.V3BlockMeta{
			{
				Offset:         blkOff,
				CompressedSize: uint32(len(blockComp)),
				RawSize:        uint32(len(raw)),
				Codec:          format.V3CodecZstd,
				SHA256:         rawSum,
			},
		},
		Variants: []format.V3VariantMeta{
			{
				Level:            "v1",
				UncompressedSize: uint64(len(raw)),
				OrigSHA256:       rawSum,
				Extents: []format.V3Extent{
					{
						BlockIdx:      0,
						VariantOffset: 0,
						Length:        uint32(len(raw)),
					},
				},
			},
		},
	}
	_, err = format.WriteV3IndexAndTrailer(&bundle, v3, int64(bundle.Len()))
	require.NoError(t, err)
	return bundle.Bytes(), raw
}

func TestZstdExcessiveSkippableFramesRejectedAcrossGoPaths(t *testing.T) {
	t.Parallel()

	formats := []struct {
		name  string
		build func(t *testing.T, skipCount int) ([]byte, []byte)
	}{
		{name: "format-v2", build: buildCraftedV2ZstdBundle},
		{name: "format-v3", build: buildCraftedV3ZstdBundle},
	}

	for _, f := range formats {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()

			// Positive control: 8 leading skippable frames succeed across all paths.
			okBundle, wantRaw := f.build(t, testZstdMaxSkippableOK)
			okReader := bytes.NewReader(okBundle)

			_, verifyRes, err := VerifyBinary(okReader, int64(len(okBundle)))
			require.NoError(t, err)
			require.Len(t, verifyRes, 1)
			require.True(t, verifyRes[0].Valid, "8 skippable frames should verify: %v", verifyRes[0].Error)

			_, _, gotRaw, err := ExtractVariantBytes(okReader, int64(len(okBundle)), "v1")
			require.NoError(t, err)
			require.Equal(t, wantRaw, gotRaw)

			okCacheDir := filepath.Join(t.TempDir(), "cache-ok")
			require.NoError(t, os.MkdirAll(okCacheDir, 0o700))
			_, prewarmRes, err := PrewarmBinary(okReader, int64(len(okBundle)), []string{"v1"}, okCacheDir)
			require.NoError(t, err)
			require.Len(t, prewarmRes, 1)

			_, _, err = InspectBuildInfo(okReader, int64(len(okBundle)))
			require.NoError(t, err)

			// Attack case: 9 leading skippable frames must fail closed across verify, extract, prewarm, and buildinfo.
			badBundle, _ := f.build(t, testZstdExcessiveSkip)
			badReader := bytes.NewReader(badBundle)

			_, badVerifyRes, err := VerifyBinary(badReader, int64(len(badBundle)))
			require.NoError(t, err)
			require.Len(t, badVerifyRes, 1)
			require.False(t, badVerifyRes[0].Valid, "9 skippable frames must fail VerifyBinary")
			require.ErrorIs(t, badVerifyRes[0].Error, codec.ErrDecompressionFailed)

			_, _, _, err = ExtractVariantBytes(badReader, int64(len(badBundle)), "v1")
			require.ErrorIs(t, err, codec.ErrDecompressionFailed)

			badCacheDir := filepath.Join(t.TempDir(), "cache-bad")
			require.NoError(t, os.MkdirAll(badCacheDir, 0o700))
			_, _, err = PrewarmBinary(badReader, int64(len(badBundle)), []string{"v1"}, badCacheDir)
			require.ErrorIs(t, err, codec.ErrDecompressionFailed)

			_, _, err = InspectBuildInfo(badReader, int64(len(badBundle)))
			require.ErrorIs(t, err, codec.ErrDecompressionFailed)
		})
	}
}
