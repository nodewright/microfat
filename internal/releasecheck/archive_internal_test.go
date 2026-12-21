package releasecheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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

type failingReaderAt struct {
	err error
}

func (f failingReaderAt) ReadAt([]byte, int64) (int, error) {
	return 0, f.err
}

type shortEOFReaderAt struct {
	data []byte
}

func (s shortEOFReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(s.data)) {
		return 0, io.EOF
	}
	n := copy(p, s.data[off:])
	return n, io.EOF
}

func TestVerifyUncompressedAndSpooledVariantFactsErrors(t *testing.T) {
	t.Parallel()

	const expectedSize = 32
	entry := format.VariantEntry{
		Level:            "v1",
		Offset:           0,
		CompressedSize:   expectedSize,
		UncompressedSize: expectedSize,
		Compression:      codec.AlgorithmNone,
	}
	hashBuf := make([]byte, variantHashBufBytes)

	// 1. io.CopyBuffer read error in verifyUncompressedV2VariantFacts.
	_, err := verifyUncompressedV2VariantFacts(failingReaderAt{err: errors.New("synthetic read error")}, entry, hashBuf)
	require.ErrorContains(t, err, "decompressing variant v1")

	// 2. Short read (io.EOF before UncompressedSize) in verifyUncompressedV2VariantFacts.
	_, err = verifyUncompressedV2VariantFacts(shortEOFReaderAt{data: []byte("short")}, entry, hashBuf)
	require.ErrorContains(t, err, "short read")

	// 3. os.CreateTemp error in verifySpooledVariantFacts when stagingDir does not exist.
	missingDir := filepath.Join(t.TempDir(), "nonexistent-staging")
	_, err = verifySpooledVariantFacts(nil, &format.Index{}, entry, nil, missingDir)
	require.ErrorContains(t, err, "creating variant spool file")
}

func TestFormatV3ArchiveDefensiveBranches(t *testing.T) {
	t.Parallel()

	payload := []byte("format-v3-internal-defensive-payload-0123456789")
	origSum := sha256.Sum256(payload)
	origHex := hex.EncodeToString(origSum[:])

	fatPath := filepath.Join(t.TempDir(), "fat-v3")
	var buf bytes.Buffer
	buf.WriteString("STUB")
	blkOff := uint64(buf.Len())
	buf.Write(payload)
	v3 := &format.V3Index{
		Version:    format.FormatVersion3,
		AppName:    "rc-v3",
		TargetOS:   releaseOSLinux,
		TargetArch: ArchAMD64,
		Machine:    format.V3MachineNone,
		Blocks: []format.V3BlockMeta{
			{
				Offset:         blkOff,
				CompressedSize: uint32(len(payload)),
				RawSize:        uint32(len(payload)),
				Codec:          format.V3CodecNone,
				SHA256:         origSum,
			},
		},
		Variants: []format.V3VariantMeta{
			{
				Level:            "v1",
				UncompressedSize: uint64(len(payload)),
				OrigSHA256:       origSum,
				Extents:          []format.V3Extent{{BlockIdx: 0, VariantOffset: 0, Length: uint32(len(payload))}},
			},
			{
				Level:            "v2",
				UncompressedSize: uint64(len(payload)),
				OrigSHA256:       origSum,
				Extents:          []format.V3Extent{{BlockIdx: 0, VariantOffset: 0, Length: uint32(len(payload))}},
			},
		},
	}
	_, err := format.WriteV3IndexAndTrailer(&buf, v3, int64(buf.Len()))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(fatPath, buf.Bytes(), 0o600))

	f, err := os.Open(fatPath)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()

	idx := v3.ToIndex()
	stagingDir := t.TempDir()

	// 1. NewV3VariantCache error in decompressAndVerifyVariants (invalid/unreadable shared dictionary).
	badDictV3 := *v3
	badDictV3.HasDict = true
	badDictV3.DictOffset = 999999
	badDictV3.DictSize = 16
	badDictIdx := *idx
	badDictIdx.V3 = &badDictV3
	err = decompressAndVerifyVariants(f, &badDictIdx, []string{"v1", "v2"}, nil, &ArchiveFacts{
		StagingDir:       stagingDir,
		EmbeddedVariants: make(map[string]*VariantFacts),
	}, ValidateOptions{})
	require.ErrorContains(t, err, "reading shared dictionary")

	// 2. FindVariant fallback when idx.Variants order differs from idx.V3.Variants.
	reorderedIdx := *idx
	reorderedIdx.Variants = []format.VariantEntry{idx.Variants[1], idx.Variants[0]}
	reorderedFacts := &ArchiveFacts{
		StagingDir:       stagingDir,
		EmbeddedVariants: make(map[string]*VariantFacts),
	}
	require.NoError(t, decompressAndVerifyVariants(f, &reorderedIdx, []string{"v1", "v2"}, nil, reorderedFacts, ValidateOptions{}))
	assert.Equal(t, origHex, reorderedFacts.EmbeddedVariants["v1"].SHA256)
	assert.Equal(t, origHex, reorderedFacts.EmbeddedVariants["v2"].SHA256)

	// 3. Missing V3 variant fails with ErrInvalidVariant in decompressAndVerifyVariants.
	missingV3 := *v3
	missingV3.Variants = append([]format.V3VariantMeta(nil), v3.Variants[:1]...)
	missingIdx := *idx
	missingIdx.V3 = &missingV3
	err = decompressAndVerifyVariants(f, &missingIdx, []string{"v1", "v2"}, nil, &ArchiveFacts{
		StagingDir:       stagingDir,
		EmbeddedVariants: make(map[string]*VariantFacts),
	}, ValidateOptions{})
	require.ErrorIs(t, err, format.ErrInvalidVariant)

	// 4. verifyDecompressedVariantToWriter with v3Cache == nil fallback + defensive hash checks.
	var out bytes.Buffer
	gotHash, err := verifyDecompressedVariantToWriter(f, idx, nil, &v3.Variants[0], idx.Variants[0], nil, &out)
	require.NoError(t, err)
	assert.Equal(t, origHex, gotHash)
	assert.Equal(t, payload, out.Bytes())

	// v3Var == nil -> ErrInvalidV3Index.
	out.Reset()
	_, err = verifyDecompressedVariantToWriter(f, idx, nil, nil, idx.Variants[0], nil, &out)
	require.ErrorIs(t, err, format.ErrInvalidV3Index)

	// !format.ValidateChecksum(v.SHA256) -> ErrInvalidChecksum.
	badFmtEntry := idx.Variants[0]
	badFmtEntry.SHA256 = "not-a-sha256"
	out.Reset()
	_, err = verifyDecompressedVariantToWriter(f, idx, nil, &v3.Variants[0], badFmtEntry, nil, &out)
	require.ErrorIs(t, err, format.ErrInvalidChecksum)

	// v.SHA256 != hex(v3Var.OrigSHA256) -> checksum mismatch.
	mismatchEntry := idx.Variants[0]
	mismatchEntry.SHA256 = strings.Repeat("0", len(origHex))
	out.Reset()
	_, err = verifyDecompressedVariantToWriter(f, idx, nil, &v3.Variants[0], mismatchEntry, nil, &out)
	require.ErrorContains(t, err, "checksum mismatch")
}
