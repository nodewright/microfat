package releasecheck

import (
	"errors"
	"io"
	"path/filepath"
	"testing"

	"github.com/nodewright/microfat/internal/codec"
	"github.com/nodewright/microfat/internal/format"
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
