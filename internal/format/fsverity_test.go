package format

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func naiveFsVeritySHA256(data []byte) [HashLen]byte {
	var rootHash [HashLen]byte
	if len(data) > 0 {
		level := make([]byte, 0, ((len(data)+fsVerityBlockSize-1)/fsVerityBlockSize)*HashLen)
		for off := 0; off < len(data); off += fsVerityBlockSize {
			var blk [fsVerityBlockSize]byte
			copy(blk[:], data[off:min(off+fsVerityBlockSize, len(data))])
			sum := sha256.Sum256(blk[:])
			level = append(level, sum[:]...)
		}
		for len(level) > HashLen {
			next := make([]byte, 0, ((len(level)+fsVerityBlockSize-1)/fsVerityBlockSize)*HashLen)
			for off := 0; off < len(level); off += fsVerityBlockSize {
				var blk [fsVerityBlockSize]byte
				copy(blk[:], level[off:min(off+fsVerityBlockSize, len(level))])
				sum := sha256.Sum256(blk[:])
				next = append(next, sum[:]...)
			}
			level = next
		}
		copy(rootHash[:], level)
	}
	var desc [fsVerityDescriptorSize]byte
	desc[0] = fsVerityVersion
	desc[1] = fsVerityHashAlgSHA256
	desc[2] = fsVerityLogBlockSize
	binary.LittleEndian.PutUint64(desc[fsVerityDescSizeOffset:fsVerityDescRootOffset], uint64(len(data)))
	if len(data) > 0 {
		copy(desc[fsVerityDescRootOffset:fsVerityDescRootOffset+HashLen], rootHash[:])
	}
	return sha256.Sum256(desc[:])
}

func TestComputeFsVeritySHA256_NaiveAndStreamingParity(t *testing.T) {
	t.Parallel()

	// Sizes covering 0B, single-block unaligned/exact, 2-block, 1-full-internal-block (128 leaves),
	// 2-level boundary (129 leaves), and 3-level boundary (128*128 + 1 leaves = ~64 MiB sparse).
	sizes := []int{
		0,
		1,
		31,
		4095,
		4096,
		4097,
		8192,
		127*fsVerityBlockSize + 17,
		128 * fsVerityBlockSize,
		128*fsVerityBlockSize + 1,
		256*fsVerityBlockSize + 777,
	}

	chunkPatterns := []int{1, 7, 513, 4096, 16384}

	for _, sz := range sizes {
		payload := make([]byte, sz)
		for i := range payload {
			payload[i] = byte((i*131 + (i >> 5)) & 0xff)
		}
		want := naiveFsVeritySHA256(payload)
		got := ComputeFsVeritySHA256(payload)
		require.Equal(t, want, got, "ComputeFsVeritySHA256 mismatch at size=%d", sz)

		for _, step := range chunkPatterns {
			h := NewFsVerityHasher()
			n, err := h.Write(nil)
			require.NoError(t, err)
			require.Zero(t, n)

			for off := 0; off < len(payload); off += step {
				end := min(off+step, len(payload))
				wn, wErr := h.Write(payload[off:end])
				require.NoError(t, wErr)
				require.Equal(t, end-off, wn)
			}
			require.Equal(t, want, h.Sum(), "streaming Sum mismatch at size=%d step=%d", sz, step)
			// Repeated Sum() returns identical result.
			require.Equal(t, want, h.Sum(), "repeated Sum mismatch at size=%d", sz)
			// Write after Sum returns an error.
			_, afterErr := h.Write([]byte{1})
			require.Error(t, afterErr)

			h.Reset()
			_, err = h.Write(payload)
			require.NoError(t, err)
			require.Equal(t, want, h.Sum(), "Sum after Reset mismatch at size=%d", sz)
		}
	}
}

func TestFsVerityHasher_ThreeLevelTreeAndEmptyDigest(t *testing.T) {
	t.Parallel()

	// Verify canonical empty descriptor digest against explicit manual construction.
	var emptyDesc [fsVerityDescriptorSize]byte
	emptyDesc[0] = 1
	emptyDesc[1] = 1
	emptyDesc[2] = 12
	wantEmpty := sha256.Sum256(emptyDesc[:])
	assert.Equal(t, wantEmpty, ComputeFsVeritySHA256(nil))
	assert.Equal(t, wantEmpty, ComputeFsVeritySHA256([]byte{}))

	// 128*128 + 1 = 16,385 leaf blocks (67,112,960 bytes) triggers a 3-level Merkle tree.
	const threeLevelSize = 128*128*fsVerityBlockSize + 1
	payload := make([]byte, threeLevelSize)
	payload[0] = 0x42
	payload[len(payload)-1] = 0x99

	want := naiveFsVeritySHA256(payload)
	got := ComputeFsVeritySHA256(payload)
	assert.Equal(t, hex.EncodeToString(want[:]), hex.EncodeToString(got[:]))
}

func TestFsVerityHasher_BoundedMemoryState(t *testing.T) {
	// Measure total allocated bytes when streaming 8 MiB (2048 blocks -> 2 internal levels).
	// Must remain strictly <= 32 KiB regardless of payload size.
	const streamBytes = 8 * 1024 * 1024
	const chunkSize = 64 * 1024
	const maxAllowedAlloc = 32 * 1024

	chunk := make([]byte, chunkSize)
	for i := range chunk {
		chunk[i] = byte(i)
	}

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	h := NewFsVerityHasher()
	for written := 0; written < streamBytes; written += chunkSize {
		_, err := h.Write(chunk)
		require.NoError(t, err)
	}
	_ = h.Sum()

	runtime.ReadMemStats(&after)
	delta := after.TotalAlloc - before.TotalAlloc
	assert.LessOrEqual(t, delta, uint64(maxAllowedAlloc), "streaming FsVerityHasher must use <= 32 KiB bounded heap")
}

func TestFsVerityHasher_ResetZeroValueAndLevelGuard(t *testing.T) {
	t.Parallel()

	// Reset on zero-value hasher initializes level-0 SHA-256 state cleanly.
	var zero FsVerityHasher
	zero.Reset()
	require.NotNil(t, zero.levels[0].h)
	_, err := zero.Write([]byte("after-zero-reset"))
	require.NoError(t, err)
	assert.Equal(t, ComputeFsVeritySHA256([]byte("after-zero-reset")), zero.Sum())

	// pushHash ignores levels at or above fsVerityMaxLevels without panicking.
	zero.pushHash(fsVerityMaxLevels, [HashLen]byte{})
	assert.Equal(t, ComputeFsVeritySHA256([]byte("after-zero-reset")), zero.Sum())

	// Defensive Sum guard breaks cleanly if totalBytes > 0 without any level-1 hash.
	emptyL1 := NewFsVerityHasher()
	emptyL1.totalBytes = 1
	assert.NotEqual(t, [HashLen]byte{}, emptyL1.Sum())
}
