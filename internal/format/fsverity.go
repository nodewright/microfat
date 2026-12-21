package format

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
)

const (
	fsVerityVersion        uint8 = 1
	fsVerityHashAlgSHA256  uint8 = 1
	fsVerityLogBlockSize   uint8 = 12
	fsVerityBlockSize            = 1 << fsVerityLogBlockSize // 4096 bytes
	fsVerityDescriptorSize       = 256
	fsVerityMaxLevels            = 8 // Supports payloads up to 4096 * 128^7 bytes (> 2^60 B).
	fsVerityDescSizeOffset       = 8
	fsVerityDescRootOffset       = 16
)

var fsVerityZeroBlock [fsVerityBlockSize]byte

type fsVerityMerkleLevel struct {
	h         hash.Hash
	firstHash [HashLen]byte
	hasFirst  bool
	multi     bool
	inBlock   int
}

// FsVerityHasher computes canonical Linux fs-verity SHA-256 digests (`version=1`, `hash_algorithm=1`,
// `log_blocksize=12`, `salt_size=0`) in streaming O(log N) bounded state without buffering payloads.
type FsVerityHasher struct {
	levels      [fsVerityMaxLevels]fsVerityMerkleLevel
	sumScratch  [HashLen]byte
	pushScratch [HashLen]byte
	totalBytes  uint64
	finalized   bool
	finalSum    [HashLen]byte
}

// NewFsVerityHasher returns an initialized streaming fs-verity Merkle tree hasher.
func NewFsVerityHasher() *FsVerityHasher {
	h := &FsVerityHasher{}
	h.levels[0].h = sha256.New()
	return h
}

// Reset clears the hasher state for reuse on a new payload.
func (h *FsVerityHasher) Reset() {
	for i := range h.levels {
		if h.levels[i].h != nil {
			h.levels[i].h.Reset()
		}
		h.levels[i].firstHash = [HashLen]byte{}
		h.levels[i].hasFirst = false
		h.levels[i].multi = false
		h.levels[i].inBlock = 0
	}
	if h.levels[0].h == nil {
		h.levels[0].h = sha256.New()
	}
	h.totalBytes = 0
	h.finalized = false
	h.finalSum = [HashLen]byte{}
}

// Write streams payload bytes into the leaf level of the fs-verity Merkle tree.
func (h *FsVerityHasher) Write(p []byte) (int, error) {
	if h.finalized {
		return 0, errors.New("fs-verity hasher already finalized")
	}
	if len(p) == 0 {
		return 0, nil
	}
	h.totalBytes += uint64(len(p))
	rem := p
	l0 := &h.levels[0]
	for len(rem) > 0 {
		space := fsVerityBlockSize - l0.inBlock
		take := min(len(rem), space)
		_, _ = l0.h.Write(rem[:take])
		l0.inBlock += take
		rem = rem[take:]
		if l0.inBlock == fsVerityBlockSize {
			l0.h.Sum(h.sumScratch[:0])
			l0.h.Reset()
			l0.inBlock = 0
			h.pushHash(1, h.sumScratch)
		}
	}
	return len(p), nil
}

func (h *FsVerityHasher) pushHash(lvl int, digest [HashLen]byte) {
	if lvl >= fsVerityMaxLevels {
		return
	}
	l := &h.levels[lvl]
	if !l.hasFirst {
		l.firstHash = digest
		l.hasFirst = true
		return
	}
	if !l.multi {
		l.multi = true
		if l.h == nil {
			l.h = sha256.New()
		}
		h.pushScratch = l.firstHash
		_, _ = l.h.Write(h.pushScratch[:])
		l.inBlock = HashLen
	}
	h.pushScratch = digest
	_, _ = l.h.Write(h.pushScratch[:])
	l.inBlock += HashLen
	if l.inBlock == fsVerityBlockSize {
		l.h.Sum(h.sumScratch[:0])
		l.h.Reset()
		l.inBlock = 0
		h.pushHash(lvl+1, h.sumScratch)
	}
}

// Sum finalizes the Merkle tree and returns the 32-byte fs-verity descriptor digest.
func (h *FsVerityHasher) Sum() [HashLen]byte {
	if h.finalized {
		return h.finalSum
	}
	h.finalized = true

	var rootHash [HashLen]byte
	if h.totalBytes > 0 {
		l0 := &h.levels[0]
		if l0.inBlock > 0 {
			pad := fsVerityBlockSize - l0.inBlock
			_, _ = l0.h.Write(fsVerityZeroBlock[:pad])
			l0.h.Sum(h.sumScratch[:0])
			h.pushHash(1, h.sumScratch)
		}
		for lvl := 1; lvl < fsVerityMaxLevels; lvl++ {
			l := &h.levels[lvl]
			if !l.hasFirst {
				break
			}
			if !l.multi {
				rootHash = l.firstHash
				break
			}
			if l.inBlock > 0 {
				pad := fsVerityBlockSize - l.inBlock
				_, _ = l.h.Write(fsVerityZeroBlock[:pad])
				l.h.Sum(h.sumScratch[:0])
				h.pushHash(lvl+1, h.sumScratch)
			}
		}
	}

	var desc [fsVerityDescriptorSize]byte
	desc[0] = fsVerityVersion
	desc[1] = fsVerityHashAlgSHA256
	desc[2] = fsVerityLogBlockSize
	desc[3] = 0
	binary.LittleEndian.PutUint64(desc[fsVerityDescSizeOffset:fsVerityDescRootOffset], h.totalBytes)
	if h.totalBytes > 0 {
		copy(desc[fsVerityDescRootOffset:fsVerityDescRootOffset+HashLen], rootHash[:])
	}
	h.finalSum = sha256.Sum256(desc[:])
	return h.finalSum
}

// ComputeFsVeritySHA256 computes the canonical Linux fs-verity SHA-256 digest of data.
func ComputeFsVeritySHA256(data []byte) [HashLen]byte {
	h := NewFsVerityHasher()
	_, _ = h.Write(data)
	return h.Sum()
}
