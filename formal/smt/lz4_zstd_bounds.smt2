; SMT-LIB2 64-bit signed bitvector proof for Zstd frame window caps and LZ4/bounded-writer streaming limits.
; Matches internal/codec/zstd.go, internal/codec/lz4.go, and rust/crates/microfat-stub-runtime/src/.
;
; Expected output: sat, unsat, unsat, sat, unsat, sat, unsat, unsat

(set-logic QF_BV)

(define-fun ZERO64 () (_ BitVec 64) #x0000000000000000)
(define-fun MIN_ZSTD_WIN () (_ BitVec 64) #x0000000000000400)     ; 1024 B
(define-fun MAX_ZSTD_WIN () (_ BitVec 64) #x0000000008000000)     ; 128 MiB
(define-fun ZSTD_OVERHEAD () (_ BitVec 64) #x0000000000400000)    ; 4 MiB
(define-fun MAX_DECODER_MEM () (_ BitVec 64) #x0000000020000000)  ; 512 MiB
(define-fun MAX_LZ4_BLK () (_ BitVec 64) #x0000000000400000)      ; 4 MiB (LZ4 standard frame)
(define-fun MAX_LZ4_LEGACY_BLK () (_ BitVec 64) #x0000000000800000) ; 8 MiB (LZ4 legacy frame 0x184C2102)
(define-fun LZ4_ALLOWANCE () (_ BitVec 64) #x0000000000c08000)    ; 12 MiB + 32 KiB
(define-fun MIN_HEADROOM () (_ BitVec 64) #x0000000004000000)     ; 64 MiB
(define-fun MAX_PAYLOAD () (_ BitVec 64) #x0000000040000000)      ; 1 GiB
(define-fun INT64_MAX () (_ BitVec 64) #x7fffffffffffffff)

; --- Zstd skippable frame & window bounds ---
(declare-const win (_ BitVec 64))
(declare-const curOff (_ BitVec 64))
(declare-const endOff (_ BitVec 64))
(declare-const skipTotal (_ BitVec 64))
(declare-const decMem (_ BitVec 64))

(assert (bvsge curOff ZERO64))
(assert (bvslt curOff endOff))
(assert (bvsgt skipTotal ZERO64))
(assert (bvsle skipTotal (bvsub endOff curOff)))

(assert (bvsge win MIN_ZSTD_WIN))
(assert (bvsle win MAX_ZSTD_WIN))
(assert (= decMem (bvadd (bvadd win win) ZSTD_OVERHEAD)))

; 1. Satisfiability check: max Zstd window is strictly within decoder cap (2*128MiB + 4MiB <= 512MiB).
(push 1)
(assert (= win MAX_ZSTD_WIN))
(check-sat)
(pop 1)

; 2. Negated Property A: bounded skippable advance cannot wrap int64 or overshoot endOff.
(push 1)
(assert (not (and
  (bvslt curOff (bvadd curOff skipTotal))
  (bvsle (bvadd curOff skipTotal) endOff))))
(check-sat)
(pop 1)

; 3. Negated Property B: Zstd decoder workspace never exceeds MAX_DECODER_MEM or wraps int64.
(push 1)
(assert (not (and
  (bvsgt decMem ZERO64)
  (bvsle decMem MAX_DECODER_MEM)
  (bvsle decMem INT64_MAX))))
(check-sat)
(pop 1)

; --- LZ4 block header length & bounded decompression output guard ---
(declare-const blockHdr (_ BitVec 32))
(declare-const blkLen (_ BitVec 64))
(declare-const written (_ BitVec 64))
(declare-const chunk (_ BitVec 64))
(declare-const expectedSize (_ BitVec 64))

(assert (= blkLen ((_ zero_extend 32) (bvand blockHdr #x7fffffff))))
(assert (bvsle blkLen MAX_LZ4_BLK))

(assert (bvsge written ZERO64))
(assert (bvsge chunk ZERO64))
(assert (bvsle expectedSize MAX_PAYLOAD))
(assert (bvsle written expectedSize))
(assert (bvsle chunk (bvsub expectedSize written)))

; 4. Satisfiability check: full 4 MiB LZ4 block header + uncompressed chunk admitted cleanly.
(push 1)
(assert (= blkLen MAX_LZ4_BLK))
(assert (= chunk blkLen))
(check-sat)
(pop 1)

; 5. Negated Property C: boundedWriter addition cannot overflow signed int64 or exceed declared UncompressedSize.
(push 1)
(assert (not (and
  (bvsle ZERO64 (bvadd written chunk))
  (bvsle (bvadd written chunk) expectedSize)
  (bvsle (bvadd written chunk) MAX_PAYLOAD))))
(check-sat)
(pop 1)

; --- LZ4 legacy 8 MiB block bound & non-mmap simultaneous compressed+uncompressed accounting ---
(declare-const legacyChunk (_ BitVec 64))
(declare-const lz4Comp (_ BitVec 64))
(declare-const lz4Uncomp (_ BitVec 64))
(declare-const lz4MappedMem (_ BitVec 64))
(declare-const lz4UnmappedMem (_ BitVec 64))

(assert (bvsge legacyChunk ZERO64))
(assert (bvsle legacyChunk MAX_LZ4_LEGACY_BLK))
(assert (bvsle legacyChunk (bvsub expectedSize written)))

(assert (bvsge lz4Comp ZERO64))
(assert (bvsle lz4Comp MAX_PAYLOAD))
(assert (bvsgt lz4Uncomp ZERO64))
(assert (bvsle lz4Uncomp MAX_PAYLOAD))
(assert (= lz4MappedMem (bvadd (bvadd lz4Uncomp LZ4_ALLOWANCE) MIN_HEADROOM)))
(assert (= lz4UnmappedMem (bvadd lz4MappedMem lz4Comp)))

; 6. Satisfiability check: full 8 MiB legacy LZ4 block + max non-mmap payload accounting are feasible.
(push 1)
(assert (= legacyChunk MAX_LZ4_LEGACY_BLK))
(assert (= lz4Comp MAX_PAYLOAD))
(assert (= lz4Uncomp MAX_PAYLOAD))
(check-sat)
(pop 1)

; 7. Negated Property D: legacy 8 MiB LZ4 output stays within expectedSize/MAX_PAYLOAD and LZ4_ALLOWANCE covers 8 MiB.
(push 1)
(assert (not (and
  (bvsle MAX_LZ4_LEGACY_BLK LZ4_ALLOWANCE)
  (bvsle ZERO64 (bvadd written legacyChunk))
  (bvsle (bvadd written legacyChunk) expectedSize)
  (bvsle (bvadd written legacyChunk) MAX_PAYLOAD))))
(check-sat)
(pop 1)

; 8. Negated Property E: non-mmap LZ4 extraction accounting (uncompressed + compressed + allowance + headroom)
; cannot overflow signed int64 and dominates mapped accounting (non-strictly for compressed >= 0).
(push 1)
(assert (not (and
  (bvsgt lz4MappedMem ZERO64)
  (bvsle lz4MappedMem INT64_MAX)
  (bvsge lz4UnmappedMem lz4MappedMem)
  (bvsle lz4UnmappedMem INT64_MAX))))
(check-sat)
(pop 1)
