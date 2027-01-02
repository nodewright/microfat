//! Verified payload streaming, Zstd/LZ4/none decompression, dictionary SHA-256 checking,
//! and cgroup extraction budget enforcement.

use alloc::vec;
use alloc::vec::Vec;
use core::cmp;
use core::hash::Hasher as _;

use lz4_flex::block::{decompress_into, decompress_into_with_dict};
use microfat_stub_core::cgroup::{
    extraction_memory, zstd_decoder_memory, DEFAULT_MIN_HEADROOM_BYTES,
    DEFAULT_ZSTD_MAX_DECODER_MEMORY, DEFAULT_ZSTD_MAX_WINDOW, DEFAULT_ZSTD_OVERHEAD_BYTES,
    UNLIMITED_CGROUP_V1_THRESHOLD,
};
use microfat_stub_core::codec_bounds::{
    compute_extraction_zstd_max_window, lz4_block_max_size, parse_zstd_window_descriptor,
    LZ4F_LEGACY_MAGIC, LZ4F_MAGIC, LZ4_DECODER_ALLOWANCE, LZ4_DICT_MAX, LZ4_SKIPPABLE_BASE,
    LZ4_SKIPPABLE_MASK, MAX_ZSTD_WINDOW, MIN_ZSTD_WINDOW, NONE_COPY_ALLOWANCE,
    ZSTD_FALLBACK_ALLOWANCE, ZSTD_MAX_SKIPPABLE_FRAMES, ZSTD_SKIPPABLE_BASE, ZSTD_SKIPPABLE_MASK,
};
use microfat_stub_core::format::{Compression, DictMeta, FormatError, SelectedVariant};
use microfat_stub_core::format_v3::{V3FormatError, V3SelectedVariant};
use twox_hash::XxHash32;
use zrip_core::dict::Dictionary as ZstdDictionary;
use zrip_core::error::DecompressError as ZstdDecompressError;
use zrip_core::frame::header::parse_frame_header;
use zrip_core::frame::ZSTD_MAGIC;
use zrip_decode::frame::find_frame_compressed_size;
use zrip_decode::DecompressContext as ZstdDecompressContext;

use crate::cgroup_linux::CgroupLimits;
use crate::io::{
    fstat_fd, pread_exact, pread_up_to, read_range, write_all_fd, ByteCow, MappedFile,
    MappedWritableFile,
};
use crate::sha256_hw::FastSha256;
use crate::telemetry::fatal;

pub const IO_BUF_SIZE: usize = 256 * 1024;

#[derive(Clone, Copy)]
pub struct DispatchVariant<'a> {
    pub level: &'a [u8],
    pub sha256: [u8; 32],
    pub fsverity_sha256: Option<[u8; 32]>,
    pub uncompressed_size: u64,
}

impl<'a> From<&'a SelectedVariant<'a>> for DispatchVariant<'a> {
    fn from(v: &'a SelectedVariant<'a>) -> Self {
        Self {
            level: v.level,
            sha256: v.sha256,
            fsverity_sha256: None,
            uncompressed_size: v.uncompressed_size,
        }
    }
}

impl<'a> From<&'a V3SelectedVariant<'a>> for DispatchVariant<'a> {
    fn from(v: &'a V3SelectedVariant<'a>) -> Self {
        Self {
            level: v.level,
            sha256: v.orig_sha256,
            fsverity_sha256: v.fsverity_sha256,
            uncompressed_size: v.uncompressed_size,
        }
    }
}

pub fn v3_format_err_msg(err: V3FormatError) -> &'static str {
    match err {
        V3FormatError::TooSmall | V3FormatError::InvalidMagic => {
            "not a valid microfat fat binary (missing magic trailer; post-pack ELF rewriting such as strip or objcopy discards appended payloads — obtain or rebuild a complete artifact)"
        }
        V3FormatError::InvalidIndexOffset => "reading binary manifest: index offset beyond trailer",
        V3FormatError::InvalidIndexSize => {
            "reading binary manifest: index size does not match trailer boundary"
        }
        V3FormatError::IndexChecksumMismatch => {
            "reading binary manifest: index SHA-256 checksum mismatch"
        }
        V3FormatError::TruncatedIndex => "reading binary manifest: truncated binary index",
        V3FormatError::UnsupportedVersion => "reading binary manifest: unsupported format version",
        V3FormatError::InvalidFlags
        | V3FormatError::InvalidMachine
        | V3FormatError::InvalidHeader => "reading binary manifest: invalid Format v3 header",
        V3FormatError::InvalidDict => "reading binary manifest: invalid dictionary metadata",
        V3FormatError::ZeroBlocks
        | V3FormatError::TooManyBlocks
        | V3FormatError::InvalidBlockBounds => {
            "reading binary manifest: invalid Format v3 block pool"
        }
        V3FormatError::UnsupportedCodec => "unsupported compression codec",
        V3FormatError::ZeroVariants => "index contains zero variants",
        V3FormatError::TooManyVariants
        | V3FormatError::DuplicateVariant
        | V3FormatError::InvalidVariantBounds
        | V3FormatError::ExecRangeOutOfBounds => {
            "validating variant boundaries: invalid Format v3 variant bounds"
        }
        V3FormatError::ZeroExtents
        | V3FormatError::TooManyExtents
        | V3FormatError::InvalidExtent
        | V3FormatError::CoverageMismatch => {
            "validating variant boundaries: invalid Format v3 extent map"
        }
        V3FormatError::TrailingBytes => {
            "reading binary manifest: unexpected trailing bytes in index"
        }
        V3FormatError::ArchMismatch => "target architecture mismatch",
        V3FormatError::NoCompatibleVariant => {
            "no compatible microarchitecture variant found for host CPU"
        }
    }
}

pub fn format_err_msg(err: FormatError) -> &'static str {
    match err {
        FormatError::TooSmall | FormatError::InvalidMagic => {
            "not a valid microfat fat binary (missing magic trailer; post-pack ELF rewriting such as strip or objcopy discards appended payloads — obtain or rebuild a complete artifact)"
        }
        FormatError::InvalidIndexOffset => "reading binary manifest: index offset beyond trailer",
        FormatError::InvalidIndexSize => {
            "reading binary manifest: index size does not match trailer boundary"
        }
        FormatError::IndexChecksumMismatch => {
            "reading binary manifest: index SHA-256 checksum mismatch"
        }
        FormatError::TruncatedIndex => "reading binary manifest: truncated binary index",
        FormatError::UnsupportedVersion => "reading binary manifest: unsupported format version",
        FormatError::TrailingBytes => "reading binary manifest: unexpected trailing bytes in index",
        FormatError::InvalidDict => "reading binary manifest: invalid dictionary metadata",
        FormatError::InvalidChecksum => "reading binary manifest: invalid SHA-256 digest string",
        FormatError::DuplicateVariant => "validating variant boundaries: duplicate variant level",
        FormatError::InvalidVariantBounds => "validating variant boundaries: invalid bounds",
        FormatError::OverlappingSegments => {
            "validating variant boundaries: variant payloads overlap or are unsorted"
        }
        FormatError::UnsupportedCompression => "unsupported compression codec",
        FormatError::ZeroVariants => "index contains zero variants",
        FormatError::ArchMismatch => "target architecture mismatch",
        FormatError::NoCompatibleVariant => {
            "no compatible microarchitecture variant found for host CPU"
        }
    }
}

pub(crate) fn hash_fd_stream_pread(
    fd: libc::c_int,
    expected_size: u64,
) -> Result<[u8; 32], &'static str> {
    let mut hasher = FastSha256::new();
    let mut buf = vec![0u8; IO_BUF_SIZE];
    let mut total = 0u64;
    while total < expected_size {
        let take = cmp::min(buf.len() as u64, expected_size - total) as usize;
        let n = pread_up_to(fd, &mut buf[..take], total)
            .map_err(|_| "read error hashing cached descriptor")?;
        if n == 0 {
            return Err("cached entry truncated");
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    let mut extra = [0u8; 1];
    let extra_n = pread_up_to(fd, &mut extra, expected_size)
        .map_err(|_| "read error hashing cached descriptor")?;
    if extra_n > 0 {
        return Err("cached entry exceeds expected size");
    }
    Ok(hasher.finalize())
}

pub fn hash_fd_stream(fd: libc::c_int, expected_size: u64) -> Result<[u8; 32], &'static str> {
    if let Some(st) = fstat_fd(fd) {
        if (st.st_mode & libc::S_IFMT) == libc::S_IFREG {
            let actual = u64::try_from(st.st_size).map_err(|_| "cached entry truncated")?;
            if actual < expected_size {
                return Err("cached entry truncated");
            }
            if actual > expected_size {
                return Err("cached entry exceeds expected size");
            }
            if let Some(m) = MappedFile::try_map_fd(fd, expected_size) {
                return Ok(FastSha256::digest(m.as_slice()));
            }
        }
    }
    hash_fd_stream_pread(fd, expected_size)
}

pub fn try_load_verified_dict<'a>(
    fd: libc::c_int,
    mapped: Option<&'a MappedFile>,
    dict: Option<DictMeta>,
) -> Result<Option<ByteCow<'a>>, &'static str> {
    let Some(d) = dict else {
        return Ok(None);
    };
    let dict_len = usize::try_from(d.size).map_err(|_| "dictionary size overflow")?;
    let mut data_owned: Option<Vec<u8>> = None;
    let slice: &[u8] = if let Some(m) = mapped {
        if let Ok(start) = usize::try_from(d.offset) {
            if let Some(end) = start.checked_add(dict_len) {
                if let Some(s) = m.as_slice().get(start..end) {
                    s
                } else {
                    let mut buf = vec![0u8; dict_len];
                    pread_exact(fd, &mut buf, d.offset)
                        .map_err(|_| "failed reading shared dictionary")?;
                    data_owned.insert(buf).as_slice()
                }
            } else {
                let mut buf = vec![0u8; dict_len];
                pread_exact(fd, &mut buf, d.offset)
                    .map_err(|_| "failed reading shared dictionary")?;
                data_owned.insert(buf).as_slice()
            }
        } else {
            let mut buf = vec![0u8; dict_len];
            pread_exact(fd, &mut buf, d.offset).map_err(|_| "failed reading shared dictionary")?;
            data_owned.insert(buf).as_slice()
        }
    } else {
        let mut buf = vec![0u8; dict_len];
        pread_exact(fd, &mut buf, d.offset).map_err(|_| "failed reading shared dictionary")?;
        data_owned.insert(buf).as_slice()
    };
    if FastSha256::digest(slice) != d.sha256 {
        return Err("shared dictionary SHA-256 checksum mismatch");
    }
    Ok(Some(match data_owned {
        Some(v) => ByteCow::Owned(v),
        None => read_range(
            fd,
            mapped,
            d.offset,
            dict_len,
            "failed reading shared dictionary",
        ),
    }))
}

pub fn load_verified_dict<'a>(
    fd: libc::c_int,
    mapped: Option<&'a MappedFile>,
    dict: Option<DictMeta>,
) -> Option<ByteCow<'a>> {
    try_load_verified_dict(fd, mapped, dict).unwrap_or_else(|msg| fatal(msg))
}

fn mapped_variant_slice<'a>(
    mapped: Option<&'a MappedFile>,
    variant: &SelectedVariant<'_>,
) -> Option<&'a [u8]> {
    let m = mapped?;
    let start = usize::try_from(variant.offset).ok()?;
    let len = usize::try_from(variant.compressed_size).ok()?;
    let end = start.checked_add(len)?;
    m.as_slice().get(start..end)
}

fn zstd_err_msg(e: ZstdDecompressError) -> &'static str {
    match e {
        ZstdDecompressError::BadMagic => "zstd decompression failed: bad frame magic",
        ZstdDecompressError::BadFrameHeader => "zstd decompression failed: bad frame header",
        ZstdDecompressError::BadBlockHeader | ZstdDecompressError::BadBlockType => {
            "zstd decompression failed: bad block header"
        }
        ZstdDecompressError::CorruptLiterals | ZstdDecompressError::CorruptSequences => {
            "zstd decompression failed: corrupt block stream"
        }
        ZstdDecompressError::BlockTooLarge | ZstdDecompressError::WindowTooLarge { .. } => {
            "zstd decompression failed: window or block exceeds maximum"
        }
        ZstdDecompressError::InvalidOffset => "zstd decompression failed: invalid match offset",
        ZstdDecompressError::FrameSizeMismatch | ZstdDecompressError::OutputTooSmall => {
            "decompressed payload exceeds declared UncompressedSize"
        }
        ZstdDecompressError::BadFseTable
        | ZstdDecompressError::BadHuffmanWeights
        | ZstdDecompressError::BadHuffmanStream => {
            "zstd decompression failed: corrupt entropy table"
        }
        ZstdDecompressError::ChecksumMismatch { .. } => "zstd frame checksum mismatch",
        ZstdDecompressError::DictMismatch { .. }
        | ZstdDecompressError::DictRequired
        | ZstdDecompressError::InvalidDictionary => "zstd decompression failed: dictionary error",
        ZstdDecompressError::InputExhausted => "zstd decompression failed: truncated zstd frame",
        ZstdDecompressError::ExtraBytes => "zstd decompression failed: unexpected trailing bytes",
    }
}

fn parse_zstd_dict(dict_bytes: Option<&[u8]>) -> Result<Option<ZstdDictionary>, &'static str> {
    let Some(raw_dict) = dict_bytes else {
        return Ok(None);
    };
    ZstdDictionary::from_bytes(raw_dict)
        .map(Some)
        .map_err(|_| "invalid zstd dictionary")
}

pub fn make_zstd_decompress_context(
    dict_bytes: Option<&[u8]>,
) -> Result<ZstdDecompressContext, &'static str> {
    Ok(match parse_zstd_dict(dict_bytes)? {
        Some(dict) => ZstdDecompressContext::with_dict(dict),
        None => ZstdDecompressContext::new(),
    })
}

pub fn validate_zstd_frames_window(src: &[u8], max_window: u64) -> Result<bool, &'static str> {
    let eff_win = max_window.clamp(MIN_ZSTD_WINDOW, MAX_ZSTD_WINDOW);
    let mut offset = 0usize;
    let mut skips = 0usize;
    let mut saw_zstd_frame = false;

    while offset < src.len() {
        if src.len() - offset < 4 {
            return Err("zstd decompression failed: truncated zstd frame");
        }
        let magic = u32::from_le_bytes([
            src[offset],
            src[offset + 1],
            src[offset + 2],
            src[offset + 3],
        ]);
        if (magic & ZSTD_SKIPPABLE_MASK) == ZSTD_SKIPPABLE_BASE {
            if src.len() - offset < 8 {
                return Err("zstd decompression failed: truncated zstd frame");
            }
            skips += 1;
            if skips > ZSTD_MAX_SKIPPABLE_FRAMES {
                return Err("zstd decompression failed: excessive consecutive skippable frames");
            }
            let skip_len = u32::from_le_bytes([
                src[offset + 4],
                src[offset + 5],
                src[offset + 6],
                src[offset + 7],
            ]) as usize;
            let skip_total = skip_len
                .checked_add(8)
                .ok_or("zstd decompression failed: truncated zstd frame")?;
            if skip_total > src.len() - offset {
                return Err("zstd decompression failed: truncated zstd frame");
            }
            offset += skip_total;
            continue;
        }

        if magic != ZSTD_MAGIC {
            return Err(zstd_err_msg(ZstdDecompressError::BadMagic));
        }
        skips = 0;
        saw_zstd_frame = true;

        if offset + 4 >= src.len() {
            return Err(zstd_err_msg(ZstdDecompressError::InputExhausted));
        }
        let fhd = src[offset + 4];
        if (fhd & 0x20) == 0 {
            if offset + 5 >= src.len() {
                return Err(zstd_err_msg(ZstdDecompressError::InputExhausted));
            }
            let _ = parse_zstd_window_descriptor(fhd, src[offset + 5])?;
        } else {
            let _ = parse_zstd_window_descriptor(fhd, 0)?;
        }

        let hdr = parse_frame_header(&src[offset..]).map_err(|e| match e {
            ZstdDecompressError::WindowTooLarge { .. } => {
                "zstd frame window exceeds maximum allowed size"
            }
            other => zstd_err_msg(other),
        })?;
        if hdr.window_size > MAX_ZSTD_WINDOW {
            return Err("zstd frame window exceeds maximum allowed size");
        }
        let frame_win = (if hdr.window_size == 0 {
            hdr.frame_content_size.unwrap_or(MIN_ZSTD_WINDOW)
        } else {
            hdr.window_size
        })
        .max(MIN_ZSTD_WINDOW);
        if frame_win > MAX_ZSTD_WINDOW || frame_win > eff_win {
            return Err("zstd frame window exceeds maximum allowed size");
        }

        let frame_len = find_frame_compressed_size(&src[offset..]).map_err(|e| match e {
            ZstdDecompressError::WindowTooLarge { .. } => {
                "zstd frame window exceeds maximum allowed size"
            }
            other => zstd_err_msg(other),
        })?;
        if frame_len == 0 || frame_len > src.len() - offset {
            return Err("zstd decompression failed: truncated zstd frame");
        }
        offset += frame_len;
    }

    Ok(saw_zstd_frame)
}

pub fn decompress_zstd_slice_with_context(
    ctx: &mut ZstdDecompressContext,
    src: &[u8],
    dst: &mut [u8],
    max_window: u64,
    hasher: &mut FastSha256,
) -> Result<usize, &'static str> {
    if !validate_zstd_frames_window(src, max_window)? {
        return Ok(0);
    }
    let produced = ctx.decompress_to_slice(src, dst).map_err(zstd_err_msg)?;
    if produced > dst.len() {
        return Err("decompressed payload exceeds declared UncompressedSize");
    }
    hasher.update(&dst[..produced]);
    Ok(produced)
}

pub fn decompress_zstd_slice(
    src: &[u8],
    dst: &mut [u8],
    dict_bytes: Option<&[u8]>,
    max_window: u64,
    hasher: &mut FastSha256,
) -> Result<usize, &'static str> {
    if !validate_zstd_frames_window(src, max_window)? {
        let _ = parse_zstd_dict(dict_bytes)?;
        return Ok(0);
    }
    let mut ctx = make_zstd_decompress_context(dict_bytes)?;
    let produced = ctx.decompress_to_slice(src, dst).map_err(zstd_err_msg)?;
    if produced > dst.len() {
        return Err("decompressed payload exceeds declared UncompressedSize");
    }
    hasher.update(&dst[..produced]);
    Ok(produced)
}

fn lz4_copy_from_slice_to_dst(
    chunk: &[u8],
    dst: &mut [u8],
    out_pos: &mut usize,
    content_hasher: Option<&mut XxHash32>,
    sha_hasher: &mut FastSha256,
) -> Result<(), &'static str> {
    let end = out_pos
        .checked_add(chunk.len())
        .filter(|&e| e <= dst.len())
        .ok_or("decompressed payload exceeds declared UncompressedSize")?;
    dst[*out_pos..end].copy_from_slice(chunk);
    sha_hasher.update(chunk);
    if let Some(ch) = content_hasher {
        ch.write(chunk);
    }
    *out_pos = end;
    Ok(())
}

pub fn decompress_lz4_slice(
    src: &[u8],
    dst: &mut [u8],
    sha_hasher: &mut FastSha256,
) -> Result<usize, &'static str> {
    let mut pos = 0usize;
    let mut out_pos = 0usize;

    while pos < src.len() {
        if src.len() - pos < 4 {
            return Err("lz4 decompression failed: truncated lz4 frame magic");
        }
        let magic = u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]);
        pos += 4;

        if (magic & LZ4_SKIPPABLE_MASK) == LZ4_SKIPPABLE_BASE {
            if src.len() - pos < 4 {
                return Err("lz4 decompression failed: truncated skippable frame size");
            }
            let skip_len =
                u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]) as usize;
            pos += 4;
            if src.len() - pos < skip_len {
                return Err("lz4 decompression failed: truncated skippable frame payload");
            }
            pos += skip_len;
            continue;
        }

        if magic == LZ4F_LEGACY_MAGIC {
            const LEGACY_MAX_BLOCK: usize = 8 * 1024 * 1024;
            while pos < src.len() {
                if src.len() - pos < 4 {
                    return Err("lz4 decompression failed: truncated legacy block header");
                }
                let raw_size =
                    u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]])
                        as usize;
                pos += 4;
                if src.len() - pos < raw_size {
                    return Err("lz4 decompression failed: truncated legacy block payload");
                }
                let cap_end = cmp::min(dst.len(), out_pos.saturating_add(LEGACY_MAX_BLOCK));
                let n = decompress_into(&src[pos..pos + raw_size], &mut dst[out_pos..cap_end])
                    .map_err(|_| "lz4 legacy block decompression failed")?;
                pos += raw_size;
                sha_hasher.update(&dst[out_pos..out_pos + n]);
                out_pos += n;
            }
            continue;
        }

        if magic != LZ4F_MAGIC {
            return Err("lz4 decompression failed: invalid frame magic");
        }
        if src.len() - pos < 3 {
            return Err("lz4 decompression failed: truncated frame descriptor");
        }

        let desc_start = pos;
        let flg = src[pos];
        let bd = src[pos + 1];
        pos += 2;

        if (flg & 0b1100_0000) != 0b0100_0000 || (flg & 0b0000_0010) != 0 {
            return Err("lz4 decompression failed: unsupported frame flags");
        }
        let block_indep = (flg & 0b0010_0000) != 0;
        let block_checksum = (flg & 0b0001_0000) != 0;
        let has_content_size = (flg & 0b0000_1000) != 0;
        let has_content_checksum = (flg & 0b0000_0100) != 0;
        let has_dict_id = (flg & 0b0000_0001) != 0;

        let block_max = lz4_block_max_size(bd)?;

        let expected_content_size = if has_content_size {
            if src.len() - pos < 8 {
                return Err("lz4 decompression failed: truncated content size");
            }
            let sz = u64::from_le_bytes(src[pos..pos + 8].try_into().unwrap());
            pos += 8;
            Some(sz)
        } else {
            None
        };
        if has_dict_id {
            if src.len() - pos < 4 {
                return Err("lz4 decompression failed: truncated dictionary id");
            }
            return Err("lz4 decompression failed: dictionary id unsupported");
        }

        if src.len() - pos < 1 {
            return Err("lz4 decompression failed: truncated header checksum");
        }
        let hdr_cksum_got = src[pos];
        let hdr_cksum_exp = ((XxHash32::oneshot(0, &src[desc_start..pos]) >> 8) & 0xff) as u8;
        if hdr_cksum_got != hdr_cksum_exp {
            return Err("lz4 frame header checksum mismatch");
        }
        pos += 1;

        let mut frame_written = 0u64;
        let frame_out_start = out_pos;
        let mut content_hasher = if has_content_checksum {
            Some(XxHash32::with_seed(0))
        } else {
            None
        };

        loop {
            if src.len() - pos < 4 {
                return Err("lz4 decompression failed: truncated block header");
            }
            let block_hdr =
                u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]);
            pos += 4;
            if block_hdr == 0 {
                break;
            }
            let is_uncompressed = (block_hdr & 0x8000_0000) != 0;
            let blk_len = (block_hdr & 0x7FFF_FFFF) as usize;
            if blk_len > block_max || src.len() - pos < blk_len {
                return Err("lz4 decompression failed: block size invalid or truncated");
            }
            let blk_data = &src[pos..pos + blk_len];
            pos += blk_len;

            if block_checksum {
                if src.len() - pos < 4 {
                    return Err("lz4 decompression failed: truncated block checksum");
                }
                let exp = u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]);
                pos += 4;
                if XxHash32::oneshot(0, blk_data) != exp {
                    return Err("lz4 block checksum mismatch");
                }
            }

            if is_uncompressed {
                lz4_copy_from_slice_to_dst(
                    blk_data,
                    dst,
                    &mut out_pos,
                    content_hasher.as_mut(),
                    sha_hasher,
                )?;
                frame_written = frame_written.saturating_add(blk_data.len() as u64);
            } else {
                let cap_end = cmp::min(dst.len(), out_pos.saturating_add(block_max));
                let dec_res = if block_indep {
                    decompress_into(blk_data, &mut dst[out_pos..cap_end])
                } else {
                    let (prefix, tail) = dst.split_at_mut(out_pos);
                    let tail_len = cmp::min(tail.len(), block_max);
                    let dict_start =
                        cmp::max(frame_out_start, out_pos.saturating_sub(LZ4_DICT_MAX));
                    let ext_dict = &prefix[dict_start..out_pos];
                    decompress_into_with_dict(blk_data, &mut tail[..tail_len], ext_dict)
                };
                let n = dec_res.map_err(|_| "lz4 block decompression failed")?;
                let emitted = &dst[out_pos..out_pos + n];
                sha_hasher.update(emitted);
                if let Some(ch) = content_hasher.as_mut() {
                    ch.write(emitted);
                }
                out_pos += n;
                frame_written = frame_written.saturating_add(n as u64);
            }
        }

        if let Some(expected_sz) = expected_content_size {
            if frame_written != expected_sz {
                return Err("lz4 decompression failed: frame content size mismatch");
            }
        }
        if let Some(ch) = content_hasher {
            if src.len() - pos < 4 {
                return Err("lz4 decompression failed: truncated content checksum");
            }
            let exp = u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]);
            pos += 4;
            if ch.finish_32() != exp {
                return Err("lz4 frame content checksum mismatch");
            }
        }
    }

    Ok(out_pos)
}

fn read_variant_bytes(
    fd: libc::c_int,
    variant: &SelectedVariant<'_>,
) -> Result<Vec<u8>, &'static str> {
    let comp_len = usize::try_from(variant.compressed_size)
        .map_err(|_| "compressed variant size overflows usize")?;
    let mut buf = vec![0u8; comp_len];
    pread_exact(fd, &mut buf, variant.offset).map_err(|_| "failed reading compressed payload")?;
    Ok(buf)
}

fn target_write_err_msg(errno: i32) -> &'static str {
    match errno {
        libc::ENOSPC => {
            "short or failed write to target descriptor: no space left on device (ENOSPC)"
        }
        libc::EROFS => "short or failed write to target descriptor: read-only file system (EROFS)",
        _ => "short or failed write to target descriptor",
    }
}

fn write_verified_chunk(
    target_fd: libc::c_int,
    data: &[u8],
    written: &mut u64,
    expected_size: u64,
    sha_hasher: &mut FastSha256,
) -> Result<(), &'static str> {
    let next = written
        .checked_add(data.len() as u64)
        .filter(|&w| w <= expected_size)
        .ok_or("decompressed payload exceeds declared UncompressedSize")?;
    if target_fd >= 0 {
        write_all_fd(target_fd, data).map_err(target_write_err_msg)?;
    }
    sha_hasher.update(data);
    *written = next;
    Ok(())
}

pub fn verify_variant_integrity(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    variant: &SelectedVariant<'_>,
    dict_bytes: Option<&[u8]>,
    zstd_max_window: u64,
) -> Result<(), &'static str> {
    extract_variant_to_fd_with_mmap(
        src_fd,
        mapped,
        variant,
        dict_bytes,
        zstd_max_window,
        -1,
        false,
    )
}

pub fn extract_variant_to_fd(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    variant: &SelectedVariant<'_>,
    dict_bytes: Option<&[u8]>,
    zstd_max_window: u64,
    target_fd: libc::c_int,
) -> Result<(), &'static str> {
    extract_variant_to_fd_with_mmap(
        src_fd,
        mapped,
        variant,
        dict_bytes,
        zstd_max_window,
        target_fd,
        true,
    )
}

pub fn extract_variant_to_fd_with_mmap(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    variant: &SelectedVariant<'_>,
    dict_bytes: Option<&[u8]>,
    zstd_max_window: u64,
    target_fd: libc::c_int,
    allow_mmap_dst: bool,
) -> Result<(), &'static str> {
    let dst_map = if allow_mmap_dst {
        MappedWritableFile::try_map_fd(target_fd, variant.uncompressed_size)
            .filter(|m| m.len() as u64 == variant.uncompressed_size)
    } else {
        None
    };
    extract_variant_to_fd_with_mapped_dst(
        src_fd,
        mapped,
        variant,
        dict_bytes,
        zstd_max_window,
        target_fd,
        dst_map,
    )
}

pub fn extract_variant_to_fd_with_mapped_dst(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    variant: &SelectedVariant<'_>,
    dict_bytes: Option<&[u8]>,
    zstd_max_window: u64,
    target_fd: libc::c_int,
    dst_map: Option<MappedWritableFile>,
) -> Result<(), &'static str> {
    let mapped_slice = mapped_variant_slice(mapped, variant);

    // Zero-copy mmap fast path: decode & hash in L1/L2 cache with zero write() syscalls.
    if let Some(mut dst_map) = dst_map {
        let mut sha_hasher = FastSha256::new();
        let dst = dst_map.as_mut_slice();
        let written = match (variant.compression, mapped_slice) {
            (Compression::None, Some(src)) => {
                if src.len() != dst.len() {
                    return Err("uncompressed payload size mismatch");
                }
                for (in_chunk, out_chunk) in
                    src.chunks(IO_BUF_SIZE).zip(dst.chunks_mut(IO_BUF_SIZE))
                {
                    out_chunk.copy_from_slice(in_chunk);
                    sha_hasher.update(in_chunk);
                }
                dst.len()
            }
            (Compression::None, None) => {
                if variant.compressed_size != variant.uncompressed_size {
                    return Err("uncompressed payload size mismatch");
                }
                pread_exact(src_fd, dst, variant.offset)
                    .map_err(|_| "failed reading uncompressed payload")?;
                for chunk in dst.chunks(IO_BUF_SIZE) {
                    sha_hasher.update(chunk);
                }
                dst.len()
            }
            (Compression::Lz4, Some(src)) => decompress_lz4_slice(src, dst, &mut sha_hasher)?,
            (Compression::Lz4, None) => {
                let raw = read_variant_bytes(src_fd, variant)?;
                decompress_lz4_slice(&raw, dst, &mut sha_hasher)?
            }
            (Compression::Zstd, Some(src)) => {
                decompress_zstd_slice(src, dst, dict_bytes, zstd_max_window, &mut sha_hasher)?
            }
            (Compression::Zstd, None) => {
                let raw = read_variant_bytes(src_fd, variant)?;
                decompress_zstd_slice(&raw, dst, dict_bytes, zstd_max_window, &mut sha_hasher)?
            }
        };
        // CRITICAL: unmap writable `MAP_SHARED` view BEFORE caller applies `F_SEAL_WRITE`.
        drop(dst_map);

        if written as u64 != variant.uncompressed_size {
            return Err("decompressed payload byte count mismatch");
        }
        if sha_hasher.finalize() != variant.sha256 {
            return Err("decompressed payload SHA-256 checksum mismatch");
        }
        return Ok(());
    }

    let mut sha_hasher = FastSha256::new();
    let written = match variant.compression {
        Compression::None => {
            if let Some(src) = mapped_slice {
                let mut w = 0u64;
                write_verified_chunk(
                    target_fd,
                    src,
                    &mut w,
                    variant.uncompressed_size,
                    &mut sha_hasher,
                )?;
                w
            } else {
                let mut buf = vec![0u8; IO_BUF_SIZE];
                let mut rem = variant.compressed_size;
                let mut off = variant.offset;
                let mut w = 0u64;
                while rem > 0 {
                    let take = cmp::min(buf.len() as u64, rem) as usize;
                    pread_exact(src_fd, &mut buf[..take], off)
                        .map_err(|_| "failed reading payload")?;
                    write_verified_chunk(
                        target_fd,
                        &buf[..take],
                        &mut w,
                        variant.uncompressed_size,
                        &mut sha_hasher,
                    )?;
                    off = off.saturating_add(take as u64);
                    rem -= take as u64;
                }
                w
            }
        }
        Compression::Zstd => {
            let uncomp_len = usize::try_from(variant.uncompressed_size)
                .map_err(|_| "uncompressed size overflows usize")?;
            let mut full_dst = vec![0u8; uncomp_len];
            let n = match mapped_slice {
                Some(src) => decompress_zstd_slice(
                    src,
                    &mut full_dst,
                    dict_bytes,
                    zstd_max_window,
                    &mut sha_hasher,
                )?,
                None => {
                    let raw = read_variant_bytes(src_fd, variant)?;
                    decompress_zstd_slice(
                        &raw,
                        &mut full_dst,
                        dict_bytes,
                        zstd_max_window,
                        &mut sha_hasher,
                    )?
                }
            };
            if target_fd >= 0 {
                write_all_fd(target_fd, &full_dst[..n]).map_err(|errno| match errno {
                    libc::ENOSPC => {
                        "failed writing decompressed zstd payload: no space left on device (ENOSPC)"
                    }
                    libc::EROFS => {
                        "failed writing decompressed zstd payload: read-only file system (EROFS)"
                    }
                    _ => "failed writing decompressed zstd payload",
                })?;
            }
            n as u64
        }
        Compression::Lz4 => {
            let uncomp_len = usize::try_from(variant.uncompressed_size)
                .map_err(|_| "uncompressed size overflows usize")?;
            let mut full_dst = vec![0u8; uncomp_len];
            let n = match mapped_slice {
                Some(src) => decompress_lz4_slice(src, &mut full_dst, &mut sha_hasher)?,
                None => {
                    let raw = read_variant_bytes(src_fd, variant)?;
                    decompress_lz4_slice(&raw, &mut full_dst, &mut sha_hasher)?
                }
            };
            if target_fd >= 0 {
                write_all_fd(target_fd, &full_dst[..n]).map_err(|errno| match errno {
                    libc::ENOSPC => {
                        "failed writing decompressed lz4 payload: no space left on device (ENOSPC)"
                    }
                    libc::EROFS => {
                        "failed writing decompressed lz4 payload: read-only file system (EROFS)"
                    }
                    _ => "failed writing decompressed lz4 payload",
                })?;
            }
            n as u64
        }
    };

    if written != variant.uncompressed_size {
        return Err("decompressed payload byte count mismatch");
    }
    if sha_hasher.finalize() != variant.sha256 {
        return Err("decompressed payload SHA-256 checksum mismatch");
    }
    Ok(())
}

pub fn inspect_zstd_frame_window_at(
    self_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    start_off: u64,
    comp_size: u64,
) -> Result<Option<u64>, &'static str> {
    let mut cur_off = start_off;
    let mut remaining = comp_size;
    let mut prefix_buf = [0u8; 18];

    for _ in 0..=ZSTD_MAX_SKIPPABLE_FRAMES {
        if remaining < 4 {
            return Ok(None);
        }
        let slice: &[u8] = if let Some(m) = mapped {
            let Some(start) = usize::try_from(cur_off).ok() else {
                return Ok(None);
            };
            let take = cmp::min(remaining as usize, prefix_buf.len());
            let Some(end) = start.checked_add(take) else {
                return Ok(None);
            };
            let Some(s) = m.as_slice().get(start..end) else {
                return Ok(None);
            };
            s
        } else {
            let to_read = cmp::min(remaining as usize, prefix_buf.len());
            let n = pread_up_to(self_fd, &mut prefix_buf[..to_read], cur_off)
                .map_err(|_| "cannot read zstd frame header for budget check")?;
            &prefix_buf[..n]
        };

        if slice.len() < 4 {
            return Ok(None);
        }
        let magic = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
        if (magic & ZSTD_SKIPPABLE_MASK) == ZSTD_SKIPPABLE_BASE {
            if slice.len() < 8 {
                return Ok(None);
            }
            let skip_len = u32::from_le_bytes([slice[4], slice[5], slice[6], slice[7]]) as u64;
            let skip_total = 8u64.saturating_add(skip_len);
            if skip_total > remaining {
                return Ok(None);
            }
            cur_off = cur_off.saturating_add(skip_total);
            remaining -= skip_total;
            continue;
        }

        if magic != ZSTD_MAGIC {
            return Ok(None);
        }

        if slice.len() < 5 {
            return Ok(None);
        }
        let fhd = slice[4];
        if (fhd & 0x20) == 0 {
            if slice.len() < 6 {
                return Ok(None);
            }
            let _ = parse_zstd_window_descriptor(fhd, slice[5])?;
        } else {
            let _ = parse_zstd_window_descriptor(fhd, 0)?;
        }

        match parse_frame_header(slice) {
            Ok(hdr) => {
                if hdr.window_size > MAX_ZSTD_WINDOW {
                    return Err("zstd frame window exceeds maximum allowed size");
                }
                let raw_win = if hdr.window_size == 0 {
                    hdr.frame_content_size.unwrap_or(MIN_ZSTD_WINDOW)
                } else {
                    hdr.window_size
                };
                if raw_win > MAX_ZSTD_WINDOW {
                    return Err("zstd frame window exceeds maximum allowed size");
                }
                return Ok(Some(raw_win.max(MIN_ZSTD_WINDOW)));
            }
            Err(ZstdDecompressError::WindowTooLarge { .. }) => {
                return Err("zstd frame window exceeds maximum allowed size");
            }
            Err(_) => return Ok(None),
        }
    }

    Err("zstd decompression failed: excessive consecutive skippable frames")
}

pub fn inspect_zstd_frame_window(
    self_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    variant: &SelectedVariant<'_>,
) -> Result<Option<u64>, &'static str> {
    inspect_zstd_frame_window_at(self_fd, mapped, variant.offset, variant.compressed_size)
}

pub fn check_extraction_budget(
    limits: Option<CgroupLimits>,
    self_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    variant: &SelectedVariant<'_>,
    dict: Option<DictMeta>,
    for_memfd: bool,
) -> Result<u64, &'static str> {
    check_extraction_budget_with_mmap(limits, self_fd, mapped, variant, dict, for_memfd, true)
}

pub fn check_extraction_budget_with_mmap(
    limits: Option<CgroupLimits>,
    self_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    variant: &SelectedVariant<'_>,
    dict: Option<DictMeta>,
    for_memfd: bool,
    allow_mmap_dst: bool,
) -> Result<u64, &'static str> {
    const FALLBACK_MAX_WINDOW: u64 =
        ((ZSTD_FALLBACK_ALLOWANCE - DEFAULT_ZSTD_OVERHEAD_BYTES) / 2) as u64;

    let payload_i64 =
        i64::try_from(variant.uncompressed_size).map_err(|_| "payload size overflows i64")?;
    // Non-mmap memfd extraction for Zstd/LZ4 allocates heap `full_dst` alongside tmpfs `memfd` pages.
    let effective_payload = if for_memfd
        && !allow_mmap_dst
        && matches!(variant.compression, Compression::Lz4 | Compression::Zstd)
    {
        payload_i64
            .checked_mul(2)
            .ok_or("extraction memory budget overflow")?
    } else {
        payload_i64
    };
    let dict_i64 = match dict {
        Some(d) => i64::try_from(d.size).map_err(|_| "dictionary size overflows i64")?,
        None => 0,
    };

    let finite_ceiling = limits
        .and_then(|l| l.extraction_ceiling(for_memfd))
        .filter(|&c| c < UNLIMITED_CGROUP_V1_THRESHOLD);
    let retained_after_headroom =
        finite_ceiling.map(|c| c.saturating_sub(DEFAULT_MIN_HEADROOM_BYTES));

    let extra_compressed = if matches!(variant.compression, Compression::Lz4 | Compression::Zstd)
        && mapped_variant_slice(mapped, variant).is_none()
    {
        i64::try_from(variant.compressed_size)
            .map_err(|_| "compressed payload size overflows i64")?
    } else {
        0
    };

    let (decoder_i64, zstd_max_window) = match variant.compression {
        Compression::None => (NONE_COPY_ALLOWANCE, MAX_ZSTD_WINDOW),
        Compression::Lz4 => {
            let lz4_allowance = LZ4_DECODER_ALLOWANCE
                .checked_add(extra_compressed)
                .ok_or("extraction memory budget overflow")?;
            (lz4_allowance, MAX_ZSTD_WINDOW)
        }
        Compression::Zstd => {
            let inspected_win = inspect_zstd_frame_window(self_fd, mapped, variant)?;
            let retained_for_zstd =
                retained_after_headroom.map(|r| r.saturating_sub(extra_compressed));
            let bounded_win = match compute_extraction_zstd_max_window(
                inspected_win,
                retained_for_zstd,
                payload_i64,
                dict_i64,
                effective_payload,
            ) {
                Ok(w) => {
                    if inspected_win.is_none() {
                        let payload_bound = payload_i64.max(MIN_ZSTD_WINDOW as i64) as u64;
                        cmp::min(cmp::min(w, FALLBACK_MAX_WINDOW), payload_bound)
                            .max(MIN_ZSTD_WINDOW)
                    } else {
                        w
                    }
                }
                Err(_) => {
                    if let (Some(lim), Some(eff)) =
                        (limits, limits.and_then(|l| l.effective_memory_limit))
                    {
                        if for_memfd && lim.live_memfd_tightened() {
                            if let Ok(eff_win) = compute_extraction_zstd_max_window(
                                inspected_win,
                                Some(
                                    eff.saturating_sub(DEFAULT_MIN_HEADROOM_BYTES)
                                        .saturating_sub(extra_compressed),
                                ),
                                payload_i64,
                                dict_i64,
                                effective_payload,
                            ) {
                                let bounded_eff_win = if inspected_win.is_none() {
                                    let payload_bound =
                                        payload_i64.max(MIN_ZSTD_WINDOW as i64) as u64;
                                    cmp::min(cmp::min(eff_win, FALLBACK_MAX_WINDOW), payload_bound)
                                        .max(MIN_ZSTD_WINDOW)
                                } else {
                                    eff_win
                                };
                                if let Some(eff_mem) =
                                    i64::try_from(bounded_eff_win.max(MIN_ZSTD_WINDOW))
                                        .ok()
                                        .and_then(|win_i64| {
                                            zstd_decoder_memory(
                                                win_i64,
                                                DEFAULT_ZSTD_MAX_WINDOW,
                                                DEFAULT_ZSTD_OVERHEAD_BYTES,
                                                DEFAULT_ZSTD_MAX_DECODER_MEMORY,
                                            )
                                        })
                                {
                                    if eff_mem
                                        .checked_add(extra_compressed)
                                        .and_then(|dec| {
                                            extraction_memory(
                                                effective_payload,
                                                dict_i64,
                                                dec,
                                                DEFAULT_MIN_HEADROOM_BYTES,
                                            )
                                        })
                                        .is_some_and(|est| est <= eff)
                                    {
                                        return Err(
                                            "estimated extraction memory exceeds live cgroup headroom",
                                        );
                                    }
                                }
                            }
                        }
                    }
                    return Err(if inspected_win.is_some() {
                        "zstd frame window exceeds maximum allowed size"
                    } else {
                        "estimated extraction memory exceeds cgroup ceiling"
                    });
                }
            };
            let win_i64 = i64::try_from(bounded_win.max(MIN_ZSTD_WINDOW))
                .map_err(|_| "zstd frame window exceeds maximum allowed size")?;
            let mem = zstd_decoder_memory(
                win_i64,
                DEFAULT_ZSTD_MAX_WINDOW,
                DEFAULT_ZSTD_OVERHEAD_BYTES,
                DEFAULT_ZSTD_MAX_DECODER_MEMORY,
            )
            .ok_or("zstd frame window exceeds maximum allowed size")?;
            let zstd_allowance = mem
                .checked_add(extra_compressed)
                .ok_or("extraction memory budget overflow")?;
            (zstd_allowance, bounded_win)
        }
    };

    let Some(ceiling) = finite_ceiling else {
        return Ok(zstd_max_window);
    };

    let estimate = extraction_memory(
        effective_payload,
        dict_i64,
        decoder_i64,
        DEFAULT_MIN_HEADROOM_BYTES,
    )
    .ok_or("extraction memory budget overflow")?;
    if estimate > ceiling {
        if for_memfd
            && limits.is_some_and(|l| {
                l.live_memfd_tightened() && l.effective_memory_limit.is_some_and(|e| estimate <= e)
            })
        {
            return Err("estimated extraction memory exceeds live cgroup headroom");
        }
        return Err("estimated extraction memory exceeds cgroup ceiling");
    }
    Ok(zstd_max_window)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::{bytes_to_cstr, open_nul_readonly};
    use std::fs::{self, Permissions};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::process;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("microfat-ext-{label}-{}-{nanos}", process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn build_lz4_test_frame(
        payload: &[u8],
        indep: bool,
        content_cksum: bool,
        block_cksum: bool,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&LZ4F_MAGIC.to_le_bytes());
        let mut flg = 0b0100_1000u8;
        if indep {
            flg |= 0b0010_0000;
        }
        if block_cksum {
            flg |= 0b0001_0000;
        }
        if content_cksum {
            flg |= 0b0000_0100;
        }
        let bd = 0x40u8;
        out.push(flg);
        out.push(bd);
        out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        let h_ck = ((XxHash32::oneshot(0, &out[4..]) >> 8) & 0xff) as u8;
        out.push(h_ck);

        for chunk in payload.chunks(32 * 1024) {
            let hdr = (chunk.len() as u32) | 0x8000_0000;
            out.extend_from_slice(&hdr.to_le_bytes());
            out.extend_from_slice(chunk);
            if block_cksum {
                out.extend_from_slice(&XxHash32::oneshot(0, chunk).to_le_bytes());
            }
        }
        out.extend_from_slice(&0u32.to_le_bytes());
        if content_cksum {
            out.extend_from_slice(&XxHash32::oneshot(0, payload).to_le_bytes());
        }
        out
    }

    #[test]
    fn lz4_slice_and_zstd_window_inspection_verification() {
        let payload = b"hello microfat lz4 zero copy decoder!".repeat(2500);
        let frame = build_lz4_test_frame(&payload, true, true, true);
        let mut dst = vec![0u8; payload.len()];
        let mut h = FastSha256::new();
        let n = decompress_lz4_slice(&frame, &mut dst, &mut h).unwrap();
        assert_eq!(n, payload.len());
        assert_eq!(dst, payload);
        assert_eq!(h.finalize(), FastSha256::digest(&payload));

        let mut bad = frame.clone();
        *bad.last_mut().unwrap() ^= 0x55;
        assert!(decompress_lz4_slice(&bad, &mut dst, &mut FastSha256::new()).is_err());

        let mut small_dst = vec![0u8; payload.len() - 1];
        assert!(decompress_lz4_slice(&frame, &mut small_dst, &mut FastSha256::new()).is_err());

        let dir = make_temp_dir("zstd-win");
        let mut crafted = Vec::new();
        crafted.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
        crafted.extend_from_slice(&4u32.to_le_bytes());
        crafted.extend_from_slice(b"skip");
        crafted.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x90, 0x00, 0x00, 0x00]);
        let p = dir.join("z.bin");
        fs::write(&p, &crafted).unwrap();
        let pc = bytes_to_cstr(p.as_os_str().as_bytes()).unwrap();
        let pfd = open_nul_readonly(&pc).unwrap();
        let var = SelectedVariant {
            level: b"v1",
            offset: 0,
            compressed_size: crafted.len() as u64,
            uncompressed_size: 16,
            sha256: [0; 32],
            compression: Compression::Zstd,
            rank: 1,
        };
        assert!(inspect_zstd_frame_window(pfd.as_raw_fd(), None, &var).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zstd_slice_handles_trailing_empty_final_block_into_exact_dst() {
        let mut frame = vec![0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x10];
        let blk1 = [0xAAu8; 16];
        let hdr1: u32 = (blk1.len() as u32) << 3;
        frame.extend_from_slice(&hdr1.to_le_bytes()[..3]);
        frame.extend_from_slice(&blk1);
        // Trailing 0-byte last raw block (`last=1, type=Raw, size=0`).
        frame.extend_from_slice(&1u32.to_le_bytes()[..3]);

        let mut dst = vec![0u8; blk1.len()];
        let mut h = FastSha256::new();
        let n = decompress_zstd_slice(&frame, &mut dst, None, MAX_ZSTD_WINDOW, &mut h).unwrap();
        assert_eq!(n, blk1.len());
        assert_eq!(dst, blk1);
        assert_eq!(h.finalize(), FastSha256::digest(&blk1));

        // Empty 0-byte Zstd frame into 0-byte dst.
        let empty_frame = [0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x00, 0x01, 0x00, 0x00];
        let mut empty_dst = Vec::new();
        let n_empty = decompress_zstd_slice(
            &empty_frame,
            &mut empty_dst,
            None,
            MAX_ZSTD_WINDOW,
            &mut FastSha256::new(),
        )
        .unwrap();
        assert_eq!(n_empty, 0);

        // Non-empty trailing block beyond exact dst size must still fail closed.
        let mut over = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00];
        over.extend_from_slice(&hdr1.to_le_bytes()[..3]);
        over.extend_from_slice(&blk1);
        let hdr2: u32 = 1 | (1 << 3);
        over.extend_from_slice(&hdr2.to_le_bytes()[..3]);
        over.push(0x55);
        let mut exact_dst = vec![0u8; blk1.len()];
        let err = decompress_zstd_slice(
            &over,
            &mut exact_dst,
            None,
            MAX_ZSTD_WINDOW,
            &mut FastSha256::new(),
        )
        .unwrap_err();
        assert_eq!(
            err,
            "decompressed payload exceeds declared UncompressedSize"
        );
    }

    #[test]
    fn zstd_slice_enforces_multiframe_window_and_skippable_bounds() {
        // 1. Concatenated valid frames + skippable frames succeed and hash all produced bytes.
        let part1 = b"first-zstd-frame-";
        let part2 = b"second-zstd-frame!";
        let mut multi = zstd_compress_raw_uncompressed_frame(part1);
        multi.extend_from_slice(&ZSTD_SKIPPABLE_BASE.to_le_bytes());
        multi.extend_from_slice(&2u32.to_le_bytes());
        multi.extend_from_slice(b"hi");
        multi.extend_from_slice(&zstd_compress_raw_uncompressed_frame(part2));

        let mut expected = Vec::new();
        expected.extend_from_slice(part1);
        expected.extend_from_slice(part2);

        let mut dst = vec![0u8; expected.len()];
        let mut h = FastSha256::new();
        let n = decompress_zstd_slice(&multi, &mut dst, None, MAX_ZSTD_WINDOW, &mut h).unwrap();
        assert_eq!(n, expected.len());
        assert_eq!(dst, expected);
        assert_eq!(h.finalize(), FastSha256::digest(&expected));

        // 2. Second frame with 256 MiB window (FHD=0x00, Window_Desc=0x90) must fail LAW-KANI-06.
        let mut bad_win = zstd_compress_raw_uncompressed_frame(part1);
        bad_win.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x90, 0x01, 0x00, 0x00]);
        let mut dst2 = vec![0u8; part1.len()];
        assert!(decompress_zstd_slice(
            &bad_win,
            &mut dst2,
            None,
            MAX_ZSTD_WINDOW,
            &mut FastSha256::new()
        )
        .is_err());

        // 3. Second frame exceeding caller-clamped eff_win (e.g. 64 KiB frame under 32 KiB cap) fails.
        let mut win_64k = zstd_compress_raw_uncompressed_frame(part1);
        win_64k.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x30, 0x01, 0x00, 0x00]);
        assert!(decompress_zstd_slice(
            &win_64k,
            &mut dst2,
            None,
            32 * 1024,
            &mut FastSha256::new()
        )
        .is_err());

        // 4. 9 consecutive skippable frames between valid frames fail closed.
        let mut skip9 = zstd_compress_raw_uncompressed_frame(part1);
        for _ in 0..=ZSTD_MAX_SKIPPABLE_FRAMES {
            skip9.extend_from_slice(&ZSTD_SKIPPABLE_BASE.to_le_bytes());
            skip9.extend_from_slice(&0u32.to_le_bytes());
        }
        skip9.extend_from_slice(&zstd_compress_raw_uncompressed_frame(part2));
        assert!(decompress_zstd_slice(
            &skip9,
            &mut dst,
            None,
            MAX_ZSTD_WINDOW,
            &mut FastSha256::new()
        )
        .is_err());

        // 5. Empty or skippable-only inputs return 0 produced bytes cleanly.
        let mut empty_dst = [];
        assert_eq!(
            decompress_zstd_slice(
                b"",
                &mut empty_dst,
                None,
                MAX_ZSTD_WINDOW,
                &mut FastSha256::new()
            ),
            Ok(0)
        );
        let mut skip_only = Vec::new();
        skip_only.extend_from_slice(&ZSTD_SKIPPABLE_BASE.to_le_bytes());
        skip_only.extend_from_slice(&3u32.to_le_bytes());
        skip_only.extend_from_slice(b"abc");
        assert_eq!(
            decompress_zstd_slice(
                &skip_only,
                &mut empty_dst,
                None,
                MAX_ZSTD_WINDOW,
                &mut FastSha256::new()
            ),
            Ok(0)
        );

        // 6. Truncated header bounds (offset+4 / offset+5) and trailing garbage fail closed.
        assert!(decompress_zstd_slice(
            &[0x28, 0xB5, 0x2F, 0xFD],
            &mut empty_dst,
            None,
            MAX_ZSTD_WINDOW,
            &mut FastSha256::new()
        )
        .is_err());
        assert!(decompress_zstd_slice(
            &[0x28, 0xB5, 0x2F, 0xFD, 0x00],
            &mut empty_dst,
            None,
            MAX_ZSTD_WINDOW,
            &mut FastSha256::new()
        )
        .is_err());
        let mut trailing_junk = zstd_compress_raw_uncompressed_frame(part1);
        trailing_junk.extend_from_slice(b"junk");
        assert!(decompress_zstd_slice(
            &trailing_junk,
            &mut dst2,
            None,
            MAX_ZSTD_WINDOW,
            &mut FastSha256::new()
        )
        .is_err());
    }

    #[test]
    fn zstd_error_messages_preserve_runtime_qualification_classification() {
        let cases = [
            ZstdDecompressError::BadMagic,
            ZstdDecompressError::BadFrameHeader,
            ZstdDecompressError::BadBlockHeader,
            ZstdDecompressError::BadBlockType,
            ZstdDecompressError::CorruptLiterals,
            ZstdDecompressError::CorruptSequences,
            ZstdDecompressError::BlockTooLarge,
            ZstdDecompressError::WindowTooLarge {
                requested: 1,
                max: 0,
            },
            ZstdDecompressError::InvalidOffset,
            ZstdDecompressError::FrameSizeMismatch,
            ZstdDecompressError::OutputTooSmall,
            ZstdDecompressError::BadFseTable,
            ZstdDecompressError::BadHuffmanWeights,
            ZstdDecompressError::BadHuffmanStream,
            ZstdDecompressError::ChecksumMismatch {
                expected: 1,
                got: 2,
            },
            ZstdDecompressError::DictMismatch {
                expected: 1,
                got: 2,
            },
            ZstdDecompressError::DictRequired,
            ZstdDecompressError::InvalidDictionary,
            ZstdDecompressError::InputExhausted,
            ZstdDecompressError::ExtraBytes,
        ];
        for err in cases {
            let msg = zstd_err_msg(err).to_ascii_lowercase();
            assert!(
                msg.contains("corrupt") || msg.contains("checksum") || msg.contains("decompress"),
                "unexpected zstd error message without classification keyword: {msg}"
            );
        }
    }

    #[test]
    fn check_extraction_budget_enforces_live_memfd_headroom_only_on_memfd_path() {
        const MB: u64 = 1024 * 1024;
        let variant = SelectedVariant {
            level: b"v3",
            offset: 0,
            compressed_size: 1024,
            uncompressed_size: 40 * MB,
            sha256: [0; 32],
            compression: Compression::Lz4,
            rank: 3,
        };
        let limits = CgroupLimits {
            version: 2,
            memory_limit: Some((150 * MB) as i64),
            memory_high: None,
            effective_memory_limit: Some((150 * MB) as i64),
            live_memfd_ceiling: Some((100 * MB) as i64),
            quota_us: 200_000,
            period_us: 100_000,
        };
        let err = check_extraction_budget(Some(limits), -1, None, &variant, None, true)
            .expect_err("tightened live headroom must reject cold memfd extraction");
        assert_eq!(
            err,
            "estimated extraction memory exceeds live cgroup headroom"
        );
        assert!(
            check_extraction_budget(Some(limits), -1, None, &variant, None, false).is_ok(),
            "cache materialization keeps static effective ceiling"
        );
    }

    #[test]
    fn check_extraction_budget_accounts_for_compressed_lz4_when_unmapped() {
        const MB: u64 = 1024 * 1024;
        let variant = SelectedVariant {
            level: b"v3",
            offset: 0,
            compressed_size: 30 * MB,
            uncompressed_size: 40 * MB,
            sha256: [0; 32],
            compression: Compression::Lz4,
            rank: 3,
        };
        let limits = CgroupLimits {
            version: 2,
            memory_limit: Some((130 * MB) as i64),
            memory_high: None,
            effective_memory_limit: Some((130 * MB) as i64),
            live_memfd_ceiling: None,
            quota_us: 200_000,
            period_us: 100_000,
        };
        // Non-mmap LZ4 reads `compressed_size` (30 MiB) into RAM while holding `full_dst` (40 MiB):
        // 40 + 30 + 12.03 + 64 = 146.03 MiB > 130 MiB -> must refuse before allocation.
        let err = check_extraction_budget(Some(limits), -1, None, &variant, None, false)
            .expect_err("unmapped LZ4 must account for simultaneous compressed + uncompressed RAM");
        assert_eq!(err, "estimated extraction memory exceeds cgroup ceiling");

        // When a mapped view covers the variant slice, only uncompressed + allowance + headroom is needed:
        // 40 + 12.03 + 64 = 116.03 MiB <= 130 MiB -> must be admitted.
        // SAFETY: static NUL-terminated string passed to `libc::memfd_create`.
        let raw_fd =
            unsafe { libc::memfd_create(c"microfat-lz4-map-budget".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(raw_fd >= 0);
        let fd = crate::io::OwnedFd::from_raw(raw_fd);
        // SAFETY: `fd` is an open owned memfd descriptor; sizing to `compressed_size` creates sparse pages.
        assert_eq!(
            unsafe { libc::ftruncate(fd.as_raw_fd(), (30 * MB) as libc::off_t) },
            0
        );
        let mapped = MappedFile::try_map_fd(fd.as_raw_fd(), 30 * MB).expect("mmap sparse memfd");
        assert!(
            check_extraction_budget(
                Some(limits),
                fd.as_raw_fd(),
                Some(&mapped),
                &variant,
                None,
                false
            )
            .is_ok(),
            "mmap-backed LZ4 should not double-charge compressed heap allocation"
        );
    }

    #[test]
    fn check_extraction_budget_accounts_for_compressed_zstd_when_unmapped() {
        const MB: u64 = 1024 * 1024;
        let variant = SelectedVariant {
            level: b"v3",
            offset: 0,
            compressed_size: 30 * MB,
            uncompressed_size: 40 * MB,
            sha256: [0; 32],
            compression: Compression::Zstd,
            rank: 3,
        };
        let limits = CgroupLimits {
            version: 2,
            memory_limit: Some((130 * MB) as i64),
            memory_high: None,
            effective_memory_limit: Some((130 * MB) as i64),
            live_memfd_ceiling: None,
            quota_us: 200_000,
            period_us: 100_000,
        };

        // SAFETY: static NUL-terminated string passed to `libc::memfd_create`.
        let raw_fd =
            unsafe { libc::memfd_create(c"microfat-zstd-map-budget".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(raw_fd >= 0);
        let fd = crate::io::OwnedFd::from_raw(raw_fd);
        // SAFETY: `fd` is an open owned memfd descriptor; sizing creates sparse pages.
        assert_eq!(
            unsafe { libc::ftruncate(fd.as_raw_fd(), (30 * MB) as libc::off_t) },
            0
        );
        // Write valid minimal single-segment Zstd frame header so `inspect_zstd_frame_window` succeeds.
        write_all_fd(
            fd.as_raw_fd(),
            &[0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x10, 0x01, 0x00, 0x00],
        )
        .unwrap();

        // Unmapped Zstd holds `compressed_size` (30 MiB) + `full_dst` (40 MiB) + ~4 MiB + 64 MiB > 130 MiB.
        let err =
            check_extraction_budget(Some(limits), fd.as_raw_fd(), None, &variant, None, false)
                .expect_err("unmapped Zstd must account for read_variant_bytes allocation");
        assert_eq!(err, "estimated extraction memory exceeds cgroup ceiling");

        // Mapped Zstd reads zero-copy from mmap view: 40 MiB + ~4 MiB + 64 MiB <= 130 MiB -> accepted.
        let mapped = MappedFile::try_map_fd(fd.as_raw_fd(), 30 * MB).expect("mmap sparse memfd");
        assert!(
            check_extraction_budget(
                Some(limits),
                fd.as_raw_fd(),
                Some(&mapped),
                &variant,
                None,
                false,
            )
            .is_ok(),
            "mmap-backed Zstd should not charge read_variant_bytes heap allocation"
        );
    }

    #[test]
    fn hash_fd_stream_pread_ignores_file_offset_and_checks_bounds() {
        let payload = b"positional-pread-hash-payload-0123456789";
        let expected_sha = FastSha256::digest(payload);

        // SAFETY: static NUL-terminated string passed to `libc::memfd_create`.
        let raw_fd =
            unsafe { libc::memfd_create(c"microfat-hash-pread-test".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(raw_fd >= 0);
        let fd = crate::io::OwnedFd::from_raw(raw_fd);
        write_all_fd(fd.as_raw_fd(), payload).expect("write payload");
        // Cursor is now at EOF (`payload.len()`); positional `pread_up_to` must hash from offset 0.
        assert_eq!(
            hash_fd_stream_pread(fd.as_raw_fd(), payload.len() as u64),
            Ok(expected_sha)
        );
        assert_eq!(
            hash_fd_stream_pread(fd.as_raw_fd(), (payload.len() as u64) + 1),
            Err("cached entry truncated")
        );
        assert_eq!(
            hash_fd_stream_pread(fd.as_raw_fd(), (payload.len() as u64) - 1),
            Err("cached entry exceeds expected size")
        );

        // Empty fd (`expected_size == 0`) falls back from `try_map_fd` to `hash_fd_stream_pread`.
        // SAFETY: static NUL-terminated string passed to `libc::memfd_create`.
        let raw_empty =
            unsafe { libc::memfd_create(c"microfat-hash-empty-test".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(raw_empty >= 0);
        let empty_fd = crate::io::OwnedFd::from_raw(raw_empty);
        assert_eq!(
            hash_fd_stream(empty_fd.as_raw_fd(), 0),
            Ok(FastSha256::digest(b""))
        );
        assert_eq!(
            hash_fd_stream(fd.as_raw_fd(), 0),
            Err("cached entry exceeds expected size")
        );

        // #792: hash_fd_stream verifies fstat size before mmap on exact, truncated, and oversized files.
        let dir = make_temp_dir("hash-fstat");
        let reg_path = dir.join("entry.bin");
        let reg_payload = b"fstat-before-mmap-verified-payload-0123456789".repeat(128);
        fs::write(&reg_path, &reg_payload).unwrap();
        let reg_c = bytes_to_cstr(reg_path.as_os_str().as_bytes()).unwrap();
        let reg_fd = open_nul_readonly(&reg_c).unwrap();
        assert_eq!(
            hash_fd_stream(reg_fd.as_raw_fd(), reg_payload.len() as u64),
            Ok(FastSha256::digest(&reg_payload))
        );
        assert_eq!(
            hash_fd_stream(reg_fd.as_raw_fd(), (reg_payload.len() as u64) + 4096),
            Err("cached entry truncated")
        );
        assert_eq!(
            hash_fd_stream(reg_fd.as_raw_fd(), (reg_payload.len() as u64) - 1),
            Err("cached entry exceeds expected size")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_variant_to_fd_with_mmap_disabled_writes_and_hashes_accurately() {
        let payload = b"no-mmap-dst-extraction-payload".repeat(16);
        let expected_sha = FastSha256::digest(&payload);

        // SAFETY: static NUL-terminated strings passed to `libc::memfd_create`.
        let raw_src =
            unsafe { libc::memfd_create(c"microfat-src-nommap".as_ptr(), libc::MFD_CLOEXEC) };
        let raw_dst =
            unsafe { libc::memfd_create(c"microfat-dst-nommap".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(raw_src >= 0 && raw_dst >= 0);
        let src_fd = crate::io::OwnedFd::from_raw(raw_src);
        let dst_fd = crate::io::OwnedFd::from_raw(raw_dst);
        write_all_fd(src_fd.as_raw_fd(), &payload).expect("write src");

        let variant = SelectedVariant {
            level: b"v1",
            offset: 0,
            compressed_size: payload.len() as u64,
            uncompressed_size: payload.len() as u64,
            sha256: expected_sha,
            compression: Compression::None,
            rank: 1,
        };
        extract_variant_to_fd_with_mmap(
            src_fd.as_raw_fd(),
            None,
            &variant,
            None,
            MAX_ZSTD_WINDOW,
            dst_fd.as_raw_fd(),
            false,
        )
        .expect("extract without mmap dst");

        assert_eq!(
            hash_fd_stream_pread(dst_fd.as_raw_fd(), payload.len() as u64),
            Ok(expected_sha)
        );
    }

    #[test]
    fn inspect_zstd_frame_window_rejects_excessive_skippable_frames_and_clamps_fallback() {
        let dir = make_temp_dir("zstd-skippable");

        // Build a valid minimal Zstd frame (single-segment, 16-byte raw block).
        let mut valid_frame = vec![0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x10];
        let blk = [0x42u8; 16];
        let hdr: u32 = 1 | ((blk.len() as u32) << 3);
        valid_frame.extend_from_slice(&hdr.to_le_bytes()[..3]);
        valid_frame.extend_from_slice(&blk);

        // Exactly ZSTD_MAX_SKIPPABLE_FRAMES (8) leading skippable frames must succeed.
        let mut ok_stream = Vec::new();
        for _ in 0..ZSTD_MAX_SKIPPABLE_FRAMES {
            ok_stream.extend_from_slice(&ZSTD_SKIPPABLE_BASE.to_le_bytes());
            ok_stream.extend_from_slice(&0u32.to_le_bytes());
        }
        ok_stream.extend_from_slice(&valid_frame);
        let ok_path = dir.join("skip8.bin");
        fs::write(&ok_path, &ok_stream).unwrap();
        let ok_c = bytes_to_cstr(ok_path.as_os_str().as_bytes()).unwrap();
        let ok_fd = open_nul_readonly(&ok_c).unwrap();
        let ok_map = MappedFile::try_map_fd(ok_fd.as_raw_fd(), ok_stream.len() as u64);
        assert_eq!(
            inspect_zstd_frame_window_at(ok_fd.as_raw_fd(), None, 0, ok_stream.len() as u64),
            Ok(Some(MIN_ZSTD_WINDOW))
        );
        assert_eq!(
            inspect_zstd_frame_window_at(
                ok_fd.as_raw_fd(),
                ok_map.as_ref(),
                0,
                ok_stream.len() as u64,
            ),
            Ok(Some(MIN_ZSTD_WINDOW))
        );

        // ZSTD_MAX_SKIPPABLE_FRAMES + 1 (9) leading skippable frames must fail closed (Err),
        // never returning Ok(None) to bypass cgroup window budgeting.
        let mut bad_stream = Vec::new();
        for _ in 0..=ZSTD_MAX_SKIPPABLE_FRAMES {
            bad_stream.extend_from_slice(&ZSTD_SKIPPABLE_BASE.to_le_bytes());
            bad_stream.extend_from_slice(&0u32.to_le_bytes());
        }
        bad_stream.extend_from_slice(&valid_frame);
        let bad_path = dir.join("skip9.bin");
        fs::write(&bad_path, &bad_stream).unwrap();
        let bad_c = bytes_to_cstr(bad_path.as_os_str().as_bytes()).unwrap();
        let bad_fd = open_nul_readonly(&bad_c).unwrap();
        let bad_map = MappedFile::try_map_fd(bad_fd.as_raw_fd(), bad_stream.len() as u64);
        assert!(
            inspect_zstd_frame_window_at(bad_fd.as_raw_fd(), None, 0, bad_stream.len() as u64)
                .is_err(),
            ">8 leading skippable frames must fail closed via pread"
        );
        assert!(
            inspect_zstd_frame_window_at(
                bad_fd.as_raw_fd(),
                bad_map.as_ref(),
                0,
                bad_stream.len() as u64,
            )
            .is_err(),
            ">8 leading skippable frames must fail closed via mmap"
        );

        let bad_var = SelectedVariant {
            level: b"v1",
            offset: 0,
            compressed_size: bad_stream.len() as u64,
            uncompressed_size: 16,
            sha256: [0; 32],
            compression: Compression::Zstd,
            rank: 1,
        };
        assert!(
            check_extraction_budget(
                None,
                bad_fd.as_raw_fd(),
                bad_map.as_ref(),
                &bad_var,
                None,
                true
            )
            .is_err(),
            "check_extraction_budget must reject >8 skippable frames even without cgroup limits"
        );

        // Corrupt/non-zstd magic (returns Ok(None) from inspection) must never grant MAX_ZSTD_WINDOW
        // and must clamp against cgroup retained budget via LAW-KANI-06.
        let junk = b"not-a-zstd-frame-header";
        let junk_path = dir.join("junk.bin");
        fs::write(&junk_path, junk).unwrap();
        let junk_c = bytes_to_cstr(junk_path.as_os_str().as_bytes()).unwrap();
        let junk_fd = open_nul_readonly(&junk_c).unwrap();
        let junk_var = SelectedVariant {
            level: b"v1",
            offset: 0,
            compressed_size: junk.len() as u64,
            uncompressed_size: 8 * 1024 * 1024,
            sha256: [0; 32],
            compression: Compression::Zstd,
            rank: 1,
        };
        let win_unlimited =
            check_extraction_budget(None, junk_fd.as_raw_fd(), None, &junk_var, None, true)
                .expect("unlimited fallback should clamp window rather than grant 128MiB");
        assert!(
            win_unlimited < MAX_ZSTD_WINDOW,
            "fallback zstd_max_window must not grant MAX_ZSTD_WINDOW on None, got {win_unlimited}"
        );

        // Large finite cgroup (512 MiB) with large payload (160 MiB) must stay monotonically bounded
        // by FALLBACK_MAX_WINDOW rather than escalating to MAX_ZSTD_WINDOW (128 MiB).
        let large_var = SelectedVariant {
            uncompressed_size: 160 * 1024 * 1024,
            ..junk_var
        };
        let large_cgroup = CgroupLimits {
            version: 2,
            memory_limit: Some(512 * 1024 * 1024),
            memory_high: None,
            effective_memory_limit: Some(512 * 1024 * 1024),
            live_memfd_ceiling: Some(512 * 1024 * 1024),
            quota_us: 200_000,
            period_us: 100_000,
        };
        let win_large_cgroup = check_extraction_budget(
            Some(large_cgroup),
            junk_fd.as_raw_fd(),
            None,
            &large_var,
            None,
            true,
        )
        .expect("large finite cgroup fallback should clamp below MAX_ZSTD_WINDOW");
        assert_eq!(
            win_large_cgroup,
            ((ZSTD_FALLBACK_ALLOWANCE - DEFAULT_ZSTD_OVERHEAD_BYTES) / 2) as u64
        );
        assert!(win_large_cgroup < MAX_ZSTD_WINDOW);

        // Tight cgroup (64 MiB headroom + 8 MiB payload + 23 B unmapped comp_buf + 6 MiB remaining):
        // compute_extraction_zstd_max_window clamps window to (6 MiB - 4 MiB)/2 = 1 MiB.
        let tight = CgroupLimits {
            version: 2,
            memory_limit: Some(78 * 1024 * 1024 + junk.len() as i64),
            memory_high: None,
            effective_memory_limit: Some(78 * 1024 * 1024 + junk.len() as i64),
            live_memfd_ceiling: Some(78 * 1024 * 1024 + junk.len() as i64),
            quota_us: 200_000,
            period_us: 100_000,
        };
        let win_tight = check_extraction_budget(
            Some(tight),
            junk_fd.as_raw_fd(),
            None,
            &junk_var,
            None,
            true,
        )
        .expect("tight cgroup should clamp fallback window via LAW-KANI-06");
        assert_eq!(win_tight, 1024 * 1024);

        // Insufficient cgroup (74 MiB <= 64 MiB headroom + 8 MiB payload + 4 MiB overhead) must reject.
        let too_tight = CgroupLimits {
            memory_limit: Some(74 * 1024 * 1024),
            effective_memory_limit: Some(74 * 1024 * 1024),
            live_memfd_ceiling: Some(74 * 1024 * 1024),
            ..tight
        };
        assert!(
            check_extraction_budget(
                Some(too_tight),
                junk_fd.as_raw_fd(),
                None,
                &junk_var,
                None,
                true,
            )
            .is_err(),
            "insufficient retained cgroup budget must fail closed on fallback window"
        );

        // Live memfd tightening on fallback window reports live headroom error specifically.
        let live_tight = CgroupLimits {
            memory_limit: Some(128 * 1024 * 1024),
            effective_memory_limit: Some(128 * 1024 * 1024),
            live_memfd_ceiling: Some(74 * 1024 * 1024),
            ..tight
        };
        assert_eq!(
            check_extraction_budget(
                Some(live_tight),
                junk_fd.as_raw_fd(),
                None,
                &junk_var,
                None,
                true,
            )
            .unwrap_err(),
            "estimated extraction memory exceeds live cgroup headroom"
        );

        // Non-single-segment Zstd frame with valid 64 KiB Window_Descriptor (exp=6, mantissa=0 => 0x30)
        // exercises LAW-KANI-06 parse_zstd_window_descriptor Ok branch; 4-byte/5-byte truncations return Ok(None).
        let non_ss_ok = [0x28u8, 0xB5, 0x2F, 0xFD, 0x00, 0x30, 0x01, 0x00, 0x00];
        let ns_path = dir.join("non_ss.bin");
        fs::write(&ns_path, non_ss_ok).unwrap();
        let ns_c = bytes_to_cstr(ns_path.as_os_str().as_bytes()).unwrap();
        let ns_fd = open_nul_readonly(&ns_c).unwrap();
        assert_eq!(
            inspect_zstd_frame_window_at(ns_fd.as_raw_fd(), None, 0, non_ss_ok.len() as u64),
            Ok(Some(64 * 1024))
        );
        assert_eq!(
            inspect_zstd_frame_window_at(ns_fd.as_raw_fd(), None, 0, 4),
            Ok(None)
        );
        assert_eq!(
            inspect_zstd_frame_window_at(ns_fd.as_raw_fd(), None, 0, 5),
            Ok(None)
        );

        // Unmapped Zstd with allow_mmap_dst=true streams across multiple IO_BUF_SIZE (256 KiB) chunks into mmap dst.
        let zstd_raw = b"microfat unmapped zstd streaming check!".repeat(8000);
        let zstd_comp = zstd_compress_raw_uncompressed_frame(&zstd_raw);
        let zstd_src_path = dir.join("unmapped_zstd.bin");
        fs::write(&zstd_src_path, &zstd_comp).unwrap();
        let zstd_src_c = bytes_to_cstr(zstd_src_path.as_os_str().as_bytes()).unwrap();
        let zstd_src_fd = open_nul_readonly(&zstd_src_c).unwrap();
        let zstd_dst_path = dir.join("unmapped_zstd.out");
        let zstd_dst_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&zstd_dst_path)
            .unwrap();
        zstd_dst_file.set_len(zstd_raw.len() as u64).unwrap();
        let zstd_var = SelectedVariant {
            level: b"v1",
            rank: 1,
            offset: 0,
            compressed_size: zstd_comp.len() as u64,
            uncompressed_size: zstd_raw.len() as u64,
            compression: Compression::Zstd,
            sha256: FastSha256::digest(&zstd_raw),
        };
        extract_variant_to_fd_with_mmap(
            zstd_src_fd.as_raw_fd(),
            None,
            &zstd_var,
            None,
            MAX_ZSTD_WINDOW,
            std::os::unix::io::AsRawFd::as_raw_fd(&zstd_dst_file),
            true,
        )
        .expect("unmapped Zstd with allow_mmap_dst=true must stream cleanly");
        assert_eq!(fs::read(&zstd_dst_path).unwrap(), zstd_raw);

        // Non-mmap dst (allow_mmap_dst=false) and verify_variant_integrity (target_fd=-1) with Zstd.
        let zstd_nommap_path = dir.join("unmapped_zstd_nommap.out");
        let zstd_nommap_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&zstd_nommap_path)
            .unwrap();
        extract_variant_to_fd_with_mmap(
            zstd_src_fd.as_raw_fd(),
            None,
            &zstd_var,
            None,
            MAX_ZSTD_WINDOW,
            std::os::unix::io::AsRawFd::as_raw_fd(&zstd_nommap_file),
            false,
        )
        .expect("unmapped Zstd with allow_mmap_dst=false must extract cleanly");
        assert_eq!(fs::read(&zstd_nommap_path).unwrap(), zstd_raw);
        let zstd_map = MappedFile::try_map_fd(zstd_src_fd.as_raw_fd(), zstd_comp.len() as u64);
        verify_variant_integrity(
            zstd_src_fd.as_raw_fd(),
            zstd_map.as_ref(),
            &zstd_var,
            None,
            MAX_ZSTD_WINDOW,
        )
        .expect("verify_variant_integrity with Zstd must pass");

        // Unmapped Compression::None with allow_mmap_dst=true must reject compressed_size != uncompressed_size.
        let none_src_path = dir.join("none-mismatch.src");
        fs::write(&none_src_path, vec![0x42u8; 4096]).unwrap();
        let none_src_c = bytes_to_cstr(none_src_path.as_os_str().as_bytes()).unwrap();
        let none_src_fd = open_nul_readonly(&none_src_c).unwrap();
        let none_dst_path = dir.join("none-mismatch.dst");
        let none_dst_file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&none_dst_path)
            .unwrap();
        none_dst_file.set_len(2048).unwrap();
        let mismatched_none = SelectedVariant {
            level: b"v1",
            rank: 1,
            offset: 0,
            compressed_size: 1024,
            uncompressed_size: 2048,
            compression: Compression::None,
            sha256: FastSha256::digest(&vec![0x42u8; 2048]),
        };
        assert_eq!(
            extract_variant_to_fd_with_mmap(
                none_src_fd.as_raw_fd(),
                None,
                &mismatched_none,
                None,
                MAX_ZSTD_WINDOW,
                std::os::unix::io::AsRawFd::as_raw_fd(&none_dst_file),
                true,
            )
            .unwrap_err(),
            "uncompressed payload size mismatch"
        );

        // Borderline static ceiling: 64 MiB headroom + 8 MiB payload + 4 MiB zstd overhead + 1024 B
        // yields dec_budget = 4 MiB + 1024 -> usable = 512 < MIN_ZSTD_WINDOW. Must report static cgroup error,
        // NOT live headroom error, even when live_memfd_ceiling is lower.
        let borderline_static = CgroupLimits {
            memory_limit: Some(76 * 1024 * 1024 + 1024),
            effective_memory_limit: Some(76 * 1024 * 1024 + 1024),
            live_memfd_ceiling: Some(74 * 1024 * 1024),
            ..tight
        };
        assert_eq!(
            check_extraction_budget(
                Some(borderline_static),
                junk_fd.as_raw_fd(),
                None,
                &junk_var,
                None,
                true,
            )
            .unwrap_err(),
            "estimated extraction memory exceeds cgroup ceiling"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_extraction_budget_charges_double_payload_for_non_mmap_memfd_zstd_and_lz4() {
        const MB: u64 = 1024 * 1024;
        // Build a mapped memfd with a minimal single-segment Zstd frame header so window inspection succeeds.
        let raw_fd =
            unsafe { libc::memfd_create(c"microfat-2x-budget".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(raw_fd >= 0);
        let fd = crate::io::OwnedFd::from_raw(raw_fd);
        assert_eq!(unsafe { libc::ftruncate(fd.as_raw_fd(), 4096) }, 0);
        write_all_fd(
            fd.as_raw_fd(),
            &[0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x10, 0x01, 0x00, 0x00],
        )
        .unwrap();
        let mapped = MappedFile::try_map_fd(fd.as_raw_fd(), 4096).unwrap();

        let limits = CgroupLimits {
            version: 2,
            memory_limit: Some((150 * MB) as i64),
            memory_high: None,
            effective_memory_limit: Some((150 * MB) as i64),
            live_memfd_ceiling: Some((135 * MB) as i64),
            quota_us: 200_000,
            period_us: 100_000,
        };

        for codec in [Compression::Zstd, Compression::Lz4] {
            let var = SelectedVariant {
                level: b"v3",
                offset: 0,
                compressed_size: 4096,
                uncompressed_size: 40 * MB,
                sha256: [0; 32],
                compression: codec,
                rank: 3,
            };
            // Mmap memfd (1x = 40 + <=12 + 64 <= 116 MiB <= 135 MiB): allowed.
            assert!(check_extraction_budget_with_mmap(
                Some(limits),
                fd.as_raw_fd(),
                Some(&mapped),
                &var,
                None,
                true,
                true,
            )
            .is_ok());
            // Non-mmap memfd (2x = 80 + <=12 + 64 >= 148 MiB > 135 MiB): rejected.
            assert!(check_extraction_budget_with_mmap(
                Some(limits),
                fd.as_raw_fd(),
                Some(&mapped),
                &var,
                None,
                true,
                false,
            )
            .is_err());
            // Cache path (for_memfd=false, !allow_mmap_dst): uses 1x <= 150 MiB -> allowed.
            assert!(check_extraction_budget_with_mmap(
                Some(limits),
                fd.as_raw_fd(),
                Some(&mapped),
                &var,
                None,
                false,
                false,
            )
            .is_ok());
        }

        // Compression::None streams in 256 KiB chunks (no full_dst), so !allow_mmap_dst remains 1x.
        let none_var = SelectedVariant {
            level: b"v3",
            offset: 0,
            compressed_size: 60 * MB,
            uncompressed_size: 60 * MB,
            sha256: [0; 32],
            compression: Compression::None,
            rank: 3,
        };
        assert!(check_extraction_budget_with_mmap(
            Some(limits),
            fd.as_raw_fd(),
            Some(&mapped),
            &none_var,
            None,
            true,
            false,
        )
        .is_ok());
    }

    fn zstd_compress_raw_uncompressed_frame(raw: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        // Zstd magic (LE) + Single_Segment_Flag (0x20) + 4-byte FCS (0x80) = 0xA0.
        out.extend_from_slice(&0xFD2F_B528u32.to_le_bytes());
        out.push(0xA0);
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        let mut pos = 0usize;
        while pos < raw.len() {
            let take = cmp::min(64 * 1024, raw.len() - pos);
            let is_last = pos + take == raw.len();
            // Raw block header: last(1) | type=0(2) | size(21)
            let hdr = ((take as u32) << 3) | u32::from(is_last);
            out.push((hdr & 0xFF) as u8);
            out.push(((hdr >> 8) & 0xFF) as u8);
            out.push(((hdr >> 16) & 0xFF) as u8);
            out.extend_from_slice(&raw[pos..pos + take]);
            pos += take;
        }
        out
    }
}
