//! Parallel `#![no_std]` Format v3 block decompression, per-block SHA-256 verification,
//! fused L1 x86-64 / ARM64 unfiltering, and seccomp-resilient worker thread orchestration (#533).

use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::cmp;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use microfat_stub_core::cgroup::{
    admit_v3_decode_workers, compute_v3_worker_cpu_cap, extraction_memory,
    parse_v3_workers_override, zstd_decoder_memory, DEFAULT_MIN_HEADROOM_BYTES,
    DEFAULT_ZSTD_MAX_DECODER_MEMORY, DEFAULT_ZSTD_MAX_WINDOW, DEFAULT_ZSTD_OVERHEAD_BYTES,
    UNLIMITED_CGROUP_V1_THRESHOLD, V3_WORKER_STACK_BYTES,
};
use microfat_stub_core::codec_bounds::{
    compute_extraction_zstd_max_window, LZ4_DECODER_ALLOWANCE, MAX_ZSTD_WINDOW, MIN_ZSTD_WINDOW,
};
use microfat_stub_core::elffilter::{transform_arm64, transform_x86_64};
use microfat_stub_core::format::{DictMeta, SelectedVariant};
use microfat_stub_core::format_v3::{
    V3BlockCodec, V3BlockMeta, V3DictMeta, V3Extent, V3ParsedIndex, V3SelectedVariant,
    V3ValidatedIndex, V3_MACHINE_AARCH64, V3_MACHINE_X86_64, V3_MAX_BLOCK_RAW_SIZE,
};
use zrip_decode::DecompressContext as ZstdDecompressContext;

use crate::cgroup_linux::CgroupLimits;
use crate::extract::{
    decompress_lz4_slice, decompress_zstd_slice_with_context,
    extract_variant_to_fd_with_mapped_dst, hash_fd_stream, inspect_zstd_frame_window_at,
    load_verified_dict, make_zstd_decompress_context, try_load_verified_dict,
    verify_variant_integrity,
};
use crate::fsverity::FsVerityHasher;
use crate::io::{
    getenv_bytes, online_cpu_count, pread_exact, pwrite_all_fd, ByteCow, MappedFile,
    MappedWritableFile,
};
use crate::sha256_hw::FastSha256;

const V3_COPY_BUFFER_ALLOWANCE: i64 = 32 * 1024;
const V3_L1_COPY_CHUNK_SIZE: usize = 64 * 1024;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct V3ExtractionPlan {
    pub zstd_max_window: u64,
    pub max_block_raw_size: usize,
    pub workers: usize,
    pub unique_blocks: usize,
}

#[derive(Clone, Copy)]
pub enum ExtractionSource<'a> {
    V2 {
        variant: &'a SelectedVariant<'a>,
        dict_bytes: Option<&'a [u8]>,
        zstd_max_window: u64,
    },
    V3 {
        index: &'a V3ValidatedIndex<'a>,
        dict_bytes: Option<&'a [u8]>,
        plan: &'a V3ExtractionPlan,
    },
}

pub fn verify_source_integrity(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    source: ExtractionSource<'_>,
) -> Result<(), &'static str> {
    match source {
        ExtractionSource::V2 {
            variant,
            dict_bytes,
            zstd_max_window,
        } => verify_variant_integrity(src_fd, mapped, variant, dict_bytes, zstd_max_window),
        ExtractionSource::V3 {
            index,
            dict_bytes,
            plan,
        } => verify_v3_variant_integrity(src_fd, mapped, index, dict_bytes, plan),
    }
}

pub fn verify_v3_variant_integrity(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    index: &V3ValidatedIndex<'_>,
    dict_bytes: Option<&[u8]>,
    plan: &V3ExtractionPlan,
) -> Result<(), &'static str> {
    let mapped_slice = mapped.map(MappedFile::as_slice);
    let mut raw_buf: Vec<u8> = vec![0u8; plan.max_block_raw_size];
    let mut comp_buf: Vec<u8> = Vec::new();
    let mut zstd_ctx: Option<ZstdDecompressContext> = None;
    let mut orig_hasher = FastSha256::new();
    let mut verity_hasher = index
        .selected
        .fsverity_sha256
        .map(|_| FsVerityHasher::new());
    let mut emitted = 0u64;

    for ext_res in index.selected.extents(index.header.machine) {
        let ext = ext_res.map_err(|_| "invalid Format v3 extent")?;
        let blk = index
            .block_meta(ext.block_idx)
            .ok_or("Format v3 extent references out-of-range block")?;
        let raw_len = blk.raw_size as usize;
        if raw_len == 0 || raw_len > raw_buf.len() {
            return Err("Format v3 block exceeds planned buffer size");
        }
        let src_slice = read_compressed_block(src_fd, mapped_slice, &blk, &mut comp_buf)?;
        decode_verified_block(
            &blk,
            src_slice,
            &mut raw_buf[..raw_len],
            dict_bytes,
            plan.zstd_max_window,
            &mut zstd_ctx,
        )?;
        if ext.filtered {
            unfilter_block_slice_in_place(
                index.header.machine,
                &mut raw_buf[..raw_len],
                ext.filter_base_pos,
            )?;
        }
        orig_hasher.update(&raw_buf[..raw_len]);
        if let Some(vh) = verity_hasher.as_mut() {
            vh.update(&raw_buf[..raw_len]);
        }
        emitted = emitted
            .checked_add(raw_len as u64)
            .ok_or("Format v3 payload size overflow")?;
    }

    if emitted != index.selected.uncompressed_size {
        return Err("reconstructed Format v3 payload byte count mismatch");
    }
    if orig_hasher.finalize() != index.selected.orig_sha256 {
        return Err("reconstructed Format v3 payload SHA-256 checksum mismatch");
    }
    if let (Some(expected_verity), Some(vh)) = (index.selected.fsverity_sha256, verity_hasher) {
        if vh.finalize() != expected_verity {
            return Err("reconstructed Format v3 payload fs-verity digest mismatch");
        }
    }
    Ok(())
}

pub fn extract_source_to_fd(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    source: ExtractionSource<'_>,
    target_fd: libc::c_int,
) -> Result<(), &'static str> {
    extract_source_to_fd_with_mmap(src_fd, mapped, source, target_fd, true)
}

pub fn extract_source_to_fd_with_mmap(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    source: ExtractionSource<'_>,
    target_fd: libc::c_int,
    allow_mmap_dst: bool,
) -> Result<(), &'static str> {
    let dst_map = if allow_mmap_dst {
        let target_size = match source {
            ExtractionSource::V2 { variant, .. } => variant.uncompressed_size,
            ExtractionSource::V3 { index, .. } => index.selected.uncompressed_size,
        };
        MappedWritableFile::try_map_fd(target_fd, target_size)
            .filter(|m| m.len() as u64 == target_size)
    } else {
        None
    };
    extract_source_to_fd_with_mapped_dst(src_fd, mapped, source, target_fd, dst_map)
}

pub fn extract_source_to_fd_with_mapped_dst(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    source: ExtractionSource<'_>,
    target_fd: libc::c_int,
    dst_map: Option<MappedWritableFile>,
) -> Result<(), &'static str> {
    match source {
        ExtractionSource::V2 {
            variant,
            dict_bytes,
            zstd_max_window,
        } => extract_variant_to_fd_with_mapped_dst(
            src_fd,
            mapped,
            variant,
            dict_bytes,
            zstd_max_window,
            target_fd,
            dst_map,
        ),
        ExtractionSource::V3 {
            index,
            dict_bytes,
            plan,
        } => extract_v3_variant_to_fd_with_mapped_dst(
            src_fd, mapped, index, dict_bytes, plan, target_fd, dst_map,
        ),
    }
}

pub fn try_load_verified_v3_dict<'a>(
    fd: libc::c_int,
    mapped: Option<&'a MappedFile>,
    dict: Option<V3DictMeta>,
) -> Result<Option<ByteCow<'a>>, &'static str> {
    let mapped_dict = dict.map(|d| DictMeta {
        offset: d.offset,
        size: d.size as u64,
        id: d.id,
        sha256: d.sha256,
    });
    try_load_verified_dict(fd, mapped, mapped_dict)
}

pub fn load_verified_v3_dict<'a>(
    fd: libc::c_int,
    mapped: Option<&'a MappedFile>,
    dict: Option<V3DictMeta>,
) -> Option<ByteCow<'a>> {
    let mapped_dict = dict.map(|d| DictMeta {
        offset: d.offset,
        size: d.size as u64,
        id: d.id,
        sha256: d.sha256,
    });
    load_verified_dict(fd, mapped, mapped_dict)
}

pub fn plan_v3_extraction(
    limits: Option<CgroupLimits>,
    self_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    index: &V3ValidatedIndex<'_>,
    for_memfd: bool,
) -> Result<V3ExtractionPlan, &'static str> {
    plan_v3_extraction_with_mmap(limits, self_fd, mapped, index, for_memfd, for_memfd)
}

pub fn plan_v3_extraction_with_mmap(
    limits: Option<CgroupLimits>,
    self_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    index: &V3ValidatedIndex<'_>,
    for_memfd: bool,
    allow_mmap_dst: bool,
) -> Result<V3ExtractionPlan, &'static str> {
    plan_v3_extraction_with_options_and_mmap(
        limits,
        self_fd,
        mapped,
        index,
        for_memfd,
        online_cpu_count(),
        getenv_bytes(b"MICROFAT_V3_WORKERS\0"),
        allow_mmap_dst,
    )
}

struct V3BlockScan {
    unique_blocks: usize,
    max_block_raw_size: usize,
    max_block_compressed_size: usize,
    uses_zstd: bool,
    uses_lz4: bool,
    needs_unfilt_buf: bool,
    has_inspected_zstd_win: bool,
    has_uninspected_zstd: bool,
    max_inspected_win: u64,
}

impl V3BlockScan {
    const fn new() -> Self {
        Self {
            unique_blocks: 0,
            max_block_raw_size: 0,
            max_block_compressed_size: 0,
            uses_zstd: false,
            uses_lz4: false,
            needs_unfilt_buf: false,
            has_inspected_zstd_win: false,
            has_uninspected_zstd: false,
            max_inspected_win: 0,
        }
    }

    fn inspect_block(
        &mut self,
        self_fd: libc::c_int,
        mapped: Option<&MappedFile>,
        meta: &V3BlockMeta,
    ) -> Result<(), &'static str> {
        self.unique_blocks += 1;
        self.max_block_raw_size = cmp::max(self.max_block_raw_size, meta.raw_size as usize);
        self.max_block_compressed_size = cmp::max(
            self.max_block_compressed_size,
            meta.compressed_size as usize,
        );
        match meta.codec {
            V3BlockCodec::None => {}
            V3BlockCodec::Lz4 => {
                self.uses_lz4 = true;
            }
            V3BlockCodec::Zstd => {
                self.uses_zstd = true;
                match inspect_zstd_frame_window_at(
                    self_fd,
                    mapped,
                    meta.offset,
                    u64::from(meta.compressed_size),
                )? {
                    Some(w) => {
                        self.has_inspected_zstd_win = true;
                        self.max_inspected_win = cmp::max(self.max_inspected_win, w);
                    }
                    None => {
                        self.has_uninspected_zstd = true;
                    }
                }
            }
        }
        Ok(())
    }

    const fn inspected_win(&self) -> Option<u64> {
        if self.uses_zstd && self.has_inspected_zstd_win && !self.has_uninspected_zstd {
            Some(self.max_inspected_win)
        } else {
            None
        }
    }
}

fn scan_v3_variant_blocks(
    self_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    index: &V3ValidatedIndex<'_>,
) -> Result<V3BlockScan, &'static str> {
    let word_count = (index.block_count as usize).div_ceil(64);
    let mut seen = vec![0u64; word_count];
    let mut dup = vec![0u64; word_count];
    let mut filtered_blk = vec![0u64; word_count];
    let mut scan = V3BlockScan::new();
    for ext_res in index.selected.extents(index.header.machine) {
        let ext = ext_res.map_err(|_| "invalid Format v3 extent descriptor")?;
        let blk_idx = ext.block_idx as usize;
        if blk_idx >= index.block_count as usize {
            return Err("Format v3 block index out of range");
        }
        let word = blk_idx / 64;
        let bit = 1u64 << (blk_idx % 64);
        if ext.filtered {
            filtered_blk[word] |= bit;
        }
        if (seen[word] & bit) != 0 {
            dup[word] |= bit;
            continue;
        }
        seen[word] |= bit;
        let meta = index
            .block_meta(ext.block_idx)
            .ok_or("invalid Format v3 block metadata")?;
        scan.inspect_block(self_fd, mapped, &meta)?;
    }
    scan.needs_unfilt_buf = dup
        .iter()
        .zip(filtered_blk.iter())
        .any(|(&d, &f)| (d & f) != 0);
    if scan.unique_blocks == 0
        || scan.max_block_raw_size == 0
        || (scan.max_block_raw_size as u64) > V3_MAX_BLOCK_RAW_SIZE
    {
        return Err("Format v3 variant contains empty or oversized block budget");
    }
    Ok(scan)
}

fn plan_v3_streaming_verification_from_scan(
    limits: Option<CgroupLimits>,
    dict_i64: i64,
    scan: &V3BlockScan,
    unmapped: bool,
) -> Result<V3ExtractionPlan, &'static str> {
    if scan.unique_blocks == 0
        || scan.max_block_raw_size == 0
        || (scan.max_block_raw_size as u64) > V3_MAX_BLOCK_RAW_SIZE
    {
        return Err("Format v3 variant contains empty or oversized block budget");
    }

    let finite_ceiling = limits
        .and_then(|l| l.extraction_ceiling(false))
        .filter(|&c| c < UNLIMITED_CGROUP_V1_THRESHOLD);
    let retained_after_headroom =
        finite_ceiling.map(|c| c.saturating_sub(DEFAULT_MIN_HEADROOM_BYTES));
    let lz4_worker_mem = if scan.uses_lz4 {
        LZ4_DECODER_ALLOWANCE
    } else {
        0
    };
    let block_raw_i64 = scan.max_block_raw_size as i64;
    let unmapped_comp_i64 = if unmapped {
        i64::try_from(scan.max_block_compressed_size)
            .map_err(|_| "compressed block size overflows i64")?
    } else {
        0
    };
    let fixed_overhead = block_raw_i64
        .saturating_add(unmapped_comp_i64)
        .saturating_add(lz4_worker_mem);
    let inspected_win = scan.inspected_win();

    let (zstd_max_window, zstd_worker_mem) = if !scan.uses_zstd {
        (MAX_ZSTD_WINDOW, 0i64)
    } else {
        let retained_for_zstd = retained_after_headroom.map(|r| r.saturating_sub(fixed_overhead));
        let bounded_win = match compute_extraction_zstd_max_window(
            inspected_win,
            retained_for_zstd,
            block_raw_i64,
            dict_i64,
            0,
        ) {
            Ok(w) => {
                if inspected_win.is_none() && finite_ceiling.is_none() {
                    let block_bound =
                        cmp::max(scan.max_inspected_win, scan.max_block_raw_size as u64)
                            .min(V3_MAX_BLOCK_RAW_SIZE);
                    cmp::min(w, block_bound).max(MIN_ZSTD_WINDOW)
                } else {
                    w
                }
            }
            Err(_) => {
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
        (bounded_win, mem)
    };

    let total_decoder_mem = zstd_worker_mem
        .checked_add(lz4_worker_mem)
        .and_then(|v| v.checked_add(unmapped_comp_i64))
        .ok_or("extraction memory budget overflow")?;
    let total = extraction_memory(
        block_raw_i64,
        dict_i64,
        total_decoder_mem,
        DEFAULT_MIN_HEADROOM_BYTES,
    )
    .ok_or("extraction memory budget overflow")?;
    if let Some(ceiling) = finite_ceiling {
        if total > ceiling {
            return Err("estimated extraction memory exceeds cgroup ceiling");
        }
    }

    Ok(V3ExtractionPlan {
        zstd_max_window,
        max_block_raw_size: scan.max_block_raw_size,
        workers: 1,
        unique_blocks: scan.unique_blocks,
    })
}

pub fn plan_v3_streaming_verification(
    limits: Option<CgroupLimits>,
    self_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    index: &V3ValidatedIndex<'_>,
) -> Result<V3ExtractionPlan, &'static str> {
    let dict_i64 = match index.dict {
        Some(d) => i64::from(d.size),
        None => 0,
    };
    let scan = scan_v3_variant_blocks(self_fd, mapped, index)?;
    plan_v3_streaming_verification_from_scan(limits, dict_i64, &scan, mapped.is_none())
}

pub fn verify_v3_unreferenced_blocks(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    parsed: &V3ParsedIndex<'_>,
    variants: &[V3SelectedVariant<'_>],
    dict_bytes: Option<&[u8]>,
    limits: Option<CgroupLimits>,
) -> Result<(), (u32, &'static str)> {
    let block_count = parsed.block_count as usize;
    if block_count == 0 {
        return Ok(());
    }
    let word_count = block_count.div_ceil(64);
    let mut referenced = vec![0u64; word_count];
    for v in variants {
        for ext in v.extents(parsed.header.machine).flatten() {
            let idx = ext.block_idx as usize;
            if idx < block_count {
                referenced[idx / 64] |= 1u64 << (idx % 64);
            }
        }
    }

    let mut scan = V3BlockScan::new();
    let mut first_unref: Option<u32> = None;
    for blk_idx in 0..parsed.block_count {
        let idx = blk_idx as usize;
        if (referenced[idx / 64] & (1u64 << (idx % 64))) != 0 {
            continue;
        }
        if first_unref.is_none() {
            first_unref = Some(blk_idx);
        }
        let meta = parsed
            .block_meta(blk_idx)
            .ok_or((blk_idx, "invalid Format v3 block metadata"))?;
        scan.inspect_block(src_fd, mapped, &meta)
            .map_err(|e| (blk_idx, e))?;
    }

    let Some(first_idx) = first_unref else {
        return Ok(());
    };

    let dict_i64 = match parsed.dict {
        Some(d) => i64::from(d.size),
        None => 0,
    };
    let plan = plan_v3_streaming_verification_from_scan(limits, dict_i64, &scan, mapped.is_none())
        .map_err(|e| (first_idx, e))?;

    let mapped_slice = mapped.map(MappedFile::as_slice);
    let mut raw_buf: Vec<u8> = vec![0u8; plan.max_block_raw_size];
    let mut comp_buf: Vec<u8> = Vec::new();
    let mut zstd_ctx: Option<ZstdDecompressContext> = None;

    for blk_idx in 0..parsed.block_count {
        let idx = blk_idx as usize;
        if (referenced[idx / 64] & (1u64 << (idx % 64))) != 0 {
            continue;
        }
        let meta = parsed
            .block_meta(blk_idx)
            .ok_or((blk_idx, "invalid Format v3 block metadata"))?;
        let raw_len = meta.raw_size as usize;
        if raw_len == 0 || raw_len > raw_buf.len() {
            return Err((blk_idx, "Format v3 block exceeds planned buffer size"));
        }
        let src_slice = read_compressed_block(src_fd, mapped_slice, &meta, &mut comp_buf)
            .map_err(|e| (blk_idx, e))?;
        decode_verified_block(
            &meta,
            src_slice,
            &mut raw_buf[..raw_len],
            dict_bytes,
            plan.zstd_max_window,
            &mut zstd_ctx,
        )
        .map_err(|e| (blk_idx, e))?;
    }

    Ok(())
}

pub fn plan_v3_extraction_with_options(
    limits: Option<CgroupLimits>,
    self_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    index: &V3ValidatedIndex<'_>,
    for_memfd: bool,
    online_cpus: usize,
    workers_override_raw: Option<&[u8]>,
) -> Result<V3ExtractionPlan, &'static str> {
    plan_v3_extraction_with_options_and_mmap(
        limits,
        self_fd,
        mapped,
        index,
        for_memfd,
        online_cpus,
        workers_override_raw,
        for_memfd,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn plan_v3_extraction_with_options_and_mmap(
    limits: Option<CgroupLimits>,
    self_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    index: &V3ValidatedIndex<'_>,
    for_memfd: bool,
    online_cpus: usize,
    workers_override_raw: Option<&[u8]>,
    allow_mmap_dst: bool,
) -> Result<V3ExtractionPlan, &'static str> {
    let payload_i64 = i64::try_from(index.selected.uncompressed_size)
        .map_err(|_| "payload size overflows i64")?;
    let dict_i64 = match index.dict {
        Some(d) => i64::from(d.size),
        None => 0,
    };

    let scan = scan_v3_variant_blocks(self_fd, mapped, index)?;
    let unique_blocks = scan.unique_blocks;
    let max_block_raw_size = scan.max_block_raw_size;
    let unmapped_comp_mem = if mapped.is_none() {
        i64::try_from(scan.max_block_compressed_size)
            .map_err(|_| "compressed block size overflows i64")?
    } else {
        0
    };
    let uses_zstd = scan.uses_zstd;
    let uses_lz4 = scan.uses_lz4;
    let max_inspected_win = scan.max_inspected_win;
    let unfilt_buf_mem = if scan.needs_unfilt_buf && (!for_memfd || !allow_mmap_dst) {
        max_block_raw_size as i64
    } else {
        0
    };

    let ceiling_opt = limits.and_then(|l| l.extraction_ceiling(for_memfd));
    let finite_ceiling = ceiling_opt.filter(|&c| c < UNLIMITED_CGROUP_V1_THRESHOLD);
    let retained_after_headroom =
        finite_ceiling.map(|c| c.saturating_sub(DEFAULT_MIN_HEADROOM_BYTES));
    let lz4_worker_mem = if uses_lz4 { LZ4_DECODER_ALLOWANCE } else { 0 };
    let v3_fixed_overhead = V3_COPY_BUFFER_ALLOWANCE
        .saturating_add(lz4_worker_mem)
        .saturating_add(max_block_raw_size as i64)
        .saturating_add(unfilt_buf_mem)
        .saturating_add(unmapped_comp_mem);
    let auto_cpu_cap = match limits {
        Some(l) => compute_v3_worker_cpu_cap(l.quota_us, l.period_us, online_cpus),
        None => online_cpus.max(1),
    };
    let cpu_cap = parse_v3_workers_override(workers_override_raw).unwrap_or(auto_cpu_cap);

    let inspected_win = scan.inspected_win();

    let v3_fits_ceiling = |ceiling: i64| -> bool {
        let zstd_mem = if !uses_zstd {
            0i64
        } else {
            let rem_for_zstd = ceiling
                .saturating_sub(DEFAULT_MIN_HEADROOM_BYTES)
                .saturating_sub(v3_fixed_overhead);
            let Ok(win) = compute_extraction_zstd_max_window(
                inspected_win,
                Some(rem_for_zstd),
                max_block_raw_size as i64,
                dict_i64,
                payload_i64,
            ) else {
                return false;
            };
            let Some(mem) = i64::try_from(win.max(MIN_ZSTD_WINDOW))
                .ok()
                .and_then(|win_i64| {
                    zstd_decoder_memory(
                        win_i64,
                        DEFAULT_ZSTD_MAX_WINDOW,
                        DEFAULT_ZSTD_OVERHEAD_BYTES,
                        DEFAULT_ZSTD_MAX_DECODER_MEMORY,
                    )
                })
            else {
                return false;
            };
            mem
        };
        let eff_base = v3_fixed_overhead.saturating_add(zstd_mem);
        let eff_extra = V3_WORKER_STACK_BYTES
            .saturating_add(max_block_raw_size as i64)
            .saturating_add(unfilt_buf_mem)
            .saturating_add(unmapped_comp_mem)
            .saturating_add(zstd_mem)
            .saturating_add(lz4_worker_mem);
        admit_v3_decode_workers(
            cpu_cap,
            unique_blocks,
            payload_i64,
            dict_i64,
            eff_base,
            eff_extra,
            DEFAULT_MIN_HEADROOM_BYTES,
            Some(ceiling),
        )
        .is_some()
    };

    let (zstd_max_window, zstd_worker_mem) = if !uses_zstd {
        (MAX_ZSTD_WINDOW, 0i64)
    } else {
        let retained_for_zstd =
            retained_after_headroom.map(|r| r.saturating_sub(v3_fixed_overhead));
        let bounded_win = match compute_extraction_zstd_max_window(
            inspected_win,
            retained_for_zstd,
            max_block_raw_size as i64,
            dict_i64,
            payload_i64,
        ) {
            Ok(w) => {
                if inspected_win.is_none() && finite_ceiling.is_none() {
                    let block_bound = cmp::max(max_inspected_win, max_block_raw_size as u64)
                        .min(V3_MAX_BLOCK_RAW_SIZE);
                    cmp::min(w, block_bound).max(MIN_ZSTD_WINDOW)
                } else {
                    w
                }
            }
            Err(_) => {
                if let (Some(lim), Some(eff)) =
                    (limits, limits.and_then(|l| l.effective_memory_limit))
                {
                    if for_memfd && lim.live_memfd_tightened() && v3_fits_ceiling(eff) {
                        return Err("estimated extraction memory exceeds live cgroup headroom");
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
        (bounded_win, mem)
    };

    let base_decoder = v3_fixed_overhead.saturating_add(zstd_worker_mem);
    let extra_worker = V3_WORKER_STACK_BYTES
        .saturating_add(max_block_raw_size as i64)
        .saturating_add(unfilt_buf_mem)
        .saturating_add(unmapped_comp_mem)
        .saturating_add(zstd_worker_mem)
        .saturating_add(lz4_worker_mem);

    let workers = match admit_v3_decode_workers(
        cpu_cap,
        unique_blocks,
        payload_i64,
        dict_i64,
        base_decoder,
        extra_worker,
        DEFAULT_MIN_HEADROOM_BYTES,
        ceiling_opt,
    ) {
        Some(w) => w,
        None => {
            if let (Some(lim), Some(eff)) = (limits, limits.and_then(|l| l.effective_memory_limit))
            {
                if for_memfd && lim.live_memfd_tightened() && v3_fits_ceiling(eff) {
                    return Err("estimated extraction memory exceeds live cgroup headroom");
                }
            }
            return Err("estimated extraction memory exceeds cgroup ceiling");
        }
    };

    Ok(V3ExtractionPlan {
        zstd_max_window,
        max_block_raw_size,
        workers,
        unique_blocks,
    })
}

#[derive(Copy, Clone)]
struct V3BlockJob {
    meta: V3BlockMeta,
    ext_start: usize,
    ext_end: usize,
}

#[derive(Copy, Clone)]
struct V3IndexedExtent {
    ext: V3Extent,
    seq_idx: usize,
}

struct V3WorkerShared<'a> {
    src_fd: libc::c_int,
    mapped_slice: Option<&'a [u8]>,
    dict_bytes: Option<&'a [u8]>,
    zstd_max_window: u64,
    max_block_raw_size: usize,
    machine: u16,
    target_fd: libc::c_int,
    dst_ptr: *mut u8,
    dst_len: usize,
    extent_ready: &'a [AtomicBool],
    jobs: &'a [V3BlockJob],
    extents: &'a [V3IndexedExtent],
    next_job: AtomicUsize,
    failed: AtomicBool,
    frontier_notify: AtomicU32,
    frontier_waiting: AtomicBool,
    active_helpers: AtomicUsize,
}

impl V3WorkerShared<'_> {
    #[inline]
    fn notify_frontier(&self) {
        self.frontier_notify.fetch_add(1, Ordering::SeqCst);
        if self.frontier_waiting.load(Ordering::SeqCst) {
            futex_wake_one(&self.frontier_notify);
        }
    }
}

#[inline]
fn futex_wait_u32(atom: &AtomicU32, expected: u32) {
    // SAFETY: `atom` is a valid aligned 32-bit atomic in process memory; `FUTEX_WAIT_PRIVATE`
    // compares `*atom == expected` atomically and sleeps until woken when equal.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_futex,
            ptr::from_ref(atom).cast::<u32>(),
            libc::FUTEX_WAIT | libc::FUTEX_PRIVATE_FLAG,
            expected,
            ptr::null::<libc::timespec>(),
            ptr::null::<u32>(),
            0u32,
        )
    };
    if rc != 0 {
        let err = crate::io::last_errno();
        if err != libc::EAGAIN && err != libc::EINTR {
            // SAFETY: fallback yield if `futex` is filtered by an external seccomp sandbox.
            unsafe {
                let _ = libc::sched_yield();
            }
        }
    }
}

#[inline]
fn futex_wake_one(atom: &AtomicU32) {
    // SAFETY: `atom` is a valid aligned 32-bit atomic in process memory; `FUTEX_WAKE_PRIVATE`
    // wakes at most one waiting thread.
    unsafe {
        let _ = libc::syscall(
            libc::SYS_futex,
            ptr::from_ref(atom).cast::<u32>(),
            libc::FUTEX_WAKE | libc::FUTEX_PRIVATE_FLAG,
            1i32,
            ptr::null::<libc::timespec>(),
            ptr::null::<u32>(),
            0u32,
        );
    }
}

struct WorkerSlot {
    shared: *const V3WorkerShared<'static>,
    err: UnsafeCell<Option<&'static str>>,
}

struct V3BlockSchedule {
    jobs: Vec<V3BlockJob>,
    grouped_extents: Vec<V3IndexedExtent>,
    orig_extents: Vec<V3Extent>,
}

fn sift_down_v3_jobs(
    jobs: &mut [V3BlockJob],
    grouped_extents: &[V3IndexedExtent],
    mut root: usize,
    end: usize,
) {
    loop {
        let left = root * 2 + 1;
        if left >= end {
            break;
        }
        let mut swap_idx = root;
        let job_off = |idx: usize| grouped_extents[jobs[idx].ext_start].ext.variant_offset;
        if job_off(swap_idx) < job_off(left) {
            swap_idx = left;
        }
        let right = left + 1;
        if right < end && job_off(swap_idx) < job_off(right) {
            swap_idx = right;
        }
        if swap_idx == root {
            break;
        }
        jobs.swap(root, swap_idx);
        root = swap_idx;
    }
}

fn heapsort_v3_jobs(jobs: &mut [V3BlockJob], grouped_extents: &[V3IndexedExtent]) {
    let n = jobs.len();
    if n < 2 {
        return;
    }
    let mut start = n / 2;
    while start > 0 {
        start -= 1;
        sift_down_v3_jobs(jobs, grouped_extents, start, n);
    }
    let mut end = n;
    while end > 1 {
        end -= 1;
        jobs.swap(0, end);
        sift_down_v3_jobs(jobs, grouped_extents, 0, end);
    }
}

fn sift_down_grouped_extents(extents: &mut [V3IndexedExtent], mut root: usize, end: usize) {
    loop {
        let left = root * 2 + 1;
        if left >= end {
            break;
        }
        let mut swap_idx = root;
        let key = |idx: usize| (extents[idx].ext.block_idx, extents[idx].ext.variant_offset);
        if key(swap_idx) < key(left) {
            swap_idx = left;
        }
        let right = left + 1;
        if right < end && key(swap_idx) < key(right) {
            swap_idx = right;
        }
        if swap_idx == root {
            break;
        }
        extents.swap(root, swap_idx);
        root = swap_idx;
    }
}

fn heapsort_grouped_extents(extents: &mut [V3IndexedExtent]) {
    let n = extents.len();
    if n < 2 {
        return;
    }
    let mut start = n / 2;
    while start > 0 {
        start -= 1;
        sift_down_grouped_extents(extents, start, n);
    }
    let mut end = n;
    while end > 1 {
        end -= 1;
        extents.swap(0, end);
        sift_down_grouped_extents(extents, 0, end);
    }
}

fn build_v3_block_jobs(index: &V3ValidatedIndex<'_>) -> Result<V3BlockSchedule, &'static str> {
    let ext_cap = index.selected.extent_count as usize;
    let mut orig_extents = Vec::with_capacity(ext_cap);
    let mut grouped_extents = Vec::with_capacity(ext_cap);
    let mut expected_off = 0u64;

    for (seq_idx, ext_res) in index.selected.extents(index.header.machine).enumerate() {
        let ext = ext_res.map_err(|_| "invalid Format v3 extent descriptor")?;
        let meta = index
            .block_meta(ext.block_idx)
            .ok_or("invalid Format v3 block metadata")?;
        if ext.length == 0 || ext.length != meta.raw_size || ext.variant_offset != expected_off {
            return Err("invalid Format v3 extent layout");
        }
        expected_off = expected_off
            .checked_add(u64::from(ext.length))
            .ok_or("Format v3 extent offset overflow")?;
        orig_extents.push(ext);
        grouped_extents.push(V3IndexedExtent { ext, seq_idx });
    }
    if orig_extents.is_empty() || expected_off != index.selected.uncompressed_size {
        return Err("incomplete Format v3 extent coverage");
    }

    heapsort_grouped_extents(&mut grouped_extents);

    let mut jobs = Vec::new();
    let mut pos = 0usize;
    while pos < grouped_extents.len() {
        let block_idx = grouped_extents[pos].ext.block_idx;
        let meta = index
            .block_meta(block_idx)
            .ok_or("invalid Format v3 block metadata")?;
        let mut end = pos + 1;
        while end < grouped_extents.len() && grouped_extents[end].ext.block_idx == block_idx {
            end += 1;
        }
        jobs.push(V3BlockJob {
            meta,
            ext_start: pos,
            ext_end: end,
        });
        pos = end;
    }
    heapsort_v3_jobs(&mut jobs, &grouped_extents);
    Ok(V3BlockSchedule {
        jobs,
        grouped_extents,
        orig_extents,
    })
}

fn unfilter_block_slice_in_place(
    machine: u16,
    buf: &mut [u8],
    base_pos: u32,
) -> Result<(), &'static str> {
    match machine {
        V3_MACHINE_X86_64 => {
            transform_x86_64(buf, base_pos, false);
            Ok(())
        }
        V3_MACHINE_AARCH64 => {
            transform_arm64(buf, base_pos, false);
            Ok(())
        }
        _ => Err("unsupported Format v3 ELF filter machine"),
    }
}

fn mapped_block_slice<'a>(mapped_slice: Option<&'a [u8]>, meta: &V3BlockMeta) -> Option<&'a [u8]> {
    let image = mapped_slice?;
    let start = usize::try_from(meta.offset).ok()?;
    let len = usize::try_from(meta.compressed_size).ok()?;
    let end = start.checked_add(len)?;
    image.get(start..end)
}

fn read_compressed_block<'a>(
    src_fd: libc::c_int,
    mapped_slice: Option<&'a [u8]>,
    meta: &V3BlockMeta,
    comp_buf: &'a mut Vec<u8>,
) -> Result<&'a [u8], &'static str> {
    if let Some(s) = mapped_block_slice(mapped_slice, meta) {
        return Ok(s);
    }
    let comp_len = meta.compressed_size as usize;
    if comp_buf.len() < comp_len {
        comp_buf.resize(comp_len, 0);
    }
    pread_exact(src_fd, &mut comp_buf[..comp_len], meta.offset)
        .map_err(|_| "failed reading Format v3 compressed block")?;
    Ok(&comp_buf[..comp_len])
}

fn decode_verified_block(
    meta: &V3BlockMeta,
    src_slice: &[u8],
    raw_dst: &mut [u8],
    dict_bytes: Option<&[u8]>,
    zstd_max_window: u64,
    zstd_ctx: &mut Option<ZstdDecompressContext>,
) -> Result<(), &'static str> {
    let raw_len = raw_dst.len();
    let mut blk_hasher = FastSha256::new();
    let produced = match meta.codec {
        V3BlockCodec::None => {
            if src_slice.len() != raw_len {
                return Err("uncompressed Format v3 block size mismatch");
            }
            for (in_chunk, out_chunk) in src_slice
                .chunks(V3_L1_COPY_CHUNK_SIZE)
                .zip(raw_dst.chunks_mut(V3_L1_COPY_CHUNK_SIZE))
            {
                out_chunk.copy_from_slice(in_chunk);
                blk_hasher.update(in_chunk);
            }
            raw_len
        }
        V3BlockCodec::Zstd => {
            let ctx = if let Some(existing) = zstd_ctx.as_mut() {
                existing
            } else {
                let created = make_zstd_decompress_context(dict_bytes)?;
                zstd_ctx.insert(created)
            };
            decompress_zstd_slice_with_context(
                ctx,
                src_slice,
                raw_dst,
                zstd_max_window,
                &mut blk_hasher,
            )?
        }
        V3BlockCodec::Lz4 => decompress_lz4_slice(src_slice, raw_dst, &mut blk_hasher)?,
    };

    if produced != raw_len {
        return Err("decompressed Format v3 block length mismatch");
    }
    if blk_hasher.finalize() != meta.sha256 {
        return Err("decompressed Format v3 block SHA-256 mismatch");
    }
    Ok(())
}

#[inline]
fn copy_and_fuse_none_block(
    meta: &V3BlockMeta,
    src_slice: &[u8],
    dst_slice: &mut [u8],
    orig_hasher: &mut FastSha256,
) -> Result<(), &'static str> {
    if src_slice.len() != dst_slice.len() {
        return Err("uncompressed Format v3 block size mismatch");
    }
    let mut blk_hasher = FastSha256::new();
    for (in_chunk, out_chunk) in src_slice
        .chunks(V3_L1_COPY_CHUNK_SIZE)
        .zip(dst_slice.chunks_mut(V3_L1_COPY_CHUNK_SIZE))
    {
        out_chunk.copy_from_slice(in_chunk);
        blk_hasher.update(in_chunk);
        orig_hasher.update(in_chunk);
    }
    if blk_hasher.finalize() != meta.sha256 {
        return Err("decompressed Format v3 block SHA-256 mismatch");
    }
    Ok(())
}

#[inline]
fn extent_byte_range(ext: &V3Extent, max_len: usize) -> Result<(usize, usize), &'static str> {
    let start = usize::try_from(ext.variant_offset)
        .map_err(|_| "Format v3 extent offset overflows usize")?;
    let len = usize::try_from(ext.length).map_err(|_| "Format v3 extent length overflows usize")?;
    let end = start
        .checked_add(len)
        .ok_or("Format v3 extent end overflows usize")?;
    if end > max_len {
        return Err("Format v3 extent exceeds mapped payload bounds");
    }
    Ok((start, len))
}

fn drain_ready_extents(
    shared: &V3WorkerShared<'_>,
    orig_extents: &[V3Extent],
    hasher: &mut FastSha256,
    hashed_ext: &mut usize,
) -> Result<(), &'static str> {
    while *hashed_ext < orig_extents.len()
        && shared.extent_ready[*hashed_ext].load(Ordering::Acquire)
    {
        let (start, len) = extent_byte_range(&orig_extents[*hashed_ext], shared.dst_len)?;
        // SAFETY: `extent_ready[*hashed_ext]` observed a `Release` store published by the sole
        // owning job after completing all writes and unfiltering to this disjoint byte range.
        let chunk = unsafe { core::slice::from_raw_parts(shared.dst_ptr.add(start), len) };
        hasher.update(chunk);
        *hashed_ext += 1;
    }
    Ok(())
}

fn run_v3_frontier_hasher(
    shared: &V3WorkerShared<'_>,
    orig_extents: &[V3Extent],
    orig_hasher: &mut FastSha256,
    hashed_ext: &mut usize,
) -> Result<(), &'static str> {
    while *hashed_ext < orig_extents.len() {
        if shared.failed.load(Ordering::Acquire) {
            return Ok(());
        }
        drain_ready_extents(shared, orig_extents, orig_hasher, hashed_ext)?;
        if *hashed_ext >= orig_extents.len() || shared.failed.load(Ordering::Acquire) {
            break;
        }
        let seq = shared.frontier_notify.load(Ordering::SeqCst);
        shared.frontier_waiting.store(true, Ordering::SeqCst);
        let ready_now = shared.extent_ready[*hashed_ext].load(Ordering::Acquire);
        let failed_now = shared.failed.load(Ordering::Acquire);
        let helpers_left = shared.active_helpers.load(Ordering::Acquire);
        if !ready_now
            && !failed_now
            && helpers_left > 0
            && shared.frontier_notify.load(Ordering::SeqCst) == seq
        {
            futex_wait_u32(&shared.frontier_notify, seq);
        }
        shared.frontier_waiting.store(false, Ordering::Release);
        if helpers_left == 0 {
            drain_ready_extents(shared, orig_extents, orig_hasher, hashed_ext)?;
            break;
        }
    }
    Ok(())
}

fn v3_write_err_msg(errno: i32) -> &'static str {
    match errno {
        libc::ENOSPC => {
            "failed writing reconstructed Format v3 extent: no space left on device (ENOSPC)"
        }
        libc::EROFS => {
            "failed writing reconstructed Format v3 extent: read-only file system (EROFS)"
        }
        _ => "failed writing reconstructed Format v3 extent",
    }
}

fn run_v3_worker_inner(
    shared: &V3WorkerShared<'_>,
    mut frontier: Option<(&[V3Extent], &mut FastSha256, &mut usize)>,
    notify_waiters: bool,
) -> Result<(), &'static str> {
    let use_mmap = !shared.dst_ptr.is_null();
    let mut raw_buf: Vec<u8> = if use_mmap {
        Vec::new()
    } else {
        vec![0u8; shared.max_block_raw_size]
    };
    let mut comp_buf: Vec<u8> = Vec::new();
    let mut unfilt_buf: Vec<u8> = Vec::new();
    let mut zstd_ctx: Option<ZstdDecompressContext> = None;

    while !shared.failed.load(Ordering::Acquire) {
        if let Some((orig_extents, hasher, hashed_ext)) = frontier.as_mut() {
            drain_ready_extents(shared, orig_extents, hasher, hashed_ext)?;
        }
        let job_idx = shared.next_job.fetch_add(1, Ordering::Relaxed);
        if job_idx >= shared.jobs.len() {
            break;
        }
        let job = &shared.jobs[job_idx];
        let raw_len = job.meta.raw_size as usize;
        if raw_len == 0 || raw_len > shared.max_block_raw_size {
            return Err("Format v3 block raw size exceeds buffer");
        }
        let src_slice =
            read_compressed_block(shared.src_fd, shared.mapped_slice, &job.meta, &mut comp_buf)?;
        let job_exts = &shared.extents[job.ext_start..job.ext_end];

        if use_mmap {
            let first = &job_exts[0];
            let (first_start, first_len) = extent_byte_range(&first.ext, shared.dst_len)?;
            if first_len != raw_len {
                return Err("Format v3 extent length mismatches block raw size");
            }

            let fused_first = job.meta.codec == V3BlockCodec::None
                && !first.ext.filtered
                && frontier
                    .as_ref()
                    .is_some_and(|(_, _, hashed_ext)| first.seq_idx == **hashed_ext);

            if fused_first {
                // SAFETY: `[first_start, first_start + raw_len)` lies inside `dst_ptr[..dst_len]`,
                // is strictly disjoint from every other extent in `orig_extents`, is owned
                // exclusively by this claimed job, and has not yet published `extent_ready`.
                let first_dst = unsafe {
                    core::slice::from_raw_parts_mut(shared.dst_ptr.add(first_start), raw_len)
                };
                let (_, orig_hasher, _) = frontier.as_mut().expect("fused_first requires frontier");
                copy_and_fuse_none_block(&job.meta, src_slice, first_dst, orig_hasher)?;
            } else {
                // SAFETY: `[first_start, first_start + raw_len)` lies inside `dst_ptr[..dst_len]`,
                // is strictly disjoint from every other extent in `orig_extents`, is owned
                // exclusively by this claimed job, and has not yet published `extent_ready`.
                let first_dst = unsafe {
                    core::slice::from_raw_parts_mut(shared.dst_ptr.add(first_start), raw_len)
                };
                decode_verified_block(
                    &job.meta,
                    src_slice,
                    first_dst,
                    shared.dict_bytes,
                    shared.zstd_max_window,
                    &mut zstd_ctx,
                )?;
            }

            if job_exts.len() > 1 {
                let first_src = if job.meta.codec == V3BlockCodec::None {
                    src_slice
                } else {
                    // SAFETY: `first_dst` mutable borrow above ended and `extent_ready[first.seq_idx]`
                    // is still `false`, so no concurrent reader accesses this disjoint range yet.
                    unsafe { core::slice::from_raw_parts(shared.dst_ptr.add(first_start), raw_len) }
                };
                for other in &job_exts[1..] {
                    let (other_start, other_len) = extent_byte_range(&other.ext, shared.dst_len)?;
                    if other_len != raw_len {
                        return Err("Format v3 extent length mismatches block raw size");
                    }
                    {
                        // SAFETY: `other` owns a strictly disjoint range inside `dst_ptr[..dst_len]`
                        // with `extent_ready[other.seq_idx]` still `false`.
                        let other_dst = unsafe {
                            core::slice::from_raw_parts_mut(
                                shared.dst_ptr.add(other_start),
                                raw_len,
                            )
                        };
                        other_dst.copy_from_slice(first_src);
                        if other.ext.filtered {
                            unfilter_block_slice_in_place(
                                shared.machine,
                                other_dst,
                                other.ext.filter_base_pos,
                            )?;
                        }
                    }
                    shared.extent_ready[other.seq_idx].store(true, Ordering::Release);
                    if notify_waiters {
                        shared.notify_frontier();
                    }
                }
            }
            if first.ext.filtered {
                // SAFETY: `first_src` borrow has ended and `extent_ready[first.seq_idx]` is still
                // `false`, so `[first_start, first_start + raw_len)` remains exclusively writable.
                let first_dst = unsafe {
                    core::slice::from_raw_parts_mut(shared.dst_ptr.add(first_start), raw_len)
                };
                unfilter_block_slice_in_place(
                    shared.machine,
                    first_dst,
                    first.ext.filter_base_pos,
                )?;
            }
            shared.extent_ready[first.seq_idx].store(true, Ordering::Release);
            if fused_first {
                if let Some((_, _, hashed_ext)) = frontier.as_mut() {
                    if first.seq_idx == **hashed_ext {
                        **hashed_ext += 1;
                    }
                }
            }
            if notify_waiters {
                shared.notify_frontier();
            }
        } else {
            decode_verified_block(
                &job.meta,
                src_slice,
                &mut raw_buf[..raw_len],
                shared.dict_bytes,
                shared.zstd_max_window,
                &mut zstd_ctx,
            )?;
            if job_exts.len() == 1 {
                let ext = &job_exts[0].ext;
                if ext.filtered {
                    unfilter_block_slice_in_place(
                        shared.machine,
                        &mut raw_buf[..raw_len],
                        ext.filter_base_pos,
                    )?;
                }
                pwrite_all_fd(shared.target_fd, &raw_buf[..raw_len], ext.variant_offset)
                    .map_err(v3_write_err_msg)?;
            } else {
                for indexed in job_exts {
                    let ext = &indexed.ext;
                    if ext.filtered {
                        if unfilt_buf.len() < raw_len {
                            unfilt_buf.resize(raw_len, 0);
                        }
                        unfilt_buf[..raw_len].copy_from_slice(&raw_buf[..raw_len]);
                        unfilter_block_slice_in_place(
                            shared.machine,
                            &mut unfilt_buf[..raw_len],
                            ext.filter_base_pos,
                        )?;
                        pwrite_all_fd(shared.target_fd, &unfilt_buf[..raw_len], ext.variant_offset)
                            .map_err(v3_write_err_msg)?;
                    } else {
                        pwrite_all_fd(shared.target_fd, &raw_buf[..raw_len], ext.variant_offset)
                            .map_err(v3_write_err_msg)?;
                    }
                }
            }
        }
    }

    Ok(())
}

struct HelperExitGuard<'a> {
    shared: &'a V3WorkerShared<'a>,
}

impl Drop for HelperExitGuard<'_> {
    fn drop(&mut self) {
        self.shared.active_helpers.fetch_sub(1, Ordering::AcqRel);
        self.shared.notify_frontier();
    }
}

extern "C" fn v3_worker_trampoline(arg: *mut libc::c_void) -> *mut libc::c_void {
    // SAFETY: Caller passes a valid pointer to a live `WorkerSlot` joined before leaving scope.
    let slot = unsafe { &*arg.cast::<WorkerSlot>() };
    // SAFETY: `slot.shared` points to immutable `V3WorkerShared` alive until all threads join.
    let shared = unsafe { &*slot.shared };
    let _exit_guard = HelperExitGuard { shared };
    if let Err(msg) = run_v3_worker_inner(shared, None, !shared.dst_ptr.is_null()) {
        shared.failed.store(true, Ordering::Release);
        // SAFETY: Each helper thread owns exclusively its own `WorkerSlot::err` until `pthread_join`.
        unsafe {
            *slot.err.get() = Some(msg);
        }
    }
    ptr::null_mut()
}

fn spawn_pthread_worker(slot: &mut WorkerSlot) -> Option<libc::pthread_t> {
    // SAFETY: `libc::pthread_attr_t` is POD initialized by `libc::pthread_attr_init`.
    let mut attr: libc::pthread_attr_t = unsafe { core::mem::zeroed() };
    // SAFETY: valid uninitialized attribute object.
    if unsafe { libc::pthread_attr_init(&mut attr) } != 0 {
        return None;
    }
    let stack_sz = usize::try_from(V3_WORKER_STACK_BYTES).unwrap_or(512 * 1024);
    // SAFETY: `attr` is initialized and `stack_sz >= PTHREAD_STACK_MIN`.
    let _ = unsafe { libc::pthread_attr_setstacksize(&mut attr, stack_sz) };

    // SAFETY: `libc::pthread_t` is POD overwritten by `libc::pthread_create` on success.
    let mut tid: libc::pthread_t = unsafe { core::mem::zeroed() };
    let slot_ptr: *mut WorkerSlot = slot;
    // SAFETY: `tid`, `attr`, `v3_worker_trampoline`, and `slot` remain valid until `pthread_join`.
    let rc = unsafe {
        libc::pthread_create(
            &mut tid,
            &attr,
            v3_worker_trampoline,
            slot_ptr.cast::<libc::c_void>(),
        )
    };
    // SAFETY: destroy attribute object immediately after `pthread_create`.
    let _ = unsafe { libc::pthread_attr_destroy(&mut attr) };
    if rc == 0 {
        Some(tid)
    } else {
        None
    }
}

pub fn extract_v3_variant_to_fd(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    index: &V3ValidatedIndex<'_>,
    dict_bytes: Option<&[u8]>,
    plan: &V3ExtractionPlan,
    target_fd: libc::c_int,
) -> Result<(), &'static str> {
    extract_v3_variant_to_fd_with_mmap(src_fd, mapped, index, dict_bytes, plan, target_fd, true)
}

pub fn extract_v3_variant_to_fd_with_mmap(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    index: &V3ValidatedIndex<'_>,
    dict_bytes: Option<&[u8]>,
    plan: &V3ExtractionPlan,
    target_fd: libc::c_int,
    allow_mmap_dst: bool,
) -> Result<(), &'static str> {
    extract_v3_variant_to_fd_with_spawner(
        src_fd,
        mapped,
        index,
        dict_bytes,
        plan,
        target_fd,
        allow_mmap_dst,
        spawn_pthread_worker,
    )
}

pub fn extract_v3_variant_to_fd_with_mapped_dst(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    index: &V3ValidatedIndex<'_>,
    dict_bytes: Option<&[u8]>,
    plan: &V3ExtractionPlan,
    target_fd: libc::c_int,
    dst_map: Option<MappedWritableFile>,
) -> Result<(), &'static str> {
    extract_v3_variant_to_fd_with_mapped_dst_and_spawner(
        src_fd,
        mapped,
        index,
        dict_bytes,
        plan,
        target_fd,
        dst_map,
        spawn_pthread_worker,
    )
}

#[allow(clippy::too_many_arguments)]
fn extract_v3_variant_to_fd_with_spawner<F>(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    index: &V3ValidatedIndex<'_>,
    dict_bytes: Option<&[u8]>,
    plan: &V3ExtractionPlan,
    target_fd: libc::c_int,
    allow_mmap_dst: bool,
    spawner: F,
) -> Result<(), &'static str>
where
    F: FnMut(&mut WorkerSlot) -> Option<libc::pthread_t>,
{
    let dst_map = if allow_mmap_dst {
        MappedWritableFile::try_map_fd(target_fd, index.selected.uncompressed_size)
            .filter(|m| m.len() as u64 == index.selected.uncompressed_size)
    } else {
        None
    };
    extract_v3_variant_to_fd_with_mapped_dst_and_spawner(
        src_fd, mapped, index, dict_bytes, plan, target_fd, dst_map, spawner,
    )
}

#[allow(clippy::too_many_arguments)]
fn extract_v3_variant_to_fd_with_mapped_dst_and_spawner<F>(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    index: &V3ValidatedIndex<'_>,
    dict_bytes: Option<&[u8]>,
    plan: &V3ExtractionPlan,
    target_fd: libc::c_int,
    mut dst_map: Option<MappedWritableFile>,
    mut spawner: F,
) -> Result<(), &'static str>
where
    F: FnMut(&mut WorkerSlot) -> Option<libc::pthread_t>,
{
    let schedule = build_v3_block_jobs(index)?;
    let V3BlockSchedule {
        jobs,
        grouped_extents,
        orig_extents,
    } = schedule;

    let use_mmap = dst_map.is_some();
    let extent_ready = if use_mmap {
        let mut flags = Vec::with_capacity(orig_extents.len());
        flags.resize_with(orig_extents.len(), || AtomicBool::new(false));
        flags
    } else {
        Vec::new()
    };

    let mut orig_hasher = FastSha256::new();
    let mut hashed_ext = 0usize;

    let (main_res, slot_err) = {
        let (dst_ptr, dst_len) = match dst_map.as_mut() {
            Some(m) => (m.as_mut_ptr(), m.len()),
            None => (ptr::null_mut(), 0),
        };
        let shared = V3WorkerShared {
            src_fd,
            mapped_slice: mapped.map(MappedFile::as_slice),
            dict_bytes,
            zstd_max_window: plan.zstd_max_window,
            max_block_raw_size: plan.max_block_raw_size,
            machine: index.header.machine,
            target_fd,
            dst_ptr,
            dst_len,
            extent_ready: &extent_ready,
            jobs: &jobs,
            extents: &grouped_extents,
            next_job: AtomicUsize::new(0),
            failed: AtomicBool::new(false),
            frontier_notify: AtomicU32::new(0),
            frontier_waiting: AtomicBool::new(false),
            active_helpers: AtomicUsize::new(0),
        };

        let helper_count = cmp::min(plan.workers, jobs.len()).saturating_sub(1);
        let mut slots: Vec<WorkerSlot> = Vec::with_capacity(helper_count);
        let mut threads: Vec<libc::pthread_t> = Vec::with_capacity(helper_count);
        // SAFETY: Erasing lifetime cleanly while every spawned thread is unconditionally joined
        // before `shared` drops at the end of this inner scope.
        let shared_erased: *const V3WorkerShared<'static> =
            ptr::from_ref(&shared).cast::<V3WorkerShared<'static>>();

        for _ in 0..helper_count {
            slots.push(WorkerSlot {
                shared: shared_erased,
                err: UnsafeCell::new(None),
            });
        }
        for slot in &mut slots {
            shared.active_helpers.fetch_add(1, Ordering::Release);
            let Some(tid) = spawner(slot) else {
                shared.active_helpers.fetch_sub(1, Ordering::AcqRel);
                break;
            };
            threads.push(tid);
        }

        let main_res = if use_mmap && !threads.is_empty() {
            run_v3_frontier_hasher(&shared, &orig_extents, &mut orig_hasher, &mut hashed_ext)
        } else {
            let frontier = if use_mmap {
                Some((orig_extents.as_slice(), &mut orig_hasher, &mut hashed_ext))
            } else {
                None
            };
            run_v3_worker_inner(&shared, frontier, false)
        };
        if main_res.is_err() {
            shared.failed.store(true, Ordering::Release);
        }

        for tid in threads {
            // SAFETY: every `tid` came from a successful `pthread_create` above and is joined once.
            unsafe {
                let _ = libc::pthread_join(tid, ptr::null_mut());
            }
        }

        let mut first_slot_err = None;
        for slot in &slots {
            // SAFETY: all helper threads have joined above; exclusive access to `slot.err`.
            if let Some(worker_err) = unsafe { *slot.err.get() } {
                first_slot_err = Some(worker_err);
                break;
            }
        }
        (main_res, first_slot_err)
    };

    main_res?;
    if let Some(worker_err) = slot_err {
        return Err(worker_err);
    }

    let actual_sha = if let Some(map) = dst_map.take() {
        if hashed_ext < orig_extents.len() {
            for ready in &extent_ready[hashed_ext..] {
                if !ready.load(Ordering::Acquire) {
                    return Err("reconstructed Format v3 payload incomplete");
                }
            }
            let slice = map.as_slice();
            let (tail_start, _) = extent_byte_range(&orig_extents[hashed_ext], slice.len())?;
            orig_hasher.update(&slice[tail_start..]);
        }
        // CRITICAL: unmap writable `MAP_SHARED` view BEFORE caller applies `F_SEAL_WRITE` (`LAW-VERUS-05`).
        drop(map);
        orig_hasher.finalize()
    } else {
        hash_fd_stream(target_fd, index.selected.uncompressed_size)?
    };
    if actual_sha != index.selected.orig_sha256 {
        return Err("decompressed payload SHA-256 checksum mismatch");
    }
    Ok(())
}

/// Computes and verifies the canonical `fs-verity` SHA-256 Merkle root digest over
/// `[0, expected_size)` of an open readable descriptor (`mmap` fast path with `pread` fallback).
pub fn verify_fd_fsverity(
    fd: libc::c_int,
    expected_size: u64,
    expected_verity: &[u8; 32],
) -> Result<(), &'static str> {
    let actual = if let Some(st) = crate::io::fstat_fd(fd) {
        #[allow(clippy::unnecessary_cast)]
        if (st.st_mode & libc::S_IFMT) == libc::S_IFREG {
            let actual_sz = u64::try_from(st.st_size).map_err(|_| "cached entry truncated")?;
            if actual_sz < expected_size {
                return Err("cached entry truncated");
            }
            if actual_sz > expected_size {
                return Err("cached entry exceeds expected size");
            }
            if let Some(m) = MappedFile::try_map_fd(fd, expected_size) {
                let digest = crate::fsverity::compute_fsverity_sha256(m.as_slice());
                if digest != *expected_verity {
                    return Err("reconstructed Format v3 payload fs-verity digest mismatch");
                }
                return Ok(());
            }
        }
        stream_fd_fsverity(fd, expected_size)?
    } else {
        stream_fd_fsverity(fd, expected_size)?
    };
    if actual != *expected_verity {
        return Err("reconstructed Format v3 payload fs-verity digest mismatch");
    }
    Ok(())
}

fn stream_fd_fsverity(fd: libc::c_int, expected_size: u64) -> Result<[u8; 32], &'static str> {
    let mut hasher = FsVerityHasher::new();
    let mut buf = vec![0u8; V3_L1_COPY_CHUNK_SIZE];
    let mut total = 0u64;
    while total < expected_size {
        let take = cmp::min(buf.len() as u64, expected_size - total) as usize;
        let n = crate::io::pread_up_to(fd, &mut buf[..take], total)
            .map_err(|_| "read error hashing fs-verity descriptor")?;
        if n == 0 {
            return Err("cached entry truncated");
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    let mut extra = [0u8; 1];
    if crate::io::pread_up_to(fd, &mut extra, expected_size)
        .map_err(|_| "read error hashing fs-verity descriptor")?
        > 0
    {
        return Err("cached entry exceeds expected size");
    }
    Ok(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::{bytes_to_cstr, open_nul_readonly, OwnedFd};
    use crate::memfd::{create_sealable_memfd, seal_verified_memfd};
    use crate::telemetry::monotonic_ns;
    use microfat_stub_core::elffilter::{transform_arm64, transform_x86_64};
    use microfat_stub_core::format_v3::{
        verify_and_select_v3, V3_EXTENT_FLAG_FILTERED, V3_FLAG_HAS_DICT, V3_MACHINE_X86_64,
        V3_VARIANT_FLAG_FILTERED,
    };
    use microfat_stub_core::microarch::{HostCaps, SelectionPolicy};
    use std::fs::{self, OpenOptions};
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process;

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "microfat-v3ext-{label}-{}-{}",
            process::id(),
            monotonic_ns()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn build_lz4_uncompressed_frame(raw: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x184D_2204u32.to_le_bytes());
        out.push(0b0110_0000);
        out.push(0x40);
        let ck = ((twox_hash::XxHash32::oneshot(0, &out[4..6]) >> 8) & 0xff) as u8;
        out.push(ck);
        let blk_hdr = (raw.len() as u32) | 0x8000_0000;
        out.extend_from_slice(&blk_hdr.to_le_bytes());
        out.extend_from_slice(raw);
        out.extend_from_slice(&0u32.to_le_bytes());
        out
    }

    struct V3ArchiveBuild {
        bytes: Vec<u8>,
        orig: Vec<u8>,
        index_offset: u64,
        index_len: usize,
        index_sha: [u8; 32],
    }

    struct V3TestPoolEntry {
        offset: u64,
        compressed_size: usize,
        raw_size: usize,
        codec: u8,
        sha256: [u8; 32],
    }

    struct V3TestExtent {
        block_idx: u32,
        variant_offset: u64,
        len: usize,
        filter_base_pos: Option<u32>,
    }

    struct V3TestArchiveSpec<'a> {
        machine: u16,
        dict: Option<(u64, usize, u32, [u8; 32])>,
        pool: &'a [V3TestPoolEntry],
        variant_flags: u8,
        extents: &'a [V3TestExtent],
    }

    fn build_v3_archive_with_index(
        mut container: Vec<u8>,
        orig: Vec<u8>,
        spec: &V3TestArchiveSpec<'_>,
    ) -> V3ArchiveBuild {
        let orig_sha = FastSha256::digest(&orig);
        let index_off = container.len() as u64;

        let mut idx = Vec::new();
        idx.extend_from_slice(b"\x00\xFAM3");
        idx.extend_from_slice(&3u16.to_le_bytes());
        idx.extend_from_slice(&3u16.to_le_bytes());
        idx.extend_from_slice(b"app");
        idx.push(5);
        idx.extend_from_slice(b"linux");
        let (arch, lvl) = if spec.machine == V3_MACHINE_X86_64 {
            (b"amd64".as_slice(), b"v1".as_slice())
        } else {
            (b"arm64".as_slice(), b"v8.0".as_slice())
        };
        idx.push(arch.len() as u8);
        idx.extend_from_slice(arch);
        idx.extend_from_slice(&1_700_000_000i64.to_le_bytes());
        idx.extend_from_slice(&spec.machine.to_le_bytes());
        if let Some((dict_off, dict_len, dict_id, dict_sha)) = spec.dict {
            idx.push(V3_FLAG_HAS_DICT);
            idx.extend_from_slice(&dict_off.to_le_bytes());
            idx.extend_from_slice(&(dict_len as u32).to_le_bytes());
            idx.extend_from_slice(&dict_id.to_le_bytes());
            idx.extend_from_slice(&dict_sha);
        } else {
            idx.push(0);
        }

        idx.extend_from_slice(&(spec.pool.len() as u32).to_le_bytes());
        for entry in spec.pool {
            idx.extend_from_slice(&entry.offset.to_le_bytes());
            idx.extend_from_slice(&(entry.compressed_size as u32).to_le_bytes());
            idx.extend_from_slice(&(entry.raw_size as u32).to_le_bytes());
            idx.push(entry.codec);
            idx.extend_from_slice(&entry.sha256);
        }

        idx.extend_from_slice(&1u32.to_le_bytes());
        idx.push(lvl.len() as u8);
        idx.extend_from_slice(lvl);
        idx.push(spec.variant_flags);
        idx.extend_from_slice(&(orig.len() as u64).to_le_bytes());
        idx.extend_from_slice(&orig_sha);
        idx.extend_from_slice(&0u32.to_le_bytes());

        idx.extend_from_slice(&(spec.extents.len() as u32).to_le_bytes());
        for ext in spec.extents {
            idx.extend_from_slice(&ext.block_idx.to_le_bytes());
            idx.extend_from_slice(&ext.variant_offset.to_le_bytes());
            idx.extend_from_slice(&(ext.len as u32).to_le_bytes());
            if let Some(base_pos) = ext.filter_base_pos {
                idx.push(V3_EXTENT_FLAG_FILTERED);
                idx.extend_from_slice(&base_pos.to_le_bytes());
            } else {
                idx.push(0);
            }
        }

        let idx_len = idx.len();
        let idx_sha = FastSha256::digest(&idx);
        container.extend_from_slice(&idx);
        V3ArchiveBuild {
            bytes: container,
            orig,
            index_offset: index_off,
            index_len: idx_len,
            index_sha: idx_sha,
        }
    }

    fn select_v3_test_index<'a>(built: &'a V3ArchiveBuild, machine: u16) -> V3ValidatedIndex<'a> {
        let host = if machine == V3_MACHINE_X86_64 {
            HostCaps::Amd64(1)
        } else {
            HostCaps::Arm64(1)
        };
        let tr = microfat_stub_core::format::TrailerInfo {
            index_offset: built.index_offset,
            index_size: built.index_len,
            expected_index_sha256: built.index_sha,
        };
        let idx_start = built.index_offset as usize;
        verify_and_select_v3(
            &tr,
            &built.bytes[idx_start..idx_start + built.index_len],
            host,
            &SelectionPolicy::default_none(),
        )
        .unwrap()
    }

    fn open_v3_test_archive<'a>(
        dir: &Path,
        filename: &str,
        built: &'a V3ArchiveBuild,
        machine: u16,
        mmap_src: bool,
    ) -> (OwnedFd, Option<MappedFile>, V3ValidatedIndex<'a>) {
        let src_path = dir.join(filename);
        fs::write(&src_path, &built.bytes).unwrap();
        let src_c = bytes_to_cstr(src_path.as_os_str().as_bytes()).unwrap();
        let src_fd = open_nul_readonly(&src_c).unwrap();
        let mapped = if mmap_src {
            MappedFile::try_map_fd(src_fd.as_raw_fd(), built.bytes.len() as u64)
        } else {
            None
        };
        let validated = select_v3_test_index(built, machine);
        (src_fd, mapped, validated)
    }

    fn create_v3_output_file(path: &Path, len: u64) -> fs::File {
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        file.set_len(len).unwrap();
        file
    }

    fn build_synthetic_v3_container(machine: u16, shared_filtered_block: bool) -> V3ArchiveBuild {
        let b0_orig: Vec<u8> = if machine == V3_MACHINE_X86_64 {
            vec![0x55, 0xE8, 0x10, 0x00, 0x00, 0x00, 0x90, 0x90]
        } else {
            vec![0x01, 0x00, 0x00, 0x94, 0x1F, 0x20, 0x03, 0xD5]
        };
        let b1_orig: Vec<u8> = b"lz4-segment-payload-0123456789abcdef".to_vec();
        let b2_orig: Vec<u8> = b"uncompressed-tail-block".to_vec();

        let base_pos = if machine == V3_MACHINE_X86_64 {
            0x100u32
        } else {
            0x1000u32
        };
        let mut b0_filtered_0 = b0_orig.clone();
        if machine == V3_MACHINE_X86_64 {
            transform_x86_64(&mut b0_filtered_0, base_pos, true);
        } else {
            transform_arm64(&mut b0_filtered_0, base_pos, true);
        }

        let b1_lz4 = build_lz4_uncompressed_frame(&b1_orig);
        let b0_sha = FastSha256::digest(&b0_filtered_0);
        let b1_sha = FastSha256::digest(&b1_orig);
        let b2_sha = FastSha256::digest(&b2_orig);

        let mut orig = Vec::new();
        orig.extend_from_slice(&b0_orig);
        orig.extend_from_slice(&b1_orig);
        if shared_filtered_block {
            // Re-use identical post-filter block b0_filtered_0 at filter_base_pos = 0x100!
            orig.extend_from_slice(&b0_orig);
        } else {
            orig.extend_from_slice(&b2_orig);
        }

        let dict_payload = b"mock-dict-ignored-for-none-blocks";
        let dict_sha = FastSha256::digest(dict_payload);

        let mut container = b"STUBHDR!".to_vec();
        let dict_off = container.len() as u64;
        container.extend_from_slice(dict_payload);
        let b0_off = container.len() as u64;
        container.extend_from_slice(&b0_filtered_0);
        let b1_off = container.len() as u64;
        container.extend_from_slice(&b1_lz4);
        let b2_off = container.len() as u64;
        container.extend_from_slice(&b2_orig);

        let pool = [
            V3TestPoolEntry {
                offset: b0_off,
                compressed_size: b0_filtered_0.len(),
                raw_size: b0_filtered_0.len(),
                codec: 0,
                sha256: b0_sha,
            },
            V3TestPoolEntry {
                offset: b1_off,
                compressed_size: b1_lz4.len(),
                raw_size: b1_orig.len(),
                codec: 2,
                sha256: b1_sha,
            },
            V3TestPoolEntry {
                offset: b2_off,
                compressed_size: b2_orig.len(),
                raw_size: b2_orig.len(),
                codec: 0,
                sha256: b2_sha,
            },
        ];
        let off1 = b0_orig.len() as u64;
        let off2 = off1 + b1_orig.len() as u64;
        let ext2 = if shared_filtered_block {
            V3TestExtent {
                block_idx: 0,
                variant_offset: off2,
                len: b0_orig.len(),
                filter_base_pos: Some(base_pos),
            }
        } else {
            V3TestExtent {
                block_idx: 2,
                variant_offset: off2,
                len: b2_orig.len(),
                filter_base_pos: None,
            }
        };
        let extents = [
            V3TestExtent {
                block_idx: 0,
                variant_offset: 0,
                len: b0_orig.len(),
                filter_base_pos: Some(base_pos),
            },
            V3TestExtent {
                block_idx: 1,
                variant_offset: off1,
                len: b1_orig.len(),
                filter_base_pos: None,
            },
            ext2,
        ];
        build_v3_archive_with_index(
            container,
            orig,
            &V3TestArchiveSpec {
                machine,
                dict: Some((dict_off, dict_payload.len(), 7, dict_sha)),
                pool: &pool,
                variant_flags: V3_VARIANT_FLAG_FILTERED,
                extents: &extents,
            },
        )
    }

    #[test]
    fn parallel_and_seccomp_fallback_v3_extraction() {
        let dir = make_temp_dir("ok");
        for (label, machine, shared, mmap_src, force_eperm) in [
            ("x86-parallel-mmap", V3_MACHINE_X86_64, false, true, false),
            (
                "arm64-shared-pread-eperm",
                V3_MACHINE_AARCH64,
                true,
                false,
                true,
            ),
        ] {
            let built = build_synthetic_v3_container(machine, shared);
            let (src_fd, mapped, validated) =
                open_v3_test_archive(&dir, &format!("{label}.fat"), &built, machine, mmap_src);

            let base_limits = CgroupLimits {
                version: 2,
                memory_limit: Some(256 * 1024 * 1024),
                memory_high: None,
                effective_memory_limit: Some(256 * 1024 * 1024),
                live_memfd_ceiling: Some(256 * 1024 * 1024),
                quota_us: 400_000,
                period_us: 100_000,
            };
            let plan = plan_v3_extraction(
                Some(base_limits),
                src_fd.as_raw_fd(),
                mapped.as_ref(),
                &validated,
                true,
            )
            .unwrap();
            assert!(plan.workers >= 2);

            let tight_limits = Some(CgroupLimits {
                live_memfd_ceiling: Some(32 * 1024 * 1024),
                ..base_limits
            });
            assert_eq!(
                plan_v3_extraction(
                    tight_limits,
                    src_fd.as_raw_fd(),
                    mapped.as_ref(),
                    &validated,
                    true,
                )
                .unwrap_err(),
                "estimated extraction memory exceeds live cgroup headroom"
            );
            assert!(plan_v3_extraction(
                tight_limits,
                src_fd.as_raw_fd(),
                mapped.as_ref(),
                &validated,
                false,
            )
            .is_ok());
            let dict = load_verified_v3_dict(src_fd.as_raw_fd(), mapped.as_ref(), validated.dict);
            assert!(dict.is_some());

            let out_path = dir.join(format!("{label}.out"));
            for allow_mmap_dst in [true, false] {
                let out_file = create_v3_output_file(&out_path, built.orig.len() as u64);
                let target_raw = out_file.as_raw_fd();

                if force_eperm {
                    extract_v3_variant_to_fd_with_spawner(
                        src_fd.as_raw_fd(),
                        mapped.as_ref(),
                        &validated,
                        dict.as_ref().map(ByteCow::as_slice),
                        &plan,
                        target_raw,
                        allow_mmap_dst,
                        |_| None,
                    )
                    .unwrap();
                } else {
                    extract_v3_variant_to_fd_with_mmap(
                        src_fd.as_raw_fd(),
                        mapped.as_ref(),
                        &validated,
                        dict.as_ref().map(ByteCow::as_slice),
                        &plan,
                        target_raw,
                        allow_mmap_dst,
                    )
                    .unwrap();
                }
                let got = fs::read(&out_path).unwrap();
                assert_eq!(
                    got, built.orig,
                    "reconstructed bytes differ for {label} (allow_mmap_dst={allow_mmap_dst})"
                );

                // Corrupt orig_sha256 (with intact per-block SHA-256s) -> full-payload check fails closed.
                let mut tampered = validated;
                tampered.selected.orig_sha256[0] ^= 0xFF;
                let err_orig = extract_v3_variant_to_fd_with_mmap(
                    src_fd.as_raw_fd(),
                    mapped.as_ref(),
                    &tampered,
                    dict.as_ref().map(ByteCow::as_slice),
                    &plan,
                    target_raw,
                    allow_mmap_dst,
                )
                .unwrap_err();
                assert!(
                    err_orig.contains("SHA-256"),
                    "expected orig_sha256 error for allow_mmap_dst={allow_mmap_dst}, got: {err_orig}"
                );
                let _ = MappedWritableFile::try_map_fd(target_raw, 0).map(|m| m.is_empty());

                // Corrupt first block byte -> worker must fail closed on block SHA-256 mismatch.
                let bad_path = dir.join(format!("{label}-bad.fat"));
                let mut bad_bytes = built.bytes.clone();
                bad_bytes[9 + dict.as_ref().unwrap().as_slice().len()] ^= 0x5A;
                fs::write(&bad_path, &bad_bytes).unwrap();
                let bad_c = bytes_to_cstr(bad_path.as_os_str().as_bytes()).unwrap();
                let bad_fd = open_nul_readonly(&bad_c).unwrap();
                let err = extract_v3_variant_to_fd_with_mmap(
                    bad_fd.as_raw_fd(),
                    None,
                    &validated,
                    dict.as_ref().map(ByteCow::as_slice),
                    &plan,
                    target_raw,
                    allow_mmap_dst,
                )
                .unwrap_err();
                assert!(err.contains("SHA-256"));
            }

            // Sealed memfd end-to-end invariant (`LAW-VERUS-05`): MappedWritableFile must be unmapped
            // strictly before `F_SEAL_WRITE` is applied.
            let (memfd, allow_mmap_memfd) =
                create_sealable_memfd(validated.selected.uncompressed_size)
                    .expect("create_sealable_memfd");
            extract_source_to_fd_with_mmap(
                src_fd.as_raw_fd(),
                mapped.as_ref(),
                ExtractionSource::V3 {
                    index: &validated,
                    dict_bytes: dict.as_ref().map(ByteCow::as_slice),
                    plan: &plan,
                },
                memfd.as_raw_fd(),
                allow_mmap_memfd,
            )
            .expect("v3 extraction into memfd");
            seal_verified_memfd(&memfd, true, true)
                .expect("F_SEAL_WRITE must succeed after dropping MappedWritableFile");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    fn build_synthetic_v3_zstd_block_container(
        block_bytes: &[u8],
        raw_len: usize,
    ) -> V3ArchiveBuild {
        let orig = vec![0x42u8; raw_len];
        let orig_sha = FastSha256::digest(&orig);
        let mut container = b"STUBHDR!".to_vec();
        let blk_off = container.len() as u64;
        container.extend_from_slice(block_bytes);
        let pool = [V3TestPoolEntry {
            offset: blk_off,
            compressed_size: block_bytes.len(),
            raw_size: raw_len,
            codec: 1,
            sha256: orig_sha,
        }];
        let extents = [V3TestExtent {
            block_idx: 0,
            variant_offset: 0,
            len: raw_len,
            filter_base_pos: None,
        }];
        build_v3_archive_with_index(
            container,
            orig,
            &V3TestArchiveSpec {
                machine: V3_MACHINE_X86_64,
                dict: None,
                pool: &pool,
                variant_flags: 0,
                extents: &extents,
            },
        )
    }

    #[test]
    fn plan_v3_extraction_rejects_excessive_zstd_skippable_frames_and_clamps_fallback() {
        let dir = make_temp_dir("v3-zstd-skip");
        let mut valid_frame = vec![0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x10];
        let blk = [0x42u8; 16];
        let hdr: u32 = 1 | ((blk.len() as u32) << 3);
        valid_frame.extend_from_slice(&hdr.to_le_bytes()[..3]);
        valid_frame.extend_from_slice(&blk);

        // 9 leading skippable frames (> ZSTD_MAX_SKIPPABLE_FRAMES) must fail closed in plan_v3_extraction.
        let mut skip9 = Vec::new();
        for _ in 0..=microfat_stub_core::codec_bounds::ZSTD_MAX_SKIPPABLE_FRAMES {
            skip9.extend_from_slice(
                &microfat_stub_core::codec_bounds::ZSTD_SKIPPABLE_BASE.to_le_bytes(),
            );
            skip9.extend_from_slice(&0u32.to_le_bytes());
        }
        skip9.extend_from_slice(&valid_frame);
        let built_bad = build_synthetic_v3_zstd_block_container(&skip9, 16);
        let (bad_fd, _, validated_bad) =
            open_v3_test_archive(&dir, "skip9.fat", &built_bad, V3_MACHINE_X86_64, false);
        assert!(
            plan_v3_extraction(None, bad_fd.as_raw_fd(), None, &validated_bad, true).is_err(),
            "Format v3 plan must reject >8 skippable frames before worker admission"
        );

        // Corrupt non-zstd block magic (returns Ok(None)) must clamp zstd_max_window below MAX_ZSTD_WINDOW.
        let built_junk = build_synthetic_v3_zstd_block_container(b"not-zstd-block!!", 16);
        let (junk_fd, _, validated_junk) =
            open_v3_test_archive(&dir, "junk.fat", &built_junk, V3_MACHINE_X86_64, false);
        let plan = plan_v3_extraction(None, junk_fd.as_raw_fd(), None, &validated_junk, true)
            .expect("clamped fallback plan should succeed without cgroup limits");
        assert!(
            plan.zstd_max_window < MAX_ZSTD_WINDOW,
            "v3 fallback plan must not grant MAX_ZSTD_WINDOW on None, got {}",
            plan.zstd_max_window
        );

        // Live-memfd tightening on uninspected Format v3 Zstd block fails closed with live headroom error.
        let v3_live_tight = CgroupLimits {
            version: 2,
            memory_limit: Some(128 * 1024 * 1024),
            memory_high: None,
            effective_memory_limit: Some(128 * 1024 * 1024),
            live_memfd_ceiling: Some(64 * 1024 * 1024),
            quota_us: 200_000,
            period_us: 100_000,
        };
        assert_eq!(
            plan_v3_extraction(
                Some(v3_live_tight),
                junk_fd.as_raw_fd(),
                None,
                &validated_junk,
                true,
            )
            .unwrap_err(),
            "estimated extraction memory exceeds live cgroup headroom"
        );

        // Borderline static ceiling (68 MiB + 16 KiB) admits compute_extraction_zstd_max_window
        // alone, yet fails full Format v3 worker admission (64 MiB headroom + 4 MiB + 2 KiB zstd +
        // 32 KiB copy allowance > 68 MiB + 16 KiB), so it must report the static cgroup ceiling error.
        let v3_static_borderline = CgroupLimits {
            memory_limit: Some(68 * 1024 * 1024 + 16 * 1024),
            effective_memory_limit: Some(68 * 1024 * 1024 + 16 * 1024),
            live_memfd_ceiling: Some(64 * 1024 * 1024),
            ..v3_live_tight
        };
        assert_eq!(
            plan_v3_extraction(
                Some(v3_static_borderline),
                junk_fd.as_raw_fd(),
                None,
                &validated_junk,
                true,
            )
            .unwrap_err(),
            "estimated extraction memory exceeds cgroup ceiling"
        );

        // Positive control: 8 leading skippable frames + valid Zstd frame succeeds cleanly.
        let mut skip8 = Vec::new();
        for _ in 0..microfat_stub_core::codec_bounds::ZSTD_MAX_SKIPPABLE_FRAMES {
            skip8.extend_from_slice(
                &microfat_stub_core::codec_bounds::ZSTD_SKIPPABLE_BASE.to_le_bytes(),
            );
            skip8.extend_from_slice(&0u32.to_le_bytes());
        }
        skip8.extend_from_slice(&valid_frame);
        let built_ok = build_synthetic_v3_zstd_block_container(&skip8, 16);
        let (ok_fd, _, validated_ok) =
            open_v3_test_archive(&dir, "skip8.fat", &built_ok, V3_MACHINE_X86_64, false);
        let ok_plan =
            plan_v3_extraction(None, ok_fd.as_raw_fd(), None, &validated_ok, true).unwrap();
        assert_eq!(ok_plan.zstd_max_window, MIN_ZSTD_WINDOW);

        // Tight V3 ceiling with a 64 KiB raw block (> MIN_ZSTD_WINDOW) and 16 B unmapped comp buffer:
        // 64 MiB headroom + 64 KiB payload + (32 KiB copy + 64 KiB raw + 16 B comp) fixed overhead
        // + 4 MiB zstd overhead + 4 KiB (2 * 2 KiB window) = 68 MiB + 164 KiB + 16 B.
        // Without subtracting fixed worker overhead before fallback window sizing, usable would be
        // 50 KiB and worker admission would fail; with the fix, usable = 2 KiB and 1 worker is admitted.
        let built_large_junk =
            build_synthetic_v3_zstd_block_container(b"not-a-valid-zstd", 64 * 1024);
        let (large_junk_fd, _, validated_large_junk) = open_v3_test_archive(
            &dir,
            "large_junk.fat",
            &built_large_junk,
            V3_MACHINE_X86_64,
            false,
        );
        let v3_tight_fit = CgroupLimits {
            memory_limit: Some(68 * 1024 * 1024 + 164 * 1024 + 16),
            effective_memory_limit: Some(68 * 1024 * 1024 + 164 * 1024 + 16),
            live_memfd_ceiling: Some(68 * 1024 * 1024 + 164 * 1024 + 16),
            ..v3_live_tight
        };
        let tight_plan = plan_v3_extraction(
            Some(v3_tight_fit),
            large_junk_fd.as_raw_fd(),
            None,
            &validated_large_junk,
            true,
        )
        .expect("tight V3 budget after fixed worker overhead should admit 1 worker");
        assert_eq!(tight_plan.workers, 1);
        assert_eq!(tight_plan.zstd_max_window, 2048);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn plan_v3_extraction_uses_ceil_quota_and_memory_bounded_workers_override() {
        let dir = make_temp_dir("v3-ceil-workers");
        let built = build_synthetic_v3_container(V3_MACHINE_X86_64, false);
        let (src_fd, _, validated) =
            open_v3_test_archive(&dir, "ceil.fat", &built, V3_MACHINE_X86_64, false);

        let raw_fd = src_fd.as_raw_fd();
        let mk_limits = |quota_us: i64, mem: i64| CgroupLimits {
            version: 2,
            memory_limit: Some(mem),
            memory_high: None,
            effective_memory_limit: Some(mem),
            live_memfd_ceiling: Some(mem),
            quota_us,
            period_us: 100_000,
        };

        // Fractional quota 1.5 cores -> ceil gives 2 workers on a 4-CPU host.
        let p_150 = plan_v3_extraction_with_options(
            Some(mk_limits(150_000, 256 * 1024 * 1024)),
            raw_fd,
            None,
            &validated,
            true,
            4,
            None,
        )
        .unwrap();
        assert_eq!(p_150.workers, 2);

        // <= 1.0 core -> strictly 1 worker.
        for quota in [50_000, 100_000] {
            let p_one = plan_v3_extraction_with_options(
                Some(mk_limits(quota, 256 * 1024 * 1024)),
                raw_fd,
                None,
                &validated,
                true,
                4,
                None,
            )
            .unwrap();
            assert_eq!(p_one.workers, 1);
        }

        // Quota higher than host vCPUs -> clamped by online_cpu_count.
        let p_clamped = plan_v3_extraction_with_options(
            Some(mk_limits(800_000, 256 * 1024 * 1024)),
            raw_fd,
            None,
            &validated,
            true,
            2,
            None,
        )
        .unwrap();
        assert_eq!(p_clamped.workers, 2);

        // Explicit MICROFAT_V3_WORKERS=1 pins single worker on 4-core quota.
        let p_pin_1 = plan_v3_extraction_with_options(
            Some(mk_limits(400_000, 256 * 1024 * 1024)),
            raw_fd,
            None,
            &validated,
            true,
            4,
            Some(b"1"),
        )
        .unwrap();
        assert_eq!(p_pin_1.workers, 1);

        // Explicit MICROFAT_V3_WORKERS=3 allowed under 1.0-core quota when memory permits.
        let p_pin_3 = plan_v3_extraction_with_options(
            Some(mk_limits(100_000, 256 * 1024 * 1024)),
            raw_fd,
            None,
            &validated,
            true,
            4,
            Some(b"3"),
        )
        .unwrap();
        assert_eq!(p_pin_3.workers, 3);

        // Invalid or zero MICROFAT_V3_WORKERS falls back to ceil(quota/period).
        for bad in [b"".as_slice(), b"0", b"abc", b"-2"] {
            let p_fallback = plan_v3_extraction_with_options(
                Some(mk_limits(150_000, 256 * 1024 * 1024)),
                raw_fd,
                None,
                &validated,
                true,
                4,
                Some(bad),
            )
            .unwrap();
            assert_eq!(p_fallback.workers, 2);
        }

        // Tight memory ceiling permitting only 1 worker (~76 MiB base overhead for Lz4 + 64 MiB
        // headroom <= 80 MiB < ~88.6 MiB required for 2 workers):
        // MICROFAT_V3_WORKERS=99 must stay bounded to 1 worker without bypassing memory admission.
        let tight_mem = 80 * 1024 * 1024;
        let p_mem_bound = plan_v3_extraction_with_options(
            Some(mk_limits(400_000, tight_mem)),
            raw_fd,
            None,
            &validated,
            true,
            4,
            Some(b"99"),
        )
        .unwrap();
        assert_eq!(p_mem_bound.workers, 1);

        // Budget below 1-worker requirement still fails closed even with MICROFAT_V3_WORKERS.
        assert_eq!(
            plan_v3_extraction_with_options(
                Some(mk_limits(400_000, 32 * 1024 * 1024)),
                raw_fd,
                None,
                &validated,
                true,
                4,
                Some(b"4"),
            )
            .unwrap_err(),
            "estimated extraction memory exceeds cgroup ceiling"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reversed_block_order_parallel_v3_mmap_and_pwrite_extraction() {
        const BLOCK_COUNT: usize = 8;
        let dir = make_temp_dir("v3-rev8");

        let mut ext_orig_blocks = Vec::with_capacity(BLOCK_COUNT);
        let mut base_positions = Vec::with_capacity(BLOCK_COUNT);
        let mut orig = Vec::new();
        for i in 0..BLOCK_COUNT {
            let mut raw = vec![0x90u8; 64];
            raw[0] = 0xE8;
            raw[1..5].copy_from_slice(&((i as u32) * 0x11 + 0x10).to_le_bytes());
            raw[8] = b'A' + (i as u8);
            raw[63] = b'0' + (i as u8);
            orig.extend_from_slice(&raw);
            ext_orig_blocks.push(raw);
            base_positions.push(0x1000u32 + (i as u32) * 0x100);
        }
        // Store pool blocks in reversed order: extent `ext_i` references `block_idx = 7 - ext_i`.
        let mut container = b"STUBHDR!".to_vec();
        let mut pool_entries = Vec::with_capacity(BLOCK_COUNT);
        for blk_idx in 0..BLOCK_COUNT {
            let ext_i = BLOCK_COUNT - 1 - blk_idx;
            let mut post_filter = ext_orig_blocks[ext_i].clone();
            let filtered = ext_i.is_multiple_of(2);
            if filtered {
                transform_x86_64(&mut post_filter, base_positions[ext_i], true);
            }
            let raw_sha = FastSha256::digest(&post_filter);
            let off = container.len() as u64;
            let (codec, stored) = if blk_idx % 2 == 1 {
                (2u8, build_lz4_uncompressed_frame(&post_filter))
            } else {
                (0u8, post_filter.clone())
            };
            container.extend_from_slice(&stored);
            pool_entries.push(V3TestPoolEntry {
                offset: off,
                compressed_size: stored.len(),
                raw_size: post_filter.len(),
                codec,
                sha256: raw_sha,
            });
        }

        let mut extents = Vec::with_capacity(BLOCK_COUNT);
        let mut var_off = 0u64;
        for (ext_i, raw) in ext_orig_blocks.iter().enumerate() {
            extents.push(V3TestExtent {
                block_idx: (BLOCK_COUNT - 1 - ext_i) as u32,
                variant_offset: var_off,
                len: raw.len(),
                filter_base_pos: ext_i.is_multiple_of(2).then_some(base_positions[ext_i]),
            });
            var_off += raw.len() as u64;
        }

        let built = build_v3_archive_with_index(
            container,
            orig,
            &V3TestArchiveSpec {
                machine: V3_MACHINE_X86_64,
                dict: None,
                pool: &pool_entries,
                variant_flags: V3_VARIANT_FLAG_FILTERED,
                extents: &extents,
            },
        );
        let (src_fd, mapped, validated) =
            open_v3_test_archive(&dir, "rev8.fat", &built, V3_MACHINE_X86_64, true);

        let schedule = build_v3_block_jobs(&validated).unwrap();
        assert_eq!(schedule.jobs.len(), BLOCK_COUNT);
        assert!(schedule.jobs.windows(2).all(|w| {
            schedule.grouped_extents[w[0].ext_start].ext.variant_offset
                < schedule.grouped_extents[w[1].ext_start].ext.variant_offset
        }));

        let plan = V3ExtractionPlan {
            zstd_max_window: MAX_ZSTD_WINDOW,
            max_block_raw_size: 64,
            workers: 4,
            unique_blocks: BLOCK_COUNT,
        };

        for allow_mmap_dst in [true, false] {
            let out_path = dir.join(format!("rev8-{allow_mmap_dst}.out"));
            let out_file = create_v3_output_file(&out_path, built.orig.len() as u64);
            extract_v3_variant_to_fd_with_mmap(
                src_fd.as_raw_fd(),
                mapped.as_ref(),
                &validated,
                None,
                &plan,
                out_file.as_raw_fd(),
                allow_mmap_dst,
            )
            .unwrap();
            assert_eq!(
                fs::read(&out_path).unwrap(),
                built.orig,
                "rev8 output mismatch for allow_mmap_dst={allow_mmap_dst}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pure_none_and_dedicated_frontier_worker_abort_and_aliased_unfilter() {
        const BLOCK_COUNT: usize = 6;
        let dir = make_temp_dir("v3-none-frontier");

        let mut raw_blocks = Vec::with_capacity(BLOCK_COUNT);
        let mut base_positions = Vec::with_capacity(BLOCK_COUNT);
        let mut orig = Vec::new();
        for i in 0..BLOCK_COUNT {
            let mut blk = vec![0x90u8; 128];
            blk[0] = 0xE8;
            blk[1..5].copy_from_slice(&((i as u32) * 0x20 + 0x10).to_le_bytes());
            blk[16] = b'a' + (i as u8);
            raw_blocks.push(blk);
            base_positions.push(0x2000u32 + (i as u32) * 0x100);
        }
        // Build 7 extents: block 0 appears twice (aliased, first unfiltered, second filtered? No,
        // both filtered with same base_pos or unfiltered; test block 0 unfiltered twice + blocks 1..5).
        let mut orig_ext_indices = Vec::new();
        for (i, blk) in raw_blocks.iter().enumerate() {
            orig.extend_from_slice(blk);
            orig_ext_indices.push((i, i.is_multiple_of(2)));
        }
        // Append an alias of block 1 (unfiltered) at the end.
        orig.extend_from_slice(&raw_blocks[1]);
        orig_ext_indices.push((1, false));

        let mut container = b"STUBHDR!".to_vec();
        let mut pool_entries = Vec::with_capacity(BLOCK_COUNT);
        for (i, orig_blk) in raw_blocks.iter().enumerate() {
            let mut stored = orig_blk.clone();
            if i.is_multiple_of(2) {
                transform_x86_64(&mut stored, base_positions[i], true);
            }
            let sha = FastSha256::digest(&stored);
            let off = container.len() as u64;
            container.extend_from_slice(&stored);
            pool_entries.push(V3TestPoolEntry {
                offset: off,
                compressed_size: stored.len(),
                raw_size: orig_blk.len(),
                codec: 0,
                sha256: sha,
            });
        }

        let mut extents = Vec::with_capacity(orig_ext_indices.len());
        let mut var_off = 0u64;
        for &(blk_i, filtered) in &orig_ext_indices {
            extents.push(V3TestExtent {
                block_idx: blk_i as u32,
                variant_offset: var_off,
                len: raw_blocks[blk_i].len(),
                filter_base_pos: filtered.then_some(base_positions[blk_i]),
            });
            var_off += raw_blocks[blk_i].len() as u64;
        }
        let built = build_v3_archive_with_index(
            container,
            orig,
            &V3TestArchiveSpec {
                machine: V3_MACHINE_X86_64,
                dict: None,
                pool: &pool_entries,
                variant_flags: V3_VARIANT_FLAG_FILTERED,
                extents: &extents,
            },
        );
        let (src_fd, mapped, validated) =
            open_v3_test_archive(&dir, "none6.fat", &built, V3_MACHINE_X86_64, true);

        let plan = V3ExtractionPlan {
            zstd_max_window: MAX_ZSTD_WINDOW,
            max_block_raw_size: 128,
            workers: 4,
            unique_blocks: BLOCK_COUNT,
        };

        for allow_mmap_dst in [true, false] {
            let out_path = dir.join(format!("none6-{allow_mmap_dst}.out"));
            let out_file = create_v3_output_file(&out_path, built.orig.len() as u64);
            extract_v3_variant_to_fd_with_spawner(
                src_fd.as_raw_fd(),
                mapped.as_ref(),
                &validated,
                None,
                &plan,
                out_file.as_raw_fd(),
                allow_mmap_dst,
                spawn_pthread_worker,
            )
            .unwrap();
            assert_eq!(fs::read(&out_path).unwrap(), built.orig);

            // Tampered orig_sha256 must fail closed on parallel None path too.
            let mut tampered = validated;
            tampered.selected.orig_sha256[0] ^= 0xFF;
            assert!(extract_v3_variant_to_fd_with_spawner(
                src_fd.as_raw_fd(),
                mapped.as_ref(),
                &tampered,
                None,
                &plan,
                out_file.as_raw_fd(),
                allow_mmap_dst,
                spawn_pthread_worker,
            )
            .is_err());
        }

        // Single-worker (`workers == 1`) and seccomp EPERM fallback (`|_| None`) must also verify
        // filtered + unfiltered + aliased `V3BlockCodec::None` blocks via `copy_and_fuse_none_block`.
        for (tag, workers, fail_spawn) in [("w1", 1usize, false), ("eperm", 4usize, true)] {
            let out_path = dir.join(format!("none6-{tag}.out"));
            let out_file = create_v3_output_file(&out_path, built.orig.len() as u64);
            let single_plan = V3ExtractionPlan { workers, ..plan };
            extract_v3_variant_to_fd_with_spawner(
                src_fd.as_raw_fd(),
                mapped.as_ref(),
                &validated,
                None,
                &single_plan,
                out_file.as_raw_fd(),
                true,
                |slot| {
                    if fail_spawn {
                        None
                    } else {
                        spawn_pthread_worker(slot)
                    }
                },
            )
            .unwrap();
            assert_eq!(fs::read(&out_path).unwrap(), built.orig);
        }

        // Dedicated frontier hasher abort on worker error (Zstd/LZ4 mixed container, workers = 2).
        let mixed = build_synthetic_v3_container(V3_MACHINE_X86_64, false);
        let mut bad_mixed = mixed.bytes.clone();
        // Flip a byte inside block 1 (LZ4 block) while keeping block 0 intact, so worker fails mid-run.
        let dict_len = b"mock-dict-ignored-for-none-blocks".len();
        bad_mixed[8 + dict_len + 8 + 10] ^= 0x77;
        let bad_path = dir.join("mixed-worker-abort.fat");
        fs::write(&bad_path, &bad_mixed).unwrap();
        let bad_c = bytes_to_cstr(bad_path.as_os_str().as_bytes()).unwrap();
        let bad_fd = open_nul_readonly(&bad_c).unwrap();
        let mixed_val = select_v3_test_index(&mixed, V3_MACHINE_X86_64);
        let mixed_out_path = dir.join("mixed-abort.out");
        let mixed_out = create_v3_output_file(&mixed_out_path, mixed.orig.len() as u64);
        let mixed_plan = V3ExtractionPlan {
            zstd_max_window: MAX_ZSTD_WINDOW,
            max_block_raw_size: 128,
            workers: 2,
            unique_blocks: 3,
        };
        assert!(extract_v3_variant_to_fd_with_mmap(
            bad_fd.as_raw_fd(),
            None,
            &mixed_val,
            None,
            &mixed_plan,
            mixed_out.as_raw_fd(),
            true,
        )
        .is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    fn build_zstd_raw_frame_for_v3(raw: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0xFD2F_B528u32.to_le_bytes());
        out.push(0xA0);
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        let mut pos = 0usize;
        while pos < raw.len() {
            let take = core::cmp::min(64 * 1024, raw.len() - pos);
            let is_last = pos + take == raw.len();
            let hdr = ((take as u32) << 3) | u32::from(is_last);
            out.push((hdr & 0xFF) as u8);
            out.push(((hdr >> 8) & 0xFF) as u8);
            out.push(((hdr >> 16) & 0xFF) as u8);
            out.extend_from_slice(&raw[pos..pos + take]);
            pos += take;
        }
        if raw.is_empty() {
            out.extend_from_slice(&[0x01, 0x00, 0x00]);
        }
        out
    }

    #[test]
    fn zstd_v3_dict_decode_and_multiframe_window_rejection() {
        let dir = make_temp_dir("zstd-v3-dict");
        let b0_orig = b"format-v3-zstd-block-zero-0123456789abcdef".repeat(32);
        let b1_orig = b"format-v3-zstd-block-one-fedcba9876543210".repeat(24);
        let b0_zstd = build_zstd_raw_frame_for_v3(&b0_orig);
        let b1_zstd = build_zstd_raw_frame_for_v3(&b1_orig);

        let mut orig = Vec::new();
        orig.extend_from_slice(&b0_orig);
        orig.extend_from_slice(&b1_orig);
        let b0_sha = FastSha256::digest(&b0_orig);
        let b1_sha = FastSha256::digest(&b1_orig);

        let mut container = b"STUBHDR!".to_vec();
        let b0_off = container.len() as u64;
        container.extend_from_slice(&b0_zstd);
        let b1_off = container.len() as u64;
        container.extend_from_slice(&b1_zstd);

        let pool = [
            V3TestPoolEntry {
                offset: b0_off,
                compressed_size: b0_zstd.len(),
                raw_size: b0_orig.len(),
                codec: 1,
                sha256: b0_sha,
            },
            V3TestPoolEntry {
                offset: b1_off,
                compressed_size: b1_zstd.len(),
                raw_size: b1_orig.len(),
                codec: 1,
                sha256: b1_sha,
            },
        ];
        let extents = [
            V3TestExtent {
                block_idx: 0,
                variant_offset: 0,
                len: b0_orig.len(),
                filter_base_pos: None,
            },
            V3TestExtent {
                block_idx: 1,
                variant_offset: b0_orig.len() as u64,
                len: b1_orig.len(),
                filter_base_pos: None,
            },
        ];
        // No dictionary in synthetic unit test (real trained dicts covered by Go E2E).
        let built = build_v3_archive_with_index(
            container,
            orig,
            &V3TestArchiveSpec {
                machine: V3_MACHINE_X86_64,
                dict: None,
                pool: &pool,
                variant_flags: 0,
                extents: &extents,
            },
        );
        let (src_fd, mapped, validated) =
            open_v3_test_archive(&dir, "v3-zstd.fat", &built, V3_MACHINE_X86_64, true);
        assert!(
            try_load_verified_v3_dict(src_fd.as_raw_fd(), mapped.as_ref(), validated.dict)
                .unwrap()
                .is_none()
        );

        let plan = V3ExtractionPlan {
            zstd_max_window: MAX_ZSTD_WINDOW,
            max_block_raw_size: core::cmp::max(b0_orig.len(), b1_orig.len()),
            workers: 2,
            unique_blocks: 2,
        };
        verify_v3_variant_integrity(src_fd.as_raw_fd(), mapped.as_ref(), &validated, None, &plan)
            .unwrap();

        for (use_map, allow_mmap_dst) in [(true, true), (false, false)] {
            let out_path = dir.join(format!("v3-zstd-{use_map}-{allow_mmap_dst}.out"));
            let out_file = create_v3_output_file(&out_path, built.orig.len() as u64);
            extract_v3_variant_to_fd_with_mmap(
                src_fd.as_raw_fd(),
                if use_map { mapped.as_ref() } else { None },
                &validated,
                None,
                &plan,
                out_file.as_raw_fd(),
                allow_mmap_dst,
            )
            .unwrap();
            assert_eq!(fs::read(&out_path).unwrap(), built.orig);
        }

        // Malformed Zstd dictionary must fail closed during lazy DecompressContext init.
        let mut bad_dict_ctx: Option<ZstdDecompressContext> = None;
        let mut dst = vec![0u8; b0_orig.len()];
        let good_meta = V3BlockMeta {
            offset: 0,
            compressed_size: b0_zstd.len() as u32,
            raw_size: b0_orig.len() as u32,
            codec: V3BlockCodec::Zstd,
            sha256: b0_sha,
        };
        assert_eq!(
            decode_verified_block(
                &good_meta,
                &b0_zstd,
                &mut dst,
                Some(b"not-a-valid-zstd-dictionary"),
                MAX_ZSTD_WINDOW,
                &mut bad_dict_ctx,
            )
            .unwrap_err(),
            "invalid zstd dictionary"
        );

        // Frame 2 with oversized 256 MiB Window_Descriptor (0xE0) inside a Zstd block must fail LAW-KANI-06.
        let mut two_frame = b0_zstd.clone();
        two_frame.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0xE0, 0x01, 0x00, 0x00]);
        let mut zctx: Option<ZstdDecompressContext> = None;
        let bad_meta = V3BlockMeta {
            offset: 0,
            compressed_size: two_frame.len() as u32,
            raw_size: b0_orig.len() as u32,
            codec: V3BlockCodec::Zstd,
            sha256: b0_sha,
        };
        assert_eq!(
            decode_verified_block(
                &bad_meta,
                &two_frame,
                &mut dst,
                None,
                MAX_ZSTD_WINDOW,
                &mut zctx,
            )
            .unwrap_err(),
            "zstd frame requires window larger than 128MiB security limit"
        );
        // Frame 2 with 4 MiB Window_Descriptor (0x60) under a 1 MiB plan cap must also fail LAW-KANI-06.
        let mut capped_two_frame = b0_zstd.clone();
        capped_two_frame.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x60, 0x01, 0x00, 0x00]);
        assert_eq!(
            decode_verified_block(
                &V3BlockMeta {
                    compressed_size: capped_two_frame.len() as u32,
                    ..bad_meta
                },
                &capped_two_frame,
                &mut dst,
                None,
                1024 * 1024,
                &mut zctx,
            )
            .unwrap_err(),
            "zstd frame window exceeds maximum allowed size"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_v3_variant_integrity_checks_fsverity_sha256_on_unfiltered_payload() {
        let dir = make_temp_dir("v3-verify-fsverity");
        let built = build_synthetic_v3_container(V3_MACHINE_X86_64, false);
        let (src_fd, mapped, mut validated) =
            open_v3_test_archive(&dir, "verity.fat", &built, V3_MACHINE_X86_64, true);
        let dict = load_verified_v3_dict(src_fd.as_raw_fd(), mapped.as_ref(), validated.dict);
        let plan =
            plan_v3_streaming_verification(None, src_fd.as_raw_fd(), mapped.as_ref(), &validated)
                .expect("streaming plan");

        let expected_verity = crate::fsverity::compute_fsverity_sha256(&built.orig);
        validated.selected.fsverity_sha256 = Some(expected_verity);
        verify_v3_variant_integrity(
            src_fd.as_raw_fd(),
            mapped.as_ref(),
            &validated,
            dict.as_ref().map(ByteCow::as_slice),
            &plan,
        )
        .expect("matching fsverity_sha256 on unfiltered reconstructed payload must pass");

        let mut corrupted = validated;
        let mut bad_verity = expected_verity;
        bad_verity[0] ^= 0xFF;
        corrupted.selected.fsverity_sha256 = Some(bad_verity);
        let err = verify_v3_variant_integrity(
            src_fd.as_raw_fd(),
            mapped.as_ref(),
            &corrupted,
            dict.as_ref().map(ByteCow::as_slice),
            &plan,
        )
        .expect_err("corrupted fsverity_sha256 must fail closed even when orig_sha256 matches");
        assert_eq!(
            err,
            "reconstructed Format v3 payload fs-verity digest mismatch"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn plan_v3_extraction_charges_unmapped_compressed_block_buffer_against_cgroup() {
        const MB: usize = 1024 * 1024;
        const BLK_COMP: usize = 24 * MB;
        const SMALL_RAW: usize = 64;
        let orig = vec![0x42u8; SMALL_RAW * 2];
        let blk_sha = FastSha256::digest(&orig[..SMALL_RAW]);
        let pool = [
            V3TestPoolEntry {
                offset: 0,
                compressed_size: BLK_COMP,
                raw_size: SMALL_RAW,
                codec: 1,
                sha256: blk_sha,
            },
            V3TestPoolEntry {
                offset: BLK_COMP as u64,
                compressed_size: BLK_COMP,
                raw_size: SMALL_RAW,
                codec: 1,
                sha256: blk_sha,
            },
        ];
        let extents = [
            V3TestExtent {
                block_idx: 0,
                variant_offset: 0,
                len: SMALL_RAW,
                filter_base_pos: None,
            },
            V3TestExtent {
                block_idx: 1,
                variant_offset: SMALL_RAW as u64,
                len: SMALL_RAW,
                filter_base_pos: None,
            },
        ];
        let built = build_v3_archive_with_index(
            Vec::new(),
            orig,
            &V3TestArchiveSpec {
                machine: V3_MACHINE_X86_64,
                dict: None,
                pool: &pool,
                variant_flags: 0,
                extents: &extents,
            },
        );
        let idx_bytes = &built.bytes;
        let idx_off = (BLK_COMP * 2) as u64;
        let file_len = idx_off + (idx_bytes.len() as u64) + 56;
        // SAFETY: static NUL-terminated string passed to `libc::memfd_create`.
        let raw_fd =
            unsafe { libc::memfd_create(c"microfat-v3-comp-budget".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(raw_fd >= 0);
        let fd = OwnedFd::from_raw(raw_fd);
        // SAFETY: `fd` is an owned memfd; sizing creates sparse backing without 48 MiB allocation.
        assert_eq!(
            unsafe { libc::ftruncate(fd.as_raw_fd(), file_len as libc::off_t) },
            0
        );
        let zstd_hdr = [0x28u8, 0xB5, 0x2F, 0xFD, 0x20, 0x10, 0x01, 0x00, 0x00];
        pwrite_all_fd(fd.as_raw_fd(), &zstd_hdr, 0).unwrap();
        pwrite_all_fd(fd.as_raw_fd(), &zstd_hdr, BLK_COMP as u64).unwrap();
        pwrite_all_fd(fd.as_raw_fd(), idx_bytes, idx_off).unwrap();
        let tr = microfat_stub_core::format::TrailerInfo {
            index_offset: idx_off,
            index_size: idx_bytes.len(),
            expected_index_sha256: FastSha256::digest(idx_bytes),
        };
        let validated = verify_and_select_v3(
            &tr,
            idx_bytes,
            HostCaps::Amd64(1),
            &SelectionPolicy::default_none(),
        )
        .unwrap();

        let mk_limits = |ceiling: i64| CgroupLimits {
            version: 2,
            memory_limit: Some(ceiling),
            memory_high: None,
            effective_memory_limit: Some(ceiling),
            live_memfd_ceiling: Some(ceiling),
            quota_us: 400_000,
            period_us: 100_000,
        };

        // At 80 MiB: unmapped 1 worker needs 64 + 24 + ~4 = ~92 MiB > 80 MiB -> rejected.
        let tight = mk_limits((80 * MB) as i64);
        assert_eq!(
            plan_v3_extraction_with_options(
                Some(tight),
                fd.as_raw_fd(),
                None,
                &validated,
                false,
                4,
                None,
            )
            .unwrap_err(),
            "estimated extraction memory exceeds cgroup ceiling"
        );
        assert_eq!(
            plan_v3_streaming_verification(Some(tight), fd.as_raw_fd(), None, &validated)
                .unwrap_err(),
            "estimated extraction memory exceeds cgroup ceiling"
        );

        // At 100 MiB: unmapped fits 1 worker (~92 MiB) but cannot admit 2nd worker (+24 MiB comp_buf).
        let mid = mk_limits((100 * MB) as i64);
        let unmapped_mid = plan_v3_extraction_with_options(
            Some(mid),
            fd.as_raw_fd(),
            None,
            &validated,
            false,
            4,
            None,
        )
        .unwrap();
        assert_eq!(unmapped_mid.workers, 1);

        // Mapped: zero-copy block slices have 0 comp_buf overhead -> admitted at 80 MiB and 2 workers at 100 MiB.
        let mapped = MappedFile::try_map_fd(fd.as_raw_fd(), file_len).expect("mmap sparse memfd");
        assert!(plan_v3_extraction_with_options(
            Some(tight),
            fd.as_raw_fd(),
            Some(&mapped),
            &validated,
            false,
            4,
            None,
        )
        .is_ok());
        assert!(plan_v3_streaming_verification(
            Some(tight),
            fd.as_raw_fd(),
            Some(&mapped),
            &validated,
        )
        .is_ok());
        let mapped_mid = plan_v3_extraction_with_options(
            Some(mid),
            fd.as_raw_fd(),
            Some(&mapped),
            &validated,
            false,
            4,
            None,
        )
        .unwrap();
        assert_eq!(mapped_mid.workers, 2);
    }

    #[test]
    fn plan_v3_extraction_charges_unfilt_buf_only_when_non_mmap_and_shared_filtered() {
        const MB: usize = 1024 * 1024;
        const BLK_RAW: usize = 4 * MB;
        // 3 extents: blk 0 (4 MiB, filtered twice -> needs_unfilt_buf=true), blk 1 (4 MiB, unfiltered).
        let orig = vec![0x90u8; BLK_RAW * 3];
        let blk0_sha = FastSha256::digest(&orig[..BLK_RAW]);
        let blk1_sha = FastSha256::digest(&orig[BLK_RAW..2 * BLK_RAW]);
        let pool = [
            V3TestPoolEntry {
                offset: 0,
                compressed_size: BLK_RAW,
                raw_size: BLK_RAW,
                codec: 0,
                sha256: blk0_sha,
            },
            V3TestPoolEntry {
                offset: BLK_RAW as u64,
                compressed_size: BLK_RAW,
                raw_size: BLK_RAW,
                codec: 0,
                sha256: blk1_sha,
            },
        ];
        let extents = [
            V3TestExtent {
                block_idx: 0,
                variant_offset: 0,
                len: BLK_RAW,
                filter_base_pos: Some(0x1000),
            },
            V3TestExtent {
                block_idx: 1,
                variant_offset: BLK_RAW as u64,
                len: BLK_RAW,
                filter_base_pos: None,
            },
            V3TestExtent {
                block_idx: 0,
                variant_offset: (2 * BLK_RAW) as u64,
                len: BLK_RAW,
                filter_base_pos: Some(0x2000),
            },
        ];
        let built = build_v3_archive_with_index(
            Vec::new(),
            orig,
            &V3TestArchiveSpec {
                machine: V3_MACHINE_X86_64,
                dict: None,
                pool: &pool,
                variant_flags: V3_VARIANT_FLAG_FILTERED,
                extents: &extents,
            },
        );
        let idx_bytes = &built.bytes;
        let idx_off = (BLK_RAW * 2) as u64;
        let file_len = idx_off + (idx_bytes.len() as u64) + 56;
        // SAFETY: static NUL-terminated string passed to `libc::memfd_create`.
        let raw_fd =
            unsafe { libc::memfd_create(c"microfat-v3-unfilt-budget".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(raw_fd >= 0);
        let fd = OwnedFd::from_raw(raw_fd);
        // SAFETY: `fd` is an owned memfd; sizing creates sparse backing without 8 MiB allocation.
        assert_eq!(
            unsafe { libc::ftruncate(fd.as_raw_fd(), file_len as libc::off_t) },
            0
        );
        pwrite_all_fd(fd.as_raw_fd(), idx_bytes, idx_off).unwrap();
        let tr = microfat_stub_core::format::TrailerInfo {
            index_offset: idx_off,
            index_size: idx_bytes.len(),
            expected_index_sha256: FastSha256::digest(idx_bytes),
        };
        let validated = verify_and_select_v3(
            &tr,
            idx_bytes,
            HostCaps::Amd64(1),
            &SelectionPolicy::default_none(),
        )
        .unwrap();
        let mapped = MappedFile::try_map_fd(fd.as_raw_fd(), file_len).unwrap();

        // Payload = 12 MiB, headroom = 64 MiB, raw_buf = 4 MiB, copy = 32 KiB.
        // Without unfilt_buf (for_memfd=true, allow_mmap_dst=true):
        //   1 worker = 12 + 64 + 4 + 0.03125 = 80.03 MiB
        //   2 workers = + (0.5 + 4) = 84.53 MiB
        // With unfilt_buf (!for_memfd || !allow_mmap_dst):
        //   1 worker = 80.03 + 4 = 84.03 MiB
        //   2 workers = 84.03 + (0.5 + 4 + 4) = 92.53 MiB
        let ceiling_86m = CgroupLimits {
            version: 2,
            memory_limit: Some((86 * MB) as i64),
            memory_high: None,
            effective_memory_limit: Some((86 * MB) as i64),
            live_memfd_ceiling: Some((86 * MB) as i64),
            quota_us: 400_000,
            period_us: 100_000,
        };

        let mmap_plan = plan_v3_extraction_with_options_and_mmap(
            Some(ceiling_86m),
            fd.as_raw_fd(),
            Some(&mapped),
            &validated,
            true,
            4,
            None,
            true,
        )
        .unwrap();
        assert_eq!(mmap_plan.workers, 2);

        let non_mmap_plan = plan_v3_extraction_with_options_and_mmap(
            Some(ceiling_86m),
            fd.as_raw_fd(),
            Some(&mapped),
            &validated,
            true,
            4,
            None,
            false,
        )
        .unwrap();
        assert_eq!(non_mmap_plan.workers, 1);

        // Cache path (`for_memfd=false`) also conservatively charges `unfilt_buf`: 1 worker at 86 MiB.
        let cache_plan = plan_v3_extraction_with_options(
            Some(ceiling_86m),
            fd.as_raw_fd(),
            Some(&mapped),
            &validated,
            false,
            4,
            None,
        )
        .unwrap();
        assert_eq!(cache_plan.workers, 1);

        // ENOSPC & EROFS visibility in `v3_write_err_msg`.
        assert!(v3_write_err_msg(libc::ENOSPC).contains("ENOSPC"));
        assert!(v3_write_err_msg(libc::EROFS).contains("EROFS"));
        assert!(!v3_write_err_msg(libc::EIO).contains("ENOSPC"));
    }
}
