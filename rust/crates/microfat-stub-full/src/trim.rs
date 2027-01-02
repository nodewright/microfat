//! Format v2 & Format v3 trim compaction and raw variant extraction (`--microfat:trim`/`optimize`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use microfat_stub_core::format::{
    Compression, DictMeta, SelectedVariant, V2Header, ValidatedIndex, FORMAT_VERSION_2,
    INDEX_MAGIC_V2, TRAILER_MAGIC, TRAILER_SIZE,
};
use microfat_stub_core::format_v3::{
    V3BlockCodec, V3BlockMeta, V3ParsedIndex, V3SelectedVariant, FORMAT_VERSION_3, INDEX_MAGIC_V3,
    V3_FLAG_HAS_DICT,
};
use microfat_stub_core::lifecycle::parse_source_date_epoch;
use microfat_stub_core::policy::encode_hex_sha256;
use microfat_stub_runtime::cgroup_linux::{resolve_cgroup_limits_custom, CgroupLimits};
use microfat_stub_runtime::io::{
    copy_range_to_fd, getenv_bytes, last_errno, write_all_fd, ByteCow, MappedFile,
};
use microfat_stub_runtime::launcher::{
    as_extraction_source, try_prepare_extraction, SelectedIndex,
};
use microfat_stub_runtime::sha256_hw::FastSha256;
use microfat_stub_runtime::v3_extract::{
    extract_source_to_fd_with_mmap, plan_v3_streaming_verification, try_load_verified_v3_dict,
    verify_source_integrity, ExtractionSource,
};

pub(crate) fn resolve_trim_created_unix_from(
    raw_env: Option<&[u8]>,
    default_created_unix: i64,
) -> Result<i64, String> {
    match raw_env {
        None => Ok(default_created_unix),
        Some(raw) => parse_source_date_epoch(raw)
            .ok_or_else(|| crate::join_strs(&["invalid SOURCE_DATE_EPOCH=", &crate::lossy(raw)])),
    }
}

fn resolve_trim_created_unix(default_created_unix: i64) -> Result<i64, String> {
    resolve_trim_created_unix_from(getenv_bytes(b"SOURCE_DATE_EPOCH\0"), default_created_unix)
}

fn write_u16_le(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_u32_le(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_u64_le(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_index_and_trailer(
    out_fd: libc::c_int,
    index_bytes: &[u8],
    index_offset: u64,
) -> Result<(), String> {
    write_all_fd(out_fd, index_bytes).map_err(|_| String::from("writing trimmed index failed"))?;
    let hash = FastSha256::digest(index_bytes);
    let mut trailer = [0u8; TRAILER_SIZE];
    trailer[0..8].copy_from_slice(&index_offset.to_le_bytes());
    trailer[8..16].copy_from_slice(&(index_bytes.len() as u64).to_le_bytes());
    trailer[16..48].copy_from_slice(&hash);
    trailer[48..56].copy_from_slice(TRAILER_MAGIC);
    write_all_fd(out_fd, &trailer).map_err(|_| String::from("writing trimmed trailer failed"))?;
    Ok(())
}

pub fn encode_v2_trimmed_index(
    header: &V2Header<'_>,
    created_unix: i64,
    dict_offset: u64,
    dict: Option<DictMeta>,
    variant: &SelectedVariant<'_>,
    variant_offset: u64,
) -> Result<Vec<u8>, String> {
    let comp = variant.compression.as_str().as_bytes();
    let sha_hex = encode_hex_sha256(&variant.sha256);
    let dict_sha_hex = dict.map(|d| encode_hex_sha256(&d.sha256));
    let dict_sha_slice: &[u8] = match &dict_sha_hex {
        Some(h) if dict.is_some_and(|d| d.size > 0) => h.as_slice(),
        _ => b"",
    };

    if dict_sha_slice.len() > 255
        || header.target_os.len() > 255
        || header.target_arch.len() > 255
        || header.app_name.len() > u16::MAX as usize
        || variant.level.len() > 255
    {
        return Err(String::from(
            "trimmed format v2 metadata exceeds field bounds",
        ));
    }

    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(INDEX_MAGIC_V2);
    write_u16_le(&mut buf, FORMAT_VERSION_2);
    write_u64_le(&mut buf, created_unix as u64);
    write_u64_le(&mut buf, dict_offset);
    write_u64_le(&mut buf, dict.map_or(0, |d| d.size));
    write_u32_le(&mut buf, dict.map_or(0, |d| d.id));

    buf.push(dict_sha_slice.len() as u8);
    buf.extend_from_slice(dict_sha_slice);
    buf.push(header.target_os.len() as u8);
    buf.extend_from_slice(header.target_os);
    buf.push(header.target_arch.len() as u8);
    buf.extend_from_slice(header.target_arch);
    write_u16_le(&mut buf, header.app_name.len() as u16);
    buf.extend_from_slice(header.app_name);
    write_u16_le(&mut buf, 1);

    buf.push(variant.level.len() as u8);
    buf.extend_from_slice(variant.level);
    write_u64_le(&mut buf, variant_offset);
    write_u64_le(&mut buf, variant.compressed_size);
    write_u64_le(&mut buf, variant.uncompressed_size);
    buf.push(sha_hex.len() as u8);
    buf.extend_from_slice(&sha_hex);
    buf.push(comp.len() as u8);
    buf.extend_from_slice(comp);
    Ok(buf)
}

pub fn trim_v2_to_fd(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    file_size: u64,
    header: &V2Header<'_>,
    all_variants: &[SelectedVariant<'_>],
    selected: &SelectedVariant<'_>,
    out_fd: libc::c_int,
) -> Result<(), String> {
    let created_unix = resolve_trim_created_unix(header.created_unix)?;
    let mut stub_size = all_variants
        .first()
        .map(|v| v.offset)
        .ok_or_else(|| String::from("binary index contains no variants"))?;
    if let Some(d) = header.dict {
        if d.size > 0 {
            stub_size = stub_size.min(d.offset);
        }
    }
    for v in &all_variants[1..] {
        stub_size = stub_size.min(v.offset);
    }
    if stub_size == 0 || stub_size > file_size {
        return Err(String::from("invalid stub offset in binary index"));
    }

    let keep_dict =
        selected.compression == Compression::Zstd && header.dict.is_some_and(|d| d.size > 0);
    let kept_dict = if keep_dict { header.dict } else { None };
    let verify_sel = SelectedIndex::V2(ValidatedIndex {
        dict: kept_dict,
        selected: *selected,
        variant_count: header.variant_count,
    });
    let cgroup_limits = resolve_cgroup_limits_custom(b"/sys/fs/cgroup", b"/proc/self/cgroup\0");
    let (budget, dict_cow) =
        try_prepare_extraction(&verify_sel, cgroup_limits, src_fd, mapped, false)
            .map_err(String::from)?;
    let source = as_extraction_source(
        &verify_sel,
        &budget,
        dict_cow.as_ref().map(ByteCow::as_slice),
    );
    verify_source_integrity(src_fd, mapped, source).map_err(String::from)?;

    copy_range_to_fd(src_fd, mapped, 0, stub_size, out_fd).map_err(String::from)?;
    let mut current_off = stub_size;
    let mut new_dict_off = 0u64;
    if let Some(d) = kept_dict {
        copy_range_to_fd(src_fd, mapped, d.offset, d.size, out_fd).map_err(String::from)?;
        new_dict_off = current_off;
        current_off = current_off
            .checked_add(d.size)
            .ok_or_else(|| String::from("trimmed dictionary offset overflow"))?;
    }

    copy_range_to_fd(
        src_fd,
        mapped,
        selected.offset,
        selected.compressed_size,
        out_fd,
    )
    .map_err(String::from)?;
    let new_var_off = current_off;
    current_off = current_off
        .checked_add(selected.compressed_size)
        .ok_or_else(|| String::from("trimmed variant offset overflow"))?;

    let index_bytes = encode_v2_trimmed_index(
        header,
        created_unix,
        new_dict_off,
        kept_dict,
        selected,
        new_var_off,
    )?;
    write_index_and_trailer(out_fd, &index_bytes, current_off)
}

pub struct CompactedV3Pool {
    pub kept_blocks: Vec<V3BlockMeta>,
    pub reindexed_extents: Vec<u8>,
}

pub fn compact_v3_block_pool(
    parsed: &V3ParsedIndex<'_>,
    variant: &V3SelectedVariant<'_>,
) -> Result<CompactedV3Pool, String> {
    let total_blocks = parsed.block_count as usize;
    let mut used = vec![false; total_blocks];
    for ext_res in variant.extents(parsed.header.machine) {
        let ext = ext_res.map_err(|_| String::from("invalid v3 extent during compaction"))?;
        let idx = ext.block_idx as usize;
        if idx >= total_blocks {
            return Err(String::from("v3 extent block index out of range"));
        }
        used[idx] = true;
    }

    let mut remap = vec![0u32; total_blocks];
    let mut kept_blocks = Vec::new();
    let mut kept_raw_sizes = Vec::new();
    for (orig_idx, &is_used) in used.iter().enumerate() {
        if !is_used {
            continue;
        }
        let meta = parsed
            .block_meta(orig_idx as u32)
            .ok_or_else(|| String::from("missing v3 block metadata during compaction"))?;
        remap[orig_idx] = kept_blocks.len() as u32;
        kept_raw_sizes.push(meta.raw_size);
        kept_blocks.push(meta);
    }

    let verified_blocks =
        microfat_stub_core::protocols::verify_v3_compaction_reindex_inductive(&used, &remap)
            .ok_or_else(|| String::from("format v3 compaction reindexing failed verification"))?;
    if verified_blocks as usize != kept_blocks.len() {
        return Err(String::from(
            "format v3 compaction block count mismatch after verification",
        ));
    }

    let extent_cap = variant.extent_count as usize;
    let mut new_block_indices = Vec::with_capacity(extent_cap);
    let mut ext_offsets = Vec::with_capacity(extent_cap);
    let mut ext_lengths = Vec::with_capacity(extent_cap);
    let mut ext_filtered = Vec::with_capacity(extent_cap);
    let mut reindexed_extents = Vec::with_capacity(variant.extents_bytes.len());
    for ext_res in variant.extents(parsed.header.machine) {
        let ext = ext_res.map_err(|_| String::from("invalid v3 extent during reindexing"))?;
        let new_idx = remap[ext.block_idx as usize];
        new_block_indices.push(new_idx);
        ext_offsets.push(ext.variant_offset);
        ext_lengths.push(ext.length);
        ext_filtered.push(ext.filtered);
        write_u32_le(&mut reindexed_extents, new_idx);
        write_u64_le(&mut reindexed_extents, ext.variant_offset);
        write_u32_le(&mut reindexed_extents, ext.length);
        if ext.filtered {
            reindexed_extents.push(microfat_stub_core::format_v3::V3_EXTENT_FLAG_FILTERED);
            write_u32_le(&mut reindexed_extents, ext.filter_base_pos);
        } else {
            reindexed_extents.push(0);
        }
    }

    if !microfat_stub_core::protocols::verify_v3_extent_partition_inductive(
        &new_block_indices,
        &ext_offsets,
        &ext_lengths,
        &ext_filtered,
        &kept_raw_sizes,
        parsed.header.machine,
        variant.uncompressed_size,
    ) {
        return Err(String::from(
            "format v3 compacted variant extents failed partition verification",
        ));
    }

    Ok(CompactedV3Pool {
        kept_blocks,
        reindexed_extents,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn encode_v3_trimmed_index(
    parsed: &V3ParsedIndex<'_>,
    created_unix: i64,
    keep_dict: bool,
    dict_offset: u64,
    kept_blocks: &[V3BlockMeta],
    variant: &V3SelectedVariant<'_>,
    reindexed_extents_bytes: &[u8],
) -> Result<Vec<u8>, String> {
    let app_name_len = u16::try_from(parsed.header.app_name.len())
        .map_err(|_| String::from("trimmed format v3 app_name exceeds u16::MAX"))?;
    let target_os_len = u8::try_from(parsed.header.target_os.len())
        .map_err(|_| String::from("trimmed format v3 target_os exceeds u8::MAX"))?;
    let target_arch_len = u8::try_from(parsed.header.target_arch.len())
        .map_err(|_| String::from("trimmed format v3 target_arch exceeds u8::MAX"))?;
    let kept_blocks_len = u32::try_from(kept_blocks.len())
        .map_err(|_| String::from("trimmed format v3 kept_blocks count exceeds u32::MAX"))?;
    let level_len = u8::try_from(variant.level.len())
        .map_err(|_| String::from("trimmed format v3 variant level exceeds u8::MAX"))?;

    let dict = if keep_dict {
        Some(
            parsed
                .dict
                .ok_or_else(|| String::from("trimmed format v3 missing dictionary metadata"))?,
        )
    } else {
        None
    };

    let mut buf = Vec::with_capacity(512);
    buf.extend_from_slice(INDEX_MAGIC_V3);
    write_u16_le(&mut buf, FORMAT_VERSION_3);
    write_u16_le(&mut buf, app_name_len);
    buf.extend_from_slice(parsed.header.app_name);
    buf.push(target_os_len);
    buf.extend_from_slice(parsed.header.target_os);
    buf.push(target_arch_len);
    buf.extend_from_slice(parsed.header.target_arch);
    write_u64_le(&mut buf, created_unix as u64);
    write_u16_le(&mut buf, parsed.header.machine);

    let flags = if dict.is_some() { V3_FLAG_HAS_DICT } else { 0 };
    buf.push(flags);
    if let Some(d) = dict {
        write_u64_le(&mut buf, dict_offset);
        write_u32_le(&mut buf, d.size);
        write_u32_le(&mut buf, d.id);
        buf.extend_from_slice(&d.sha256);
    }

    write_u32_le(&mut buf, kept_blocks_len);
    for blk in kept_blocks {
        write_u64_le(&mut buf, blk.offset);
        write_u32_le(&mut buf, blk.compressed_size);
        write_u32_le(&mut buf, blk.raw_size);
        buf.push(blk.codec.to_byte());
        buf.extend_from_slice(&blk.sha256);
    }

    write_u32_le(&mut buf, 1);
    buf.push(level_len);
    buf.extend_from_slice(variant.level);
    let mut v_flags = 0u8;
    if variant.filtered {
        v_flags |= microfat_stub_core::format_v3::V3_VARIANT_FLAG_FILTERED;
    }
    if variant.fsverity_sha256.is_some() {
        v_flags |= microfat_stub_core::format_v3::V3_VARIANT_FLAG_FSVERITY;
    }
    buf.push(v_flags);
    write_u64_le(&mut buf, variant.uncompressed_size);
    buf.extend_from_slice(&variant.orig_sha256);
    if let Some(verity) = variant.fsverity_sha256 {
        buf.extend_from_slice(&verity);
    }
    write_u32_le(&mut buf, variant.exec_range_count);
    buf.extend_from_slice(variant.exec_ranges_bytes);
    write_u32_le(&mut buf, variant.extent_count);
    buf.extend_from_slice(reindexed_extents_bytes);
    Ok(buf)
}

pub fn trim_v3_to_fd_with_limits(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    file_size: u64,
    parsed: &V3ParsedIndex<'_>,
    selected: &V3SelectedVariant<'_>,
    out_fd: libc::c_int,
    cgroup_limits: Option<CgroupLimits>,
) -> Result<(), String> {
    let created_unix = resolve_trim_created_unix(parsed.header.created_unix)?;
    let mut min_off = file_size;
    if parsed.header.has_dict {
        if let Some(d) = parsed.dict {
            if d.size > 0 && d.offset < min_off {
                min_off = d.offset;
            }
        }
    }
    for i in 0..parsed.block_count {
        let blk = parsed
            .block_meta(i)
            .ok_or_else(|| String::from("invalid v3 block index"))?;
        if blk.offset < min_off {
            min_off = blk.offset;
        }
    }
    if min_off == 0 || min_off > file_size {
        return Err(String::from("invalid stub offset in format v3 index"));
    }

    let compacted = compact_v3_block_pool(parsed, selected)?;
    let mut kept_blocks = compacted.kept_blocks;
    let reindexed_extents = compacted.reindexed_extents;
    let keep_dict = parsed.header.has_dict
        && parsed.dict.is_some_and(|d| d.size > 0)
        && kept_blocks.iter().any(|b| b.codec == V3BlockCodec::Zstd);

    let mut validated_v3 = parsed.into_validated(*selected);
    if !keep_dict {
        validated_v3.dict = None;
    }
    let dict_arg = if keep_dict { parsed.dict } else { None };
    let dict_cow = try_load_verified_v3_dict(src_fd, mapped, dict_arg).map_err(String::from)?;
    let plan = plan_v3_streaming_verification(cgroup_limits, src_fd, mapped, &validated_v3)
        .map_err(String::from)?;
    verify_source_integrity(
        src_fd,
        mapped,
        ExtractionSource::V3 {
            index: &validated_v3,
            dict_bytes: dict_cow.as_ref().map(ByteCow::as_slice),
            plan: &plan,
        },
    )
    .map_err(String::from)?;

    copy_range_to_fd(src_fd, mapped, 0, min_off, out_fd).map_err(String::from)?;

    let mut current_off = min_off;
    let mut new_dict_off = 0u64;
    if keep_dict {
        if let Some(d) = parsed.dict {
            copy_range_to_fd(src_fd, mapped, d.offset, u64::from(d.size), out_fd)
                .map_err(String::from)?;
            new_dict_off = current_off;
            current_off = current_off
                .checked_add(u64::from(d.size))
                .ok_or_else(|| String::from("trimmed v3 dictionary offset overflow"))?;
        }
    }

    for blk in &mut kept_blocks {
        copy_range_to_fd(
            src_fd,
            mapped,
            blk.offset,
            u64::from(blk.compressed_size),
            out_fd,
        )
        .map_err(String::from)?;
        blk.offset = current_off;
        current_off = current_off
            .checked_add(u64::from(blk.compressed_size))
            .ok_or_else(|| String::from("trimmed v3 block offset overflow"))?;
    }

    let index_bytes = encode_v3_trimmed_index(
        parsed,
        created_unix,
        keep_dict,
        new_dict_off,
        &kept_blocks,
        selected,
        &reindexed_extents,
    )?;
    write_index_and_trailer(out_fd, &index_bytes, current_off)
}

pub fn trim_v3_to_fd(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    file_size: u64,
    parsed: &V3ParsedIndex<'_>,
    selected: &V3SelectedVariant<'_>,
    out_fd: libc::c_int,
) -> Result<(), String> {
    let cgroup_limits = resolve_cgroup_limits_custom(b"/sys/fs/cgroup", b"/proc/self/cgroup\0");
    trim_v3_to_fd_with_limits(
        src_fd,
        mapped,
        file_size,
        parsed,
        selected,
        out_fd,
        cgroup_limits,
    )
}

fn preallocate_output_with<F, T>(
    size: u64,
    mut do_fallocate: F,
    mut do_ftruncate: T,
) -> Result<bool, String>
where
    F: FnMut(libc::off_t) -> Result<(), i32>,
    T: FnMut(libc::off_t) -> Result<(), i32>,
{
    let off =
        libc::off_t::try_from(size).map_err(|_| String::from("output size overflows off_t"))?;
    if off <= 0 {
        return Ok(false);
    }
    loop {
        match do_fallocate(off) {
            Ok(()) => return Ok(true),
            Err(libc::EINTR) => continue,
            Err(libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL) => break,
            Err(err) => return Err(crate::errno_msg("fallocate output file failed", err)),
        }
    }
    loop {
        match do_ftruncate(off) {
            Ok(()) => return Ok(false),
            Err(libc::EINTR) => continue,
            Err(err) => return Err(crate::errno_msg("ftruncate output file failed", err)),
        }
    }
}

fn preallocate_output_fd(out_fd: libc::c_int, size: u64) -> Result<bool, String> {
    preallocate_output_with(
        size,
        |off| {
            // SAFETY: `out_fd` is an open writable staging descriptor owned by this transaction.
            if unsafe { libc::fallocate(out_fd, 0, 0, off) } == 0 {
                Ok(())
            } else {
                Err(last_errno())
            }
        },
        |off| {
            // SAFETY: `out_fd` is an open writable staging descriptor owned by this transaction.
            if unsafe { libc::ftruncate(out_fd, off) } == 0 {
                Ok(())
            } else {
                Err(last_errno())
            }
        },
    )
}

pub fn extract_v2_to_fd_with_limits(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    header: &V2Header<'_>,
    variant: &SelectedVariant<'_>,
    out_fd: libc::c_int,
    cgroup_limits: Option<CgroupLimits>,
) -> Result<(), String> {
    let selected = SelectedIndex::V2(ValidatedIndex {
        dict: header.dict,
        selected: *variant,
        variant_count: header.variant_count,
    });
    let (budget, dict_cow) =
        try_prepare_extraction(&selected, cgroup_limits, src_fd, mapped, false)
            .map_err(String::from)?;
    let allow_mmap_dst = preallocate_output_fd(out_fd, variant.uncompressed_size)?;
    let source = as_extraction_source(&selected, &budget, dict_cow.as_ref().map(ByteCow::as_slice));
    extract_source_to_fd_with_mmap(src_fd, mapped, source, out_fd, allow_mmap_dst)
        .map_err(String::from)
}

pub fn extract_v2_to_fd(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    header: &V2Header<'_>,
    variant: &SelectedVariant<'_>,
    out_fd: libc::c_int,
) -> Result<(), String> {
    let cgroup_limits = resolve_cgroup_limits_custom(b"/sys/fs/cgroup", b"/proc/self/cgroup\0");
    extract_v2_to_fd_with_limits(src_fd, mapped, header, variant, out_fd, cgroup_limits)
}

pub fn extract_v3_to_fd_with_limits(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    parsed: &V3ParsedIndex<'_>,
    variant: &V3SelectedVariant<'_>,
    out_fd: libc::c_int,
    cgroup_limits: Option<CgroupLimits>,
) -> Result<(), String> {
    let selected = SelectedIndex::V3(parsed.into_validated(*variant));
    let (budget, dict_cow) =
        try_prepare_extraction(&selected, cgroup_limits, src_fd, mapped, false)
            .map_err(String::from)?;
    let allow_mmap_dst = preallocate_output_fd(out_fd, variant.uncompressed_size)?;
    let source = as_extraction_source(&selected, &budget, dict_cow.as_ref().map(ByteCow::as_slice));
    extract_source_to_fd_with_mmap(src_fd, mapped, source, out_fd, allow_mmap_dst)
        .map_err(String::from)?;
    if let Some(expected_verity) = variant.fsverity_sha256 {
        microfat_stub_runtime::v3_extract::verify_fd_fsverity(
            out_fd,
            variant.uncompressed_size,
            &expected_verity,
        )
        .map_err(String::from)?;
    }
    Ok(())
}

pub fn extract_v3_to_fd(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    parsed: &V3ParsedIndex<'_>,
    variant: &V3SelectedVariant<'_>,
    out_fd: libc::c_int,
) -> Result<(), String> {
    let cgroup_limits = resolve_cgroup_limits_custom(b"/sys/fs/cgroup", b"/proc/self/cgroup\0");
    extract_v3_to_fd_with_limits(src_fd, mapped, parsed, variant, out_fd, cgroup_limits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use microfat_stub_core::format::{parse_v2_index_all, Compression};
    use microfat_stub_core::format_v3::{parse_v3_index_all, V3_VARIANT_FLAG_FILTERED};

    #[test]
    fn v2_trimmed_index_roundtrips_through_core_parser() {
        let header = V2Header {
            version: 2,
            app_name: b"demo",
            target_os: b"linux",
            target_arch: b"amd64",
            created_unix: 1_700_000_000,
            dict: None,
            variant_count: 2,
        };
        let selected = SelectedVariant {
            level: b"v3",
            offset: 4096,
            compressed_size: 128,
            uncompressed_size: 256,
            sha256: [0xAB; 32],
            compression: Compression::Zstd,
            rank: 3,
        };
        let encoded = encode_v2_trimmed_index(&header, 1_700_000_123, 0, None, &selected, 4096)
            .expect("encode");
        let mut variants = Vec::new();
        let parsed = parse_v2_index_all(&encoded, 4096 + 128, |v| variants.push(v))
            .expect("core parser must accept trimmed v2 index");
        assert_eq!(parsed.created_unix, 1_700_000_123);
        assert_eq!(variants.len(), 1);
        assert_eq!(variants[0].level, b"v3");
        assert_eq!(variants[0].sha256, [0xAB; 32]);
    }

    #[test]
    fn v3_compact_block_pool_and_encode_roundtrips() {
        let blk0_sha = [0x11; 32];
        let blk1_sha = [0x22; 32];
        let mut raw = Vec::new();
        crate::test_fixtures::push_v3_index_header(&mut raw, b"demo", None);
        raw.extend_from_slice(&2u32.to_le_bytes()); // 2 blocks
                                                    // block 0 (unused by v3)
        crate::test_fixtures::push_v3_block(&mut raw, 4096, 64, 128, V3BlockCodec::Zstd, blk0_sha);
        // block 1 (used by v3)
        crate::test_fixtures::push_v3_block(&mut raw, 4160, 128, 128, V3BlockCodec::Lz4, blk1_sha);
        // 2 variants
        raw.extend_from_slice(&2u32.to_le_bytes());
        // v1 -> block 0
        raw.push(2);
        raw.extend_from_slice(b"v1");
        raw.push(0);
        raw.extend_from_slice(&128u64.to_le_bytes());
        raw.extend_from_slice(&[0x33; 32]);
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&128u32.to_le_bytes());
        raw.push(0);
        // v3 -> block 1
        raw.push(2);
        raw.extend_from_slice(b"v3");
        raw.push(V3_VARIANT_FLAG_FILTERED);
        raw.extend_from_slice(&128u64.to_le_bytes());
        raw.extend_from_slice(&[0x44; 32]);
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&64u64.to_le_bytes());
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&1u32.to_le_bytes()); // block 1 -> compacted to 0!
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&128u32.to_le_bytes());
        raw.push(microfat_stub_core::format_v3::V3_EXTENT_FLAG_FILTERED);
        raw.extend_from_slice(&0u32.to_le_bytes());

        let mut vars = Vec::new();
        let parsed = parse_v3_index_all(&raw, 4096 + 64 + 128, |v| vars.push(v)).expect("v3");
        let mut compacted = compact_v3_block_pool(&parsed, &vars[1]).expect("compact");
        assert_eq!(compacted.kept_blocks.len(), 1);
        assert_eq!(compacted.kept_blocks[0].sha256, blk1_sha);
        compacted.kept_blocks[0].offset = 4096;
        let out = encode_v3_trimmed_index(
            &parsed,
            999,
            false,
            0,
            &compacted.kept_blocks,
            &vars[1],
            &compacted.reindexed_extents,
        )
        .expect("encode v3 trimmed index");
        let mut vars2 = Vec::new();
        let parsed2 =
            parse_v3_index_all(&out, 4096 + 128, |v| vars2.push(v)).expect("roundtrip trimmed v3");
        assert_eq!(parsed2.block_count, 1);
        assert_eq!(parsed2.header.created_unix, 999);
        assert_eq!(vars2.len(), 1);
        assert_eq!(vars2[0].level, b"v3");
        let ext0 = vars2[0]
            .extents(parsed2.header.machine)
            .next()
            .expect("ext0")
            .expect("valid ext");
        assert_eq!(ext0.block_idx, 0);
        assert!(ext0.filtered);
    }

    #[test]
    fn extract_transaction_cleans_staging_file_on_dict_checksum_error() {
        use core::sync::atomic::{AtomicU64, Ordering};
        use microfat_stub_core::lifecycle::PublicationIntent;
        use microfat_stub_runtime::io::{bytes_to_cstr, open_nul_readonly};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "microfat-trim-tx-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let src_path = dir.join("source.fat");
        let mut src_bytes = vec![0u8; 64];
        src_bytes[..16].copy_from_slice(b"corrupt-dict-raw");
        std::fs::write(&src_path, &src_bytes).unwrap();
        let src_c = bytes_to_cstr(src_path.as_os_str().as_bytes()).unwrap();
        let src_fd = open_nul_readonly(&src_c).unwrap();
        let src_path_bytes = src_path.as_os_str().as_bytes();

        // Format v2 transaction with corrupted dictionary SHA-256.
        let v2_dest = dir.join("out-v2.bin");
        let v2_dict = DictMeta {
            offset: 0,
            size: 16,
            id: 1,
            sha256: [0xEE; 32],
        };
        let v2_var = SelectedVariant {
            level: b"v1",
            offset: 16,
            compressed_size: 16,
            uncompressed_size: 16,
            sha256: [0x11; 32],
            compression: Compression::None,
            rank: 1,
        };
        let v2_header = V2Header {
            version: 2,
            app_name: b"app",
            target_os: b"linux",
            target_arch: b"amd64",
            created_unix: 1_700_000_000,
            dict: Some(v2_dict),
            variant_count: 1,
        };
        let v2_res = crate::lifecycle::execute_transaction(
            src_path_bytes,
            src_fd.as_raw_fd(),
            v2_dest.as_os_str().as_bytes(),
            PublicationIntent::CreateOnly,
            crate::lifecycle::LifecycleOptions::default(),
            |staged| extract_v2_to_fd(src_fd.as_raw_fd(), None, &v2_header, &v2_var, staged),
        );
        assert!(
            v2_res.is_err(),
            "v2 extract must return Err instead of exiting"
        );
        assert!(!v2_dest.exists(), "v2 target must not exist on failure");

        // Format v3 transaction with corrupted dictionary SHA-256.
        let raw_v3 = crate::test_fixtures::synthetic_v3_single_block_index(
            Some((0, 16, 1, [0xDD; 32])),
            16,
            16,
            [0x22; 32],
            b"v1",
            [0x33; 32],
        );

        let mut vars_v3 = Vec::new();
        let parsed_v3 =
            parse_v3_index_all(&raw_v3, 64, |v| vars_v3.push(v)).expect("valid synthetic v3");
        let v3_dest = dir.join("out-v3.bin");
        let v3_res = crate::lifecycle::execute_transaction(
            src_path_bytes,
            src_fd.as_raw_fd(),
            v3_dest.as_os_str().as_bytes(),
            PublicationIntent::CreateOnly,
            crate::lifecycle::LifecycleOptions::default(),
            |staged| extract_v3_to_fd(src_fd.as_raw_fd(), None, &parsed_v3, &vars_v3[0], staged),
        );
        assert!(
            v3_res.is_err(),
            "v3 extract must return Err instead of exiting"
        );
        assert!(!v3_dest.exists(), "v3 target must not exist on failure");

        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                let name = e.file_name();
                let s = name.to_string_lossy();
                s.starts_with(".microfat-tx-") && s.ends_with(".tmp")
            })
            .collect();
        assert!(
            leftovers.is_empty(),
            "staging temp files leaked: {leftovers:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_trim_created_unix_fails_closed_on_empty_epoch() {
        assert_eq!(resolve_trim_created_unix_from(None, 42), Ok(42));
        assert_eq!(
            resolve_trim_created_unix_from(Some(b"1700000000"), 42),
            Ok(1_700_000_000)
        );
        let empty_err = resolve_trim_created_unix_from(Some(b""), 42)
            .expect_err("empty SOURCE_DATE_EPOCH must fail");
        assert!(empty_err.starts_with("invalid SOURCE_DATE_EPOCH="));
        let bad_err = resolve_trim_created_unix_from(Some(b"bad"), 42)
            .expect_err("invalid SOURCE_DATE_EPOCH must fail");
        assert_eq!(bad_err, "invalid SOURCE_DATE_EPOCH=bad");
    }

    #[test]
    fn extract_to_fd_with_limits_rejects_tight_cgroup_memory() {
        use microfat_stub_runtime::io::{bytes_to_cstr, open_nul_readonly};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::AsRawFd;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "microfat-trim-cgroup-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let src_path = dir.join("src.bin");
        let out_path = dir.join("out.bin");
        std::fs::write(&src_path, vec![0u8; 4096]).unwrap();
        let src_c = bytes_to_cstr(src_path.as_os_str().as_bytes()).unwrap();
        let src_fd = open_nul_readonly(&src_c).unwrap();
        let out_file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&out_path)
            .unwrap();

        let v2_header = V2Header {
            version: 2,
            app_name: b"app",
            target_os: b"linux",
            target_arch: b"amd64",
            created_unix: 0,
            dict: None,
            variant_count: 1,
        };
        let v2_var = SelectedVariant {
            level: b"v1",
            offset: 0,
            compressed_size: 16,
            uncompressed_size: 1024,
            sha256: [0x11; 32],
            compression: Compression::Zstd,
            rank: 1,
        };
        let tight = CgroupLimits {
            version: 2,
            memory_limit: Some(1024),
            memory_high: None,
            effective_memory_limit: Some(1024),
            live_memfd_ceiling: None,
            quota_us: 100_000,
            period_us: 100_000,
        };
        let err = extract_v2_to_fd_with_limits(
            src_fd.as_raw_fd(),
            None,
            &v2_header,
            &v2_var,
            out_file.as_raw_fd(),
            Some(tight),
        )
        .expect_err("tight cgroup memory must refuse optimize extraction");
        assert!(err.contains("exceeds") || err.contains("window"));

        // Format v3 optimize path must also reject tight memory and cap decode workers to CPU quota.
        use microfat_stub_runtime::launcher::PreparedBudget;
        let raw_v3 = crate::test_fixtures::synthetic_v3_four_block_index();
        let mut vars_v3 = Vec::new();
        let v3_parsed = parse_v3_index_all(&raw_v3, 2048, |v| vars_v3.push(v)).unwrap();
        let v3_var = vars_v3[0];
        let v3_err = extract_v3_to_fd_with_limits(
            src_fd.as_raw_fd(),
            None,
            &v3_parsed,
            &v3_var,
            out_file.as_raw_fd(),
            Some(tight),
        )
        .expect_err("tight cgroup memory must refuse v3 optimize extraction");
        assert!(v3_err.contains("exceeds"));

        let one_cpu = CgroupLimits {
            version: 2,
            memory_limit: Some(512 * 1024 * 1024),
            memory_high: None,
            effective_memory_limit: Some(512 * 1024 * 1024),
            live_memfd_ceiling: None,
            quota_us: 100_000,
            period_us: 100_000,
        };
        let selected_v3 = SelectedIndex::V3(v3_parsed.into_validated(v3_var));
        let (budget, _) =
            try_prepare_extraction(&selected_v3, Some(one_cpu), src_fd.as_raw_fd(), None, false)
                .expect("512 MiB with 1 CPU quota must admit v3 optimize plan");
        match budget {
            PreparedBudget::V3(plan) => {
                assert_eq!(
                    plan.workers, 1,
                    "1-CPU quota must cap v3 optimize workers to 1"
                );
            }
            PreparedBudget::V2(_) => {
                panic!("expected Format v3 extraction plan");
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn trim_v2_prunes_unused_dict_and_refuses_corrupt_payload() {
        use microfat_stub_core::format::parse_v2_index_all;
        use microfat_stub_core::sha256::Sha256;
        use microfat_stub_runtime::io::{bytes_to_cstr, open_nul_readonly};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::AsRawFd;
        use std::time::{SystemTime, UNIX_EPOCH};

        let digest = |b: &[u8]| {
            let mut h = Sha256::new();
            h.update(b);
            h.finalize()
        };

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "microfat-trim-v2-dict-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let stub = b"FAKE-STUB-PREFIX";
        let dict = b"UNUSED-ZSTD-DICT";
        let good_payload = b"GOOD-UNCOMPRESSED-V1-PAYLOAD-BYTES";
        let bad_payload = b"CORRUPTED-UNCOMPRESSED-V3-PAYLOAD!";

        let dict_off = stub.len() as u64;
        let good_off = dict_off + dict.len() as u64;
        let bad_off = good_off + good_payload.len() as u64;

        let mut bundle = Vec::new();
        bundle.extend_from_slice(stub);
        bundle.extend_from_slice(dict);
        bundle.extend_from_slice(good_payload);
        bundle.extend_from_slice(bad_payload);

        let src_path = dir.join("src.fat");
        std::fs::write(&src_path, &bundle).unwrap();
        let src_c = bytes_to_cstr(src_path.as_os_str().as_bytes()).unwrap();
        let src_fd = open_nul_readonly(&src_c).unwrap();

        let header = V2Header {
            version: 2,
            app_name: b"app",
            target_os: b"linux",
            target_arch: b"amd64",
            created_unix: 100,
            dict: Some(microfat_stub_core::format::DictMeta {
                offset: dict_off,
                size: dict.len() as u64,
                id: 1,
                sha256: digest(dict),
            }),
            variant_count: 2,
        };
        let good_var = SelectedVariant {
            level: b"v1",
            offset: good_off,
            compressed_size: good_payload.len() as u64,
            uncompressed_size: good_payload.len() as u64,
            sha256: digest(good_payload),
            compression: Compression::None,
            rank: 1,
        };
        let mut wrong_sha = digest(bad_payload);
        wrong_sha[0] ^= 0xff;
        let bad_var = SelectedVariant {
            level: b"v3",
            offset: bad_off,
            compressed_size: bad_payload.len() as u64,
            uncompressed_size: bad_payload.len() as u64,
            sha256: wrong_sha,
            compression: Compression::None,
            rank: 3,
        };
        let all_vars = [good_var, bad_var];

        // 1. Trimming to non-Zstd valid variant must prune the unused Zstd dictionary.
        let out_good_path = dir.join("trimmed-good.fat");
        let out_good = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&out_good_path)
            .unwrap();
        trim_v2_to_fd(
            src_fd.as_raw_fd(),
            None,
            bundle.len() as u64,
            &header,
            &all_vars,
            &good_var,
            out_good.as_raw_fd(),
        )
        .expect("trimming valid non-zstd variant should succeed");

        let trimmed_bytes = std::fs::read(&out_good_path).unwrap();
        let trailer_arr: [u8; 56] = trimmed_bytes[trimmed_bytes.len() - 56..]
            .try_into()
            .unwrap();
        let trailer =
            microfat_stub_core::format::parse_trailer(trimmed_bytes.len() as u64, &trailer_arr)
                .expect("valid trailer");
        let idx_off = trailer.index_offset as usize;
        let idx_len = trailer.index_size as usize;
        let mut vars = Vec::new();
        let parsed = parse_v2_index_all(
            &trimmed_bytes[idx_off..idx_off + idx_len],
            trimmed_bytes.len() as u64,
            |v| vars.push(v),
        )
        .expect("valid trimmed v2 index");
        assert!(
            parsed.dict.is_none(),
            "unused Zstd dictionary must be pruned when trimming to Compression::None"
        );
        assert_eq!(vars.len(), 1);
        assert_eq!(vars[0].level, b"v1");

        // 2. Trimming to a corrupted variant must fail BEFORE writing anything to out_fd.
        let out_bad_path = dir.join("trimmed-bad.fat");
        let out_bad = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&out_bad_path)
            .unwrap();
        let err = trim_v2_to_fd(
            src_fd.as_raw_fd(),
            None,
            bundle.len() as u64,
            &header,
            &all_vars,
            &bad_var,
            out_bad.as_raw_fd(),
        )
        .expect_err("corrupted variant must refuse trim");
        assert!(
            err.contains("checksum") || err.contains("mismatch") || err.contains("corrupt"),
            "unexpected error: {err}"
        );
        assert_eq!(
            std::fs::metadata(&out_bad_path).unwrap().len(),
            0,
            "corrupted trim must fail before writing to output fd"
        );

        // 3. Corrupted Zstd dictionary must refuse trim_v2_to_fd for a Zstd variant before writing output.
        let mut wrong_dict_sha = digest(dict);
        wrong_dict_sha[0] ^= 0xff;
        let bad_dict_header = V2Header {
            dict: Some(DictMeta {
                offset: dict_off,
                size: dict.len() as u64,
                id: 1,
                sha256: wrong_dict_sha,
            }),
            ..header
        };
        let zstd_var = SelectedVariant {
            level: b"v2",
            offset: good_off,
            compressed_size: good_payload.len() as u64,
            uncompressed_size: good_payload.len() as u64,
            sha256: digest(good_payload),
            compression: Compression::Zstd,
            rank: 2,
        };
        let out_bad_dict_path = dir.join("trimmed-bad-dict.fat");
        let out_bad_dict = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&out_bad_dict_path)
            .unwrap();
        let dict_err = trim_v2_to_fd(
            src_fd.as_raw_fd(),
            None,
            bundle.len() as u64,
            &bad_dict_header,
            &[zstd_var],
            &zstd_var,
            out_bad_dict.as_raw_fd(),
        )
        .expect_err("corrupted zstd dict must refuse trim_v2_to_fd");
        assert!(dict_err.contains("dictionary") || dict_err.contains("checksum"));
        assert_eq!(std::fs::metadata(&out_bad_dict_path).unwrap().len(), 0);

        // 4. Corrupted Format v3 block payload must refuse trim_v3_to_fd before writing anything to out_fd.
        let raw_v3 = crate::test_fixtures::synthetic_v3_single_block_index(
            None,
            bad_off,
            u32::try_from(bad_payload.len()).expect("test payload fits u32"),
            wrong_sha,
            b"v3",
            wrong_sha,
        );
        let mut v3_vars = Vec::new();
        let v3_parsed =
            parse_v3_index_all(&raw_v3, bundle.len() as u64, |v| v3_vars.push(v)).unwrap();
        let out_bad_v3_path = dir.join("trimmed-bad-v3.fat");
        let out_bad_v3 = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&out_bad_v3_path)
            .unwrap();
        let v3_err = trim_v3_to_fd(
            src_fd.as_raw_fd(),
            None,
            bundle.len() as u64,
            &v3_parsed,
            &v3_vars[0],
            out_bad_v3.as_raw_fd(),
        )
        .expect_err("corrupted v3 payload must refuse trim_v3_to_fd");
        assert!(
            v3_err.contains("checksum")
                || v3_err.contains("mismatch")
                || v3_err.contains("corrupt")
                || v3_err.contains("hash"),
            "unexpected v3 trim error: {v3_err}"
        );
        assert_eq!(std::fs::metadata(&out_bad_v3_path).unwrap().len(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn preallocate_output_disables_mmap_when_fallocate_unsupported_and_fails_on_enospc() {
        assert_eq!(
            preallocate_output_with(4096, |_| Ok(()), |_| unreachable!()),
            Ok(true)
        );
        assert_eq!(
            preallocate_output_with(4096, |_| Err(libc::EOPNOTSUPP), |_| Ok(())),
            Ok(false)
        );
        assert_eq!(
            preallocate_output_with(0, |_| unreachable!(), |_| unreachable!()),
            Ok(false)
        );
        let enospc_err = preallocate_output_with(4096, |_| Err(libc::ENOSPC), |_| unreachable!())
            .expect_err("ENOSPC from fallocate must fail without falling back to sparse ftruncate");
        assert!(enospc_err.contains("fallocate"));
    }

    #[test]
    fn v3_trimmed_index_preserves_fsverity_flag_and_digest() {
        let verity_sha = [0x77u8; 32];
        let mut raw = Vec::new();
        crate::test_fixtures::push_v3_index_header(&mut raw, b"demo", None);
        raw.extend_from_slice(&1u32.to_le_bytes());
        crate::test_fixtures::push_v3_block(
            &mut raw,
            4096,
            128,
            128,
            V3BlockCodec::None,
            [0x22; 32],
        );
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.push(2);
        raw.extend_from_slice(b"v3");
        raw.push(microfat_stub_core::format_v3::V3_VARIANT_FLAG_FSVERITY);
        raw.extend_from_slice(&128u64.to_le_bytes());
        raw.extend_from_slice(&[0x44; 32]);
        raw.extend_from_slice(&verity_sha);
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&128u32.to_le_bytes());
        raw.push(0);

        let mut vars = Vec::new();
        let parsed = parse_v3_index_all(&raw, 4096 + 128, |v| vars.push(v)).expect("v3");
        assert_eq!(vars[0].fsverity_sha256, Some(verity_sha));
        let compacted = compact_v3_block_pool(&parsed, &vars[0]).expect("compact");
        let out = encode_v3_trimmed_index(
            &parsed,
            1000,
            false,
            0,
            &compacted.kept_blocks,
            &vars[0],
            &compacted.reindexed_extents,
        )
        .expect("encode v3 trimmed index");
        let mut vars2 = Vec::new();
        let _ = parse_v3_index_all(&out, 4096 + 128, |v| vars2.push(v)).expect("roundtrip");
        assert_eq!(vars2[0].fsverity_sha256, Some(verity_sha));
    }

    #[test]
    fn trim_v3_succeeds_under_tight_cgroup_where_uncompressed_size_exceeds_ceiling() {
        use microfat_stub_core::cgroup::DEFAULT_MIN_HEADROOM_BYTES;
        use microfat_stub_runtime::io::{bytes_to_cstr, open_nul_readonly};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::AsRawFd;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "microfat-trim-v3-streaming-budget-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let stub = b"STUB-HDR";
        let block_len = 64 * 1024usize;
        let block_data = vec![0xA5u8; block_len];
        let block_sha = FastSha256::digest(&block_data);

        // Reuse the 64 KiB block 1040 times -> 65 MiB uncompressed_size (> 64.5 MiB ceiling).
        let extent_count = 1040u32;
        let uncompressed_size = u64::from(extent_count) * (block_len as u64);
        let mut full_hasher = FastSha256::new();
        for _ in 0..extent_count {
            full_hasher.update(&block_data);
        }
        let orig_sha = full_hasher.finalize();

        let block_off = stub.len() as u64;
        let mut bundle = Vec::with_capacity(stub.len() + block_len);
        bundle.extend_from_slice(stub);
        bundle.extend_from_slice(&block_data);

        let mut raw_idx = Vec::new();
        crate::test_fixtures::push_v3_index_header(&mut raw_idx, b"demo", None);
        raw_idx.extend_from_slice(&1u32.to_le_bytes());
        crate::test_fixtures::push_v3_block(
            &mut raw_idx,
            block_off,
            block_len as u32,
            block_len as u32,
            V3BlockCodec::None,
            block_sha,
        );
        raw_idx.extend_from_slice(&1u32.to_le_bytes());
        raw_idx.push(2);
        raw_idx.extend_from_slice(b"v3");
        raw_idx.push(0);
        raw_idx.extend_from_slice(&uncompressed_size.to_le_bytes());
        raw_idx.extend_from_slice(&orig_sha);
        raw_idx.extend_from_slice(&0u32.to_le_bytes());
        raw_idx.extend_from_slice(&extent_count.to_le_bytes());
        for i in 0..extent_count {
            raw_idx.extend_from_slice(&0u32.to_le_bytes());
            raw_idx.extend_from_slice(&(u64::from(i) * (block_len as u64)).to_le_bytes());
            raw_idx.extend_from_slice(&(block_len as u32).to_le_bytes());
            raw_idx.push(0);
        }

        let src_path = dir.join("src-v3.fat");
        std::fs::write(&src_path, &bundle).unwrap();
        let src_c = bytes_to_cstr(src_path.as_os_str().as_bytes()).unwrap();
        let src_fd = open_nul_readonly(&src_c).unwrap();

        let mut vars = Vec::new();
        let parsed = parse_v3_index_all(&raw_idx, bundle.len() as u64, |v| vars.push(v)).unwrap();

        let tight_ceiling = DEFAULT_MIN_HEADROOM_BYTES + 512 * 1024;
        assert!(uncompressed_size > tight_ceiling as u64);
        let tight = CgroupLimits {
            version: 2,
            memory_limit: Some(tight_ceiling),
            memory_high: None,
            effective_memory_limit: Some(tight_ceiling),
            live_memfd_ceiling: Some(tight_ceiling),
            quota_us: 100_000,
            period_us: 100_000,
        };

        let out_path = dir.join("trimmed-v3.fat");
        let out_file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&out_path)
            .unwrap();

        trim_v3_to_fd_with_limits(
            src_fd.as_raw_fd(),
            None,
            bundle.len() as u64,
            &parsed,
            &vars[0],
            out_file.as_raw_fd(),
            Some(tight),
        )
        .expect("v3 trim must use streaming verification budget and succeed under tight ceiling");

        let trimmed = std::fs::read(&out_path).unwrap();
        assert_eq!(&trimmed[..stub.len()], stub);
        let tr_arr: [u8; TRAILER_SIZE] =
            trimmed[trimmed.len() - TRAILER_SIZE..].try_into().unwrap();
        let tr = microfat_stub_core::format_v3::parse_v3_trailer(trimmed.len() as u64, &tr_arr)
            .expect("valid v3 trailer");
        let mut trimmed_vars = Vec::new();
        let trimmed_parsed = parse_v3_index_all(
            &trimmed[tr.index_offset as usize..tr.index_offset as usize + tr.index_size],
            tr.index_offset,
            |v| trimmed_vars.push(v),
        )
        .expect("valid trimmed v3 index");
        assert_eq!(trimmed_parsed.block_count, 1);
        assert_eq!(trimmed_vars[0].uncompressed_size, uncompressed_size);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn trim_v2_computes_min_stub_size_across_unsorted_variants() {
        use microfat_stub_core::format::parse_v2_index_all;
        use microfat_stub_runtime::io::{bytes_to_cstr, open_nul_readonly};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::AsRawFd;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "microfat-trim-v2-unsorted-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let stub = b"SHORT-STUB";
        let payload_v1 = b"VARIANT-V1-PAYLOAD";
        let payload_v3 = b"VARIANT-V3-PAYLOAD";
        let v1_off = stub.len() as u64;
        let v3_off = v1_off + payload_v1.len() as u64;

        let mut bundle = Vec::new();
        bundle.extend_from_slice(stub);
        bundle.extend_from_slice(payload_v1);
        bundle.extend_from_slice(payload_v3);

        let src_path = dir.join("unsorted.fat");
        std::fs::write(&src_path, &bundle).unwrap();
        let src_c = bytes_to_cstr(src_path.as_os_str().as_bytes()).unwrap();
        let src_fd = open_nul_readonly(&src_c).unwrap();

        let header = V2Header {
            version: 2,
            app_name: b"app",
            target_os: b"linux",
            target_arch: b"amd64",
            created_unix: 100,
            dict: None,
            variant_count: 2,
        };
        let var_v3 = SelectedVariant {
            level: b"v3",
            offset: v3_off,
            compressed_size: payload_v3.len() as u64,
            uncompressed_size: payload_v3.len() as u64,
            sha256: FastSha256::digest(payload_v3),
            compression: Compression::None,
            rank: 3,
        };
        let var_v1 = SelectedVariant {
            level: b"v1",
            offset: v1_off,
            compressed_size: payload_v1.len() as u64,
            uncompressed_size: payload_v1.len() as u64,
            sha256: FastSha256::digest(payload_v1),
            compression: Compression::None,
            rank: 1,
        };
        // Deliberately pass variants unsorted (higher offset first).
        let unsorted_variants = [var_v3, var_v1];

        let out_path = dir.join("trimmed.fat");
        let out_file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&out_path)
            .unwrap();

        trim_v2_to_fd(
            src_fd.as_raw_fd(),
            None,
            bundle.len() as u64,
            &header,
            &unsorted_variants,
            &var_v3,
            out_file.as_raw_fd(),
        )
        .expect("trim_v2_to_fd should handle unsorted variant offsets");

        let trimmed = std::fs::read(&out_path).unwrap();
        assert_eq!(&trimmed[..stub.len()], stub);
        let tr_arr: [u8; TRAILER_SIZE] =
            trimmed[trimmed.len() - TRAILER_SIZE..].try_into().unwrap();
        let tr = microfat_stub_core::format::parse_trailer(trimmed.len() as u64, &tr_arr).unwrap();
        let mut out_vars = Vec::new();
        let _ = parse_v2_index_all(
            &trimmed[tr.index_offset as usize..tr.index_offset as usize + tr.index_size],
            tr.index_offset,
            |v| out_vars.push(v),
        )
        .unwrap();
        assert_eq!(out_vars.len(), 1);
        assert_eq!(out_vars[0].level, b"v3");
        assert_eq!(
            out_vars[0].offset, v1_off,
            "stub_size must be min offset across all variants, not all_variants[0].offset"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_v3_to_fd_with_limits_verifies_fsverity_sha256() {
        use microfat_stub_core::format_v3::parse_v3_index_all;
        use microfat_stub_runtime::fsverity::compute_fsverity_sha256;
        use microfat_stub_runtime::io::{bytes_to_cstr, open_nul_readonly};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::AsRawFd;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "microfat-optimize-verity-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let payload = b"#!/bin/sh\necho optimize-v3-fsverity-check\n";
        let orig_sha = FastSha256::digest(payload);
        let verity_sha = compute_fsverity_sha256(payload);

        let src_path = dir.join("src.bin");
        std::fs::write(&src_path, payload).unwrap();
        let src_c = bytes_to_cstr(src_path.as_os_str().as_bytes()).unwrap();
        let src_fd = open_nul_readonly(&src_c).unwrap();

        let raw_v3 = crate::test_fixtures::synthetic_v3_single_block_index(
            None,
            0,
            u32::try_from(payload.len()).unwrap(),
            orig_sha,
            b"v3",
            orig_sha,
        );
        let mut vars = Vec::new();
        let parsed = parse_v3_index_all(&raw_v3, payload.len() as u64, |v| vars.push(v)).unwrap();

        let mut good_var = vars[0];
        good_var.fsverity_sha256 = Some(verity_sha);
        let good_out_path = dir.join("good.elf");
        let good_out = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&good_out_path)
            .unwrap();
        extract_v3_to_fd_with_limits(
            src_fd.as_raw_fd(),
            None,
            &parsed,
            &good_var,
            good_out.as_raw_fd(),
            None,
        )
        .expect("matching fsverity_sha256 must pass optimize extraction");
        assert_eq!(std::fs::read(&good_out_path).unwrap(), payload);

        let mut bad_verity = verity_sha;
        bad_verity[0] ^= 0xff;
        let mut bad_var = vars[0];
        bad_var.fsverity_sha256 = Some(bad_verity);
        let bad_dest = dir.join("bad-dest.elf");
        let res = crate::lifecycle::execute_transaction(
            src_path.as_os_str().as_bytes(),
            src_fd.as_raw_fd(),
            bad_dest.as_os_str().as_bytes(),
            microfat_stub_core::lifecycle::PublicationIntent::CreateOnly,
            crate::lifecycle::LifecycleOptions::default(),
            |staged| {
                extract_v3_to_fd_with_limits(
                    src_fd.as_raw_fd(),
                    None,
                    &parsed,
                    &bad_var,
                    staged,
                    None,
                )
            },
        );
        let err = res.expect_err("corrupted fsverity_sha256 must fail optimize transaction");
        assert!(err.contains("fs-verity"), "unexpected error: {err}");
        assert!(!bad_dest.exists(), "failed optimize must not publish dest");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn encode_v3_trimmed_index_rejects_oversized_fields_and_missing_dict() {
        let raw_v3 = crate::test_fixtures::synthetic_v3_single_block_index(
            None, 0, 16, [0x11; 32], b"v1", [0x22; 32],
        );
        let mut vars = Vec::new();
        let parsed = parse_v3_index_all(&raw_v3, 64, |v| vars.push(v)).expect("valid synthetic v3");
        let blk = parsed.block_meta(0).unwrap();
        let var = vars[0];

        assert!(
            encode_v3_trimmed_index(&parsed, 0, true, 0, &[blk], &var, var.extents_bytes,).is_err()
        );

        let big_app = vec![b'a'; (u16::MAX as usize) + 1];
        let mut bad_app = parsed;
        bad_app.header.app_name = &big_app;
        assert!(
            encode_v3_trimmed_index(&bad_app, 0, false, 0, &[blk], &var, var.extents_bytes,)
                .is_err()
        );

        let big_u8 = vec![b'x'; (u8::MAX as usize) + 1];
        let mut bad_os = parsed;
        bad_os.header.target_os = &big_u8;
        assert!(
            encode_v3_trimmed_index(&bad_os, 0, false, 0, &[blk], &var, var.extents_bytes,)
                .is_err()
        );

        let mut bad_arch = parsed;
        bad_arch.header.target_arch = &big_u8;
        assert!(
            encode_v3_trimmed_index(&bad_arch, 0, false, 0, &[blk], &var, var.extents_bytes,)
                .is_err()
        );

        let mut bad_lvl = var;
        bad_lvl.level = &big_u8;
        assert!(
            encode_v3_trimmed_index(&parsed, 0, false, 0, &[blk], &bad_lvl, var.extents_bytes,)
                .is_err()
        );
    }
}
