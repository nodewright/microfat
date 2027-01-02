//! Format v2 EOF trailer and compact binary index parser matching `internal/format/format.go`.

use crate::microarch::{
    amd64_level_str, is_compatible_level, parse_level_rank, should_replace_variant_with_policy,
    HostCaps, SelectionPolicy, TargetArch,
};
use crate::sha256::{decode_hex_digest, Sha256};

pub const TRAILER_MAGIC: &[u8; 8] = b"\x00\xFA\x7FMICRO";
pub const TRAILER_SIZE: usize = 56;
pub const INDEX_MAGIC_V2: &[u8; 4] = b"\x00\xFAM2";
pub const FORMAT_VERSION_2: u16 = 2;

pub const MAX_INDEX_SIZE: u64 = 1024 * 1024;
pub const MAX_DICTIONARY_SIZE: u64 = 1024 * 1024;
pub const MAX_PAYLOAD_SIZE: u64 = 1024 * 1024 * 1024;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Compression {
    None,
    Lz4,
    Zstd,
}

impl Compression {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Lz4 => "lz4",
            Self::Zstd => "zstd",
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FormatError {
    TooSmall,
    InvalidMagic,
    InvalidIndexOffset,
    InvalidIndexSize,
    IndexChecksumMismatch,
    TruncatedIndex,
    UnsupportedVersion,
    TrailingBytes,
    InvalidDict,
    InvalidChecksum,
    DuplicateVariant,
    InvalidVariantBounds,
    OverlappingSegments,
    UnsupportedCompression,
    ZeroVariants,
    ArchMismatch,
    NoCompatibleVariant,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct TrailerInfo {
    pub index_offset: u64,
    pub index_size: usize,
    pub expected_index_sha256: [u8; 32],
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DictMeta {
    pub offset: u64,
    pub size: u64,
    pub id: u32,
    pub sha256: [u8; 32],
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SelectedVariant<'a> {
    pub level: &'a [u8],
    pub offset: u64,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub sha256: [u8; 32],
    pub compression: Compression,
    pub rank: u8,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ValidatedIndex<'a> {
    pub dict: Option<DictMeta>,
    pub selected: SelectedVariant<'a>,
    pub variant_count: usize,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct V2Header<'a> {
    pub version: u16,
    pub app_name: &'a [u8],
    pub target_os: &'a [u8],
    pub target_arch: &'a [u8],
    pub created_unix: i64,
    pub dict: Option<DictMeta>,
    pub variant_count: usize,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SegmentSpan {
    pub start: u64,
    pub end: u64,
}

#[inline]
pub const fn spans_overlap(a: SegmentSpan, b: SegmentSpan) -> bool {
    a.start < b.end && b.start < a.end
}

/// Validates dictionary metadata bounds (`dict_off_i >= 0`, `0 <= dict_size_i <= MAX_DICTIONARY_SIZE`,
/// `dict_off + dict_size <= index_offset` when non-empty) without overflow.
pub fn validate_dict_bounds(
    dict_off_i: i64,
    dict_size_i: i64,
    index_offset: u64,
) -> Result<Option<SegmentSpan>, FormatError> {
    if dict_off_i < 0 || dict_size_i < 0 {
        return Err(FormatError::InvalidDict);
    }
    let dict_off = dict_off_i as u64;
    let dict_size = dict_size_i as u64;
    if dict_size > MAX_DICTIONARY_SIZE {
        return Err(FormatError::InvalidDict);
    }
    if dict_size == 0 {
        return Ok(None);
    }
    let d_end = dict_off
        .checked_add(dict_size)
        .ok_or(FormatError::InvalidDict)?;
    if d_end > index_offset {
        return Err(FormatError::InvalidDict);
    }
    Ok(Some(SegmentSpan {
        start: dict_off,
        end: d_end,
    }))
}

/// Rejects non-zero dictionary offset, ID, or SHA-256 digest length when `dict_size_i == 0`.
#[inline]
pub const fn validate_zero_size_dict_metadata(
    dict_off_i: i64,
    dict_size_i: i64,
    dict_id: u32,
    dict_sha_len: usize,
) -> Result<(), FormatError> {
    if dict_size_i == 0 && (dict_off_i != 0 || dict_id != 0 || dict_sha_len != 0) {
        return Err(FormatError::InvalidDict);
    }
    Ok(())
}

/// Maps a canonical AMD64 (`1..=4`) or ARM64 (`80..=95`) rank to a unique bit in a `u32` mask.
#[inline]
pub const fn rank_bit_for_canonical_level(rank: u8) -> Option<u32> {
    match rank {
        1..=4 => Some(1u32 << (rank as u32)),
        80..=95 => Some(1u32 << ((rank - 80) as u32)),
        _ => None,
    }
}

/// Validates one variant's byte bounds and enforces monotonic segment ordering (`offset >= last_end`
/// when `has_prev` is true).
#[inline]
pub fn check_v2_monotonic_bounds(
    off_i: i64,
    comp_i: i64,
    uncomp_i: i64,
    index_offset: u64,
    has_prev: bool,
    last_end: u64,
) -> Result<SegmentSpan, FormatError> {
    let span = validate_variant_bounds(off_i, comp_i, uncomp_i, index_offset, None, &[])?;
    if has_prev && span.start < last_end {
        return Err(FormatError::OverlappingSegments);
    }
    Ok(span)
}

/// Validates one variant's byte bounds and checks disjointness against the optional dictionary
/// and all previously validated variant segments.
pub fn validate_variant_bounds(
    off_i: i64,
    comp_i: i64,
    uncomp_i: i64,
    index_offset: u64,
    dict_span: Option<SegmentSpan>,
    prev_spans: &[SegmentSpan],
) -> Result<SegmentSpan, FormatError> {
    if off_i < 0 || comp_i <= 0 || uncomp_i <= 0 {
        return Err(FormatError::InvalidVariantBounds);
    }
    let offset = off_i as u64;
    let compressed_size = comp_i as u64;
    let uncompressed_size = uncomp_i as u64;
    if uncompressed_size > MAX_PAYLOAD_SIZE {
        return Err(FormatError::InvalidVariantBounds);
    }
    let end = offset
        .checked_add(compressed_size)
        .ok_or(FormatError::InvalidVariantBounds)?;
    if end > index_offset {
        return Err(FormatError::InvalidVariantBounds);
    }
    let span = SegmentSpan { start: offset, end };
    if let Some(ds) = dict_span {
        if spans_overlap(span, ds) {
            return Err(FormatError::OverlappingSegments);
        }
    }
    for prev in prev_spans {
        if spans_overlap(span, *prev) {
            return Err(FormatError::OverlappingSegments);
        }
    }
    Ok(span)
}

/// Returns true iff `candidate_rank` is compatible with `host` and strictly better than `current_best`.
pub const fn should_replace_variant(
    current_best: Option<u8>,
    candidate_rank: u8,
    host: HostCaps,
) -> bool {
    if !is_compatible_level(host, candidate_rank) {
        return false;
    }
    match current_best {
        None => true,
        Some(b) => candidate_rank > b,
    }
}

/// Parses and validates the 56-byte Format v2 EOF trailer against file size.
pub fn parse_trailer(
    file_size: u64,
    trailer: &[u8; TRAILER_SIZE],
) -> Result<TrailerInfo, FormatError> {
    if file_size < TRAILER_SIZE as u64 {
        return Err(FormatError::TooSmall);
    }
    if &trailer[48..56] != TRAILER_MAGIC {
        return Err(FormatError::InvalidMagic);
    }
    let index_offset = u64::from_le_bytes([
        trailer[0], trailer[1], trailer[2], trailer[3], trailer[4], trailer[5], trailer[6],
        trailer[7],
    ]);
    let index_size_u64 = u64::from_le_bytes([
        trailer[8],
        trailer[9],
        trailer[10],
        trailer[11],
        trailer[12],
        trailer[13],
        trailer[14],
        trailer[15],
    ]);
    if index_size_u64 == 0 || index_size_u64 > MAX_INDEX_SIZE {
        return Err(FormatError::InvalidIndexSize);
    }
    let trailer_off = file_size - TRAILER_SIZE as u64;
    if index_offset > trailer_off {
        return Err(FormatError::InvalidIndexOffset);
    }
    let end = index_offset
        .checked_add(index_size_u64)
        .ok_or(FormatError::InvalidIndexOffset)?;
    if end != trailer_off {
        return Err(FormatError::InvalidIndexOffset);
    }
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&trailer[16..48]);
    Ok(TrailerInfo {
        index_offset,
        index_size: index_size_u64 as usize,
        expected_index_sha256: hash,
    })
}

/// Verifies index digest against trailer SHA-256 and delegates to full structural validation.
pub fn verify_and_select_v2<'a>(
    trailer: &TrailerInfo,
    index_bytes: &'a [u8],
    host: HostCaps,
) -> Result<ValidatedIndex<'a>, FormatError> {
    if index_bytes.len() != trailer.index_size {
        return Err(FormatError::InvalidIndexSize);
    }
    let actual = Sha256::digest(index_bytes);
    if actual != trailer.expected_index_sha256 {
        return Err(FormatError::IndexChecksumMismatch);
    }
    parse_and_select_v2_index(
        index_bytes,
        trailer.index_offset,
        host.expected_arch_bytes(),
        host,
    )
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], FormatError> {
        let end = self.pos.checked_add(n).ok_or(FormatError::TruncatedIndex)?;
        if end > self.data.len() {
            return Err(FormatError::TruncatedIndex);
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, FormatError> {
        Ok(self.take(1)?[0])
    }

    fn u16_le(&mut self) -> Result<u16, FormatError> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn u32_le(&mut self) -> Result<u32, FormatError> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn i64_le(&mut self) -> Result<i64, FormatError> {
        let s = self.take(8)?;
        Ok(i64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }
}

fn decode_one_variant<'a>(
    cur: &mut Cursor<'a>,
    index_offset: u64,
    has_prev: bool,
    last_end: u64,
    arch: TargetArch,
) -> Result<(SelectedVariant<'a>, SegmentSpan, u32), FormatError> {
    let lvl_len = cur.u8()? as usize;
    let level = cur.take(lvl_len)?;
    let rank = parse_level_rank(arch, level);
    let Some(rank_bit) = rank_bit_for_canonical_level(rank) else {
        return Err(FormatError::InvalidVariantBounds);
    };
    let off_i = cur.i64_le()?;
    let comp_i = cur.i64_le()?;
    let uncomp_i = cur.i64_le()?;
    let span =
        check_v2_monotonic_bounds(off_i, comp_i, uncomp_i, index_offset, has_prev, last_end)?;
    let offset = off_i as u64;
    let compressed_size = comp_i as u64;
    let uncompressed_size = uncomp_i as u64;

    let sha_len = cur.u8()? as usize;
    let sha_ascii = cur.take(sha_len)?;
    let sha256 = decode_hex_digest(sha_ascii).ok_or(FormatError::InvalidChecksum)?;

    let comp_len = cur.u8()? as usize;
    let comp_bytes = cur.take(comp_len)?;
    let compression = match comp_bytes {
        b"" | b"zstd" => Compression::Zstd,
        b"lz4" => Compression::Lz4,
        b"none" => Compression::None,
        _ => return Err(FormatError::UnsupportedCompression),
    };

    Ok((
        SelectedVariant {
            level,
            offset,
            compressed_size,
            uncompressed_size,
            sha256,
            compression,
            rank,
        },
        span,
        rank_bit,
    ))
}

/// Parses a Format v2 compact binary index, validates bounds & pairwise segment disjointness
/// without heap allocation, rejects trailing bytes, and selects the optimal compatible variant.
pub fn parse_and_select_v2_index<'a>(
    index_bytes: &'a [u8],
    index_offset: u64,
    expected_arch: &[u8],
    host: HostCaps,
) -> Result<ValidatedIndex<'a>, FormatError> {
    parse_and_select_v2_index_with_policy(
        index_bytes,
        index_offset,
        expected_arch,
        host,
        &SelectionPolicy::default_none(),
    )
}

fn parse_v2_index_internal<'a, F: FnMut(SelectedVariant<'a>)>(
    index_bytes: &'a [u8],
    index_offset: u64,
    expected_arch: &[u8],
    rank_arch_opt: Option<TargetArch>,
    mut on_variant: F,
) -> Result<V2Header<'a>, FormatError> {
    let mut cur = Cursor {
        data: index_bytes,
        pos: 0,
    };
    if cur.take(4)? != INDEX_MAGIC_V2 {
        return Err(FormatError::InvalidMagic);
    }
    let version = cur.u16_le()?;
    if version != FORMAT_VERSION_2 {
        return Err(FormatError::UnsupportedVersion);
    }
    let created_unix = cur.i64_le()?;
    let dict_off_i = cur.i64_le()?;
    let dict_size_i = cur.i64_le()?;
    let dict_id = cur.u32_le()?;

    let dict_span = validate_dict_bounds(dict_off_i, dict_size_i, index_offset)?;

    let dict_sha_len = cur.u8()? as usize;
    let dict_sha_ascii = cur.take(dict_sha_len)?;
    validate_zero_size_dict_metadata(dict_off_i, dict_size_i, dict_id, dict_sha_len)?;

    let dict = if let Some(ds) = dict_span {
        let d_hash = decode_hex_digest(dict_sha_ascii).ok_or(FormatError::InvalidChecksum)?;
        Some(DictMeta {
            offset: ds.start,
            size: ds.end - ds.start,
            id: dict_id,
            sha256: d_hash,
        })
    } else {
        None
    };

    let os_len = cur.u8()? as usize;
    let target_os = cur.take(os_len)?;
    let arch_len = cur.u8()? as usize;
    let target_arch = cur.take(arch_len)?;
    let parsed_arch = match target_arch {
        b"amd64" => TargetArch::Amd64,
        b"arm64" => TargetArch::Arm64,
        _ => return Err(FormatError::ArchMismatch),
    };
    if !expected_arch.is_empty() && target_arch != expected_arch {
        return Err(FormatError::ArchMismatch);
    }
    let app_len = cur.u16_le()? as usize;
    let app_name = cur.take(app_len)?;
    let variant_count = cur.u16_le()? as usize;
    if variant_count == 0 {
        return Err(FormatError::ZeroVariants);
    }

    let rank_arch = rank_arch_opt.unwrap_or(parsed_arch);
    let mut last_end = dict_span.map_or(0, |d| d.end);
    let mut has_prev = dict_span.is_some();
    let mut seen_ranks_mask: u32 = 0;

    for _ in 0..variant_count {
        let (cand, span, rank_bit) =
            decode_one_variant(&mut cur, index_offset, has_prev, last_end, rank_arch)?;
        if (seen_ranks_mask & rank_bit) != 0 {
            return Err(FormatError::DuplicateVariant);
        }
        seen_ranks_mask |= rank_bit;
        last_end = span.end;
        has_prev = true;
        on_variant(cand);
    }

    if cur.pos != index_bytes.len() {
        return Err(FormatError::TrailingBytes);
    }

    Ok(V2Header {
        version,
        app_name,
        target_os,
        target_arch,
        created_unix,
        dict,
        variant_count,
    })
}

/// Parses and validates a Format v2 binary index, streaming every decoded variant to `on_variant`
/// without requiring host-arch match or a compatible variant (for `--microfat:info`/`help`/`prewarm`).
pub fn parse_v2_index_all<'a, F: FnMut(SelectedVariant<'a>)>(
    index_bytes: &'a [u8],
    index_offset: u64,
    on_variant: F,
) -> Result<V2Header<'a>, FormatError> {
    parse_v2_index_internal(index_bytes, index_offset, b"", None, on_variant)
}

/// Selects the optimal compatible Format v2 variant from an already parsed variant slice.
pub fn select_v2_variant<'a>(
    target_arch: &[u8],
    variants: &[SelectedVariant<'a>],
    host: HostCaps,
    policy: &SelectionPolicy,
) -> Result<SelectedVariant<'a>, FormatError> {
    match host {
        HostCaps::Amd64(r) if amd64_level_str(r).is_none() => {
            return Err(FormatError::NoCompatibleVariant);
        }
        HostCaps::Arm64(0) => return Err(FormatError::NoCompatibleVariant),
        _ => {}
    }
    if target_arch != host.expected_arch_bytes() {
        return Err(FormatError::ArchMismatch);
    }
    let mut best: Option<SelectedVariant<'a>> = None;
    for &cand in variants {
        if should_replace_variant_with_policy(best.map(|b| b.rank), cand.rank, host, policy) {
            best = Some(cand);
        }
    }
    best.ok_or(FormatError::NoCompatibleVariant)
}

/// Parses a Format v2 compact binary index and applies explicit `SelectionPolicy` overrides
/// while preserving strict host CPU compatibility (SIGILL-freedom) and segment disjointness.
pub fn parse_and_select_v2_index_with_policy<'a>(
    index_bytes: &'a [u8],
    index_offset: u64,
    expected_arch: &[u8],
    host: HostCaps,
    policy: &SelectionPolicy,
) -> Result<ValidatedIndex<'a>, FormatError> {
    match host {
        HostCaps::Amd64(r) if amd64_level_str(r).is_none() => {
            return Err(FormatError::NoCompatibleVariant);
        }
        HostCaps::Arm64(0) => return Err(FormatError::NoCompatibleVariant),
        _ => {}
    }
    let mut best: Option<SelectedVariant<'a>> = None;
    let hdr = parse_v2_index_internal(
        index_bytes,
        index_offset,
        expected_arch,
        Some(host.target_arch()),
        |cand| {
            if should_replace_variant_with_policy(best.map(|b| b.rank), cand.rank, host, policy) {
                best = Some(cand);
            }
        },
    )?;
    let selected = best.ok_or(FormatError::NoCompatibleVariant)?;
    Ok(ValidatedIndex {
        dict: hdr.dict,
        selected,
        variant_count: hdr.variant_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::microarch::{ARM_LVL_V8_0, ARM_LVL_V8_5, ARM_LVL_V9_0};
    use crate::sha256::encode_hex_lower;

    type TestVariantSpec<'a> = (&'a [u8], i64, i64, i64, &'a [u8]);

    fn build_valid_index(target_arch: &[u8], variants: &[TestVariantSpec<'_>]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(INDEX_MAGIC_V2);
        out.extend_from_slice(&FORMAT_VERSION_2.to_le_bytes());
        out.extend_from_slice(&(-42i64).to_le_bytes()); // negative CreatedUnix allowed
        out.extend_from_slice(&0i64.to_le_bytes());
        out.extend_from_slice(&0i64.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.push(0); // dict sha len
        out.push(5);
        out.extend_from_slice(b"linux");
        out.push(target_arch.len() as u8);
        out.extend_from_slice(target_arch);
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(b"demo");
        out.extend_from_slice(&(variants.len() as u16).to_le_bytes());

        let fake_hash = encode_hex_lower(&Sha256::digest(b"payload"));
        for &(lvl, off, comp, uncomp, codec) in variants {
            out.push(lvl.len() as u8);
            out.extend_from_slice(lvl);
            out.extend_from_slice(&off.to_le_bytes());
            out.extend_from_slice(&comp.to_le_bytes());
            out.extend_from_slice(&uncomp.to_le_bytes());
            out.push(64);
            out.extend_from_slice(&fake_hash);
            out.push(codec.len() as u8);
            out.extend_from_slice(codec);
        }
        out
    }

    #[test]
    fn parses_valid_and_selects_highest_compatible() {
        let idx = build_valid_index(
            b"amd64",
            &[
                (b"v1", 1000, 100, 200, b"zstd"),
                (b"v2", 1100, 100, 200, b"lz4"),
                (b"v4", 1200, 100, 200, b"none"),
            ],
        );
        let mut trailer = [0u8; TRAILER_SIZE];
        trailer[0..8].copy_from_slice(&2000u64.to_le_bytes());
        trailer[8..16].copy_from_slice(&(idx.len() as u64).to_le_bytes());
        trailer[16..48].copy_from_slice(&Sha256::digest(&idx));
        trailer[48..56].copy_from_slice(TRAILER_MAGIC);

        let t = parse_trailer(2000 + idx.len() as u64 + TRAILER_SIZE as u64, &trailer).unwrap();
        let parsed = verify_and_select_v2(&t, &idx, HostCaps::Amd64(3)).unwrap();
        assert_eq!(parsed.selected.level, b"v2");
        assert_eq!(parsed.selected.compression, Compression::Lz4);
        assert_eq!(parsed.variant_count, 3);
    }

    #[test]
    fn parses_arm64_and_respects_non_linear_dag() {
        // Host supports v8.0, v8.5, and v9.0, but NOT v8.6 or v9.1.
        let host = HostCaps::Arm64(ARM_LVL_V8_0 | ARM_LVL_V8_5 | ARM_LVL_V9_0);
        let idx = build_valid_index(
            b"arm64",
            &[
                (b"v8.0", 1000, 100, 200, b"none"),
                (b"v8.6", 1100, 100, 200, b"zstd"),
                (b"v9.0", 1200, 100, 200, b"lz4"),
                (b"v9.1", 1300, 100, 200, b"zstd"),
            ],
        );
        let parsed = parse_and_select_v2_index(&idx, 2000, b"arm64", host).unwrap();
        assert_eq!(parsed.selected.level, b"v9.0");

        let idx_no_90 = build_valid_index(
            b"arm64",
            &[
                (b"v8.5", 1000, 100, 200, b"none"),
                (b"v8.6", 1100, 100, 200, b"zstd"),
                (b"v9.1", 1200, 100, 200, b"zstd"),
            ],
        );
        let parsed_fallback = parse_and_select_v2_index(&idx_no_90, 2000, b"arm64", host).unwrap();
        assert_eq!(parsed_fallback.selected.level, b"v8.5");
    }

    #[test]
    fn rejects_trailing_bytes_and_overlaps() {
        let mut idx = build_valid_index(
            b"amd64",
            &[
                (b"v1", 1000, 150, 200, b"zstd"),
                (b"v2", 1100, 100, 200, b"zstd"),
            ],
        );
        assert_eq!(
            parse_and_select_v2_index(&idx, 2000, b"amd64", HostCaps::Amd64(2)),
            Err(FormatError::OverlappingSegments)
        );

        idx = build_valid_index(b"amd64", &[(b"v1", 1000, 100, 200, b"")]);
        idx.push(0x99);
        assert_eq!(
            parse_and_select_v2_index(&idx, 2000, b"amd64", HostCaps::Amd64(2)),
            Err(FormatError::TrailingBytes)
        );
    }

    #[test]
    fn enforces_selection_policy_overrides() {
        let idx = build_valid_index(
            b"amd64",
            &[
                (b"v1", 1000, 100, 200, b"zstd"),
                (b"v2", 1100, 100, 200, b"zstd"),
                (b"v3", 1200, 100, 200, b"zstd"),
                (b"v4", 1300, 100, 200, b"zstd"),
            ],
        );
        let host = HostCaps::Amd64(3);

        let p_force = SelectionPolicy {
            force_rank: Some(1),
            ..SelectionPolicy::default_none()
        };
        assert_eq!(
            parse_and_select_v2_index_with_policy(&idx, 2000, b"amd64", host, &p_force)
                .unwrap()
                .selected
                .level,
            b"v1"
        );

        let p_force_unsafe = SelectionPolicy {
            force_rank: Some(4),
            ..SelectionPolicy::default_none()
        };
        assert_eq!(
            parse_and_select_v2_index_with_policy(&idx, 2000, b"amd64", host, &p_force_unsafe),
            Err(FormatError::NoCompatibleVariant)
        );

        let mut p_dis = SelectionPolicy {
            max_rank: Some(3),
            ..SelectionPolicy::default_none()
        };
        p_dis.push_disabled(3);
        assert_eq!(
            parse_and_select_v2_index_with_policy(&idx, 2000, b"amd64", host, &p_dis)
                .unwrap()
                .selected
                .level,
            b"v2"
        );
    }

    #[test]
    fn covers_bounds_trailer_and_many_variants_errors() {
        assert_eq!(
            validate_dict_bounds(-1, 0, 100),
            Err(FormatError::InvalidDict)
        );
        assert_eq!(
            validate_dict_bounds(0, -1, 100),
            Err(FormatError::InvalidDict)
        );
        assert_eq!(
            validate_dict_bounds(0, (MAX_DICTIONARY_SIZE + 1) as i64, 10_000_000),
            Err(FormatError::InvalidDict)
        );
        assert_eq!(
            validate_dict_bounds(95, 10, 100),
            Err(FormatError::InvalidDict)
        );

        let dspan = validate_dict_bounds(10, 20, 100).unwrap();
        assert_eq!(
            validate_variant_bounds(-1, 1, 1, 100, None, &[]),
            Err(FormatError::InvalidVariantBounds)
        );
        assert_eq!(
            validate_variant_bounds(10, 1, (MAX_PAYLOAD_SIZE + 1) as i64, 100, None, &[]),
            Err(FormatError::InvalidVariantBounds)
        );
        assert_eq!(
            validate_variant_bounds(95, 10, 10, 100, None, &[]),
            Err(FormatError::InvalidVariantBounds)
        );
        let v_span = validate_variant_bounds(10, 10, 10, 100, None, &[]).unwrap();
        assert_eq!(
            validate_variant_bounds(15, 10, 10, 100, dspan, &[]),
            Err(FormatError::OverlappingSegments)
        );
        assert_eq!(
            validate_variant_bounds(15, 10, 10, 100, None, &[v_span]),
            Err(FormatError::OverlappingSegments)
        );

        assert!(!should_replace_variant(None, 4, HostCaps::Amd64(2)));
        assert!(should_replace_variant(Some(1), 2, HostCaps::Amd64(3)));

        let mut trailer = [0u8; TRAILER_SIZE];
        assert_eq!(parse_trailer(10, &trailer), Err(FormatError::TooSmall));
        assert_eq!(parse_trailer(100, &trailer), Err(FormatError::InvalidMagic));
        trailer[48..56].copy_from_slice(TRAILER_MAGIC);
        assert_eq!(
            parse_trailer(100, &trailer),
            Err(FormatError::InvalidIndexSize)
        );
        trailer[8..16].copy_from_slice(&10u64.to_le_bytes());
        trailer[0..8].copy_from_slice(&90u64.to_le_bytes());
        assert_eq!(
            parse_trailer(100, &trailer),
            Err(FormatError::InvalidIndexOffset)
        );
        trailer[0..8].copy_from_slice(&10u64.to_le_bytes());
        assert_eq!(
            parse_trailer(100, &trailer),
            Err(FormatError::InvalidIndexOffset)
        );
        let info = TrailerInfo {
            index_offset: 2000,
            index_size: 4,
            expected_index_sha256: [0u8; 32],
        };
        assert_eq!(
            verify_and_select_v2(&info, b"12", HostCaps::Amd64(1)),
            Err(FormatError::InvalidIndexSize)
        );
        assert_eq!(
            verify_and_select_v2(&info, b"1234", HostCaps::Amd64(1)),
            Err(FormatError::IndexChecksumMismatch)
        );

        assert_eq!(
            parse_and_select_v2_index(&[], 100, b"amd64", HostCaps::Amd64(0)),
            Err(FormatError::NoCompatibleVariant)
        );
        assert_eq!(
            parse_and_select_v2_index(&[], 100, b"arm64", HostCaps::Arm64(0)),
            Err(FormatError::NoCompatibleVariant)
        );
        assert_eq!(
            parse_and_select_v2_index(&[0; 4], 100, b"amd64", HostCaps::Amd64(1)),
            Err(FormatError::InvalidMagic)
        );

        let mut bad_ver = build_valid_index(b"amd64", &[(b"v1", 1000, 10, 10, b"zstd")]);
        bad_ver[4] = 9;
        assert_eq!(
            parse_and_select_v2_index(&bad_ver, 2000, b"amd64", HostCaps::Amd64(1)),
            Err(FormatError::UnsupportedVersion)
        );

        let arch_idx = build_valid_index(b"arm64", &[(b"v8.0", 1000, 10, 10, b"zstd")]);
        assert_eq!(
            parse_and_select_v2_index(&arch_idx, 2000, b"amd64", HostCaps::Amd64(1)),
            Err(FormatError::ArchMismatch)
        );
        let zero_idx = build_valid_index(b"amd64", &[]);
        assert_eq!(
            parse_and_select_v2_index(&zero_idx, 2000, b"amd64", HostCaps::Amd64(1)),
            Err(FormatError::ZeroVariants)
        );
        let empty_lvl = build_valid_index(b"amd64", &[(b"", 1000, 10, 10, b"zstd")]);
        assert_eq!(
            parse_and_select_v2_index(&empty_lvl, 2000, b"amd64", HostCaps::Amd64(1)),
            Err(FormatError::InvalidVariantBounds)
        );
        let bad_comp = build_valid_index(b"amd64", &[(b"v1", 1000, 10, 10, b"brotli")]);
        assert_eq!(
            parse_and_select_v2_index(&bad_comp, 2000, b"amd64", HostCaps::Amd64(1)),
            Err(FormatError::UnsupportedCompression)
        );

        // Dictionary metadata path
        let mut dict_idx = Vec::new();
        dict_idx.extend_from_slice(INDEX_MAGIC_V2);
        dict_idx.extend_from_slice(&FORMAT_VERSION_2.to_le_bytes());
        dict_idx.extend_from_slice(&0i64.to_le_bytes());
        dict_idx.extend_from_slice(&500i64.to_le_bytes());
        dict_idx.extend_from_slice(&100i64.to_le_bytes());
        dict_idx.extend_from_slice(&7u32.to_le_bytes());
        dict_idx.push(64);
        dict_idx.extend_from_slice(&encode_hex_lower(&Sha256::digest(b"dict")));
        dict_idx.push(5);
        dict_idx.extend_from_slice(b"linux");
        dict_idx.push(5);
        dict_idx.extend_from_slice(b"amd64");
        dict_idx.extend_from_slice(&4u16.to_le_bytes());
        dict_idx.extend_from_slice(b"demo");
        dict_idx.extend_from_slice(&1u16.to_le_bytes());
        dict_idx.push(2);
        dict_idx.extend_from_slice(b"v1");
        dict_idx.extend_from_slice(&600i64.to_le_bytes());
        dict_idx.extend_from_slice(&50i64.to_le_bytes());
        dict_idx.extend_from_slice(&100i64.to_le_bytes());
        dict_idx.push(64);
        dict_idx.extend_from_slice(&encode_hex_lower(&Sha256::digest(b"p")));
        dict_idx.push(4);
        dict_idx.extend_from_slice(b"zstd");
        let parsed_dict =
            parse_and_select_v2_index(&dict_idx, 2000, b"amd64", HostCaps::Amd64(1)).unwrap();
        assert_eq!(parsed_dict.dict.unwrap().id, 7);

        // Up to 16 distinct canonical ARM64 levels are accepted cleanly in monotonic order.
        let arm_levels: [&[u8]; 16] = [
            b"v8.0", b"v8.1", b"v8.2", b"v8.3", b"v8.4", b"v8.5", b"v8.6", b"v8.7", b"v8.8",
            b"v8.9", b"v9.0", b"v9.1", b"v9.2", b"v9.3", b"v9.4", b"v9.5",
        ];
        let mut arm_specs: Vec<TestVariantSpec<'_>> = Vec::new();
        for (k, lvl) in arm_levels.iter().enumerate() {
            arm_specs.push((lvl, 100 + (k as i64) * 10, 5, 10, b"zstd"));
        }
        let many_arm = build_valid_index(b"arm64", &arm_specs);
        assert_eq!(
            parse_and_select_v2_index(
                &many_arm,
                5000,
                b"arm64",
                HostCaps::Arm64(ARM_LVL_V8_0 | ARM_LVL_V8_5 | ARM_LVL_V9_0),
            )
            .unwrap()
            .variant_count,
            16
        );
        // Non-monotonic segment ordering (later variant before earlier variant) fails closed.
        arm_specs.swap(14, 15);
        let non_monotonic = build_valid_index(b"arm64", &arm_specs);
        assert_eq!(
            parse_and_select_v2_index(
                &non_monotonic,
                5000,
                b"arm64",
                HostCaps::Arm64(ARM_LVL_V8_0),
            ),
            Err(FormatError::OverlappingSegments)
        );
    }

    #[test]
    fn rejects_duplicates_noncanonical_levels_unknown_arch_and_zero_dict_metadata() {
        assert!(rank_bit_for_canonical_level(0).is_none());
        assert!(rank_bit_for_canonical_level(1).is_some());
        assert!(rank_bit_for_canonical_level(80).is_some());

        // 1. Duplicate canonical variant ranks fail in both parse_and_select_v2_index and parse_v2_index_all.
        let dup_amd = build_valid_index(
            b"amd64",
            &[(b"v1", 100, 10, 20, b"zstd"), (b"v1", 120, 10, 20, b"zstd")],
        );
        assert_eq!(
            parse_and_select_v2_index(&dup_amd, 500, b"amd64", HostCaps::Amd64(1)),
            Err(FormatError::DuplicateVariant)
        );
        assert_eq!(
            parse_v2_index_all(&dup_amd, 500, |_| {}),
            Err(FormatError::DuplicateVariant)
        );

        let dup_arm = build_valid_index(
            b"arm64",
            &[
                (b"v8.0", 100, 10, 20, b"zstd"),
                (b"v8.0", 120, 10, 20, b"zstd"),
            ],
        );
        assert_eq!(
            parse_v2_index_all(&dup_arm, 500, |_| {}),
            Err(FormatError::DuplicateVariant)
        );

        // 2. Non-canonical or unknown variant levels (`rank == 0`) fail closed.
        for bad_lvl in [b"amd64_v3".as_slice(), b"V3", b"v5", b"v8.0-extra"] {
            let non_canon = build_valid_index(b"amd64", &[(bad_lvl, 100, 10, 20, b"zstd")]);
            assert_eq!(
                parse_v2_index_all(&non_canon, 500, |_| {}),
                Err(FormatError::InvalidVariantBounds)
            );
            assert_eq!(
                parse_and_select_v2_index(&non_canon, 500, b"amd64", HostCaps::Amd64(4)),
                Err(FormatError::InvalidVariantBounds)
            );
        }

        // 3. Unrecognized target_arch fails before variant decoding in both parse_v2_index_all and select.
        let bad_arch = build_valid_index(b"riscv64", &[(b"v1", 100, 10, 20, b"zstd")]);
        assert_eq!(
            parse_v2_index_all(&bad_arch, 500, |_| {}),
            Err(FormatError::ArchMismatch)
        );
        assert_eq!(
            parse_and_select_v2_index(&bad_arch, 500, b"amd64", HostCaps::Amd64(1)),
            Err(FormatError::ArchMismatch)
        );

        // 4. Zero-size dictionary with non-zero offset, ID, or SHA-256 fails closed.
        let base = build_valid_index(b"amd64", &[(b"v1", 100, 10, 20, b"zstd")]);
        // dict_off at bytes 14..22
        let mut nonzero_off = base.clone();
        nonzero_off[14..22].copy_from_slice(&50u64.to_le_bytes());
        assert_eq!(
            parse_v2_index_all(&nonzero_off, 500, |_| {}),
            Err(FormatError::InvalidDict)
        );
        // dict_id at bytes 30..34
        let mut nonzero_id = base.clone();
        nonzero_id[30..34].copy_from_slice(&7u32.to_le_bytes());
        assert_eq!(
            parse_v2_index_all(&nonzero_id, 500, |_| {}),
            Err(FormatError::InvalidDict)
        );
        // dict_sha_len at byte 34 (insert 1-byte SHA with dict_size == 0)
        let mut nonzero_sha = Vec::new();
        nonzero_sha.extend_from_slice(&base[..34]);
        nonzero_sha.push(1);
        nonzero_sha.push(b'a');
        nonzero_sha.extend_from_slice(&base[35..]);
        assert_eq!(
            parse_v2_index_all(&nonzero_sha, 500, |_| {}),
            Err(FormatError::InvalidDict)
        );

        // 5. Variant placed before non-empty dictionary (non-monotonic relative to dict end) fails closed.
        let mut dict_before_var = Vec::new();
        dict_before_var.extend_from_slice(INDEX_MAGIC_V2);
        dict_before_var.extend_from_slice(&FORMAT_VERSION_2.to_le_bytes());
        dict_before_var.extend_from_slice(&0i64.to_le_bytes());
        dict_before_var.extend_from_slice(&500i64.to_le_bytes());
        dict_before_var.extend_from_slice(&100i64.to_le_bytes());
        dict_before_var.extend_from_slice(&1u32.to_le_bytes());
        dict_before_var.push(64);
        dict_before_var.extend_from_slice(&encode_hex_lower(&Sha256::digest(b"dict")));
        dict_before_var.push(5);
        dict_before_var.extend_from_slice(b"linux");
        dict_before_var.push(5);
        dict_before_var.extend_from_slice(b"amd64");
        dict_before_var.extend_from_slice(&4u16.to_le_bytes());
        dict_before_var.extend_from_slice(b"demo");
        dict_before_var.extend_from_slice(&1u16.to_le_bytes());
        dict_before_var.push(2);
        dict_before_var.extend_from_slice(b"v1");
        dict_before_var.extend_from_slice(&200i64.to_le_bytes()); // < dict end (600)
        dict_before_var.extend_from_slice(&50i64.to_le_bytes());
        dict_before_var.extend_from_slice(&100i64.to_le_bytes());
        dict_before_var.push(64);
        dict_before_var.extend_from_slice(&encode_hex_lower(&Sha256::digest(b"p")));
        dict_before_var.push(4);
        dict_before_var.extend_from_slice(b"zstd");
        assert_eq!(
            parse_v2_index_all(&dict_before_var, 2000, |_| {}),
            Err(FormatError::OverlappingSegments)
        );
    }

    #[test]
    fn parses_all_variants_and_selects_independently() {
        assert_eq!(Compression::None.as_str(), "none");
        assert_eq!(Compression::Lz4.as_str(), "lz4");
        assert_eq!(Compression::Zstd.as_str(), "zstd");

        let raw = build_valid_index(
            b"amd64",
            &[(b"v1", 100, 20, 40, b"lz4"), (b"v3", 120, 20, 40, b"none")],
        );
        let mut all = Vec::new();
        let hdr = parse_v2_index_all(&raw, 1000, |v| all.push(v)).unwrap();
        assert_eq!(hdr.target_arch, b"amd64");
        assert_eq!(hdr.variant_count, 2);
        assert_eq!(all.len(), 2);

        let sel = select_v2_variant(
            hdr.target_arch,
            &all,
            HostCaps::Amd64(3),
            &SelectionPolicy::default_none(),
        )
        .unwrap();
        assert_eq!(sel.level, b"v3");
        assert_eq!(
            select_v2_variant(
                hdr.target_arch,
                &all,
                HostCaps::Arm64(1),
                &SelectionPolicy::default_none()
            ),
            Err(FormatError::ArchMismatch)
        );
        assert_eq!(
            select_v2_variant(
                hdr.target_arch,
                &all,
                HostCaps::Amd64(0),
                &SelectionPolicy::default_none()
            ),
            Err(FormatError::NoCompatibleVariant)
        );
        assert_eq!(
            select_v2_variant(
                hdr.target_arch,
                &all,
                HostCaps::Arm64(0),
                &SelectionPolicy::default_none()
            ),
            Err(FormatError::NoCompatibleVariant)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn verify_trailer_never_panics_and_enforces_exact_layout() {
        let file_size: u64 = kani::any();
        let trailer: [u8; TRAILER_SIZE] = kani::any();
        if let Ok(info) = parse_trailer(file_size, &trailer) {
            assert!(file_size >= TRAILER_SIZE as u64);
            assert!(info.index_size >= 1 && info.index_size as u64 <= MAX_INDEX_SIZE);
            assert_eq!(
                info.index_offset + info.index_size as u64,
                file_size - TRAILER_SIZE as u64
            );
        }
    }

    #[kani::proof]
    #[kani::unwind(34)]
    fn verify_decode_hex_digest_no_panic() {
        let raw: [u8; 64] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 64);
        let res = decode_hex_digest(&raw[..len]);
        assert_eq!(res.is_some(), len == 64 && res.is_some());
        if len != 64 {
            assert!(res.is_none());
        }
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn verify_cursor_primitives_safe() {
        let buf: [u8; 64] = kani::any();
        let len: usize = kani::any();
        let take_n: usize = kani::any();
        kani::assume(len <= 64);

        let mut cur = Cursor {
            data: &buf[..len],
            pos: 0,
        };
        let _ = cur.take(take_n);
        let _ = cur.u8();
        let _ = cur.u16_le();
        let _ = cur.u32_le();
        let _ = cur.i64_le();
        assert!(cur.pos <= len);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn verify_segment_bounds_disjointness_and_selection() {
        let index_offset: u64 = kani::any();
        let dict_off: i64 = kani::any();
        let dict_size: i64 = kani::any();
        let is_arm64: bool = kani::any();
        let host = if is_arm64 {
            let mask: u16 = kani::any();
            HostCaps::Arm64(mask)
        } else {
            let host_rank: u8 = kani::any();
            kani::assume((1..=4).contains(&host_rank));
            HostCaps::Amd64(host_rank)
        };

        let dict_res = validate_dict_bounds(dict_off, dict_size, index_offset);
        if let Ok(dict_span) = dict_res {
            if let Some(ds) = dict_span {
                assert!(ds.start < ds.end && ds.end <= index_offset);
                assert!(ds.end - ds.start <= MAX_DICTIONARY_SIZE);
            }

            let count: usize = kani::any();
            kani::assume((1..=4).contains(&count));

            let mut spans = [SegmentSpan { start: 0, end: 0 }; 4];
            let mut ranks = [0u8; 4];
            let mut best_rank: Option<u8> = None;

            for i in 0..count {
                let off_i: i64 = kani::any();
                let comp_i: i64 = kani::any();
                let uncomp_i: i64 = kani::any();
                let cand_rank: u8 = kani::any();

                let span = match validate_variant_bounds(
                    off_i,
                    comp_i,
                    uncomp_i,
                    index_offset,
                    dict_span,
                    &spans[..i],
                ) {
                    Ok(s) => s,
                    Err(_) => return,
                };
                assert!(span.start < span.end && span.end <= index_offset);
                if let Some(ds) = dict_span {
                    assert!(!spans_overlap(span, ds));
                }
                for prev in &spans[..i] {
                    assert!(!spans_overlap(span, *prev));
                }
                spans[i] = span;
                ranks[i] = cand_rank;
                if should_replace_variant(best_rank, cand_rank, host) {
                    best_rank = Some(cand_rank);
                }
            }

            if let Some(chosen) = best_rank {
                assert!(is_compatible_level(host, chosen));
                for r in &ranks[..count] {
                    if is_compatible_level(host, *r) {
                        assert!(chosen >= *r);
                    }
                }
            } else {
                for r in &ranks[..count] {
                    assert!(!is_compatible_level(host, *r));
                }
            }
        }
    }

    #[kani::proof]
    fn verify_v2_zero_size_dict_metadata_and_monotonic_bounds() {
        let index_offset: u64 = kani::any();
        let dict_off: i64 = kani::any();
        let dict_size: i64 = kani::any();
        let dict_id: u32 = kani::any();
        let dict_sha_len: usize = kani::any();

        let dict_res = validate_dict_bounds(dict_off, dict_size, index_offset);
        let meta_res = validate_zero_size_dict_metadata(dict_off, dict_size, dict_id, dict_sha_len);
        if let (Ok(dict_span), Ok(())) = (dict_res, meta_res) {
            if dict_size == 0 {
                assert!(dict_span.is_none());
                assert_eq!(dict_off, 0);
                assert_eq!(dict_id, 0);
                assert_eq!(dict_sha_len, 0);
            } else {
                let ds = dict_span.unwrap();
                assert!(ds.start < ds.end && ds.end <= index_offset);
            }

            let mut last_end = dict_span.map_or(0, |d| d.end);
            let mut has_prev = dict_span.is_some();

            let off0: i64 = kani::any();
            let comp0: i64 = kani::any();
            let uncomp0: i64 = kani::any();
            if let Ok(s0) =
                check_v2_monotonic_bounds(off0, comp0, uncomp0, index_offset, has_prev, last_end)
            {
                assert!(!has_prev || s0.start >= last_end);
                assert!(s0.start < s0.end && s0.end <= index_offset);
                last_end = s0.end;
                has_prev = true;

                let off1: i64 = kani::any();
                let comp1: i64 = kani::any();
                let uncomp1: i64 = kani::any();
                if let Ok(s1) = check_v2_monotonic_bounds(
                    off1,
                    comp1,
                    uncomp1,
                    index_offset,
                    has_prev,
                    last_end,
                ) {
                    assert!(s1.start >= s0.end);
                    assert!(s1.start < s1.end && s1.end <= index_offset);
                    assert!(!spans_overlap(s0, s1));
                }
            }
        }
    }

    #[kani::proof]
    fn verify_v2_unique_canonical_rank_mask() {
        let is_arm64: bool = kani::any();
        let arch = if is_arm64 {
            TargetArch::Arm64
        } else {
            TargetArch::Amd64
        };
        let rank0: u8 = kani::any();
        let rank1: u8 = kani::any();
        let valid0 = match arch {
            TargetArch::Amd64 => (1..=4).contains(&rank0),
            TargetArch::Arm64 => (80..=95).contains(&rank0),
        };
        let valid1 = match arch {
            TargetArch::Amd64 => (1..=4).contains(&rank1),
            TargetArch::Arm64 => (80..=95).contains(&rank1),
        };
        kani::assume(valid0);
        let b0 = rank_bit_for_canonical_level(rank0).unwrap();
        let mask = b0;
        if let Some(b1) = rank_bit_for_canonical_level(rank1) {
            if valid1 {
                assert_eq!((mask & b1) != 0, rank0 == rank1);
            }
        } else {
            assert!(!valid1);
        }
    }
}
