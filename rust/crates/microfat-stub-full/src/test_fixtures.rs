//! Shared synthetic Format v3 index fixtures for `microfat-stub-full` unit tests.

use alloc::vec::Vec;

use microfat_stub_core::format_v3::{
    V3BlockCodec, FORMAT_VERSION_3, INDEX_MAGIC_V3, V3_FLAG_HAS_DICT, V3_MACHINE_X86_64,
};

pub(crate) fn push_v3_index_header(
    buf: &mut Vec<u8>,
    app_name: &[u8],
    dict: Option<(u64, u32, u32, [u8; 32])>,
) {
    buf.extend_from_slice(INDEX_MAGIC_V3);
    buf.extend_from_slice(&FORMAT_VERSION_3.to_le_bytes());
    let name_len = u16::try_from(app_name.len()).expect("test app_name fits u16");
    buf.extend_from_slice(&name_len.to_le_bytes());
    buf.extend_from_slice(app_name);
    buf.push(5);
    buf.extend_from_slice(b"linux");
    buf.push(5);
    buf.extend_from_slice(b"amd64");
    buf.extend_from_slice(&1_700_000_000i64.to_le_bytes());
    buf.extend_from_slice(&V3_MACHINE_X86_64.to_le_bytes());
    if let Some((offset, size, id, sha256)) = dict {
        buf.push(V3_FLAG_HAS_DICT);
        buf.extend_from_slice(&offset.to_le_bytes());
        buf.extend_from_slice(&size.to_le_bytes());
        buf.extend_from_slice(&id.to_le_bytes());
        buf.extend_from_slice(&sha256);
    } else {
        buf.push(0);
    }
}

pub(crate) fn push_v3_block(
    buf: &mut Vec<u8>,
    offset: u64,
    compressed_size: u32,
    uncompressed_size: u32,
    codec: V3BlockCodec,
    sha256: [u8; 32],
) {
    buf.extend_from_slice(&offset.to_le_bytes());
    buf.extend_from_slice(&compressed_size.to_le_bytes());
    buf.extend_from_slice(&uncompressed_size.to_le_bytes());
    buf.push(codec as u8);
    buf.extend_from_slice(&sha256);
}

/// Builds the 4-block (4 × 256 B, `None` codec) single-variant (`v1`, 1024 B) Format v3 index
/// shared by prewarm and trim/optimize cgroup admission tests.
pub(crate) fn synthetic_v3_four_block_index() -> Vec<u8> {
    let mut raw = Vec::new();
    push_v3_index_header(&mut raw, b"app", None);
    raw.extend_from_slice(&4u32.to_le_bytes());
    for i in 0..4u64 {
        push_v3_block(&mut raw, i * 256, 256, 256, V3BlockCodec::None, [0x22; 32]);
    }
    raw.extend_from_slice(&1u32.to_le_bytes());
    raw.push(2);
    raw.extend_from_slice(b"v1");
    raw.push(0);
    raw.extend_from_slice(&1024u64.to_le_bytes());
    raw.extend_from_slice(&[0x33; 32]);
    raw.extend_from_slice(&0u32.to_le_bytes());
    raw.extend_from_slice(&4u32.to_le_bytes());
    for i in 0..4u32 {
        raw.extend_from_slice(&i.to_le_bytes());
        raw.extend_from_slice(&(u64::from(i) * 256).to_le_bytes());
        raw.extend_from_slice(&256u32.to_le_bytes());
        raw.push(0);
    }
    raw
}

/// Builds a single-block (`None` codec) single-variant Format v3 index with an optional
/// dictionary metadata entry.
pub(crate) fn synthetic_v3_single_block_index(
    dict: Option<(u64, u32, u32, [u8; 32])>,
    block_offset: u64,
    block_len: u32,
    block_sha: [u8; 32],
    level: &[u8],
    variant_sha: [u8; 32],
) -> Vec<u8> {
    let mut raw = Vec::new();
    push_v3_index_header(&mut raw, b"app", dict);
    raw.extend_from_slice(&1u32.to_le_bytes());
    push_v3_block(
        &mut raw,
        block_offset,
        block_len,
        block_len,
        V3BlockCodec::None,
        block_sha,
    );
    raw.extend_from_slice(&1u32.to_le_bytes());
    let level_len = u8::try_from(level.len()).expect("test level fits u8");
    raw.push(level_len);
    raw.extend_from_slice(level);
    raw.push(0);
    raw.extend_from_slice(&u64::from(block_len).to_le_bytes());
    raw.extend_from_slice(&variant_sha);
    raw.extend_from_slice(&0u32.to_le_bytes());
    raw.extend_from_slice(&1u32.to_le_bytes());
    raw.extend_from_slice(&0u32.to_le_bytes());
    raw.extend_from_slice(&0u64.to_le_bytes());
    raw.extend_from_slice(&block_len.to_le_bytes());
    raw.push(0);
    raw
}
