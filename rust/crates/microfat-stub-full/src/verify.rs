//! Read-only container and payload integrity self-verification (`--microfat:verify`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use microfat_stub_core::cgroup::{
    extraction_memory, DEFAULT_MIN_HEADROOM_BYTES, UNLIMITED_CGROUP_V1_THRESHOLD,
};
use microfat_stub_core::codec_bounds::{MAX_ZSTD_WINDOW, NONE_COPY_ALLOWANCE};
use microfat_stub_core::format::Compression;
use microfat_stub_core::lifecycle::trim_ascii_ws;
use microfat_stub_core::policy::{encode_hex_sha256, format_u64_decimal};
use microfat_stub_runtime::cgroup_linux::{resolve_cgroup_limits_custom, CgroupLimits};
use microfat_stub_runtime::extract::{check_extraction_budget, try_load_verified_dict};
use microfat_stub_runtime::io::{write_stdout, ByteCow, MappedFile};
use microfat_stub_runtime::telemetry::push_json_escaped;
use microfat_stub_runtime::v3_extract::{
    plan_v3_streaming_verification, try_load_verified_v3_dict, verify_source_integrity,
    verify_v3_unreferenced_blocks, ExtractionSource,
};

use crate::{IndexDiagnostics, ParsedFullIndex, VariantSummary};

const FLAG_VERIFY: &[u8] = b"--microfat:verify";
const FLAG_VERIFY_EQ: &[u8] = b"--microfat:verify=";

pub struct VerifyVariantResult<'a> {
    pub summary: VariantSummary<'a>,
    pub valid: bool,
    pub error: String,
}

pub struct VerifyReport<'a> {
    pub app_name: &'a [u8],
    pub target_os: &'a [u8],
    pub target_arch: &'a [u8],
    pub diagnostics: IndexDiagnostics,
    pub scope: &'static str,
    pub valid: bool,
    pub error: String,
    pub unreferenced_block_error: Option<(u32, &'static str)>,
    pub variants: Vec<VerifyVariantResult<'a>>,
}

pub fn parse_verify_args(arg1: &[u8], rest_args: &[&[u8]]) -> Result<(bool, bool), String> {
    let mut verify_all = false;
    let mut json_output = false;

    if let Some(val) = arg1.strip_prefix(FLAG_VERIFY_EQ) {
        let mut saw_token = false;
        for raw_tok in val.split(|&b| b == b',') {
            let tok = trim_ascii_ws(raw_tok);
            if tok.is_empty() {
                continue;
            }
            saw_token = true;
            if tok.eq_ignore_ascii_case(b"all") {
                verify_all = true;
            } else if tok.eq_ignore_ascii_case(b"json") {
                json_output = true;
            } else {
                return Err(crate::join_strs(&[
                    "invalid --microfat:verify directive \"",
                    &crate::lossy(tok),
                    "\": expected \"all\" or \"json\"",
                ]));
            }
        }
        if !saw_token {
            return Err(String::from(
                "--microfat:verify= requires a non-empty directive (all, json)",
            ));
        }
    } else if arg1 != FLAG_VERIFY {
        return Err(crate::join_strs(&[
            "unrecognized --microfat:verify invocation \"",
            &crate::lossy(arg1),
            "\"",
        ]));
    }

    for &arg in rest_args {
        if arg == b"--json" || arg == b"-json" {
            json_output = true;
        } else if arg == b"--all" || arg == b"-all" {
            verify_all = true;
        } else if crate::is_ignored_lifecycle_flag(arg) {
            continue;
        } else {
            return Err(crate::join_strs(&[
                "unexpected argument \"",
                &crate::lossy(arg),
                "\" for --microfat:verify",
            ]));
        }
    }

    Ok((verify_all, json_output))
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    let mut buf = [0u8; 24];
    out.extend_from_slice(format_u64_decimal(v, &mut buf));
}

fn verify_one_variant(
    exe_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    index: &ParsedFullIndex<'_>,
    idx: usize,
    dict_bytes: Option<&[u8]>,
    cgroup_limits: Option<CgroupLimits>,
) -> Result<(), &'static str> {
    match index {
        ParsedFullIndex::V2 { header, variants } => {
            let variant = &variants[idx];
            let zstd_max_window = match variant.compression {
                Compression::None => {
                    let dict_i64 = match header.dict {
                        Some(d) => {
                            i64::try_from(d.size).map_err(|_| "dictionary size overflows i64")?
                        }
                        None => 0,
                    };
                    let estimate = extraction_memory(
                        0,
                        dict_i64,
                        NONE_COPY_ALLOWANCE,
                        DEFAULT_MIN_HEADROOM_BYTES,
                    )
                    .ok_or("extraction memory budget overflow")?;
                    if let Some(ceiling) = cgroup_limits
                        .and_then(|l| l.extraction_ceiling(false))
                        .filter(|&c| c < UNLIMITED_CGROUP_V1_THRESHOLD)
                    {
                        if estimate > ceiling {
                            return Err("estimated extraction memory exceeds cgroup ceiling");
                        }
                    }
                    MAX_ZSTD_WINDOW
                }
                Compression::Zstd | Compression::Lz4 => check_extraction_budget(
                    cgroup_limits,
                    exe_fd,
                    mapped,
                    variant,
                    header.dict,
                    false,
                )?,
            };
            verify_source_integrity(
                exe_fd,
                mapped,
                ExtractionSource::V2 {
                    variant,
                    dict_bytes,
                    zstd_max_window,
                },
            )
        }
        ParsedFullIndex::V3 { parsed, variants } => {
            let validated = parsed.into_validated(variants[idx]);
            let plan = plan_v3_streaming_verification(cgroup_limits, exe_fd, mapped, &validated)?;
            verify_source_integrity(
                exe_fd,
                mapped,
                ExtractionSource::V3 {
                    index: &validated,
                    dict_bytes,
                    plan: &plan,
                },
            )
        }
    }
}

pub fn verify_targets_with_limits<'a>(
    exe_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    index: &'a ParsedFullIndex<'a>,
    targets: &[usize],
    verify_all: bool,
    cgroup_limits: Option<CgroupLimits>,
) -> VerifyReport<'a> {
    let diagnostics = index.diagnostics();
    let scope = if verify_all { "all" } else { "selected" };

    let has_dict = index.dict_summary().is_some_and(|(_, sz, _, _)| sz > 0);
    let dict_res: Result<Option<ByteCow<'_>>, &'static str> = if !has_dict {
        Ok(None)
    } else {
        match index {
            ParsedFullIndex::V2 { header, .. } => {
                try_load_verified_dict(exe_fd, mapped, header.dict)
            }
            ParsedFullIndex::V3 { parsed, .. } => {
                try_load_verified_v3_dict(exe_fd, mapped, parsed.dict)
            }
        }
    };

    if let Err(dict_err) = dict_res {
        let mut results = Vec::with_capacity(targets.len());
        for &idx in targets {
            results.push(VerifyVariantResult {
                summary: index.variant_summary(idx),
                valid: false,
                error: String::from(dict_err),
            });
        }
        return VerifyReport {
            app_name: index.app_name(),
            target_os: index.target_os(),
            target_arch: index.target_arch(),
            diagnostics,
            scope,
            valid: false,
            error: String::from(dict_err),
            unreferenced_block_error: None,
            variants: results,
        };
    }

    let dict_cow = dict_res.unwrap_or(None);
    let dict_bytes = dict_cow.as_ref().map(ByteCow::as_slice);

    let mut top_valid = true;
    let mut results = Vec::with_capacity(targets.len());
    for &idx in targets {
        let summary = index.variant_summary(idx);
        match verify_one_variant(exe_fd, mapped, index, idx, dict_bytes, cgroup_limits) {
            Ok(()) => results.push(VerifyVariantResult {
                summary,
                valid: true,
                error: String::new(),
            }),
            Err(err) => {
                top_valid = false;
                results.push(VerifyVariantResult {
                    summary,
                    valid: false,
                    error: String::from(err),
                });
            }
        }
    }

    let mut top_error = String::new();
    let mut unreferenced_block_error = None;
    if verify_all {
        if let ParsedFullIndex::V3 { parsed, variants } = index {
            if let Err((blk_idx, err)) = verify_v3_unreferenced_blocks(
                exe_fd,
                mapped,
                parsed,
                variants,
                dict_bytes,
                cgroup_limits,
            ) {
                top_valid = false;
                top_error = crate::join_strs(&[
                    "verifying unreferenced Format v3 block ",
                    &crate::dec_u64(u64::from(blk_idx)),
                    ": ",
                    err,
                ]);
                unreferenced_block_error = Some((blk_idx, err));
            }
        }
    }

    VerifyReport {
        app_name: index.app_name(),
        target_os: index.target_os(),
        target_arch: index.target_arch(),
        diagnostics,
        scope,
        valid: top_valid,
        error: top_error,
        unreferenced_block_error,
        variants: results,
    }
}

pub fn format_verify_json(report: &VerifyReport<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(512 + report.variants.len() * 256);
    out.extend_from_slice(b"{\n  \"app_name\": \"");
    push_json_escaped(&mut out, report.app_name);
    out.extend_from_slice(b"\",\n  \"valid\": ");
    out.extend_from_slice(if report.valid { b"true" } else { b"false" });
    out.extend_from_slice(b",\n  \"container_format\": \"");
    out.extend_from_slice(report.diagnostics.container_format.as_bytes());
    out.extend_from_slice(b"\",\n  \"stub_engine\": \"rust-full\",\n  \"scope\": \"");
    out.extend_from_slice(report.scope.as_bytes());
    out.push(b'"');
    if report.diagnostics.total_block_count > 0 {
        out.extend_from_slice(b",\n  \"total_block_count\": ");
        push_u64(&mut out, report.diagnostics.total_block_count as u64);
    }
    if report.diagnostics.unique_block_count > 0 {
        out.extend_from_slice(b",\n  \"unique_block_count\": ");
        push_u64(&mut out, report.diagnostics.unique_block_count as u64);
    }
    if report.diagnostics.deduplicated_block_count > 0 {
        out.extend_from_slice(b",\n  \"deduplicated_block_count\": ");
        push_u64(&mut out, report.diagnostics.deduplicated_block_count as u64);
    }
    if !report.diagnostics.elffilter_version.is_empty() {
        out.extend_from_slice(b",\n  \"elffilter_version\": \"");
        out.extend_from_slice(report.diagnostics.elffilter_version.as_bytes());
        out.push(b'"');
    }
    if !report.error.is_empty() {
        out.extend_from_slice(b",\n  \"error\": \"");
        push_json_escaped(&mut out, report.error.as_bytes());
        out.push(b'"');
    }
    out.extend_from_slice(b",\n  \"variants\": [");
    for (i, r) in report.variants.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(b"\n    {\n      \"level\": \"");
        push_json_escaped(&mut out, r.summary.level);
        out.extend_from_slice(b"\",\n      \"compressed_size\": ");
        push_u64(&mut out, r.summary.compressed_size);
        out.extend_from_slice(b",\n      \"uncompressed_size\": ");
        push_u64(&mut out, r.summary.uncompressed_size);
        out.extend_from_slice(b",\n      \"sha256\": \"");
        out.extend_from_slice(&encode_hex_sha256(&r.summary.sha256));
        out.extend_from_slice(b"\",\n      \"compression\": \"");
        out.extend_from_slice(r.summary.compression.as_bytes());
        out.extend_from_slice(b"\",\n      \"valid\": ");
        out.extend_from_slice(if r.valid { b"true" } else { b"false" });
        if !r.error.is_empty() {
            out.extend_from_slice(b",\n      \"error\": \"");
            push_json_escaped(&mut out, r.error.as_bytes());
            out.push(b'"');
        }
        out.extend_from_slice(b"\n    }");
    }
    out.extend_from_slice(b"\n  ]\n}\n");
    out
}

pub fn format_verify_text(report: &VerifyReport<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + report.variants.len() * 128);
    out.extend_from_slice(b"Verifying '");
    out.extend_from_slice(report.app_name);
    out.extend_from_slice(b"' (");
    out.extend_from_slice(report.target_os);
    out.push(b'/');
    out.extend_from_slice(report.target_arch);
    out.extend_from_slice(b", ");
    out.extend_from_slice(report.diagnostics.container_format.as_bytes());
    out.extend_from_slice(b", scope=");
    out.extend_from_slice(report.scope.as_bytes());
    out.extend_from_slice(b")...\n");

    for r in &report.variants {
        if r.valid {
            out.extend_from_slice(b"  [PASS] Variant ");
            out.extend_from_slice(r.summary.level);
            out.extend_from_slice(b" (size: ");
            push_u64(&mut out, r.summary.uncompressed_size);
            out.extend_from_slice(b" B, sha256: ");
            out.extend_from_slice(&encode_hex_sha256(&r.summary.sha256)[..16]);
            out.extend_from_slice(b"...)\n");
        } else {
            out.extend_from_slice(b"  [FAIL] Variant ");
            out.extend_from_slice(r.summary.level);
            out.extend_from_slice(b": ");
            out.extend_from_slice(r.error.as_bytes());
            out.push(b'\n');
        }
    }

    if let Some((blk_idx, err)) = report.unreferenced_block_error {
        out.extend_from_slice(b"  [FAIL] Unreferenced Block ");
        push_u64(&mut out, u64::from(blk_idx));
        out.extend_from_slice(b": ");
        out.extend_from_slice(err.as_bytes());
        out.push(b'\n');
    }

    if report.valid {
        out.extend_from_slice(b"Result: Verified ");
        push_u64(&mut out, report.variants.len() as u64);
        out.extend_from_slice(b" variant(s) successfully with matching SHA-256 checksums.\n");
    }

    out
}

pub fn resolve_verify_targets(
    index: &ParsedFullIndex<'_>,
    selected_idx: Option<usize>,
    selection_err: Option<&str>,
    verify_all: bool,
) -> Result<Vec<usize>, String> {
    if verify_all {
        return Ok((0..index.variant_count()).collect());
    }
    if let Some(idx) = selected_idx {
        return Ok(vec![idx]);
    }
    let msg = selection_err.unwrap_or("no compatible CPU microarchitecture variant");
    Err(crate::join_strs(&[
        msg,
        "; pass --all to verify all embedded variants",
    ]))
}

pub fn run_verify(
    exe_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    index: &ParsedFullIndex<'_>,
    selected_idx: Option<usize>,
    selection_err: Option<&str>,
    arg1: &[u8],
    rest_args: &[&[u8]],
) -> Result<(), String> {
    let (verify_all, json_output) = parse_verify_args(arg1, rest_args)?;
    let targets = resolve_verify_targets(index, selected_idx, selection_err, verify_all)?;
    let cgroup_limits = resolve_cgroup_limits_custom(b"/sys/fs/cgroup", b"/proc/self/cgroup\0");
    let report =
        verify_targets_with_limits(exe_fd, mapped, index, &targets, verify_all, cgroup_limits);

    if json_output {
        write_stdout(&format_verify_json(&report));
    } else {
        write_stdout(&format_verify_text(&report));
    }

    if report.valid {
        return Ok(());
    }
    if !report.error.is_empty() && (!json_output || report.unreferenced_block_error.is_none()) {
        return Err(report.error);
    }
    Err(String::from("payload verification failed"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use microfat_stub_core::elffilter::transform_x86_64;
    use microfat_stub_core::format::{Compression, DictMeta, SelectedVariant, V2Header};
    use microfat_stub_core::format_v3::{
        parse_v3_index_all, V3BlockCodec, V3_VARIANT_FLAG_FILTERED,
    };
    use microfat_stub_runtime::io::{bytes_to_cstr, open_nul_readonly, OwnedFd};
    use microfat_stub_runtime::sha256_hw::FastSha256;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "microfat-verify-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_and_open_container(
        dir: &std::path::Path,
        name: &str,
        bytes: &[u8],
    ) -> (OwnedFd, MappedFile) {
        let path = dir.join(name);
        fs::write(&path, bytes).unwrap();
        let cstr = bytes_to_cstr(path.as_os_str().as_bytes()).unwrap();
        let fd = open_nul_readonly(&cstr).unwrap();
        let mapped = MappedFile::try_map_fd(fd.as_raw_fd(), bytes.len() as u64).unwrap();
        (fd, mapped)
    }

    fn build_zstd_raw_frame(raw: &[u8]) -> Vec<u8> {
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

    fn xxh32_short(data: &[u8]) -> u32 {
        const P1: u32 = 0x9E37_79B1;
        const P2: u32 = 0x85EB_CA77;
        const P3: u32 = 0xC2B2_AE3D;
        const P5: u32 = 0x1656_67B1;
        let mut h = P5.wrapping_add(data.len() as u32);
        for &b in data {
            h = h
                .wrapping_add(u32::from(b).wrapping_mul(P5))
                .rotate_left(11)
                .wrapping_mul(P1);
        }
        h ^= h >> 15;
        h = h.wrapping_mul(P2);
        h ^= h >> 13;
        h = h.wrapping_mul(P3);
        h ^ (h >> 16)
    }

    fn build_lz4_raw_frame(raw: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x184D_2204u32.to_le_bytes());
        out.push(0x60); // FLG: version=01, B.Indep=1
        out.push(0x40); // BD: 64 KiB max block
        let hc = ((xxh32_short(&out[4..]) >> 8) & 0xFF) as u8;
        out.push(hc);
        for chunk in raw.chunks(32 * 1024) {
            let hdr = (chunk.len() as u32) | 0x8000_0000;
            out.extend_from_slice(&hdr.to_le_bytes());
            out.extend_from_slice(chunk);
        }
        out.extend_from_slice(&0u32.to_le_bytes());
        out
    }

    fn make_test_zstd_dict(id: u32) -> Vec<u8> {
        let mut dict = Vec::new();
        dict.extend_from_slice(&0xEC30_A437u32.to_le_bytes());
        dict.extend_from_slice(&id.to_le_bytes());
        // Direct Huffman weights: 1 explicit symbol (weight 1) + 1 implied (weight 1).
        dict.extend_from_slice(&[128, 0x10]);
        // Three FSE tables (OF, ML, LL) with accuracy_log = 5, symbol 0 = 32.
        for _ in 0..3 {
            dict.extend_from_slice(&[0xF0, 0x03]);
        }
        // Repeat offsets [1, 4, 8] + 8-byte content.
        dict.extend_from_slice(&1u32.to_le_bytes());
        dict.extend_from_slice(&4u32.to_le_bytes());
        dict.extend_from_slice(&8u32.to_le_bytes());
        dict.extend_from_slice(b"contents");
        dict
    }

    fn tight_cgroup(mem_bytes: i64) -> CgroupLimits {
        CgroupLimits {
            version: 2,
            memory_limit: Some(mem_bytes),
            memory_high: None,
            effective_memory_limit: Some(mem_bytes),
            live_memfd_ceiling: Some(mem_bytes),
            quota_us: 100_000,
            period_us: 100_000,
        }
    }

    #[test]
    fn parses_verify_args_and_rejects_invalid_inputs() {
        assert_eq!(
            parse_verify_args(b"--microfat:verify", &[]),
            Ok((false, false))
        );
        assert_eq!(
            parse_verify_args(b"--microfat:verify", &[b"--json"]),
            Ok((false, true))
        );
        assert_eq!(
            parse_verify_args(b"--microfat:verify", &[b"-json"]),
            Ok((false, true))
        );
        assert_eq!(
            parse_verify_args(b"--microfat:verify=json", &[]),
            Ok((false, true))
        );
        assert_eq!(
            parse_verify_args(b"--microfat:verify=all", &[]),
            Ok((true, false))
        );
        assert_eq!(
            parse_verify_args(b"--microfat:verify", &[b"--all"]),
            Ok((true, false))
        );
        assert_eq!(
            parse_verify_args(b"--microfat:verify", &[b"-all"]),
            Ok((true, false))
        );
        assert_eq!(
            parse_verify_args(b"--microfat:verify=all,json", &[]),
            Ok((true, true))
        );
        assert_eq!(
            parse_verify_args(b"--microfat:verify=json,all", &[]),
            Ok((true, true))
        );
        assert_eq!(
            parse_verify_args(b"--microfat:verify= ALL , JSON ", &[]),
            Ok((true, true))
        );
        assert_eq!(
            parse_verify_args(b"--microfat:verify=all", &[b"--json"]),
            Ok((true, true))
        );
        assert_eq!(
            parse_verify_args(b"--microfat:verify=json", &[b"--all"]),
            Ok((true, true))
        );
        assert_eq!(
            parse_verify_args(
                b"--microfat:verify",
                &[
                    b"--all",
                    b"--json",
                    b"--microfat:break-hardlinks",
                    b"--microfat:metadata-policy=invalid",
                    b"--microfat:metadata-policy",
                ]
            ),
            Ok((true, true))
        );

        let empty_err = parse_verify_args(b"--microfat:verify=", &[]).unwrap_err();
        assert!(empty_err.contains("non-empty directive"));
        assert!(parse_verify_args(b"--microfat:verify= , ", &[]).is_err());

        let bogus_inline = parse_verify_args(b"--microfat:verify=bogus", &[]).unwrap_err();
        assert!(bogus_inline.contains("bogus"));
        assert!(parse_verify_args(b"--microfat:verify=all,v3", &[]).is_err());
        assert!(parse_verify_args(b"--microfat:verify-other", &[]).is_err());

        for bad in [
            b"--bogus".as_slice(),
            b"--",
            b"stray",
            b"--verify",
            b"-x",
            b"--microfat:help",
        ] {
            assert!(
                parse_verify_args(b"--microfat:verify", &[bad]).is_err(),
                "expected error for trailing arg {:?}",
                core::str::from_utf8(bad)
            );
            assert!(
                parse_verify_args(b"--microfat:verify=all", &[bad]).is_err(),
                "expected error for trailing arg {:?} with =all",
                core::str::from_utf8(bad)
            );
        }
    }

    #[test]
    fn selection_failure_handling_respects_all_and_parse_errors() {
        let index = ParsedFullIndex::V2 {
            header: V2Header {
                version: 2,
                app_name: b"demo",
                target_os: b"linux",
                target_arch: b"amd64",
                created_unix: 0,
                dict: None,
                variant_count: 2,
            },
            variants: alloc::vec![
                SelectedVariant {
                    level: b"v1",
                    offset: 0,
                    compressed_size: 8,
                    uncompressed_size: 8,
                    sha256: [0x11; 32],
                    compression: Compression::None,
                    rank: 1,
                },
                SelectedVariant {
                    level: b"v3",
                    offset: 8,
                    compressed_size: 8,
                    uncompressed_size: 8,
                    sha256: [0x22; 32],
                    compression: Compression::None,
                    rank: 3,
                },
            ],
        };

        let parse_err = run_verify(
            -1,
            None,
            &index,
            None,
            Some("no compatible variant"),
            b"--microfat:verify=bogus",
            &[],
        )
        .unwrap_err();
        assert!(parse_err.contains("bogus"));

        let sel_err = resolve_verify_targets(
            &index,
            None,
            Some("selecting compatible CPU microarchitecture variant: requested variant is not embedded"),
            false,
        )
        .unwrap_err();
        assert!(sel_err.contains("not embedded"));
        assert!(sel_err.contains("--all"));

        let all_targets = resolve_verify_targets(&index, None, Some("sel err"), true).unwrap();
        assert_eq!(all_targets, alloc::vec![0, 1]);
    }

    #[test]
    fn format_v2_verification_codecs_dict_tamper_and_streaming_budgets() {
        let dir = make_temp_dir("v2");
        let dict_bytes = make_test_zstd_dict(7);
        let dict_sha = FastSha256::digest(&dict_bytes);

        let p_none = b"v2-none-payload-0123456789abcdef".repeat(8);
        let p_zstd_raw = b"v2-zstd-payload-fedcba9876543210".repeat(8);
        let p_lz4_raw = b"v2-lz4-payload-abcdef0123456789".repeat(8);
        let p_zstd = build_zstd_raw_frame(&p_zstd_raw);
        let p_lz4 = build_lz4_raw_frame(&p_lz4_raw);

        let mut container = b"STUBHDR!".to_vec();
        let dict_off = container.len() as u64;
        container.extend_from_slice(&dict_bytes);
        let none_off = container.len() as u64;
        container.extend_from_slice(&p_none);
        let zstd_off = container.len() as u64;
        container.extend_from_slice(&p_zstd);
        let lz4_off = container.len() as u64;
        container.extend_from_slice(&p_lz4);

        let (fd, mapped) = write_and_open_container(&dir, "v2.fat", &container);
        let make_index =
            |dict_sha_val: [u8; 32], none_sha: [u8; 32], none_uncomp: u64| ParsedFullIndex::V2 {
                header: V2Header {
                    version: 2,
                    app_name: b"app\"q",
                    target_os: b"linux",
                    target_arch: b"amd64",
                    created_unix: 1,
                    dict: Some(DictMeta {
                        offset: dict_off,
                        size: dict_bytes.len() as u64,
                        id: 7,
                        sha256: dict_sha_val,
                    }),
                    variant_count: 3,
                },
                variants: alloc::vec![
                    SelectedVariant {
                        level: b"v1",
                        offset: none_off,
                        compressed_size: p_none.len() as u64,
                        uncompressed_size: none_uncomp,
                        sha256: none_sha,
                        compression: Compression::None,
                        rank: 1,
                    },
                    SelectedVariant {
                        level: b"v2",
                        offset: zstd_off,
                        compressed_size: p_zstd.len() as u64,
                        uncompressed_size: p_zstd_raw.len() as u64,
                        sha256: FastSha256::digest(&p_zstd_raw),
                        compression: Compression::Zstd,
                        rank: 2,
                    },
                    SelectedVariant {
                        level: b"v3",
                        offset: lz4_off,
                        compressed_size: p_lz4.len() as u64,
                        uncompressed_size: p_lz4_raw.len() as u64,
                        sha256: FastSha256::digest(&p_lz4_raw),
                        compression: Compression::Lz4,
                        rank: 3,
                    },
                ],
            };

        let none_sha = FastSha256::digest(&p_none);
        let valid_idx = make_index(dict_sha, none_sha, p_none.len() as u64);

        let ok_report = verify_targets_with_limits(
            fd.as_raw_fd(),
            Some(&mapped),
            &valid_idx,
            &[0, 1, 2],
            true,
            None,
        );
        assert!(
            ok_report.valid,
            "top_err={} v0={:?} v1={:?} v2={:?}",
            ok_report.error,
            ok_report.variants[0].error,
            ok_report.variants[1].error,
            ok_report.variants[2].error
        );
        assert!(ok_report.error.is_empty());
        assert_eq!(ok_report.variants.len(), 3);
        assert!(ok_report.variants.iter().all(|v| v.valid));

        let ok_json = String::from_utf8(format_verify_json(&ok_report)).unwrap();
        assert!(ok_json.contains("\"app_name\": \"app\\\"q\""));
        assert!(ok_json.contains("\"container_format\": \"v2\""));
        assert!(ok_json.contains("\"stub_engine\": \"rust-full\""));
        assert!(ok_json.contains("\"scope\": \"all\""));
        assert!(!ok_json.contains("total_block_count"));
        assert!(!ok_json.contains("elffilter_version"));
        assert!(ok_json.contains(core::str::from_utf8(&encode_hex_sha256(&none_sha)).unwrap()));

        let ok_text = String::from_utf8(format_verify_text(&ok_report)).unwrap();
        assert!(ok_text.contains("Verifying 'app\"q' (linux/amd64, v2, scope=all)..."));
        assert!(ok_text.contains("[PASS] Variant v1"));
        assert!(ok_text.contains("Result: Verified 3 variant(s) successfully"));

        // Tampered dictionary must fail deterministically even when only `none` variant is targeted.
        let mut bad_dict_sha = dict_sha;
        bad_dict_sha[0] ^= 0xFF;
        let bad_dict_idx = make_index(bad_dict_sha, none_sha, p_none.len() as u64);
        let dict_fail = verify_targets_with_limits(
            fd.as_raw_fd(),
            Some(&mapped),
            &bad_dict_idx,
            &[0, 1],
            true,
            None,
        );
        assert!(!dict_fail.valid);
        assert_eq!(
            dict_fail.error,
            "shared dictionary SHA-256 checksum mismatch"
        );
        assert_eq!(dict_fail.variants.len(), 2);
        assert!(dict_fail
            .variants
            .iter()
            .all(|v| !v.valid && v.error == dict_fail.error));
        let dict_fail_json = String::from_utf8(format_verify_json(&dict_fail)).unwrap();
        assert!(dict_fail_json.contains("\"valid\": false"));
        assert!(
            dict_fail_json.contains("\"error\": \"shared dictionary SHA-256 checksum mismatch\"")
        );
        let dict_fail_text = String::from_utf8(format_verify_text(&dict_fail)).unwrap();
        assert!(dict_fail_text
            .contains("  [FAIL] Variant v1: shared dictionary SHA-256 checksum mismatch"));
        assert!(dict_fail_text
            .contains("  [FAIL] Variant v2: shared dictionary SHA-256 checksum mismatch"));

        // Tampered payload SHA-256 + --all continues to verify remaining variants.
        let mut bad_none_sha = none_sha;
        bad_none_sha[0] ^= 0xFF;
        let bad_payload_idx = make_index(dict_sha, bad_none_sha, p_none.len() as u64);
        let partial_fail = verify_targets_with_limits(
            fd.as_raw_fd(),
            Some(&mapped),
            &bad_payload_idx,
            &[0, 1, 2],
            true,
            None,
        );
        assert!(!partial_fail.valid);
        assert!(!partial_fail.variants[0].valid);
        assert!(partial_fail.variants[1].valid);
        assert!(partial_fail.variants[2].valid);

        // Tampered uncompressed size on `none` fails closed.
        let bad_size_idx = make_index(dict_sha, none_sha, (p_none.len() as u64) + 1);
        let size_fail = verify_targets_with_limits(
            fd.as_raw_fd(),
            Some(&mapped),
            &bad_size_idx,
            &[0],
            false,
            None,
        );
        assert!(!size_fail.valid);
        assert!(!size_fail.variants[0].valid);

        // Tight cgroup (65 MiB): streaming `none` does not charge `payload_i64` (even if 128 MiB),
        // whereas `zstd`/`lz4` allocate full output buffer and fail against tight cgroup.
        let big_none_idx = ParsedFullIndex::V2 {
            header: V2Header {
                version: 2,
                app_name: b"big",
                target_os: b"linux",
                target_arch: b"amd64",
                created_unix: 1,
                dict: None,
                variant_count: 2,
            },
            variants: alloc::vec![
                SelectedVariant {
                    level: b"v1",
                    offset: none_off,
                    compressed_size: p_none.len() as u64,
                    uncompressed_size: 128 * 1024 * 1024,
                    sha256: none_sha,
                    compression: Compression::None,
                    rank: 1,
                },
                SelectedVariant {
                    level: b"v2",
                    offset: zstd_off,
                    compressed_size: p_zstd.len() as u64,
                    uncompressed_size: 128 * 1024 * 1024,
                    sha256: FastSha256::digest(&p_zstd_raw),
                    compression: Compression::Zstd,
                    rank: 2,
                },
            ],
        };
        let tight = Some(tight_cgroup(65 * 1024 * 1024));
        // `none` passes streaming cgroup budget check (`NONE_COPY_ALLOWANCE + 64 MiB <= 65 MiB`)
        // and only fails later on actual size mismatch; `zstd` fails budget check immediately.
        let none_budget_res =
            verify_one_variant(fd.as_raw_fd(), Some(&mapped), &big_none_idx, 0, None, tight);
        assert_eq!(
            none_budget_res.unwrap_err(),
            "decompressed payload byte count mismatch"
        );
        let zstd_budget_res =
            verify_one_variant(fd.as_raw_fd(), Some(&mapped), &big_none_idx, 1, None, tight);
        assert!(zstd_budget_res.unwrap_err().contains("exceeds"));

        // Actual valid `none` under 65 MiB succeeds cleanly.
        let small_none_ok = verify_targets_with_limits(
            fd.as_raw_fd(),
            Some(&mapped),
            &valid_idx,
            &[0],
            false,
            tight,
        );
        assert!(small_none_ok.valid);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn format_v3_verification_filtered_unreferenced_blocks_and_streaming_budget() {
        let dir = make_temp_dir("v3");
        let dict_bytes = make_test_zstd_dict(11);
        let dict_sha = FastSha256::digest(&dict_bytes);

        let mut b0_orig = vec![0x90u8; 128];
        b0_orig[0] = 0xE8;
        b0_orig[1..5].copy_from_slice(&0x1234u32.to_le_bytes());
        let b1_orig = vec![0x42u8; 128];
        let mut orig_v1 = Vec::new();
        orig_v1.extend_from_slice(&b0_orig);
        orig_v1.extend_from_slice(&b1_orig);
        let orig_v1_sha = FastSha256::digest(&orig_v1);

        let mut b0_filtered = b0_orig.clone();
        transform_x86_64(&mut b0_filtered, 0x1000, true);
        let b0_sha = FastSha256::digest(&b0_filtered);
        let b0_zstd = build_zstd_raw_frame(&b0_filtered);
        let b1_sha = FastSha256::digest(&b1_orig);
        let b1_lz4 = build_lz4_raw_frame(&b1_orig);

        // Block 2 is unreferenced in the pool (e.g., stripped or retained orphan block).
        let b2_raw = b"unreferenced-pool-block-payload-data-0123456789".to_vec();
        let b2_sha = FastSha256::digest(&b2_raw);

        let mut container = b"STUBHDR!".to_vec();
        let dict_off = container.len() as u64;
        container.extend_from_slice(&dict_bytes);
        let b0_off = container.len() as u64;
        container.extend_from_slice(&b0_zstd);
        let b1_off = container.len() as u64;
        container.extend_from_slice(&b1_lz4);
        let b2_off = container.len() as u64;
        container.extend_from_slice(&b2_raw);

        let build_index_bytes =
            |v1_sha: [u8; 32], b2_expected_sha: [u8; 32], dict_expected_sha: [u8; 32]| {
                let mut raw = Vec::new();
                crate::test_fixtures::push_v3_index_header(
                    &mut raw,
                    b"v3app",
                    Some((dict_off, dict_bytes.len() as u32, 11, dict_expected_sha)),
                );
                raw.extend_from_slice(&3u32.to_le_bytes());
                crate::test_fixtures::push_v3_block(
                    &mut raw,
                    b0_off,
                    b0_zstd.len() as u32,
                    b0_filtered.len() as u32,
                    V3BlockCodec::Zstd,
                    b0_sha,
                );
                crate::test_fixtures::push_v3_block(
                    &mut raw,
                    b1_off,
                    b1_lz4.len() as u32,
                    b1_orig.len() as u32,
                    V3BlockCodec::Lz4,
                    b1_sha,
                );
                crate::test_fixtures::push_v3_block(
                    &mut raw,
                    b2_off,
                    b2_raw.len() as u32,
                    b2_raw.len() as u32,
                    V3BlockCodec::None,
                    b2_expected_sha,
                );
                raw.extend_from_slice(&1u32.to_le_bytes());
                raw.push(2);
                raw.extend_from_slice(b"v1");
                raw.push(V3_VARIANT_FLAG_FILTERED);
                raw.extend_from_slice(&(orig_v1.len() as u64).to_le_bytes());
                raw.extend_from_slice(&v1_sha);
                raw.extend_from_slice(&0u32.to_le_bytes());
                raw.extend_from_slice(&2u32.to_le_bytes());
                // Extent 0 (filtered)
                raw.extend_from_slice(&0u32.to_le_bytes());
                raw.extend_from_slice(&0u64.to_le_bytes());
                raw.extend_from_slice(&(b0_filtered.len() as u32).to_le_bytes());
                raw.push(1);
                raw.extend_from_slice(&0x1000u32.to_le_bytes());
                // Extent 1 (unfiltered)
                raw.extend_from_slice(&1u32.to_le_bytes());
                raw.extend_from_slice(&(b0_filtered.len() as u64).to_le_bytes());
                raw.extend_from_slice(&(b1_orig.len() as u32).to_le_bytes());
                raw.push(0);
                raw
            };

        let (fd, mapped) = write_and_open_container(&dir, "v3.fat", &container);

        // 1. Valid Format v3 with ELF filter + shared dictionary + unreferenced block.
        let ok_bytes = build_index_bytes(orig_v1_sha, b2_sha, dict_sha);
        let mut ok_vars = Vec::new();
        let ok_parsed = parse_v3_index_all(&ok_bytes, 64 * 1024, |v| ok_vars.push(v)).unwrap();
        let ok_index = ParsedFullIndex::V3 {
            parsed: ok_parsed,
            variants: ok_vars,
        };
        let ok_rep =
            verify_targets_with_limits(fd.as_raw_fd(), Some(&mapped), &ok_index, &[0], true, None);
        assert!(
            ok_rep.valid,
            "err={} v0={}",
            ok_rep.error, ok_rep.variants[0].error
        );
        assert!(ok_rep.variants[0].valid);
        let ok_json = String::from_utf8(format_verify_json(&ok_rep)).unwrap();
        assert!(ok_json.contains("\"container_format\": \"v3\""));
        assert!(ok_json.contains("\"total_block_count\": 2"));
        assert!(ok_json.contains("\"unique_block_count\": 3"));
        assert!(ok_json.contains("\"elffilter_version\": \"bcj-rip+arm64-v1\""));
        assert!(ok_json.contains("\"compression\": \"mixed\""));

        // 2. Tampered unreferenced block fails under `--all`, ignored under default selected mode.
        let mut bad_b2_sha = b2_sha;
        bad_b2_sha[0] ^= 0xFF;
        let bad_unref_bytes = build_index_bytes(orig_v1_sha, bad_b2_sha, dict_sha);
        let mut bad_unref_vars = Vec::new();
        let bad_unref_parsed =
            parse_v3_index_all(&bad_unref_bytes, 64 * 1024, |v| bad_unref_vars.push(v)).unwrap();
        let bad_unref_index = ParsedFullIndex::V3 {
            parsed: bad_unref_parsed,
            variants: bad_unref_vars,
        };
        let sel_rep = verify_targets_with_limits(
            fd.as_raw_fd(),
            Some(&mapped),
            &bad_unref_index,
            &[0],
            false,
            None,
        );
        assert!(sel_rep.valid);
        let all_rep = verify_targets_with_limits(
            fd.as_raw_fd(),
            Some(&mapped),
            &bad_unref_index,
            &[0],
            true,
            None,
        );
        assert!(!all_rep.valid);
        assert!(all_rep.variants[0].valid);
        assert!(all_rep
            .error
            .starts_with("verifying unreferenced Format v3 block 2:"));
        let all_text = String::from_utf8(format_verify_text(&all_rep)).unwrap();
        assert!(all_text.contains("[PASS] Variant v1"));
        assert!(all_text.contains("[FAIL] Unreferenced Block 2:"));

        // 3. Tampered variant orig_sha256 fails closed.
        let mut bad_v1_sha = orig_v1_sha;
        bad_v1_sha[0] ^= 0xFF;
        let bad_orig_bytes = build_index_bytes(bad_v1_sha, b2_sha, dict_sha);
        let mut bad_orig_vars = Vec::new();
        let bad_orig_parsed =
            parse_v3_index_all(&bad_orig_bytes, 64 * 1024, |v| bad_orig_vars.push(v)).unwrap();
        let bad_orig_index = ParsedFullIndex::V3 {
            parsed: bad_orig_parsed,
            variants: bad_orig_vars,
        };
        let orig_rep = verify_targets_with_limits(
            fd.as_raw_fd(),
            Some(&mapped),
            &bad_orig_index,
            &[0],
            false,
            None,
        );
        assert!(!orig_rep.valid);
        assert!(!orig_rep.variants[0].valid);
        assert!(orig_rep.variants[0].error.contains("SHA-256"));

        // 4. Tampered dictionary fails closed in Format v3.
        let mut bad_dict_sha = dict_sha;
        bad_dict_sha[0] ^= 0xFF;
        let bad_dict_bytes = build_index_bytes(orig_v1_sha, b2_sha, bad_dict_sha);
        let mut bad_dict_vars = Vec::new();
        let bad_dict_parsed =
            parse_v3_index_all(&bad_dict_bytes, 64 * 1024, |v| bad_dict_vars.push(v)).unwrap();
        let bad_dict_index = ParsedFullIndex::V3 {
            parsed: bad_dict_parsed,
            variants: bad_dict_vars,
        };
        let dict_rep = verify_targets_with_limits(
            fd.as_raw_fd(),
            Some(&mapped),
            &bad_dict_index,
            &[0],
            true,
            None,
        );
        assert!(!dict_rep.valid);
        assert_eq!(
            dict_rep.error,
            "shared dictionary SHA-256 checksum mismatch"
        );
        assert!(!dict_rep.variants[0].valid);

        // 5. Tight cgroup streaming Format v3 budget:
        //    84 MiB memory.max admits single-block streaming (64 MiB headroom + 4 MiB zstd + 12 MiB lz4 + 128 B < 84 MiB)
        //    even for a container whose logical `uncompressed_size` would exceed 84 MiB!
        //    And 65 MiB rejects because LZ4_DECODER_ALLOWANCE (~12 MiB) + 64 MiB headroom > 65 MiB.
        let roomy_stream = verify_targets_with_limits(
            fd.as_raw_fd(),
            Some(&mapped),
            &ok_index,
            &[0],
            false,
            Some(tight_cgroup(84 * 1024 * 1024)),
        );
        assert!(roomy_stream.valid);
        let too_tight_stream = verify_targets_with_limits(
            fd.as_raw_fd(),
            Some(&mapped),
            &ok_index,
            &[0],
            false,
            Some(tight_cgroup(65 * 1024 * 1024)),
        );
        assert!(!too_tight_stream.valid);
        assert!(too_tight_stream.variants[0].error.contains("cgroup"));

        // 6. Format v3 variant whose logical uncompressed_size (72.5 MiB) exceeds memory.max (70 MiB)
        //    must still succeed because streaming verification only allocates a single 128 KiB block buffer.
        const BIG_EXTENTS: u64 = 580;
        let big_blk = vec![0x5Au8; 128 * 1024];
        let big_blk_sha = FastSha256::digest(&big_blk);
        let big_blk_zstd = build_zstd_raw_frame(&big_blk);
        let mut big_container = b"STUBHDR!".to_vec();
        let big_blk_off = big_container.len() as u64;
        big_container.extend_from_slice(&big_blk_zstd);
        let (big_fd, big_mapped) = write_and_open_container(&dir, "v3-big.fat", &big_container);

        let mut big_orig_hasher = FastSha256::new();
        for _ in 0..BIG_EXTENTS {
            big_orig_hasher.update(&big_blk);
        }
        let big_orig_sha = big_orig_hasher.finalize();
        let mut big_idx_bytes = Vec::new();
        crate::test_fixtures::push_v3_index_header(&mut big_idx_bytes, b"bigv3", None);
        big_idx_bytes.extend_from_slice(&1u32.to_le_bytes());
        crate::test_fixtures::push_v3_block(
            &mut big_idx_bytes,
            big_blk_off,
            big_blk_zstd.len() as u32,
            big_blk.len() as u32,
            V3BlockCodec::Zstd,
            big_blk_sha,
        );
        big_idx_bytes.extend_from_slice(&2u32.to_le_bytes());
        for (lvl, expected_sha, ext_cnt) in [
            (b"v1".as_slice(), big_orig_sha, BIG_EXTENTS),
            (b"v2".as_slice(), [0x99; 32], 1u64),
        ] {
            big_idx_bytes.push(lvl.len() as u8);
            big_idx_bytes.extend_from_slice(lvl);
            big_idx_bytes.push(0);
            big_idx_bytes.extend_from_slice(&(ext_cnt * 128 * 1024).to_le_bytes());
            big_idx_bytes.extend_from_slice(&expected_sha);
            big_idx_bytes.extend_from_slice(&0u32.to_le_bytes());
            big_idx_bytes.extend_from_slice(&(ext_cnt as u32).to_le_bytes());
            for ext_i in 0..ext_cnt {
                big_idx_bytes.extend_from_slice(&0u32.to_le_bytes());
                big_idx_bytes.extend_from_slice(&(ext_i * 128 * 1024).to_le_bytes());
                big_idx_bytes.extend_from_slice(&(big_blk.len() as u32).to_le_bytes());
                big_idx_bytes.push(0);
            }
        }
        let mut big_vars = Vec::new();
        let big_parsed =
            parse_v3_index_all(&big_idx_bytes, 256 * 1024, |v| big_vars.push(v)).unwrap();
        let big_index = ParsedFullIndex::V3 {
            parsed: big_parsed,
            variants: big_vars,
        };
        let tight_70 = Some(tight_cgroup(70 * 1024 * 1024));
        let big_v1_ok = verify_targets_with_limits(
            big_fd.as_raw_fd(),
            Some(&big_mapped),
            &big_index,
            &[0],
            false,
            tight_70,
        );
        assert!(big_v1_ok.valid, "err={:?}", big_v1_ok.variants[0].error);
        let big_all_partial = verify_targets_with_limits(
            big_fd.as_raw_fd(),
            Some(&big_mapped),
            &big_index,
            &[0, 1],
            true,
            tight_70,
        );
        assert!(!big_all_partial.valid);
        assert!(big_all_partial.variants[0].valid);
        assert!(!big_all_partial.variants[1].valid);

        // 7. Tampered Format v3 block compressed byte fails block SHA-256 verification.
        let mut bad_blk_container = container.clone();
        bad_blk_container[b0_off as usize + b0_zstd.len() - 1] ^= 0x55;
        let (bad_blk_fd, bad_blk_mapped) =
            write_and_open_container(&dir, "v3-bad-blk.fat", &bad_blk_container);
        let blk_fail = verify_targets_with_limits(
            bad_blk_fd.as_raw_fd(),
            Some(&bad_blk_mapped),
            &ok_index,
            &[0],
            false,
            None,
        );
        assert!(!blk_fail.valid);
        assert!(!blk_fail.variants[0].valid);
        assert!(blk_fail.variants[0].error.contains("SHA-256"));

        let _ = fs::remove_dir_all(&dir);
    }
}
