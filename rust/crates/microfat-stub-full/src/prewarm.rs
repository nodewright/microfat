//! Cache prewarming and read-only cache verification (`--microfat:prewarm`).

use alloc::string::String;
use alloc::vec::Vec;

use microfat_stub_core::format::ValidatedIndex;
use microfat_stub_core::lifecycle::{add_prewarm_bytes, admit_prewarm_bytes};
use microfat_stub_core::microarch::{parse_normalized_level_rank, TargetArch};
use microfat_stub_core::policy::{encode_hex_sha256, format_u64_decimal};
use microfat_stub_runtime::cache::{
    inspect_cache_entry_at_fd, materialize_nonexec_in_dir_fd, prune_cache_dir_at_fd,
    resolve_existing_cache_dir_for_verify, resolve_or_create_cache_dir_with_path_checked,
    supports_fsverity_enable_at_dir_fd, validate_cache_entry_at_fd_detailed, CachePruneReport,
    CacheVerifyStatus,
};
use microfat_stub_runtime::cgroup_linux::{resolve_cgroup_limits_custom, CgroupLimits};
use microfat_stub_runtime::extract::DispatchVariant;
use microfat_stub_runtime::io::{
    getenv_bytes, write_stdout, ByteCow, CacheError, MappedFile, OwnedFd,
};
use microfat_stub_runtime::launcher::{
    as_extraction_source, try_prepare_extraction, PreparedBudget, SelectedIndex,
};
use microfat_stub_runtime::telemetry::{
    errno_description, monotonic_ns, push_json_escaped, realtime_ns,
};

use crate::{ParsedFullIndex, VariantRef};

const FLAG_PREWARM_EQ: &[u8] = b"--microfat:prewarm=";

pub struct PrewarmResultItem<'a> {
    pub level: &'a [u8],
    pub sha256_hex: [u8; 64],
    pub uncompressed_size: u64,
    pub cached_path: Vec<u8>,
    pub already_cached: bool,
    pub decompression_us: u64,
    pub valid: bool,
    pub status: &'static str,
    pub error: &'static str,
}

pub fn has_verify_flag(args: &[&[u8]]) -> bool {
    args.iter().any(|&a| a == b"--verify" || a == b"-verify")
}

fn prepare_prewarm_extraction<'a>(
    selected_idx: &'a SelectedIndex<'a>,
    cgroup_limits: Option<CgroupLimits>,
    src_fd: libc::c_int,
    mapped: Option<&'a MappedFile>,
) -> Result<(PreparedBudget, Option<ByteCow<'a>>), &'static str> {
    try_prepare_extraction(selected_idx, cgroup_limits, src_fd, mapped, false)
}

fn find_variant_index_by_token(index: &ParsedFullIndex<'_>, token: &[u8]) -> Option<usize> {
    let arch = if index.target_arch() == b"arm64" {
        TargetArch::Arm64
    } else {
        TargetArch::Amd64
    };
    let tok_rank = parse_normalized_level_rank(arch, token);
    for i in 0..index.variant_count() {
        let level = index.variant_level(i);
        if level.eq_ignore_ascii_case(token) {
            return Some(i);
        }
        if tok_rank != 0 && parse_normalized_level_rank(arch, level) == tok_rank {
            return Some(i);
        }
    }
    None
}

fn push_unique(out: &mut Vec<usize>, idx: usize) {
    if !out.contains(&idx) {
        out.push(idx);
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PrewarmOptions {
    pub targets: Vec<usize>,
    pub json_output: bool,
    pub verify_only: bool,
    pub prune: bool,
}

pub fn parse_prewarm_args(
    arg1: &[u8],
    rest_args: &[&[u8]],
    index: &ParsedFullIndex<'_>,
    default_level: Option<&[u8]>,
    initial_json: bool,
    initial_verify: bool,
) -> Result<PrewarmOptions, String> {
    let mut target_indices: Vec<usize> = Vec::new();
    let mut json_output = initial_json;
    let mut verify_only = initial_verify;
    let mut prune = false;

    if let Some(val) = arg1.strip_prefix(FLAG_PREWARM_EQ) {
        let mut saw_token = false;
        for raw_tok in val.split(|&b| b == b',') {
            let tok = microfat_stub_core::lifecycle::trim_ascii_ws(raw_tok);
            if tok.is_empty() {
                continue;
            }
            saw_token = true;
            if tok.eq_ignore_ascii_case(b"verify") {
                verify_only = true;
            } else if tok.eq_ignore_ascii_case(b"prune") {
                prune = true;
            } else if tok.eq_ignore_ascii_case(b"all") {
                for i in 0..index.variant_count() {
                    push_unique(&mut target_indices, i);
                }
            } else if tok.eq_ignore_ascii_case(b"json") {
                json_output = true;
            } else {
                let Some(idx) = find_variant_index_by_token(index, tok) else {
                    return Err(crate::join_strs(&[
                        "variant level \"",
                        &crate::lossy(tok),
                        "\" not found in binary manifest",
                    ]));
                };
                push_unique(&mut target_indices, idx);
            }
        }
        if !saw_token {
            return Err(String::from(
                "--microfat:prewarm= requires a non-empty variant level or directive",
            ));
        }
    } else if arg1 != b"--microfat:prewarm" {
        return Err(crate::join_strs(&[
            "unrecognized --microfat:prewarm invocation \"",
            &crate::lossy(arg1),
            "\"",
        ]));
    }

    for &arg in rest_args {
        if arg == b"--json" || arg == b"-json" {
            json_output = true;
        } else if arg == b"--verify" || arg == b"-verify" {
            verify_only = true;
        } else if arg == b"--prune" || arg == b"-prune" {
            prune = true;
        } else if crate::is_ignored_lifecycle_flag(arg) {
            continue;
        } else {
            return Err(crate::join_strs(&[
                "unexpected argument \"",
                &crate::lossy(arg),
                "\" for --microfat:prewarm",
            ]));
        }
    }

    if verify_only && prune {
        return Err(String::from("--verify and --prune are mutually exclusive"));
    }

    if target_indices.is_empty() {
        if let Some(def) = default_level {
            if let Some(idx) = find_variant_index_by_token(index, def) {
                push_unique(&mut target_indices, idx);
            }
        }
    }

    if target_indices.is_empty() {
        return Err(String::from(
            "no compatible selected variant; prewarm requires all or an explicit variant level",
        ));
    }

    Ok(PrewarmOptions {
        targets: target_indices,
        json_output,
        verify_only,
        prune,
    })
}

fn check_prewarm_admission(index: &ParsedFullIndex<'_>, targets: &[usize]) -> Result<(), String> {
    let mut total = 0u64;
    let mut seen: Vec<([u8; 32], u64, Option<[u8; 32]>)> = Vec::with_capacity(targets.len());
    for &idx in targets {
        let s = index.variant_summary(idx);
        if s.uncompressed_size == 0
            || s.uncompressed_size > microfat_stub_core::format::MAX_PAYLOAD_SIZE
        {
            return Err(crate::join_strs(&[
                "invalid uncompressed size for variant ",
                &crate::lossy(s.level),
            ]));
        }
        if let Some((_, prev_sz, prev_verity)) = seen.iter().find(|(sha, _, _)| *sha == s.sha256) {
            if *prev_sz != s.uncompressed_size {
                return Err(String::from(
                    "invalid prewarm payload accounting: conflicting declared sizes",
                ));
            }
            if *prev_verity != s.fsverity_sha256 {
                return Err(String::from(
                    "invalid prewarm payload accounting: conflicting declared fs-verity digests",
                ));
            }
            continue;
        }
        total = add_prewarm_bytes(total, s.uncompressed_size)
            .ok_or_else(|| String::from("invalid prewarm payload accounting: uint64 overflow"))?;
        seen.push((s.sha256, s.uncompressed_size, s.fsverity_sha256));
    }
    if !admit_prewarm_bytes(total, None) {
        return Err(String::from(
            "selected logical payload bytes exceed prewarm limit",
        ));
    }
    Ok(())
}

fn join_cache_path(cache_dir: &[u8], sha256_hex: &[u8; 64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(cache_dir.len() + 1 + 64);
    out.extend_from_slice(cache_dir);
    if !cache_dir.ends_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(sha256_hex);
    out
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    let mut buf = [0u8; 24];
    out.extend_from_slice(format_u64_decimal(v, &mut buf));
}

fn push_i64(out: &mut Vec<u8>, v: i64) {
    if v < 0 {
        out.push(b'-');
        push_u64(out, v.unsigned_abs());
    } else {
        push_u64(out, v as u64);
    }
}

fn push_prune_json_field(out: &mut Vec<u8>, cache_dir: &[u8], gc: &CachePruneReport) {
    out.extend_from_slice(b",\n  \"prune\": {\n");
    out.extend_from_slice(b"    \"event\": \"cache_gc\",\n");
    out.extend_from_slice(b"    \"timestamp_unix_nano\": ");
    push_u64(out, realtime_ns() as u64);
    out.extend_from_slice(b",\n    \"cache_dir\": \"");
    push_json_escaped(out, cache_dir);
    out.extend_from_slice(b"\",\n    \"exists\": true,\n    \"dry_run\": false");
    if !gc.kept_digests.is_empty() {
        out.extend_from_slice(b",\n    \"kept_digests\": [\n");
        for (i, hex) in gc.kept_digests.iter().enumerate() {
            if i > 0 {
                out.extend_from_slice(b",\n");
            }
            out.extend_from_slice(b"      \"");
            out.extend_from_slice(hex);
            out.push(b'"');
        }
        out.extend_from_slice(b"\n    ]");
    }
    out.extend_from_slice(b",\n    \"kept_count\": ");
    push_u64(out, gc.kept_count);
    out.extend_from_slice(b",\n    \"kept_bytes\": ");
    push_u64(out, gc.kept_bytes);
    out.extend_from_slice(b",\n    \"removed_count\": ");
    push_u64(out, gc.removed_count);
    out.extend_from_slice(b",\n    \"reclaimed_bytes\": ");
    push_u64(out, gc.reclaimed_bytes);
    out.extend_from_slice(b",\n    \"remaining_count\": ");
    push_u64(out, gc.remaining_count);
    out.extend_from_slice(b",\n    \"remaining_bytes\": ");
    push_u64(out, gc.remaining_bytes);
    out.extend_from_slice(b",\n    \"skipped_unsafe_count\": ");
    push_u64(out, gc.skipped_unsafe_count);
    out.extend_from_slice(b",\n    \"skipped_other_count\": ");
    push_u64(out, gc.skipped_other_count);
    out.extend_from_slice(b",\n    \"removed\": [");
    for (i, entry) in gc.removed.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(b"\n      {\n        \"name\": \"");
        push_json_escaped(out, &entry.name);
        out.extend_from_slice(b"\",\n        \"kind\": \"");
        out.extend_from_slice(entry.kind.as_bytes());
        out.extend_from_slice(b"\",\n        \"size_bytes\": ");
        push_u64(out, entry.size_bytes);
        out.extend_from_slice(b",\n        \"mtime_unix_nano\": ");
        push_i64(out, entry.mtime_unix_nano);
        out.extend_from_slice(b",\n        \"reason\": \"");
        out.extend_from_slice(entry.reason.as_bytes());
        out.extend_from_slice(b"\"\n      }");
    }
    if gc.removed.is_empty() {
        out.extend_from_slice(b"]\n  }\n");
    } else {
        out.extend_from_slice(b"\n    ]\n  }\n");
    }
}

fn format_prewarm_json(
    app_name: &[u8],
    cache_dir: &[u8],
    results: &[PrewarmResultItem<'_>],
    prune: Option<&CachePruneReport>,
) -> Result<Vec<u8>, String> {
    if core::str::from_utf8(app_name).is_err() {
        return Err(String::from(
            "cannot encode non-UTF-8 value in prewarm JSON output: /app_name",
        ));
    }
    if core::str::from_utf8(cache_dir).is_err() {
        return Err(String::from(
            "cannot encode non-UTF-8 path in prewarm JSON output: /cache_dir",
        ));
    }
    for r in results {
        if core::str::from_utf8(r.level).is_err() {
            return Err(String::from(
                "cannot encode non-UTF-8 value in prewarm JSON output: /results/level",
            ));
        }
        if core::str::from_utf8(&r.cached_path).is_err() {
            return Err(String::from(
                "cannot encode non-UTF-8 path in prewarm JSON output: /results/cached_path",
            ));
        }
    }
    if let Some(gc) = prune {
        for entry in &gc.removed {
            if core::str::from_utf8(&entry.name).is_err() {
                return Err(String::from(
                    "cannot encode non-UTF-8 entry name in prewarm JSON output: /prune/removed/name",
                ));
            }
        }
    }
    let extra_prune_cap = prune.map_or(0, |gc| {
        256 + gc.kept_digests.len() * 72 + gc.removed.len() * 192
    });
    let mut out = Vec::with_capacity(512 + results.len() * 256 + extra_prune_cap);
    out.extend_from_slice(b"{\n  \"event\": \"prewarm\",\n  \"timestamp_unix_nano\": ");
    push_u64(&mut out, realtime_ns() as u64);
    if !app_name.is_empty() {
        out.extend_from_slice(b",\n  \"app_name\": \"");
        push_json_escaped(&mut out, app_name);
        out.push(b'"');
    }
    out.extend_from_slice(b",\n  \"cache_dir\": \"");
    push_json_escaped(&mut out, cache_dir);
    out.extend_from_slice(b"\",\n  \"results\": [\n");
    for (i, r) in results.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(b",\n");
        }
        out.extend_from_slice(b"    {\n      \"level\": \"");
        push_json_escaped(&mut out, r.level);
        out.extend_from_slice(b"\",\n      \"sha256\": \"");
        out.extend_from_slice(&r.sha256_hex);
        out.extend_from_slice(b"\",\n      \"uncompressed_size\": ");
        push_u64(&mut out, r.uncompressed_size);
        out.extend_from_slice(b",\n      \"cached_path\": \"");
        push_json_escaped(&mut out, &r.cached_path);
        out.extend_from_slice(b"\",\n      \"already_cached\": ");
        out.extend_from_slice(if r.already_cached { b"true" } else { b"false" });
        if r.decompression_us > 0 {
            out.extend_from_slice(b",\n      \"decompression_us\": ");
            push_u64(&mut out, r.decompression_us);
        }
        out.extend_from_slice(b",\n      \"valid\": ");
        out.extend_from_slice(if r.valid { b"true" } else { b"false" });
        if !r.status.is_empty() {
            out.extend_from_slice(b",\n      \"status\": \"");
            out.extend_from_slice(r.status.as_bytes());
            out.push(b'"');
        }
        if !r.error.is_empty() {
            out.extend_from_slice(b",\n      \"error\": \"");
            push_json_escaped(&mut out, r.error.as_bytes());
            out.push(b'"');
        }
        out.extend_from_slice(b"\n    }");
    }
    if let Some(gc) = prune {
        out.extend_from_slice(b"\n  ]");
        push_prune_json_field(&mut out, cache_dir, gc);
        out.extend_from_slice(b"}\n");
    } else {
        out.extend_from_slice(b"\n  ]\n}\n");
    }
    Ok(out)
}

fn emit_prewarm_json(
    app_name: &[u8],
    cache_dir: &[u8],
    results: &[PrewarmResultItem<'_>],
    prune: Option<&CachePruneReport>,
) -> Result<(), String> {
    let out = format_prewarm_json(app_name, cache_dir, results, prune)?;
    write_stdout(&out);
    Ok(())
}

fn emit_prewarm_text(results: &[PrewarmResultItem<'_>], prune: Option<&CachePruneReport>) {
    for r in results {
        let mut line = Vec::with_capacity(192);
        if r.already_cached {
            line.extend_from_slice(b"[microfat] Variant '");
            line.extend_from_slice(r.level);
            line.extend_from_slice(b"' already cached at '");
            line.extend_from_slice(&r.cached_path);
            line.extend_from_slice(b"'\n");
        } else {
            line.extend_from_slice(b"[microfat] Prewarmed variant '");
            line.extend_from_slice(r.level);
            line.extend_from_slice(b"' to cache at '");
            line.extend_from_slice(&r.cached_path);
            line.extend_from_slice(b"' (");
            push_u64(&mut line, r.uncompressed_size);
            line.extend_from_slice(b" bytes in ");
            push_u64(&mut line, r.decompression_us);
            line.extend_from_slice(b" \xC2\xB5s)\n");
        }
        write_stdout(&line);
    }
    if let Some(gc) = prune {
        let mut line = Vec::with_capacity(96);
        line.extend_from_slice(b"[microfat] Pruned ");
        push_u64(&mut line, gc.removed_count);
        line.extend_from_slice(b" stale cache entries (");
        push_u64(&mut line, gc.reclaimed_bytes);
        line.extend_from_slice(b" bytes reclaimed)\n");
        write_stdout(&line);
    }
}

fn log_json_requested() -> bool {
    getenv_bytes(b"MICROFAT_LOG\0").is_some_and(|v| v.eq_ignore_ascii_case(b"json"))
}

struct SeenVerifyOutcome {
    sha256: [u8; 32],
    uncompressed_size: u64,
    fsverity_sha256: Option<[u8; 32]>,
    already_cached: bool,
    valid: bool,
    status: &'static str,
    error: &'static str,
}

struct MaterializeTargetsCtx<'a> {
    dir_fd: libc::c_int,
    cache_dir: &'a [u8],
    src_fd: libc::c_int,
    mapped: Option<&'a MappedFile>,
    euid: libc::uid_t,
    cgroup_limits: Option<CgroupLimits>,
}

fn verify_targets_in_dir_fd<'a>(
    dir_fd: libc::c_int,
    cache_dir: &[u8],
    index: &'a ParsedFullIndex<'a>,
    targets: &[usize],
    euid: libc::uid_t,
) -> Result<(Vec<PrewarmResultItem<'a>>, bool), String> {
    let mut results = Vec::with_capacity(targets.len());
    let mut all_valid = true;
    let mut seen_verify: Vec<SeenVerifyOutcome> = Vec::with_capacity(targets.len());
    for &idx in targets {
        let s = index.variant_summary(idx);
        let sha_hex = encode_hex_sha256(&s.sha256);
        let cached_path = join_cache_path(cache_dir, &sha_hex);
        let (already_cached, valid, status, error) = if let Some(prev) =
            seen_verify.iter().find(|entry| {
                entry.sha256 == s.sha256 && entry.uncompressed_size == s.uncompressed_size
            }) {
            if prev.fsverity_sha256 != s.fsverity_sha256 {
                return Err(String::from(
                    "invalid prewarm payload accounting: conflicting declared fs-verity digests",
                ));
            }
            if !prev.valid {
                all_valid = false;
            }
            (prev.already_cached, prev.valid, prev.status, prev.error)
        } else {
            let outcome = match inspect_cache_entry_at_fd(
                dir_fd,
                &s.sha256,
                s.fsverity_sha256.as_ref(),
                s.uncompressed_size,
                euid,
            ) {
                CacheVerifyStatus::Valid => (true, true, "valid", ""),
                CacheVerifyStatus::Missing(msg) => {
                    all_valid = false;
                    (false, false, "missing", msg)
                }
                CacheVerifyStatus::Corrupted {
                    already_cached,
                    msg,
                } => {
                    all_valid = false;
                    (already_cached, false, "corrupted", msg)
                }
            };
            seen_verify.push(SeenVerifyOutcome {
                sha256: s.sha256,
                uncompressed_size: s.uncompressed_size,
                fsverity_sha256: s.fsverity_sha256,
                already_cached: outcome.0,
                valid: outcome.1,
                status: outcome.2,
                error: outcome.3,
            });
            outcome
        };
        results.push(PrewarmResultItem {
            level: s.level,
            sha256_hex: sha_hex,
            uncompressed_size: s.uncompressed_size,
            cached_path,
            already_cached,
            decompression_us: 0,
            valid,
            status,
            error,
        });
    }
    Ok((results, all_valid))
}

fn materialize_targets_in_dir_fd<'a>(
    ctx: &MaterializeTargetsCtx<'_>,
    index: &'a ParsedFullIndex<'a>,
    targets: &[usize],
) -> Result<Vec<PrewarmResultItem<'a>>, String> {
    materialize_targets_in_dir_fd_with_hooks(
        ctx,
        index,
        targets,
        validate_cache_entry_at_fd_detailed,
        supports_fsverity_enable_at_dir_fd,
    )
}

fn materialize_targets_in_dir_fd_with_hooks<'a, V, P>(
    ctx: &MaterializeTargetsCtx<'_>,
    index: &'a ParsedFullIndex<'a>,
    targets: &[usize],
    mut validate_entry: V,
    mut probe_verity_enable: P,
) -> Result<Vec<PrewarmResultItem<'a>>, String>
where
    V: FnMut(
        libc::c_int,
        &[u8; 32],
        Option<&[u8; 32]>,
        u64,
        libc::uid_t,
    ) -> Result<Option<(OwnedFd, bool)>, CacheError>,
    P: FnMut(libc::c_int, libc::uid_t) -> bool,
{
    let dir_fd = ctx.dir_fd;
    let cache_dir = ctx.cache_dir;
    let src_fd = ctx.src_fd;
    let mapped = ctx.mapped;
    let euid = ctx.euid;
    let cgroup_limits = ctx.cgroup_limits;
    let mut results = Vec::with_capacity(targets.len());
    let mut seen_digests: Vec<([u8; 32], u64, Option<[u8; 32]>)> =
        Vec::with_capacity(targets.len());
    let mut dir_supports_verity_enable: Option<bool> = None;
    for &idx in targets {
        let s = index.variant_summary(idx);
        let sha_hex = encode_hex_sha256(&s.sha256);
        let cached_path = join_cache_path(cache_dir, &sha_hex);
        if let Some(&(_, _, prev_verity)) = seen_digests
            .iter()
            .find(|&&(sha, sz, _)| sha == s.sha256 && sz == s.uncompressed_size)
        {
            if prev_verity != s.fsverity_sha256 {
                return Err(String::from(
                    "invalid prewarm payload accounting: conflicting declared fs-verity digests",
                ));
            }
            results.push(PrewarmResultItem {
                level: s.level,
                sha256_hex: sha_hex,
                uncompressed_size: s.uncompressed_size,
                cached_path,
                already_cached: true,
                decompression_us: 0,
                valid: true,
                status: "already_cached",
                error: "",
            });
            continue;
        }
        let already = validate_entry(
            dir_fd,
            &s.sha256,
            s.fsverity_sha256.as_ref(),
            s.uncompressed_size,
            euid,
        )
        .map_err(|err| {
            crate::join_strs(&[
                "refusal to prewarm over symlink or non-regular file at ",
                &crate::lossy(&cached_path),
                ": ",
                err.msg(),
            ])
        })?;
        if let Some((entry_fd, needs_verity_upgrade)) = already {
            drop(entry_fd);
            let should_upgrade = if needs_verity_upgrade {
                *dir_supports_verity_enable.get_or_insert_with(|| probe_verity_enable(dir_fd, euid))
            } else {
                false
            };
            if !should_upgrade {
                seen_digests.push((s.sha256, s.uncompressed_size, s.fsverity_sha256));
                results.push(PrewarmResultItem {
                    level: s.level,
                    sha256_hex: sha_hex,
                    uncompressed_size: s.uncompressed_size,
                    cached_path,
                    already_cached: true,
                    decompression_us: 0,
                    valid: true,
                    status: "already_cached",
                    error: "",
                });
                continue;
            }
        }

        let summary = DispatchVariant {
            level: s.level,
            sha256: s.sha256,
            fsverity_sha256: s.fsverity_sha256,
            uncompressed_size: s.uncompressed_size,
        };
        let selected_idx = match index.variant_ref(idx) {
            VariantRef::V2(v) => {
                let dict = match index {
                    ParsedFullIndex::V2 { header, .. } => header.dict,
                    ParsedFullIndex::V3 { .. } => None,
                };
                SelectedIndex::V2(ValidatedIndex {
                    dict,
                    selected: *v,
                    variant_count: index.variant_count(),
                })
            }
            VariantRef::V3(parsed, v) => SelectedIndex::V3(parsed.into_validated(*v)),
        };
        let (budget, dict_cow) =
            prepare_prewarm_extraction(&selected_idx, cgroup_limits, src_fd, mapped).map_err(
                |msg| crate::join_strs(&["prewarming variant ", &crate::lossy(s.level), ": ", msg]),
            )?;
        let source = as_extraction_source(
            &selected_idx,
            &budget,
            dict_cow.as_ref().map(ByteCow::as_slice),
        );
        let t0 = monotonic_ns();
        materialize_nonexec_in_dir_fd(dir_fd, euid, src_fd, mapped, &summary, source).map_err(
            |err| {
                if err.errno() != 0 {
                    crate::join_strs(&[
                        "prewarming variant ",
                        &crate::lossy(s.level),
                        ": ",
                        err.msg(),
                        ": ",
                        errno_description(err.errno()),
                    ])
                } else {
                    crate::join_strs(&[
                        "prewarming variant ",
                        &crate::lossy(s.level),
                        ": ",
                        err.msg(),
                    ])
                }
            },
        )?;
        let decomp_us = monotonic_ns().saturating_sub(t0) / 1000;
        seen_digests.push((s.sha256, s.uncompressed_size, s.fsverity_sha256));
        results.push(PrewarmResultItem {
            level: s.level,
            sha256_hex: sha_hex,
            uncompressed_size: s.uncompressed_size,
            cached_path,
            already_cached: false,
            decompression_us: decomp_us,
            valid: true,
            status: "extracted",
            error: "",
        });
    }
    Ok(results)
}

fn finalize_prewarm_output<F>(
    app_name: &[u8],
    cache_dir: &[u8],
    results: &[PrewarmResultItem<'_>],
    emit_json: bool,
    prune: bool,
    run_prune: F,
) -> Result<(), String>
where
    F: FnOnce() -> Result<CachePruneReport, String>,
{
    let prune_outcome: Result<Option<CachePruneReport>, String> = if prune {
        run_prune().map(Some)
    } else {
        Ok(None)
    };

    match prune_outcome {
        Ok(prune_report) => {
            if emit_json {
                match format_prewarm_json(app_name, cache_dir, results, prune_report.as_ref()) {
                    Ok(out) => write_stdout(&out),
                    Err(err) => {
                        if prune_report.is_some() {
                            if let Ok(fallback) =
                                format_prewarm_json(app_name, cache_dir, results, None)
                            {
                                write_stdout(&fallback);
                            }
                        }
                        return Err(err);
                    }
                }
            } else {
                emit_prewarm_text(results, prune_report.as_ref());
            }
            Ok(())
        }
        Err(prune_err) => {
            if emit_json {
                let _ = emit_prewarm_json(app_name, cache_dir, results, None);
            } else {
                emit_prewarm_text(results, None);
            }
            Err(prune_err)
        }
    }
}

pub fn run_prewarm(
    src_fd: libc::c_int,
    mapped: Option<&MappedFile>,
    index: &ParsedFullIndex<'_>,
    default_level: Option<&[u8]>,
    arg1: &[u8],
    rest_args: &[&[u8]],
) -> Result<(), String> {
    let initial_json = arg1.ends_with(b"=json") || crate::info::has_json_flag(rest_args);
    let initial_verify = has_verify_flag(rest_args);
    let opts = parse_prewarm_args(
        arg1,
        rest_args,
        index,
        default_level,
        initial_json,
        initial_verify,
    )?;
    let emit_json = opts.json_output || log_json_requested();

    // SAFETY: `libc::geteuid` takes no pointers and cannot fail.
    let euid = unsafe { libc::geteuid() };

    if opts.verify_only {
        let (dir_fd, cache_dir) = resolve_existing_cache_dir_for_verify(euid)
            .map_err(|err| crate::join_strs(&["resolving cache directory: ", err.msg()]))?;
        if emit_json && core::str::from_utf8(&cache_dir).is_err() {
            return Err(String::from(
                "cannot encode non-UTF-8 path in prewarm JSON output: /cache_dir",
            ));
        }
        let (results, all_valid) =
            verify_targets_in_dir_fd(dir_fd.as_raw_fd(), &cache_dir, index, &opts.targets, euid)?;
        if emit_json {
            emit_prewarm_json(index.app_name(), &cache_dir, &results, None)?;
        } else {
            for r in &results {
                let mut line = Vec::with_capacity(192);
                if r.valid {
                    line.extend_from_slice(b"[microfat] Cache valid for variant '");
                    line.extend_from_slice(r.level);
                    line.extend_from_slice(b"' at '");
                    line.extend_from_slice(&r.cached_path);
                    line.extend_from_slice(b"' (");
                    push_u64(&mut line, r.uncompressed_size);
                    line.extend_from_slice(b" bytes, sha256: ");
                    line.extend_from_slice(&r.sha256_hex[..12]);
                    line.extend_from_slice(b"...)\n");
                } else {
                    line.extend_from_slice(b"[microfat] Cache invalid for variant '");
                    line.extend_from_slice(r.level);
                    line.extend_from_slice(b"' at '");
                    line.extend_from_slice(&r.cached_path);
                    line.extend_from_slice(b"': status=");
                    line.extend_from_slice(r.status.as_bytes());
                    line.extend_from_slice(b" (");
                    line.extend_from_slice(r.error.as_bytes());
                    line.extend_from_slice(b")\n");
                }
                write_stdout(&line);
            }
        }
        if !all_valid {
            return Err(String::from(
                "cache verification failed for one or more variants",
            ));
        }
        return Ok(());
    }

    check_prewarm_admission(index, &opts.targets)?;
    if emit_json {
        if core::str::from_utf8(index.app_name()).is_err() {
            return Err(String::from(
                "cannot encode non-UTF-8 app name in prewarm JSON output: /app_name",
            ));
        }
        for &idx in &opts.targets {
            let s = index.variant_summary(idx);
            if core::str::from_utf8(s.level).is_err() {
                return Err(String::from(
                    "cannot encode non-UTF-8 variant level in prewarm JSON output: /results/level",
                ));
            }
        }
    }
    let (dir_fd, cache_dir) = resolve_or_create_cache_dir_with_path_checked(euid, emit_json)
        .map_err(|err| crate::join_strs(&["resolving cache directory: ", err.msg()]))?;
    if emit_json && core::str::from_utf8(&cache_dir).is_err() {
        return Err(String::from(
            "cannot encode non-UTF-8 path in prewarm JSON output: /cache_dir",
        ));
    }

    let cgroup_limits = resolve_cgroup_limits_custom(b"/sys/fs/cgroup", b"/proc/self/cgroup\0");
    let mat_ctx = MaterializeTargetsCtx {
        dir_fd: dir_fd.as_raw_fd(),
        cache_dir: &cache_dir,
        src_fd,
        mapped,
        euid,
        cgroup_limits,
    };
    let results = materialize_targets_in_dir_fd(&mat_ctx, index, &opts.targets)?;

    finalize_prewarm_output(
        index.app_name(),
        &cache_dir,
        &results,
        emit_json,
        opts.prune,
        || {
            let mut keep_sha256 = Vec::with_capacity(index.variant_count());
            for i in 0..index.variant_count() {
                keep_sha256.push(index.variant_summary(i).sha256);
            }
            prune_cache_dir_at_fd(dir_fd.as_raw_fd(), euid, &keep_sha256).map_err(|err| {
                if err.errno() != 0 {
                    crate::join_strs(&[
                        "pruning stale cache entries: ",
                        err.msg(),
                        ": ",
                        errno_description(err.errno()),
                    ])
                } else {
                    crate::join_strs(&["pruning stale cache entries: ", err.msg()])
                }
            })
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use microfat_stub_core::format::{Compression, SelectedVariant, V2Header};

    #[test]
    fn parses_prewarm_flags_levels_and_errors() {
        let index = ParsedFullIndex::V2 {
            header: V2Header {
                version: 2,
                app_name: b"app",
                target_os: b"linux",
                target_arch: b"amd64",
                created_unix: 0,
                dict: None,
                variant_count: 2,
            },
            variants: alloc::vec![
                SelectedVariant {
                    level: b"v1",
                    offset: 100,
                    compressed_size: 10,
                    uncompressed_size: 20,
                    sha256: [1; 32],
                    compression: Compression::Zstd,
                    rank: 1,
                },
                SelectedVariant {
                    level: b"v3",
                    offset: 200,
                    compressed_size: 10,
                    uncompressed_size: 30,
                    sha256: [2; 32],
                    compression: Compression::Zstd,
                    rank: 3,
                },
            ],
        };

        let opts1 = parse_prewarm_args(
            b"--microfat:prewarm=all,verify,json",
            &[],
            &index,
            None,
            false,
            false,
        )
        .expect("all,verify,json");
        assert_eq!(opts1.targets, alloc::vec![0, 1]);
        assert!(opts1.json_output);
        assert!(opts1.verify_only);
        assert!(!opts1.prune);

        let opts2 = parse_prewarm_args(
            b"--microfat:prewarm=amd64_v3",
            &[b"--json", b"-verify"],
            &index,
            None,
            false,
            false,
        )
        .expect("normalized level + trailing flags");
        assert_eq!(opts2.targets, alloc::vec![1]);
        assert!(opts2.json_output);
        assert!(opts2.verify_only);
        assert!(!opts2.prune);

        let opts_prune_comma = parse_prewarm_args(
            b"--microfat:prewarm=all,PrUne",
            &[],
            &index,
            None,
            false,
            false,
        )
        .expect("all,PrUne");
        assert_eq!(opts_prune_comma.targets, alloc::vec![0, 1]);
        assert!(opts_prune_comma.prune);
        assert!(!opts_prune_comma.verify_only);

        let opts_prune_flag = parse_prewarm_args(
            b"--microfat:prewarm",
            &[b"--prune", b"--json"],
            &index,
            Some(b"v1"),
            false,
            false,
        )
        .expect("--prune --json with default level");
        assert_eq!(opts_prune_flag.targets, alloc::vec![0]);
        assert!(opts_prune_flag.prune);
        assert!(opts_prune_flag.json_output);

        let opts_prune_short = parse_prewarm_args(
            b"--microfat:prewarm=v3",
            &[b"-prune"],
            &index,
            None,
            false,
            false,
        )
        .expect("-prune");
        assert_eq!(opts_prune_short.targets, alloc::vec![1]);
        assert!(opts_prune_short.prune);

        // Mutual exclusion between verify and prune.
        for (a1, rest, init_v) in [
            (
                b"--microfat:prewarm=all,verify,prune".as_slice(),
                [].as_slice(),
                false,
            ),
            (
                b"--microfat:prewarm=all,verify".as_slice(),
                [b"--prune".as_slice()].as_slice(),
                false,
            ),
            (
                b"--microfat:prewarm=all,prune".as_slice(),
                [b"-verify".as_slice()].as_slice(),
                false,
            ),
            (
                b"--microfat:prewarm".as_slice(),
                [b"--verify".as_slice(), b"--prune".as_slice()].as_slice(),
                true,
            ),
        ] {
            let err = parse_prewarm_args(a1, rest, &index, Some(b"v1"), false, init_v)
                .expect_err("verify + prune must fail closed");
            assert!(err.contains("mutually exclusive"));
        }

        let err = parse_prewarm_args(
            b"--microfat:prewarm=v9",
            &[],
            &index,
            Some(b"v1"),
            false,
            false,
        )
        .expect_err("unknown level");
        assert!(err.contains("not found in binary manifest"));

        let no_default_err =
            parse_prewarm_args(b"--microfat:prewarm", &[], &index, None, false, false)
                .expect_err("no compatible selected variant");
        assert!(no_default_err.contains("requires all or an explicit variant level"));

        // Ignored lifecycle flags must be accepted cleanly.
        assert!(parse_prewarm_args(
            b"--microfat:prewarm=all",
            &[
                b"--microfat:break-hardlinks",
                b"--microfat:metadata-policy=invalid",
                b"--microfat:metadata-policy",
            ],
            &index,
            None,
            false,
            false,
        )
        .is_ok());

        // Unknown flags, `--`, and stray positional args must fail closed.
        for bad in [b"--bogus".as_slice(), b"--", b"extra-pos", b"-x"] {
            assert!(
                parse_prewarm_args(
                    b"--microfat:prewarm=all",
                    &[bad],
                    &index,
                    None,
                    false,
                    false
                )
                .is_err(),
                "expected prewarm to reject {:?}",
                core::str::from_utf8(bad)
            );
            assert!(
                parse_prewarm_args(
                    b"--microfat:prewarm",
                    &[bad],
                    &index,
                    Some(b"v1"),
                    false,
                    false
                )
                .is_err(),
                "expected prewarm (default level) to reject {:?}",
                core::str::from_utf8(bad)
            );
        }
    }

    #[test]
    fn prewarm_extraction_enforces_cgroup_memory_and_v3_cpu_quota() {
        use microfat_stub_core::format::{Compression, SelectedVariant};
        use microfat_stub_core::format_v3::parse_v3_index_all;
        use microfat_stub_runtime::io::{bytes_to_cstr, open_nul_readonly};
        use std::os::unix::ffi::OsStrExt;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "microfat-prewarm-cgroup-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let src_path = dir.join("fixture.bin");
        std::fs::write(&src_path, vec![0u8; 4096]).unwrap();
        let src_c = bytes_to_cstr(src_path.as_os_str().as_bytes()).unwrap();
        let src_fd = open_nul_readonly(&src_c).unwrap();

        // Tight memory cgroup must refuse V2 Zstd prewarm extraction.
        let v2_sel = SelectedIndex::V2(ValidatedIndex {
            dict: None,
            selected: SelectedVariant {
                level: b"v3",
                offset: 0,
                compressed_size: 16,
                uncompressed_size: 128 * 1024 * 1024,
                sha256: [0x11; 32],
                compression: Compression::Zstd,
                rank: 3,
            },
            variant_count: 1,
        });
        let tight_limits = CgroupLimits {
            version: 2,
            memory_limit: Some(16 * 1024 * 1024),
            memory_high: None,
            effective_memory_limit: Some(16 * 1024 * 1024),
            live_memfd_ceiling: None,
            quota_us: 100_000,
            period_us: 100_000,
        };
        let err = prepare_prewarm_extraction(&v2_sel, Some(tight_limits), src_fd.as_raw_fd(), None)
            .err()
            .expect("tight memory cgroup must reject prewarm extraction");
        assert!(err.contains("exceeds") || err.contains("window"));

        // Format v3 extraction under a 1-CPU quota must cap decode workers to 1.
        let raw_v3 = crate::test_fixtures::synthetic_v3_four_block_index();
        let mut vars_v3 = Vec::new();
        let parsed_v3 = parse_v3_index_all(&raw_v3, 2048, |v| vars_v3.push(v)).unwrap();
        let v3_sel = SelectedIndex::V3(parsed_v3.into_validated(vars_v3[0]));
        let one_cpu_limits = CgroupLimits {
            version: 2,
            memory_limit: Some(1024 * 1024 * 1024),
            memory_high: None,
            effective_memory_limit: Some(1024 * 1024 * 1024),
            live_memfd_ceiling: None,
            quota_us: 50_000,
            period_us: 100_000,
        };
        let (budget, _) =
            prepare_prewarm_extraction(&v3_sel, Some(one_cpu_limits), src_fd.as_raw_fd(), None)
                .expect("1-CPU roomy cgroup must allow v3 extraction");
        match budget {
            PreparedBudget::V3(plan) => assert_eq!(plan.workers, 1),
            PreparedBudget::V2(_) => panic!("expected V3 budget"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn format_prewarm_json_rejects_non_utf8_and_roundtrips_unicode_and_escapes() {
        let valid_item = PrewarmResultItem {
            level: b"v3",
            sha256_hex: [b'a'; 64],
            uncompressed_size: 4096,
            cached_path: "/tmp/cache-日本語-\"q\"\\x/aaa".as_bytes().to_vec(),
            already_cached: true,
            decompression_us: 0,
            valid: true,
            status: "already_cached",
            error: "",
        };
        let encoded = format_prewarm_json(
            b"demo",
            "/tmp/cache-日本語-\"q\"\\x".as_bytes(),
            &[valid_item],
            None,
        )
        .expect("valid UTF-8 Unicode path with quotes/backslashes must encode");
        let text = core::str::from_utf8(&encoded).expect("output must be strict UTF-8");
        assert!(text.contains("cache-日本語-\\\"q\\\"\\\\x"));
        assert!(!text.contains("\"prune\""));

        let prune_report = CachePruneReport {
            kept_digests: alloc::vec![[b'a'; 64]],
            kept_count: 1,
            kept_bytes: 4096,
            removed_count: 1,
            reclaimed_bytes: 1234,
            remaining_count: 1,
            remaining_bytes: 4096,
            skipped_unsafe_count: 2,
            skipped_other_count: 3,
            removed: alloc::vec![microfat_stub_runtime::cache::PrunedEntry {
                name: [b'b'; 64].to_vec(),
                kind: "digest",
                size_bytes: 1234,
                mtime_unix_nano: 1_700_000_000_000_000_000,
                reason: "superseded",
            }],
        };
        let encoded_with_prune = format_prewarm_json(
            b"demo",
            b"/tmp/cache",
            &[PrewarmResultItem {
                level: b"v3",
                sha256_hex: [b'a'; 64],
                uncompressed_size: 4096,
                cached_path: b"/tmp/cache/aaa".to_vec(),
                already_cached: true,
                decompression_us: 0,
                valid: true,
                status: "already_cached",
                error: "",
            }],
            Some(&prune_report),
        )
        .expect("prune JSON must encode");
        let prune_text = core::str::from_utf8(&encoded_with_prune).unwrap();
        assert!(prune_text.contains("\"prune\": {"));
        assert!(prune_text.contains("\"event\": \"cache_gc\""));
        assert!(prune_text.contains("\"exists\": true"));
        assert!(prune_text.contains("\"dry_run\": false"));
        assert!(prune_text.contains("\"kept_digests\": ["));
        assert!(prune_text.contains("\"removed_count\": 1"));
        assert!(prune_text.contains("\"reclaimed_bytes\": 1234"));
        assert!(prune_text.contains("\"reason\": \"superseded\""));

        let bad_prune_report = CachePruneReport {
            kept_digests: Vec::new(),
            kept_count: 0,
            kept_bytes: 0,
            removed_count: 1,
            reclaimed_bytes: 10,
            remaining_count: 0,
            remaining_bytes: 0,
            skipped_unsafe_count: 0,
            skipped_other_count: 0,
            removed: alloc::vec![microfat_stub_runtime::cache::PrunedEntry {
                name: b".exec-\xff.tmp".to_vec(),
                kind: "staging",
                size_bytes: 10,
                mtime_unix_nano: 0,
                reason: "stale_staging",
            }],
        };
        let prune_utf8_err =
            format_prewarm_json(b"demo", b"/tmp/cache", &[], Some(&bad_prune_report))
                .expect_err("non-UTF-8 removed entry name must fail closed");
        assert!(prune_utf8_err.contains("/prune/removed/name"));

        let bad_dir = b"/tmp/cache-\xff";
        let bad_item = PrewarmResultItem {
            level: b"v3",
            sha256_hex: [b'a'; 64],
            uncompressed_size: 4096,
            cached_path: b"/tmp/cache-\xff/aaa".to_vec(),
            already_cached: false,
            decompression_us: 10,
            valid: true,
            status: "extracted",
            error: "",
        };
        let err = format_prewarm_json(b"demo", bad_dir, &[bad_item], None)
            .expect_err("non-UTF-8 cache_dir must fail closed");
        assert!(err.contains("/cache_dir"));

        // Empty --microfat:prewarm= and comma-only --microfat:prewarm=, must fail closed.
        let empty_v2 = ParsedFullIndex::V2 {
            header: V2Header {
                version: 2,
                app_name: b"demo",
                target_os: b"linux",
                target_arch: b"amd64",
                created_unix: 0,
                dict: None,
                variant_count: 0,
            },
            variants: Vec::new(),
        };
        assert!(
            parse_prewarm_args(b"--microfat:prewarm=", &[], &empty_v2, None, false, false).is_err()
        );
        assert!(parse_prewarm_args(
            b"--microfat:prewarm= , ",
            &[],
            &empty_v2,
            None,
            false,
            false
        )
        .is_err());
    }

    #[test]
    fn prewarm_and_verify_deduplicate_aliased_digests() {
        use microfat_stub_core::format::{Compression, SelectedVariant, V2Header};
        use microfat_stub_runtime::io::{bytes_to_cstr, open_nul_readonly, OwnedFd};
        use microfat_stub_runtime::sha256_hw::FastSha256;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "microfat-prewarm-dedup-{}-{nanos}",
            std::process::id()
        ));
        let cache_dir = dir.join("cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let payload = b"#!/bin/sh\necho aliased-tier-payload\n";
        let sha = FastSha256::digest(payload);
        let src_path = dir.join("src.bin");
        std::fs::write(&src_path, payload).unwrap();
        let src_c = bytes_to_cstr(src_path.as_os_str().as_bytes()).unwrap();
        let src_fd = open_nul_readonly(&src_c).unwrap();

        let cache_c = bytes_to_cstr(cache_dir.as_os_str().as_bytes()).unwrap();
        let dir_raw = unsafe {
            libc::open(
                cache_c.as_ptr().cast(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        assert!(dir_raw >= 0);
        let dir_fd = OwnedFd::from_raw(dir_raw);
        let euid = unsafe { libc::geteuid() };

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
                    compressed_size: payload.len() as u64,
                    uncompressed_size: payload.len() as u64,
                    sha256: sha,
                    compression: Compression::None,
                    rank: 1,
                },
                SelectedVariant {
                    level: b"v2",
                    offset: 0,
                    compressed_size: payload.len() as u64,
                    uncompressed_size: payload.len() as u64,
                    sha256: sha,
                    compression: Compression::None,
                    rank: 2,
                },
            ],
        };

        let mat_ctx = MaterializeTargetsCtx {
            dir_fd: dir_fd.as_raw_fd(),
            cache_dir: cache_dir.as_os_str().as_bytes(),
            src_fd: src_fd.as_raw_fd(),
            mapped: None,
            euid,
            cgroup_limits: None,
        };
        let results =
            materialize_targets_in_dir_fd(&mat_ctx, &index, &[0, 1]).expect("aliased materialize");
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].status, "extracted");
        assert!(!results[0].already_cached);
        assert_eq!(results[1].status, "already_cached");
        assert!(results[1].already_cached);
        assert_eq!(results[1].decompression_us, 0);

        let (v_res, all_ok) = verify_targets_in_dir_fd(
            dir_fd.as_raw_fd(),
            cache_dir.as_os_str().as_bytes(),
            &index,
            &[0, 1],
            euid,
        )
        .expect("verify aliased targets");
        assert!(all_ok);
        assert_eq!(v_res[0].status, "valid");
        assert_eq!(v_res[1].status, "valid");

        // Remove cached file -> verify reports missing for both aliased tiers.
        std::fs::remove_file(std::path::Path::new(
            core::str::from_utf8(&results[0].cached_path).unwrap(),
        ))
        .unwrap();
        let (v_miss, miss_ok) = verify_targets_in_dir_fd(
            dir_fd.as_raw_fd(),
            cache_dir.as_os_str().as_bytes(),
            &index,
            &[0, 1],
            euid,
        )
        .expect("verify missing aliased targets");
        assert!(!miss_ok);
        assert_eq!(v_miss[0].status, "missing");
        assert_eq!(v_miss[1].status, "missing");

        // Post-materialization prune failure returns error without panicking.
        let prune_fail = finalize_prewarm_output(
            b"demo",
            cache_dir.as_os_str().as_bytes(),
            &results,
            true,
            true,
            || Err(String::from("simulated prune error")),
        )
        .expect_err("prune failure must return Err");
        assert_eq!(prune_fail, "simulated prune error");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prewarm_dedups_and_rejects_conflicting_fsverity_digests() {
        use microfat_stub_core::format_v3::{
            parse_v3_index_all, V3BlockCodec, V3_VARIANT_FLAG_FSVERITY,
        };
        use microfat_stub_runtime::io::{bytes_to_cstr, open_nul_readonly, OwnedFd};
        use microfat_stub_runtime::sha256_hw::FastSha256;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;

        let build_v3 = |verity0: Option<[u8; 32]>,
                        verity1: Option<[u8; 32]>,
                        payload_len: u32,
                        sha: [u8; 32]| {
            let mut raw = Vec::new();
            crate::test_fixtures::push_v3_index_header(&mut raw, b"demo", None);
            raw.extend_from_slice(&1u32.to_le_bytes());
            crate::test_fixtures::push_v3_block(
                &mut raw,
                0,
                payload_len,
                payload_len,
                V3BlockCodec::None,
                sha,
            );
            raw.extend_from_slice(&2u32.to_le_bytes());
            for (lvl, verity) in [(b"v1".as_slice(), verity0), (b"v2".as_slice(), verity1)] {
                raw.push(lvl.len() as u8);
                raw.extend_from_slice(lvl);
                raw.push(if verity.is_some() {
                    V3_VARIANT_FLAG_FSVERITY
                } else {
                    0
                });
                raw.extend_from_slice(&u64::from(payload_len).to_le_bytes());
                raw.extend_from_slice(&sha);
                if let Some(v) = verity {
                    raw.extend_from_slice(&v);
                }
                raw.extend_from_slice(&0u32.to_le_bytes());
                raw.extend_from_slice(&1u32.to_le_bytes());
                raw.extend_from_slice(&0u32.to_le_bytes());
                raw.extend_from_slice(&0u64.to_le_bytes());
                raw.extend_from_slice(&payload_len.to_le_bytes());
                raw.push(0);
            }
            raw
        };

        let payload = b"#!/bin/sh\necho prewarm-fsverity\n";
        let sha = FastSha256::digest(payload);
        let v_a = microfat_stub_runtime::fsverity::compute_fsverity_sha256(payload);
        let v_b = [0xBB; 32];
        let plen = u32::try_from(payload.len()).unwrap();

        // Conflicting fsverity_sha256 on identical (sha256, uncompressed_size) must fail closed.
        let conflict_raw = build_v3(Some(v_a), Some(v_b), plen, sha);
        let mut conflict_vars = Vec::new();
        let conflict_parsed =
            parse_v3_index_all(&conflict_raw, u64::from(plen), |v| conflict_vars.push(v)).unwrap();
        let conflict_idx = ParsedFullIndex::V3 {
            parsed: conflict_parsed,
            variants: conflict_vars,
        };
        let err = check_prewarm_admission(&conflict_idx, &[0, 1])
            .expect_err("conflicting fsverity digests must fail admission");
        assert!(err.contains("fs-verity"));

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "microfat-prewarm-verity-{}-{nanos}",
            std::process::id()
        ));
        let cache_dir = dir.join("cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let src_path = dir.join("src.bin");
        std::fs::write(&src_path, payload).unwrap();
        let src_c = bytes_to_cstr(src_path.as_os_str().as_bytes()).unwrap();
        let src_fd = open_nul_readonly(&src_c).unwrap();
        let cache_c = bytes_to_cstr(cache_dir.as_os_str().as_bytes()).unwrap();
        let dir_raw = unsafe {
            libc::open(
                cache_c.as_ptr().cast(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        assert!(dir_raw >= 0);
        let dir_fd = OwnedFd::from_raw(dir_raw);
        let euid = unsafe { libc::geteuid() };

        assert!(verify_targets_in_dir_fd(
            dir_fd.as_raw_fd(),
            cache_dir.as_os_str().as_bytes(),
            &conflict_idx,
            &[0, 1],
            euid,
        )
        .is_err());

        let same_raw = build_v3(Some(v_a), Some(v_a), plen, sha);
        let mut same_vars = Vec::new();
        let same_parsed =
            parse_v3_index_all(&same_raw, u64::from(plen), |v| same_vars.push(v)).unwrap();
        let same_idx = ParsedFullIndex::V3 {
            parsed: same_parsed,
            variants: same_vars,
        };
        assert!(check_prewarm_admission(&same_idx, &[0, 1]).is_ok());

        // Read-only --verify does not materialize on miss.
        let (v_missing, ok_missing) = verify_targets_in_dir_fd(
            dir_fd.as_raw_fd(),
            cache_dir.as_os_str().as_bytes(),
            &same_idx,
            &[0, 1],
            euid,
        )
        .expect("verify missing");
        assert!(!ok_missing);
        assert_eq!(v_missing[0].status, "missing");

        // Prewarm materializes (falling back cleanly on tmpfs) and deduplicates second tier.
        let mat_ctx = MaterializeTargetsCtx {
            dir_fd: dir_fd.as_raw_fd(),
            cache_dir: cache_dir.as_os_str().as_bytes(),
            src_fd: src_fd.as_raw_fd(),
            mapped: None,
            euid,
            cgroup_limits: None,
        };
        let m1 = materialize_targets_in_dir_fd(&mat_ctx, &same_idx, &[0, 1])
            .expect("materialize matching verity tiers");
        assert_eq!(m1[0].status, "extracted");
        assert_eq!(m1[1].status, "already_cached");

        // Second prewarm on non-verity mount returns already_cached without re-extracting.
        let m2 = materialize_targets_in_dir_fd(&mat_ctx, &same_idx, &[0])
            .expect("second prewarm on non-verity mount");
        assert_eq!(m2[0].status, "already_cached");
        assert!(m2[0].already_cached);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prewarm_enodata_probes_dir_fd_once_and_preserves_inode_when_unsupported() {
        use microfat_stub_core::format_v3::{
            parse_v3_index_all, V3BlockCodec, V3_VARIANT_FLAG_FSVERITY,
        };
        use microfat_stub_runtime::fsverity::compute_fsverity_sha256;
        use microfat_stub_runtime::io::{bytes_to_cstr, open_nul_readonly};
        use microfat_stub_runtime::sha256_hw::FastSha256;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let p0 = b"#!/bin/sh\necho prewarm-enodata-variant-zero\n";
        let p1 = b"#!/bin/sh\necho prewarm-enodata-variant-one!\n";
        let sha0 = FastSha256::digest(p0);
        let sha1 = FastSha256::digest(p1);
        let verity0 = compute_fsverity_sha256(p0);
        let verity1 = compute_fsverity_sha256(p1);

        let mut src_bytes = Vec::new();
        src_bytes.extend_from_slice(p0);
        src_bytes.extend_from_slice(p1);

        let mut raw = Vec::new();
        crate::test_fixtures::push_v3_index_header(&mut raw, b"demo", None);
        raw.extend_from_slice(&2u32.to_le_bytes());
        crate::test_fixtures::push_v3_block(
            &mut raw,
            0,
            p0.len() as u32,
            p0.len() as u32,
            V3BlockCodec::None,
            sha0,
        );
        crate::test_fixtures::push_v3_block(
            &mut raw,
            p0.len() as u64,
            p1.len() as u32,
            p1.len() as u32,
            V3BlockCodec::None,
            sha1,
        );
        raw.extend_from_slice(&2u32.to_le_bytes());
        for (blk_idx, lvl, sz, sha, verity) in [
            (0u32, b"v1".as_slice(), p0.len(), sha0, verity0),
            (1u32, b"v2".as_slice(), p1.len(), sha1, verity1),
        ] {
            raw.push(lvl.len() as u8);
            raw.extend_from_slice(lvl);
            raw.push(V3_VARIANT_FLAG_FSVERITY);
            raw.extend_from_slice(&(sz as u64).to_le_bytes());
            raw.extend_from_slice(&sha);
            raw.extend_from_slice(&verity);
            raw.extend_from_slice(&0u32.to_le_bytes());
            raw.extend_from_slice(&1u32.to_le_bytes());
            raw.extend_from_slice(&blk_idx.to_le_bytes());
            raw.extend_from_slice(&0u64.to_le_bytes());
            raw.extend_from_slice(&(sz as u32).to_le_bytes());
            raw.push(0);
        }

        let mut vars = Vec::new();
        let parsed = parse_v3_index_all(&raw, src_bytes.len() as u64, |v| vars.push(v)).unwrap();
        let idx = ParsedFullIndex::V3 {
            parsed,
            variants: vars,
        };

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "microfat-prewarm-enodata-{}-{nanos}",
            std::process::id()
        ));
        let cache_dir = dir.join("cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let src_path = dir.join("src.bin");
        std::fs::write(&src_path, &src_bytes).unwrap();
        let src_c = bytes_to_cstr(src_path.as_os_str().as_bytes()).unwrap();
        let src_fd = open_nul_readonly(&src_c).unwrap();
        let cache_c = bytes_to_cstr(cache_dir.as_os_str().as_bytes()).unwrap();
        let dir_raw = unsafe {
            libc::open(
                cache_c.as_ptr().cast(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        assert!(dir_raw >= 0);
        let dir_fd = OwnedFd::from_raw(dir_raw);
        let euid = unsafe { libc::geteuid() };

        let mat_ctx = MaterializeTargetsCtx {
            dir_fd: dir_fd.as_raw_fd(),
            cache_dir: cache_dir.as_os_str().as_bytes(),
            src_fd: src_fd.as_raw_fd(),
            mapped: None,
            euid,
            cgroup_limits: None,
        };

        let initial = materialize_targets_in_dir_fd(&mat_ctx, &idx, &[0, 1]).unwrap();
        assert_eq!(initial[0].status, "extracted");
        assert_eq!(initial[1].status, "extracted");
        let path0 = std::path::Path::new(core::str::from_utf8(&initial[0].cached_path).unwrap());
        let path1 = std::path::Path::new(core::str::from_utf8(&initial[1].cached_path).unwrap());
        let id0 = (
            std::fs::metadata(path0).unwrap().dev(),
            std::fs::metadata(path0).unwrap().ino(),
        );
        let id1 = (
            std::fs::metadata(path1).unwrap().dev(),
            std::fs::metadata(path1).unwrap().ino(),
        );

        // Simulate ENODATA (`needs_verity_upgrade = true`) on an unsupported mount: probe runs ONCE.
        let mut unsupported_probes = 0usize;
        let idempotent = materialize_targets_in_dir_fd_with_hooks(
            &mat_ctx,
            &idx,
            &[0, 1],
            |d_fd, sha, verity, sz, uid| {
                validate_cache_entry_at_fd_detailed(d_fd, sha, verity, sz, uid)
                    .map(|opt| opt.map(|(fd, _)| (fd, true)))
            },
            |_, _| {
                unsupported_probes += 1;
                false
            },
        )
        .unwrap();
        assert_eq!(unsupported_probes, 1);
        assert!(idempotent
            .iter()
            .all(|r| r.already_cached && r.status == "already_cached"));
        assert_eq!(
            (
                std::fs::metadata(path0).unwrap().dev(),
                std::fs::metadata(path0).unwrap().ino()
            ),
            id0
        );
        assert_eq!(
            (
                std::fs::metadata(path1).unwrap().dev(),
                std::fs::metadata(path1).unwrap().ino()
            ),
            id1
        );

        // Simulate ENODATA (`needs_verity_upgrade = true`) when dir_fd supports enable: probe runs ONCE and upgrades both.
        let mut supported_probes = 0usize;
        let upgraded = materialize_targets_in_dir_fd_with_hooks(
            &mat_ctx,
            &idx,
            &[0, 1],
            |d_fd, sha, verity, sz, uid| {
                validate_cache_entry_at_fd_detailed(d_fd, sha, verity, sz, uid)
                    .map(|opt| opt.map(|(fd, _)| (fd, true)))
            },
            |_, _| {
                supported_probes += 1;
                true
            },
        )
        .unwrap();
        assert_eq!(supported_probes, 1);
        assert!(upgraded
            .iter()
            .all(|r| !r.already_cached && r.status == "extracted"));

        // Corrupted fsverity_sha256 on a non-verity mount must fail cold prewarm before renameat.
        let mut corrupt_verity = verity0;
        corrupt_verity[0] ^= 0xff;
        let mut corrupt_raw = Vec::new();
        crate::test_fixtures::push_v3_index_header(&mut corrupt_raw, b"demo", None);
        corrupt_raw.extend_from_slice(&1u32.to_le_bytes());
        crate::test_fixtures::push_v3_block(
            &mut corrupt_raw,
            0,
            p0.len() as u32,
            p0.len() as u32,
            V3BlockCodec::None,
            sha0,
        );
        corrupt_raw.extend_from_slice(&1u32.to_le_bytes());
        corrupt_raw.push(2);
        corrupt_raw.extend_from_slice(b"v1");
        corrupt_raw.push(V3_VARIANT_FLAG_FSVERITY);
        corrupt_raw.extend_from_slice(&(p0.len() as u64).to_le_bytes());
        corrupt_raw.extend_from_slice(&sha0);
        corrupt_raw.extend_from_slice(&corrupt_verity);
        corrupt_raw.extend_from_slice(&0u32.to_le_bytes());
        corrupt_raw.extend_from_slice(&1u32.to_le_bytes());
        corrupt_raw.extend_from_slice(&0u32.to_le_bytes());
        corrupt_raw.extend_from_slice(&0u64.to_le_bytes());
        corrupt_raw.extend_from_slice(&(p0.len() as u32).to_le_bytes());
        corrupt_raw.push(0);

        let mut corrupt_vars = Vec::new();
        let corrupt_parsed = parse_v3_index_all(&corrupt_raw, src_bytes.len() as u64, |v| {
            corrupt_vars.push(v)
        })
        .unwrap();
        let corrupt_idx = ParsedFullIndex::V3 {
            parsed: corrupt_parsed,
            variants: corrupt_vars,
        };
        let cold_cache_dir = dir.join("cold-corrupt-cache");
        std::fs::create_dir_all(&cold_cache_dir).unwrap();
        std::fs::set_permissions(&cold_cache_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let cold_c = bytes_to_cstr(cold_cache_dir.as_os_str().as_bytes()).unwrap();
        let cold_raw_fd = unsafe {
            libc::open(
                cold_c.as_ptr().cast(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        assert!(cold_raw_fd >= 0);
        let cold_dir_fd = OwnedFd::from_raw(cold_raw_fd);
        let cold_ctx = MaterializeTargetsCtx {
            dir_fd: cold_dir_fd.as_raw_fd(),
            cache_dir: cold_cache_dir.as_os_str().as_bytes(),
            src_fd: src_fd.as_raw_fd(),
            mapped: None,
            euid,
            cgroup_limits: None,
        };
        let cold_err = materialize_targets_in_dir_fd(&cold_ctx, &corrupt_idx, &[0])
            .err()
            .expect("cold prewarm must reject corrupted fsverity_sha256");
        assert!(
            cold_err.contains("fs-verity"),
            "unexpected error: {cold_err}"
        );
        assert!(
            std::fs::read_dir(&cold_cache_dir).unwrap().next().is_none(),
            "failed cold prewarm must leave cache dir empty"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
