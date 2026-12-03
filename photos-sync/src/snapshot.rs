// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::fs_util::{
    ensure_private_dir, external_path, hash_file, lock_dir, read_external_json, sha256_bytes,
    valid_digest, write_bytes_idempotent, write_json_atomic,
};
use crate::intake::{
    PartCheckpoint, hash_zip_selected_members, push_ascii_json_string, tree_hash_from_entries,
};
use crate::inventory::{self, album_title, is_conventional_album_marker_name};

const MAX_MARKER_BYTES: u64 = 64 * 1024 * 1024;
pub const PROJECTION_IDENTITY: &str = "google-id-and-byte-digest-v1";
pub const PROJECTION_ALBUM: &str = "google-id-and-album-directory-v1";
pub const UNION_KIND: &str = "transfer-verification-union-v1";

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TransferManifest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    #[serde(default)]
    pub full_snapshot: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projection: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_manifest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_manifest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_manifest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intake_ledger_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_manifest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_roots: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_directory: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement_index: Option<String>,
    pub objects: Vec<ManifestObject>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub albums: Vec<ManifestAlbum>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub warnings: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats: Option<Value>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ManifestObject {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ManifestAlbum {
    pub directory: String,
    #[serde(default)]
    pub source_title: Option<String>,
    #[serde(default)]
    pub source_titles: Vec<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default)]
    pub markers: Vec<AlbumMarkerRef>,
    #[serde(default)]
    pub issues: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AlbumMarkerRef {
    pub root: usize,
    pub source_path: String,
    pub object: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PreparedReceipt {
    pub version: u32,
    pub status: String,
    pub full_snapshot: bool,
    pub intake_ledger_sha256: String,
    pub final_manifest_sha256: String,
    pub final_manifest: String,
    pub intake_ledger: String,
    pub working_directory: String,
    pub previous_manifest_sha256: Option<String>,
    pub retained_zip_payloads_reverified: bool,
    pub source_manifest_sha256: String,
    pub parts: usize,
    pub stats: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotSummary {
    pub snapshot: String,
    pub status: &'static str,
    pub parts: usize,
    pub objects: usize,
    pub albums: usize,
    pub final_manifest: String,
    pub final_manifest_sha256: String,
    pub completion_receipt: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnionSummary {
    pub input_manifests: usize,
    pub input_rows: usize,
    pub objects: usize,
    pub repeated_paths: usize,
    pub logical_bytes: u64,
}

pub struct SnapshotOptions {
    pub workspace: PathBuf,
    pub ledger: PathBuf,
    pub parts_dir: Option<PathBuf>,
    pub takeout_roots: Vec<PathBuf>,
    pub full_library: bool,
    pub previous: Option<PathBuf>,
    pub archives_dir: Option<PathBuf>,
}

#[derive(Debug)]
struct ParsedLedger {
    raw_bytes: Vec<u8>,
    sha256: String,
    parts: Vec<LedgerPart>,
    total_files: usize,
    total_bytes: u64,
}

#[derive(Debug, Clone)]
struct LedgerPart {
    basename: String,
    stem: String,
    archive_bytes: u64,
    archive_sha256: String,
    files: usize,
    verified_bytes: u64,
    receipt_tree_sha256: String,
}

#[derive(Clone, Debug)]
struct Placement {
    root: usize,
    source_path: String,
    kind: String,
    bytes: u64,
    sha256: String,
    ids: Vec<String>,
    object: String,
    slot: Option<usize>,
    identity_resolution: Option<String>,
    capture_timestamp: Option<i64>,
    google_created_timestamp: Option<i64>,
    source_modified_timestamp: Option<i64>,
}

fn parse_intake_ledger(path: &Path) -> Result<ParsedLedger> {
    let canonical = external_path(path)?;
    let raw_bytes = fs::read(&canonical)?;
    let sha256 = sha256_bytes(&raw_bytes);
    let mut lines = Vec::new();
    for line in BufReader::new(raw_bytes.as_slice()).lines() {
        let line = line?;
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            lines.push(serde_json::from_str::<Value>(trimmed)?);
        }
    }
    ensure!(lines.len() >= 2, "intake ledger is incomplete");
    let first = &lines[0];
    ensure!(
        first.get("event").and_then(Value::as_str) == Some("delivery_manifest"),
        "first intake ledger event must be delivery_manifest"
    );
    ensure!(
        first.get("full_snapshot").and_then(Value::as_bool) != Some(false)
            && first.get("full_library").and_then(Value::as_bool) != Some(false),
        "intake ledger is not a full library delivery"
    );
    let last = lines.last().context("missing verified_complete event")?;
    ensure!(
        last.get("event").and_then(Value::as_str) == Some("verified_complete"),
        "last intake ledger event must be verified_complete"
    );
    ensure!(
        last.get("full_snapshot").and_then(Value::as_bool) != Some(false)
            && last.get("full_library").and_then(Value::as_bool) != Some(false),
        "verified_complete event is not marked as full library"
    );

    let mut expected_parts: BTreeMap<String, u64> = BTreeMap::new();
    for part in first
        .get("parts")
        .and_then(Value::as_array)
        .context("delivery_manifest missing parts array")?
    {
        let basename = part
            .get("basename")
            .and_then(Value::as_str)
            .context("delivery_manifest part missing basename")?
            .to_owned();
        let size = part
            .get("size")
            .and_then(Value::as_u64)
            .filter(|&s| s > 0)
            .context("delivery_manifest part missing positive size")?;
        ensure!(
            expected_parts.insert(basename.clone(), size).is_none(),
            "duplicate part in delivery_manifest: {basename}"
        );
    }
    ensure!(!expected_parts.is_empty(), "delivery_manifest has no parts");

    let mut hashed: BTreeMap<String, (u64, String)> = BTreeMap::new();
    let mut verified: BTreeMap<String, (String, usize, u64, String)> = BTreeMap::new();
    for ev in &lines[1..lines.len() - 1] {
        match ev.get("event").and_then(Value::as_str) {
            Some("archive_hashed") => {
                let basename = ev
                    .get("basename")
                    .and_then(Value::as_str)
                    .context("archive_hashed missing basename")?
                    .to_owned();
                let bytes = ev
                    .get("bytes")
                    .and_then(Value::as_u64)
                    .context("archive_hashed missing bytes")?;
                let digest = ev
                    .get("sha256")
                    .and_then(Value::as_str)
                    .filter(|s| valid_digest(s))
                    .context("archive_hashed invalid sha256")?
                    .to_owned();
                if let Some(prev) = hashed.insert(basename.clone(), (bytes, digest.clone())) {
                    ensure!(
                        prev == (bytes, digest),
                        "conflicting archive_hashed for {basename}"
                    );
                }
            }
            Some("verified_part") => {
                let basename = ev
                    .get("basename")
                    .and_then(Value::as_str)
                    .context("verified_part missing basename")?
                    .to_owned();
                let archive_sha = ev
                    .get("archive_sha256")
                    .and_then(Value::as_str)
                    .filter(|s| valid_digest(s))
                    .context("verified_part invalid archive_sha256")?
                    .to_owned();
                ensure!(
                    ev.get("member_crc_readback").and_then(Value::as_bool) == Some(true),
                    "verified_part missing member_crc_readback=true for {basename}"
                );
                let v = ev
                    .get("verified")
                    .and_then(Value::as_object)
                    .context("verified_part missing verified object")?;
                let files = v
                    .get("files")
                    .and_then(Value::as_u64)
                    .filter(|&f| f > 0)
                    .context("verified_part missing positive files")?
                    as usize;
                let bytes = v
                    .get("bytes")
                    .and_then(Value::as_u64)
                    .context("verified_part missing bytes")?;
                let tree_sha = v
                    .get("receipt_tree_sha256")
                    .and_then(Value::as_str)
                    .filter(|s| valid_digest(s))
                    .context("verified_part invalid receipt_tree_sha256")?
                    .to_owned();
                let tuple = (archive_sha, files, bytes, tree_sha);
                if let Some(prev) = verified.insert(basename.clone(), tuple.clone()) {
                    ensure!(prev == tuple, "conflicting verified_part for {basename}");
                }
            }
            Some("delivery_manifest" | "verified_complete") => {
                bail!("duplicate delivery_manifest or verified_complete event");
            }
            _ => {}
        }
    }

    let mut parts = Vec::with_capacity(expected_parts.len());
    let mut sum_files = 0usize;
    let mut sum_bytes = 0u64;
    for (basename, expected_size) in expected_parts {
        let stem = basename
            .strip_suffix(".zip")
            .or_else(|| basename.strip_suffix(".ZIP"))
            .context("part basename must end with .zip")?
            .to_owned();
        let (h_bytes, h_sha) = hashed
            .get(&basename)
            .with_context(|| format!("missing archive_hashed for {basename}"))?;
        ensure!(
            *h_bytes == expected_size,
            "archive_hashed size mismatch for {basename}"
        );
        let (v_sha, files, v_bytes, tree_sha) = verified
            .get(&basename)
            .with_context(|| format!("missing verified_part for {basename}"))?;
        ensure!(
            v_sha == h_sha,
            "verified_part archive_sha256 mismatch for {basename}"
        );
        sum_files += *files;
        sum_bytes = sum_bytes.saturating_add(*v_bytes);
        parts.push(LedgerPart {
            basename,
            stem,
            archive_bytes: expected_size,
            archive_sha256: h_sha.clone(),
            files: *files,
            verified_bytes: *v_bytes,
            receipt_tree_sha256: tree_sha.clone(),
        });
    }

    let vc_parts = last
        .get("parts")
        .and_then(Value::as_u64)
        .context("verified_complete missing parts")? as usize;
    let vc_files = last
        .get("files")
        .and_then(Value::as_u64)
        .context("verified_complete missing files")? as usize;
    let vc_bytes = last
        .get("verified_payload_bytes")
        .and_then(Value::as_u64)
        .context("verified_complete missing verified_payload_bytes")?;
    ensure!(
        vc_parts == parts.len() && vc_files == sum_files && vc_bytes == sum_bytes,
        "verified_complete totals do not match verified_part records"
    );

    Ok(ParsedLedger {
        raw_bytes,
        sha256,
        parts,
        total_files: sum_files,
        total_bytes: sum_bytes,
    })
}

fn normalized_media_ext(filename: &str) -> Result<String> {
    let ext = Path::new(filename)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    ensure!(
        !ext.is_empty() && ext.len() <= 12 && ext.bytes().all(|b| b.is_ascii_alphanumeric()),
        "unsupported media extension on {filename:?}"
    );
    Ok(match ext.as_str() {
        "jpeg" | "jpe" => "jpg".to_owned(),
        "tif" => "tiff".to_owned(),
        other => other.to_owned(),
    })
}

fn link_or_copy(src: &Path, dst: &Path) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let src_len = fs::metadata(src)?.len();
    if dst.exists() {
        let dst_len = fs::metadata(dst)?.len();
        ensure!(
            dst_len == src_len,
            "existing staged object has mismatched length: {}",
            dst.display()
        );
        return Ok(());
    }
    if fs::hard_link(src, dst).is_err() {
        let parent = dst.parent().context("staged object missing parent")?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        let mut reader = fs::File::open(src)?;
        let copied = std::io::copy(&mut reader, tmp.as_file_mut())
            .with_context(|| format!("stage {} -> {}", src.display(), dst.display()))?;
        ensure!(copied == src_len, "short copy staging {}", dst.display());
        tmp.as_file().sync_all()?;
        match tmp.persist_noclobber(dst) {
            Ok(_) => {}
            Err(err) => {
                let existing_len = fs::metadata(dst).map_err(|_| err.error)?.len();
                ensure!(
                    existing_len == src_len,
                    "concurrent staged object has mismatched length: {}",
                    dst.display()
                );
            }
        }
    }
    Ok(())
}

fn placement_json_line(p: &Placement) -> String {
    let mut map = serde_json::Map::new();
    map.insert("bytes".into(), json!(p.bytes));
    if let Some(ts) = p.capture_timestamp {
        map.insert("capture_timestamp".into(), json!(ts));
    }
    if let Some(ts) = p.google_created_timestamp {
        map.insert("google_created_timestamp".into(), json!(ts));
    }
    if let Some(ref res) = p.identity_resolution {
        map.insert("identity_resolution".into(), json!(res));
    }
    map.insert("ids".into(), json!(p.ids));
    map.insert("kind".into(), json!(p.kind));
    map.insert("object".into(), json!(p.object));
    map.insert("root".into(), json!(p.root));
    map.insert("sha256".into(), json!(p.sha256));
    if let Some(slot) = p.slot {
        map.insert("slot".into(), json!(slot));
    }
    if let Some(ts) = p.source_modified_timestamp {
        map.insert("source_modified_timestamp".into(), json!(ts));
    }
    map.insert("source_path".into(), json!(p.source_path));
    // Compact sorted JSON with ASCII escaping for non-ASCII chars.
    let val = Value::Object(map);
    format!("{}\n", compact_ascii_json(&val))
}

fn compact_ascii_json(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => {
            let mut out = String::new();
            push_ascii_json_string(&mut out, s);
            out
        }
        Value::Array(arr) => {
            let mut out = String::from("[");
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&compact_ascii_json(item));
            }
            out.push(']');
            out
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = String::from("{");
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_ascii_json_string(&mut out, k);
                out.push(':');
                out.push_str(&compact_ascii_json(&map[k]));
            }
            out.push('}');
            out
        }
    }
}

fn encode_placements_jsonl(placements: &[Placement]) -> Vec<u8> {
    let mut sorted = placements.to_vec();
    sorted.sort_by(|a, b| (a.root, &a.source_path).cmp(&(b.root, &b.source_path)));
    let mut out = Vec::new();
    for p in &sorted {
        out.extend_from_slice(placement_json_line(p).as_bytes());
    }
    out
}

fn walk_root_entries(root: &Path) -> Result<(Vec<String>, Vec<String>)> {
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        for entry in fs::read_dir(root.join(&rel))? {
            let entry = entry?;
            let ty = entry.file_type()?;
            let child = rel.join(entry.file_name());
            let posix = child
                .to_str()
                .context("non-UTF-8 path in Takeout tree")?
                .replace('\\', "/");
            if ty.is_dir() {
                dirs.push(posix);
                stack.push(child);
            } else if ty.is_file() {
                files.push(posix);
            }
        }
    }
    files.sort();
    dirs.sort();
    Ok((files, dirs))
}

fn resolve_snapshot_roots(opts: &SnapshotOptions, ledger: &ParsedLedger) -> Result<Vec<PathBuf>> {
    if let Some(parts_dir) = &opts.parts_dir {
        ensure!(
            opts.takeout_roots.is_empty(),
            "specify either --parts-dir or --takeout, not both"
        );
        let base = external_path(parts_dir)?;
        let mut roots = Vec::with_capacity(ledger.parts.len());
        for part in &ledger.parts {
            let part_dir = base.join(&part.stem);
            let cp_path = part_dir.join(".takeout-complete.json");
            let cp: PartCheckpoint = read_external_json(&cp_path)?;
            ensure!(
                cp.version == 1
                    && cp.part == part.stem
                    && cp.files == part.files
                    && cp.selected_bytes == part.verified_bytes
                    && cp.tree_sha256 == part.receipt_tree_sha256,
                "part checkpoint does not match intake ledger for {}",
                part.stem
            );
            let gp = part_dir.join("Takeout").join("Google Photos");
            ensure!(gp.is_dir(), "missing Google Photos dir in {}", part.stem);
            roots.push(gp.canonicalize()?);
        }
        roots.sort();
        Ok(roots)
    } else {
        ensure!(
            !opts.takeout_roots.is_empty(),
            "supply --parts-dir or at least one --takeout directory"
        );
        let mut roots = opts
            .takeout_roots
            .iter()
            .map(|p| external_path(p))
            .collect::<Result<Vec<_>>>()?;
        roots.sort();
        Ok(roots)
    }
}

fn validate_previous_manifest(path: &Path) -> Result<(TransferManifest, Vec<u8>, String)> {
    let canonical = external_path(path)?;
    let bytes = fs::read(&canonical)?;
    let digest = sha256_bytes(&bytes);
    let manifest: TransferManifest = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse previous manifest {}", canonical.display()))?;
    ensure!(
        manifest.full_snapshot && manifest.version == Some(1),
        "previous manifest must be a version-1 full snapshot"
    );
    ensure!(
        matches!(
            manifest.projection.as_deref(),
            Some(PROJECTION_ALBUM | PROJECTION_IDENTITY)
        ),
        "previous manifest has unsupported projection"
    );
    ensure!(
        manifest
            .placement_index
            .as_deref()
            .is_some_and(|p| p.starts_with("metadata/snapshots/")),
        "previous manifest must have snapshot placement_index"
    );
    Ok((manifest, bytes, digest))
}

fn verify_tree_hashes_against_ledger(
    roots: &[PathBuf],
    dirs_per_root: &[Vec<String>],
    placements: &[Placement],
    ledger: &ParsedLedger,
) -> Result<()> {
    ensure!(
        roots.len() == ledger.parts.len(),
        "supplied root count ({}) does not match intake ledger part count ({})",
        roots.len(),
        ledger.parts.len()
    );
    let mut by_root: BTreeMap<usize, Vec<(String, i64)>> = BTreeMap::new();
    let mut dirs_by_root: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
    for (r, dirs) in dirs_per_root.iter().enumerate() {
        for d in dirs {
            dirs_by_root.entry(r).or_default().insert(d.clone());
        }
    }
    let mut total_files = 0usize;
    let mut total_bytes = 0u64;
    for p in placements {
        total_files += 1;
        total_bytes = total_bytes.saturating_add(p.bytes);
        by_root
            .entry(p.root)
            .or_default()
            .push((p.source_path.clone(), p.bytes as i64));
        let comps: Vec<&str> = p.source_path.split('/').collect();
        for depth in 1..comps.len() {
            dirs_by_root
                .entry(p.root)
                .or_default()
                .insert(comps[..depth].join("/"));
        }
    }
    ensure!(
        total_files == ledger.total_files && total_bytes == ledger.total_bytes,
        "staged placements ({total_files} files, {total_bytes} bytes) do not match intake ledger ({} files, {} bytes)",
        ledger.total_files,
        ledger.total_bytes
    );

    let mut actual_hashes: Vec<String> = Vec::with_capacity(roots.len());
    for r in 0..roots.len() {
        let mut entries = by_root.remove(&r).unwrap_or_default();
        if let Some(dirs) = dirs_by_root.remove(&r) {
            for d in dirs {
                entries.push((d, -1));
            }
        }
        actual_hashes.push(tree_hash_from_entries(&entries));
    }
    actual_hashes.sort();
    let mut expected_hashes: Vec<String> = ledger
        .parts
        .iter()
        .map(|p| p.receipt_tree_sha256.clone())
        .collect();
    expected_hashes.sort();
    ensure!(
        actual_hashes == expected_hashes,
        "reconstructed tree hashes do not match intake ledger receipt_tree_sha256 values"
    );
    Ok(())
}

fn verify_archives_readback(
    archives_dir: &Path,
    roots: &[PathBuf],
    placements: &[Placement],
    ledger: &ParsedLedger,
) -> Result<()> {
    let dir = external_path(archives_dir)?;
    let mut part_by_stem: BTreeMap<&str, &LedgerPart> = BTreeMap::new();
    for p in &ledger.parts {
        part_by_stem.insert(p.stem.as_str(), p);
    }
    let mut expected_by_root: BTreeMap<usize, BTreeMap<String, (u64, String)>> = BTreeMap::new();
    for p in placements {
        expected_by_root
            .entry(p.root)
            .or_default()
            .insert(p.source_path.clone(), (p.bytes, p.sha256.clone()));
    }
    struct ArchiveReadbackTask {
        zip_path: PathBuf,
        expected_bytes: u64,
        expected_sha: String,
        basename: String,
        staged: BTreeMap<String, (u64, String)>,
    }
    let tasks: Vec<ArchiveReadbackTask> = roots
        .iter()
        .enumerate()
        .map(|(root_idx, root_path)| {
            let stem = root_path
                .parent()
                .and_then(|p| p.parent())
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .context("cannot derive archive part stem from root path")?;
            let part = part_by_stem
                .get(stem)
                .with_context(|| format!("part stem {stem} not found in intake ledger"))?;
            let zip_path = dir.join(&part.basename);
            let staged = expected_by_root.remove(&root_idx).unwrap_or_default();
            Ok(ArchiveReadbackTask {
                zip_path,
                expected_bytes: part.archive_bytes,
                expected_sha: part.archive_sha256.clone(),
                basename: part.basename.clone(),
                staged,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4)
        .min(tasks.len())
        .max(1);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let first_err: std::sync::Mutex<Option<anyhow::Error>> = std::sync::Mutex::new(None);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    if first_err.lock().map(|g| g.is_some()).unwrap_or(true) {
                        break;
                    }
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(task) = tasks.get(i) else {
                        break;
                    };
                    let check = (|| -> Result<()> {
                        let (zip_bytes, zip_sha) = hash_file(&task.zip_path)?;
                        ensure!(
                            zip_bytes == task.expected_bytes && zip_sha == task.expected_sha,
                            "archive digest mismatch for {}",
                            task.basename
                        );
                        let zip_members = hash_zip_selected_members(&task.zip_path)?;
                        ensure!(
                            zip_members == task.staged,
                            "retained ZIP members differ from staged placements for {}",
                            task.basename
                        );
                        Ok(())
                    })();
                    if let Err(err) = check {
                        if let Ok(mut slot) = first_err.lock()
                            && slot.is_none()
                        {
                            *slot = Some(err);
                        }
                        break;
                    }
                }
            });
        }
    });
    if let Some(err) = first_err.into_inner().ok().flatten() {
        return Err(err);
    }
    Ok(())
}

fn is_valid_media_basename(name: &str) -> bool {
    let Some((stem, ext)) = name.rsplit_once('.') else {
        return false;
    };
    if ext.is_empty()
        || ext.len() > 12
        || !ext
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return false;
    }
    let Some((left, right)) = stem.split_once('-') else {
        return false;
    };
    valid_digest(left) && valid_digest(right)
}

pub fn run_snapshot(opts: &SnapshotOptions) -> Result<SnapshotSummary> {
    ensure!(
        opts.full_library,
        "snapshot preparation requires --full-library; for incremental exports run `photos-sync inventory` instead"
    );
    let ledger = parse_intake_ledger(&opts.ledger)?;
    let roots = resolve_snapshot_roots(opts, &ledger)?;
    let previous = opts
        .previous
        .as_deref()
        .map(validate_previous_manifest)
        .transpose()?;

    let ws_base = ensure_private_dir(&opts.workspace)?;
    let snap_dir = ensure_private_dir(&ws_base.join(&ledger.sha256))?;
    let lock_dir_path = ensure_private_dir(&snap_dir.join(".lock"))?;
    let _lock = lock_dir(&lock_dir_path, true)?;

    // Persist intent + ledger + optional previous manifest idempotently.
    let intent = json!({
        "version": 1,
        "full_snapshot": true,
        "roots": roots.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "intake_ledger_sha256": ledger.sha256,
        "previous_manifest_sha256": previous.as_ref().map(|(_, _, h)| h.as_str()),
        "retained_zip_check": opts.archives_dir.is_some(),
    });
    write_bytes_idempotent(
        &snap_dir.join("intent.json"),
        format!("{}\n", serde_json::to_string_pretty(&intent)?).as_bytes(),
    )?;
    write_bytes_idempotent(&snap_dir.join("intake-ledger.jsonl"), &ledger.raw_bytes)?;
    if let Some((_, ref prev_bytes, _)) = previous {
        write_bytes_idempotent(&snap_dir.join("previous-manifest.json"), prev_bytes)?;
    }

    // Step 1: Rust Inventory
    let mut inv = inventory::inventory(&roots)?;
    inv.full_snapshot = true;
    let source_bytes = format!("{}\n", serde_json::to_string_pretty(&inv)?).into_bytes();
    let source_sha = sha256_bytes(&source_bytes);
    write_bytes_idempotent(&snap_dir.join("source.json"), &source_bytes)?;

    // Step 2: Classify all files (parallel raw hashing + single-read JSON marker inspection)
    let mut inv_items_by_id: BTreeMap<&str, &inventory::Item> = BTreeMap::new();
    let mut media_info: BTreeMap<(usize, String), (u64, String, Vec<String>)> = BTreeMap::new();
    let mut sidecar_info: BTreeMap<(usize, String), (u64, String, Vec<String>)> = BTreeMap::new();

    for item in &inv.items {
        inv_items_by_id.insert(item.id.as_str(), item);
        for copy in &item.copies {
            let media_rel = copy
                .media
                .to_str()
                .context("non-UTF-8 media path")?
                .replace('\\', "/");
            let entry = media_info
                .entry((copy.root, media_rel))
                .or_insert_with(|| (item.bytes, item.sha256.clone(), Vec::new()));
            entry.2.push(item.id.clone());
            if let Some(meta_rel) = &copy.metadata {
                let m_root = copy.metadata_root.unwrap_or(copy.root);
                let m_path = meta_rel
                    .to_str()
                    .context("non-UTF-8 metadata path")?
                    .replace('\\', "/");
                if let (Some(mb), Some(ms)) = (copy.metadata_bytes, &copy.metadata_sha256) {
                    let s_entry = sidecar_info
                        .entry((m_root, m_path))
                        .or_insert_with(|| (mb, ms.clone(), Vec::new()));
                    s_entry.2.push(item.id.clone());
                }
            }
        }
    }

    let mut warnings: BTreeMap<String, usize> = BTreeMap::new();
    let mut raw_placements: Vec<Placement> = Vec::new();
    let mut album_markers_by_dir: BTreeMap<String, Vec<(usize, String, String, String)>> =
        BTreeMap::new();
    let mut media_exts_by_sha: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    let mut dirs_per_root: Vec<Vec<String>> = Vec::with_capacity(roots.len());
    let mut raw_tasks: Vec<(usize, String)> = Vec::new();
    for (root_idx, root_path) in roots.iter().enumerate() {
        let (root_files, root_dirs) = walk_root_entries(root_path)?;
        dirs_per_root.push(root_dirs);
        for rel in root_files {
            if let Some((bytes, sha, ids)) = media_info.get(&(root_idx, rel.clone())) {
                let ext = normalized_media_ext(&rel)?;
                media_exts_by_sha
                    .entry(sha.clone())
                    .or_default()
                    .insert(ext);
                raw_placements.push(Placement {
                    root: root_idx,
                    source_path: rel,
                    kind: "media".to_owned(),
                    bytes: *bytes,
                    sha256: sha.clone(),
                    ids: ids.clone(),
                    object: String::new(),
                    slot: None,
                    identity_resolution: None,
                    capture_timestamp: None,
                    google_created_timestamp: None,
                    source_modified_timestamp: None,
                });
            } else if let Some((bytes, sha, ids)) = sidecar_info.get(&(root_idx, rel.clone())) {
                raw_placements.push(Placement {
                    root: root_idx,
                    source_path: rel,
                    kind: "sidecar".to_owned(),
                    bytes: *bytes,
                    sha256: sha.clone(),
                    ids: ids.clone(),
                    object: String::new(),
                    slot: None,
                    identity_resolution: None,
                    capture_timestamp: None,
                    google_created_timestamp: None,
                    source_modified_timestamp: None,
                });
            } else {
                raw_tasks.push((root_idx, rel));
            }
        }
    }

    // Hash and classify unassociated raw/marker files in parallel (single-read for <=64MiB JSON).
    if !raw_tasks.is_empty() {
        let workers = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(4)
            .min(raw_tasks.len())
            .max(1);
        struct RawClassified {
            idx: usize,
            placement: Placement,
            marker: Option<(String, (usize, String, String, String))>,
            warn_msg: Option<&'static str>,
        }
        let next = std::sync::atomic::AtomicUsize::new(0);
        let results: std::sync::Mutex<Vec<RawClassified>> = std::sync::Mutex::new(Vec::new());
        let first_err: std::sync::Mutex<Option<anyhow::Error>> = std::sync::Mutex::new(None);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    loop {
                        if first_err.lock().map(|g| g.is_some()).unwrap_or(true) {
                            break;
                        }
                        let idx = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some((root_idx, rel)) = raw_tasks.get(idx) else {
                            break;
                        };
                        let abs = roots[*root_idx].join(rel);
                        let lower_name = Path::new(rel)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or_default()
                            .to_lowercase();
                        let work = (|| -> Result<_> {
                            let mut kind = "raw".to_owned();
                            let mut marker = None;
                            let mut warn_msg = None;
                            let (bytes, sha) = if lower_name.ends_with(".json")
                                && fs::metadata(&abs)?.len() <= MAX_MARKER_BYTES
                            {
                                let data = fs::read(&abs)?;
                                let b = data.len() as u64;
                                let s = sha256_bytes(&data);
                                let conventional = is_conventional_album_marker_name(&lower_name);
                                match serde_json::from_slice::<Value>(&data).ok() {
                                    Some(val) if val.is_object() => {
                                        if let Some(title) = album_title(&val, Path::new(rel)) {
                                            let dir = Path::new(rel)
                                                .parent()
                                                .and_then(|p| p.to_str())
                                                .unwrap_or_default()
                                                .to_owned();
                                            if !dir.is_empty() {
                                                kind = "album-marker".to_owned();
                                                marker = Some((
                                                    dir,
                                                    (*root_idx, rel.clone(), s.clone(), title.to_owned()),
                                                ));
                                            }
                                        } else if conventional {
                                            warn_msg = Some(
                                                "Unrecognized album marker retained without album classification",
                                            );
                                        }
                                    }
                                    _ if conventional => {
                                        warn_msg = Some(
                                            "Unreadable album marker retained without album classification",
                                        );
                                    }
                                    _ => {}
                                }
                                (b, s)
                            } else {
                                let (b, s) = hash_file(&abs)?;
                                if lower_name.ends_with(".json") && b > MAX_MARKER_BYTES {
                                    warn_msg = Some(
                                        "Oversize unassociated JSON retained without album classification",
                                    );
                                }
                                (b, s)
                            };
                            Ok((
                                Placement {
                                    root: *root_idx,
                                    source_path: rel.clone(),
                                    kind,
                                    bytes,
                                    sha256: sha,
                                    ids: Vec::new(),
                                    object: String::new(),
                                    slot: None,
                                    identity_resolution: None,
                                    capture_timestamp: None,
                                    google_created_timestamp: None,
                                    source_modified_timestamp: None,
                                },
                                marker,
                                warn_msg,
                            ))
                        })();
                        match work {
                            Ok((placement, marker, warn_msg)) => {
                                if let Ok(mut guard) = results.lock() {
                                    guard.push(RawClassified {
                                        idx,
                                        placement,
                                        marker,
                                        warn_msg,
                                    });
                                }
                            }
                            Err(err) => {
                                if let Ok(mut slot) = first_err.lock()
                                    && slot.is_none()
                                {
                                    *slot = Some(err);
                                }
                                break;
                            }
                        }
                    }
                });
            }
        });
        if let Some(err) = first_err.into_inner().ok().flatten() {
            return Err(err);
        }
        let mut flat = results.into_inner().unwrap_or_default();
        flat.sort_by_key(|item| item.idx);
        for item in flat {
            if let Some((dir, m)) = item.marker {
                album_markers_by_dir.entry(dir).or_default().push(m);
            }
            if let Some(w) = item.warn_msg {
                *warnings.entry(w.to_owned()).or_default() += 1;
            }
            raw_placements.push(item.placement);
        }
    }

    // Verify intake ledger tree hashes + optional ZIP member readback
    verify_tree_hashes_against_ledger(&roots, &dirs_per_root, &raw_placements, &ledger)?;
    let retained_zip_reverified = if let Some(archives_dir) = &opts.archives_dir {
        verify_archives_readback(archives_dir, &roots, &raw_placements, &ledger)?;
        true
    } else {
        false
    };

    // Assign physical paths purely in memory (no unused staged-physical hardlink tree).
    raw_placements.sort_by(|a, b| (&a.source_path, a.root).cmp(&(&b.source_path, b.root)));
    let mut bucket_slots: BTreeMap<(String, String), usize> = BTreeMap::new();

    for p in &mut raw_placements {
        if p.kind == "media" {
            let parent = Path::new(&p.source_path)
                .parent()
                .and_then(|d| d.to_str())
                .unwrap_or_default()
                .to_owned();
            let slot = bucket_slots
                .entry((parent, p.sha256.clone()))
                .and_modify(|s| *s += 1)
                .or_insert(1);
            let ext = media_exts_by_sha
                .get(&p.sha256)
                .and_then(|s| s.iter().next())
                .cloned()
                .unwrap_or_else(|| "bin".to_owned());
            p.slot = Some(*slot);
            p.object = format!("media/{}/{}/{:04}.{ext}", &p.sha256[..2], p.sha256, *slot);
        } else {
            p.object = format!("metadata/raw/{}/{}", &p.sha256[..2], p.sha256);
        }
    }

    let phys_placements_bytes = encode_placements_jsonl(&raw_placements);
    let phys_manifest_sha = sha256_bytes(&phys_placements_bytes);

    // Step 3: Project Google Identities (`google-id-and-byte-digest-v1`) purely in memory
    let mut id_placements = raw_placements;
    id_placements.sort_by(|a, b| (&a.source_path, a.root).cmp(&(&b.source_path, b.root)));

    let mut grouped_provider: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut local_path_instances: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut resolution_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut identity_objects: BTreeMap<String, (ManifestObject, PathBuf)> = BTreeMap::new();

    for p in &mut id_placements {
        if p.kind == "media" {
            let unique_ids: BTreeSet<&String> = p.ids.iter().collect();
            ensure!(
                unique_ids.len() == p.ids.len(),
                "duplicate item IDs on media placement {}",
                p.source_path
            );
            let known = if p.ids.len() == 1 && p.ids[0].starts_with("google:") {
                let parts: Vec<&str> = p.ids[0].split(':').collect();
                if parts.len() == 3
                    && parts[2] == p.sha256
                    && !parts[1].is_empty()
                    && parts[1]
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    Some(parts[1].to_owned())
                } else {
                    None
                }
            } else {
                None
            };
            let directory = Path::new(&p.source_path)
                .parent()
                .and_then(|d| d.to_str())
                .unwrap_or_default()
                .to_owned();
            let instance = local_path_instances
                .entry((p.source_path.clone(), p.sha256.clone()))
                .and_modify(|n| *n += 1)
                .or_insert(1);

            let (why, tok, filename) = if let Some(ref gid) = known {
                if grouped_provider.insert((gid.clone(), p.sha256.clone(), directory)) {
                    let fname = inv_items_by_id
                        .get(p.ids[0].as_str())
                        .map(|it| it.filename.clone())
                        .unwrap_or_else(|| {
                            Path::new(&p.source_path)
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or("file.bin")
                                .to_owned()
                        });
                    ("provider".to_owned(), sha256_bytes(gid.as_bytes()), fname)
                } else {
                    let mut sorted_ids = p.ids.clone();
                    sorted_ids.sort();
                    let token_line = format!(
                        "{}\n",
                        compact_ascii_json(&json!([
                            "takeout-placement-v1",
                            "duplicate_placement",
                            sorted_ids,
                            p.source_path,
                            *instance
                        ]))
                    );
                    let fname = Path::new(&p.source_path)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("file.bin")
                        .to_owned();
                    (
                        "duplicate_placement".to_owned(),
                        sha256_bytes(token_line.as_bytes()),
                        fname,
                    )
                }
            } else {
                let why = if p.ids.len() > 1 {
                    "ambiguous"
                } else {
                    "unidentified"
                };
                let mut sorted_ids = p.ids.clone();
                sorted_ids.sort();
                let token_line = format!(
                    "{}\n",
                    compact_ascii_json(&json!([
                        "takeout-placement-v1",
                        why,
                        sorted_ids,
                        p.source_path,
                        *instance
                    ]))
                );
                let fname = Path::new(&p.source_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("file.bin")
                    .to_owned();
                (why.to_owned(), sha256_bytes(token_line.as_bytes()), fname)
            };

            let ext = normalized_media_ext(&filename)?;
            p.object = format!("media/{}/{}-{tok}.{ext}", &p.sha256[..2], p.sha256);
            p.slot = None;
            p.identity_resolution = Some(why.clone());
            *resolution_counts.entry(why).or_default() += 1;
            if p.ids.len() == 1
                && let Some(item) = inv_items_by_id.get(p.ids[0].as_str())
            {
                p.capture_timestamp = item.capture_timestamp;
                p.google_created_timestamp = item.google_created_timestamp;
                p.source_modified_timestamp = item.source_modified_timestamp;
            }
        }
        let src_abs = roots[p.root].join(&p.source_path);
        identity_objects.entry(p.object.clone()).or_insert_with(|| {
            (
                ManifestObject {
                    path: p.object.clone(),
                    bytes: p.bytes,
                    sha256: p.sha256.clone(),
                },
                src_abs,
            )
        });
    }

    // Describe albums (9-language markers + blank-title aliasing)
    let mut reserved_titles: BTreeSet<String> = album_markers_by_dir
        .values()
        .flatten()
        .filter(|(_, _, _, t)| !t.trim().is_empty())
        .map(|(_, _, _, t)| t.clone())
        .collect();
    let mut albums_by_dir: BTreeMap<String, ManifestAlbum> = BTreeMap::new();
    let mut blank_title_aliases = 0usize;

    for (dir, markers) in &album_markers_by_dir {
        let distinct_digests: BTreeSet<&String> = markers.iter().map(|(_, _, h, _)| h).collect();
        let source_titles: Vec<String> = markers
            .iter()
            .map(|(_, _, _, t)| t.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let source_title = if source_titles.len() == 1 {
            Some(source_titles[0].clone())
        } else {
            None
        };
        let mut issues = Vec::new();
        if distinct_digests.len() > 1 {
            issues.push("Divergent marker records require review".to_owned());
        }
        let mut alias = None;
        let resolved_title = match &source_title {
            None => {
                issues.push("Conflicting source titles require an explicit mapping".to_owned());
                None
            }
            Some(t) if t.trim().is_empty() => {
                let token = sha256_bytes(dir.as_bytes());
                let al = format!("Untitled - Takeout {}", &token[..16]);
                ensure!(
                    reserved_titles.insert(al.clone()),
                    "blank-title alias collided with an existing album title: {al}"
                );
                alias = Some(al.clone());
                blank_title_aliases += 1;
                Some(al)
            }
            Some(t) => Some(t.clone()),
        };

        let marker_refs: Vec<AlbumMarkerRef> = markers
            .iter()
            .map(|(r, sp, sha, _)| AlbumMarkerRef {
                root: *r,
                source_path: sp.clone(),
                object: format!("metadata/raw/{}/{sha}", &sha[..2]),
            })
            .collect();

        albums_by_dir.insert(
            dir.clone(),
            ManifestAlbum {
                directory: dir.clone(),
                source_title,
                source_titles,
                title: resolved_title,
                alias,
                members: Vec::new(),
                markers: marker_refs,
                issues,
            },
        );
    }

    // Duplicate title check across albums
    let mut title_counts: BTreeMap<String, usize> = BTreeMap::new();
    for a in albums_by_dir.values() {
        if let Some(ref t) = a.title {
            *title_counts.entry(t.clone()).or_default() += 1;
        }
    }
    for a in albums_by_dir.values_mut() {
        if let Some(ref t) = a.title
            && title_counts.get(t).copied().unwrap_or(0) > 1
        {
            a.issues
                .push("Multiple source directories have the same title".to_owned());
        }
    }

    // Populate album members from identity placements
    let mut members_by_dir: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for p in &id_placements {
        if p.kind == "media"
            && let Some(parent) = Path::new(&p.source_path).parent().and_then(|d| d.to_str())
            && albums_by_dir.contains_key(parent)
        {
            members_by_dir
                .entry(parent.to_owned())
                .or_default()
                .insert(p.object.clone());
        }
    }
    for (dir, album) in &mut albums_by_dir {
        if let Some(members) = members_by_dir.get(dir) {
            album.members = members.iter().cloned().collect();
        }
    }

    let id_placements_bytes = encode_placements_jsonl(&id_placements);
    let identity_manifest_sha = sha256_bytes(&id_placements_bytes);

    // Step 4: Album-directory relayout (`google-id-and-album-directory-v1`)
    let album_layout_dir = ensure_private_dir(&snap_dir.join("staged-album-layout"))?;
    let mut prior_by_basename: BTreeMap<String, &ManifestObject> = BTreeMap::new();
    if let Some((ref prev_manifest, _, _)) = previous {
        for obj in &prev_manifest.objects {
            if obj.path.starts_with("media/")
                && let Some(base) = obj.path.rsplit('/').next()
                && is_valid_media_basename(base)
            {
                ensure!(
                    prior_by_basename.insert(base.to_owned(), obj).is_none(),
                    "previous manifest has duplicate media basename {base}"
                );
            }
        }
    }

    let mut obj_album_dirs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for album in albums_by_dir.values() {
        for member in &album.members {
            obj_album_dirs
                .entry(member.clone())
                .or_default()
                .insert(album.directory.clone());
        }
    }

    let mut path_remap: BTreeMap<String, String> = BTreeMap::new();
    let mut album_grouped_media = 0usize;
    let mut previous_media_paths_retained = 0usize;
    let mut final_objects_map: BTreeMap<String, ManifestObject> = BTreeMap::new();
    let mut stage_links: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(identity_objects.len());
    let mut needed_dirs: BTreeSet<PathBuf> = BTreeSet::new();

    for (old_path, (obj, src_abs)) in &identity_objects {
        let new_path = if old_path.starts_with("media/") {
            let base = old_path
                .rsplit('/')
                .next()
                .context("media path missing basename")?;
            if let Some(prior_obj) = prior_by_basename.get(base) {
                ensure!(
                    prior_obj.bytes == obj.bytes && prior_obj.sha256 == obj.sha256,
                    "previous manifest path conflict for media basename {base}"
                );
                previous_media_paths_retained += 1;
                prior_obj.path.clone()
            } else if let Some(dirs) = obj_album_dirs.get(old_path)
                && dirs.len() == 1
            {
                let only_dir = dirs.iter().next().unwrap();
                let dir_hash = sha256_bytes(only_dir.as_bytes());
                album_grouped_media += 1;
                format!("media/album/{dir_hash}/{base}")
            } else {
                old_path.clone()
            }
        } else {
            old_path.clone()
        };
        ensure!(
            final_objects_map
                .insert(
                    new_path.clone(),
                    ManifestObject {
                        path: new_path.clone(),
                        bytes: obj.bytes,
                        sha256: obj.sha256.clone(),
                    },
                )
                .is_none(),
            "relayout collision at {new_path}"
        );
        let dst = album_layout_dir.join(&new_path);
        if let Some(parent) = dst.parent() {
            needed_dirs.insert(parent.to_path_buf());
        }
        stage_links.push((src_abs.clone(), dst));
        path_remap.insert(old_path.clone(), new_path);
    }

    // Create all unique staging directories once, then link directly from source roots in parallel.
    for dir in &needed_dirs {
        fs::create_dir_all(dir)?;
    }
    if !stage_links.is_empty() {
        let workers = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(4)
            .min(stage_links.len())
            .max(1);
        let next = std::sync::atomic::AtomicUsize::new(0);
        let first_err: std::sync::Mutex<Option<anyhow::Error>> = std::sync::Mutex::new(None);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    loop {
                        if first_err.lock().map(|g| g.is_some()).unwrap_or(true) {
                            break;
                        }
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some((src, dst)) = stage_links.get(i) else {
                            break;
                        };
                        if let Err(err) = link_or_copy(src, dst) {
                            if let Ok(mut slot) = first_err.lock()
                                && slot.is_none()
                            {
                                *slot = Some(err);
                            }
                            break;
                        }
                    }
                });
            }
        });
        if let Some(err) = first_err.into_inner().ok().flatten() {
            return Err(err);
        }
    }

    let mut final_placements = id_placements;
    for p in &mut final_placements {
        if let Some(remapped) = path_remap.get(&p.object) {
            p.object = remapped.clone();
        }
    }
    let mut final_albums: Vec<ManifestAlbum> = albums_by_dir
        .into_values()
        .map(|mut a| {
            a.members = a
                .members
                .into_iter()
                .map(|m| path_remap.get(&m).cloned().unwrap_or(m))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            a
        })
        .collect();
    final_albums.sort_by(|a, b| a.directory.cmp(&b.directory));

    // Step 5: Provenance binding (`metadata/snapshots/<src_sha>/{placements.jsonl,inventory.json,albums.json}`)
    let snapshot_rel_root = format!("metadata/snapshots/{source_sha}");
    let snapshot_abs_root = album_layout_dir.join(&snapshot_rel_root);
    fs::create_dir_all(&snapshot_abs_root)?;

    let final_placements_bytes = encode_placements_jsonl(&final_placements);
    let placements_rel = format!("{snapshot_rel_root}/placements.jsonl");
    write_bytes_idempotent(
        &album_layout_dir.join(&placements_rel),
        &final_placements_bytes,
    )?;

    let archive_parts: Vec<String> = roots
        .iter()
        .enumerate()
        .map(|(i, r)| {
            r.parent()
                .and_then(|p| p.parent())
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .map(str::to_owned)
                .unwrap_or_else(|| format!("part-{i}"))
        })
        .collect();
    let mut bound_inventory = serde_json::to_value(&inv)?;
    if let Some(obj) = bound_inventory.as_object_mut() {
        obj.remove("roots");
        obj.insert("archive_parts".into(), json!(archive_parts));
    }
    let inv_json_bytes = format!("{}\n", serde_json::to_string(&bound_inventory)?).into_bytes();
    let inv_rel = format!("{snapshot_rel_root}/inventory.json");
    write_bytes_idempotent(&album_layout_dir.join(&inv_rel), &inv_json_bytes)?;

    let albums_doc = json!({
        "version": 1,
        "source_manifest_sha256": source_sha,
        "placement_index": placements_rel,
        "archive_parts": archive_parts,
        "albums": final_albums,
    });
    let albums_json_bytes = format!("{}\n", serde_json::to_string(&albums_doc)?).into_bytes();
    let albums_rel = format!("{snapshot_rel_root}/albums.json");
    write_bytes_idempotent(&album_layout_dir.join(&albums_rel), &albums_json_bytes)?;

    for (rel, bytes) in [
        (&placements_rel, &final_placements_bytes),
        (&inv_rel, &inv_json_bytes),
        (&albums_rel, &albums_json_bytes),
    ] {
        final_objects_map.insert(
            rel.clone(),
            ManifestObject {
                path: rel.clone(),
                bytes: bytes.len() as u64,
                sha256: sha256_bytes(bytes),
            },
        );
    }

    // Order objects: first 6 smallest albums first, then everything else sorted by path.
    let mut albums_by_size: Vec<&ManifestAlbum> = final_albums.iter().collect();
    albums_by_size
        .sort_by(|a, b| (a.members.len(), &a.directory).cmp(&(b.members.len(), &b.directory)));
    let first_album_members: BTreeSet<&str> = albums_by_size
        .into_iter()
        .take(6)
        .flat_map(|a| a.members.iter().map(String::as_str))
        .collect();
    let mut ordered_objects: Vec<ManifestObject> = final_objects_map.into_values().collect();
    ordered_objects.sort_by(|a, b| {
        let a_first = !first_album_members.contains(a.path.as_str());
        let b_first = !first_album_members.contains(b.path.as_str());
        (a_first, &a.path).cmp(&(b_first, &b.path))
    });

    let staged_bytes: u64 = ordered_objects.iter().map(|o| o.bytes).sum();
    let stats = json!({
        "source_roots": roots.len(),
        "source_items": inv.items.len(),
        "source_inventory_issues": inv.issues.len(),
        "objects": ordered_objects.len(),
        "staged_bytes": staged_bytes,
        "albums": final_albums.len(),
        "blank_title_aliases": blank_title_aliases,
        "album_grouped_media": album_grouped_media,
        "previous_media_paths_retained": previous_media_paths_retained,
        "media_placement_resolution": resolution_counts,
    });

    let final_manifest = TransferManifest {
        kind: None,
        version: Some(1),
        full_snapshot: true,
        projection: Some(PROJECTION_ALBUM.to_owned()),
        source_manifest_sha256: Some(source_sha.clone()),
        physical_manifest_sha256: Some(phys_manifest_sha),
        identity_manifest_sha256: Some(identity_manifest_sha),
        intake_ledger_sha256: Some(ledger.sha256.clone()),
        previous_manifest_sha256: previous.as_ref().map(|(_, _, h)| h.clone()),
        source_roots: roots.iter().map(|p| p.display().to_string()).collect(),
        working_directory: Some(album_layout_dir.clone()),
        placement_index: Some(placements_rel),
        objects: ordered_objects,
        albums: final_albums,
        warnings,
        stats: Some(stats.clone()),
    };

    let final_manifest_bytes =
        format!("{}\n", serde_json::to_string_pretty(&final_manifest)?).into_bytes();
    let final_manifest_sha = sha256_bytes(&final_manifest_bytes);
    let final_manifest_path = snap_dir.join("yandex-upload-final.json");
    write_bytes_idempotent(&final_manifest_path, &final_manifest_bytes)?;

    let prepared = PreparedReceipt {
        version: 1,
        status: "prepared".to_owned(),
        full_snapshot: true,
        intake_ledger_sha256: ledger.sha256.clone(),
        final_manifest_sha256: final_manifest_sha.clone(),
        final_manifest: "yandex-upload-final.json".to_owned(),
        intake_ledger: "intake-ledger.jsonl".to_owned(),
        working_directory: "staged-album-layout".to_owned(),
        previous_manifest_sha256: previous.as_ref().map(|(_, _, h)| h.clone()),
        retained_zip_payloads_reverified: retained_zip_reverified,
        source_manifest_sha256: source_sha,
        parts: ledger.parts.len(),
        stats,
    };
    let prepared_path = snap_dir.join("prepared.json");
    write_json_atomic(&prepared_path, &prepared)?;

    Ok(SnapshotSummary {
        snapshot: ledger.sha256,
        status: "prepared",
        parts: ledger.parts.len(),
        objects: final_manifest.objects.len(),
        albums: final_manifest.albums.len(),
        final_manifest: final_manifest_path.display().to_string(),
        final_manifest_sha256: final_manifest_sha,
        completion_receipt: prepared_path.display().to_string(),
    })
}

pub fn run_union(output: &Path, inputs: &[PathBuf]) -> Result<UnionSummary> {
    ensure!(!inputs.is_empty(), "supply at least one manifest to union");
    let mut merged: BTreeMap<String, (u64, String)> = BTreeMap::new();
    let mut dir_prefixes: BTreeSet<String> = BTreeSet::new();
    let mut input_rows = 0usize;
    let mut repeated_paths = 0usize;

    for input_path in inputs {
        let manifest: TransferManifest = read_external_json(input_path)?;
        let is_union = manifest.kind.as_deref() == Some(UNION_KIND) && !manifest.full_snapshot;
        ensure!(
            manifest.full_snapshot || is_union,
            "union input must be a full snapshot manifest or a {UNION_KIND} manifest: {}",
            input_path.display()
        );
        for obj in &manifest.objects {
            input_rows += 1;
            let sha = obj.sha256.to_ascii_lowercase();
            ensure!(
                valid_digest(&sha),
                "invalid sha256 in {} for {}",
                input_path.display(),
                obj.path
            );
            ensure!(
                !obj.path.is_empty()
                    && !obj.path.starts_with('/')
                    && !obj.path.ends_with('/')
                    && !obj.path.split('/').any(|c| matches!(c, "" | "." | "..")),
                "invalid object path {:?} in {}",
                obj.path,
                input_path.display()
            );
            if let Some(existing) = merged.get(&obj.path) {
                ensure!(
                    *existing == (obj.bytes, sha),
                    "conflicting content for path {} across manifests",
                    obj.path
                );
                repeated_paths += 1;
            } else {
                merged.insert(obj.path.clone(), (obj.bytes, sha));
                let comps: Vec<&str> = obj.path.split('/').collect();
                for depth in 1..comps.len() {
                    dir_prefixes.insert(comps[..depth].join("/"));
                }
            }
        }
    }

    for path in merged.keys() {
        ensure!(
            !dir_prefixes.contains(path),
            "path {path} conflicts with a directory prefix in the union"
        );
    }

    let objects: Vec<ManifestObject> = merged
        .into_iter()
        .map(|(path, (bytes, sha256))| ManifestObject {
            path,
            bytes,
            sha256,
        })
        .collect();
    let logical_bytes: u64 = objects.iter().map(|o| o.bytes).sum();
    let doc = json!({
        "kind": UNION_KIND,
        "objects": objects,
    });
    let payload = format!("{}\n", compact_ascii_json(&doc));
    write_bytes_idempotent(output, payload.as_bytes())?;

    Ok(UnionSummary {
        input_manifests: inputs.len(),
        input_rows,
        objects: objects.len(),
        repeated_paths,
        logical_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intake::{DEFAULT_MAX_BYTES, IntakeOptions, run_intake};
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn make_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let file = fs::File::create(path).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        let opts = SimpleFileOptions::default();
        for (name, data) in entries {
            zip.start_file(*name, opts).unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap();
    }

    #[test]
    fn full_intake_snapshot_relayout_and_union_pipeline_in_rust() {
        let tmp = tempfile::tempdir().unwrap();
        let archives = tmp.path().join("archives");
        fs::create_dir(&archives).unwrap();
        let z1 = archives.join("takeout-001.zip");
        make_zip(
            &z1,
            &[
                ("Takeout/Google Photos/Summer/p1.jpg", b"photo-one"),
                (
                    "Takeout/Google Photos/Summer/p1.jpg.supplemental-metadata.json",
                    br#"{"title":"p1.jpg","url":"https://photos.google.com/photo/gid1","photoTakenTime":{"timestamp":"1700000000"}}"#,
                ),
                (
                    "Takeout/Google Photos/Summer/metadata.json",
                    br#"{"title":"Summer Trip"}"#,
                ),
                ("Takeout/Google Photos/Direct1/p2.jpg", b"photo-two"),
                (
                    "Takeout/Google Photos/Direct1/metadata.json",
                    br#"{"title":""}"#,
                ),
            ],
        );

        let parts_dir = tmp.path().join("extracted");
        let ledger = tmp.path().join("intake-ledger.jsonl");
        let (_, ok) = run_intake(&IntakeOptions {
            dest: parts_dir.clone(),
            extract: true,
            max_bytes: DEFAULT_MAX_BYTES,
            reserve_bytes: 0,
            ledger: Some(ledger.clone()),
            full_library: true,
            archives: vec![z1],
        })
        .unwrap();
        assert!(ok);

        let ws = tmp.path().join("future-sync");
        let summary = run_snapshot(&SnapshotOptions {
            workspace: ws.clone(),
            ledger: ledger.clone(),
            parts_dir: Some(parts_dir.clone()),
            takeout_roots: vec![],
            full_library: true,
            previous: None,
            archives_dir: Some(archives),
        })
        .unwrap();
        assert_eq!(summary.parts, 1);
        assert_eq!(summary.albums, 2);

        let final_path = PathBuf::from(&summary.final_manifest);
        let manifest: TransferManifest = read_external_json(&final_path).unwrap();
        assert_eq!(manifest.projection.as_deref(), Some(PROJECTION_ALBUM));
        assert!(
            manifest
                .objects
                .iter()
                .any(|o| o.path.starts_with("media/album/"))
        );
        assert!(manifest.albums.iter().any(|a| a.alias.is_some()));

        // Union with itself must succeed and deduplicate identical paths.
        let union_out = tmp.path().join("expected-retained.json");
        let u = run_union(&union_out, &[final_path.clone(), final_path.clone()]).unwrap();
        assert_eq!(u.objects, manifest.objects.len());
        assert_eq!(u.repeated_paths, manifest.objects.len());

        // Second snapshot with --previous retains prior remote path even if album changes
        let archives2 = tmp.path().join("archives2");
        fs::create_dir(&archives2).unwrap();
        let z2 = archives2.join("takeout-002.zip");
        {
            let file = fs::File::create(&z2).unwrap();
            let mut zip = zip::ZipWriter::new(file);
            let opts = SimpleFileOptions::default();
            zip.add_directory("Takeout/Google Photos/EmptyDir/", opts)
                .unwrap();
            for (name, data) in [
                ("Takeout/Google Photos/Summer/p1.jpg", b"photo-one".as_slice()),
                (
                    "Takeout/Google Photos/Summer/p1.jpg.supplemental-metadata.json",
                    br#"{"title":"p1.jpg","url":"https://photos.google.com/photo/gid1","photoTakenTime":{"timestamp":"1700000000"}}"#,
                ),
                (
                    "Takeout/Google Photos/Summer/metadata.json",
                    br#"{"title":"Summer Trip"}"#,
                ),
                ("Takeout/Google Photos/Winter/p1.jpg", b"photo-one"),
                (
                    "Takeout/Google Photos/Winter/p1.jpg.supplemental-metadata.json",
                    br#"{"title":"p1.jpg","url":"https://photos.google.com/photo/gid1","photoTakenTime":{"timestamp":"1700000000"}}"#,
                ),
                (
                    "Takeout/Google Photos/Winter/metadata.json",
                    br#"{"title":"Winter Trip"}"#,
                ),
                ("Takeout/Google Photos/SharedBoth/s.jpg", b"shared-media"),
                (
                    "Takeout/Google Photos/SharedBoth/s.jpg.supplemental-metadata.json",
                    br#"{"title":"s.jpg","url":"https://photos.google.com/photo/gid_shared"}"#,
                ),
                (
                    "Takeout/Google Photos/SharedBoth/metadata.json",
                    br#"{"title":"Shared A"}"#,
                ),
                ("Takeout/Google Photos/SharedBoth2/s.jpg", b"shared-media"),
                (
                    "Takeout/Google Photos/SharedBoth2/s.jpg.supplemental-metadata.json",
                    br#"{"title":"s.jpg","url":"https://photos.google.com/photo/gid_shared"}"#,
                ),
                (
                    "Takeout/Google Photos/SharedBoth2/metadata.json",
                    br#"{"title":"Shared B"}"#,
                ),
            ] {
                zip.start_file(name, opts).unwrap();
                zip.write_all(data).unwrap();
            }
            zip.finish().unwrap();
        }
        let parts2 = tmp.path().join("extracted2");
        let ledger2 = tmp.path().join("intake-ledger-2.jsonl");
        let (_, ok2) = run_intake(&IntakeOptions {
            dest: parts2.clone(),
            extract: true,
            max_bytes: DEFAULT_MAX_BYTES,
            reserve_bytes: 0,
            ledger: Some(ledger2.clone()),
            full_library: true,
            archives: vec![z2],
        })
        .unwrap();
        assert!(ok2);
        let summary2 = run_snapshot(&SnapshotOptions {
            workspace: ws,
            ledger: ledger2,
            parts_dir: Some(parts2),
            takeout_roots: vec![],
            full_library: true,
            previous: Some(final_path),
            archives_dir: Some(archives2),
        })
        .unwrap();
        let man2: TransferManifest =
            read_external_json(&PathBuf::from(&summary2.final_manifest)).unwrap();
        // p1.jpg was in Summer in snapshot 1 -> path retained under media/album/<Summer>/ despite now being in 2 albums!
        assert_eq!(
            man2.stats.as_ref().unwrap()["previous_media_paths_retained"],
            1
        );
        // s.jpg is newly in 2 albums -> stays under media/<2hex>/ (not media/album/)
        let s_sha = sha256_bytes(b"shared-media");
        assert!(
            man2.objects
                .iter()
                .any(|o| o.sha256 == s_sha && !o.path.starts_with("media/album/"))
        );
    }

    #[test]
    fn union_rejects_conflicting_content_and_prefix_overlap() {
        let tmp = tempfile::tempdir().unwrap();
        let m1 = tmp.path().join("m1.json");
        let m2 = tmp.path().join("m2.json");
        let m3 = tmp.path().join("m3.json");
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        fs::write(
            &m1,
            serde_json::to_vec(&json!({
                "full_snapshot": true,
                "objects": [{"path": "media/aa/x.jpg", "bytes": 10, "sha256": sha_a}]
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            &m2,
            serde_json::to_vec(&json!({
                "full_snapshot": true,
                "objects": [{"path": "media/aa/x.jpg", "bytes": 10, "sha256": sha_b}]
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            &m3,
            serde_json::to_vec(&json!({
                "full_snapshot": true,
                "objects": [{"path": "media/aa", "bytes": 10, "sha256": sha_a}]
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(run_union(&tmp.path().join("u1.json"), &[m1.clone(), m2]).is_err());
        assert!(run_union(&tmp.path().join("u2.json"), &[m1, m3]).is_err());
    }
}
