// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use zip::ZipArchive;

use crate::fs_util::{
    ensure_private_dir, external_path, free_bytes_and_block, hash_file, lock_dir,
    open_regular_nofollow, write_bytes_idempotent, write_json_atomic,
};
use crate::time_util::now_iso8601_utc;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

pub const DEFAULT_MAX_BYTES: u64 = 128 * 1024 * 1024 * 1024;
pub const DEFAULT_RESERVE_BYTES: u64 = 8 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PartCheckpoint {
    pub version: u32,
    pub part: String,
    pub source_stat: [u64; 5],
    pub files: usize,
    pub selected_bytes: u64,
    pub tree_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct IntakePartReport {
    pub part: String,
    pub selected_files: usize,
    pub selected_bytes: u64,
    pub archive_bytes: u64,
    pub completed: bool,
    pub tree_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct IntakeReport {
    pub mode: String,
    pub supplied_parts: usize,
    pub previously_completed_parts: usize,
    pub pending_parts: usize,
    pub parts: Vec<IntakePartReport>,
    pub cumulative_selected_bytes: u64,
    pub max_bytes: u64,
    pub free_bytes: u64,
    pub estimated_additional_bytes: u64,
    pub reserve_bytes: u64,
    pub sufficient_space: bool,
    pub within_byte_limit: bool,
    pub media_timestamps: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub newly_completed_parts: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ledger: Option<String>,
}

pub struct IntakeOptions {
    pub dest: PathBuf,
    pub extract: bool,
    pub max_bytes: u64,
    pub reserve_bytes: u64,
    pub ledger: Option<PathBuf>,
    pub full_library: bool,
    pub archives: Vec<PathBuf>,
}

struct PlannedMember {
    index: usize,
    rel_components: Vec<String>,
    norm_posix: String,
    is_dir: bool,
    size: u64,
}

struct AnalyzedArchive {
    path: PathBuf,
    basename: String,
    part_stem: String,
    archive_bytes: u64,
    source_stat: [u64; 5],
    members: Vec<PlannedMember>,
    selected_files: usize,
    selected_bytes: u64,
    estimated_alloc: u64,
    tree_sha256: String,
}

fn valid_part_stem(stem: &str) -> bool {
    if stem.is_empty() || stem.len() > 181 {
        return false;
    }
    let mut bytes = stem.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn parse_archive_part_stem(path: &Path) -> Result<(String, String)> {
    let basename = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("archive must have a valid UTF-8 filename")?
        .to_owned();
    ensure!(
        basename.len() > 4 && basename[basename.len() - 4..].eq_ignore_ascii_case(".zip"),
        "archive must end with .zip: {basename}"
    );
    let stem = basename[..basename.len() - 4].to_owned();
    ensure!(
        valid_part_stem(&stem),
        "invalid archive part stem: {basename}"
    );
    Ok((basename, stem))
}

fn file_identity(meta: &fs::Metadata) -> [u64; 5] {
    #[cfg(unix)]
    {
        [
            meta.dev(),
            meta.ino(),
            meta.size(),
            (meta.mtime() as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(meta.mtime_nsec() as u64),
            (meta.ctime() as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(meta.ctime_nsec() as u64),
        ]
    }
    #[cfg(not(unix))]
    {
        [0, 0, meta.len(), 0, 0]
    }
}

fn validate_member_components(raw_name: &str, is_dir: bool) -> Result<Option<Vec<String>>> {
    ensure!(
        !raw_name.is_empty() && !raw_name.contains('\0') && !raw_name.contains('\\'),
        "unsafe ZIP member path: {raw_name:?}"
    );
    let trimmed = if is_dir {
        raw_name.trim_end_matches('/')
    } else {
        ensure!(
            !raw_name.ends_with('/'),
            "file entry ends with slash: {raw_name:?}"
        );
        raw_name
    };
    if trimmed.is_empty() {
        return Ok(None);
    }
    ensure!(
        !trimmed.starts_with('/'),
        "absolute ZIP member path: {raw_name:?}"
    );
    let parts: Vec<&str> = trimmed.split('/').collect();
    ensure!(
        parts.len() <= 128,
        "ZIP member path exceeds 128 components: {raw_name:?}"
    );
    if let Some(first) = parts.first() {
        let bytes = first.as_bytes();
        ensure!(
            !(bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'),
            "drive-prefixed ZIP member path: {raw_name:?}"
        );
    }
    for comp in &parts {
        ensure!(
            !comp.is_empty()
                && !matches!(*comp, "." | ".." | "..namedfork")
                && comp.len() <= 255
                && !comp.chars().any(char::is_control),
            "unsafe ZIP path component {comp:?} in {raw_name:?}"
        );
    }
    if parts.len() < 2 || parts[0] != "Takeout" || parts[1] != "Google Photos" {
        return Ok(None);
    }
    if parts.len() == 2 {
        return Ok(None);
    }
    Ok(Some(parts[2..].iter().map(|s| (*s).to_owned()).collect()))
}

pub fn tree_hash_from_entries(entries: &[(String, i64)]) -> String {
    let mut sorted: Vec<(&str, i64)> = entries.iter().map(|(p, sz)| (p.as_str(), *sz)).collect();
    sorted.sort();
    sorted.dedup();
    let mut sha = Sha256::new();
    for (path, size) in sorted {
        let line = format!("{}\n", json_ascii_tuple(path, size));
        sha.update(line.as_bytes());
    }
    crate::fs_util::hex_lower(&sha.finalize())
}

// Produces Python-compatible `json.dumps([path, size], ensure_ascii=True)`.
fn json_ascii_tuple(path: &str, size: i64) -> String {
    let mut out = String::with_capacity(path.len() + 24);
    out.push('[');
    push_ascii_json_string(&mut out, path);
    out.push_str(", ");
    out.push_str(&size.to_string());
    out.push(']');
    out
}

pub fn push_ascii_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if c.is_ascii() => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}

fn analyze_archive(path: &Path, block_size: u64) -> Result<AnalyzedArchive> {
    let canonical = external_path(path)?;
    let (basename, part_stem) = parse_archive_part_stem(&canonical)?;
    let file = open_regular_nofollow(&canonical)?;
    let meta = file.metadata()?;
    let archive_bytes = meta.len();
    let source_stat = file_identity(&meta);

    let mut archive =
        ZipArchive::new(file).with_context(|| format!("open ZIP {}", canonical.display()))?;
    let mut seen_folded: BTreeMap<String, (String, bool)> = BTreeMap::new();
    let mut members = Vec::new();
    let mut tree_entries: Vec<(String, i64)> = Vec::new();
    let mut dir_set: BTreeSet<String> = BTreeSet::new();
    let mut selected_files = 0usize;
    let mut selected_bytes = 0u64;
    let mut file_alloc = 0u64;

    for index in 0..archive.len() {
        let entry = archive
            .by_index_raw(index)
            .with_context(|| format!("read ZIP entry {index} in {basename}"))?;
        let entry_name = entry
            .name()
            .with_context(|| format!("decode ZIP entry name {index} in {basename}"))?;
        ensure!(
            !entry.encrypted(),
            "encrypted ZIP entry in {basename}: {entry_name}"
        );
        let is_dir = entry.is_dir();
        if let Some(mode) = entry.unix_mode() {
            let fmt = mode & 0o170000;
            ensure!(
                (mode & 0o1000) == 0
                    && (fmt == 0 || (is_dir && fmt == 0o040000) || (!is_dir && fmt == 0o100000)),
                "disallowed UNIX file mode {mode:#o} in {basename}: {entry_name}"
            );
        }
        let Some(rel_components) = validate_member_components(&entry_name, is_dir)? else {
            continue;
        };
        let norm_posix = rel_components.join("/");
        let folded: String = norm_posix.nfc().collect::<String>().to_lowercase();
        if is_dir {
            ensure!(
                entry.size() == 0,
                "non-empty directory entry in {basename}: {norm_posix}"
            );
        }
        if let Some((prev, prev_is_dir)) = seen_folded.get(&folded) {
            if prev == &norm_posix && *prev_is_dir && is_dir {
                continue;
            }
            bail!("duplicate or case/NFC-colliding ZIP member in {basename}: {norm_posix}");
        }
        seen_folded.insert(folded, (norm_posix.clone(), is_dir));

        for depth in 1..rel_components.len() {
            let parent = rel_components[..depth].join("/");
            dir_set.insert(parent);
        }
        if is_dir {
            dir_set.insert(norm_posix.clone());
        } else {
            let sz = entry.size();
            selected_files += 1;
            selected_bytes = selected_bytes
                .checked_add(sz)
                .context("selected byte count overflow")?;
            let blocks = sz.div_ceil(block_size).saturating_add(1);
            file_alloc = file_alloc.saturating_add(blocks.saturating_mul(block_size));
            tree_entries.push((norm_posix.clone(), sz as i64));
        }

        members.push(PlannedMember {
            index,
            rel_components,
            norm_posix,
            is_dir,
            size: entry.size(),
        });
    }

    for dir in &dir_set {
        tree_entries.push((dir.clone(), -1));
    }
    let estimated_alloc =
        file_alloc.saturating_add((dir_set.len() as u64 + 4).saturating_mul(block_size));
    let tree_sha256 = tree_hash_from_entries(&tree_entries);

    Ok(AnalyzedArchive {
        path: canonical,
        basename,
        part_stem,
        archive_bytes,
        source_stat,
        members,
        selected_files,
        selected_bytes,
        estimated_alloc,
        tree_sha256,
    })
}

fn read_checkpoint(part_dir: &Path) -> Result<Option<PartCheckpoint>> {
    let cp_path = part_dir.join(".takeout-complete.json");
    if !cp_path.exists() {
        return Ok(None);
    }
    let meta = fs::symlink_metadata(&cp_path)?;
    ensure!(
        meta.is_file() && meta.len() <= 4096,
        "invalid checkpoint file: {}",
        cp_path.display()
    );
    let cp: PartCheckpoint = serde_json::from_slice(&fs::read(&cp_path)?)?;
    Ok(Some(cp))
}

fn verify_extracted_tree(part_dir: &Path, expected: &AnalyzedArchive) -> Result<()> {
    let gp_root = part_dir.join("Takeout").join("Google Photos");
    ensure!(
        gp_root.is_dir(),
        "extracted Google Photos root missing: {}",
        gp_root.display()
    );
    let mut entries: Vec<(String, i64)> = Vec::new();
    let mut files = 0usize;
    let mut bytes = 0u64;
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let abs = gp_root.join(&rel);
        for item in fs::read_dir(&abs)? {
            let item = item?;
            let ty = item.file_type()?;
            let child_rel = rel.join(item.file_name());
            let posix = child_rel
                .to_str()
                .context("non-UTF-8 extracted path")?
                .replace('\\', "/");
            if ty.is_dir() {
                entries.push((posix, -1));
                stack.push(child_rel);
            } else if ty.is_file() {
                let sz = item.metadata()?.len();
                files += 1;
                bytes += sz;
                entries.push((posix, sz as i64));
            } else {
                bail!("unexpected special file in extracted tree: {posix}");
            }
        }
    }
    let actual_hash = tree_hash_from_entries(&entries);
    ensure!(
        files == expected.selected_files
            && bytes == expected.selected_bytes
            && actual_hash == expected.tree_sha256,
        "extracted tree mismatch for part {}",
        expected.part_stem
    );
    Ok(())
}

fn extract_part(dest: &Path, analyzed: &AnalyzedArchive) -> Result<()> {
    let part_dir = dest.join(&analyzed.part_stem);
    if part_dir.exists() {
        fs::remove_dir_all(&part_dir)
            .with_context(|| format!("remove incomplete part dir {}", part_dir.display()))?;
    }
    let gp_root = part_dir.join("Takeout").join("Google Photos");
    fs::create_dir_all(&gp_root)?;
    #[cfg(unix)]
    {
        fs::set_permissions(&part_dir, fs::Permissions::from_mode(0o700))?;
    }

    let file = open_regular_nofollow(&analyzed.path)?;
    let mut archive = ZipArchive::new(file)?;
    let mut buf = vec![0u8; 512 * 1024];
    let mut created_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    created_dirs.insert(gp_root.clone());

    for member in &analyzed.members {
        let mut target = gp_root.clone();
        for comp in &member.rel_components {
            target.push(comp);
        }
        if member.is_dir {
            if created_dirs.insert(target.clone()) {
                fs::create_dir_all(&target)?;
            }
            continue;
        }
        if let Some(parent) = target.parent()
            && !created_dirs.contains(parent)
        {
            fs::create_dir_all(parent)?;
            created_dirs.insert(parent.to_path_buf());
        }
        let mut zip_entry = archive.by_index(member.index)?;
        let mut out = File::create(&target)?;
        #[cfg(unix)]
        {
            out.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        let mut written = 0u64;
        loop {
            let n = zip_entry.read(&mut buf)?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])?;
            written += n as u64;
        }
        // Part atomicity is enforced by wiping incomplete part dirs on restart
        // and fsyncing `.takeout-complete.json` once extraction + verification pass.
        ensure!(
            written == member.size,
            "extracted size mismatch for {} in {}",
            member.norm_posix,
            analyzed.basename
        );
    }

    verify_extracted_tree(&part_dir, analyzed)?;

    let checkpoint = PartCheckpoint {
        version: 1,
        part: analyzed.part_stem.clone(),
        source_stat: analyzed.source_stat,
        files: analyzed.selected_files,
        selected_bytes: analyzed.selected_bytes,
        tree_sha256: analyzed.tree_sha256.clone(),
    };
    write_json_atomic(&part_dir.join(".takeout-complete.json"), &checkpoint)?;
    Ok(())
}

pub fn run_intake(opts: &IntakeOptions) -> Result<(IntakeReport, bool)> {
    ensure!(
        !opts.archives.is_empty(),
        "supply at least one .zip archive"
    );
    let dest = if opts.extract {
        ensure_private_dir(&opts.dest)?
    } else if opts.dest.exists() {
        external_path(&opts.dest)?
    } else {
        opts.dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(external_path)
            .transpose()?;
        opts.dest.clone()
    };

    let _lock = if dest.exists() {
        Some(lock_dir(&dest, opts.extract)?)
    } else {
        None
    };

    let stat_target = if dest.exists() {
        dest.as_path()
    } else {
        dest.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
    };
    let (free_bytes, block_size) = free_bytes_and_block(stat_target)?;

    // Analyze all archives in parallel across CPU cores.
    let mut analyzed = {
        let workers = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(4)
            .min(opts.archives.len())
            .max(1);
        let next = std::sync::atomic::AtomicUsize::new(0);
        let out: std::sync::Mutex<Vec<AnalyzedArchive>> = std::sync::Mutex::new(Vec::new());
        let first_err: std::sync::Mutex<Option<anyhow::Error>> = std::sync::Mutex::new(None);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    loop {
                        if first_err.lock().map(|g| g.is_some()).unwrap_or(true) {
                            break;
                        }
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(archive_path) = opts.archives.get(i) else {
                            break;
                        };
                        match analyze_archive(archive_path, block_size) {
                            Ok(item) => {
                                if let Ok(mut guard) = out.lock() {
                                    guard.push(item);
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
        out.into_inner().unwrap_or_default()
    };
    let mut seen_stems = BTreeSet::new();
    for item in &analyzed {
        ensure!(
            seen_stems.insert(item.part_stem.clone()),
            "duplicate archive part stem: {}",
            item.part_stem
        );
    }
    analyzed.sort_by(|a, b| a.part_stem.cmp(&b.part_stem));

    let mut previously_completed = 0usize;
    let mut pending_indexes = Vec::new();
    let mut part_reports = Vec::with_capacity(analyzed.len());
    let mut cumulative_selected_bytes = 0u64;
    let mut estimated_additional_bytes = 0u64;

    for (idx, item) in analyzed.iter().enumerate() {
        cumulative_selected_bytes = cumulative_selected_bytes
            .checked_add(item.selected_bytes)
            .context("cumulative byte overflow")?;
        let part_dir = dest.join(&item.part_stem);
        let completed = if let Some(cp) = read_checkpoint(&part_dir)? {
            cp.version == 1
                && cp.part == item.part_stem
                && cp.source_stat == item.source_stat
                && cp.files == item.selected_files
                && cp.selected_bytes == item.selected_bytes
                && cp.tree_sha256 == item.tree_sha256
        } else {
            false
        };
        if completed {
            previously_completed += 1;
        } else {
            pending_indexes.push(idx);
            estimated_additional_bytes =
                estimated_additional_bytes.saturating_add(item.estimated_alloc);
        }
        part_reports.push(IntakePartReport {
            part: item.part_stem.clone(),
            selected_files: item.selected_files,
            selected_bytes: item.selected_bytes,
            archive_bytes: item.archive_bytes,
            completed,
            tree_sha256: item.tree_sha256.clone(),
        });
    }

    let within_byte_limit = cumulative_selected_bytes <= opts.max_bytes;
    let sufficient_space =
        free_bytes >= estimated_additional_bytes.saturating_add(opts.reserve_bytes);
    let ok_to_proceed = within_byte_limit && sufficient_space;

    let mut newly_completed = None;
    if opts.extract && ok_to_proceed {
        if !pending_indexes.is_empty() {
            let workers = std::thread::available_parallelism()
                .map(std::num::NonZeroUsize::get)
                .unwrap_or(4)
                .min(pending_indexes.len())
                .max(1);
            let next = std::sync::atomic::AtomicUsize::new(0);
            let first_err: std::sync::Mutex<Option<anyhow::Error>> = std::sync::Mutex::new(None);
            let dest_ref = &dest;
            let analyzed_ref = &analyzed;
            let pending_ref = &pending_indexes;
            std::thread::scope(|scope| {
                for _ in 0..workers {
                    scope.spawn(|| {
                        loop {
                            if first_err.lock().map(|g| g.is_some()).unwrap_or(true) {
                                break;
                            }
                            let pos = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let Some(&idx) = pending_ref.get(pos) else {
                                break;
                            };
                            if let Err(err) = extract_part(dest_ref, &analyzed_ref[idx]) {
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
        for &idx in &pending_indexes {
            part_reports[idx].completed = true;
        }
        newly_completed = Some(pending_indexes.len());
    }

    let ledger_written = if opts.extract && ok_to_proceed {
        if let Some(ledger_path) = &opts.ledger {
            write_intake_ledger(ledger_path, &analyzed, opts.full_library)?;
            Some(ledger_path.display().to_string())
        } else {
            None
        }
    } else {
        None
    };

    let report = IntakeReport {
        mode: if opts.extract {
            "extract".to_owned()
        } else {
            "preflight".to_owned()
        },
        supplied_parts: analyzed.len(),
        previously_completed_parts: previously_completed,
        pending_parts: if opts.extract && ok_to_proceed {
            0
        } else {
            pending_indexes.len()
        },
        parts: part_reports,
        cumulative_selected_bytes,
        max_bytes: opts.max_bytes,
        free_bytes,
        estimated_additional_bytes,
        reserve_bytes: opts.reserve_bytes,
        sufficient_space,
        within_byte_limit,
        media_timestamps: "use_embedded_or_sidecar_metadata",
        newly_completed_parts: newly_completed,
        ledger: ledger_written,
    };

    Ok((report, ok_to_proceed))
}

fn existing_ledger_matches(
    ledger_path: &Path,
    analyzed: &[AnalyzedArchive],
    hashed_archives: &[(u64, String)],
    full_library: bool,
) -> Result<bool> {
    if !ledger_path.exists() {
        return Ok(false);
    }
    let content = fs::read_to_string(ledger_path)?;
    let events: Vec<serde_json::Value> = content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let expected_events = 2 + analyzed.len() * 2;
    if events.len() != expected_events {
        return Ok(false);
    }
    let first = &events[0];
    if first.get("event").and_then(serde_json::Value::as_str) != Some("delivery_manifest")
        || first
            .get("full_library")
            .and_then(serde_json::Value::as_bool)
            != Some(full_library)
        || first
            .get("full_snapshot")
            .and_then(serde_json::Value::as_bool)
            != Some(full_library)
    {
        return Ok(false);
    }
    let mut total_files = 0usize;
    let mut total_bytes = 0u64;
    for (idx, (a, (bytes, sha256))) in analyzed.iter().zip(hashed_archives).enumerate() {
        let h_ev = &events[1 + idx * 2];
        let v_ev = &events[2 + idx * 2];
        if h_ev.get("event").and_then(serde_json::Value::as_str) != Some("archive_hashed")
            || h_ev.get("basename").and_then(serde_json::Value::as_str) != Some(a.basename.as_str())
            || h_ev.get("bytes").and_then(serde_json::Value::as_u64) != Some(*bytes)
            || h_ev.get("sha256").and_then(serde_json::Value::as_str) != Some(sha256.as_str())
        {
            return Ok(false);
        }
        let Some(verified) = v_ev.get("verified") else {
            return Ok(false);
        };
        if v_ev.get("event").and_then(serde_json::Value::as_str) != Some("verified_part")
            || v_ev.get("basename").and_then(serde_json::Value::as_str) != Some(a.basename.as_str())
            || v_ev
                .get("archive_sha256")
                .and_then(serde_json::Value::as_str)
                != Some(sha256.as_str())
            || verified.get("files").and_then(serde_json::Value::as_u64)
                != Some(a.selected_files as u64)
            || verified.get("bytes").and_then(serde_json::Value::as_u64) != Some(a.selected_bytes)
            || verified
                .get("receipt_tree_sha256")
                .and_then(serde_json::Value::as_str)
                != Some(a.tree_sha256.as_str())
        {
            return Ok(false);
        }
        total_files += a.selected_files;
        total_bytes += a.selected_bytes;
    }
    let last = &events[events.len() - 1];
    Ok(
        last.get("event").and_then(serde_json::Value::as_str) == Some("verified_complete")
            && last
                .get("full_library")
                .and_then(serde_json::Value::as_bool)
                == Some(full_library)
            && last.get("parts").and_then(serde_json::Value::as_u64) == Some(analyzed.len() as u64)
            && last.get("files").and_then(serde_json::Value::as_u64) == Some(total_files as u64)
            && last
                .get("verified_payload_bytes")
                .and_then(serde_json::Value::as_u64)
                == Some(total_bytes),
    )
}

fn write_intake_ledger(
    ledger_path: &Path,
    analyzed: &[AnalyzedArchive],
    full_library: bool,
) -> Result<()> {
    // Hash all archives in parallel first so we can verify idempotent resume
    // against an existing ledger without clobbering its deterministic SHA-256.
    let hashed_archives: Vec<(u64, String)> = {
        let workers = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(4)
            .min(analyzed.len())
            .max(1);
        let next = std::sync::atomic::AtomicUsize::new(0);
        let results: std::sync::Mutex<Vec<(usize, (u64, String))>> =
            std::sync::Mutex::new(Vec::new());
        let first_err: std::sync::Mutex<Option<anyhow::Error>> = std::sync::Mutex::new(None);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    loop {
                        if first_err.lock().map(|g| g.is_some()).unwrap_or(true) {
                            break;
                        }
                        let idx = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(a) = analyzed.get(idx) else {
                            break;
                        };
                        match hash_file(&a.path) {
                            Ok(pair) => {
                                if let Ok(mut guard) = results.lock() {
                                    guard.push((idx, pair));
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
        let mut pairs = results.into_inner().unwrap_or_default();
        pairs.sort_by_key(|(idx, _)| *idx);
        pairs.into_iter().map(|(_, p)| p).collect()
    };

    if ledger_path.exists() {
        ensure!(
            existing_ledger_matches(ledger_path, analyzed, &hashed_archives, full_library)?,
            "existing intake ledger at {} belongs to a different delivery; choose a new --dest or --ledger path",
            ledger_path.display()
        );
        return Ok(());
    }

    let now = now_iso8601_utc();
    let mut buf = Vec::new();
    {
        let mut out = BufWriter::new(&mut buf);
        let delivery_parts: Vec<_> = analyzed
            .iter()
            .map(|a| json!({"basename": a.basename, "size": a.archive_bytes}))
            .collect();
        let delivery = json!({
            "event": "delivery_manifest",
            "at": now,
            "full_library": full_library,
            "full_snapshot": full_library,
            "parts": delivery_parts,
        });
        writeln!(out, "{}", serde_json::to_string(&delivery)?)?;

        let mut total_files = 0usize;
        let mut total_bytes = 0u64;
        for (a, (bytes, sha256)) in analyzed.iter().zip(hashed_archives) {
            ensure!(
                bytes == a.archive_bytes,
                "archive size changed during hashing: {}",
                a.basename
            );
            let hashed_ev = json!({
                "event": "archive_hashed",
                "at": now_iso8601_utc(),
                "basename": a.basename,
                "bytes": bytes,
                "sha256": sha256,
            });
            writeln!(out, "{}", serde_json::to_string(&hashed_ev)?)?;

            let verified_ev = json!({
                "event": "verified_part",
                "at": now_iso8601_utc(),
                "basename": a.basename,
                "archive_sha256": sha256,
                "member_crc_readback": true,
                "verified": {
                    "files": a.selected_files,
                    "bytes": a.selected_bytes,
                    "receipt_tree_sha256": a.tree_sha256,
                },
            });
            writeln!(out, "{}", serde_json::to_string(&verified_ev)?)?;
            total_files += a.selected_files;
            total_bytes += a.selected_bytes;
        }

        let complete = json!({
            "event": "verified_complete",
            "at": now_iso8601_utc(),
            "full_library": full_library,
            "full_snapshot": full_library,
            "parts": analyzed.len(),
            "files": total_files,
            "verified_payload_bytes": total_bytes,
        });
        writeln!(out, "{}", serde_json::to_string(&complete)?)?;
        out.flush()?;
    }
    write_bytes_idempotent(ledger_path, &buf)?;
    Ok(())
}

/// Computes SHA-256 of every selected `Takeout/Google Photos/*` file inside a ZIP archive.
pub fn hash_zip_selected_members(zip_path: &Path) -> Result<BTreeMap<String, (u64, String)>> {
    let file = open_regular_nofollow(zip_path)?;
    let mut archive = ZipArchive::new(file)?;
    let mut out = BTreeMap::new();
    let mut buf = vec![0u8; 64 * 1024];
    for idx in 0..archive.len() {
        let mut entry = archive.by_index(idx)?;
        if entry.is_dir() {
            continue;
        }
        let entry_name = entry
            .name()
            .with_context(|| format!("decode ZIP entry name {idx} in {}", zip_path.display()))?;
        let Some(parts) = validate_member_components(&entry_name, false)? else {
            continue;
        };
        let norm = parts.join("/");
        let mut sha = Sha256::new();
        let mut bytes = 0u64;
        loop {
            let n = entry.read(&mut buf)?;
            if n == 0 {
                break;
            }
            bytes += n as u64;
            sha.update(&buf[..n]);
        }
        let digest = crate::fs_util::hex_lower(&sha.finalize());
        ensure!(
            out.insert(norm.clone(), (bytes, digest)).is_none(),
            "duplicate ZIP member {norm}"
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zip::write::SimpleFileOptions;

    fn make_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let file = File::create(path).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        let opts = SimpleFileOptions::default();
        for (name, data) in entries {
            zip.start_file(*name, opts).unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap();
    }

    #[test]
    fn intake_preflight_extract_and_ledger_work_end_to_end() {
        let tmp = tempfile::tempdir().unwrap();
        let z1 = tmp.path().join("takeout-part-001.zip");
        make_zip(
            &z1,
            &[
                ("Takeout/Google Photos/Photos from 2025/a.jpg", b"jpegdata"),
                (
                    "Takeout/Google Photos/Photos from 2025/a.jpg.supplemental-metadata.json",
                    br#"{"title":"a.jpg","url":"https://photos.google.com/photo/p1"}"#,
                ),
                ("Takeout/Other/ignored.txt", b"ignore me"),
            ],
        );
        let dest = tmp.path().join("extracted");
        let ledger = tmp.path().join("intake-ledger.jsonl");

        // Preflight does not extract.
        let (pre, ok) = run_intake(&IntakeOptions {
            dest: dest.clone(),
            extract: false,
            max_bytes: DEFAULT_MAX_BYTES,
            reserve_bytes: 0,
            ledger: None,
            full_library: true,
            archives: vec![z1.clone()],
        })
        .unwrap();
        assert!(ok);
        assert_eq!(pre.pending_parts, 1);
        assert!(!dest.exists());

        // Extract creates files, checkpoint, and ledger.
        let (ext, ok) = run_intake(&IntakeOptions {
            dest: dest.clone(),
            extract: true,
            max_bytes: DEFAULT_MAX_BYTES,
            reserve_bytes: 0,
            ledger: Some(ledger.clone()),
            full_library: true,
            archives: vec![z1.clone()],
        })
        .unwrap();
        assert!(ok);
        assert_eq!(ext.newly_completed_parts, Some(1));
        assert!(
            dest.join("takeout-part-001/.takeout-complete.json")
                .exists()
        );
        assert!(ledger.exists());

        // Re-running with the same --ledger preserves exact ledger bytes/SHA-256 across resumes!
        let ledger_before = fs::read(&ledger).unwrap();
        let (rerun, ok) = run_intake(&IntakeOptions {
            dest,
            extract: true,
            max_bytes: DEFAULT_MAX_BYTES,
            reserve_bytes: 0,
            ledger: Some(ledger.clone()),
            full_library: true,
            archives: vec![z1],
        })
        .unwrap();
        assert!(ok);
        assert_eq!(rerun.previously_completed_parts, 1);
        assert_eq!(rerun.newly_completed_parts, Some(0));
        assert_eq!(fs::read(&ledger).unwrap(), ledger_before);
    }

    #[test]
    fn rejects_zip_slip_and_case_collisions() {
        let tmp = tempfile::tempdir().unwrap();
        let bad = tmp.path().join("bad-001.zip");
        make_zip(&bad, &[("Takeout/Google Photos/../escape.jpg", b"nope")]);
        assert!(analyze_archive(&bad, 4096).is_err());

        let collide = tmp.path().join("collide-001.zip");
        make_zip(
            &collide,
            &[
                ("Takeout/Google Photos/Album/a.jpg", b"1"),
                ("Takeout/Google Photos/Album/A.jpg", b"2"),
            ],
        );
        assert!(analyze_archive(&collide, 4096).is_err());
    }
}
