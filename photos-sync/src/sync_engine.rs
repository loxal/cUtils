// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::albums::media_paths_for_inventory;
use crate::fs_util::{
    ensure_private_dir, external_path, hash_file, lock_dir, open_regular_nofollow, private_dir,
    read_external_json, remote_root, sha256_bytes, valid_digest, write_json_atomic,
    write_json_once,
};
use crate::inventory::Inventory;
use crate::snapshot::{PreparedReceipt, TransferManifest, UNION_KIND};
use crate::time_util::{now_iso8601_utc, now_unix_secs, parse_iso8601_utc};
use crate::yandex::{Disk, ListedFile, OperationStatus, UploadFailureKind};

#[cfg(unix)]
use std::os::unix::io::AsRawFd;

const LARGE_FILE_THRESHOLD_BYTES: u64 = 100 * 1024 * 1024;
const MIN_STALE_OP_SECS: u64 = 15 * 60;
const CONSERVATIVE_STALE_RATE_BPS: u64 = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncObject {
    pub manifest_index: usize,
    pub local: Option<PathBuf>,
    pub rel_path: String,
    pub remote: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RootReceipt {
    pub path: String,
    pub resource_id: String,
    #[serde(default)]
    pub private_top_level_creation: bool,
    #[serde(default)]
    pub source_unchanged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct UploadReceipt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u32>,
    pub operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_connect_failure: Option<bool>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct LineageTransition {
    pub version: u32,
    pub snapshot: String,
    pub previous_manifest_sha256: String,
    pub final_manifest_sha256: String,
    pub root_id: String,
}

pub struct UploadOptions {
    pub logins: Vec<String>,
    pub receipt_login: String,
    pub target_root: String,
    pub state_dir: Option<PathBuf>,
    pub root_receipt: Option<PathBuf>,
    pub expect_snapshot: Option<String>,
    pub expect_previous_manifest_sha256: Option<String>,
    pub lineage_baseline: Option<PathBuf>,
    pub snapshot_dir: Option<PathBuf>,
    pub manifest_sha256: Option<String>,
    pub workers: u8,
    pub server_side_copy: bool,
    pub apply: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PreviewIneligibleItem {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

pub struct VerifyOptions {
    pub logins: Vec<String>,
    pub target_root: String,
    pub workers: u8,
    pub sample_downloads: usize,
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub exact: bool,
    pub root_missing: bool,
    pub api_account_matched: bool,
    pub matched_login: String,
    pub root_sharing_metadata: &'static str,
    pub expected_files: usize,
    pub verified_files: usize,
    pub remote_files: usize,
    pub extra_files: usize,
    pub extra_dirs: usize,
    pub missing_dirs: usize,
    pub resources_with_sharing_metadata: usize,
    pub missing_files: usize,
    pub wrong_type: usize,
    pub size_missing: usize,
    pub size_mismatch: usize,
    pub sha256_missing: usize,
    pub sha256_invalid: usize,
    pub sha256_mismatch: usize,
    pub sampled_downloads_verified: usize,
    pub preview_ineligible_media_count: usize,
    pub preview_ineligible_media: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub preview_ineligible_details: Vec<PreviewIneligibleItem>,
    pub missing_paths: Vec<String>,
    pub extra_paths: Vec<String>,
    pub mismatch_paths: Vec<String>,
    pub shared_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReconcileEntry {
    pub receipt_file: String,
    pub remote: String,
    pub attempt: u32,
    pub bytes: Option<u64>,
    pub operation_id: Option<String>,
    pub operation_status: String,
    pub remote_exists: bool,
    pub age_seconds: Option<u64>,
    pub stale_threshold_seconds: u64,
    pub stale: bool,
    pub action: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReconcileReport {
    pub inspected_receipts: usize,
    pub held_count: usize,
    pub stale_count: usize,
    pub released_count: usize,
    pub remote_verified_count: usize,
    pub entries: Vec<ReconcileEntry>,
}

pub struct RemoteTree {
    pub dirs: BTreeSet<String>,
    pub files: BTreeMap<String, ListedFile>,
    pub shared_paths: Vec<String>,
    pub root_missing: bool,
    pub root_shared: bool,
}

pub fn build_objects_from_inventory(
    src: &Inventory,
    root: &str,
    require_local: bool,
) -> Result<Vec<SyncObject>> {
    let roots = if require_local {
        src.roots
            .iter()
            .map(|p| external_path(p))
            .collect::<Result<Vec<_>>>()?
    } else {
        Vec::new()
    };
    let paths = media_paths_for_inventory(src, root);
    let prefix = format!("{root}/");
    let mut map = BTreeMap::new();
    for item in &src.items {
        let remote = &paths[&item.id];
        let rel = remote.strip_prefix(&prefix).unwrap_or(remote).to_owned();
        let local = if require_local {
            let first = item.copies.first().context("source item has no file")?;
            Some(resolve_copy(&roots, first.root, &first.media)?)
        } else {
            None
        };
        map.insert(
            remote.clone(),
            SyncObject {
                manifest_index: 0,
                local,
                rel_path: rel,
                remote: remote.clone(),
                bytes: item.bytes,
                sha256: item.sha256.clone(),
            },
        );
        let item_key = sha256_bytes(item.id.as_bytes());
        for copy_rec in &item.copies {
            let Some(metadata) = &copy_rec.metadata else {
                continue;
            };
            let expected_bytes = copy_rec
                .metadata_bytes
                .context("sidecar byte length missing from inventory")?;
            let expected_sha = copy_rec
                .metadata_sha256
                .as_deref()
                .context("sidecar digest missing from inventory")?;
            ensure!(valid_digest(expected_sha), "invalid sidecar SHA-256");
            let local = if require_local {
                let p = resolve_copy(
                    &roots,
                    copy_rec.metadata_root.unwrap_or(copy_rec.root),
                    metadata,
                )?;
                let (b, s) = hash_file(&p)?;
                ensure!(
                    b == expected_bytes && s == expected_sha,
                    "sidecar changed since inventory"
                );
                Some(p)
            } else {
                None
            };
            let remote = format!("{root}/metadata/{item_key}/{expected_sha}.json");
            let rel = format!("metadata/{item_key}/{expected_sha}.json");
            map.entry(remote.clone()).or_insert(SyncObject {
                manifest_index: 0,
                local,
                rel_path: rel,
                remote,
                bytes: expected_bytes,
                sha256: expected_sha.to_owned(),
            });
        }
    }
    let mut out: Vec<SyncObject> = map.into_values().collect();
    for (idx, obj) in out.iter_mut().enumerate() {
        obj.manifest_index = idx;
    }
    Ok(out)
}

pub fn build_objects_from_manifest(
    manifest: &TransferManifest,
    root: &str,
    require_local: bool,
) -> Result<Vec<SyncObject>> {
    let is_union = manifest.kind.as_deref() == Some(UNION_KIND);
    if require_local {
        ensure!(
            manifest.full_snapshot && !is_union,
            "upload requires a full snapshot manifest with working_directory"
        );
    }
    let workdir = if require_local {
        let wd = manifest
            .working_directory
            .as_deref()
            .context("manifest missing working_directory")?;
        Some(external_path(wd)?)
    } else {
        None
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(manifest.objects.len());
    for (idx, obj) in manifest.objects.iter().enumerate() {
        ensure!(
            valid_digest(&obj.sha256),
            "invalid manifest SHA-256 at index {idx}"
        );
        ensure!(
            !obj.path.is_empty()
                && !obj.path.starts_with('/')
                && !obj.path.ends_with('/')
                && !obj.path.split('/').any(|c| matches!(c, "" | "." | "..")),
            "invalid manifest relative path {:?}",
            obj.path
        );
        ensure!(
            seen.insert(obj.path.clone()),
            "duplicate manifest path {:?}",
            obj.path
        );
        let remote = format!("{root}/{}", obj.path);
        let local = if let Some(ref wd) = workdir {
            let p = wd.join(&obj.path).canonicalize().with_context(|| {
                format!("resolve staged object {}", wd.join(&obj.path).display())
            })?;
            ensure!(
                p.starts_with(wd) && p.is_file(),
                "staged object escapes working_directory: {}",
                obj.path
            );
            Some(p)
        } else {
            None
        };
        out.push(SyncObject {
            manifest_index: idx,
            local,
            rel_path: obj.path.clone(),
            remote,
            bytes: obj.bytes,
            sha256: obj.sha256.clone(),
        });
    }
    Ok(out)
}

fn resolve_copy(roots: &[PathBuf], index: usize, relative: &Path) -> Result<PathBuf> {
    let root = roots.get(index).context("invalid source root index")?;
    ensure!(
        !relative.as_os_str().is_empty()
            && relative
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_))),
        "source object path must be relative to its export root"
    );
    let path = root.join(relative).canonicalize()?;
    ensure!(
        path.starts_with(root) && path.is_file(),
        "source object escapes its export root"
    );
    Ok(path)
}

fn parent_folders(remote: &str) -> Vec<String> {
    remote
        .match_indices('/')
        .skip(1)
        .map(|(index, _)| remote[..index].to_owned())
        .collect()
}

pub fn scan_remote_tree_parallel(
    disk: &Disk,
    root: &str,
    workers: u8,
    strict_private: bool,
) -> Result<RemoteTree> {
    let mut dirs = BTreeSet::new();
    let mut files = BTreeMap::new();
    let mut shared_paths = Vec::new();
    let mut root_shared = false;

    if strict_private {
        if !disk.check_folder(root)? {
            return Ok(RemoteTree {
                dirs,
                files,
                shared_paths,
                root_missing: true,
                root_shared: false,
            });
        }
    } else {
        match disk.check_folder_audit(root)? {
            None => {
                return Ok(RemoteTree {
                    dirs,
                    files,
                    shared_paths,
                    root_missing: true,
                    root_shared: false,
                });
            }
            Some(is_shared) => {
                root_shared = is_shared;
                if is_shared {
                    shared_paths.push(root.to_owned());
                }
            }
        }
    }

    dirs.insert(root.to_owned());
    let scan_workers = usize::from(workers.clamp(1, 6));
    let mut current_level = vec![root.to_owned()];

    while !current_level.is_empty() {
        let queue = Mutex::new(VecDeque::from(current_level));
        let next_level = Mutex::new(Vec::<String>::new());
        let batch_files = Mutex::new(Vec::<ListedFile>::new());
        let batch_shared = Mutex::new(Vec::<String>::new());
        let first_err: Mutex<Option<anyhow::Error>> = Mutex::new(None);
        let thread_count = scan_workers.min(queue.lock().unwrap().len()).max(1);

        thread::scope(|scope| {
            for _ in 0..thread_count {
                scope.spawn(|| {
                    loop {
                        if first_err.lock().map(|g| g.is_some()).unwrap_or(true) {
                            break;
                        }
                        let folder = {
                            let Ok(mut q) = queue.lock() else { break };
                            q.pop_front()
                        };
                        let Some(folder) = folder else { break };
                        let res = if strict_private {
                            disk.list_folder(&folder)
                        } else {
                            disk.list_folder_audit(&folder)
                        }
                        .with_context(|| format!("listing remote folder {folder}"));
                        match res {
                            Ok(listing) => {
                                if let Ok(mut n) = next_level.lock() {
                                    n.extend(listing.dirs);
                                }
                                if let Ok(mut s) = batch_shared.lock() {
                                    for sd in listing.shared_dirs {
                                        s.push(sd.path);
                                    }
                                }
                                if let Ok(mut f) = batch_files.lock() {
                                    f.extend(listing.files);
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
        let mut dedup_next = Vec::new();
        for d in next_level.into_inner().unwrap_or_default() {
            ensure!(
                dirs.insert(d.clone()),
                "duplicate remote directory encountered during scan: {d}"
            );
            dedup_next.push(d);
        }
        shared_paths.extend(batch_shared.into_inner().unwrap_or_default());
        for file in batch_files.into_inner().unwrap_or_default() {
            if file.shared {
                shared_paths.push(file.path.clone());
            }
            ensure!(
                files.insert(file.path.clone(), file).is_none(),
                "duplicate remote file encountered during scan"
            );
        }
        dedup_next.sort();
        current_level = dedup_next;
    }

    shared_paths.sort();
    shared_paths.dedup();
    Ok(RemoteTree {
        dirs,
        files,
        shared_paths,
        root_missing: false,
        root_shared,
    })
}

fn verify_listed_object(disk: &Disk, listed: &ListedFile, object: &SyncObject) -> Result<()> {
    ensure!(!listed.shared, "destination resource is shared");
    ensure!(
        listed.size == Some(object.bytes),
        "destination path or size conflicts with the inventory for {}",
        object.remote
    );
    if let Some(remote_hash) = listed.sha256.as_deref().filter(|h| !h.is_empty()) {
        ensure!(
            remote_hash.eq_ignore_ascii_case(&object.sha256),
            "destination SHA-256 conflicts with the inventory for {}",
            object.remote
        );
    } else {
        ensure!(
            disk.check_object(&object.remote, object.bytes, &object.sha256)?,
            "listed remote object disappeared during preflight: {}",
            object.remote
        );
    }
    Ok(())
}

fn receipt_key(receipt_login: &str, root_id: Option<&str>, object: &SyncObject) -> String {
    if let Some(rid) = root_id {
        // Matches future-uploader's exact key formula for compatibility with existing parallel-upload-state/
        sha256_bytes(format!("{receipt_login}\0{rid}\0{}", object.rel_path).as_bytes())
    } else {
        sha256_bytes(
            format!(
                "{}\0{}\0{}",
                receipt_login.to_ascii_lowercase(),
                object.remote,
                object.sha256
            )
            .as_bytes(),
        )
    }
}

enum ReceiptPlan {
    Put(u32, PathBuf),
    Hold(String),
}

fn plan_object_receipt(
    disk: &Disk,
    state: &Path,
    receipt_login: &str,
    root_id: Option<&str>,
    object: &SyncObject,
) -> Result<ReceiptPlan> {
    let key = receipt_key(receipt_login, root_id, object);
    let verified_path = state.join(format!("{key}-verified.json"));
    if verified_path.exists() {
        let prior: UploadReceipt = read_external_json(&verified_path)?;
        ensure!(
            prior.sha256 == object.sha256,
            "verified receipt SHA-256 mismatch at {}",
            verified_path.display()
        );
        return Ok(ReceiptPlan::Hold(format!(
            "previously verified object disappeared from remote (receipt {})",
            verified_path.display()
        )));
    }

    for attempt in 0..=u32::MAX {
        let path = state.join(format!("{key}-{attempt}.json"));
        if !path.exists() {
            return Ok(ReceiptPlan::Put(attempt, path));
        }
        let mut prior: UploadReceipt = read_external_json(&path)?;
        ensure!(
            prior.sha256 == object.sha256,
            "upload receipt SHA-256 mismatch at {}",
            path.display()
        );
        // Honor cached terminal failure, explicit stale release, or proven pre-connect
        // failure (zero bytes sent, verified absent on remote) without holding indefinitely.
        if matches!(
            prior.terminal_status.as_deref(),
            Some("failed" | "released_stale")
        ) || prior.pre_connect_failure == Some(true)
        {
            continue;
        }
        let status = match prior.operation_id.as_deref() {
            Some(id) => disk.operation_status(id)?,
            None => OperationStatus::Unknown,
        };
        if status == OperationStatus::Failed {
            prior.terminal_status = Some("failed".to_owned());
            let _ = write_json_atomic(&path, &prior);
            continue;
        }
        let age_note = prior
            .created_at_utc
            .as_deref()
            .and_then(parse_iso8601_utc)
            .map(|ts| format!(" age={}s", now_unix_secs().saturating_sub(ts)))
            .unwrap_or_default();
        return Ok(ReceiptPlan::Hold(format!(
            "receipt {} status={status:?} op={:?}{age_note}",
            path.display(),
            prior.operation_id
        )));
    }
    bail!("upload receipt attempt counter exhausted")
}

/// Computes the size-scaled staleness threshold for a stuck `in-progress` Yandex operation.
pub fn stale_threshold_seconds(bytes: u64) -> u64 {
    let transfer_allowance = bytes
        .div_ceil(CONSERVATIVE_STALE_RATE_BPS)
        .saturating_mul(2);
    transfer_allowance.max(MIN_STALE_OP_SECS)
}

/// Schedules ready objects: large files (>=100 MiB) go into a dedicated LPT lane
/// (largest first), while small/medium files follow album-first smallest-album order.
fn schedule_ready_objects(ready: &[SyncObject]) -> (Vec<SyncObject>, Vec<SyncObject>) {
    let mut large = Vec::new();
    let mut small = Vec::new();
    for obj in ready {
        if obj.bytes >= LARGE_FILE_THRESHOLD_BYTES {
            large.push(obj.clone());
        } else {
            small.push(obj.clone());
        }
    }
    // Largest-processing-time first on large lane so multi-hour videos start at t=0.
    large.sort_by(|a, b| {
        (std::cmp::Reverse(a.bytes), a.manifest_index)
            .cmp(&(std::cmp::Reverse(b.bytes), b.manifest_index))
    });

    // Album-first smallest-album order on small lane.
    let mut album_stats: BTreeMap<String, (u64, usize)> = BTreeMap::new();
    for obj in &small {
        if let Some(hash) = album_hash_of(&obj.rel_path) {
            let entry = album_stats.entry(hash.to_owned()).or_default();
            entry.0 = entry.0.saturating_add(obj.bytes);
            entry.1 += 1;
        }
    }
    small.sort_by(|a, b| album_sort_key(a, &album_stats).cmp(&album_sort_key(b, &album_stats)));
    (large, small)
}

fn album_hash_of(rel_path: &str) -> Option<&str> {
    let rest = rel_path.strip_prefix("media/album/")?;
    rest.split('/').next().filter(|s| !s.is_empty())
}

fn album_sort_key<'a>(
    obj: &'a SyncObject,
    stats: &BTreeMap<String, (u64, usize)>,
) -> (u8, u64, usize, &'a str, usize) {
    if let Some(hash) = album_hash_of(&obj.rel_path) {
        let (bytes, count) = stats.get(hash).copied().unwrap_or((0, 0));
        (0, bytes, count, hash, obj.manifest_index)
    } else if obj.rel_path.starts_with("media/") {
        (1, 0, 0, "", obj.manifest_index)
    } else if obj.rel_path.starts_with("metadata/") {
        (2, 0, 0, "", obj.manifest_index)
    } else {
        (3, 0, 0, "", obj.manifest_index)
    }
}

fn check_and_admit_lineage(
    state: &Path,
    baseline_manifest: &Path,
    transition: &LineageTransition,
    apply: bool,
) -> Result<PathBuf> {
    let lineage_dir = state.join("future-lineage-v1");
    let baseline_sha = sha256_bytes(&fs::read(external_path(baseline_manifest)?)?);
    let mut head = baseline_sha;
    let mut seen_heads = BTreeSet::new();
    let mut seen_snaps = BTreeSet::new();
    let mut seen_finals = BTreeSet::new();
    let mut pending: Option<LineageTransition> = None;

    if lineage_dir.exists() {
        loop {
            ensure!(
                seen_heads.insert(head.clone()),
                "cycle detected in future-lineage-v1 chain"
            );
            let from_path = lineage_dir.join(format!("from-{head}.json"));
            if !from_path.exists() {
                break;
            }
            let step: LineageTransition = read_external_json(&from_path)?;
            ensure!(
                step.version == 1
                    && step.previous_manifest_sha256 == head
                    && step.root_id == transition.root_id,
                "corrupt lineage transition at {}",
                from_path.display()
            );
            ensure!(
                seen_snaps.insert(step.snapshot.clone())
                    && seen_finals.insert(step.final_manifest_sha256.clone()),
                "duplicate snapshot or final manifest in lineage chain"
            );
            let done_path = lineage_dir.join(format!("done-{}.json", step.final_manifest_sha256));
            if done_path.exists() {
                let done: LineageTransition = read_external_json(&done_path)?;
                ensure!(done == step, "done lineage receipt mismatches from receipt");
                head = step.final_manifest_sha256;
            } else {
                pending = Some(step);
                break;
            }
        }
    }

    if let Some(ref pend) = pending {
        ensure!(
            pend == transition,
            "an unfinished lineage transition is pending; resume or reconcile snapshot {} first",
            pend.snapshot
        );
    } else {
        ensure!(
            head == transition.previous_manifest_sha256,
            "lineage predecessor mismatch: expected head {head}, got {}",
            transition.previous_manifest_sha256
        );
        ensure!(
            !seen_snaps.contains(&transition.snapshot)
                && !seen_finals.contains(&transition.final_manifest_sha256),
            "snapshot or final manifest already recorded in lineage chain"
        );
    }

    if apply {
        let dir = ensure_private_dir(&lineage_dir)?;
        let from_path = dir.join(format!("from-{}.json", transition.previous_manifest_sha256));
        if !from_path.exists() {
            write_json_once(&from_path, transition)?;
        }
    }
    Ok(lineage_dir)
}

fn create_missing_folders_parallel(
    disk: &Disk,
    missing_folders: Vec<String>,
    workers: u8,
) -> Result<BTreeSet<String>> {
    let mut by_depth: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    for folder in missing_folders {
        let depth = folder.matches('/').count();
        by_depth.entry(depth).or_default().push(folder);
    }
    let mut failed_folders = BTreeSet::new();
    let max_threads = usize::from(workers.clamp(1, 6));

    for (_depth, mut folders) in by_depth {
        folders.sort();
        folders.dedup();
        let queue = Mutex::new(VecDeque::from(folders));
        let failed = Mutex::new(Vec::<String>::new());
        let threads = max_threads.min(queue.lock().unwrap().len()).max(1);
        thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| {
                    loop {
                        let folder = {
                            let Ok(mut q) = queue.lock() else { break };
                            q.pop_front()
                        };
                        let Some(folder) = folder else { break };
                        if let Err(err) = disk.ensure_folder_if_missing(&folder) {
                            eprintln!("mkdir_failed folder={folder} error={err:#}");
                            if let Ok(mut f) = failed.lock() {
                                f.push(folder);
                            }
                        }
                    }
                });
            }
        });
        failed_folders.extend(failed.into_inner().unwrap_or_default());
    }
    Ok(failed_folders)
}

fn upload_one_with_fd_pin(
    disk: &Disk,
    obj: &SyncObject,
    root: &str,
    root_id: Option<&str>,
    attempt: u32,
    receipt_path: &Path,
) -> std::result::Result<(), crate::yandex::UploadError> {
    let local = obj
        .local
        .as_deref()
        .ok_or_else(|| crate::yandex::UploadError {
            kind: UploadFailureKind::UncertainTransfer,
            error: anyhow::anyhow!("missing local file path for {}", obj.remote),
        })?;
    let pinned_file = open_regular_nofollow(local).map_err(|error| crate::yandex::UploadError {
        kind: UploadFailureKind::UncertainTransfer,
        error,
    })?;
    let meta = pinned_file
        .metadata()
        .map_err(|e| crate::yandex::UploadError {
            kind: UploadFailureKind::UncertainTransfer,
            error: e.into(),
        })?;
    if meta.len() != obj.bytes {
        return Err(crate::yandex::UploadError {
            kind: UploadFailureKind::UncertainTransfer,
            error: anyhow::anyhow!("local file size changed before upload: {}", obj.rel_path),
        });
    }
    #[cfg(unix)]
    let upload_path = PathBuf::from(format!("/dev/fd/{}", pinned_file.as_raw_fd()));
    #[cfg(not(unix))]
    let upload_path = local.to_path_buf();

    let result = disk.upload(&upload_path, &obj.remote, obj.bytes, &obj.sha256, |op_id| {
        if let Some(rid) = root_id {
            disk.check_root(root, rid)?;
        }
        write_json_once(
            receipt_path,
            &UploadReceipt {
                root_id: root_id.map(str::to_owned),
                path: Some(obj.rel_path.clone()),
                remote: Some(obj.remote.clone()),
                bytes: Some(obj.bytes),
                sha256: obj.sha256.clone(),
                attempt: Some(attempt),
                operation_id: op_id.map(str::to_owned),
                created_at_utc: Some(now_iso8601_utc()),
                terminal_status: None,
                pre_connect_failure: None,
            },
        )
    });
    drop(pinned_file);
    result
}

fn write_verified_receipt(
    state: &Path,
    receipt_login: &str,
    root_id: Option<&str>,
    obj: &SyncObject,
    attempt: u32,
) {
    let key = receipt_key(receipt_login, root_id, obj);
    let path = state.join(format!("{key}-verified.json"));
    if !path.exists() {
        let _ = write_json_once(
            &path,
            &UploadReceipt {
                root_id: root_id.map(str::to_owned),
                path: Some(obj.rel_path.clone()),
                remote: Some(obj.remote.clone()),
                bytes: Some(obj.bytes),
                sha256: obj.sha256.clone(),
                attempt: Some(attempt),
                operation_id: None,
                created_at_utc: Some(now_iso8601_utc()),
                terminal_status: Some("verified".to_owned()),
                pre_connect_failure: None,
            },
        );
    }
}

pub fn run_upload_objects(objects: &[SyncObject], opts: &UploadOptions) -> Result<()> {
    let disk = Disk::connect_any(&opts.logins)?;
    run_upload_objects_with_disk(&disk, objects, opts)
}

pub fn run_upload_objects_with_disk(
    disk: &Disk,
    objects: &[SyncObject],
    opts: &UploadOptions,
) -> Result<()> {
    let root = remote_root(&opts.target_root)?;
    let root_receipt = opts
        .root_receipt
        .as_deref()
        .map(read_external_json::<RootReceipt>)
        .transpose()?;
    if let Some(ref rr) = root_receipt {
        ensure!(
            rr.path == root,
            "root receipt path {:?} does not match target root {:?}",
            rr.path,
            root
        );
        ensure!(
            !rr.resource_id.is_empty()
                && rr.resource_id.len() <= 512
                && !rr.resource_id.chars().any(char::is_control),
            "invalid resource_id in root receipt"
        );
    }
    let root_id = root_receipt.as_ref().map(|r| r.resource_id.as_str());

    let state_path = match (&opts.state_dir, opts.apply) {
        (Some(dir), true) => Some(ensure_private_dir(dir)?),
        (Some(dir), false) if dir.exists() => Some(private_dir(dir)?),
        (None, true) => bail!("--state-dir is required with --apply"),
        _ => None,
    };
    let _state_lock = state_path
        .as_deref()
        .map(|p| lock_dir(p, true))
        .transpose()?;

    // Strict all-or-none lineage validation: partial lineage flags are rejected.
    let any_lineage_flag =
        opts.expect_snapshot.is_some() || opts.expect_previous_manifest_sha256.is_some();
    let lineage_transition = if any_lineage_flag {
        let snap = opts
            .expect_snapshot
            .as_deref()
            .context("--expect-snapshot is required when lineage flags are used")?;
        let prev_sha = opts
            .expect_previous_manifest_sha256
            .as_deref()
            .context("--expect-previous-manifest-sha256 is required when lineage flags are used")?;
        let _baseline = opts
            .lineage_baseline
            .as_deref()
            .context("--lineage-baseline is required when lineage flags are used")?;
        let snap_dir = opts
            .snapshot_dir
            .as_deref()
            .context("lineage enforcement requires a snapshot --manifest directory")?;
        let actual_man_sha = opts
            .manifest_sha256
            .as_deref()
            .context("lineage enforcement requires manifest SHA-256")?;
        let prep_path = snap_dir.join("prepared.json");
        let prep: PreparedReceipt = read_external_json(&prep_path)?;
        ensure!(
            prep.version == 1
                && prep.status == "prepared"
                && prep.full_snapshot
                && prep.intake_ledger_sha256 == snap
                && prep.previous_manifest_sha256.as_deref() == Some(prev_sha)
                && prep.final_manifest_sha256 == actual_man_sha,
            "prepared.json does not match loaded manifest SHA-256 or expected snapshot/predecessor"
        );
        let rid = root_id.context("--root-receipt is required for lineage-tracked snapshots")?;
        Some(LineageTransition {
            version: 1,
            snapshot: snap.to_owned(),
            previous_manifest_sha256: prev_sha.to_owned(),
            final_manifest_sha256: actual_man_sha.to_owned(),
            root_id: rid.to_owned(),
        })
    } else {
        None
    };

    if let Some(rid) = root_id {
        disk.check_root(&root, rid)?;
    }

    // Fast empty-root probe when root receipt is supplied and state dir is empty.
    let state_is_empty = state_path.as_deref().is_none_or(|p| {
        fs::read_dir(p)
            .map(|mut it| it.next().is_none())
            .unwrap_or(false)
    });
    let empty_fast_start = if let Some(rid) = root_id
        && state_is_empty
    {
        disk.empty_root_probe(&root, rid)?
    } else {
        false
    };

    let remote_tree = if empty_fast_start {
        let mut dirs = BTreeSet::new();
        dirs.insert(root.clone());
        RemoteTree {
            dirs,
            files: BTreeMap::new(),
            shared_paths: Vec::new(),
            root_missing: false,
            root_shared: false,
        }
    } else {
        scan_remote_tree_parallel(disk, &root, opts.workers, true)?
    };

    let mut existing = 0usize;
    let mut ready = Vec::new();
    let mut held: Vec<(String, String)> = Vec::new();
    let mut bytes_to_upload = 0u64;
    let mut verified_by_sha: BTreeMap<String, String> = BTreeMap::new();

    for object in objects {
        if let Some(listed) = remote_tree.files.get(&object.remote) {
            verify_listed_object(disk, listed, object)?;
            existing += 1;
            verified_by_sha
                .entry(object.sha256.clone())
                .or_insert_with(|| object.remote.clone());
        } else {
            ensure!(
                !remote_tree.dirs.contains(&object.remote),
                "destination path conflicts with an existing directory: {}",
                object.remote
            );
            disk.check_upload_size(object.bytes)?;
            if let Some(state) = state_path.as_deref() {
                match plan_object_receipt(disk, state, &opts.receipt_login, root_id, object)? {
                    ReceiptPlan::Put(_, _) => {
                        bytes_to_upload = bytes_to_upload
                            .checked_add(object.bytes)
                            .context("mirror exceeds supported size")?;
                        ready.push(object.clone());
                    }
                    ReceiptPlan::Hold(reason) => {
                        held.push((object.remote.clone(), reason));
                    }
                }
            } else {
                bytes_to_upload = bytes_to_upload
                    .checked_add(object.bytes)
                    .context("mirror exceeds supported size")?;
                ready.push(object.clone());
            }
        }
    }

    println!(
        "preflight existing={existing} ready={} held={} bytes={bytes_to_upload} free={}",
        ready.len(),
        held.len(),
        disk.available_bytes()
    );
    ensure!(
        bytes_to_upload <= disk.available_bytes(),
        "Yandex has insufficient free space"
    );

    if let (Some(trans), Some(state), Some(baseline)) = (
        &lineage_transition,
        state_path.as_deref(),
        opts.lineage_baseline.as_deref(),
    ) {
        let _ = check_and_admit_lineage(state, baseline, trans, opts.apply)?;
    }

    if !opts.apply {
        ensure!(
            held.is_empty(),
            "{} held object(s) require reconciliation (run `photos-sync reconcile`)",
            held.len()
        );
        return Ok(());
    }

    let state = state_path.as_deref().context("--state-dir required")?;
    if ready.is_empty() && held.is_empty() {
        finalize_lineage(state, &lineage_transition, opts.snapshot_dir.as_deref())?;
        return Ok(());
    }

    // Create all missing parent folders level-by-level in parallel.
    let mut missing_folders = BTreeSet::new();
    for obj in &ready {
        for folder in parent_folders(&obj.remote) {
            if !remote_tree.dirs.contains(&folder) {
                missing_folders.insert(folder);
            }
        }
    }
    let failed_folders =
        create_missing_folders_parallel(disk, missing_folders.into_iter().collect(), opts.workers)?;

    // Dual-lane LPT + album-first scheduling (strictly 1 worker when --workers 1)
    let (large_queue, small_queue) = schedule_ready_objects(&ready);
    let total_workers = usize::from(opts.workers.clamp(1, 12));
    let (large_workers, small_workers) = if total_workers == 1 {
        (0, 0)
    } else {
        let lw = if large_queue.is_empty() {
            0
        } else {
            (total_workers / 3).max(1).min(large_queue.len())
        };
        let sw = if small_queue.is_empty() {
            0
        } else {
            total_workers
                .saturating_sub(lw)
                .max(1)
                .min(small_queue.len())
        };
        (lw, sw)
    };

    let verified_map = Arc::new(Mutex::new(verified_by_sha));
    let uploaded_count = Arc::new(Mutex::new(0usize));
    let copied_count = Arc::new(Mutex::new(0usize));
    let deferred: Arc<Mutex<Vec<(SyncObject, UploadFailureKind, String)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let failed_folders_arc = Arc::new(failed_folders);

    let disk_ref = disk;
    let root_ref = root.as_str();
    let process_queue = |queue: Arc<Mutex<VecDeque<SyncObject>>>, worker_count: usize| {
        thread::scope(|scope| {
            for _ in 0..worker_count {
                let q = Arc::clone(&queue);
                let vmap = Arc::clone(&verified_map);
                let up_c = Arc::clone(&uploaded_count);
                let cp_c = Arc::clone(&copied_count);
                let def = Arc::clone(&deferred);
                let bad_dirs = Arc::clone(&failed_folders_arc);
                scope.spawn(move || {
                    loop {
                        let obj = {
                            let Ok(mut lock) = q.lock() else { break };
                            lock.pop_front()
                        };
                        let Some(obj) = obj else { break };

                        // Skip if a required parent folder failed creation.
                        if parent_folders(&obj.remote)
                            .iter()
                            .any(|f| bad_dirs.contains(f))
                        {
                            if let Ok(mut d) = def.lock() {
                                d.push((
                                    obj,
                                    UploadFailureKind::PreConnect,
                                    "parent folder creation failed".to_owned(),
                                ));
                            }
                            continue;
                        }

                        // Fast path: server-side copy deduplication for identical SHA-256 already on Yandex!
                        if opts.server_side_copy {
                            let existing_src =
                                { vmap.lock().ok().and_then(|m| m.get(&obj.sha256).cloned()) };
                            if let Some(src_remote) = existing_src
                                && src_remote != obj.remote
                            {
                                match disk_ref.copy_resource(
                                    &src_remote,
                                    &obj.remote,
                                    obj.bytes,
                                    &obj.sha256,
                                ) {
                                    Ok(()) => {
                                        write_verified_receipt(
                                            state,
                                            &opts.receipt_login,
                                            root_id,
                                            &obj,
                                            0,
                                        );
                                        if let Ok(mut c) = cp_c.lock() {
                                            *c += 1;
                                        }
                                        if let Ok(mut u) = up_c.lock() {
                                            *u += 1;
                                        }
                                        continue;
                                    }
                                    Err(err) => {
                                        eprintln!(
                                            "server_side_copy_fallback remote={} error={err:#}",
                                            obj.remote
                                        );
                                    }
                                }
                            }
                        }

                        match plan_object_receipt(
                            disk_ref,
                            state,
                            &opts.receipt_login,
                            root_id,
                            &obj,
                        ) {
                            Ok(ReceiptPlan::Put(attempt, receipt_path)) => {
                                match upload_one_with_fd_pin(
                                    disk_ref,
                                    &obj,
                                    root_ref,
                                    root_id,
                                    attempt,
                                    &receipt_path,
                                ) {
                                    Ok(()) => {
                                        write_verified_receipt(
                                            state,
                                            &opts.receipt_login,
                                            root_id,
                                            &obj,
                                            attempt,
                                        );
                                        if let Ok(mut m) = vmap.lock() {
                                            m.entry(obj.sha256.clone())
                                                .or_insert_with(|| obj.remote.clone());
                                        }
                                        if let Ok(mut u) = up_c.lock() {
                                            *u += 1;
                                        }
                                    }
                                    Err(uerr) => {
                                        eprintln!(
                                            "upload_deferred remote={} kind={:?} error={uerr}",
                                            obj.remote, uerr.kind
                                        );
                                        if uerr.kind == UploadFailureKind::PreConnect
                                            && receipt_path.exists()
                                            && let Ok(mut rec) =
                                                read_external_json::<UploadReceipt>(&receipt_path)
                                        {
                                            rec.pre_connect_failure = Some(true);
                                            let _ = write_json_atomic(&receipt_path, &rec);
                                        }
                                        if let Ok(mut d) = def.lock() {
                                            d.push((obj, uerr.kind, uerr.to_string()));
                                        }
                                    }
                                }
                            }
                            Ok(ReceiptPlan::Hold(reason)) => {
                                if let Ok(mut d) = def.lock() {
                                    d.push((obj, UploadFailureKind::UncertainTransfer, reason));
                                }
                            }
                            Err(err) => {
                                if let Ok(mut d) = def.lock() {
                                    d.push((
                                        obj,
                                        UploadFailureKind::UncertainTransfer,
                                        format!("{err:#}"),
                                    ));
                                }
                            }
                        }
                    }
                });
            }
        });
    };

    // Run both lanes concurrently when workers > 1, or strictly sequentially on 1 worker.
    if total_workers == 1 {
        let mut combined = VecDeque::with_capacity(large_queue.len() + small_queue.len());
        combined.extend(large_queue);
        combined.extend(small_queue);
        if !combined.is_empty() {
            process_queue(Arc::new(Mutex::new(combined)), 1);
        }
    } else {
        thread::scope(|outer| {
            if large_workers > 0 {
                let lq = Arc::new(Mutex::new(VecDeque::from(large_queue)));
                outer.spawn(move || process_queue(lq, large_workers));
            }
            if small_workers > 0 {
                let sq = Arc::new(Mutex::new(VecDeque::from(small_queue)));
                outer.spawn(move || process_queue(sq, small_workers));
            }
        });
    }

    // End-of-run deferred reconcile & retry passes with exponential backoff.
    let mut pending_deferred = deferred.lock().unwrap().drain(..).collect::<Vec<_>>();
    let mut final_failures: Vec<(String, String)> = Vec::new();
    let backoff_schedule: [u64; 2] = if cfg!(test) { [0, 0] } else { [30, 60] };

    for backoff_secs in backoff_schedule {
        if pending_deferred.is_empty() {
            break;
        }
        eprintln!(
            "deferred_retry_pass count={} backoff_seconds={backoff_secs}",
            pending_deferred.len()
        );
        if backoff_secs > 0 {
            thread::sleep(Duration::from_secs(backoff_secs));
        }
        let mut next_deferred = Vec::new();
        for (obj, kind, prev_err) in pending_deferred {
            // Re-ensure folders if needed
            let mut folder_ok = true;
            for folder in parent_folders(&obj.remote) {
                if disk.ensure_folder(&folder).is_err() {
                    folder_ok = false;
                    break;
                }
            }
            if !folder_ok {
                next_deferred.push((obj, kind, prev_err));
                continue;
            }
            // First check if a reset/EOF actually succeeded server-side!
            match disk.check_object(&obj.remote, obj.bytes, &obj.sha256) {
                Ok(true) => {
                    write_verified_receipt(state, &opts.receipt_login, root_id, &obj, 0);
                    if let Ok(mut u) = uploaded_count.lock() {
                        *u += 1;
                    }
                    continue;
                }
                Ok(false) => {}
                Err(err) => {
                    next_deferred.push((obj, kind, format!("{err:#}")));
                    continue;
                }
            }
            // Check receipt status; retries confirmed-failed and proven PreConnect attempts.
            match plan_object_receipt(disk, state, &opts.receipt_login, root_id, &obj) {
                Ok(ReceiptPlan::Put(attempt, receipt_path)) => {
                    match upload_one_with_fd_pin(disk, &obj, &root, root_id, attempt, &receipt_path)
                    {
                        Ok(()) => {
                            write_verified_receipt(
                                state,
                                &opts.receipt_login,
                                root_id,
                                &obj,
                                attempt,
                            );
                            if let Ok(mut u) = uploaded_count.lock() {
                                *u += 1;
                            }
                        }
                        Err(uerr) => {
                            if uerr.kind == UploadFailureKind::PreConnect
                                && receipt_path.exists()
                                && let Ok(mut rec) =
                                    read_external_json::<UploadReceipt>(&receipt_path)
                            {
                                rec.pre_connect_failure = Some(true);
                                let _ = write_json_atomic(&receipt_path, &rec);
                            }
                            next_deferred.push((obj, uerr.kind, uerr.to_string()));
                        }
                    }
                }
                Ok(ReceiptPlan::Hold(reason)) => {
                    next_deferred.push((obj, kind, reason));
                }
                Err(err) => {
                    next_deferred.push((obj, kind, format!("{err:#}")));
                }
            }
        }
        pending_deferred = next_deferred;
    }

    for (obj, _kind, reason) in pending_deferred {
        final_failures.push((obj.remote, reason));
    }

    if let Some(rid) = root_id {
        disk.check_root(&root, rid)?;
    }

    let uploaded = *uploaded_count.lock().unwrap();
    let copied = *copied_count.lock().unwrap();
    println!(
        "Uploaded and verified {uploaded} objects ({copied} via server-side copy, {} failed, {} held)",
        final_failures.len(),
        held.len()
    );
    ensure!(
        final_failures.is_empty() && held.is_empty(),
        "{} object upload(s) failed and {} object(s) remain held while {uploaded} verified",
        final_failures.len(),
        held.len()
    );

    finalize_lineage(state, &lineage_transition, opts.snapshot_dir.as_deref())?;
    Ok(())
}

fn finalize_lineage(
    state: &Path,
    transition: &Option<LineageTransition>,
    snapshot_dir: Option<&Path>,
) -> Result<()> {
    if let Some(trans) = transition {
        let lineage_dir = ensure_private_dir(&state.join("future-lineage-v1"))?;
        let done_path = lineage_dir.join(format!("done-{}.json", trans.final_manifest_sha256));
        if !done_path.exists() {
            write_json_once(&done_path, trans)?;
        }
        if let Some(sdir) = snapshot_dir {
            let uploaded_path = sdir.join("uploaded.json");
            if !uploaded_path.exists() {
                write_json_once(&uploaded_path, trans)?;
            }
        }
    }
    Ok(())
}

pub fn run_verify_objects(objects: &[SyncObject], opts: &VerifyOptions) -> Result<VerifyReport> {
    let disk = Disk::connect_any(&opts.logins)?;
    run_verify_objects_with_disk(&disk, objects, opts)
}

pub fn run_verify_objects_with_disk(
    disk: &Disk,
    objects: &[SyncObject],
    opts: &VerifyOptions,
) -> Result<VerifyReport> {
    let root = remote_root(&opts.target_root)?;
    let tree = scan_remote_tree_parallel(disk, &root, opts.workers, false)?;

    let mut expected_dirs: BTreeSet<String> = BTreeSet::new();
    let mut expected_map: BTreeMap<&str, &SyncObject> = BTreeMap::new();
    for obj in objects {
        expected_map.insert(obj.remote.as_str(), obj);
        for d in parent_folders(&obj.remote) {
            expected_dirs.insert(d);
        }
    }
    if !objects.is_empty() {
        expected_dirs.insert(root.clone());
    }

    let mut verified_files = 0usize;
    let mut missing_paths = Vec::new();
    let mut wrong_type = 0usize;
    let mut size_missing = 0usize;
    let mut size_mismatch = 0usize;
    let mut sha256_missing = 0usize;
    let mut sha256_invalid = 0usize;
    let mut sha256_mismatch = 0usize;
    let mut mismatch_paths = Vec::new();
    let mut preview_ineligible_media = Vec::new();
    let mut preview_ineligible_details = Vec::new();
    let mut verified_for_sampling: Vec<&SyncObject> = Vec::new();

    for obj in objects {
        if let Some(listed) = tree.files.get(&obj.remote) {
            // Flag media files lacking Yandex preview metadata (e.g. Pixel Motion Photo MVIMG_*.MP4)
            if obj.rel_path.starts_with("media/") && listed.preview.is_none() {
                preview_ineligible_media.push(obj.remote.clone());
                preview_ineligible_details.push(PreviewIneligibleItem {
                    path: obj.remote.clone(),
                    media_type: listed.media_type.clone(),
                    mime_type: listed.mime_type.clone(),
                });
            }
            let mut ok = true;
            match listed.size {
                None => {
                    size_missing += 1;
                    ok = false;
                }
                Some(sz) if sz != obj.bytes => {
                    size_mismatch += 1;
                    ok = false;
                }
                Some(_) => {}
            }
            let mut remote_sha = listed.sha256.clone();
            if remote_sha.as_deref().is_none_or(str::is_empty)
                && let Some((_, fetched_sha)) = disk.fetch_file_digest(&obj.remote)?
            {
                remote_sha = fetched_sha;
            }
            match remote_sha.as_deref() {
                None | Some("") => {
                    sha256_missing += 1;
                    ok = false;
                }
                Some(h) if !valid_digest(&h.to_ascii_lowercase()) => {
                    sha256_invalid += 1;
                    ok = false;
                }
                Some(h) if !h.eq_ignore_ascii_case(&obj.sha256) => {
                    sha256_mismatch += 1;
                    ok = false;
                }
                Some(_) => {}
            }
            if ok {
                verified_files += 1;
                verified_for_sampling.push(obj);
            } else {
                mismatch_paths.push(obj.remote.clone());
            }
        } else if tree.dirs.contains(&obj.remote) {
            wrong_type += 1;
            mismatch_paths.push(obj.remote.clone());
        } else {
            missing_paths.push(obj.remote.clone());
        }
    }

    let extra_paths: Vec<String> = tree
        .files
        .keys()
        .filter(|p| !expected_map.contains_key(p.as_str()))
        .cloned()
        .collect();
    let extra_dirs = tree
        .dirs
        .iter()
        .filter(|d| !expected_dirs.contains(*d))
        .count();
    let missing_dirs = expected_dirs
        .iter()
        .filter(|d| !tree.dirs.contains(*d))
        .count();

    let mut sampled_downloads_verified = 0usize;
    if opts.sample_downloads > 0 && !verified_for_sampling.is_empty() {
        let step = (verified_for_sampling.len() / opts.sample_downloads).max(1);
        for obj in verified_for_sampling
            .into_iter()
            .step_by(step)
            .take(opts.sample_downloads)
        {
            disk.verify_download(&obj.remote, obj.bytes, &obj.sha256)?;
            sampled_downloads_verified += 1;
        }
    }

    preview_ineligible_media.sort();
    preview_ineligible_details.sort_by(|a, b| a.path.cmp(&b.path));
    let exact = !tree.root_missing
        && verified_files == objects.len()
        && missing_paths.is_empty()
        && extra_paths.is_empty()
        && extra_dirs == 0
        && missing_dirs == 0
        && wrong_type == 0
        && size_missing == 0
        && size_mismatch == 0
        && sha256_missing == 0
        && sha256_invalid == 0
        && sha256_mismatch == 0
        && tree.shared_paths.is_empty();

    let report = VerifyReport {
        exact,
        root_missing: tree.root_missing,
        api_account_matched: true,
        matched_login: disk.matched_login().to_owned(),
        root_sharing_metadata: if tree.root_missing {
            "root_missing"
        } else if tree.root_shared {
            "shared"
        } else {
            "none_observed"
        },
        expected_files: objects.len(),
        verified_files,
        remote_files: tree.files.len(),
        extra_files: extra_paths.len(),
        extra_dirs,
        missing_dirs,
        resources_with_sharing_metadata: tree.shared_paths.len(),
        missing_files: missing_paths.len(),
        wrong_type,
        size_missing,
        size_mismatch,
        sha256_missing,
        sha256_invalid,
        sha256_mismatch,
        sampled_downloads_verified,
        preview_ineligible_media_count: preview_ineligible_media.len(),
        preview_ineligible_media,
        preview_ineligible_details,
        missing_paths,
        extra_paths,
        mismatch_paths,
        shared_paths: tree.shared_paths,
    };

    if let Some(ref out_path) = opts.output {
        write_json_once(out_path, &report)?;
    }
    Ok(report)
}

pub fn run_reconcile(
    state_dir: &Path,
    logins: &[String],
    target_root: &str,
    release_stale: bool,
) -> Result<ReconcileReport> {
    let disk = Disk::connect_any(logins)?;
    run_reconcile_with_disk(&disk, state_dir, target_root, release_stale)
}

pub fn run_reconcile_with_disk(
    disk: &Disk,
    state_dir: &Path,
    target_root: &str,
    release_stale: bool,
) -> Result<ReconcileReport> {
    let state = private_dir(state_dir)?;
    let _lock = lock_dir(&state, release_stale)?;
    let root = remote_root(target_root)?;
    let now = now_unix_secs();

    let mut attempt_files = Vec::new();
    let mut verified_keys = BTreeSet::new();
    for entry in fs::read_dir(&state)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(prefix) = name.strip_suffix("-verified.json") {
            verified_keys.insert(prefix.to_owned());
        } else if name.ends_with(".json") && name.contains('-') {
            attempt_files.push((name, entry.path()));
        }
    }
    attempt_files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut entries = Vec::new();
    let mut inspected = 0usize;
    let mut held_count = 0usize;
    let mut stale_count = 0usize;
    let mut released_count = 0usize;
    let mut remote_verified_count = 0usize;

    for (name, path) in attempt_files {
        let Some((key_prefix, rest)) = name.rsplit_once('-') else {
            continue;
        };
        if verified_keys.contains(key_prefix) {
            continue;
        }
        let Ok(attempt_num) = rest.trim_end_matches(".json").parse::<u32>() else {
            continue;
        };
        let mut receipt: UploadReceipt = read_external_json(&path)?;
        if matches!(
            receipt.terminal_status.as_deref(),
            Some("failed" | "released_stale" | "verified")
        ) {
            continue;
        }
        inspected += 1;
        let remote = receipt
            .remote
            .clone()
            .or_else(|| receipt.path.as_ref().map(|p| format!("{root}/{p}")))
            .unwrap_or_default();
        let has_live_probe_inputs = receipt.bytes.is_some() && !remote.is_empty();
        let remote_exists = if let (Some(bytes), false) = (receipt.bytes, remote.is_empty()) {
            disk.check_object(&remote, bytes, &receipt.sha256)?
        } else {
            false
        };
        let op_status = match receipt.operation_id.as_deref() {
            Some(id) => disk.operation_status(id)?,
            None => OperationStatus::Unknown,
        };
        let age_secs = receipt
            .created_at_utc
            .as_deref()
            .and_then(parse_iso8601_utc)
            .or_else(|| {
                fs::metadata(&path)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
            })
            .map(|ts| now.saturating_sub(ts));
        let threshold = stale_threshold_seconds(receipt.bytes.unwrap_or(0));
        let stale = has_live_probe_inputs
            && !remote_exists
            && matches!(
                op_status,
                OperationStatus::Pending | OperationStatus::Unknown
            )
            && age_secs.is_some_and(|a| a >= threshold);

        let action = if remote_exists {
            remote_verified_count += 1;
            verified_keys.insert(key_prefix.to_owned());
            if release_stale {
                let verified_path = state.join(format!("{key_prefix}-verified.json"));
                if !verified_path.exists() {
                    let _ = write_json_once(
                        &verified_path,
                        &UploadReceipt {
                            operation_id: None,
                            terminal_status: Some("verified".to_owned()),
                            created_at_utc: Some(now_iso8601_utc()),
                            ..receipt.clone()
                        },
                    );
                }
            }
            "remote_verified".to_owned()
        } else if receipt.pre_connect_failure == Some(true) && has_live_probe_inputs {
            if release_stale {
                receipt.terminal_status = Some("failed".to_owned());
                write_json_atomic(&path, &receipt)?;
            }
            "pre_connect_retryable".to_owned()
        } else if op_status == OperationStatus::Failed {
            if release_stale {
                receipt.terminal_status = Some("failed".to_owned());
                write_json_atomic(&path, &receipt)?;
            }
            "confirmed_failed".to_owned()
        } else if !has_live_probe_inputs {
            held_count += 1;
            "incomplete_receipt_held".to_owned()
        } else if stale {
            stale_count += 1;
            if release_stale {
                receipt.terminal_status = Some("released_stale".to_owned());
                write_json_atomic(&path, &receipt)?;
                released_count += 1;
                "released_stale".to_owned()
            } else {
                held_count += 1;
                "stale_candidate".to_owned()
            }
        } else {
            held_count += 1;
            "held_active".to_owned()
        };

        entries.push(ReconcileEntry {
            receipt_file: name,
            remote,
            attempt: attempt_num,
            bytes: receipt.bytes,
            operation_id: receipt.operation_id,
            operation_status: format!("{op_status:?}"),
            remote_exists,
            age_seconds: age_secs,
            stale_threshold_seconds: threshold,
            stale,
            action,
        });
    }

    Ok(ReconcileReport {
        inspected_receipts: inspected,
        held_count,
        stale_count,
        released_count,
        remote_verified_count,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_threshold_scales_with_object_size() {
        // Tiny 771 B JSON => 15 min minimum
        assert_eq!(stale_threshold_seconds(771), 900);
        // 1.6 GiB video => ~14h safe allowance at 64 KiB/s * 2
        let video = stale_threshold_seconds(1_619_000_000);
        assert!(video > 4 * 3600);
    }

    #[test]
    fn dual_lane_scheduler_separates_large_videos_and_sorts_small_albums_first() {
        let mk = |idx: usize, rel: &str, bytes: u64| SyncObject {
            manifest_index: idx,
            local: None,
            rel_path: rel.to_owned(),
            remote: format!("disk:/Mirror/{rel}"),
            bytes,
            sha256: "a".repeat(64),
        };
        let ready = vec![
            mk(0, "metadata/raw/aa/1", 500),
            mk(1, "media/album/big/v1.mp4", 200 * 1024 * 1024),
            mk(2, "media/album/big/v2.mp4", 500 * 1024 * 1024),
            mk(3, "media/album/small/a.jpg", 1000),
            mk(4, "media/aa/lib.jpg", 2000),
        ];
        let (large, small) = schedule_ready_objects(&ready);
        assert_eq!(large.len(), 2);
        assert_eq!(large[0].manifest_index, 2); // largest video first
        assert_eq!(large[1].manifest_index, 1);
        assert_eq!(small.len(), 3);
        assert_eq!(small[0].manifest_index, 3); // album-first
        assert_eq!(small[1].manifest_index, 4); // other media
        assert_eq!(small[2].manifest_index, 0); // metadata last
    }

    #[test]
    fn mock_http_upload_dedup_verify_and_reconcile_end_to_end() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let tmp = tempfile::tempdir().unwrap();
        let state_dir = ensure_private_dir(&tmp.path().join("state")).unwrap();
        let file_a = tmp.path().join("a.jpg");
        let file_b = tmp.path().join("b.jpg");
        fs::write(&file_a, b"abc").unwrap();
        fs::write(&file_b, b"abc").unwrap();
        let sha = sha256_bytes(b"abc");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}/v1/disk");
        let upload_url = format!("http://{addr}/upload-target/a");

        let uploaded = Arc::new(AtomicUsize::new(0));
        let copied = Arc::new(AtomicUsize::new(0));
        let done = Arc::new(AtomicBool::new(false));
        let up_srv = Arc::clone(&uploaded);
        let cp_srv = Arc::clone(&copied);
        let done_srv = Arc::clone(&done);
        let sha_srv = sha.clone();

        let server = thread::spawn(move || {
            for stream in listener.incoming() {
                if done_srv.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = stream else { break };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut clen = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        clen = v.trim().parse().unwrap_or(0);
                    }
                }
                if clen > 0 {
                    let mut body = vec![0u8; clen];
                    let _ = reader.read_exact(&mut body);
                }
                let parts: Vec<&str> = req_line.split_whitespace().collect();
                let method = parts.first().copied().unwrap_or("");
                let target = parts.get(1).copied().unwrap_or("");

                let (status, body) = if method == "GET" && target.starts_with("/v1/disk?fields=") {
                    (
                        "200 OK",
                        r#"{"user":{"login":"tester"},"total_space":100000,"used_space":0,"max_file_size":50000}"#.to_owned(),
                    )
                } else if method == "GET"
                    && target.contains("limit=200")
                    && target.contains("Mirror%2Fmedia")
                {
                    let mut items = Vec::new();
                    if up_srv.load(Ordering::SeqCst) > 0 {
                        items.push(format!(
                            r#"{{"path":"disk:/Mirror/media/a.jpg","type":"file","size":3,"sha256":"{sha_srv}","preview":"https://p","media_type":"image","mime_type":"image/jpeg"}}"#
                        ));
                    }
                    if cp_srv.load(Ordering::SeqCst) > 0 {
                        items.push(format!(
                            r#"{{"path":"disk:/Mirror/media/b.mp4","type":"file","size":3,"sha256":"{sha_srv}","media_type":"video","mime_type":"video/mp4"}}"#
                        ));
                    }
                    (
                        "200 OK",
                        format!(
                            r#"{{"path":"disk:/Mirror/media","type":"dir","_embedded":{{"path":"disk:/Mirror/media","offset":0,"limit":200,"total":{},"items":[{}]}}}}"#,
                            items.len(),
                            items.join(",")
                        ),
                    )
                } else if method == "GET" && target.contains("limit=200") {
                    (
                        "200 OK",
                        r#"{"path":"disk:/Mirror","type":"dir","_embedded":{"path":"disk:/Mirror","offset":0,"limit":200,"total":1,"items":[{"path":"disk:/Mirror/media","type":"dir"}]}}"#.to_owned(),
                    )
                } else if method == "GET" && target.contains("/v1/disk/resources/upload") {
                    (
                        "200 OK",
                        format!(
                            r#"{{"method":"PUT","href":"{upload_url}","templated":false,"operation_id":"op-a"}}"#
                        ),
                    )
                } else if method == "PUT" && target == "/upload-target/a" {
                    up_srv.fetch_add(1, Ordering::SeqCst);
                    ("201 Created", "{}".to_owned())
                } else if method == "POST" && target.contains("/v1/disk/resources/copy") {
                    cp_srv.fetch_add(1, Ordering::SeqCst);
                    ("201 Created", "{}".to_owned())
                } else if method == "GET" && target.contains("a.jpg") {
                    if up_srv.load(Ordering::SeqCst) > 0 {
                        (
                            "200 OK",
                            format!(
                                r#"{{"path":"disk:/Mirror/media/a.jpg","type":"file","size":3,"sha256":"{sha_srv}"}}"#
                            ),
                        )
                    } else {
                        ("404 Not Found", "{}".to_owned())
                    }
                } else if method == "GET" && target.contains("b.mp4") {
                    if cp_srv.load(Ordering::SeqCst) > 0 {
                        (
                            "200 OK",
                            format!(
                                r#"{{"path":"disk:/Mirror/media/b.mp4","type":"file","size":3,"sha256":"{sha_srv}"}}"#
                            ),
                        )
                    } else {
                        ("404 Not Found", "{}".to_owned())
                    }
                } else if method == "GET" && target.contains("stale.json") {
                    ("404 Not Found", "{}".to_owned())
                } else if method == "GET" && target.contains("/v1/disk/operations/") {
                    ("200 OK", r#"{"status":"in-progress"}"#.to_owned())
                } else if method == "GET" && target.contains("Mirror") {
                    (
                        "200 OK",
                        r#"{"path":"disk:/Mirror","type":"dir"}"#.to_owned(),
                    )
                } else {
                    ("404 Not Found", "{}".to_owned())
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let disk = Disk::connect_for_test(&base, &["tester".to_owned()], "tok").unwrap();
        let objs = vec![
            SyncObject {
                manifest_index: 0,
                local: Some(file_a),
                rel_path: "media/a.jpg".into(),
                remote: "disk:/Mirror/media/a.jpg".into(),
                bytes: 3,
                sha256: sha.clone(),
            },
            SyncObject {
                manifest_index: 1,
                local: Some(file_b),
                rel_path: "media/b.mp4".into(),
                remote: "disk:/Mirror/media/b.mp4".into(),
                bytes: 3,
                sha256: sha.clone(),
            },
        ];

        // Upload with --workers 1: first file PUTs, second identical-SHA file server-side copies!
        run_upload_objects_with_disk(
            &disk,
            &objs,
            &UploadOptions {
                logins: vec!["tester".into()],
                receipt_login: "tester".into(),
                target_root: "Mirror".into(),
                state_dir: Some(state_dir.clone()),
                root_receipt: None,
                expect_snapshot: None,
                expect_previous_manifest_sha256: None,
                lineage_baseline: None,
                snapshot_dir: None,
                manifest_sha256: None,
                workers: 1,
                server_side_copy: true,
                apply: true,
            },
        )
        .unwrap();
        assert_eq!(uploaded.load(Ordering::SeqCst), 1);
        assert_eq!(copied.load(Ordering::SeqCst), 1);

        // Verify reports exact=true and proactively flags b.mp4 as preview-ineligible with mime_type
        let vrep = run_verify_objects_with_disk(
            &disk,
            &objs,
            &VerifyOptions {
                logins: vec!["tester".into()],
                target_root: "Mirror".into(),
                workers: 2,
                sample_downloads: 0,
                output: None,
            },
        )
        .unwrap();
        assert!(vrep.exact);
        assert_eq!(vrep.verified_files, 2);
        assert_eq!(
            vrep.preview_ineligible_media,
            vec!["disk:/Mirror/media/b.mp4"]
        );
        assert_eq!(
            vrep.preview_ineligible_details[0].mime_type.as_deref(),
            Some("video/mp4")
        );

        // Reconcile: stale live-404 receipt gets released, while incomplete receipt without bytes stays held!
        let stale_rec = state_dir.join("1111-0.json");
        write_json_once(
            &stale_rec,
            &UploadReceipt {
                root_id: None,
                path: Some("metadata/stale.json".into()),
                remote: Some("disk:/Mirror/metadata/stale.json".into()),
                bytes: Some(100),
                sha256: sha.clone(),
                attempt: Some(0),
                operation_id: Some("op-stale".into()),
                created_at_utc: Some("2020-01-01T00:00:00Z".into()),
                terminal_status: None,
                pre_connect_failure: None,
            },
        )
        .unwrap();
        let incomplete_rec = state_dir.join("2222-0.json");
        write_json_once(
            &incomplete_rec,
            &UploadReceipt {
                root_id: None,
                path: None,
                remote: None,
                bytes: None,
                sha256: sha,
                attempt: Some(0),
                operation_id: Some("op-old".into()),
                created_at_utc: Some("2020-01-01T00:00:00Z".into()),
                terminal_status: None,
                pre_connect_failure: None,
            },
        )
        .unwrap();
        let rrep = run_reconcile_with_disk(&disk, &state_dir, "Mirror", true).unwrap();
        assert_eq!(rrep.released_count, 1);
        assert_eq!(rrep.held_count, 1);
        assert!(
            rrep.entries
                .iter()
                .any(|e| e.action == "incomplete_receipt_held")
        );

        // Partial lineage flags must be rejected
        assert!(
            run_upload_objects_with_disk(
                &disk,
                &objs,
                &UploadOptions {
                    logins: vec!["tester".into()],
                    receipt_login: "tester".into(),
                    target_root: "Mirror".into(),
                    state_dir: Some(state_dir),
                    root_receipt: None,
                    expect_snapshot: Some("a".repeat(64)),
                    expect_previous_manifest_sha256: None,
                    lineage_baseline: None,
                    snapshot_dir: None,
                    manifest_sha256: None,
                    workers: 1,
                    server_side_copy: true,
                    apply: false,
                },
            )
            .is_err()
        );

        done.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(addr);
        let _ = server.join();
    }
}
