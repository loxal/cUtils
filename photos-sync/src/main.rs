// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

mod albums;
mod cross_sync;
mod fs_util;
mod intake;
mod inventory;
mod snapshot;
mod sync_engine;
mod time_util;
mod yandex;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Result, bail, ensure};
use clap::{Parser, Subcommand};

use albums::{
    AlbumMappingFile, AlbumRegistry, AlbumStatus, Observation, album_report_from_inventory,
    album_report_from_manifest, compute_manifest_delta, load_preview_ineligible_paths,
};
use cross_sync::{
    CrossPlanOptions, DEFAULT_MAX_UPLOAD_BATCH_BYTES, DEFAULT_MAX_UPLOAD_BATCH_FILES,
    DEFAULT_TIMESTAMP_TOLERANCE_SECS, compute_cross_plan, load_media_list,
};
use fs_util::{check_output, external_path, read_external_json, valid_digest, write_json_once};
use intake::{DEFAULT_MAX_BYTES, DEFAULT_RESERVE_BYTES, IntakeOptions, run_intake};
use inventory::Inventory;
use snapshot::{SnapshotOptions, TransferManifest, run_snapshot, run_union};
use sync_engine::{
    UploadOptions, VerifyOptions, build_objects_from_inventory, build_objects_from_manifest,
    run_reconcile, run_upload_objects, run_verify_objects,
};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Preflight or safely extract Google Takeout ZIP archives and optionally write an intake ledger.
    Intake {
        /// Private destination directory for extracted archive parts.
        #[arg(long)]
        dest: PathBuf,
        /// Extract pending archive parts (omit for read-only preflight).
        #[arg(long)]
        extract: bool,
        /// Maximum cumulative selected payload bytes allowed.
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)]
        max_bytes: u64,
        /// Minimum free disk bytes to keep in reserve after extraction.
        #[arg(long, default_value_t = DEFAULT_RESERVE_BYTES)]
        reserve_bytes: u64,
        /// Optional output path for the verified intake-ledger.jsonl.
        #[arg(long)]
        ledger: Option<PathBuf>,
        /// Mark the intake ledger as a full library export.
        #[arg(long)]
        full_library: bool,
        /// One or more Takeout .zip archive paths.
        #[arg(required = true)]
        archives: Vec<PathBuf>,
    },
    /// Index extracted Google Photos directories from every part of an export.
    Inventory {
        #[arg(long = "takeout", required = true)]
        roots: Vec<PathBuf>,
        /// Mark the export as full after verifying its scope and all parts.
        #[arg(long)]
        full_snapshot: bool,
        #[arg(long)]
        output: PathBuf,
    },
    /// Prepare a full-library snapshot workspace (inventory, staging, identity projection, album relayout, provenance).
    Snapshot {
        /// Private workspace directory where <intake_ledger_sha256>/ will be created.
        #[arg(long)]
        workspace: PathBuf,
        /// Completed intake-ledger.jsonl from `photos-sync intake`.
        #[arg(long)]
        ledger: PathBuf,
        /// Extracted parts directory containing <part_stem>/Takeout/Google Photos.
        #[arg(long, conflicts_with = "takeout_roots")]
        parts_dir: Option<PathBuf>,
        /// Explicit extracted Google Photos directories.
        #[arg(long = "takeout")]
        takeout_roots: Vec<PathBuf>,
        /// Required confirmation that this delivery is a complete library export.
        #[arg(long)]
        full_library: bool,
        /// Prior verified full manifest to preserve existing remote media paths.
        #[arg(long)]
        previous: Option<PathBuf>,
        /// Optional directory of retained .zip archives for byte-for-byte member readback verification.
        #[arg(long)]
        archives_dir: Option<PathBuf>,
    },
    /// Build a conflict-checked cumulative transfer manifest union for remote verification.
    Union {
        #[arg(long)]
        output: PathBuf,
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
    },
    /// Preflight or apply a parallel, resumable, verified upload to Yandex Disk.
    Upload {
        /// Inventory v1 JSON (`photos-sync inventory`).
        #[arg(long, conflicts_with = "manifest")]
        source: Option<PathBuf>,
        /// Transfer manifest v1 JSON (`photos-sync snapshot`).
        #[arg(long, conflicts_with = "source")]
        manifest: Option<PathBuf>,
        /// Expected Yandex Disk login (repeatable to allow login + email aliases).
        #[arg(long = "login", required = true)]
        logins: Vec<String>,
        /// Canonical login key used for durable receipt filenames (defaults to first --login).
        #[arg(long)]
        receipt_login: Option<String>,
        #[arg(long, default_value = "Google Photos Mirror")]
        target_root: String,
        /// Local private directory for durable transfer receipts and locking.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Optional private root resource_id receipt (`yandex-mirror-root.json`).
        #[arg(long)]
        root_receipt: Option<PathBuf>,
        /// Expected snapshot SHA-256 (intake-ledger.jsonl digest) for lineage enforcement.
        #[arg(long)]
        expect_snapshot: Option<String>,
        /// Expected predecessor manifest SHA-256 for lineage enforcement.
        #[arg(long)]
        expect_previous_manifest_sha256: Option<String>,
        /// Baseline manifest path anchoring `future-lineage-v1/` (required with lineage flags).
        #[arg(long)]
        lineage_baseline: Option<PathBuf>,
        /// Concurrent transfer workers (1..=12).
        #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u8).range(1..=12))]
        workers: u8,
        /// Disable server-side copy deduplication for identical SHA-256 objects.
        #[arg(long)]
        no_server_side_copy: bool,
        /// Confirm that the destination root was checked for privacy.
        #[arg(long)]
        private_root_verified: bool,
        /// Write missing objects after account, quota, and root checks.
        #[arg(long, requires_all = ["state_dir", "private_root_verified"])]
        apply: bool,
    },
    /// Read-only remote checksum, privacy, and preview-eligibility verification against a manifest or inventory.
    Verify {
        #[arg(long, conflicts_with = "manifest")]
        source: Option<PathBuf>,
        #[arg(long, conflicts_with = "source")]
        manifest: Option<PathBuf>,
        /// Expected Yandex Disk login (repeatable for login + email aliases).
        #[arg(long = "login", required = true)]
        logins: Vec<String>,
        #[arg(long, default_value = "Google Photos Mirror")]
        target_root: String,
        /// Concurrent folder scan workers (1..=8).
        #[arg(long, default_value_t = 6, value_parser = clap::value_parser!(u8).range(1..=8))]
        workers: u8,
        /// Optionally download and SHA-256-verify N evenly sampled remote objects.
        #[arg(long, default_value_t = 0)]
        sample_downloads: usize,
        /// Optional JSON file path for the full verification report.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Inspect held upload receipts and optionally release confirmed-stale 404 operations.
    Reconcile {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long = "login", required = true)]
        logins: Vec<String>,
        #[arg(long, default_value = "Google Photos Mirror")]
        target_root: String,
        /// Mark confirmed-failed, remote-verified, or size-scaled stale (live 404) receipts as resolved.
        #[arg(long)]
        release_stale: bool,
        /// Optional JSON output path for the reconciliation report.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Compare source or snapshot albums against a signed-in Yandex album observation and persistent registry.
    Albums {
        #[arg(long, conflicts_with = "manifest")]
        source: Option<PathBuf>,
        #[arg(long, conflicts_with = "source")]
        manifest: Option<PathBuf>,
        #[arg(long, requires = "login")]
        observed: Option<PathBuf>,
        #[arg(long)]
        login: Option<String>,
        #[arg(long, default_value = "Google Photos Mirror")]
        target_root: String,
        /// Optional persistent album registry (ID-first + untitled /direct/ thread + alias matching).
        #[arg(long)]
        registry: Option<PathBuf>,
        /// Optional prior album mapping / plan file (`directory => album_id`).
        #[arg(long)]
        mapping: Option<PathBuf>,
        /// Optional `photos-sync verify` report JSON to exclude preview-ineligible Motion Photos from UI batches.
        #[arg(long)]
        verify_report: Option<PathBuf>,
        /// Compare an explicitly full source with a complete target observation.
        #[arg(long, requires = "observed")]
        complete: bool,
        #[arg(long)]
        output: PathBuf,
    },
    /// Offline diff between previous and current snapshot manifests (net upload bytes, dedup savings, and actionable album changes).
    Delta {
        /// Previous verified full snapshot manifest (`yandex-upload-final.json`).
        #[arg(long)]
        previous: PathBuf,
        /// Current prepared full snapshot manifest (`yandex-upload-final.json`).
        #[arg(long)]
        current: PathBuf,
        #[arg(long, default_value = "Google Photos Mirror")]
        target_root: String,
        /// Optional persistent album registry for stable Yandex album IDs & semantic titles.
        #[arg(long)]
        registry: Option<PathBuf>,
        /// Optional `photos-sync verify` report JSON to filter preview-ineligible Motion Photos from UI batches.
        #[arg(long)]
        verify_report: Option<PathBuf>,
        /// Expected upload worker count used for transfer-time estimation (1..=12).
        #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u8).range(1..=12))]
        workers: u8,
        /// Optional JSON output path for the delta report.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Plan a zero-deletion, zero-duplicate cross-provider album sync (dedup source, reuse existing library items, batch missing uploads).
    CrossPlan {
        /// Reference source album media list JSON (`cross-media-list-v1` or `photos-sync inventory` v1).
        #[arg(long)]
        source: PathBuf,
        /// Current target album media list JSON (`cross-media-list-v1`).
        #[arg(long)]
        target_album: PathBuf,
        /// One or more target library indexes (`photos-sync inventory` v1 or `cross-media-list-v1`) to reuse existing media without re-uploading.
        #[arg(long = "target-library")]
        target_libraries: Vec<PathBuf>,
        /// Optional target trash/bin index (`cross-media-list-v1`) so recoverable full-res originals can be restored instead of re-uploaded.
        #[arg(long = "target-trash")]
        target_trash: Vec<PathBuf>,
        /// Maximum capture-timestamp difference in seconds for matching transcodes (0..=60).
        #[arg(long, default_value_t = DEFAULT_TIMESTAMP_TOLERANCE_SECS)]
        timestamp_tolerance: i64,
        /// Maximum files packed into each generated upload batch.
        #[arg(long, default_value_t = DEFAULT_MAX_UPLOAD_BATCH_FILES)]
        max_upload_batch_files: usize,
        /// Maximum cumulative bytes packed into each generated upload batch.
        #[arg(long, default_value_t = DEFAULT_MAX_UPLOAD_BATCH_BYTES)]
        max_upload_batch_bytes: u64,
        /// Explicitly promote a reviewed source ID from `needs_review` into `upload_missing` (repeatable).
        #[arg(long = "include-reviewed-id")]
        include_reviewed_ids: Vec<String>,
        /// Explicitly skip a reviewed source ID to prevent uploading a near-duplicate (repeatable).
        #[arg(long = "skip-reviewed-id")]
        skip_reviewed_ids: Vec<String>,
        /// Optional JSON output path for the generated sync plan.
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

fn read_inventory(path: &Path) -> Result<Inventory> {
    let src: Inventory = read_external_json(path)?;
    ensure!(src.version == 1, "unsupported source inventory version");
    let mut ids = BTreeSet::new();
    for item in &src.items {
        ensure!(
            !item.id.is_empty() && ids.insert(&item.id),
            "missing or repeated source identity"
        );
        ensure!(valid_digest(&item.sha256), "invalid source SHA-256");
    }
    let mut titles = BTreeSet::new();
    for album in &src.albums {
        ensure!(
            !album.title.is_empty() && titles.insert(&album.title),
            "missing or repeated album title"
        );
        let mut members = BTreeSet::new();
        for member in &album.members {
            ensure!(
                ids.contains(member) && members.insert(member),
                "unknown or repeated album member"
            );
        }
    }
    Ok(src)
}

fn run() -> Result<ExitCode> {
    match Cli::parse().command {
        Command::Intake {
            dest,
            extract,
            max_bytes,
            reserve_bytes,
            ledger,
            full_library,
            archives,
        } => {
            let (report, ok) = run_intake(&IntakeOptions {
                dest,
                extract,
                max_bytes,
                reserve_bytes,
                ledger,
                full_library,
                archives,
            })?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            return Ok(if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            });
        }
        Command::Inventory {
            roots,
            full_snapshot,
            output,
        } => {
            check_output(&output)?;
            let roots = roots
                .iter()
                .map(|root| external_path(root))
                .collect::<Result<Vec<_>>>()?;
            let mut src = inventory::inventory(&roots)?;
            src.full_snapshot = full_snapshot;
            write_json_once(&output, &src)?;
            println!(
                "{} media items, {} albums, {} issues",
                src.items.len(),
                src.albums.len(),
                src.issues.len()
            );
        }
        Command::Snapshot {
            workspace,
            ledger,
            parts_dir,
            takeout_roots,
            full_library,
            previous,
            archives_dir,
        } => {
            let summary = run_snapshot(&SnapshotOptions {
                workspace,
                ledger,
                parts_dir,
                takeout_roots,
                full_library,
                previous,
                archives_dir,
            })?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Command::Union { output, inputs } => {
            let summary = run_union(&output, &inputs)?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Command::Upload {
            source,
            manifest,
            logins,
            receipt_login,
            target_root,
            state_dir,
            root_receipt,
            expect_snapshot,
            expect_previous_manifest_sha256,
            lineage_baseline,
            workers,
            no_server_side_copy,
            private_root_verified: _,
            apply,
        } => {
            let root = fs_util::remote_root(&target_root)?;
            let (objects, snapshot_dir, manifest_sha256) = match (source, manifest) {
                (Some(src_path), None) => {
                    let src = read_inventory(&src_path)?;
                    ensure!(
                        src.issues.is_empty(),
                        "resolve the source inventory issues before upload (or use `photos-sync snapshot` for full-tree staging)"
                    );
                    (build_objects_from_inventory(&src, &root, true)?, None, None)
                }
                (None, Some(man_path)) => {
                    let canonical_man = external_path(&man_path)?;
                    let man_bytes = std::fs::read(&canonical_man)?;
                    let man_sha = fs_util::sha256_bytes(&man_bytes);
                    let man: TransferManifest = serde_json::from_slice(&man_bytes)?;
                    let sdir = canonical_man.parent().map(Path::to_path_buf);
                    (
                        build_objects_from_manifest(&man, &root, true)?,
                        sdir,
                        Some(man_sha),
                    )
                }
                _ => bail!("supply either --source or --manifest"),
            };
            let receipt_login = receipt_login.unwrap_or_else(|| logins[0].clone());
            run_upload_objects(
                &objects,
                &UploadOptions {
                    logins,
                    receipt_login,
                    target_root,
                    state_dir,
                    root_receipt,
                    expect_snapshot,
                    expect_previous_manifest_sha256,
                    lineage_baseline,
                    snapshot_dir,
                    manifest_sha256,
                    workers,
                    server_side_copy: !no_server_side_copy,
                    apply,
                },
            )?;
        }
        Command::Verify {
            source,
            manifest,
            logins,
            target_root,
            workers,
            sample_downloads,
            output,
        } => {
            if let Some(ref out_path) = output {
                check_output(out_path)?;
            }
            let root = fs_util::remote_root(&target_root)?;
            let objects = match (source, manifest) {
                (Some(src_path), None) => {
                    let src = read_inventory(&src_path)?;
                    build_objects_from_inventory(&src, &root, false)?
                }
                (None, Some(man_path)) => {
                    let man: TransferManifest = read_external_json(&man_path)?;
                    build_objects_from_manifest(&man, &root, false)?
                }
                _ => bail!("supply either --source or --manifest"),
            };
            let report = run_verify_objects(
                &objects,
                &VerifyOptions {
                    logins,
                    target_root,
                    workers,
                    sample_downloads,
                    output,
                },
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            return Ok(if report.exact {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            });
        }
        Command::Reconcile {
            state_dir,
            logins,
            target_root,
            release_stale,
            output,
        } => {
            if let Some(ref out) = output {
                check_output(out)?;
            }
            let report = run_reconcile(&state_dir, &logins, &target_root, release_stale)?;
            if let Some(ref out) = output {
                write_json_once(out, &report)?;
            }
            println!("{}", serde_json::to_string_pretty(&report)?);
            return Ok(if report.held_count == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            });
        }
        Command::Albums {
            source,
            manifest,
            observed,
            login,
            target_root,
            registry,
            mapping,
            verify_report,
            complete,
            output,
        } => {
            check_output(&output)?;
            let observed: Option<Observation> =
                observed.as_deref().map(read_external_json).transpose()?;
            let norm_req_root = fs_util::remote_root(&target_root)?;
            if let Some(observation) = &observed {
                let norm_obs_root = fs_util::remote_root(&observation.target_root)?;
                ensure!(
                    observation.signed_in != Some(false),
                    "Yandex observation explicitly reports signed_in=false"
                );
                ensure!(
                    login
                        .as_deref()
                        .is_some_and(|l| observation.login.eq_ignore_ascii_case(l))
                        && norm_obs_root == norm_req_root,
                    "Yandex observation does not match the requested account and mirror root"
                );
            }
            let registry: Option<AlbumRegistry> =
                registry.as_deref().map(read_external_json).transpose()?;
            if let Some(reg) = &registry {
                ensure!(reg.version == 1, "unsupported album registry version");
            }
            let mapping: Option<AlbumMappingFile> =
                mapping.as_deref().map(read_external_json).transpose()?;
            if let Some(map) = &mapping {
                let norm_map_root = fs_util::remote_root(&map.target_root)?;
                ensure!(
                    login
                        .as_deref()
                        .is_none_or(|l| map.login.eq_ignore_ascii_case(l))
                        && norm_map_root == norm_req_root,
                    "album mapping file does not match the requested account and mirror root"
                );
            }
            let preview_ineligible = match verify_report.as_deref() {
                Some(p) => load_preview_ineligible_paths(p)?,
                None => BTreeSet::new(),
            };
            let report = match (source, manifest) {
                (Some(src_path), None) => {
                    let src = read_inventory(&src_path)?;
                    album_report_from_inventory(
                        &src,
                        observed.as_ref(),
                        registry.as_ref(),
                        &preview_ineligible,
                        &target_root,
                        complete,
                    )?
                }
                (None, Some(man_path)) => {
                    let man: TransferManifest = read_external_json(&man_path)?;
                    album_report_from_manifest(
                        &man,
                        observed.as_ref(),
                        registry.as_ref(),
                        mapping.as_ref(),
                        &preview_ineligible,
                        &target_root,
                        complete,
                    )?
                }
                _ => bail!("supply either --source or --manifest"),
            };
            write_json_once(&output, &report)?;
            let exact = report
                .albums
                .iter()
                .filter(|album| album.status == AlbumStatus::Exact)
                .count();
            let preview_blocked = report
                .albums
                .iter()
                .filter(|album| album.status == AlbumStatus::PartialPreviewBlocked)
                .count();
            println!(
                "{exact} exact, {preview_blocked} partial_preview_blocked, out of {} albums",
                report.albums.len()
            );
        }
        Command::Delta {
            previous,
            current,
            target_root,
            registry,
            verify_report,
            workers,
            output,
        } => {
            if let Some(ref out_path) = output {
                check_output(out_path)?;
            }
            let prev: TransferManifest = read_external_json(&previous)?;
            let curr: TransferManifest = read_external_json(&current)?;
            let registry: Option<AlbumRegistry> =
                registry.as_deref().map(read_external_json).transpose()?;
            let preview_ineligible = match verify_report.as_deref() {
                Some(p) => load_preview_ineligible_paths(p)?,
                None => BTreeSet::new(),
            };
            let report = compute_manifest_delta(
                &prev,
                &curr,
                registry.as_ref(),
                &preview_ineligible,
                &target_root,
                workers,
            )?;
            if let Some(ref out_path) = output {
                write_json_once(out_path, &report)?;
            }
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::CrossPlan {
            source,
            target_album,
            target_libraries,
            target_trash,
            timestamp_tolerance,
            max_upload_batch_files,
            max_upload_batch_bytes,
            include_reviewed_ids,
            skip_reviewed_ids,
            output,
        } => {
            if let Some(ref out_path) = output {
                check_output(out_path)?;
            }
            let src_list = load_media_list(&source)?;
            let alb_list = load_media_list(&target_album)?;
            let lib_lists = target_libraries
                .iter()
                .map(|p| load_media_list(p))
                .collect::<Result<Vec<_>>>()?;
            let trash_lists = target_trash
                .iter()
                .map(|p| load_media_list(p))
                .collect::<Result<Vec<_>>>()?;
            let report = compute_cross_plan(
                &src_list,
                &alb_list,
                &lib_lists,
                &trash_lists,
                &CrossPlanOptions {
                    timestamp_tolerance_secs: timestamp_tolerance,
                    max_upload_batch_files,
                    max_upload_batch_bytes,
                    include_reviewed_ids: include_reviewed_ids.into_iter().collect(),
                    skip_reviewed_ids: skip_reviewed_ids.into_iter().collect(),
                },
            )?;
            if let Some(ref out_path) = output {
                write_json_once(out_path, &report)?;
            }
            println!("{}", serde_json::to_string_pretty(&report.summary)?);
            return Ok(if report.summary.needs_review == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            });
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_util::read_external_json;

    #[test]
    fn reports_stay_outside_worktrees_and_do_not_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("repo");
        std::fs::create_dir(&nested).unwrap();
        std::fs::create_dir(nested.join(".git")).unwrap();
        assert!(write_json_once(&nested.join("private.json"), &false).is_err());
        let report = dir.path().join("private.json");
        write_json_once(&report, &true).unwrap();
        assert!(write_json_once(&report, &false).is_err());
        assert!(read_external_json::<bool>(&report).unwrap());
    }
}
