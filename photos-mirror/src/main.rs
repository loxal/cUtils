// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

mod inventory;
mod yandex;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufReader, BufWriter, Write, copy};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use inventory::Inventory;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use yandex::{Disk, ListedFile, OperationStatus};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Index the extracted Google Photos directories from every part of an export.
    Inventory {
        #[arg(long = "takeout", required = true)]
        roots: Vec<PathBuf>,
        /// Mark the export as full after verifying its scope and all parts.
        #[arg(long)]
        full_snapshot: bool,
        #[arg(long)]
        output: PathBuf,
    },
    /// Compare the source with a signed-in inventory of Yandex album membership.
    Albums {
        #[arg(long)]
        source: PathBuf,
        #[arg(long, requires = "login")]
        observed: Option<PathBuf>,
        #[arg(long)]
        login: Option<String>,
        #[arg(long, default_value = "Google Photos Mirror")]
        target_root: String,
        /// Compare an explicitly full source with a complete target observation.
        #[arg(long, requires = "observed")]
        complete: bool,
        #[arg(long)]
        output: PathBuf,
    },
    /// Verify and optionally upload media and sidecars to the expected Yandex account.
    Upload {
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        login: String,
        #[arg(long, default_value = "Google Photos Mirror")]
        target_root: String,
        /// A local private directory for durable transfer receipts.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Confirm that the destination root was checked for privacy.
        #[arg(long)]
        private_root_verified: bool,
        /// Write the missing objects after account, inventory, and quota checks.
        #[arg(long, requires_all = ["state_dir", "private_root_verified"])]
        apply: bool,
    },
}

#[derive(Deserialize)]
struct Observation {
    login: String,
    target_root: String,
    complete: bool,
    albums: Vec<ObservedAlbum>,
}

#[derive(Clone, Deserialize, Serialize)]
struct ObservedAlbum {
    title: String,
    id: String,
    private: bool,
    #[serde(default)]
    managed: bool,
    members: Vec<String>,
}

#[derive(Serialize)]
struct AlbumReport {
    version: u32,
    complete: bool,
    source_issues: Vec<String>,
    albums: Vec<AlbumDelta>,
    target_only: Vec<ObservedAlbum>,
}

#[derive(Serialize)]
struct AlbumDelta {
    title: String,
    id: Option<String>,
    status: AlbumStatus,
    desired: Vec<String>,
    add: Vec<String>,
    remove: Vec<String>,
}

#[derive(Serialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
enum AlbumStatus {
    Unobserved,
    Missing,
    Exact,
    Drift,
    Shared,
    Unmanaged,
    Ambiguous,
    AdditionOnly,
    SourceIssues,
}

#[derive(PartialEq, Eq)]
struct Object {
    local: PathBuf,
    remote: String,
    bytes: u64,
    sha256: String,
}

fn main() -> Result<()> {
    match Cli::parse().command {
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
            write_json(&output, &src)?;
            println!(
                "{} media items, {} albums, {} issues",
                src.items.len(),
                src.albums.len(),
                src.issues.len()
            );
        }
        Command::Albums {
            source,
            observed,
            login,
            target_root,
            complete,
            output,
        } => {
            check_output(&output)?;
            let src = read_inventory(&source)?;
            let observed: Option<Observation> =
                observed.as_deref().map(read_external_json).transpose()?;
            if let Some(observation) = &observed {
                ensure!(
                    login
                        .as_deref()
                        .is_some_and(|login| observation.login.eq_ignore_ascii_case(login))
                        && observation.target_root == target_root,
                    "Yandex observation does not match the requested account and mirror root"
                );
            }
            let report = album_report(&src, observed.as_ref(), &target_root, complete)?;
            write_json(&output, &report)?;
            let exact = report
                .albums
                .iter()
                .filter(|album| album.status == AlbumStatus::Exact)
                .count();
            println!(
                "{exact} of {} albums exact in the supplied observation",
                report.albums.len()
            );
        }
        Command::Upload {
            source,
            login,
            target_root,
            state_dir,
            private_root_verified: _,
            apply,
        } => {
            let src = read_inventory(&source)?;
            ensure!(
                src.issues.is_empty(),
                "resolve the source inventory issues before upload"
            );
            let state = if apply {
                Some(private_state(
                    state_dir
                        .as_deref()
                        .context("state directory required to upload")?,
                )?)
            } else {
                None
            };
            run_upload(&src, &login, &target_root, state.as_deref())?;
        }
    }
    Ok(())
}

fn external_path(path: &Path) -> Result<PathBuf> {
    let path = path
        .canonicalize()
        .with_context(|| format!("resolve {}", path.display()))?;
    ensure!(
        !path
            .ancestors()
            .any(|ancestor| ancestor.join(".git").exists()),
        "keep exports and reports outside Git working trees"
    );
    Ok(path)
}

fn check_output(path: &Path) -> Result<()> {
    let name = path.file_name().context("output needs a file name")?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let destination = external_path(parent)?.join(name);
    ensure!(!destination.exists(), "choose a new output file");
    Ok(())
}

fn read_external_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let path = external_path(path)?;
    serde_json::from_reader(BufReader::new(File::open(&path)?))
        .with_context(|| format!("read {}", path.display()))
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    check_output(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let destination =
        external_path(parent)?.join(path.file_name().context("output needs a file name")?);
    let directory = destination
        .parent()
        .context("output needs a parent folder")?;
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    {
        let mut file = BufWriter::new(temporary.as_file_mut());
        serde_json::to_writer_pretty(&mut file, value)?;
        writeln!(file)?;
        file.flush()?;
    }
    temporary.as_file().sync_all()?;
    temporary
        .persist_noclobber(destination)
        .map_err(|error| error.error)?;
    Ok(())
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

fn valid_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn safe_component(text: &str) -> bool {
    !matches!(text, "" | "." | "..")
        && text.len() <= 240
        && !text.contains(['/', '\\'])
        && !text.chars().any(char::is_control)
}

fn remote_root(name: &str) -> Result<String> {
    ensure!(
        safe_component(name),
        "target root must be one Disk folder name"
    );
    Ok(format!("disk:/{name}"))
}

fn media_paths(src: &Inventory, root: &str) -> BTreeMap<String, String> {
    src.items
        .iter()
        .map(|item| {
            let key = format!("{:x}", Sha256::digest(item.id.as_bytes()));
            let extension = Path::new(&item.filename)
                .extension()
                .and_then(|ext| ext.to_str())
                .map(str::to_ascii_lowercase)
                .filter(|ext| {
                    ext.len() <= 12 && ext.bytes().all(|byte| byte.is_ascii_alphanumeric())
                });
            let suffix = match extension.as_deref() {
                Some("jpeg" | "jpe" | "jfif") => ".jpg".into(),
                Some("tiff") => ".tif".into(),
                Some("mpe" | "mpg") => ".mpeg".into(),
                Some(ext) => format!(".{ext}"),
                None => String::new(),
            };
            (
                item.id.clone(),
                format!("{root}/media/{}/{key}{suffix}", &key[..2]),
            )
        })
        .collect()
}

fn album_report(
    src: &Inventory,
    observed: Option<&Observation>,
    target_root: &str,
    complete: bool,
) -> Result<AlbumReport> {
    if complete {
        ensure!(
            src.full_snapshot && observed.is_some_and(|observation| observation.complete),
            "exact membership requires a full source and a complete target observation"
        );
    }
    let root = remote_root(target_root)?;
    let managed_prefix = format!("{root}/media/");
    let paths = media_paths(src, &root);
    let mut albums = Vec::new();
    let source_titles = src
        .albums
        .iter()
        .map(|album| &album.title)
        .collect::<BTreeSet<_>>();
    let mut target_only = Vec::new();
    if let Some(observation) = observed {
        let mut ids = BTreeSet::new();
        for album in &observation.albums {
            ensure!(
                album.members.iter().all(|member| member
                    .strip_prefix("disk:/")
                    .is_some_and(|path| path.split('/').all(safe_component))),
                "an observed member is not an absolute Yandex Disk file path"
            );
            ensure!(
                !album.id.is_empty() && ids.insert(&album.id),
                "missing or repeated observed album ID"
            );
            if complete && !source_titles.contains(&album.title) {
                target_only.push(album.clone());
            }
        }
        target_only.sort_by(|a, b| (&a.title, &a.id).cmp(&(&b.title, &b.id)));
    }
    for album in &src.albums {
        let desired = album
            .members
            .iter()
            .map(|id| paths[id].clone())
            .collect::<BTreeSet<_>>();
        let mut candidates = observed
            .into_iter()
            .flat_map(|inventory| &inventory.albums)
            .filter(|candidate| candidate.title == album.title);
        let target = candidates.next();
        let ambiguous = candidates.next().is_some();
        let mut delta = AlbumDelta {
            title: album.title.clone(),
            id: target.filter(|_| !ambiguous).map(|album| album.id.clone()),
            status: AlbumStatus::Missing,
            desired: desired.iter().cloned().collect(),
            add: Vec::new(),
            remove: Vec::new(),
        };
        if !src.issues.is_empty() {
            delta.status = AlbumStatus::SourceIssues;
        } else if ambiguous {
            delta.status = AlbumStatus::Ambiguous;
        } else if let Some(target) = target {
            let current = target.members.iter().cloned().collect::<BTreeSet<_>>();
            ensure!(
                current.len() == target.members.len(),
                "a Yandex album observation has repeated file paths"
            );
            if !target.private {
                delta.status = AlbumStatus::Shared;
            } else if !target.managed
                || current
                    .iter()
                    .any(|path| !path.starts_with(&managed_prefix))
            {
                delta.status = AlbumStatus::Unmanaged;
            } else {
                delta.add = desired.difference(&current).cloned().collect();
                if complete {
                    delta.remove = current.difference(&desired).cloned().collect();
                    delta.status = if delta.add.is_empty() && delta.remove.is_empty() {
                        AlbumStatus::Exact
                    } else {
                        AlbumStatus::Drift
                    };
                } else {
                    delta.status = AlbumStatus::AdditionOnly;
                }
            }
        } else if observed.is_none_or(|observation| !observation.complete) {
            delta.status = AlbumStatus::Unobserved;
        } else {
            delta.add.clone_from(&delta.desired);
        }
        albums.push(delta);
    }
    Ok(AlbumReport {
        version: 1,
        complete,
        source_issues: src.issues.clone(),
        albums,
        target_only,
    })
}

fn resolve_copy(roots: &[PathBuf], index: usize, relative: &Path) -> Result<PathBuf> {
    let root = roots.get(index).context("invalid source root index")?;
    ensure!(
        !relative.as_os_str().is_empty()
            && relative
                .components()
                .all(|c| matches!(c, Component::Normal(_))),
        "source object path must be relative to its export root"
    );
    let path = root.join(relative).canonicalize()?;
    ensure!(
        path.starts_with(root) && path.is_file(),
        "source object escapes its export root"
    );
    Ok(path)
}

fn build_objects(src: &Inventory, root: &str) -> Result<Vec<Object>> {
    let roots = src
        .roots
        .iter()
        .map(|path| external_path(path))
        .collect::<Result<Vec<_>>>()?;
    let paths = media_paths(src, root);
    let mut objects = BTreeMap::new();
    for item in &src.items {
        let first = item.copies.first().context("source item has no file")?;
        let remote = &paths[&item.id];
        objects.insert(
            remote.clone(),
            Object {
                local: resolve_copy(&roots, first.root, &first.media)?,
                remote: remote.clone(),
                sha256: item.sha256.clone(),
                bytes: item.bytes,
            },
        );
        let item_key = format!("{:x}", Sha256::digest(item.id.as_bytes()));
        for copy_record in &item.copies {
            let Some(metadata) = &copy_record.metadata else {
                continue;
            };
            let local = resolve_copy(
                &roots,
                copy_record.metadata_root.unwrap_or(copy_record.root),
                metadata,
            )?;
            let expected_bytes = copy_record
                .metadata_bytes
                .context("sidecar byte length missing from inventory")?;
            let expected_sha = copy_record
                .metadata_sha256
                .as_deref()
                .context("sidecar digest missing from inventory")?;
            ensure!(valid_digest(expected_sha), "invalid sidecar SHA-256");
            let mut hash = Sha256::new();
            let bytes = copy(&mut BufReader::new(File::open(&local)?), &mut hash)?;
            let sha256 = format!("{:x}", hash.finalize());
            ensure!(
                bytes == expected_bytes && sha256 == expected_sha,
                "sidecar changed since inventory"
            );
            let remote = format!("{root}/metadata/{item_key}/{sha256}.json");
            objects.entry(remote.clone()).or_insert(Object {
                local,
                remote,
                bytes,
                sha256,
            });
        }
    }
    Ok(objects.into_values().collect())
}

fn parent_folders(remote: &str) -> impl Iterator<Item = &str> {
    remote
        .match_indices('/')
        .skip(1)
        .map(|(index, _)| &remote[..index])
}

#[derive(Deserialize, Serialize)]
struct UploadReceipt {
    remote: String,
    sha256: String,
    operation_id: Option<String>,
}

fn private_state(directory: &Path) -> Result<PathBuf> {
    let path = external_path(directory)?;
    let metadata = path.metadata()?;
    ensure!(metadata.is_dir(), "state path must be a directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "restrict the state directory to its owner"
        );
    }
    Ok(path)
}

fn upload_receipt_path(disk: &Disk, state: &Path, login: &str, object: &Object) -> Result<PathBuf> {
    let key = format!(
        "{:x}",
        Sha256::digest(format!(
            "{}\0{}\0{}",
            login.to_ascii_lowercase(),
            object.remote,
            object.sha256
        ))
    );
    for attempt in 0..=u64::MAX {
        let path = state.join(format!("{key}-{attempt}.json"));
        if !path.exists() {
            return Ok(path);
        }
        let prior: UploadReceipt = read_external_json(&path)?;
        ensure!(
            prior.remote == object.remote && prior.sha256 == object.sha256,
            "upload receipt identity mismatch"
        );
        let status = match prior.operation_id.as_deref() {
            Some(id) => disk.operation_status(id)?,
            None => OperationStatus::Unknown,
        };
        ensure!(
            status == OperationStatus::Failed,
            "a previous upload has no verified failure or object readback. Inspect the private receipt at {}",
            path.display()
        );
    }
    anyhow::bail!("upload receipt attempt counter exhausted")
}

struct RemoteTree {
    dirs: BTreeSet<String>,
    files: BTreeMap<String, ListedFile>,
}

fn scan_remote_tree(disk: &Disk, root: &str) -> Result<RemoteTree> {
    let mut dirs = BTreeSet::new();
    let mut files = BTreeMap::new();
    if !disk.check_folder(root)? {
        return Ok(RemoteTree { dirs, files });
    }
    dirs.insert(root.to_owned());
    let mut frontier = vec![root.to_owned()];
    while let Some(folder) = frontier.pop() {
        let listing = disk
            .list_folder(&folder)
            .with_context(|| format!("listing remote folder {folder}"))?;
        for dir_path in listing.dirs {
            ensure!(
                dirs.insert(dir_path.clone()),
                "duplicate remote directory encountered during preflight"
            );
            frontier.push(dir_path);
        }
        for file in listing.files {
            ensure!(
                files.insert(file.path.clone(), file).is_none(),
                "duplicate remote file encountered during preflight"
            );
        }
    }
    Ok(RemoteTree { dirs, files })
}

fn verify_listed_object(disk: &Disk, listed: &ListedFile, object: &Object) -> Result<()> {
    ensure!(!listed.shared, "destination resource is shared");
    ensure!(
        listed.size == Some(object.bytes),
        "destination path or size conflicts with the inventory"
    );
    if let Some(remote_hash) = listed.sha256.as_deref().filter(|h| !h.is_empty()) {
        ensure!(
            remote_hash.eq_ignore_ascii_case(&object.sha256),
            "destination SHA-256 conflicts with the inventory"
        );
    } else {
        ensure!(
            disk.check_object(&object.remote, object.bytes, &object.sha256)?,
            "listed remote object disappeared during preflight"
        );
    }
    Ok(())
}

fn run_upload(src: &Inventory, login: &str, target_root: &str, state: Option<&Path>) -> Result<()> {
    let root = remote_root(target_root)?;
    let objects = build_objects(src, &root)?;
    let disk = Disk::connect(login)?;
    let remote_tree = scan_remote_tree(&disk, &root)?;
    let mut missing = Vec::new();
    let mut bytes = 0u64;
    for object in &objects {
        if let Some(listed) = remote_tree.files.get(&object.remote) {
            verify_listed_object(&disk, listed, object)?;
        } else {
            ensure!(
                !remote_tree.dirs.contains(&object.remote),
                "destination path conflicts with an existing directory"
            );
            disk.check_upload_size(object.bytes)?;
            bytes = bytes
                .checked_add(object.bytes)
                .context("mirror exceeds supported size")?;
            missing.push(object);
        }
    }
    println!(
        "{} of {} objects already verified, {} bytes to upload",
        objects.len() - missing.len(),
        objects.len(),
        bytes
    );
    ensure!(
        bytes <= disk.available_bytes(),
        "Yandex has insufficient free space"
    );
    let Some(state) = state else { return Ok(()) };
    if missing.is_empty() {
        return Ok(());
    }

    let mut folders = remote_tree.dirs;
    let mut uploaded = 0usize;
    let mut failures = Vec::new();
    for object in missing {
        for folder in parent_folders(&object.remote) {
            if !folders.contains(folder) {
                disk.ensure_folder(folder)?;
                folders.insert(folder.to_owned());
            }
        }
        let mut completed = false;
        let mut last_error = None;
        for retry_round in 0..3u32 {
            let receipt = match upload_receipt_path(&disk, state, login, object) {
                Ok(path) => path,
                Err(error) => {
                    last_error = Some(error);
                    break;
                }
            };
            match disk.upload(
                &object.local,
                &object.remote,
                object.bytes,
                &object.sha256,
                |operation_id| {
                    write_json(
                        &receipt,
                        &UploadReceipt {
                            remote: object.remote.clone(),
                            sha256: object.sha256.clone(),
                            operation_id: operation_id.map(str::to_owned),
                        },
                    )
                },
            ) {
                Ok(()) => {
                    completed = true;
                    break;
                }
                Err(error) => {
                    eprintln!(
                        "upload_object_failed remote={} round={} error={error:#}",
                        object.remote, retry_round
                    );
                    if retry_round < 2 {
                        std::thread::sleep(std::time::Duration::from_secs(
                            5 * u64::from(retry_round + 1),
                        ));
                        if disk.check_object(&object.remote, object.bytes, &object.sha256)? {
                            completed = true;
                            break;
                        }
                        if upload_receipt_path(&disk, state, login, object).is_ok() {
                            continue;
                        }
                    }
                    last_error = Some(error);
                    break;
                }
            }
        }
        if completed {
            uploaded += 1;
        } else if let Some(error) = last_error {
            failures.push((object.remote.clone(), error));
        }
    }
    println!(
        "Uploaded and verified {uploaded} objects ({} failed)",
        failures.len()
    );
    ensure!(
        failures.is_empty(),
        "{} object upload(s) failed while {uploaded} independent object(s) verified",
        failures.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use inventory::{Album, Item};

    fn source() -> Inventory {
        Inventory {
            version: 1,
            full_snapshot: true,
            roots: vec![],
            items: vec![Item {
                id: "synthetic-1".into(),
                filename: "fixture.jpg".into(),
                bytes: 42,
                sha256: "f".repeat(64),
                copies: vec![],
                capture_timestamp: None,
                google_created_timestamp: None,
                source_modified_timestamp: None,
            }],
            albums: vec![Album {
                title: "Test Album".into(),
                members: vec!["synthetic-1".into()],
            }],
            issues: vec![],
        }
    }

    fn observe(private: bool, members: Vec<String>) -> Observation {
        Observation {
            login: "sample".into(),
            target_root: "Mirror".into(),
            complete: true,
            albums: vec![ObservedAlbum {
                id: "synthetic-album".into(),
                title: "Test Album".into(),
                private,
                managed: true,
                members,
            }],
        }
    }

    #[test]
    fn exact_membership_detects_same_count_substitution() {
        let src = source();
        let expected = album_report(&src, None, "Mirror", false)
            .unwrap()
            .albums
            .remove(0)
            .desired;
        let exact = observe(true, expected.clone());
        assert_eq!(
            album_report(&src, Some(&exact), "Mirror", true)
                .unwrap()
                .albums[0]
                .status,
            AlbumStatus::Exact
        );
        let extra = "disk:/Mirror/media/Fixture/another.jpg".to_owned();
        let drift = observe(true, vec![extra.clone()]);
        let full = album_report(&src, Some(&drift), "Mirror", true)
            .unwrap()
            .albums
            .remove(0);
        assert_eq!(full.status, AlbumStatus::Drift);
        assert_eq!(full.add, expected);
        assert_eq!(full.remove, [extra]);
    }

    #[test]
    fn incrementals_and_shared_albums_never_propose_removals() {
        let src = source();
        let other = "disk:/Mirror/media/Other/fixture.jpg".to_owned();
        let delta = observe(true, vec![other.clone()]);
        let report = album_report(&src, Some(&delta), "Mirror", false).unwrap();
        assert_eq!(report.albums[0].status, AlbumStatus::AdditionOnly);
        assert!(report.albums[0].remove.is_empty());
        let shared = observe(false, vec![other]);
        let report = album_report(&src, Some(&shared), "Mirror", true).unwrap();
        assert_eq!(report.albums[0].status, AlbumStatus::Shared);
        assert!(report.albums[0].remove.is_empty());
        assert!(report.albums[0].add.is_empty());
    }

    #[test]
    fn incomplete_or_unmanaged_observations_cannot_justify_removals() {
        let mut src = source();
        let other = "disk:/Unrelated/archive.jpg".to_owned();
        let mut target = observe(true, vec![other]);
        let report = album_report(&src, Some(&target), "Mirror", true).unwrap();
        assert_eq!(report.albums[0].status, AlbumStatus::Unmanaged);
        assert!(report.albums[0].remove.is_empty());
        target.complete = false;
        assert!(album_report(&src, Some(&target), "Mirror", true).is_err());
        target.complete = true;
        src.full_snapshot = false;
        assert!(album_report(&src, Some(&target), "Mirror", true).is_err());
    }

    #[test]
    fn name_changes_within_a_format_preserve_destination_identity() {
        let mut src = source();
        let paths = media_paths(&src, "disk:/Example");
        src.items[0].filename = "renamed.JPEG".into();
        assert_eq!(media_paths(&src, "disk:/Example"), paths);
    }

    #[test]
    fn reports_stay_outside_worktrees_and_do_not_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("repo");
        std::fs::create_dir(&nested).unwrap();
        std::fs::create_dir(nested.join(".git")).unwrap();
        assert!(write_json(&nested.join("private.json"), &false).is_err());
        let report = dir.path().join("private.json");
        write_json(&report, &true).unwrap();
        assert!(write_json(&report, &false).is_err());
        assert!(read_external_json::<bool>(&report).unwrap());
    }
}
