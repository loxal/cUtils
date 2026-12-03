// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use crate::fs_util::{read_external_json, remote_root, safe_component, sha256_bytes};
use crate::inventory::Inventory;
use crate::snapshot::TransferManifest;

const MAX_UI_BATCH_SIZE: usize = 500;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Observation {
    pub login: String,
    pub target_root: String,
    pub complete: bool,
    #[serde(default)]
    pub signed_in: Option<bool>,
    #[serde(default)]
    pub resources: Vec<ObservedResource>,
    pub albums: Vec<ObservedAlbum>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ObservedResource {
    pub path: String,
    pub resource_id: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub enum ObservedMember {
    Path(String),
    Record {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resource_id: Option<String>,
    },
}

impl ObservedMember {
    pub fn path(&self) -> &str {
        match self {
            Self::Path(p) => p,
            Self::Record { path, .. } => path,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ObservedAlbum {
    pub title: String,
    pub id: String,
    pub private: Option<bool>,
    #[serde(default = "default_managed")]
    pub managed: bool,
    #[serde(default)]
    pub members_complete: Option<bool>,
    pub members: Vec<ObservedMember>,
}

fn default_managed() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AlbumRegistry {
    pub version: u32,
    pub entries: Vec<AlbumRegistryEntry>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AlbumRegistryEntry {
    pub yandex_album_id: String,
    pub source_directory: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub takeout_dir_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub google_url: Option<String>,
    pub canonical_title: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub untitled_google_thread: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AlbumMappingFile {
    pub login: String,
    pub target_root: String,
    #[serde(default)]
    pub mappings: Vec<DirectoryAlbumMapping>,
    #[serde(default)]
    pub resource_bindings: Vec<ResourceBinding>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct DirectoryAlbumMapping {
    pub directory: String,
    pub album_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ResourceBinding {
    pub source_path: String,
    pub observed_path: String,
    pub resource_id: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct AlbumReport {
    pub version: u32,
    pub complete: bool,
    pub source_issues: Vec<String>,
    pub albums: Vec<AlbumDelta>,
    pub target_only: Vec<TargetOnlyAlbum>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub mappings: Vec<DirectoryAlbumMapping>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TargetOnlyAlbum {
    pub id: String,
    pub title: String,
    pub private: Option<bool>,
    pub managed: bool,
    pub member_count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct AlbumDelta {
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_directory: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_title: Option<String>,
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_by: Option<String>,
    pub status: AlbumStatus,
    pub desired: Vec<String>,
    pub add: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub preview_blocked: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ui_add_batches: Vec<Vec<String>>,
    pub remove: Vec<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AlbumStatus {
    Unobserved,
    Missing,
    Exact,
    PartialPreviewBlocked,
    TitleDrift,
    Drift,
    Shared,
    Unmanaged,
    Ambiguous,
    AdditionOnly,
    SourceIssues,
}

#[derive(Deserialize)]
struct VerifyPreviewExtract {
    #[serde(default)]
    preview_ineligible_media: Vec<String>,
}

struct SourceAlbumSpec {
    title: String,
    source_directory: Option<String>,
    alias: Option<String>,
    desired: BTreeSet<String>,
    issues: Vec<String>,
}

pub fn load_preview_ineligible_paths(path: &Path) -> Result<BTreeSet<String>> {
    let parsed: VerifyPreviewExtract = read_external_json(path)?;
    Ok(parsed.preview_ineligible_media.into_iter().collect())
}

pub fn media_paths_for_inventory(src: &Inventory, root: &str) -> BTreeMap<String, String> {
    src.items
        .iter()
        .map(|item| {
            let key = sha256_bytes(item.id.as_bytes());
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

pub fn album_report_from_inventory(
    src: &Inventory,
    observed: Option<&Observation>,
    registry: Option<&AlbumRegistry>,
    preview_ineligible: &BTreeSet<String>,
    target_root: &str,
    complete: bool,
) -> Result<AlbumReport> {
    if complete {
        ensure!(
            src.full_snapshot && observed.is_some_and(|o| o.complete),
            "exact membership requires a full source and a complete target observation"
        );
    }
    let root = remote_root(target_root)?;
    let paths = media_paths_for_inventory(src, &root);
    let specs: Vec<SourceAlbumSpec> = src
        .albums
        .iter()
        .map(|album| SourceAlbumSpec {
            title: album.title.clone(),
            source_directory: None,
            alias: None,
            desired: album.members.iter().map(|id| paths[id].clone()).collect(),
            issues: Vec::new(),
        })
        .collect();
    compute_album_report(
        &specs,
        &src.issues,
        observed,
        registry,
        None,
        preview_ineligible,
        &root,
        complete,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn album_report_from_manifest(
    manifest: &TransferManifest,
    observed: Option<&Observation>,
    registry: Option<&AlbumRegistry>,
    mapping: Option<&AlbumMappingFile>,
    preview_ineligible: &BTreeSet<String>,
    target_root: &str,
    complete: bool,
) -> Result<AlbumReport> {
    if complete {
        ensure!(
            manifest.full_snapshot && observed.is_some_and(|o| o.complete),
            "exact membership requires a full manifest and a complete target observation"
        );
    }
    let root = remote_root(target_root)?;
    let specs: Vec<SourceAlbumSpec> = manifest
        .albums
        .iter()
        .map(|album| {
            let desired = album
                .members
                .iter()
                .map(|rel| format!("{root}/{rel}"))
                .collect();
            let title = album
                .title
                .clone()
                .or_else(|| album.alias.clone())
                .unwrap_or_else(|| album.directory.clone());
            SourceAlbumSpec {
                title,
                source_directory: Some(album.directory.clone()),
                alias: album.alias.clone(),
                desired,
                issues: album.issues.clone(),
            }
        })
        .collect();
    compute_album_report(
        &specs,
        &[],
        observed,
        registry,
        mapping,
        preview_ineligible,
        &root,
        complete,
    )
}

#[allow(clippy::too_many_arguments)]
fn compute_album_report(
    specs: &[SourceAlbumSpec],
    global_issues: &[String],
    observed: Option<&Observation>,
    registry: Option<&AlbumRegistry>,
    mapping: Option<&AlbumMappingFile>,
    preview_ineligible: &BTreeSet<String>,
    root: &str,
    complete: bool,
) -> Result<AlbumReport> {
    let managed_prefix = format!("{root}/media/");
    if let Some(reg) = registry {
        ensure!(reg.version == 1, "unsupported album registry version");
    }
    let mut observed_by_id: BTreeMap<&str, &ObservedAlbum> = BTreeMap::new();
    if let Some(obs) = observed {
        ensure!(
            obs.signed_in != Some(false),
            "Yandex observation explicitly reports signed_in=false"
        );
        for album in &obs.albums {
            ensure!(
                album.members.iter().all(|member| member
                    .path()
                    .strip_prefix("disk:/")
                    .is_some_and(|p| p.split('/').all(safe_component))),
                "an observed member is not an absolute Yandex Disk file path"
            );
            ensure!(
                !album.id.is_empty() && observed_by_id.insert(album.id.as_str(), album).is_none(),
                "missing or repeated observed album ID"
            );
        }
    }

    let mut mapping_by_dir: BTreeMap<&str, &str> = BTreeMap::new();
    if let Some(map) = mapping {
        for entry in &map.mappings {
            mapping_by_dir.insert(entry.directory.as_str(), entry.album_id.as_str());
        }
    }

    let mut matched_observed_ids: BTreeSet<String> = BTreeSet::new();
    let mut observed_id_claim_count: BTreeMap<String, usize> = BTreeMap::new();
    let mut albums = Vec::with_capacity(specs.len());
    let mut resolved_mappings = Vec::new();

    for spec in specs {
        // 1) Resolve via registry (source_directory / takeout_dir_hash / canonical_title / alias)
        // 2) Or via explicit mapping file (directory => album_id)
        // 3) Or via exact unique observed title
        let reg_entry = registry.and_then(|reg| find_registry_entry(reg, spec));
        let stable_id = reg_entry.map(|e| e.yandex_album_id.as_str()).or_else(|| {
            spec.source_directory
                .as_deref()
                .and_then(|d| mapping_by_dir.get(d).copied())
        });

        let (target, ambiguous, matched_by) = if let Some(id) = stable_id {
            let found = observed_by_id.get(id).copied();
            (
                found,
                false,
                Some(if reg_entry.is_some() {
                    "registry_id".to_owned()
                } else {
                    "mapping_id".to_owned()
                }),
            )
        } else if let Some(obs) = observed {
            let mut candidates = obs.albums.iter().filter(|cand| cand.title == spec.title);
            let first = candidates.next();
            let second = candidates.next().is_some();
            (first, second, first.map(|_| "unique_title".to_owned()))
        } else {
            (None, false, None)
        };

        let expected_title = reg_entry
            .map(|e| e.canonical_title.clone())
            .unwrap_or_else(|| spec.title.clone());

        let mut delta = AlbumDelta {
            title: expected_title.clone(),
            source_directory: spec.source_directory.clone(),
            observed_title: target.filter(|_| !ambiguous).map(|a| a.title.clone()),
            id: target
                .filter(|_| !ambiguous)
                .map(|a| a.id.clone())
                .or_else(|| stable_id.map(str::to_owned)),
            matched_by,
            status: AlbumStatus::Missing,
            desired: spec.desired.iter().cloned().collect(),
            add: Vec::new(),
            preview_blocked: Vec::new(),
            ui_add_batches: Vec::new(),
            remove: Vec::new(),
        };

        if let Some(t) = target.filter(|_| !ambiguous) {
            matched_observed_ids.insert(t.id.clone());
            *observed_id_claim_count.entry(t.id.clone()).or_default() += 1;
        }

        if let (Some(dir), Some(id)) = (&spec.source_directory, &delta.id) {
            resolved_mappings.push(DirectoryAlbumMapping {
                directory: dir.clone(),
                album_id: id.clone(),
            });
        }

        if !global_issues.is_empty() || !spec.issues.is_empty() {
            delta.status = AlbumStatus::SourceIssues;
        } else if ambiguous {
            delta.status = AlbumStatus::Ambiguous;
        } else if let Some(target) = target {
            let current: BTreeSet<String> =
                target.members.iter().map(|m| m.path().to_owned()).collect();
            ensure!(
                current.len() == target.members.len(),
                "a Yandex album observation has repeated file paths"
            );
            if target.private != Some(true) {
                delta.status = AlbumStatus::Shared;
            } else if !target.managed
                || current
                    .iter()
                    .any(|path| !path.starts_with(&managed_prefix))
            {
                delta.status = AlbumStatus::Unmanaged;
            } else {
                let raw_missing: Vec<String> = spec.desired.difference(&current).cloned().collect();
                for path in raw_missing {
                    if is_preview_blocked(&path, root, preview_ineligible) {
                        delta.preview_blocked.push(path);
                    } else {
                        delta.add.push(path);
                    }
                }
                if !delta.add.is_empty() {
                    delta.ui_add_batches = delta
                        .add
                        .chunks(MAX_UI_BATCH_SIZE)
                        .map(|chunk| chunk.to_vec())
                        .collect();
                }
                if complete && target.members_complete != Some(false) {
                    delta.remove = current.difference(&spec.desired).cloned().collect();
                    let title_matches = target.title == expected_title
                        || reg_entry.is_some_and(|e| {
                            e.canonical_title == target.title
                                || e.aliases.iter().any(|a| a == &target.title)
                        });
                    delta.status = if delta.add.is_empty() && delta.remove.is_empty() {
                        if !delta.preview_blocked.is_empty() {
                            AlbumStatus::PartialPreviewBlocked
                        } else if !title_matches {
                            AlbumStatus::TitleDrift
                        } else {
                            AlbumStatus::Exact
                        }
                    } else {
                        AlbumStatus::Drift
                    };
                } else {
                    delta.status = AlbumStatus::AdditionOnly;
                }
            }
        } else if observed.is_none_or(|o| !o.complete) {
            delta.status = AlbumStatus::Unobserved;
        } else {
            for path in &spec.desired {
                if is_preview_blocked(path, root, preview_ineligible) {
                    delta.preview_blocked.push(path.clone());
                } else {
                    delta.add.push(path.clone());
                }
            }
            if !delta.add.is_empty() {
                delta.ui_add_batches = delta
                    .add
                    .chunks(MAX_UI_BATCH_SIZE)
                    .map(|chunk| chunk.to_vec())
                    .collect();
            }
        }
        albums.push(delta);
    }

    // If two distinct source albums claimed the same observed album ID, mark both Ambiguous.
    for delta in &mut albums {
        if let Some(ref id) = delta.id
            && observed_id_claim_count.get(id).copied().unwrap_or(0) > 1
        {
            delta.status = AlbumStatus::Ambiguous;
            delta.add.clear();
            delta.remove.clear();
            delta.ui_add_batches.clear();
        }
    }

    let mut target_only = Vec::new();
    if complete && let Some(obs) = observed {
        for album in &obs.albums {
            if !matched_observed_ids.contains(&album.id) {
                target_only.push(TargetOnlyAlbum {
                    id: album.id.clone(),
                    title: album.title.clone(),
                    private: album.private,
                    managed: album.managed,
                    member_count: album.members.len(),
                });
            }
        }
        target_only.sort_by(|a, b| (&a.title, &a.id).cmp(&(&b.title, &b.id)));
    }

    Ok(AlbumReport {
        version: 1,
        complete,
        source_issues: global_issues.to_vec(),
        albums,
        target_only,
        mappings: resolved_mappings,
    })
}

fn find_registry_entry<'a>(
    registry: &'a AlbumRegistry,
    spec: &SourceAlbumSpec,
) -> Option<&'a AlbumRegistryEntry> {
    if let Some(dir) = spec.source_directory.as_deref() {
        let dir_hash = sha256_bytes(dir.as_bytes());
        if let Some(e) = registry.entries.iter().find(|e| {
            e.source_directory == dir
                || e.takeout_dir_hash
                    .as_deref()
                    .is_some_and(|h| h.eq_ignore_ascii_case(&dir_hash))
        }) {
            return Some(e);
        }
    }
    if let Some(e) = registry
        .entries
        .iter()
        .find(|e| e.canonical_title == spec.title)
    {
        return Some(e);
    }
    registry.entries.iter().find(|e| {
        e.aliases
            .iter()
            .any(|a| a == &spec.title || spec.alias.as_deref().is_some_and(|al| al == a))
    })
}

fn is_preview_blocked(full_path: &str, root: &str, preview_ineligible: &BTreeSet<String>) -> bool {
    if preview_ineligible.contains(full_path) {
        return true;
    }
    let prefix = format!("{root}/");
    full_path
        .strip_prefix(&prefix)
        .is_some_and(|rel| preview_ineligible.contains(rel))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{Album, Item};

    fn sample_inventory() -> Inventory {
        Inventory {
            version: 1,
            full_snapshot: true,
            roots: vec![],
            items: vec![
                Item {
                    id: "synthetic-1".into(),
                    filename: "fixture.jpg".into(),
                    bytes: 42,
                    sha256: "f".repeat(64),
                    copies: vec![],
                    capture_timestamp: None,
                    google_created_timestamp: None,
                    source_modified_timestamp: None,
                },
                Item {
                    id: "synthetic-mp4".into(),
                    filename: "MVIMG_001.MP4".into(),
                    bytes: 99,
                    sha256: "a".repeat(64),
                    copies: vec![],
                    capture_timestamp: None,
                    google_created_timestamp: None,
                    source_modified_timestamp: None,
                },
            ],
            albums: vec![Album {
                title: "Test Album".into(),
                members: vec!["synthetic-1".into()],
            }],
            issues: vec![],
        }
    }

    fn observe(private: bool, title: &str, id: &str, members: Vec<String>) -> Observation {
        Observation {
            login: "sample".into(),
            target_root: "Mirror".into(),
            complete: true,
            signed_in: Some(true),
            resources: vec![],
            albums: vec![ObservedAlbum {
                id: id.into(),
                title: title.into(),
                private: Some(private),
                managed: true,
                members_complete: Some(true),
                members: members.into_iter().map(ObservedMember::Path).collect(),
            }],
        }
    }

    #[test]
    fn exact_membership_detects_same_count_substitution() {
        let src = sample_inventory();
        let expected =
            album_report_from_inventory(&src, None, None, &BTreeSet::new(), "Mirror", false)
                .unwrap()
                .albums
                .remove(0)
                .desired;
        let exact = observe(true, "Test Album", "a1", expected.clone());
        assert_eq!(
            album_report_from_inventory(&src, Some(&exact), None, &BTreeSet::new(), "Mirror", true)
                .unwrap()
                .albums[0]
                .status,
            AlbumStatus::Exact
        );
        let extra = "disk:/Mirror/media/Fixture/another.jpg".to_owned();
        let drift = observe(true, "Test Album", "a1", vec![extra.clone()]);
        let full =
            album_report_from_inventory(&src, Some(&drift), None, &BTreeSet::new(), "Mirror", true)
                .unwrap()
                .albums
                .remove(0);
        assert_eq!(full.status, AlbumStatus::Drift);
        assert_eq!(full.add, expected);
        assert_eq!(full.remove, [extra]);
    }

    #[test]
    fn registry_resolves_untitled_direct_thread_and_detects_title_drift() {
        let mut src = sample_inventory();
        src.albums[0].title = "Untitled - Takeout 1234567890abcdef".into();
        let expected =
            album_report_from_inventory(&src, None, None, &BTreeSet::new(), "Mirror", false)
                .unwrap()
                .albums
                .remove(0)
                .desired;
        let registry = AlbumRegistry {
            version: 1,
            entries: vec![AlbumRegistryEntry {
                yandex_album_id: "yd-999".into(),
                source_directory: "Direct Thread".into(),
                takeout_dir_hash: None,
                google_url: Some("https://photos.google.com/direct/example".into()),
                canonical_title: "Shared Direct Thread (2020-2021)".into(),
                aliases: vec!["Untitled - Takeout 1234567890abcdef".into()],
                untitled_google_thread: true,
            }],
        };
        let obs = observe(
            true,
            "Shared Direct Thread (2020-2021)",
            "yd-999",
            expected.clone(),
        );
        let report = album_report_from_inventory(
            &src,
            Some(&obs),
            Some(&registry),
            &BTreeSet::new(),
            "Mirror",
            true,
        )
        .unwrap();
        assert_eq!(report.albums[0].status, AlbumStatus::Exact);
        assert_eq!(report.albums[0].id.as_deref(), Some("yd-999"));
        assert!(report.target_only.is_empty());

        let renamed_obs = observe(true, "Renamed On Yandex", "yd-999", expected);
        let drift_report = album_report_from_inventory(
            &src,
            Some(&renamed_obs),
            Some(&registry),
            &BTreeSet::new(),
            "Mirror",
            true,
        )
        .unwrap();
        assert_eq!(drift_report.albums[0].status, AlbumStatus::TitleDrift);
    }

    #[test]
    fn preview_ineligible_motion_photos_report_partial_preview_blocked() {
        let mut src = sample_inventory();
        src.albums[0].members.push("synthetic-mp4".into());
        let paths = media_paths_for_inventory(&src, "disk:/Mirror");
        let jpg_path = paths["synthetic-1"].clone();
        let mp4_path = paths["synthetic-mp4"].clone();

        let obs = observe(true, "Test Album", "a1", vec![jpg_path]);
        let mut blocked = BTreeSet::new();
        blocked.insert(mp4_path.clone());

        let report =
            album_report_from_inventory(&src, Some(&obs), None, &blocked, "Mirror", true).unwrap();
        assert_eq!(report.albums[0].status, AlbumStatus::PartialPreviewBlocked);
        assert!(report.albums[0].add.is_empty());
        assert_eq!(report.albums[0].preview_blocked, vec![mp4_path]);
    }

    #[test]
    fn manifest_albums_support_mapping_hash_registry_batches_target_only_and_conflict() {
        use crate::snapshot::ManifestAlbum;
        let members_505: Vec<String> = (0..505)
            .map(|i| format!("media/album/h1/{i:04}.jpg"))
            .collect();
        let manifest = TransferManifest {
            kind: None,
            version: Some(1),
            full_snapshot: true,
            projection: None,
            source_manifest_sha256: None,
            physical_manifest_sha256: None,
            identity_manifest_sha256: None,
            intake_ledger_sha256: None,
            previous_manifest_sha256: None,
            source_roots: vec![],
            working_directory: None,
            placement_index: None,
            objects: vec![],
            albums: vec![
                ManifestAlbum {
                    directory: "DirBig".into(),
                    source_title: Some("Big".into()),
                    source_titles: vec!["Big".into()],
                    title: Some("Big".into()),
                    alias: None,
                    members: members_505,
                    markers: vec![],
                    issues: vec![],
                },
                ManifestAlbum {
                    directory: "DirHash".into(),
                    source_title: Some("Hashed".into()),
                    source_titles: vec!["Hashed".into()],
                    title: Some("Hashed".into()),
                    alias: None,
                    members: vec!["media/album/h2/x.jpg".into()],
                    markers: vec![],
                    issues: vec![],
                },
            ],
            warnings: BTreeMap::new(),
            stats: None,
        };
        let registry = AlbumRegistry {
            version: 1,
            entries: vec![AlbumRegistryEntry {
                yandex_album_id: "id-hash".into(),
                source_directory: "OldDirName".into(),
                takeout_dir_hash: Some(sha256_bytes(b"DirHash")),
                google_url: None,
                canonical_title: "Canonical Hash".into(),
                aliases: vec![],
                untitled_google_thread: false,
            }],
        };
        let mapping = AlbumMappingFile {
            login: "sample".into(),
            target_root: "Mirror".into(),
            mappings: vec![DirectoryAlbumMapping {
                directory: "DirBig".into(),
                album_id: "id-big".into(),
            }],
            resource_bindings: vec![],
        };
        let obs = Observation {
            login: "sample".into(),
            target_root: "Mirror".into(),
            complete: true,
            signed_in: Some(true),
            resources: vec![],
            albums: vec![
                ObservedAlbum {
                    id: "id-big".into(),
                    title: "Big".into(),
                    private: Some(true),
                    managed: true,
                    members_complete: Some(true),
                    members: vec![],
                },
                ObservedAlbum {
                    id: "id-hash".into(),
                    title: "Canonical Hash".into(),
                    private: Some(true),
                    managed: true,
                    members_complete: Some(true),
                    members: vec![ObservedMember::Path(
                        "disk:/Mirror/media/album/h2/x.jpg".into(),
                    )],
                },
                ObservedAlbum {
                    id: "id-extra".into(),
                    title: "Target Only Album".into(),
                    private: Some(true),
                    managed: true,
                    members_complete: Some(true),
                    members: vec![],
                },
            ],
        };

        let report = album_report_from_manifest(
            &manifest,
            Some(&obs),
            Some(&registry),
            Some(&mapping),
            &BTreeSet::new(),
            "Mirror",
            true,
        )
        .unwrap();
        assert_eq!(report.albums[0].status, AlbumStatus::Drift);
        assert_eq!(report.albums[0].ui_add_batches.len(), 2);
        assert_eq!(report.albums[0].ui_add_batches[0].len(), 500);
        assert_eq!(report.albums[0].ui_add_batches[1].len(), 5);
        assert_eq!(report.albums[1].status, AlbumStatus::Exact);
        assert_eq!(report.target_only.len(), 1);
        assert_eq!(report.target_only[0].id, "id-extra");

        // Duplicate ID claim across two source albums marks both Ambiguous
        let conflicting_map = AlbumMappingFile {
            login: "sample".into(),
            target_root: "Mirror".into(),
            mappings: vec![DirectoryAlbumMapping {
                directory: "DirBig".into(),
                album_id: "id-hash".into(),
            }],
            resource_bindings: vec![],
        };
        let conflict_report = album_report_from_manifest(
            &manifest,
            Some(&obs),
            Some(&registry),
            Some(&conflicting_map),
            &BTreeSet::new(),
            "Mirror",
            true,
        )
        .unwrap();
        assert_eq!(conflict_report.albums[0].status, AlbumStatus::Ambiguous);
        assert_eq!(conflict_report.albums[1].status, AlbumStatus::Ambiguous);
    }
}
