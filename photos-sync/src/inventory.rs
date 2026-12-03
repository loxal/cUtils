// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Inventory {
    pub version: u32,
    #[serde(default)]
    pub full_snapshot: bool,
    pub roots: Vec<PathBuf>,
    pub items: Vec<Item>,
    pub albums: Vec<Album>,
    pub issues: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Item {
    pub id: String,
    pub filename: String,
    pub sha256: String,
    pub bytes: u64,
    pub copies: Vec<Copy>,
    pub capture_timestamp: Option<i64>,
    pub google_created_timestamp: Option<i64>,
    pub source_modified_timestamp: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Copy {
    pub root: usize,
    pub media: PathBuf,
    pub metadata: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_root: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_sha256: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Album {
    pub title: String,
    pub members: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Entry {
    root: usize,
    path: PathBuf,
}

#[derive(Debug)]
struct Sidecar {
    file: Entry,
    hash: String,
    bytes: u64,
    source_id: Option<String>,
    times: [Option<i64>; 3],
}

fn media_hash_with_buf(path: &Path, buf: &mut [u8]) -> Result<(u64, String)> {
    let mut file = File::open(path)?;
    let mut sha = Sha256::new();
    let mut bytes = 0u64;
    loop {
        let count = file.read(buf)?;
        if count == 0 {
            break;
        }
        bytes += count as u64;
        sha.update(&buf[..count]);
    }
    Ok((bytes, crate::fs_util::hex_lower(&sha.finalize())))
}

fn name(path: &Path) -> &str {
    path.file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
}

pub fn is_media(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "jpg"
            | "jpeg"
            | "jpe"
            | "jfif"
            | "png"
            | "gif"
            | "webp"
            | "heic"
            | "heif"
            | "avif"
            | "bmp"
            | "tif"
            | "tiff"
            | "ico"
            | "jxl"
            | "mp4"
            | "mov"
            | "m4v"
            | "mpg"
            | "mpeg"
            | "mpe"
            | "mts"
            | "m2ts"
            | "m2t"
            | "mkv"
            | "avi"
            | "wmv"
            | "asf"
            | "webm"
            | "3gp"
            | "3g2"
            | "3gpp"
            | "mmv"
            | "mod"
            | "tod"
            | "vob"
            | "ogv"
            | "divx"
            | "flv"
            | "m4p"
            | "ts"
            | "dv"
            | "raw"
            | "dng"
            | "arw"
            | "srf"
            | "sr2"
            | "cr2"
            | "cr3"
            | "crw"
            | "nef"
            | "nrw"
            | "raf"
            | "rw2"
            | "orf"
            | "pef"
            | "srw"
            | "x3f"
            | "erf"
            | "dcr"
            | "kdc"
            | "mrw"
            | "3fr"
            | "iiq"
            | "fff"
            | "rwl"
    )
}

fn is_takeout_system_json(path: &Path) -> bool {
    let lower = name(path).to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "print-subscriptions.json"
            | "shared_album_comments.json"
            | "user-generated-memory-titles.json"
    )
}

fn scan(root: usize, base: &Path, issues: &mut BTreeSet<String>) -> Result<Vec<Entry>> {
    let mut files = Vec::new();
    let mut dirs = vec![PathBuf::new()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(base.join(&dir))? {
            let entry = entry?;
            let path = dir.join(entry.file_name());
            // Every component comes from a directory entry, never from untrusted JSON.
            if path.to_str().is_none() {
                issues.insert(format!("Unrepresentable filename in {}", dir.display()));
                continue;
            }
            let ty = entry.file_type()?;
            if ty.is_dir() {
                dirs.push(path);
            } else if ty.is_file() {
                files.push(Entry { root, path });
            } else {
                issues.insert(format!(
                    "Skipped symbolic link or special file: {}",
                    path.display()
                ));
            }
        }
    }
    Ok(files)
}

fn checked_roots(roots: &[PathBuf]) -> Result<Vec<PathBuf>> {
    ensure!(
        !roots.is_empty(),
        "Supply at least one extracted Google Photos directory"
    );
    let cwd = std::env::current_dir()?;
    let mut canonical = Vec::new();
    for input in roots {
        ensure!(!input.as_os_str().is_empty(), "Empty source root");
        let mut path = PathBuf::new();
        for part in cwd.join(input).components() {
            ensure!(
                part != Component::ParentDir,
                "Source roots must not contain '..'"
            );
            path.push(part.as_os_str());
            ensure!(
                !fs::symlink_metadata(&path)?.is_symlink(),
                "Symbolic link in source root: {}",
                path.display()
            );
        }
        ensure!(
            path.is_dir(),
            "Source root is not a directory: {}",
            path.display()
        );
        canonical.push(path.canonicalize()?);
    }
    canonical.sort();
    for pair in canonical.windows(2) {
        ensure!(
            !pair[1].starts_with(&pair[0]),
            "Duplicate or overlapping source roots"
        );
    }
    Ok(canonical)
}

fn photo_id(value: &Value) -> Option<String> {
    let url = value.get("url")?.as_str()?.split(['?', '#']).next()?;
    let tail = url.strip_prefix("https://photos.google.com/")?;
    let pieces: Vec<_> = tail.trim_end_matches('/').split('/').collect();
    let [.., "photo", id] = pieces.as_slice() else {
        return None;
    };
    (!id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
    .then(|| id.to_string())
}

fn timestamp(value: &Value, key: &str, path: &Path, issues: &mut BTreeSet<String>) -> Option<i64> {
    let field = value.get(key)?;
    let result = field
        .get("timestamp")
        .and_then(|s| s.as_i64().or_else(|| s.as_str()?.parse().ok()));
    if result.is_none() {
        issues.insert(format!("Invalid {key} in {}", path.display()));
    }
    result
}

fn simple_name(text: &str) -> bool {
    !text.is_empty()
        && !text.contains(['/', '\\'])
        && matches!(
            Path::new(text).components().collect::<Vec<_>>().as_slice(),
            [Component::Normal(_)]
        )
}

pub fn album_title<'a>(value: &'a Value, path: &Path) -> Option<&'a str> {
    if let Some(album) = value.get("albumData") {
        return album.get("title").and_then(Value::as_str);
    }
    let file = name(path).to_lowercase();
    let conventional = is_conventional_album_marker_name(&file);
    let album_fields = value.get("access").is_some() || value.get("dateRange").is_some();
    if (conventional || album_fields)
        && value.get("photoTakenTime").is_none()
        && value.get("url").is_none()
        && value.get("creationTime").is_none()
    {
        value.get("title").and_then(Value::as_str)
    } else {
        None
    }
}

pub fn is_conventional_album_marker_name(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "metadata.json"
            | "metadaten.json"
            | "métadonnées.json"
            | "metadatos.json"
            | "metadades.json"
            | "metadati.json"
            | "metadáta.json"
            | "метаданные.json"
            | "метаданни.json"
    )
}

fn strip_supplemental_suffix(base: &str) -> Option<&str> {
    let (before, after) = base.rsplit_once('.')?;
    if !after.is_empty() && "supplemental-metadata".starts_with(&after.to_ascii_lowercase()) {
        Some(before)
    } else {
        None
    }
}

// Collision sidecars put the numeric suffix after the extension or truncated
// supplemental marker: a.jpg(1).json, a.jpg.supplemental-metadata(1).json,
// a.jpg.suppl(1).json, or a.jpg.s(1).json.
fn numbered_name(base: &str) -> Option<String> {
    let (before, digits) = base.strip_suffix(')')?.rsplit_once('(')?;
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let before = strip_supplemental_suffix(before).unwrap_or(before);
    let (stem, extension) = before.rsplit_once('.')?;
    Some(format!("{stem}({digits}).{extension}"))
}

fn nfc_key(path: &Path) -> Option<String> {
    Some(path.to_str()?.nfc().collect())
}

fn lookup_media_path(
    candidate: &Path,
    media: &BTreeMap<PathBuf, Vec<Entry>>,
    media_nfc: &BTreeMap<String, Vec<PathBuf>>,
) -> Option<PathBuf> {
    if media.contains_key(candidate) {
        return Some(candidate.to_path_buf());
    }
    let key = nfc_key(candidate)?;
    let matches = media_nfc.get(&key)?;
    if matches.len() == 1 {
        return Some(matches[0].clone());
    }
    None
}

fn media_for_sidecar(
    path: &Path,
    json: &Value,
    media: &BTreeMap<PathBuf, Vec<Entry>>,
    media_nfc: &BTreeMap<String, Vec<PathBuf>>,
) -> Option<PathBuf> {
    let json_base = path.file_stem()?.to_str()?;
    let mut bases = vec![json_base];
    if let Some(before) = strip_supplemental_suffix(json_base) {
        bases.push(before);
    }
    // Match exact exported filenames in the same logical directory across all parts.
    let dir = path.parent()?;
    let mut exact = BTreeSet::new();
    for base in bases {
        for candidate in [Some(base.to_owned()), numbered_name(base)]
            .into_iter()
            .flatten()
        {
            if simple_name(&candidate)
                && let Some(found) = lookup_media_path(&dir.join(&candidate), media, media_nfc)
            {
                exact.insert(found);
            }
        }
    }
    if exact.len() == 1 {
        return exact.pop_first();
    }
    // A shortened JSON filename is evidence only when its prefix and embedded title agree.
    let title = json.get("title")?.as_str()?;
    let title_nfc: String = title.nfc().collect();
    let base_nfc: String = json_base.nfc().collect();
    if exact.is_empty()
        && simple_name(title)
        && base_nfc.len() >= 8
        && title_nfc.starts_with(&base_nfc)
        && let Some(found) = lookup_media_path(&dir.join(title), media, media_nfc)
    {
        return Some(found);
    }
    None
}

fn year_folder(dir: &Path) -> bool {
    let folder = name(dir).to_lowercase();
    let Some((prefix, year)) = folder.rsplit_once(' ') else {
        return false;
    };
    let numeric = year.len() == 4 && year.bytes().all(|v| v.is_ascii_digit());
    numeric
        && matches!(
            prefix,
            "photos from"
                | "photos de"
                | "fotos von"
                | "fotos aus"
                | "fotos de"
                | "foto del"
                | "foto di"
                | "фото за"
                | "photos from the year"
        )
}

fn hash_entries_parallel(
    roots: &[PathBuf],
    entries: &[(usize, PathBuf)],
) -> Result<BTreeMap<(usize, PathBuf), (u64, String)>> {
    if entries.is_empty() {
        return Ok(BTreeMap::new());
    }
    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4)
        .min(entries.len())
        .max(1);
    type HashShard = Vec<((usize, PathBuf), (u64, String))>;
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let shards: Mutex<Vec<HashShard>> = Mutex::new(Vec::new());
    let first_err: Mutex<Option<anyhow::Error>> = Mutex::new(None);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let mut buf = vec![0u8; 512 * 1024];
                let mut local = Vec::new();
                loop {
                    if first_err.lock().map(|g| g.is_some()).unwrap_or(true) {
                        break;
                    }
                    let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some((root_idx, rel)) = entries.get(idx) else {
                        break;
                    };
                    let full = roots[*root_idx].join(rel);
                    match media_hash_with_buf(&full, &mut buf)
                        .with_context(|| format!("Hash {}", rel.display()))
                    {
                        Ok(hashed) => local.push(((*root_idx, rel.clone()), hashed)),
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
                if !local.is_empty()
                    && let Ok(mut all) = shards.lock()
                {
                    all.push(local);
                }
            });
        }
    });

    if let Some(err) = first_err.into_inner().ok().flatten() {
        return Err(err);
    }
    let mut merged = BTreeMap::new();
    for shard in shards.into_inner().unwrap_or_default() {
        for (k, v) in shard {
            merged.insert(k, v);
        }
    }
    Ok(merged)
}

enum ParsedJsonEntry {
    Valid {
        file: Entry,
        value: Value,
        hash: String,
        bytes: u64,
    },
    InvalidJson(PathBuf),
}

fn read_and_parse_jsons_parallel(
    roots: &[PathBuf],
    jsons: &[Entry],
) -> Result<Vec<ParsedJsonEntry>> {
    if jsons.is_empty() {
        return Ok(Vec::new());
    }
    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4)
        .min(jsons.len())
        .max(1);
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let shards: Mutex<Vec<Vec<(usize, ParsedJsonEntry)>>> = Mutex::new(Vec::new());
    let first_err: Mutex<Option<anyhow::Error>> = Mutex::new(None);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let mut local = Vec::new();
                loop {
                    if first_err.lock().map(|g| g.is_some()).unwrap_or(true) {
                        break;
                    }
                    let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(file) = jsons.get(idx) else {
                        break;
                    };
                    let full = roots[file.root].join(&file.path);
                    match fs::read(&full).with_context(|| format!("Read {}", file.path.display())) {
                        Ok(data) => {
                            let parsed = match serde_json::from_slice::<Value>(&data) {
                                Ok(value) => ParsedJsonEntry::Valid {
                                    file: file.clone(),
                                    value,
                                    hash: crate::fs_util::hex_lower(&Sha256::digest(&data)),
                                    bytes: data.len() as u64,
                                },
                                Err(_) => ParsedJsonEntry::InvalidJson(file.path.clone()),
                            };
                            local.push((idx, parsed));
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
                if !local.is_empty()
                    && let Ok(mut all) = shards.lock()
                {
                    all.push(local);
                }
            });
        }
    });

    if let Some(err) = first_err.into_inner().ok().flatten() {
        return Err(err);
    }
    let mut flat: Vec<(usize, ParsedJsonEntry)> = shards
        .into_inner()
        .unwrap_or_default()
        .into_iter()
        .flatten()
        .collect();
    flat.sort_by_key(|(idx, _)| *idx);
    Ok(flat.into_iter().map(|(_, entry)| entry).collect())
}

pub fn inventory(roots: &[PathBuf]) -> Result<Inventory> {
    let roots = checked_roots(roots)?;
    let mut issues = BTreeSet::new();
    let mut media = BTreeMap::<PathBuf, Vec<Entry>>::new();
    let mut jsons = Vec::new();
    for (r, root) in roots.iter().enumerate() {
        for entry in
            scan(r, root, &mut issues).with_context(|| format!("Read {}", root.display()))?
        {
            if is_media(&entry.path) {
                media.entry(entry.path.clone()).or_default().push(entry);
            } else if entry
                .path
                .extension()
                .is_some_and(|s| s.eq_ignore_ascii_case("json"))
            {
                jsons.push(entry);
            } else if !matches!(
                name(&entry.path),
                ".DS_Store" | "archive_browser.html" | "desktop.ini" | "Thumbs.db"
            ) {
                issues.insert(format!(
                    "Unclassified export file: {}",
                    entry.path.display()
                ));
            }
        }
    }
    let mut media_nfc = BTreeMap::<String, Vec<PathBuf>>::new();
    for path in media.keys() {
        if let Some(key) = nfc_key(path) {
            media_nfc.entry(key).or_default().push(path.clone());
        }
    }
    jsons.sort();
    let mut by_media = BTreeMap::<PathBuf, Vec<Sidecar>>::new();
    let mut album_dirs = BTreeMap::<PathBuf, String>::new();
    let mut album_markers = BTreeMap::<PathBuf, Value>::new();
    let parsed_jsons = read_and_parse_jsons_parallel(&roots, &jsons)?;
    for parsed in parsed_jsons {
        let (file, value, hash, bytes) = match parsed {
            ParsedJsonEntry::Valid {
                file,
                value,
                hash,
                bytes,
            } => (file, value, hash, bytes),
            ParsedJsonEntry::InvalidJson(path) => {
                issues.insert(format!("Invalid JSON: {}", path.display()));
                continue;
            }
        };
        let path = &file.path;
        if !value.is_object() {
            if is_takeout_system_json(path) {
                continue;
            }
            issues.insert(format!("Expected JSON object: {}", path.display()));
            continue;
        }
        let matched_path = media_for_sidecar(path, &value, &media, &media_nfc);
        if matched_path.is_none()
            && let Some(title) = album_title(&value, path)
        {
            let dir = path
                .parent()
                .context("Album metadata has no directory")?
                .to_path_buf();
            if title.trim().is_empty() {
                issues.insert(format!(
                    "Untitled album in {} requires a destination album identity",
                    path.display()
                ));
            } else if dir.as_os_str().is_empty() {
                issues.insert(format!(
                    "Album marker outside an album directory: {}",
                    path.display()
                ));
            } else if let Some(prior) = album_dirs.insert(dir.clone(), title.to_owned())
                && prior != title
            {
                issues.insert(format!("Conflicting album titles in {}", dir.display()));
            }
            let original_marker = album_markers
                .entry(dir.clone())
                .or_insert_with(|| value.clone());
            if original_marker != &value {
                issues.insert(format!(
                    "Divergent album metadata for {} across export records",
                    dir.display()
                ));
            }
            continue;
        }
        let Some(media_path) = matched_path else {
            if is_takeout_system_json(path) {
                continue;
            }
            issues.insert(format!("Unrecognized or unpaired JSON: {}", path.display()));
            continue;
        };
        let times = ["photoTakenTime", "creationTime", "modificationTime"]
            .map(|key| timestamp(&value, key, path, &mut issues));
        by_media.entry(media_path).or_default().push(Sidecar {
            file,
            source_id: photo_id(&value),
            times,
            hash,
            bytes,
        });
    }

    let mut albums = BTreeMap::<String, BTreeSet<String>>::new();
    for (dir, title) in &album_dirs {
        if albums.insert(title.clone(), BTreeSet::new()).is_some() {
            issues.insert(format!(
                "Distinct album directories share title {title:?}, including {}",
                dir.display()
            ));
        }
    }

    // Hash all media entries in parallel before deterministic assembly.
    let hash_tasks: Vec<(usize, PathBuf)> = media
        .iter()
        .flat_map(|(path, entries)| entries.iter().map(move |e| (e.root, path.clone())))
        .collect();
    let media_hashes = hash_entries_parallel(&roots, &hash_tasks)?;

    let mut items = BTreeMap::<String, Item>::new();
    let mut hashes = BTreeMap::<String, (usize, bool)>::new();
    let mut album_versions = BTreeMap::<(String, String), String>::new();
    let mut stems_by_dir = BTreeMap::<PathBuf, BTreeSet<String>>::new();
    for path in media.keys() {
        if let (Some(parent), Some(stem)) = (
            path.parent(),
            path.file_stem()
                .and_then(|s| s.to_str())
                .map(str::to_lowercase),
        ) {
            stems_by_dir
                .entry(parent.to_path_buf())
                .or_default()
                .insert(stem);
        }
    }

    for (path, entries) in media {
        let metadata = by_media.remove(&path).unwrap_or_default();
        let parent = path.parent().context("Media has no parent directory")?;
        let album = album_dirs.get(parent);
        if album.is_none() && !parent.as_os_str().is_empty() && !year_folder(parent) {
            issues.insert(format!(
                "No album metadata or recognized library bucket for {}",
                parent.display()
            ));
        }
        let repeated_path = entries.len() > 1;
        for entry in entries {
            let own: Vec<_> = metadata
                .iter()
                .filter(|s| s.file.root == entry.root)
                .collect();
            // When the same logical path occurs in two parts, a lone sidecar
            // in a third part cannot distinguish those media occurrences.
            let ambiguous_part = repeated_path && own.is_empty() && !metadata.is_empty();
            let records: Vec<_> = if own.is_empty() {
                metadata.iter().collect()
            } else {
                own
            };
            let unique_meta: BTreeSet<_> = records.iter().map(|s| &s.hash).collect();
            let sidecar = if unique_meta.len() > 1 || ambiguous_part {
                issues.insert(format!(
                    "Ambiguous sidecars for {} in part {}",
                    path.display(),
                    entry.root
                ));
                None
            } else {
                records.first().copied()
            };
            let (bytes, hash) = media_hashes
                .get(&(entry.root, path.clone()))
                .cloned()
                .with_context(|| format!("Missing hash for {}", path.display()))?;
            let source_id = sidecar.and_then(|s| s.source_id.as_deref());
            if sidecar.is_none()
                && let Some(stem) = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .map(str::to_lowercase)
                && [
                    "-edited",
                    "-bearbeitet",
                    "-modifié",
                    "-modificato",
                    "-editado",
                ]
                .iter()
                .filter_map(|suffix| stem.strip_suffix(suffix))
                .any(|base| {
                    stems_by_dir
                        .get(parent)
                        .is_some_and(|dir_stems| dir_stems.contains(base))
                })
            {
                issues.insert(format!("Edited media {} has an apparent original but no metadata to establish membership", path.display()));
            }
            if let (Some(key), Some(title)) = (source_id, album) {
                let original = album_versions
                    .entry((title.clone(), key.to_owned()))
                    .or_insert_with(|| hash.clone());
                if original != &hash {
                    issues.insert(format!("Multiple byte renditions for Google photo {key} in album {title:?} require a membership decision"));
                }
            }
            let counts = hashes.entry(hash.clone()).or_default();
            counts.0 += 1;
            counts.1 |= source_id.is_none();
            let id = match source_id {
                Some(key) => format!("google:{key}:{hash}"),
                None => format!("sha256:{hash}"),
            };
            let copy = Copy {
                root: entry.root,
                media: path.clone(),
                metadata: sidecar.map(|s| s.file.path.clone()),
                metadata_root: sidecar
                    .and_then(|s| (s.file.root != entry.root).then_some(s.file.root)),
                metadata_bytes: sidecar.map(|s| s.bytes),
                metadata_sha256: sidecar.map(|s| s.hash.clone()),
            };
            let times = sidecar.map(|s| s.times).unwrap_or_default();
            let item = items.entry(id.clone()).or_insert_with(|| Item {
                id: id.clone(),
                filename: name(&path).to_owned(),
                sha256: hash,
                bytes,
                copies: vec![],
                capture_timestamp: times[0],
                google_created_timestamp: times[1],
                source_modified_timestamp: times[2],
            });
            for (known, incoming) in [
                &mut item.capture_timestamp,
                &mut item.google_created_timestamp,
                &mut item.source_modified_timestamp,
            ]
            .into_iter()
            .zip(times)
            {
                if known.is_some() && incoming.is_some() && *known != incoming {
                    issues.insert(format!("Conflicting timestamp for {}", item.id));
                } else if known.is_none() {
                    *known = incoming;
                }
            }
            item.copies.push(copy);
            if let Some(title) = album {
                albums.entry(title.clone()).or_default().insert(id);
            }
        }
    }
    for (hash, (count, unknown)) in hashes {
        if count > 1 && unknown {
            issues.insert(format!(
                "Ambiguous source identity for {count} copies with SHA-256 {hash}"
            ));
        }
    }
    if items.is_empty() && albums.is_empty() && issues.is_empty() {
        bail!("No photos or album metadata found in supplied roots");
    }
    Ok(Inventory {
        version: 1,
        full_snapshot: false,
        roots,
        items: items.into_values().collect(),
        albums: albums
            .into_iter()
            .map(|(title, ids)| Album {
                title,
                members: ids.into_iter().collect(),
            })
            .collect(),
        issues: issues.into_iter().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::TempDir;

    fn root() -> (TempDir, PathBuf) {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().canonicalize().unwrap();
        (tmp, path)
    }

    fn put(base: &Path, path: &str, data: &[u8]) {
        let dest = base.join(path);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::write(dest, data).unwrap();
    }

    fn meta(id: &str, title: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({"title":title,"url":format!("https://photos.google.com/lr/photo/{id}?v=1"),"photoTakenTime":{"timestamp":"-42"},"creationTime":{"timestamp":100},"modificationTime":{"timestamp":"13"}})).unwrap()
    }

    #[test]
    fn split_export_preserves_original_sidecar_and_empty_album() {
        let (_tmp, path) = root();
        let a = path.join("part1");
        let b = path.join("part2");
        put(&a, "summer/a.jpg", b"synthetic image");
        put(
            &b,
            "summer/a.jpg.supplemental-metadata.json",
            &meta("summer_pic", "a.jpg"),
        );
        put(
            &b,
            "summer/metadata.json",
            br#"{"title":"Summer / Holiday"}"#,
        );
        put(&b, "empty/metadaten.json", br#"{"title":"Empty"}"#);
        put(&a, "Photos from 2023/a.jpg", b"synthetic image");
        put(
            &a,
            "Photos from 2023/a.jpg.json",
            &meta("summer_pic", "a.jpg"),
        );
        let result = inventory(&[b.clone(), a.clone()]).unwrap();
        assert!(result.issues.is_empty(), "{:?}", result.issues);
        assert_eq!(result.roots, [a, b]);
        assert!(!result.full_snapshot);
        let item = &result.items[0];
        assert_eq!(result.items.len(), 1);
        assert_eq!(item.copies.len(), 2);
        assert_eq!(item.capture_timestamp, Some(-42));
        assert_eq!(item.google_created_timestamp, Some(100));
        assert_eq!(item.source_modified_timestamp, Some(13));
        let cross = item
            .copies
            .iter()
            .find(|c| c.media.starts_with("summer"))
            .unwrap();
        assert_eq!(cross.root, 0);
        assert_eq!(cross.metadata_root, Some(1));
        let source_meta = meta("summer_pic", "a.jpg");
        assert_eq!(cross.metadata_bytes, Some(source_meta.len() as u64));
        assert_eq!(
            cross.metadata_sha256,
            Some(crate::fs_util::hex_lower(&Sha256::digest(&source_meta)))
        );
        assert_eq!(
            cross.metadata.as_deref(),
            Some(Path::new("summer/a.jpg.supplemental-metadata.json"))
        );
        assert!(result.albums[0].members.is_empty());
        assert_eq!(result.albums[1].title, "Summer / Holiday");
        assert_eq!(result.albums[1].members, std::slice::from_ref(&item.id));
    }

    #[test]
    fn truncated_supplemental_numbered_sidecars_and_system_jsons_work() {
        let (_tmp, path) = root();
        put(&path, "Photos from 2024/long_name(1).jpg", b"img1");
        put(
            &path,
            "Photos from 2024/long_name.jpg.suppl(1).json",
            &meta("id_suppl1", "long_name(1).jpg"),
        );
        put(&path, "Photos from 2024/another(2).png", b"img2");
        put(
            &path,
            "Photos from 2024/another.png.S(2).json",
            &meta("id_s2", "another(2).png"),
        );
        put(&path, "print-subscriptions.json", br#"{"items":[]}"#);
        put(&path, "shared_album_comments.json", b"[]");
        put(
            &path,
            "user-generated-memory-titles.json",
            br#"{"titles":[]}"#,
        );
        let result = inventory(&[path]).unwrap();
        assert!(result.issues.is_empty(), "{:?}", result.issues);
        assert_eq!(result.items.len(), 2);
        assert!(
            result
                .items
                .iter()
                .all(|item| item.id.starts_with("google:"))
        );
    }

    #[test]
    fn stable_provider_items_and_renditions_survive_digest_collisions() {
        let (_tmp, path) = root();
        for (dir, file, side, key, bytes) in [
            ("one", "a.jpg", "a.jpg.json", "a", b"bytes".as_slice()),
            (
                "two",
                "same.jpg",
                "same.jpg.supplemental-metadata.json",
                "a",
                b"bytes",
            ),
            ("one", "a(1).jpg", "a.jpg(1).json", "b", b"bytes"),
            (
                "two",
                "a(2).jpg",
                "a.jpg.supplemental-metadata(2).json",
                "c",
                b"bytes",
            ),
            ("two", "a-edited.jpg", "a-edited.jpg.json", "a", b"edited"),
        ] {
            put(&path, &format!("{dir}/{file}"), bytes);
            put(&path, &format!("{dir}/{side}"), &meta(key, file));
            put(
                &path,
                &format!("{dir}/metadata.json"),
                serde_json::to_vec(&json!({"title":dir}))
                    .unwrap()
                    .as_slice(),
            );
        }
        let result = inventory(&[path]).unwrap();
        assert_eq!(result.issues.len(), 1);
        assert!(result.issues[0].contains("Multiple byte renditions"));
        assert_eq!(result.items.len(), 4);
        assert_eq!(result.albums[0].members.len(), 2);
        assert_eq!(result.albums[1].members.len(), 3);
        assert_eq!(
            result.items.iter().filter(|s| s.copies.len() == 2).count(),
            1
        );
    }

    #[test]
    fn ambiguous_metadata_and_unidentified_repeats_are_reported() {
        let (_tmp, path) = root();
        let media = path.join("a");
        let other = path.join("b");
        let third = path.join("c");
        put(&media, "a.jpg", b"duplicate");
        put(&other, "a.jpg.json", &meta("first", "a.jpg"));
        put(&third, "a.jpg.json", &meta("second", "a.jpg"));
        put(&media, "b.jpg", b"duplicate");
        put(&other, "orphan.jpg.json", &meta("orphan", "orphan.jpg"));
        put(&other, "unclassified.json", b"[]");
        let result = inventory(&[media, other, third]).unwrap();
        assert!(
            result
                .issues
                .iter()
                .any(|s| s.contains("Ambiguous sidecars"))
        );
        assert!(
            result
                .issues
                .iter()
                .any(|s| s.contains("Ambiguous source identity"))
        );
        assert!(result.issues.iter().any(|s| s.contains("orphan.jpg.json")));
        assert!(
            result
                .issues
                .iter()
                .any(|s| s.contains("unclassified.json"))
        );
    }

    #[test]
    fn shortened_sidecars_and_unrecognized_folders_do_not_invent_membership() {
        let (_tmp, path) = root();
        let year = path.join("Photos from 2025");
        put(&year, "a-filename.JPEG", b"bytes");
        put(
            &year,
            "a-filename.JPEG.supp.json",
            &meta("short", "a-filename.JPEG"),
        );
        put(&year, "a-longer-filename.png", b"more bytes");
        put(
            &year,
            "a-longer-file.json",
            &meta("long", "a-longer-filename.png"),
        );
        put(&year, "only-name.mp4", b"clip");
        put(
            &year,
            "only-name.mp4.supplemental-metadata.JSON",
            br#"{"title":"only-name.mp4"}"#,
        );
        put(&path, "arbitrary/other.mov", b"movie");
        let result = inventory(&[path]).unwrap();
        assert_eq!(
            result
                .items
                .iter()
                .filter(|item| item.id.starts_with("google:"))
                .count(),
            2
        );
        assert!(result.albums.is_empty());
        assert_eq!(result.issues.len(), 1);
        assert!(result.issues[0].contains("arbitrary"));
    }

    #[test]
    fn a_cross_part_sidecar_cannot_disambiguate_repeated_media_paths() {
        let (_tmp, path) = root();
        let a = path.join("part1");
        let b = path.join("part2");
        let c = path.join("part3");
        put(&a, "same.jpg", b"first");
        put(&b, "same.jpg", b"second");
        put(&c, "same.jpg.json", &meta("one", "same.jpg"));
        let result = inventory(&[a, b, c]).unwrap();
        assert_eq!(result.items.len(), 2);
        assert!(
            result
                .items
                .iter()
                .all(|item| item.id.starts_with("sha256:"))
        );
        assert_eq!(result.issues.len(), 2);
    }

    #[test]
    fn untitled_albums_require_distinct_resolutions_even_without_media() {
        let (_tmp, path) = root();
        put(&path, "folder1/metadata.json", br#"{"title":""}"#);
        put(&path, "folder2/metadata.json", br#"{"title":""}"#);
        let result = inventory(&[path]).unwrap();
        assert!(result.albums.is_empty());
        assert!(result.items.is_empty());
        assert_eq!(result.issues.len(), 2);
        assert!(result.issues.iter().all(|m| m.contains("Untitled album")));
        assert_ne!(result.issues[0], result.issues[1]);
    }

    #[test]
    fn different_album_records_with_equal_titles_block_membership() {
        let (_tmp, path) = root();
        let a = path.join("part1");
        let b = path.join("part2");
        put(
            &a,
            "shared/metadata.json",
            br#"{"title":"A", "description":"first"}"#,
        );
        put(
            &b,
            "shared/metadata.json",
            br#"{"title":"A", "description":"second"}"#,
        );
        put(&a, "shared/photo.jpg", b"bytes");
        let inv = inventory(&[a, b]).unwrap();
        assert_eq!(inv.issues.len(), 1);
        assert!(inv.issues[0].contains("Divergent album metadata"));
        assert_eq!(inv.items.len(), 1);
    }

    #[test]
    fn sidecarless_edited_variant_checks_same_directory_stems() {
        let (_tmp, path) = root();
        put(&path, "A/metadata.json", br#"{"title":"A"}"#);
        put(&path, "A/camera.heic", b"original bytes");
        put(
            &path,
            "A/camera.heic.supplemental-metadata.json",
            &meta("original", "camera.heic"),
        );
        put(&path, "A/camera-edited.jpg", b"edited bytes");
        put(&path, "Photos from 2023/other.heic", b"other");
        put(&path, "A/other-edited.jpg", b"cross dir independent");
        let inv = inventory(&[path]).unwrap();
        assert_eq!(inv.issues.len(), 1);
        assert!(inv.issues[0].contains("camera-edited.jpg"));
        assert_eq!(inv.items.len(), 4);
    }

    #[test]
    fn old_inventory_defaults_to_partial_without_sidecar_verification() {
        let old = serde_json::json!({"version":1,"roots":[],"albums":[],"issues":[],"items":[{"id":"test","filename":"a.jpg","sha256":"test","bytes":1,"capture_timestamp":null,"google_created_timestamp":null,"source_modified_timestamp":null,"copies":[{"root":0,"media":"a.jpg","metadata":"a.jpg.json"}]}]});
        let inv: Inventory = serde_json::from_value(old).unwrap();
        assert!(!inv.full_snapshot);
        assert_eq!(inv.items[0].copies[0].metadata_bytes, None);
        assert_eq!(inv.items[0].copies[0].metadata_sha256, None);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_and_relative_escapes_do_not_enter_the_inventory() {
        use std::os::unix::fs::symlink;
        let (_tmp, path) = root();
        let base = path.join("root");
        put(&base, "library.jpg", b"inside");
        put(&path, "outside/secret.jpg", b"unrelated");
        symlink(path.join("outside"), base.join("link")).unwrap();
        let result = inventory(std::slice::from_ref(&base)).unwrap();
        assert_eq!(result.items.len(), 1);
        assert!(result.issues.iter().any(|s| s.contains("symbolic link")));
        assert!(inventory(&[base.join("link")]).is_err());
        assert!(inventory(&[base.join("../outside")]).is_err());
    }
}
