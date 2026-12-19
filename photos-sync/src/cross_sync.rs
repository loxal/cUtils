// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use unicode_normalization::UnicodeNormalization;

use crate::fs_util::{read_external_json, valid_digest};
use crate::inventory::Inventory;
use crate::time_util::format_unix_iso8601_utc;

pub const DEFAULT_TIMESTAMP_TOLERANCE_SECS: i64 = 2;
pub const DEFAULT_MAX_UPLOAD_BATCH_FILES: usize = 20;
pub const DEFAULT_MAX_UPLOAD_BATCH_BYTES: u64 = 24 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    Photo,
    Video,
    #[default]
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MediaListFile {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    pub items: Vec<MediaRecord>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MediaRecord {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(default)]
    pub media_kind: MediaKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_timestamp: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contributor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_copy: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ref: Option<String>,
}

#[derive(Clone, Debug)]
pub struct CrossPlanOptions {
    pub timestamp_tolerance_secs: i64,
    pub max_upload_batch_files: usize,
    pub max_upload_batch_bytes: u64,
    pub include_reviewed_ids: BTreeSet<String>,
    pub skip_reviewed_ids: BTreeSet<String>,
}

impl Default for CrossPlanOptions {
    fn default() -> Self {
        Self {
            timestamp_tolerance_secs: DEFAULT_TIMESTAMP_TOLERANCE_SECS,
            max_upload_batch_files: DEFAULT_MAX_UPLOAD_BATCH_FILES,
            max_upload_batch_bytes: DEFAULT_MAX_UPLOAD_BATCH_BYTES,
            include_reviewed_ids: BTreeSet::new(),
            skip_reviewed_ids: BTreeSet::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct CrossPlanReport {
    pub version: u32,
    pub zero_deletions_guaranteed: bool,
    pub summary: CrossPlanSummary,
    pub source_duplicates_collapsed: Vec<CollapsedDuplicateGroup>,
    pub already_in_target_album: Vec<MatchedPlanItem>,
    pub add_existing_to_album: Vec<MatchedPlanItem>,
    pub restore_from_trash_and_add: Vec<MatchedPlanItem>,
    pub existing_add_by_date: Vec<DateAddBucket>,
    pub upload_missing: Vec<UploadPlanItem>,
    pub upload_batches: Vec<UploadBatch>,
    pub oversize_uploads: Vec<UploadPlanItem>,
    pub needs_review: Vec<ReviewPlanItem>,
    pub skipped_reviewed: Vec<ReviewPlanItem>,
    pub preserved_target_album_only: Vec<PreservedTargetItem>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CrossPlanSummary {
    pub raw_source_items: usize,
    pub collapsed_source_duplicates: usize,
    pub canonical_source_items: usize,
    pub target_album_items_before: usize,
    pub preserved_target_album_only: usize,
    pub already_in_target_album: usize,
    pub add_existing_to_album: usize,
    pub restore_from_trash_and_add: usize,
    pub upload_missing: usize,
    pub upload_missing_bytes: u64,
    pub upload_batch_count: usize,
    pub oversize_uploads: usize,
    pub needs_review: usize,
    pub skipped_reviewed: usize,
    pub expected_target_album_items_after: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct CollapsedDuplicateGroup {
    pub kept_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture_timestamp: Option<i64>,
    pub reason: String,
    pub collapsed_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MatchedPlanItem {
    pub source_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_filename: Option<String>,
    pub media_kind: MediaKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture_timestamp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture_iso_utc: Option<String>,
    pub target_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_filename: Option<String>,
    pub matched_by: String,
    pub timestamp_delta_secs: Option<i64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DateAddBucket {
    pub date_utc: String,
    pub count: usize,
    pub target_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct UploadPlanItem {
    pub source_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub master_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    pub media_kind: MediaKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture_timestamp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture_iso_utc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contributor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ref: Option<String>,
    pub promoted_from_review: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct UploadBatch {
    pub batch_index: usize,
    pub file_count: usize,
    pub total_bytes: u64,
    pub source_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ReviewPlanItem {
    pub source_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    pub media_kind: MediaKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture_timestamp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture_iso_utc: Option<String>,
    pub reason: String,
    pub conflicting_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PreservedTargetItem {
    pub target_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    pub media_kind: MediaKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture_timestamp: Option<i64>,
    pub action: String,
}

#[derive(Clone, Debug)]
struct NormalizedItem {
    raw: MediaRecord,
    kind: MediaKind,
    stem: String,
    sha256: Option<String>,
    preferred_copy: bool,
}

pub fn load_media_list(path: &Path) -> Result<MediaListFile> {
    let value: Value = read_external_json(path)?;
    let obj = value
        .as_object()
        .with_context(|| format!("expected JSON object in {}", path.display()))?;
    if obj.contains_key("roots") && obj.contains_key("albums") {
        let inv: Inventory = serde_json::from_value(value)
            .with_context(|| format!("parse inventory v1 from {}", path.display()))?;
        ensure!(inv.version == 1, "unsupported source inventory version");
        return Ok(media_list_from_inventory(&inv));
    }
    let list: MediaListFile = serde_json::from_value(value)
        .with_context(|| format!("parse cross-media-list-v1 from {}", path.display()))?;
    ensure!(
        list.version == 1,
        "unsupported cross-media-list version {}",
        list.version
    );
    Ok(list)
}

pub fn media_list_from_inventory(inv: &Inventory) -> MediaListFile {
    let mut items = Vec::with_capacity(inv.items.len());
    for item in &inv.items {
        let extracted_id = extract_provider_id(&item.id).unwrap_or_else(|| item.id.clone());
        let preferred = item.copies.iter().any(|c| {
            c.media
                .to_str()
                .is_some_and(|s| s.starts_with("Photos from "))
        });
        items.push(MediaRecord {
            id: extracted_id,
            master_id: None,
            filename: Some(item.filename.clone()),
            media_kind: infer_media_kind(MediaKind::Unknown, Some(&item.filename)),
            capture_timestamp: item.capture_timestamp,
            width: None,
            height: None,
            bytes: Some(item.bytes),
            sha256: Some(item.sha256.clone()),
            contributor: None,
            preferred_copy: Some(preferred),
            source_ref: Some(item.id.clone()),
        });
    }
    MediaListFile {
        version: 1,
        provider: Some("inventory-v1".into()),
        scope: Some("library".into()),
        items,
    }
}

fn extract_provider_id(raw_id: &str) -> Option<String> {
    let mut parts = raw_id.split(':');
    let prefix = parts.next()?;
    let key = parts.next()?;
    let digest = parts.next()?;
    if prefix == "google" && !key.is_empty() && valid_digest(digest) && parts.next().is_none() {
        Some(key.to_string())
    } else {
        None
    }
}

pub fn normalize_stem(filename: &str) -> String {
    let base = Path::new(filename)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(filename);
    let stem = match base.rsplit_once('.') {
        Some((s, ext)) if !s.is_empty() && ext.len() <= 12 => s,
        _ => base,
    };
    let mut norm: String = stem.nfc().collect::<String>().trim().to_ascii_lowercase();
    loop {
        if let Some(stripped) = norm.strip_suffix("_original") {
            norm = stripped.trim_end().to_string();
            continue;
        }
        if let Some(stripped) = norm.strip_suffix("-edited") {
            norm = stripped.trim_end().to_string();
            continue;
        }
        if let Some(stripped) = strip_copy_counter(&norm) {
            norm = stripped.to_string();
            continue;
        }
        break;
    }
    norm
}

fn strip_copy_counter(s: &str) -> Option<&str> {
    let inner = s.strip_suffix(')')?;
    let (prefix, num) = inner.rsplit_once('(')?;
    if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) {
        let trimmed = prefix.trim_end();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    None
}

pub fn infer_media_kind(kind: MediaKind, filename: Option<&str>) -> MediaKind {
    if kind != MediaKind::Unknown {
        return kind;
    }
    let Some(name) = filename else {
        return MediaKind::Unknown;
    };
    let ext = Path::new(name)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    match ext.as_str() {
        "mp4" | "mov" | "m4v" | "mpg" | "mpeg" | "mpe" | "mts" | "m2ts" | "m2t" | "mkv" | "avi"
        | "wmv" | "asf" | "webm" | "3gp" | "3g2" | "3gpp" | "mmv" | "mod" | "tod" | "vob"
        | "ogv" | "divx" | "flv" | "ts" | "dv" => MediaKind::Video,
        "jpg" | "jpeg" | "jpe" | "jfif" | "png" | "gif" | "webp" | "heic" | "heif" | "avif"
        | "bmp" | "tif" | "tiff" | "ico" | "jxl" | "raw" | "dng" | "arw" | "cr2" | "cr3"
        | "nef" | "orf" | "raf" | "rw2" | "pef" | "srw" => MediaKind::Photo,
        _ => MediaKind::Unknown,
    }
}

fn normalize_record(raw: MediaRecord) -> Result<NormalizedItem> {
    ensure!(!raw.id.is_empty(), "media record id must not be empty");
    let sha = match raw.sha256.as_deref() {
        Some(s) if !s.is_empty() => {
            let lower = s.to_ascii_lowercase();
            ensure!(valid_digest(&lower), "invalid sha256 digest for {}", raw.id);
            Some(lower)
        }
        _ => None,
    };
    let kind = infer_media_kind(raw.media_kind, raw.filename.as_deref());
    let stem = raw
        .filename
        .as_deref()
        .map(normalize_stem)
        .unwrap_or_default();
    let preferred_copy = raw.preferred_copy.unwrap_or(false);
    Ok(NormalizedItem {
        raw,
        kind,
        stem,
        sha256: sha,
        preferred_copy,
    })
}

fn quality_rank(item: &NormalizedItem) -> (u64, u64, std::cmp::Reverse<&str>) {
    let area = u64::from(item.raw.width.unwrap_or(0)) * u64::from(item.raw.height.unwrap_or(0));
    let bytes = item.raw.bytes.unwrap_or(0);
    (area, bytes, std::cmp::Reverse(item.raw.id.as_str()))
}

fn kinds_compatible(a: MediaKind, b: MediaKind) -> bool {
    a == b || a == MediaKind::Unknown || b == MediaKind::Unknown
}

fn format_iso(ts: Option<i64>) -> Option<String> {
    ts.and_then(|t| u64::try_from(t).ok())
        .map(format_unix_iso8601_utc)
}

fn deduplicate_source(
    items: Vec<NormalizedItem>,
) -> (Vec<NormalizedItem>, Vec<CollapsedDuplicateGroup>) {
    // Pass 1: collapse exact master_id duplicates.
    let mut by_master: BTreeMap<String, Vec<NormalizedItem>> = BTreeMap::new();
    let mut no_master: Vec<NormalizedItem> = Vec::new();
    for item in items {
        if let Some(master) = item.raw.master_id.as_ref().filter(|m| !m.is_empty()) {
            by_master.entry(master.clone()).or_default().push(item);
        } else {
            no_master.push(item);
        }
    }

    let mut collapsed_by_kept: BTreeMap<String, (Vec<String>, BTreeSet<&'static str>)> =
        BTreeMap::new();
    let mut after_master: Vec<NormalizedItem> = Vec::new();

    for (_, mut group) in by_master {
        group.sort_by(|a, b| quality_rank(b).cmp(&quality_rank(a)));
        let kept = group.remove(0);
        if !group.is_empty() {
            let entry = collapsed_by_kept
                .entry(kept.raw.id.clone())
                .or_insert_with(|| (Vec::new(), BTreeSet::new()));
            entry.1.insert("same_master_id");
            for dup in group {
                entry.0.push(dup.raw.id);
            }
        }
        after_master.push(kept);
    }
    after_master.extend(no_master);

    // Pass 2: collapse cross-device re-encodes with identical (capture_timestamp, normalized_stem, media_kind).
    let mut by_sig: BTreeMap<(i64, String, MediaKind), Vec<NormalizedItem>> = BTreeMap::new();
    let mut unkeyed: Vec<NormalizedItem> = Vec::new();
    for item in after_master {
        if let Some(ts) = item.raw.capture_timestamp
            && !item.stem.is_empty()
        {
            by_sig
                .entry((ts, item.stem.clone(), item.kind))
                .or_default()
                .push(item);
        } else {
            unkeyed.push(item);
        }
    }

    let mut canonical: Vec<NormalizedItem> = Vec::new();
    for (_, mut group) in by_sig {
        group.sort_by(|a, b| quality_rank(b).cmp(&quality_rank(a)));
        let kept = group.remove(0);
        if !group.is_empty() {
            let mut merged_ids = Vec::new();
            let mut merged_reasons = BTreeSet::new();
            merged_reasons.insert("same_timestamp_stem_and_kind");
            for dup in group {
                if let Some((prev_ids, prev_reasons)) = collapsed_by_kept.remove(&dup.raw.id) {
                    merged_ids.extend(prev_ids);
                    merged_reasons.extend(prev_reasons);
                }
                merged_ids.push(dup.raw.id);
            }
            let entry = collapsed_by_kept
                .entry(kept.raw.id.clone())
                .or_insert_with(|| (Vec::new(), BTreeSet::new()));
            entry.0.extend(merged_ids);
            entry.1.extend(merged_reasons);
        }
        canonical.push(kept);
    }
    canonical.extend(unkeyed);
    canonical.sort_by(|a, b| {
        a.raw
            .capture_timestamp
            .cmp(&b.raw.capture_timestamp)
            .then_with(|| a.raw.id.cmp(&b.raw.id))
    });

    let mut groups = Vec::new();
    for item in &canonical {
        if let Some((mut ids, reasons)) = collapsed_by_kept.remove(&item.raw.id) {
            ids.sort();
            ids.dedup();
            let reason = reasons.into_iter().collect::<Vec<_>>().join("+");
            groups.push(CollapsedDuplicateGroup {
                kept_id: item.raw.id.clone(),
                filename: item.raw.filename.clone(),
                capture_timestamp: item.raw.capture_timestamp,
                reason,
                collapsed_ids: ids,
            });
        }
    }
    (canonical, groups)
}

struct TargetIndex {
    items: Vec<NormalizedItem>,
    by_id: BTreeMap<String, Vec<usize>>,
    by_sha: BTreeMap<String, Vec<usize>>,
    by_ts: BTreeMap<i64, Vec<usize>>,
}

impl TargetIndex {
    fn build(items: Vec<NormalizedItem>) -> Self {
        let mut by_id: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut by_sha: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut by_ts: BTreeMap<i64, Vec<usize>> = BTreeMap::new();
        for (idx, item) in items.iter().enumerate() {
            by_id.entry(item.raw.id.clone()).or_default().push(idx);
            if let Some(sha) = &item.sha256 {
                by_sha.entry(sha.clone()).or_default().push(idx);
            }
            if let Some(ts) = item.raw.capture_timestamp {
                by_ts.entry(ts).or_default().push(idx);
            }
        }
        Self {
            items,
            by_id,
            by_sha,
            by_ts,
        }
    }

    fn pick_best(&self, indices: &[usize]) -> Option<usize> {
        indices.iter().copied().max_by(|&a, &b| {
            let ia = &self.items[a];
            let ib = &self.items[b];
            ia.preferred_copy
                .cmp(&ib.preferred_copy)
                .then_with(|| ia.raw.bytes.unwrap_or(0).cmp(&ib.raw.bytes.unwrap_or(0)))
                .then_with(|| ib.raw.id.cmp(&ia.raw.id))
        })
    }

    fn match_item(
        &self,
        src: &NormalizedItem,
        tolerance: i64,
        allow_nameless_ts_match: bool,
        ts_only_source_count: usize,
    ) -> Option<(usize, &'static str, Option<i64>)> {
        // 1. Exact SHA-256
        if let Some(sha) = &src.sha256
            && let Some(idxs) = self.by_sha.get(sha)
            && let Some(best) = self.pick_best(idxs)
        {
            let delta = src
                .raw
                .capture_timestamp
                .zip(self.items[best].raw.capture_timestamp)
                .map(|(s, t)| t - s);
            return Some((best, "exact_sha256", delta));
        }

        // 2. Exact provider ID
        if let Some(idxs) = self.by_id.get(&src.raw.id)
            && let Some(best) = self.pick_best(idxs)
        {
            let delta = src
                .raw
                .capture_timestamp
                .zip(self.items[best].raw.capture_timestamp)
                .map(|(s, t)| t - s);
            return Some((best, "exact_id", delta));
        }

        let ts = src.raw.capture_timestamp?;

        // 3. Timestamp within +-tolerance + matching normalized stem + compatible media kind
        if !src.stem.is_empty() {
            let mut candidates: Vec<(i64, usize)> = Vec::new();
            for delta in 0..=tolerance {
                for signed in if delta == 0 {
                    vec![0]
                } else {
                    vec![-delta, delta]
                } {
                    if let Some(idxs) = self.by_ts.get(&(ts + signed)) {
                        for &idx in idxs {
                            let cand = &self.items[idx];
                            if !cand.stem.is_empty()
                                && cand.stem == src.stem
                                && kinds_compatible(src.kind, cand.kind)
                            {
                                candidates.push((signed, idx));
                            }
                        }
                    }
                }
            }
            if !candidates.is_empty() {
                candidates.sort_by(|&(da, a), &(db, b)| {
                    da.abs()
                        .cmp(&db.abs())
                        .then_with(|| {
                            self.items[b]
                                .preferred_copy
                                .cmp(&self.items[a].preferred_copy)
                        })
                        .then_with(|| {
                            self.items[b]
                                .raw
                                .bytes
                                .unwrap_or(0)
                                .cmp(&self.items[a].raw.bytes.unwrap_or(0))
                        })
                        .then_with(|| self.items[a].raw.id.cmp(&self.items[b].raw.id))
                });
                let (delta, best) = candidates[0];
                return Some((best, "timestamp_and_stem", Some(delta)));
            }
        }

        // 4. Target observation without filename (e.g., web album/timeline scrape): match exact timestamp +-1s + media kind
        if allow_nameless_ts_match && ts_only_source_count == 1 {
            let nameless_tol = tolerance.min(1);
            let mut candidates: Vec<(i64, usize)> = Vec::new();
            for delta in 0..=nameless_tol {
                for signed in if delta == 0 {
                    vec![0]
                } else {
                    vec![-delta, delta]
                } {
                    if let Some(idxs) = self.by_ts.get(&(ts + signed)) {
                        for &idx in idxs {
                            let cand = &self.items[idx];
                            if cand.stem.is_empty() && kinds_compatible(src.kind, cand.kind) {
                                candidates.push((signed, idx));
                            }
                        }
                    }
                }
            }
            if !candidates.is_empty() {
                candidates.sort_by(|&(da, a), &(db, b)| {
                    da.abs()
                        .cmp(&db.abs())
                        .then_with(|| {
                            self.items[b]
                                .preferred_copy
                                .cmp(&self.items[a].preferred_copy)
                        })
                        .then_with(|| self.items[a].raw.id.cmp(&self.items[b].raw.id))
                });
                let (delta, best) = candidates[0];
                return Some((best, "timestamp_and_kind_nameless_target", Some(delta)));
            }
        }

        None
    }

    fn same_second_conflicts(&self, src: &NormalizedItem) -> Vec<String> {
        let Some(ts) = src.raw.capture_timestamp else {
            return Vec::new();
        };
        let mut out = BTreeSet::new();
        if let Some(idxs) = self.by_ts.get(&ts) {
            for &idx in idxs {
                out.insert(self.items[idx].raw.id.clone());
            }
        }
        out.into_iter().collect()
    }

    fn timezone_shift_conflicts(&self, src: &NormalizedItem) -> Vec<String> {
        let Some(ts) = src.raw.capture_timestamp else {
            return Vec::new();
        };
        if src.stem.is_empty() {
            return Vec::new();
        }
        let mut out = BTreeSet::new();
        for hours in -12i64..=12i64 {
            if hours == 0 {
                continue;
            }
            for jitter in -1i64..=1i64 {
                if let Some(idxs) = self.by_ts.get(&(ts + hours * 3600 + jitter)) {
                    for &idx in idxs {
                        let cand = &self.items[idx];
                        if cand.stem == src.stem && kinds_compatible(src.kind, cand.kind) {
                            out.insert(cand.raw.id.clone());
                        }
                    }
                }
            }
        }
        out.into_iter().collect()
    }
}

pub fn compute_cross_plan(
    source: &MediaListFile,
    target_album: &MediaListFile,
    target_libraries: &[MediaListFile],
    target_trash: &[MediaListFile],
    opts: &CrossPlanOptions,
) -> Result<CrossPlanReport> {
    ensure!(
        opts.timestamp_tolerance_secs >= 0 && opts.timestamp_tolerance_secs <= 60,
        "timestamp tolerance must be between 0 and 60 seconds"
    );
    ensure!(
        opts.max_upload_batch_files >= 1,
        "max upload batch files must be at least 1"
    );
    ensure!(
        opts.max_upload_batch_bytes >= 1,
        "max upload batch bytes must be at least 1"
    );
    let overlap: Vec<&String> = opts
        .include_reviewed_ids
        .intersection(&opts.skip_reviewed_ids)
        .collect();
    if !overlap.is_empty() {
        bail!("cannot both include and skip reviewed id(s): {:?}", overlap);
    }

    let raw_source_items = source.items.len();
    let norm_source: Vec<NormalizedItem> = source
        .items
        .iter()
        .cloned()
        .map(normalize_record)
        .collect::<Result<Vec<_>>>()?;
    let (canonical, source_duplicates_collapsed) = deduplicate_source(norm_source);
    let collapsed_source_duplicates = raw_source_items.saturating_sub(canonical.len());

    let norm_album: Vec<NormalizedItem> = target_album
        .items
        .iter()
        .cloned()
        .map(normalize_record)
        .collect::<Result<Vec<_>>>()?;
    let album_index = TargetIndex::build(norm_album);

    let mut lib_items = Vec::new();
    for lib in target_libraries {
        for rec in &lib.items {
            lib_items.push(normalize_record(rec.clone())?);
        }
    }
    let library_index = TargetIndex::build(lib_items);

    let mut trash_items = Vec::new();
    for tr in target_trash {
        for rec in &tr.items {
            trash_items.push(normalize_record(rec.clone())?);
        }
    }
    let trash_index = TargetIndex::build(trash_items);

    // Count canonical source items per exact capture second so nameless-target matching stays unambiguous.
    let mut source_by_ts: BTreeMap<i64, Vec<usize>> = BTreeMap::new();
    for (idx, item) in canonical.iter().enumerate() {
        if let Some(ts) = item.raw.capture_timestamp {
            source_by_ts.entry(ts).or_default().push(idx);
        }
    }

    let mut matched_album_indices: BTreeSet<usize> = BTreeSet::new();
    let mut matched_source_indices: BTreeSet<usize> = BTreeSet::new();
    let mut already_in_target_album: Vec<MatchedPlanItem> = Vec::new();
    let mut add_existing_to_album: Vec<MatchedPlanItem> = Vec::new();
    let mut restore_from_trash_and_add: Vec<MatchedPlanItem> = Vec::new();
    let mut remaining_indices: Vec<usize> = Vec::new();

    for (idx, src) in canonical.iter().enumerate() {
        let same_ts_count = src
            .raw
            .capture_timestamp
            .and_then(|ts| source_by_ts.get(&ts))
            .map_or(1, Vec::len);

        // First check target album directly (preferring stem-backed matches, or nameless UI matches when unambiguous).
        if let Some((alb_idx, matched_by, delta)) =
            album_index.match_item(src, opts.timestamp_tolerance_secs, true, same_ts_count)
        {
            matched_album_indices.insert(alb_idx);
            matched_source_indices.insert(idx);
            let target = &album_index.items[alb_idx];
            already_in_target_album.push(MatchedPlanItem {
                source_id: src.raw.id.clone(),
                source_filename: src.raw.filename.clone(),
                media_kind: src.kind,
                capture_timestamp: src.raw.capture_timestamp,
                capture_iso_utc: format_iso(src.raw.capture_timestamp),
                target_id: target.raw.id.clone(),
                target_filename: target.raw.filename.clone(),
                matched_by: matched_by.into(),
                timestamp_delta_secs: delta,
            });
            continue;
        }

        // Next check target libraries (existing library items => add to album without uploading).
        if let Some((lib_idx, matched_by, delta)) =
            library_index.match_item(src, opts.timestamp_tolerance_secs, true, same_ts_count)
        {
            // Also check if this matched target library item is already in the target album via exact timestamp + kind
            // (covers e.g. a photo with a different stem in the source that matched an already-in-album item).
            let target = &library_index.items[lib_idx];
            let mut in_album_already = None;
            if let Some(idxs) = album_index.by_id.get(&target.raw.id)
                && let Some(alb_idx) = album_index.pick_best(idxs)
            {
                in_album_already = Some((alb_idx, "library_id_in_target_album", Some(0)));
            } else if let Some(ts) = target.raw.capture_timestamp
                && let Some(idxs) = album_index.by_ts.get(&ts)
            {
                for &alb_idx in idxs {
                    let alb = &album_index.items[alb_idx];
                    if alb.stem.is_empty() && kinds_compatible(target.kind, alb.kind) {
                        in_album_already =
                            Some((alb_idx, "library_timestamp_in_target_album", Some(0)));
                        break;
                    }
                }
            }

            matched_source_indices.insert(idx);
            if let Some((alb_idx, alb_reason, alb_delta)) = in_album_already {
                matched_album_indices.insert(alb_idx);
                let alb = &album_index.items[alb_idx];
                already_in_target_album.push(MatchedPlanItem {
                    source_id: src.raw.id.clone(),
                    source_filename: src.raw.filename.clone(),
                    media_kind: src.kind,
                    capture_timestamp: src.raw.capture_timestamp,
                    capture_iso_utc: format_iso(src.raw.capture_timestamp),
                    target_id: alb.raw.id.clone(),
                    target_filename: target.raw.filename.clone(),
                    matched_by: alb_reason.into(),
                    timestamp_delta_secs: alb_delta,
                });
            } else {
                add_existing_to_album.push(MatchedPlanItem {
                    source_id: src.raw.id.clone(),
                    source_filename: src.raw.filename.clone(),
                    media_kind: src.kind,
                    capture_timestamp: src.raw.capture_timestamp,
                    capture_iso_utc: format_iso(src.raw.capture_timestamp),
                    target_id: target.raw.id.clone(),
                    target_filename: target.raw.filename.clone(),
                    matched_by: matched_by.into(),
                    timestamp_delta_secs: delta,
                });
            }
            continue;
        }

        // Next check optional target trash/bin lists so recoverable originals can be restored instead of re-uploaded.
        if let Some((tr_idx, matched_by, delta)) =
            trash_index.match_item(src, opts.timestamp_tolerance_secs, true, same_ts_count)
        {
            matched_source_indices.insert(idx);
            let target = &trash_index.items[tr_idx];
            restore_from_trash_and_add.push(MatchedPlanItem {
                source_id: src.raw.id.clone(),
                source_filename: src.raw.filename.clone(),
                media_kind: src.kind,
                capture_timestamp: src.raw.capture_timestamp,
                capture_iso_utc: format_iso(src.raw.capture_timestamp),
                target_id: target.raw.id.clone(),
                target_filename: target.raw.filename.clone(),
                matched_by: format!("trash:{matched_by}"),
                timestamp_delta_secs: delta,
            });
            continue;
        }

        remaining_indices.push(idx);
    }

    // Deduplicate add_existing_to_album and restore_from_trash_and_add by target_id.
    let mut seen_target_adds = BTreeSet::new();
    add_existing_to_album.retain(|item| seen_target_adds.insert(item.target_id.clone()));
    let mut seen_trash_restores = BTreeSet::new();
    restore_from_trash_and_add.retain(|item| seen_trash_restores.insert(item.target_id.clone()));
    restore_from_trash_and_add.sort_by(|a, b| {
        a.capture_timestamp
            .cmp(&b.capture_timestamp)
            .then_with(|| a.target_id.cmp(&b.target_id))
    });

    // Sort add_existing_to_album newest-first (matches typical web picker timeline order).
    add_existing_to_album.sort_by(|a, b| {
        b.capture_timestamp
            .cmp(&a.capture_timestamp)
            .then_with(|| a.target_id.cmp(&b.target_id))
    });

    let mut date_buckets_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for item in &add_existing_to_album {
        let day = item
            .capture_iso_utc
            .as_deref()
            .and_then(|iso| iso.get(..10))
            .unwrap_or("unknown")
            .to_string();
        date_buckets_map
            .entry(day)
            .or_default()
            .push(item.target_id.clone());
    }
    let existing_add_by_date: Vec<DateAddBucket> = date_buckets_map
        .into_iter()
        .rev()
        .map(|(date_utc, target_ids)| DateAddBucket {
            date_utc,
            count: target_ids.len(),
            target_ids,
        })
        .collect();

    // Stage 4: Classify remaining source items into upload_missing vs needs_review (fail-closed zero-duplicate guard).
    let mut upload_missing: Vec<UploadPlanItem> = Vec::new();
    let mut needs_review: Vec<ReviewPlanItem> = Vec::new();
    let mut skipped_reviewed: Vec<ReviewPlanItem> = Vec::new();

    for idx in remaining_indices {
        let src = &canonical[idx];
        let mut review_reason: Option<&'static str> = None;
        let mut conflicts: Vec<String> = Vec::new();

        if let Some(ts) = src.raw.capture_timestamp
            && let Some(peers) = source_by_ts.get(&ts)
        {
            let matched_peers: Vec<String> = peers
                .iter()
                .copied()
                .filter(|&p| p != idx && matched_source_indices.contains(&p))
                .map(|p| canonical[p].raw.id.clone())
                .collect();
            if !matched_peers.is_empty() {
                review_reason = Some("same_second_variant_of_matched_source");
                conflicts = matched_peers;
            }
        }

        if review_reason.is_none() {
            let same_sec = library_index.same_second_conflicts(src);
            if !same_sec.is_empty() {
                review_reason = Some("same_second_different_item_in_target_library");
                conflicts = same_sec;
            }
        }

        if review_reason.is_none() {
            let tz_hits = library_index.timezone_shift_conflicts(src);
            if !tz_hits.is_empty() {
                review_reason = Some("timezone_shifted_stem_in_target_library");
                conflicts = tz_hits;
            }
        }

        if let Some(reason) = review_reason {
            if opts.include_reviewed_ids.contains(&src.raw.id) {
                upload_missing.push(to_upload_item(src, true));
            } else if opts.skip_reviewed_ids.contains(&src.raw.id) {
                skipped_reviewed.push(ReviewPlanItem {
                    source_id: src.raw.id.clone(),
                    filename: src.raw.filename.clone(),
                    media_kind: src.kind,
                    capture_timestamp: src.raw.capture_timestamp,
                    capture_iso_utc: format_iso(src.raw.capture_timestamp),
                    reason: reason.into(),
                    conflicting_ids: conflicts,
                });
            } else {
                needs_review.push(ReviewPlanItem {
                    source_id: src.raw.id.clone(),
                    filename: src.raw.filename.clone(),
                    media_kind: src.kind,
                    capture_timestamp: src.raw.capture_timestamp,
                    capture_iso_utc: format_iso(src.raw.capture_timestamp),
                    reason: reason.into(),
                    conflicting_ids: conflicts,
                });
            }
        } else if opts.skip_reviewed_ids.contains(&src.raw.id) {
            skipped_reviewed.push(ReviewPlanItem {
                source_id: src.raw.id.clone(),
                filename: src.raw.filename.clone(),
                media_kind: src.kind,
                capture_timestamp: src.raw.capture_timestamp,
                capture_iso_utc: format_iso(src.raw.capture_timestamp),
                reason: "explicitly_skipped".into(),
                conflicting_ids: Vec::new(),
            });
        } else {
            upload_missing.push(to_upload_item(src, false));
        }
    }

    upload_missing.sort_by(|a, b| {
        a.capture_timestamp
            .cmp(&b.capture_timestamp)
            .then_with(|| a.source_id.cmp(&b.source_id))
    });

    // Pack upload_missing into size- and count-bounded batches.
    let mut upload_batches: Vec<UploadBatch> = Vec::new();
    let mut oversize_uploads: Vec<UploadPlanItem> = Vec::new();
    let mut cur_ids: Vec<String> = Vec::new();
    let mut cur_bytes: u64 = 0;

    for item in &upload_missing {
        let size = item.bytes.unwrap_or(0);
        if size > opts.max_upload_batch_bytes {
            oversize_uploads.push(item.clone());
            continue;
        }
        let would_exceed_count = cur_ids.len() >= opts.max_upload_batch_files;
        let would_exceed_bytes =
            !cur_ids.is_empty() && cur_bytes.saturating_add(size) > opts.max_upload_batch_bytes;
        if would_exceed_count || would_exceed_bytes {
            upload_batches.push(UploadBatch {
                batch_index: upload_batches.len() + 1,
                file_count: cur_ids.len(),
                total_bytes: cur_bytes,
                source_ids: std::mem::take(&mut cur_ids),
            });
            cur_bytes = 0;
        }
        cur_ids.push(item.source_id.clone());
        cur_bytes = cur_bytes.saturating_add(size);
    }
    if !cur_ids.is_empty() {
        upload_batches.push(UploadBatch {
            batch_index: upload_batches.len() + 1,
            file_count: cur_ids.len(),
            total_bytes: cur_bytes,
            source_ids: cur_ids,
        });
    }

    let preserved_target_album_only: Vec<PreservedTargetItem> = album_index
        .items
        .iter()
        .enumerate()
        .filter(|(idx, _)| !matched_album_indices.contains(idx))
        .map(|(_, item)| PreservedTargetItem {
            target_id: item.raw.id.clone(),
            filename: item.raw.filename.clone(),
            media_kind: item.kind,
            capture_timestamp: item.raw.capture_timestamp,
            action: "preserve".into(),
        })
        .collect();

    let upload_missing_bytes: u64 = upload_missing.iter().map(|i| i.bytes.unwrap_or(0)).sum();
    let target_album_items_before = album_index.items.len();
    let expected_target_album_items_after = target_album_items_before
        + add_existing_to_album.len()
        + restore_from_trash_and_add.len()
        + upload_missing.len();

    let summary = CrossPlanSummary {
        raw_source_items,
        collapsed_source_duplicates,
        canonical_source_items: canonical.len(),
        target_album_items_before,
        preserved_target_album_only: preserved_target_album_only.len(),
        already_in_target_album: already_in_target_album.len(),
        add_existing_to_album: add_existing_to_album.len(),
        restore_from_trash_and_add: restore_from_trash_and_add.len(),
        upload_missing: upload_missing.len(),
        upload_missing_bytes,
        upload_batch_count: upload_batches.len(),
        oversize_uploads: oversize_uploads.len(),
        needs_review: needs_review.len(),
        skipped_reviewed: skipped_reviewed.len(),
        expected_target_album_items_after,
    };

    Ok(CrossPlanReport {
        version: 1,
        zero_deletions_guaranteed: true,
        summary,
        source_duplicates_collapsed,
        already_in_target_album,
        add_existing_to_album,
        restore_from_trash_and_add,
        existing_add_by_date,
        upload_missing,
        upload_batches,
        oversize_uploads,
        needs_review,
        skipped_reviewed,
        preserved_target_album_only,
    })
}

fn to_upload_item(src: &NormalizedItem, promoted_from_review: bool) -> UploadPlanItem {
    UploadPlanItem {
        source_id: src.raw.id.clone(),
        master_id: src.raw.master_id.clone(),
        filename: src.raw.filename.clone(),
        media_kind: src.kind,
        capture_timestamp: src.raw.capture_timestamp,
        capture_iso_utc: format_iso(src.raw.capture_timestamp),
        width: src.raw.width,
        height: src.raw.height,
        bytes: src.raw.bytes,
        contributor: src.raw.contributor.clone(),
        source_ref: src.raw.source_ref.clone(),
        promoted_from_review,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(
        id: &str,
        master_id: Option<&str>,
        filename: Option<&str>,
        kind: MediaKind,
        ts: Option<i64>,
        dims: Option<(u32, u32)>,
        bytes: Option<u64>,
    ) -> MediaRecord {
        MediaRecord {
            id: id.into(),
            master_id: master_id.map(Into::into),
            filename: filename.map(Into::into),
            media_kind: kind,
            capture_timestamp: ts,
            width: dims.map(|d| d.0),
            height: dims.map(|d| d.1),
            bytes,
            sha256: None,
            contributor: None,
            preferred_copy: None,
            source_ref: None,
        }
    }

    #[test]
    fn normalizes_stems_across_original_edited_and_copy_suffixes() {
        assert_eq!(normalize_stem("IMG_0903_Original.HEIC"), "img_0903");
        assert_eq!(normalize_stem("IMG_0903-edited.jpg"), "img_0903");
        assert_eq!(normalize_stem("IMG_0903 (1).JPEG"), "img_0903");
        assert_eq!(normalize_stem("photo_01(2)_Original.png"), "photo_01");
    }

    #[test]
    fn collapses_master_and_cross_device_reencode_duplicates() {
        let source = MediaListFile {
            version: 1,
            provider: Some("source".into()),
            scope: Some("album".into()),
            items: vec![
                // Same master_id
                rec(
                    "s1",
                    Some("M1"),
                    Some("IMG_0001.HEIC"),
                    MediaKind::Photo,
                    Some(1_700_000_000),
                    Some((2048, 1536)),
                    Some(500_000),
                ),
                rec(
                    "s2",
                    Some("M1"),
                    Some("IMG_0001.HEIC"),
                    MediaKind::Photo,
                    Some(1_700_000_000),
                    Some((2048, 1536)),
                    Some(500_000),
                ),
                // Different master_id, 1px re-encode difference (2049x1537 vs 2048x1536)
                rec(
                    "s3",
                    Some("M2"),
                    Some("IMG_0001.HEIC"),
                    MediaKind::Photo,
                    Some(1_700_000_000),
                    Some((2049, 1537)),
                    Some(520_000),
                ),
            ],
        };
        let empty = MediaListFile {
            version: 1,
            provider: None,
            scope: None,
            items: vec![],
        };
        let report =
            compute_cross_plan(&source, &empty, &[], &[], &CrossPlanOptions::default()).unwrap();
        assert_eq!(report.summary.raw_source_items, 3);
        assert_eq!(report.summary.collapsed_source_duplicates, 2);
        assert_eq!(report.summary.canonical_source_items, 1);
        assert_eq!(report.upload_missing[0].source_id, "s3");
        assert_eq!(report.source_duplicates_collapsed.len(), 1);
        assert_eq!(
            report.source_duplicates_collapsed[0].collapsed_ids,
            vec!["s1".to_string(), "s2".to_string()]
        );
    }

    #[test]
    fn classifies_existing_album_library_review_missing_and_preserves_target_only() {
        let source = MediaListFile {
            version: 1,
            provider: None,
            scope: None,
            items: vec![
                // Already in target album (nameless target observation)
                rec(
                    "a1",
                    None,
                    Some("IMG_0100_Original.HEIC"),
                    MediaKind::Photo,
                    Some(1_700_000_100),
                    Some((2048, 1536)),
                    Some(600_000),
                ),
                // Already in target library (not yet in album)
                rec(
                    "a2",
                    None,
                    Some("IMG_0200.HEIC"),
                    MediaKind::Photo,
                    Some(1_700_000_200),
                    Some((2048, 1536)),
                    Some(700_000),
                ),
                // Same-second edited variant of a2 => must route to needs_review!
                rec(
                    "a2_edit",
                    None,
                    Some("IMG_9999.JPG"),
                    MediaKind::Photo,
                    Some(1_700_000_200),
                    Some((1400, 1400)),
                    Some(350_000),
                ),
                // Truly missing => upload_missing
                rec(
                    "a3",
                    None,
                    Some("IMG_0300.HEIC"),
                    MediaKind::Photo,
                    Some(1_700_000_300),
                    Some((2048, 1536)),
                    Some(800_000),
                ),
                // Recent video matched only in live nameless library scrape
                rec(
                    "a4",
                    None,
                    Some("IMG_0400.mp4"),
                    MediaKind::Video,
                    Some(1_700_000_400),
                    Some((1280, 720)),
                    Some(5_000_000),
                ),
            ],
        };
        let target_album = MediaListFile {
            version: 1,
            provider: None,
            scope: None,
            items: vec![
                rec(
                    "t_alb_1",
                    None,
                    None,
                    MediaKind::Photo,
                    Some(1_700_000_100),
                    None,
                    None,
                ),
                rec(
                    "t_alb_only",
                    None,
                    None,
                    MediaKind::Photo,
                    Some(1_600_000_000),
                    None,
                    None,
                ),
            ],
        };
        let target_lib_baseline = MediaListFile {
            version: 1,
            provider: None,
            scope: None,
            items: vec![rec(
                "t_lib_2",
                None,
                Some("IMG_0200.HEIC"),
                MediaKind::Photo,
                Some(1_700_000_200),
                None,
                Some(3_000_000),
            )],
        };
        let target_lib_recent = MediaListFile {
            version: 1,
            provider: None,
            scope: None,
            items: vec![rec(
                "t_lib_4",
                None,
                None,
                MediaKind::Video,
                Some(1_700_000_400),
                None,
                None,
            )],
        };

        let report = compute_cross_plan(
            &source,
            &target_album,
            &[target_lib_baseline, target_lib_recent],
            &[],
            &CrossPlanOptions::default(),
        )
        .unwrap();

        assert!(report.zero_deletions_guaranteed);
        assert_eq!(report.summary.already_in_target_album, 1);
        assert_eq!(report.summary.add_existing_to_album, 2);
        assert_eq!(report.summary.upload_missing, 1);
        assert_eq!(report.summary.needs_review, 1);
        assert_eq!(report.summary.preserved_target_album_only, 1);
        assert_eq!(
            report.preserved_target_album_only[0].target_id,
            "t_alb_only"
        );
        assert_eq!(report.needs_review[0].source_id, "a2_edit");
        assert_eq!(
            report.needs_review[0].reason,
            "same_second_variant_of_matched_source"
        );
        assert_eq!(report.upload_missing[0].source_id, "a3");
        assert_eq!(report.upload_batches.len(), 1);
        assert_eq!(report.upload_batches[0].source_ids, vec!["a3".to_string()]);
    }

    #[test]
    fn packs_upload_batches_within_file_and_byte_limits_and_flags_oversize() {
        let source = MediaListFile {
            version: 1,
            provider: None,
            scope: None,
            items: vec![
                rec(
                    "u1",
                    None,
                    Some("p1.jpg"),
                    MediaKind::Photo,
                    Some(100),
                    None,
                    Some(6_000_000),
                ),
                rec(
                    "u2",
                    None,
                    Some("p2.jpg"),
                    MediaKind::Photo,
                    Some(200),
                    None,
                    Some(6_000_000),
                ),
                rec(
                    "u3",
                    None,
                    Some("p3.jpg"),
                    MediaKind::Photo,
                    Some(300),
                    None,
                    Some(6_000_000),
                ),
                rec(
                    "u4",
                    None,
                    Some("huge.mp4"),
                    MediaKind::Video,
                    Some(400),
                    None,
                    Some(30_000_000),
                ),
            ],
        };
        let empty = MediaListFile {
            version: 1,
            provider: None,
            scope: None,
            items: vec![],
        };
        let opts = CrossPlanOptions {
            max_upload_batch_files: 2,
            max_upload_batch_bytes: 10_000_000,
            ..Default::default()
        };
        let report = compute_cross_plan(&source, &empty, &[], &[], &opts).unwrap();
        assert_eq!(report.upload_batches.len(), 3);
        assert_eq!(report.oversize_uploads.len(), 1);
        assert_eq!(report.oversize_uploads[0].source_id, "u4");
    }

    #[test]
    fn review_override_flags_promote_or_skip_deterministically() {
        let source = MediaListFile {
            version: 1,
            provider: None,
            scope: None,
            items: vec![
                rec(
                    "orig",
                    None,
                    Some("IMG_0010.HEIC"),
                    MediaKind::Photo,
                    Some(1_700_000_500),
                    None,
                    Some(500_000),
                ),
                rec(
                    "edit",
                    None,
                    Some("IMG_9010.JPG"),
                    MediaKind::Photo,
                    Some(1_700_000_500),
                    None,
                    Some(300_000),
                ),
            ],
        };
        let empty = MediaListFile {
            version: 1,
            provider: None,
            scope: None,
            items: vec![],
        };
        let lib = MediaListFile {
            version: 1,
            provider: None,
            scope: None,
            items: vec![rec(
                "lib_orig",
                None,
                Some("IMG_0010.HEIC"),
                MediaKind::Photo,
                Some(1_700_000_500),
                None,
                Some(2_000_000),
            )],
        };
        let mut skip_opts = CrossPlanOptions::default();
        skip_opts.skip_reviewed_ids.insert("edit".into());
        let r_skip =
            compute_cross_plan(&source, &empty, std::slice::from_ref(&lib), &[], &skip_opts)
                .unwrap();
        assert_eq!(r_skip.summary.needs_review, 0);
        assert_eq!(r_skip.summary.skipped_reviewed, 1);
        assert_eq!(r_skip.summary.upload_missing, 0);

        let mut inc_opts = CrossPlanOptions::default();
        inc_opts.include_reviewed_ids.insert("edit".into());
        let r_inc = compute_cross_plan(&source, &empty, &[lib], &[], &inc_opts).unwrap();
        assert_eq!(r_inc.summary.needs_review, 0);
        assert_eq!(r_inc.summary.upload_missing, 1);
        assert!(r_inc.upload_missing[0].promoted_from_review);
    }

    #[test]
    fn detects_timezone_shift_conflict_and_avoids_duplicate_upload() {
        let source = MediaListFile {
            version: 1,
            provider: None,
            scope: None,
            items: vec![rec(
                "s_tz",
                None,
                Some("IMG_0777.HEIC"),
                MediaKind::Photo,
                Some(1_700_000_000),
                None,
                Some(500_000),
            )],
        };
        let empty = MediaListFile {
            version: 1,
            provider: None,
            scope: None,
            items: vec![],
        };
        let lib = MediaListFile {
            version: 1,
            provider: None,
            scope: None,
            items: vec![rec(
                "lib_tz",
                None,
                Some("IMG_0777.HEIC"),
                MediaKind::Photo,
                Some(1_700_000_000 + 7200),
                None,
                Some(2_000_000),
            )],
        };
        let report =
            compute_cross_plan(&source, &empty, &[lib], &[], &CrossPlanOptions::default()).unwrap();
        assert_eq!(report.summary.upload_missing, 0);
        assert_eq!(report.summary.needs_review, 1);
        assert_eq!(
            report.needs_review[0].reason,
            "timezone_shifted_stem_in_target_library"
        );
    }

    #[test]
    fn prefers_restoring_target_trash_originals_over_uploading_derivatives() {
        let source = MediaListFile {
            version: 1,
            provider: None,
            scope: None,
            items: vec![
                rec(
                    "s_trashed",
                    None,
                    Some("IMG_0800.HEIC"),
                    MediaKind::Photo,
                    Some(1_700_001_000),
                    Some((2048, 1536)),
                    Some(900_000),
                ),
                rec(
                    "s_truly_missing",
                    None,
                    Some("IMG_0801.HEIC"),
                    MediaKind::Photo,
                    Some(1_700_002_000),
                    Some((2048, 1536)),
                    Some(800_000),
                ),
            ],
        };
        let empty = MediaListFile {
            version: 1,
            provider: None,
            scope: None,
            items: vec![],
        };
        let trash = MediaListFile {
            version: 1,
            provider: Some("target-trash".into()),
            scope: Some("trash".into()),
            items: vec![rec(
                "trash_key_1",
                None,
                None,
                MediaKind::Photo,
                Some(1_700_001_000),
                None,
                None,
            )],
        };
        let report =
            compute_cross_plan(&source, &empty, &[], &[trash], &CrossPlanOptions::default())
                .unwrap();
        assert_eq!(report.summary.restore_from_trash_and_add, 1);
        assert_eq!(report.summary.upload_missing, 1);
        assert_eq!(
            report.restore_from_trash_and_add[0].target_id,
            "trash_key_1"
        );
        assert_eq!(report.upload_missing[0].source_id, "s_truly_missing");
        assert_eq!(report.summary.expected_target_album_items_after, 2);
    }
}
