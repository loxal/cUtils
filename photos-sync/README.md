<!-- SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com> -->

# photos-sync

Single-binary Rust CLI to intake Google Photos Takeout ZIP exports, build
deterministic snapshot manifests, sync originals and metadata to a private
Yandex Disk mirror, verify exact remote parity, reconcile interrupted uploads,
and audit native album membership across repeated syncs.

## Subcommands

1. `intake` - Preflight or safely extract Google Takeout `.zip` archives with
   path/symlink/NFC-collision checks, disk-space guards, per-part checkpoints,
   and an optional verified `intake-ledger.jsonl`.
2. `inventory` - Index extracted `Google Photos` directories across all archive
   parts in parallel into `source.json`.
3. `snapshot` - Run the full-library staging pipeline in one command:
   inventory, physical hardlink staging, 9-language album marker parsing and
   blank-title aliasing, optional retained-ZIP byte readback, Google identity
   projection (`google-id-and-byte-digest-v1`), album-directory relayout
   (`google-id-and-album-directory-v1` with `--previous` path retention), and
   snapshot provenance binding (`metadata/snapshots/<sha256>/`).
4. `union` - Merge one or more verified full manifests or prior unions into a
   conflict-checked `transfer-verification-union-v1` manifest.
5. `upload` - Parallel (`--workers 1..=12`), resumable, no-overwrite Yandex
   Disk sync with dual-lane LPT + album-first scheduling, server-side copy
   deduplication (`POST /v1/disk/resources/copy`), AIMD/circuit-breaker pacing,
   TCP keepalive + stall detection, in-process deferred retry, optional root
   `resource_id` attestation, and `future-lineage-v1` chain enforcement.
6. `verify` - Standalone read-only remote checksum, privacy, and Yandex
   `preview`-eligibility audit (proactively flagging Motion Photo `.MP4` files
   that cannot be added in Yandex Web UI batches). Works without local Takeout
   files mounted.
7. `reconcile` - Inspect held upload receipts with size-scaled staleness
   detection and optional `--release-stale` (guarded by live HTTP 404 +
   `overwrite=false`).
8. `albums` - Compare an inventory or snapshot manifest against a signed-in
   Yandex album observation, persistent `album-registry.json` (ID-first and
   alias matching for untitled Google `/direct/` threads and cross-platform
   renames), and optional `verify` report (`partial_preview_blocked` status +
   clean `<= 500`-item UI add batches).
9. `delta` - Offline diff between a previous and new snapshot manifest showing
   retained/new/removed objects, SHA-256 server-side-copy savings vs net upload
   bytes and ETA, and ONLY the albums that actually changed (enriched with
   `album-registry.json` IDs and preview-filtered `<= 500`-item UI add batches).
10. `cross-plan` - Provider-neutral, zero-deletion, zero-duplicate album sync
    planner. Deduplicates source-side master and cross-device re-encode
    duplicates, preserves all target-only album items, reuses existing items
    from one or more target library indexes (`inventory` v1 or
    `cross-media-list-v1`), optionally flags recoverable originals in
    `--target-trash` (`restore_from_trash_and_add`), fail-closes same-second
    edited variants and timezone-shifted matches into `needs_review`, and packs
    verified missing items into size- and count-bounded upload batches.

## Quick start

Keep all exports, state directories, and generated reports outside Git working
trees with owner-only permissions (`chmod 700`).

```sh
cargo install --path . --locked

# 1. Extract Takeout ZIPs and generate intake-ledger.jsonl
photos-sync intake --dest /private/extracted --extract --full-library \
  --ledger /private/intake-ledger.jsonl /private/zips/*.zip

# 2. Build a full-library snapshot workspace (retaining prior remote paths)
photos-sync snapshot --workspace /private/snapshots \
  --ledger /private/intake-ledger.jsonl \
  --parts-dir /private/extracted --full-library \
  --previous /private/prior-yandex-upload-final.json

# 3. Preflight, then apply parallel upload (YANDEX_DISK_TOKEN in env)
photos-sync upload --manifest /private/snapshots/<id>/yandex-upload-final.json \
  --login EXPECTED_LOGIN --state-dir /private/state --workers 8

photos-sync upload --manifest /private/snapshots/<id>/yandex-upload-final.json \
  --login EXPECTED_LOGIN --state-dir /private/state --workers 8 \
  --private-root-verified --apply

# 4. Build cumulative union and verify exact remote parity
photos-sync union --output /private/expected-retained.json \
  /private/prior-union.json /private/snapshots/<id>/yandex-upload-final.json

photos-sync verify --manifest /private/expected-retained.json \
  --login EXPECTED_LOGIN --workers 3 --output /private/verify-report.json

# 5. Audit native albums with persistent registry & preview-eligibility report
photos-sync albums --manifest /private/snapshots/<id>/yandex-upload-final.json \
  --observed /private/yandex-albums.json --login EXPECTED_LOGIN \
  --registry /private/album-registry.json \
  --verify-report /private/verify-report.json \
  --complete --output /private/album-report.json
```

## Operational invariants

- Supply an authorized Yandex Disk REST API token via `YANDEX_DISK_TOKEN`.
  OAuth credentials are attached only to `https://cloud-api.yandex.net/v1/disk`
  and never to signed transfer URLs.
- Every upload writes a timestamped receipt before dispatching a signed `PUT`
  with `overwrite=false`. Signed `PUT` requests are never blindly reissued.
- Duplicate SHA-256 objects already verified under the mirror root use Yandex
  server-side copy (`POST /v1/disk/resources/copy`) by default (pass
  `--no-server-side-copy` to disable).
- Exit codes:
  - `verify`: `0` when `exact: true`, `1` on completed scan with diffs, `2` on
    incomplete scan or error.
  - `intake`: `0` on success / within limits, `2` on limit/space/validation error.
  - `reconcile`: `0` when 0 receipts remain held, `1` when held receipts remain.
  - `cross-plan`: `0` when `needs_review == 0`, `1` when ambiguous items require
    explicit `--include-reviewed-id` / `--skip-reviewed-id` disposition.
