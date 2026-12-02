<!-- SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com> -->

# photos-mirror

Inventory an extracted Google Photos export, verify or upload its media and
supplemental metadata to the intended Yandex Disk account, and compare the
membership of native Yandex albums with the export.

## Inventory and transfer

Keep the extraction directories and generated reports in a private location
outside Git. Extract each part of the same Takeout export to its own directory.
Pass every extracted `Google Photos` directory to one inventory command.

```sh
cargo install --path . --locked

photos-mirror inventory \
  --takeout "/private/export/part-1/Takeout/Google Photos" \
  --takeout "/private/export/part-2/Takeout/Google Photos" \
  --full-snapshot --output "/private/export/source.json"

photos-mirror upload --source "/private/export/source.json" --login EXPECTED_LOGIN
photos-mirror upload --source "/private/export/source.json" --login EXPECTED_LOGIN \
  --apply --private-root-verified --state-dir "/private/export/transfer-state"
```

Supply an authorized Yandex Disk REST API token through the process environment
as `YANDEX_DISK_TOKEN`. Use the expected Yandex login as shown by the Disk API.
Use `--full-snapshot` only after confirming the export included the entire
selected library and you have all archive parts. Omit it for incremental
exports.

The first upload command checks the account, quota, paths, and existing object
checksums via paced, paginated folder listings (retrying transient HTTP `429`
and `5xx` responses on idempotent `GET` requests only). Before applying, verify
the destination root and any existing subfolders are private in Yandex's sharing
interface, including invitation access. Create the local state directory with
owner-only permissions and keep it for retries. Each upload records a receipt
before sending file bytes. If one file fails, independent files continue
uploading and only confirmed-failed operations are retried; uncertain uploads
stay held for reconciliation. A rerun skips verified objects and requires a
resolved prior attempt before retrying an uncertain upload. An interrupted
individual file may need to be transmitted again. Use the same `--target-root`
for uploads and album audits. The default is `Google Photos Mirror`.

Media keeps the bytes in the export, including metadata embedded in those
bytes. Yandex paths use stable item and format keys. Original filenames are
recorded in the inventory. Exported supplemental JSON is stored under the mirror folder's
`metadata` subtree. The inventory includes capture, Google creation, and any
explicit source modification timestamp. Yandex assigns its own cloud resource
timestamps. Original album marker files remain in the local Takeout archive.
Resolve inventory issues and check the archive against the live library before
using it as a complete snapshot. [Google Takeout](https://support.google.com/photos/answer/3024190)
· [Yandex Disk REST API](https://yandex.ru/dev/yandex-360/disk/rest/ru/)

## Album membership

Yandex's public REST API manages files and folders. Use the signed-in Yandex
interface to create private native albums and add uploaded files to them.
An album can reference files in different folders. The report lists each
desired file path. For verification, record the exact album ID, title, privacy,
and complete file paths you observe in the target UI.

```json
{
  "login": "sample-login",
  "target_root": "Google Photos Mirror",
  "complete": true,
  "albums": [
    {
      "id": "sample-album-id",
      "title": "Sample album",
      "private": true,
      "managed": true,
      "members": ["disk:/Google Photos Mirror/media/ab/sample-key.jpg"]
    }
  ]
}
```

```sh
photos-mirror albums --source "/private/export/source.json" \
  --observed "/private/export/yandex-albums.json" --login EXPECTED_LOGIN \
  --complete --output "/private/export/album-report.json"
```

Set `managed` only for an album designated for this mirror. Set `complete`
only after checking the whole target album catalog and each observed
membership. With both complete inputs, `exact` confirms equal file-path sets
in the supplied observation. Shared and unmanaged albums require review.
Removals are suggestions for managed file paths. Use a fresh observation
after applying changes through the signed-in interface. [Yandex album controls](https://www.yandex.com/support/yandex-360/customers/disk/web/en/actions-files/spec-folders/albums.html)

## Repeat the sync

For a fresh full export, repeat the inventory, upload, and album audit. The
uploader verifies previous files before skipping them. For an incremental
Photos-only Takeout export, omit `--full-snapshot` and `--complete`. The report suggests additions. Use a fresh full export and
current album observation for removals, renames, and exact membership. Google
offers optional Photos-only scheduled exports for new and updated items every
two months for one year. [Google Takeout](https://support.google.com/photos/answer/3024190)
