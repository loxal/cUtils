<!-- SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com> -->

# CLAUDE.md — cUtils

## Overview

Collection of Rust CLI utilities for cloud AI media generation and format conversion.

## Sub-Projects

| Directory | Purpose |
|-----------|---------|
| `hurl-to-har-to-hurl-converter/` | Convert between HURL and HAR file formats |
| `bitwarden-dedup/` | Deduplicate a Bitwarden JSON export (strict match, URI merge, TOTP/FIDO2 preserved) |
| `generate-speech/` | Google Cloud TTS long-form audio synthesis (SSML/Markdown → M4A/MP3) |
| `generate-image/` | Google Cloud Imagen via Vertex AI (prompt → PNG) |
| `generate-audio/` | Google Cloud Lyria music generation (prompt → WAV) |
| `generate-video/` | Google Cloud Veo video generation |
| `transcribe-audio/` | Audio transcription utilities |
| `photos-sync/` | Google Photos Takeout intake, inventory, staging, parallel Yandex Disk sync, verification, album audits, and cross-provider album sync planning |

## Build & Test

Each sub-project is an independent Cargo crate:

```bash
cd hurl-to-har-to-hurl-converter
cargo build
cargo test
```

Every crate must also pass `cargo fmt --check` and
`cargo clippy --locked --all-targets -- -D warnings` (bitwarden-dedup: add
`--all-features`, as its `just check` recipe does).

## Conventions

- Rust edition 2024, stable channel
- Minimum Rust 1.88: several crates use let chains and `slice::as_chunks`
- Each tool is a standalone binary crate with its own `Cargo.toml`
- Google Cloud credentials via Application Default Credentials (`gcloud auth application-default login`)

## Finish with reconciled Git state

Synced copy of the global agent instructions' "Finish with reconciled Git
state" (Lifub `agent/prompts/agent-instructions.md`); update every copy in the
same change set.

Before concluding a task, apply the gist of Lifub's
`agent/public.skills/closeout-finalize-and-finish-and-address-open-topics-and-issues.skill.md`
unless that is beyond reasonable: finish the actionable in-scope open topics the
task left, and leave its Git state reconciled. In every repository the task
touched, inventory the registered worktrees, local and remote branches, stashes and
uncommitted changes. Integrate each completed, authorized unit against the
current upstream, commit and push it under that repository's rules, and prove
its hosted CI where the repository requires it.

Actively remove every eligible obsolete, superseded, legacy or merged branch
and worktree in the authorized scope, whichever session made it. Perform
eligible cleanup instead of merely listing candidates. Names, age, clean
status and candidate reports alone do not prove obsolescence. Apply the
finalize workflow's ownership, activity, exact-tip integration or release,
verification, custody and consumer checks immediately before each removal.
Inspect ignored files, live working directories and process holders, holds,
and installed-binary source dependencies. Patch equivalence alone does not
release unmerged work: preserve its exact tip and require the replacement
comparison and owner release that workflow specifies. Remote deletion also
requires publication authority and revalidation of the reviewed remote tip.

Preserve canonical checkouts, protected, release and preservation refs, and
active, dirty, held, unverified or still-consumed work. Retire disposable
evidence only through its archive, restore-verification and retirement guards.
Use normal `git worktree remove` and `git branch -d` for eligible integrated
work; use the finalize workflow's guarded exact-tip deletion for a released
ref. Never force-delete work, rewrite history or reset merely to empty an
inventory. Give every retained remnant an owner and a disposition with its
exact prerequisite. A stash or an uncertain operation stays intact until its
outcome or owner release is established. It is beyond reasonable to take over
active foreign work, retry an uncertain mutation, pre-empt an operator
decision, or spend effort out of proportion to the task.
Under `/Users/alex/my/src/fastly`, corporate working hours and each
repository's branch and pull-request route govern every commit and push;
outside the window, report the prepared change as pending.
