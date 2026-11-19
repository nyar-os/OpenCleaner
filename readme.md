# OpenCleaner

![Cross Platform](https://img.shields.io/badge/platform-win%20%7C%20mac%20%7C%20linux-lightgrey)
![Zero Dependencies](https://img.shields.io/badge/dependencies-system--free-brightgreen)

OpenCleaner finds what is eating your disk and gives you safe, reversible ways to get it back. No external tools, no registry-hunting apps — just process-native scans and conservative defaults.

## 🧹 What it does

OpenCleaner scans your filesystem, categorizes what it finds, and lets you preview before you delete. It handles six distinct problem areas:

- **Disk usage scan** — traverse a directory tree, sort by size, and surface the largest offenders
- **Dev build artifacts** — recognize `target/`, `node_modules/`, `.next/`, and other ecosystem caches, then clean them in one pass
- **Temporary files** — find files older than a threshold and preview exactly what would be removed
- **Registry residues** — scan for orphaned uninstall keys and broken references (Windows only, read-only by default)
- **Software leftovers** — identify directories left behind by uninstalled applications
- **PATH hygiene** — inspect user and machine PATH entries, flag stale or missing paths, and generate rollback before touching the registry

Every destructive command runs in dry-run mode. Pass `--yes` only after reviewing the plan, and PATH edits always emit a `.reg` restore script alongside a JSON backup.

## 🚀 CLI in action

Find your top ten space hogs:

```bash
open-cleaner scan --root C:\\Users --limit 10
```

Preview dev caches across three project roots, then send them to the recycle bin:

```bash
open-cleaner dev --root . --root ../web --root ../mobile --mode trash
open-cleaner dev --root . --root ../web --root ../mobile --mode trash --yes
```

Inspect and clean stale PATH entries with automatic rollback artifacts:

```bash
open-cleaner env --scope user --limit 50
open-cleaner env --scope user --index 3,7,12 --yes
```

## 🏗️ How it works

```mermaid
flowchart LR
    A[CLI] --> B[native bridge]
    C[Node API] --> B
    D[WebView GUI] --> B
    B --> E{Engine}
    E --> F[Filesystem scanner<br/>size measurement<br/>age distribution]
    E --> G[Registry reader<br/>uninstall keys<br/>residue detection]
    E --> H[Rules engine<br/>build dirs · temp · PATH]
    E --> I[Audit logger<br/>actor · capability · result]
    F --> J[Preview report]
    G --> J
    H --> J
    J --> K[Reversible action<br/>trash or permanent<br/>backup · rollback]
```

The filesystem scanner reads everything in-process — no subprocesses spawned, no external WinDirStat or du invocation. The registry layer never deletes on its own; it only produces a findings list that you review. The rules engine matches each artifact against a known ecosystem signature (Node, Python, Go, and more) so `dev` can distinguish between safe-to-clean caches and project source you never want to touch.

## ⚠️ What it does NOT do

- It does **not** delete anything without an explicit `--yes` flag and a pre-review. There is no "clean all" shortcut.
- It does **not** repair your registry. The registry reader is read-only; findings are advisory until you confirm.
- It does **not** touch running processes or loaded DLLs. In-use files are skipped and reported.
- It does **not** manage installed applications. `software` reports residue candidates but never removes program directories.
- It does **not** claim free space back for compressed or hard-linked content. Each file is measured by its logical size.
- Cross-platform: registry and software residue features are Windows-only. Other platforms get a structured `unsupported_platform` response, not an empty list.

## 🖥️ Platform notes

Disk scanning, temp cleanup, dev artifact cleanup, PATH inspection, and the GUI all work on Windows, macOS, and Linux. Registry and software residue scan return structured capability codes (`unsupported_platform` / `not_implemented` / `dependency_blocked`) on non-Windows systems instead of silently producing empty results.
