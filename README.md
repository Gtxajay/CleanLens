<div align="center">

# CleanLens

**See clearly. Understand storage.**

A read-only Linux filesystem analyzer with descriptor-relative traversal, versioned JSON reports, multi-snapshot storage trends, and an interactive terminal UI.

![Platform](https://img.shields.io/badge/platform-Linux%20%E2%89%A5%205.6-blue?style=flat-square)
![Rust](https://img.shields.io/badge/rust-edition%202024-orange?style=flat-square)
![Mode](https://img.shields.io/badge/mode-strictly%20read--only-brightgreen?style=flat-square)

</div>

---

> **WORK IN PROGRESS — NOT COMPLETE**
>
> CleanLens is an unfinished project. Its current implementation is a read-only Linux storage analyzer. Features, usability and product direction are still under development. Do not present it as a finished or production-ready release.

---

## Why CleanLens?

Most disk-usage tools either follow symlinks blindly, quietly cross mount boundaries, or blur the difference between logical file size, allocated blocks, and hard-linked files. CleanLens is built around **honesty and filesystem safety**:

- **Strictly read-only:** Never deletes, moves, truncates, quarantines, or modifies scanned files.
- **Symlink & mount-boundary hardened:** Uses Linux `openat2(2)` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV` — failing closed if kernel support is unavailable.
- **Honest estimates:** Distinguishes logical bytes (`st_size`) from estimated allocated bytes (`st_blocks * 512`), deduplicates hard links by `(st_dev, st_ino)`, never fabricates progress percentages, and marks incomplete scans explicitly.

---

## Screenshots

*(Captured directly from `cleanlens tui` running on a temporary synthetic fixture under `/tmp`.)*

### Dashboard & Safety Checklist
![CleanLens Dashboard](docs/screenshots/dashboard.png)

### Interactive Browse & Conservative Folder Explanations
![CleanLens Browse Results](docs/screenshots/browse.png)

### Largest Folders (Nested Totals)
![CleanLens Largest Folders](docs/screenshots/largest-folders.png)

### File-Type Distribution (Filename-Based, No Content Reads)
![CleanLens File Types](docs/screenshots/file-types.png)

### Saved-Report Comparison
![CleanLens Report Comparison](docs/screenshots/comparison.png)

---

## Features

| Capability | Details |
|---|---|
| **Secure Scanner** | Descriptor-relative iterative DFS (`openat2`), `O_PATH \| O_NOFOLLOW` + `fstat()` metadata inspection (never opens FIFOs, sockets, or devices), bounded `64 + 1` FD budget. |
| **Hard-Link & Sparse Accuracy** | Counts unique `(dev, ino)` identities once, attributes hard links to the lexicographically first path, and reports both logical and `st_blocks * 512` allocated estimates. |
| **Interactive TUI** | Dashboard → Confirm → live bounded progress (`found so far`) → `Browse`, `LargestFolders`, and `FileTypes` views, plus `c` report comparison and `w` explicit report saving. |
| **Versioned JSON Reports** | Schema V2 export (`--json`, `--json-out`, or TUI `w`) with atomic `0600` + `RENAME_NOREPLACE` publication and full backward compatibility with legacy V1 reports. |
| **Report Comparison** | `cleanlens compare` and TUI `CompareResults` compute signed `i128` deltas and per-folder diffs without rescanning, preserving uncertainty for incomplete scans. |
| **Stateless Storage Trends** | `cleanlens trends` analyzes `2–16` saved snapshots in explicit `oldest -> newest` order using a bounded k-way merge (`MAX_TREND_FOLDERS = 100`). |

---

## Architecture

```mermaid
flowchart LR
    CLI["CLI / TUI (src/main.rs, src/tui.rs)"] -->|"validate_scan_root + openat2"| Scan["Secure Scanner (src/scanner.rs)"]
    Scan -->|"ScanReport (deduped inodes, folders)"| Report["Report Layer (src/report.rs)"]
    Scan -->|"in-memory ScanReport"| TUIViews["TUI Views (Browse / LargestFolders / FileTypes)"]
    TUIViews -->|"filename-only, <= 256 buckets"| FT["File Types (src/file_types.rs)"]
    TUIViews -->|"recorded root + relative path"| Explain["Explanations (src/explain.rs)"]
    Report -->|"read_report_file (O_NOFOLLOW, <= 64 MiB)"| Compare["compare_reports"]
    Report -->|"streaming TrendSnapshot + k-way merge"| Trends["Trends (src/trends.rs)"]
```

---

## Quickstart

```bash
# Build release binary (Linux kernel >= 5.6 required)
cargo build --release

# Run a read-only CLI scan
./target/release/cleanlens scan /path/to/dir

# Export a versioned V2 JSON report (exclusive, never overwrites)
./target/release/cleanlens scan /path/to/dir --json-out report-1.json

# Compare two saved reports
./target/release/cleanlens compare report-1.json report-2.json

# Analyze trends across 2-16 snapshots (explicit oldest -> newest order)
./target/release/cleanlens trends report-1.json report-2.json report-3.json

# Launch the interactive TUI (prefills path; waits for explicit confirmation)
./target/release/cleanlens tui /path/to/dir
```

### CLI Commands & Exit Codes

```text
cleanlens scan <path> [--json | --json-out <file>]
cleanlens compare <old.json> <new.json>
cleanlens trends <r1.json> <r2.json> [r3.json ...]
cleanlens tui [<path>]
```

| Exit Code | Meaning |
|---:|---|
| `0` | Complete `scan`, complete `compare` or `trends`, or cancelled TUI session. |
| `1` | Fatal error (including fatal TUI worker scan error), invalid/conflicting CLI arguments, or report export/parse failure. |
| `2` | Incomplete results (`scan`, `compare`, or `trends` involving at least one incomplete snapshot; warnings are still printed alongside output). |

---

## Interactive TUI (`cleanlens tui [<path>]`)

The TUI opens on a **Dashboard** screen before any scan starts. Passing `<path>` prefills the directory input field, but scanning does **not** begin automatically: press `Enter` to validate the path, review the read-only safety checklist on the confirmation screen, and confirm explicitly (`Enter` or `y`) to revalidate the root and start scanning.

Scanning runs in a background thread (`std::thread` + `std::sync::mpsc` + `scan_dir_with_progress`) with cooperative cancellation via `Arc<AtomicBool>`. Live progress counters are delivered through a constant-memory shared snapshot slot (never blocking the scanner or losing the final outcome) and are labelled **"found so far"** — they include repeated hard links before deduplication and may exceed final deduplicated totals. No percentages or ETAs are fabricated.

### Keyboard Controls

| Context | Keys | Action |
|---|---|---|
| **Dashboard & Confirm** | `e` / `/`, `Enter`, `y`, `Esc` / `b` / `n`, `c` | Edit path (no filesystem access while typing), validate with `validate_scan_root()` (rejecting final-component symlinks), confirm start, go back, or press `c` to open saved-report comparison. |
| **Results Navigation** | `Up`/`Down` (`j`/`k`), `Enter`/`Right`/`l`, `Backspace`/`Left`/`h` | Move selection, open selected folder, or return to parent folder. |
| **Results Views** | `f` or `Tab` | Cycle `Browse → LargestFolders → FileTypes → Browse`. |
| **Sorting & Search** | `s` or `1`–`4`, `/`, `c`, `Esc` | Sort (`1` alloc desc, `2` logical desc, `3` count desc, `4` name asc); `/` filters direct children (case-insensitive); `c` clears active filter. |
| **Save Report** | `w` (on Results) | Opens inline save prompt (`ensure_output_outside_scan_root()` + `write_report_exclusive()`). Requires explicit `Enter`/`y` confirmation; never overwrites; preserves Results on cancel/error. *(Runs synchronously on the UI thread, bounded by the 64 MiB limit.)* |
| **Report Comparison** | `Tab`, `e`/`/`, `Enter`, `f`, `d` | On `CompareInput`, switch/edit paths and load via `read_report_file()`. On `CompareResults`, `Up`/`Down` scrolls, `f` cycles filters (`ChangesOnly`, `Growing`, `Shrinking`, `Uncertain`, `All`), `e` edits paths, `d` returns to Dashboard. |
| **Quit / Cancel** | `q`, `Esc`, `Ctrl+C` | Exits or cancels active scan, joins worker, drains any completed/fatal outcome, and restores terminal state (including on panic). |

### File-Type Distribution (`FileTypes` View)
Computed purely in memory from deduplicated `ScanReport` filenames (never reads file contents or performs MIME sniffing). Hard links are attributed to their lexicographically first path, incomplete scans are explicitly labelled `PARTIAL DISTRIBUTION`, and no misleading percentages are shown. At most `256` buckets (`MAX_FILE_TYPE_BUCKETS`) are retained, reserving one slot for `(other / unknown)`; once 255 distinct non-overflow extensions are seen in input order, newly encountered extensions fold deterministically into `(other / unknown)`.

---

## JSON Reports, Comparison & Trends

- **Schema V2 (`schema_version: 2`):** `SavedReport` records `schema_version`, `root`, `incomplete`, `file_count`, `total_bytes`, `allocated_bytes`, `deduplicated_hard_links`, `largest_files`, `files`, parallel `file_sizes`, `folders` (`FolderSummary`), `skipped_symlinks`, `skipped_mount_points`, and `errors`. All new exports emit V2.
- **Legacy Schema V1 (`schema_version: 1`):** Readable and comparable using strict `deny_unknown_fields` deserialization. CleanLens never fabricates missing V1 `file_sizes` or `folders` (missing folder summaries are labeled unavailable; missing per-file sizes appear as `n/a`).
- **Stdout export (`--json`):** Emits pure JSON to stdout (`WARNING: INCOMPLETE SCAN` goes to stderr if incomplete).
- **Exclusive file export (`--json-out <file>` & TUI `w`):** Writes JSON to a unique `0600` temporary file in the destination parent directory (`O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`), calls `flush()` and `sync_all()`, and publishes atomically via `renameat2(..., RENAME_NOREPLACE)`. Never overwrites existing files, never follows destination symlinks, never leaves truncated destination files on failure, never creates missing parent directories, and refuses destinations inside the scanned root.
- **Non-UTF-8 path limitation:** JSON strings require valid UTF-8. Non-UTF-8 paths are explicitly rejected during JSON serialization rather than collapsed via lossy conversion.
- **Comparison (`compare <old.json> <new.json>`):** Opens both inputs with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, verifies regular files, enforces a **64 MiB** (`MAX_REPORT_INPUT_BYTES`) maximum input size before parsing (and re-checks bytes read), accepts V1 and V2 (including V1↔V2 without fabricating data), and computes signed `i128` deltas without rescanning. Prints `WARNING: COMPARISON INVOLVES INCOMPLETE SCAN(S)` and exits `2` if either report is incomplete.
- **Storage Trends (`trends <r1.json> <r2.json> [r3.json ...]`):** Statelessly analyzes `2–16` reports (`MAX_TREND_REPORTS = 16`) in explicit positional `oldest -> newest` order (no timestamps inferred from filenames or `mtime`). Loads one full `SavedReport` at a time via `read_report_file()`, extracts compact snapshots, rejects mismatched roots or unsorted/duplicate V2 folder lists, and retains at most `100` folder trends (`MAX_TREND_FOLDERS = 100`) using a deterministic k-way merge (disclosing omitted counts). Any V1 snapshot disables folder trends while preserving global trends; incomplete snapshots force `Uncertain` folder trends (never fabricating zero deltas), print `WARNING: TREND INCLUDES INCOMPLETE SCAN(S)`, and exit `2`.

---

## Safety Architecture & Known Limitations

### Traversal & Safety Policies

- **Linux kernel `>= 5.6` required:** Probes `openat2(2)` once at root acquisition with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`. If unavailable (`ENOSYS`) or blocked (`EPERM`), `cleanlens` fails closed without falling back to path-based traversal.
- **Root acquisition:** Opens the scan root via `openat` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`. Rejects a final-component root symlink (`RootIsSymlink`); symlinks in ancestor directories of the root are followed under normal path resolution.
- **Symlinks:** Child symlinks are never followed (`ELOOP` or `fstat` on `O_PATH | O_NOFOLLOW`) and are listed under `Skipped symlinks` without marking a scan incomplete.
- **Mount boundaries:** Enforces `RESOLVE_NO_XDEV` on every `openat2` lookup and checks `st_dev` against the scan root. Same-filesystem bind mounts are blocked by `RESOLVE_NO_XDEV` (`EXDEV`, recorded as a generic incomplete-scan error); Btrfs subvolumes with distinct device IDs are caught as skipped mount points.
- **Special files & directory identity:** Child metadata uses `O_PATH | O_NOFOLLOW | O_CLOEXEC` + `fstat()` (never opening FIFOs, sockets, or devices for ordinary reading). `(st_dev, st_ino)` from inspection is verified against the opened directory FD before descending.
- **Errors, retries & cancellation:** `EAGAIN` is retried up to 3 times (4 attempts total); `ENOSYS` is fatal anywhere; child `EPERM`/`EACCES`/`ENOENT`/`EXDEV`/`EMFILE`/`ENFILE` mark the scan incomplete and propagate to ancestor `FolderSummary` entries. Cancellation is checked across DFS, `EAGAIN` retries, directory iteration, and candidate aggregation, releasing all `OwnedFd`s via RAII.
- **Descriptor budget:** Retains at most `MAX_OPEN_DIR_FDS = 64` simultaneously open directory FDs plus at most `1` temporary `O_PATH` metadata FD (`<= 65` total scanner FDs).
- **Terminal safety:** Uses an ANSI-16-compatible Ratatui theme with bounded viewport rendering and escapes all untrusted paths, folder/file names, error strings, and search queries via `escape_for_terminal`.

### Known Limitations

- `RESOLVE_BENEATH` constrains lookups relative to an open directory FD; if an already-opened directory is moved outside the scan root concurrently, it can still be read through its open FD.
- Scans are not atomic filesystem snapshots.
- Logical size (`st_size`) and estimated allocated size (`st_blocks * 512`) are estimates, not exact reclaimable disk space (compression, reflinks, and snapshots can cause divergence).
- `ensure_output_outside_scan_root()` runs before opening the destination, so a concurrent same-UID rename of the output parent directory or staging directory remains a residual OS TOCTOU limitation.
- If a worker thread blocks inside an uninterruptible kernel filesystem syscall, joining the worker on exit waits until the syscall returns.

### Tests Requiring Elevated Privileges (Not Run)

- Cross-filesystem mount and same-filesystem bind-mount (`EXDEV`) integration tests require `CAP_SYS_ADMIN` (`mount(2)`) and were not run.
- `tests/scanner_robustness.rs::scan_continues_past_unreadable_subfolder_and_records_error` is `#[ignore]` by default (`cargo test --test scanner_robustness -- --ignored` runs it when executed as an unprivileged user).
