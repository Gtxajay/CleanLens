# CleanLens

Read-only Linux filesystem scanner with versioned JSON report export, report comparison, and an interactive terminal UI (TUI).

## CLI Commands & Examples

```bash
cleanlens scan <path>
cleanlens scan <path> --json
cleanlens scan <path> --json-out <file>
cleanlens compare <old.json> <new.json>
cleanlens trends <r1.json> <r2.json> [r3.json ...]
cleanlens tui [<path>]
```

## CLI Exit Codes

* `0`: Complete scan, complete `compare` or `trends`, or cancelled TUI session.
* `1`: Fatal error (including fatal scan error reported by the TUI worker), invalid/conflicting CLI arguments, or report export/parse failure.
* `2`: Incomplete results (`scan`, `compare`, or `trends` involving at least one incomplete snapshot; warnings are still printed alongside comparison/trend output).

## Interactive TUI (`cleanlens tui [<path>]`)

The TUI opens on a **Dashboard** screen before any scan starts. Passing `<path>` prefills the directory input field, but scanning does **not** begin automatically: press `Enter` to validate the path, review the read-only safety checklist on the confirmation screen, and confirm explicitly (`Enter` or `y`) to revalidate the root and start scanning.

The TUI runs scanning in a background thread (`std::thread` + `std::sync::mpsc` + `scan_dir_with_progress`) so the UI remains responsive and supports cooperative cancellation via `Arc<AtomicBool>`. Live progress counters are delivered via a constant-memory shared snapshot slot (never blocking the scanner or losing the final outcome) and are labelled **"found so far"** — they include repeated hard links before deduplication and may exceed final deduplicated totals. No percentages or ETAs are fabricated.

* **States**: `DASHBOARD`, `CONFIRM`, `SCANNING`, `COMPLETE`, `INCOMPLETE / PARTIAL`, `CANCELLED / PARTIAL`, and `FATAL ERROR`.
* **Dashboard & Confirmation**: `e` or `/` edits the path (no filesystem access while typing); `Enter` validates the root with `validate_scan_root()` (rejecting final-component symlinks); on the confirmation screen, `Enter`/`y` revalidates the root immediately before starting the worker, and `Esc`/`b`/`n` returns to the Dashboard. Press `c` on the Dashboard to open the saved-report comparison view (no scan starts).
* **Report Comparison (in TUI)**: On `CompareInput`, enter baseline and current JSON paths (`Tab` switches fields, `e`/`/` edits, `Enter` loads via `read_report_file()` and compares via `compare_reports()`). On `CompareResults`, use `Up`/`Down` (`j`/`k`) to scroll, `f` to cycle filters (`ChangesOnly`, `Growing`, `Shrinking`, `Uncertain`, `All`), `e` to edit report paths, and `d` to return to the Dashboard. Legacy V1 combinations show global deltas with an honest folder-comparison-unavailable message.
* **Navigation**: `Up`/`Down` or `j`/`k` move selection; `Enter`/`Right` or `l` open the selected folder; `Backspace`/`Left` or `h` return to the parent folder. Press `f` or `Tab` on Results to cycle `Browse → LargestFolders → FileTypes → Browse`.
* **File-Type Distribution (`FileTypes` view)**: Computed in memory from deduplicated report filenames only (never reads file contents or rescans). Hard links are attributed to their lexicographically first path, incomplete scans are explicitly labelled `PARTIAL DISTRIBUTION`, and no misleading percentages are shown. At most `256` buckets (`MAX_FILE_TYPE_BUCKETS`) are retained, reserving one slot for `(other / unknown)`; once 255 distinct non-overflow extensions are seen in input order, newly encountered extensions fold deterministically into `(other / unknown)`.
* **Explicit Save Report (`w` on Results)**: Opens an inline prompt to save the active schema v2 report using `ensure_output_outside_scan_root()` and `write_report_exclusive()`. Requires explicit `Enter`/`y` confirmation, rejects destinations inside the scanned root, never overwrites existing files, and preserves the active scan results on cancel or error. *(Saving runs synchronously on the UI thread, bounded by the existing 64 MiB report-size limit.)*
* **Sorting**: `s` cycles sort modes; `1` allocated bytes (desc), `2` logical bytes (desc), `3` file count (desc), `4` name (asc).
* **Search / Filtering**: `/` enters search input mode (case-insensitive substring match over direct entries of the current folder; `q` types into the query while searching); `Backspace` deletes; `Enter` keeps the filter active and returns to navigation; `Esc` in search mode exits and clears the filter; `c` clears an active filter in browse mode. Navigating into or out of a folder clears the query.
* **Quit / Cancel**: `q`, `Esc` (when not in search mode), or `Ctrl+C` (always). When quitting during a scan, the TUI signals cancellation, joins the worker thread, drains any already-queued worker result (preserving a completed or fatal result if the worker finished first), and restores raw mode and the alternate screen on normal exit, errors, and panics.
* **Theme & Terminal Safety**: Uses an ANSI-16-compatible btop-inspired Ratatui theme (`BorderType::Rounded`) with bounded viewport rendering and index-based `BrowseEntry` storage. All untrusted paths, folder/file names, error strings, and search queries are escaped via `escape_for_terminal` before rendering.

## JSON Report Export & Comparison

* **Schema V2 (current, `schema_version: 2`)**: `SavedReport` records `schema_version`, `root`, `incomplete`, `file_count`, `total_bytes`, `allocated_bytes`, `deduplicated_hard_links`, `largest_files`, `files`, parallel `file_sizes`, `folders` (`FolderSummary`), `skipped_symlinks`, `skipped_mount_points`, and `errors`. All new exports emit schema version `2`.
* **Legacy Schema V1 (`schema_version: 1`)**: Older V1 reports remain readable and comparable using strict `deny_unknown_fields` deserialization. V1 reports do not contain `file_sizes` or `folders`; CleanLens never fabricates missing folder summaries or per-file sizes (in the TUI, missing folder summaries are labeled unavailable and missing file sizes appear as `n/a`).
* **Stdout export (`--json`)**: Emits pure JSON to stdout (`WARNING: INCOMPLETE SCAN` goes to stderr if incomplete).
* **File export (`--json-out <file>`)**: Writes JSON to a unique temporary file in the destination parent directory (`O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`, mode `0600`), calls `flush()` and `sync_all()`, and publishes atomically via `renameat2(..., RENAME_NOREPLACE)`. Never overwrites existing files, never follows destination symlinks, never leaves a truncated destination file on write failure, never creates missing parent directories, and refuses destinations inside the scanned root. *(Note: `ensure_output_outside_scan_root` runs before scanning/opening, so a concurrent rename of the output parent directory between that check and `openat` is a known TOCTOU limitation; same-UID concurrent replacement of the staging directory is likewise a residual OS limitation.)*
* **Non-UTF-8 path limitation**: JSON strings require valid UTF-8. Non-UTF-8 paths are explicitly rejected during JSON serialization rather than collapsed via lossy conversion.
* **Comparison (`compare <old.json> <new.json>`)**: Opens both inputs with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, verifies regular files, enforces a **64 MiB** maximum input size before parsing (and re-checks bytes read), accepts validated schema versions `1` and `2` (including V1↔V2 comparisons without fabricating missing data), and computes signed deltas and sorted `added_files` / `removed_files` without rescanning the filesystem. If either report is incomplete, prints `WARNING: COMPARISON INVOLVES INCOMPLETE SCAN(S)` and exits with code `2`.
* **Storage Trends (`trends <r1.json> <r2.json> [r3.json ...]`)**: Statelessly analyzes `2`–`16` saved reports (`MAX_TREND_REPORTS = 16`) in explicit positional `oldest -> newest` order (no timestamps are inferred from filenames or `mtime`). Loads one full `SavedReport` at a time via `read_report_file()`, extracts compact snapshots, and rejects mismatched roots or unsorted/duplicate V2 folder lists. Retains at most `100` folder trends (`MAX_TREND_FOLDERS = 100`) using a deterministic k-way merge and discloses the omitted folder count. If any snapshot is V1, global trends are still computed while folder trend analysis is marked unavailable. Incomplete snapshots force `Uncertain` folder trends (never fabricating zero deltas), print `WARNING: TREND INCLUDES INCOMPLETE SCAN(S)`, and exit with code `2`.

## Requirements

* **Linux kernel**: `>= 5.6` (requires `openat2(2)`).
* **`openat2` capability**: Probed once at root acquisition with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`. If `openat2` is unavailable (`ENOSYS`) or blocked by policy (`EPERM`), `cleanlens` fails closed without falling back to path-based traversal.

## Traversal & Safety Policies

* **Root acquisition**: Opens the scan root using `openat` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`. A final-component root symlink is rejected (`RootIsSymlink`); symlinks in ancestor directories of the root are followed under normal path resolution.
* **Symlinks**: Child symlinks are never followed. They are classified via `ELOOP` or `fstat` on an `O_PATH | O_NOFOLLOW` descriptor and listed under `Skipped symlinks`. Intentionally skipped symlinks alone do not mark a scan incomplete.
* **Mount boundaries**: Enforces `RESOLVE_NO_XDEV` on every `openat2` lookup and additionally checks `st_dev` against the scan root. Same-filesystem bind mounts on directories/files are blocked by `RESOLVE_NO_XDEV` (`EXDEV`, recorded as a generic incomplete-scan error). `RESOLVE_NO_XDEV` is not a complete Btrfs subvolume boundary; `st_dev` checks catch subvolumes with distinct device IDs as skipped mount points.
* **Special files**: Child metadata is inspected with `O_PATH | O_NOFOLLOW | O_CLOEXEC` + `fstat()`. FIFOs, sockets, and devices are never opened for ordinary reading.
* **Directory identity**: Saves `(st_dev, st_ino)` from the `O_PATH` inspection FD and verifies the opened directory FD matches before descending.
* **Error, retry & cancellation behavior**:
  * `EAGAIN` is retried up to 3 times (4 attempts total).
  * `ENOSYS` is fatal at any point.
  * Child `EPERM`, `EACCES`, `ENOENT`, `EXDEV`, and `EMFILE`/`ENFILE` are recorded as non-fatal `ScanEntryError`s and mark the scan `INCOMPLETE SCAN` (propagating incomplete status to ancestor `FolderSummary` entries without fabricating summaries for unopened directories).
  * Cancellation (`scan_dir_cancellable`) is checked before/after root acquisition, inside `EAGAIN` retry loops, per directory entry while listing, at each DFS iteration, and during candidate aggregation, releasing all retained `OwnedFd`s via RAII. In-memory sorting steps are not interruptible mid-sort.
* **Descriptor limits**: Iterative DFS retains at most `MAX_OPEN_DIR_FDS = 64` simultaneously open directory FDs (`root_fd`, active ancestors, a child directory FD being opened, and any active listing `Dir` FD), plus at most `1` temporary `O_PATH` metadata FD (closed before descending), for `<= 65` total scanner FDs.
* **Known limitations**:
  * `RESOLVE_BENEATH` constrains lookups relative to an open directory FD; if an already-opened directory is moved outside the scan root concurrently, it can still be read through its open FD.
  * Scans are not atomic filesystem snapshots.
  * Logical size (`st_size`) and estimated allocated size (`st_blocks * 512`) are estimates, not exact reclaimable disk space (compression, reflinks, and snapshots can cause divergence).
  * If a worker thread blocks inside an uninterruptible kernel filesystem syscall, joining the worker on exit waits until the syscall returns.

## Tests Requiring Elevated Privileges (Not Run)

* `tests/scanner_robustness.rs::scan_continues_past_unreadable_subfolder_and_records_error` is `#[ignore]` and requires an unprivileged user so `chmod 000` denies `read_dir` (run via `cargo test --test scanner_robustness -- --ignored`).
* Cross-filesystem mount and same-filesystem bind-mount (`EXDEV`) integration tests require `CAP_SYS_ADMIN` (`mount(2)`) and were not run.
