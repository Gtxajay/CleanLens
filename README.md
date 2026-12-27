# CleanLens

Read-only Linux filesystem scanner (`cleanlens scan <path>`) with versioned JSON report export and comparison.

## CLI Commands & Examples

```bash
cleanlens scan <path>
cleanlens scan <path> --json
cleanlens scan <path> --json-out <file>
cleanlens compare <old.json> <new.json>
```

## CLI Exit Codes

* `0`: Complete scan (or successful `compare`).
* `1`: Fatal error, invalid/conflicting CLI arguments, or report export/parse failure.
* `2`: Incomplete scan (child traversal errors or skipped mount points; `WARNING: INCOMPLETE SCAN` is printed).

## JSON Report Export & Comparison

* **Schema (`schema_version: 1`)**: `SavedReport` records `schema_version`, `root`, `incomplete`, `file_count`, `total_bytes`, `allocated_bytes`, `deduplicated_hard_links`, `largest_files`, `files`, `skipped_symlinks`, `skipped_mount_points`, and `errors`.
* **Stdout export (`--json`)**: Emits pure JSON to stdout (`WARNING: INCOMPLETE SCAN` goes to stderr if incomplete).
* **File export (`--json-out <file>`)**: Writes JSON to a unique temporary file in the destination parent directory (`O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`), calls `flush()` and `sync_all()`, and publishes atomically via `renameat2(..., RENAME_NOREPLACE)`. Never overwrites existing files, never follows destination symlinks, never leaves a truncated destination file on write failure, never creates missing parent directories, and refuses destinations inside the scanned root. *(Note: `ensure_output_outside_scan_root` runs before scanning/opening, so a concurrent rename of the output parent directory between that check and `openat` is a known TOCTOU limitation.)*
* **Non-UTF-8 path limitation**: JSON strings require valid UTF-8. Non-UTF-8 paths are explicitly rejected during JSON serialization rather than collapsed via lossy conversion.
* **Comparison (`compare <old.json> <new.json>`)**: Opens both inputs with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, verifies regular files, enforces a **64 MiB** maximum input size before parsing, validates `schema_version == 1`, and computes signed deltas and sorted `added_files` / `removed_files` without rescanning the filesystem. If either report is incomplete, prints `WARNING: COMPARISON INVOLVES INCOMPLETE SCAN(S)`.

## Requirements

* **Linux kernel**: `>= 5.6` (requires `openat2(2)`).
* **`openat2` capability**: Probed once at root acquisition with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`. If `openat2` is unavailable (`ENOSYS`) or blocked by policy (`EPERM`), `cleanlens` fails closed without falling back to path-based traversal.

## Traversal & Safety Policies

* **Root acquisition**: Opens the scan root using `openat` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`. A final-component root symlink is rejected (`RootIsSymlink`); symlinks in ancestor directories of the root are followed under normal path resolution.
* **Symlinks**: Child symlinks are never followed. They are classified via `ELOOP` or `fstat` on an `O_PATH | O_NOFOLLOW` descriptor and listed under `Skipped symlinks`. Intentionally skipped symlinks alone do not mark a scan incomplete.
* **Mount boundaries**: Enforces `RESOLVE_NO_XDEV` on every `openat2` lookup and additionally checks `st_dev` against the scan root. Same-filesystem bind mounts on directories/files are blocked by `RESOLVE_NO_XDEV` (`EXDEV`, recorded as a generic incomplete-scan error). `RESOLVE_NO_XDEV` is not a complete Btrfs subvolume boundary; `st_dev` checks catch subvolumes with distinct device IDs as skipped mount points.
* **Special files**: Child metadata is inspected with `O_PATH | O_NOFOLLOW | O_CLOEXEC` + `fstat()`. FIFOs, sockets, and devices are never opened for ordinary reading.
* **Error & retry behavior**:
  * `EAGAIN` is retried up to 3 times (4 attempts total).
  * `ENOSYS` is fatal at any point.
  * Child `EPERM`, `EACCES`, `ENOENT`, `EXDEV`, and `EMFILE`/`ENFILE` are recorded as non-fatal `ScanEntryError`s and mark the scan `INCOMPLETE SCAN`.
* **Descriptor limits**: Iterative DFS retains at most `MAX_OPEN_DIR_FDS = 64` simultaneously open directory FDs (`root_fd`, active ancestors, a child directory FD being opened, and any active listing `Dir` FD), plus at most `1` temporary `O_PATH` metadata FD (closed before descending), for `<= 65` total scanner FDs.
* **Known limitations**:
  * `RESOLVE_BENEATH` constrains lookups relative to an open directory FD; if an already-opened directory is moved outside the scan root concurrently, it can still be read through its open FD.
  * Scans are not atomic filesystem snapshots.
  * Logical size (`st_size`) and estimated allocated size (`st_blocks * 512`) are estimates, not exact reclaimable disk space (compression, reflinks, and snapshots can cause divergence).

## Tests Requiring Elevated Privileges (Not Run)

* `tests/scanner_robustness.rs::scan_continues_past_unreadable_subfolder_and_records_error` is `#[ignore]` and requires an unprivileged user so `chmod 000` denies `read_dir`.
* Cross-filesystem mount and same-filesystem bind-mount (`EXDEV`) integration tests require `CAP_SYS_ADMIN` (`mount(2)`) and were not run.
