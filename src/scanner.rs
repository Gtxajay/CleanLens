use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, ResolveFlags, fstat, openat, openat2, statat,
};
use rustix::io::Errno;

/// Logical and estimated allocated byte sizes for a single counted regular file,
/// stored parallel to `ScanReport::files`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileSizes {
    /// Estimated logical size in bytes (`st_size`).
    pub logical_bytes: u64,
    /// Estimated allocated size in bytes (`st_blocks * 512`).
    pub allocated_bytes: u64,
}

/// Aggregated size and count summary for a visited directory, relative to the scan root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderSummary {
    /// Directory path relative to the scan root (`""` for the root itself).
    pub path: PathBuf,
    /// Number of unique regular-file `(dev, ino)` identities in this folder's subtree.
    pub file_count: u64,
    /// Total estimated logical bytes in this folder's subtree.
    pub logical_bytes: u64,
    /// Total estimated allocated bytes (`st_blocks * 512`) in this folder's subtree.
    pub allocated_bytes: u64,
    /// `true` if this folder or any descendant hit a non-fatal error or skipped mount point.
    pub incomplete: bool,
}

/// Size summary for a single counted regular file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSizeEntry {
    /// Path relative to the scan root.
    pub path: PathBuf,
    /// Estimated logical size in bytes (`st_size`).
    pub logical_bytes: u64,
    /// Estimated allocated size in bytes (`st_blocks * 512`).
    pub allocated_bytes: u64,
}

/// Non-fatal filesystem error encountered for a child entry or subdirectory during a scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanEntryError {
    /// Path relative to the scan root identifying the affected entry or subdirectory;
    /// for an iterator-level `read_dir` error, this identifies the parent directory.
    pub path: PathBuf,
    /// Human-readable error description.
    pub message: String,
}

/// Summary of a completed directory scan.
///
/// Mount-boundary detection compares each entry's `st_dev` (`MetadataExt::dev()`)
/// against the scan root's device ID:
/// - Same-filesystem bind mounts may not be detected.
/// - Btrfs subvolumes may have distinct device IDs and appear as skipped mount points.
/// - This is not complete mount protection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanReport {
    /// Number of unique regular-file `(dev, ino)` identities counted under the scan root.
    pub file_count: u64,
    /// Total estimated logical byte size of counted unique regular files.
    pub total_bytes: u64,
    /// Total estimated allocated byte size (`st_blocks * 512`) of counted unique regular files.
    pub allocated_bytes: u64,
    /// Number of additional hard-link paths to already-counted `(dev, ino)` identities.
    pub deduplicated_hard_links: u64,
    /// Up to 10 largest counted files, ordered by allocated bytes descending,
    /// logical bytes descending, then path ascending.
    pub largest_files: Vec<FileSizeEntry>,
    /// Paths of counted regular files, relative to the scan root, sorted deterministically.
    pub files: Vec<PathBuf>,
    /// Per-file logical and allocated sizes, stored parallel to `files`.
    pub file_sizes: Vec<FileSizes>,
    /// Per-folder aggregated summaries for visited directories, sorted by relative path.
    pub folders: Vec<FolderSummary>,
    /// Paths of skipped symlinks, relative to the scan root, sorted deterministically.
    pub skipped_symlinks: Vec<PathBuf>,
    /// Paths of skipped mount points (entries whose device ID differs from the scan root),
    /// relative to the scan root, sorted deterministically.
    pub skipped_mount_points: Vec<PathBuf>,
    /// Non-fatal errors encountered while scanning child entries or subdirectories,
    /// sorted deterministically by relative path and message.
    pub errors: Vec<ScanEntryError>,
}

impl ScanReport {
    /// Returns `true` when child traversal errors or skipped mount points
    /// prevented a complete scan of the target tree.
    pub fn is_incomplete(&self) -> bool {
        !self.errors.is_empty() || !self.skipped_mount_points.is_empty()
    }
}

/// Errors that can prevent or abort a directory scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanError {
    /// The provided scan root itself is a symbolic link.
    RootIsSymlink(PathBuf),
    /// Required `openat2` kernel support is unavailable (`ENOSYS`) or blocked (`EPERM`).
    UnsupportedKernelOrBlocked { path: PathBuf, message: String },
    /// An I/O error occurred while accessing the scan root or an entry.
    Io { path: PathBuf, message: String },
    /// A counter overflowed `u64::MAX` while accumulating scan totals.
    Overflow(&'static str),
    /// The scan was cancelled before completion.
    Cancelled,
}

/// Terminal or in-flight state of a [`ScanProgress`] snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanProgressState {
    /// Traversal or aggregation is still running.
    Scanning,
    /// Scan finished and produced a [`ScanReport`].
    Completed,
    /// Scan was cancelled; counters reflect a `CANCELLED / PARTIAL` snapshot only.
    Cancelled,
    /// Scan aborted due to a fatal [`ScanError`]; counters reflect a partial snapshot.
    Failed,
}

/// Fixed-size, copyable live progress snapshot emitted during scanning.
///
/// Counter semantics (consistent across **every** state, including [`ScanProgressState::Completed`]):
/// - `files_observed`: number of regular-file paths observed during traversal,
///   before hard-link deduplication.
/// - `logical_bytes_observed` / `allocated_bytes_observed`: cumulative observed
///   logical (`st_size`) and estimated allocated (`st_blocks * 512`) bytes,
///   before hard-link deduplication.
/// - `skipped_symlinks`, `skipped_mount_points`, `errors`: distinct entries recorded;
///   `EAGAIN` retries never double-count an entry.
/// - `saturated`: `true` if any `ScanProgress` counter saturated at `u64::MAX`.
///   [`ScanReport`] always uses checked arithmetic and still returns [`ScanError::Overflow`].
/// - Final deduplicated totals come only from [`ScanReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanProgress {
    pub state: ScanProgressState,
    pub files_observed: u64,
    pub logical_bytes_observed: u64,
    pub allocated_bytes_observed: u64,
    pub skipped_symlinks: u64,
    pub skipped_mount_points: u64,
    pub errors: u64,
    pub elapsed: Duration,
    pub saturated: bool,
}

/// Outcome returned by [`scan_dir_with_progress`].
///
/// Only [`ScanOutcome::Completed`] carries a [`ScanReport`]. A cancelled scan
/// never produces a completed report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanOutcome {
    Completed {
        report: ScanReport,
        progress: ScanProgress,
    },
    /// Explicitly represents a `CANCELLED / PARTIAL` snapshot with no [`ScanReport`].
    Cancelled { partial: ScanProgress },
    Failed {
        error: ScanError,
        partial: ScanProgress,
    },
}

#[derive(Default)]
struct ProgressAccum {
    files_observed: u64,
    logical_bytes_observed: u64,
    allocated_bytes_observed: u64,
    skipped_symlinks: u64,
    skipped_mount_points: u64,
    errors: u64,
    saturated: bool,
}

fn saturating_add_flag(current: u64, delta: u64, saturated: &mut bool) -> u64 {
    match current.checked_add(delta) {
        Some(sum) => sum,
        None => {
            *saturated = true;
            u64::MAX
        }
    }
}

impl ProgressAccum {
    fn record_file(&mut self, logical_bytes: u64, allocated_bytes: u64) {
        self.files_observed = saturating_add_flag(self.files_observed, 1, &mut self.saturated);
        self.logical_bytes_observed = saturating_add_flag(
            self.logical_bytes_observed,
            logical_bytes,
            &mut self.saturated,
        );
        self.allocated_bytes_observed = saturating_add_flag(
            self.allocated_bytes_observed,
            allocated_bytes,
            &mut self.saturated,
        );
    }

    fn sync_vec_counts(&mut self, skipped_symlinks: usize, skipped_mounts: usize, errors: usize) {
        self.skipped_symlinks = u64::try_from(skipped_symlinks).unwrap_or_else(|_| {
            self.saturated = true;
            u64::MAX
        });
        self.skipped_mount_points = u64::try_from(skipped_mounts).unwrap_or_else(|_| {
            self.saturated = true;
            u64::MAX
        });
        self.errors = u64::try_from(errors).unwrap_or_else(|_| {
            self.saturated = true;
            u64::MAX
        });
    }

    fn snapshot(&self, state: ScanProgressState, elapsed: Duration) -> ScanProgress {
        ScanProgress {
            state,
            files_observed: self.files_observed,
            logical_bytes_observed: self.logical_bytes_observed,
            allocated_bytes_observed: self.allocated_bytes_observed,
            skipped_symlinks: self.skipped_symlinks,
            skipped_mount_points: self.skipped_mount_points,
            errors: self.errors,
            elapsed,
            saturated: self.saturated,
        }
    }
}

struct ProgressReporter<'a> {
    start: Instant,
    last_emit: Instant,
    interval: Duration,
    now: &'a mut dyn FnMut() -> Instant,
    on_progress: &'a mut dyn FnMut(ScanProgress),
}

impl<'a> ProgressReporter<'a> {
    fn new(
        interval: Duration,
        now: &'a mut dyn FnMut() -> Instant,
        on_progress: &'a mut dyn FnMut(ScanProgress),
    ) -> Self {
        let start = now();
        Self {
            start,
            last_emit: start,
            interval,
            now,
            on_progress,
        }
    }

    fn maybe_emit(&mut self, accum: &ProgressAccum) {
        let current = (self.now)();
        if current.saturating_duration_since(self.last_emit) >= self.interval {
            self.last_emit = current;
            let elapsed = current.saturating_duration_since(self.start);
            (self.on_progress)(accum.snapshot(ScanProgressState::Scanning, elapsed));
        }
    }

    fn emit_final(&mut self, accum: &ProgressAccum, state: ScanProgressState) -> ScanProgress {
        let current = (self.now)();
        let elapsed = current.saturating_duration_since(self.start);
        let snap = accum.snapshot(state, elapsed);
        (self.on_progress)(snap);
        snap
    }
}

/// Maximum number of simultaneously retained open directory file descriptors
/// (`root_fd`, active ancestor directory FDs on the DFS stack, a child directory
/// FD being opened, and any active listing `Dir` FD).
///
/// Peak calculation:
/// - `stack` holds `stack_len` retained directory FDs (1 for `root_fd` + 1 per
///   active ancestor).
/// - Descending into a child directory opens `child_fd` (`stack_len + 1`) and
///   temporarily opens `list_fd` inside `list_dir_children` (`stack_len + 2`),
///   dropping `list_fd` before pushing `child_fd` onto `stack`.
/// - Enforcing `stack_len + 2 <= MAX_OPEN_DIR_FDS` caps simultaneously retained
///   directory FDs at `64` (`stack_len <= 63` at rest, `64` at peak).
/// - Note for M5.3: a temporary `O_PATH` entry metadata FD will be closed
///   before opening a child directory, adding at most 1 non-retained metadata FD
///   when inspecting a single entry (`<= 64` directory FDs + `<= 1` temporary
///   metadata FD = `<= 65` total).
pub const MAX_OPEN_DIR_FDS: usize = 64;

const DIR_OPEN_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

const ENTRY_META_OPEN_FLAGS: OFlags = OFlags::PATH.union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);

const TRAVERSAL_RESOLVE_FLAGS: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);

/// Open `root` as a retained directory FD without following a final-component symlink.
///
/// Ancestor symlinks in `root` are allowed according to normal path resolution.
/// When `openat` returns `ENOTDIR`, a secondary `statat(..., AT_SYMLINK_NOFOLLOW)`
/// lookup distinguishes a final-component symlink (`RootIsSymlink`) from other
/// non-directory paths (`Io`). That error-classification lookup has a brief
/// pathname race if `root` changes concurrently, but root acquisition itself
/// remains strictly fail-closed: `openat` already rejected `root` and no FD is
/// opened or returned on that path.
fn open_root_fd(root: &Path) -> Result<(OwnedFd, u64), ScanError> {
    let root_fd = openat(CWD, root, DIR_OPEN_FLAGS, Mode::empty()).map_err(|err| {
        if err == Errno::LOOP {
            return ScanError::RootIsSymlink(root.to_path_buf());
        }
        if err == Errno::NOTDIR
            && let Ok(st) = statat(CWD, root, AtFlags::SYMLINK_NOFOLLOW)
            && FileType::from_raw_mode(st.st_mode) == FileType::Symlink
        {
            return ScanError::RootIsSymlink(root.to_path_buf());
        }
        ScanError::Io {
            path: root.to_path_buf(),
            message: err.to_string(),
        }
    })?;

    let root_stat = fstat(&root_fd).map_err(|err| ScanError::Io {
        path: root.to_path_buf(),
        message: err.to_string(),
    })?;

    Ok((root_fd, root_stat.st_dev))
}

fn probe_openat2_with<F>(root: &Path, root_fd: &OwnedFd, probe: F) -> Result<(), ScanError>
where
    F: FnOnce(&OwnedFd) -> rustix::io::Result<OwnedFd>,
{
    match probe(root_fd) {
        Ok(_probe_fd) => Ok(()),
        Err(err) if err == Errno::NOSYS || err == Errno::PERM => {
            Err(ScanError::UnsupportedKernelOrBlocked {
                path: root.to_path_buf(),
                message: format!("required openat2 capability unavailable or blocked: {err}"),
            })
        }
        Err(err) => Err(ScanError::Io {
            path: root.to_path_buf(),
            message: err.to_string(),
        }),
    }
}

fn probe_openat2_capability(root: &Path, root_fd: &OwnedFd) -> Result<(), ScanError> {
    probe_openat2_with(root, root_fd, |fd| {
        openat2(
            fd.as_fd(),
            ".",
            DIR_OPEN_FLAGS,
            Mode::empty(),
            TRAVERSAL_RESOLVE_FLAGS,
        )
    })
}

fn is_single_component_name(name: &std::ffi::OsStr) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty() && !bytes.contains(&b'/') && bytes != b"." && bytes != b".."
}

/// Maximum number of retries after an initial `EAGAIN` (1 initial attempt + 3 retries = 4 calls total).
pub const MAX_EAGAIN_RETRIES: usize = 3;

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|flag| flag.load(Ordering::Acquire))
}

#[derive(Debug, PartialEq, Eq)]
enum RetryError {
    Errno(Errno),
    Cancelled,
}

fn retry_on_eagain_cancellable<T, F>(
    mut op: F,
    cancel: Option<&AtomicBool>,
) -> Result<T, RetryError>
where
    F: FnMut() -> Result<T, Errno>,
{
    let mut attempts = 0usize;
    loop {
        if is_cancelled(cancel) {
            return Err(RetryError::Cancelled);
        }
        attempts += 1;
        match op() {
            Ok(val) => return Ok(val),
            Err(Errno::AGAIN) if attempts <= MAX_EAGAIN_RETRIES => continue,
            Err(err) => return Err(RetryError::Errno(err)),
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn retry_on_eagain<T, F>(op: F) -> Result<T, Errno>
where
    F: FnMut() -> Result<T, Errno>,
{
    retry_on_eagain_cancellable(op, None).map_err(|err| match err {
        RetryError::Errno(errno) => errno,
        RetryError::Cancelled => unreachable!("un-cancellable retry cannot be cancelled"),
    })
}

enum ListDirError {
    Errno(Errno),
    Cancelled,
}

fn list_dir_children_cancellable(
    dir_fd: &OwnedFd,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<OsString>, ListDirError> {
    list_dir_children_cancellable_with_hook(dir_fd, cancel, None)
}

fn list_dir_children_cancellable_with_hook(
    dir_fd: &OwnedFd,
    cancel: Option<&AtomicBool>,
    mut on_entry: Option<&mut dyn FnMut(&OsString)>,
) -> Result<Vec<OsString>, ListDirError> {
    if is_cancelled(cancel) {
        return Err(ListDirError::Cancelled);
    }
    let list_fd = retry_on_eagain_cancellable(
        || {
            openat2(
                dir_fd.as_fd(),
                ".",
                DIR_OPEN_FLAGS,
                Mode::empty(),
                TRAVERSAL_RESOLVE_FLAGS,
            )
        },
        cancel,
    )
    .map_err(|err| match err {
        RetryError::Errno(errno) => ListDirError::Errno(errno),
        RetryError::Cancelled => ListDirError::Cancelled,
    })?;
    let mut dir = Dir::new(list_fd).map_err(ListDirError::Errno)?;
    let mut children = Vec::new();
    for entry_res in &mut dir {
        if is_cancelled(cancel) {
            return Err(ListDirError::Cancelled);
        }
        let entry = entry_res.map_err(ListDirError::Errno)?;
        let name = OsString::from(std::ffi::OsStr::from_bytes(entry.file_name().to_bytes()));
        if name == "." || name == ".." {
            continue;
        }
        if let Some(hook) = on_entry.as_deref_mut() {
            hook(&name);
        }
        children.push(name);
    }
    Ok(children)
}

struct DirFrame {
    dir_fd: OwnedFd,
    rel_dir: PathBuf,
    children: Vec<OsString>,
}

fn is_same_device(root_dev: u64, entry_dev: u64) -> bool {
    root_dev == entry_dev
}

fn checked_add_u64(current: u64, delta: u64, counter: &'static str) -> Result<u64, ScanError> {
    current
        .checked_add(delta)
        .ok_or(ScanError::Overflow(counter))
}

struct RegularFileCandidate {
    rel_path: PathBuf,
    dev: u64,
    ino: u64,
    logical_bytes: u64,
    allocated_bytes: u64,
}

#[derive(Default)]
struct FolderAccum {
    file_count: u64,
    logical_bytes: u64,
    allocated_bytes: u64,
    incomplete: bool,
}

fn largest_entry_order(
    a_alloc: u64,
    a_log: u64,
    a_path: &Path,
    b_alloc: u64,
    b_log: u64,
    b_path: &Path,
) -> std::cmp::Ordering {
    b_alloc
        .cmp(&a_alloc)
        .then_with(|| b_log.cmp(&a_log))
        .then_with(|| a_path.cmp(b_path))
}

fn consider_largest_file(largest_files: &mut Vec<FileSizeEntry>, candidate: &RegularFileCandidate) {
    const TOP_N: usize = 10;
    let qualifies = if largest_files.len() < TOP_N {
        true
    } else if let Some(last) = largest_files.last() {
        largest_entry_order(
            candidate.allocated_bytes,
            candidate.logical_bytes,
            &candidate.rel_path,
            last.allocated_bytes,
            last.logical_bytes,
            &last.path,
        ) == std::cmp::Ordering::Less
    } else {
        false
    };

    if !qualifies {
        return;
    }

    let entry = FileSizeEntry {
        path: candidate.rel_path.clone(),
        logical_bytes: candidate.logical_bytes,
        allocated_bytes: candidate.allocated_bytes,
    };
    if largest_files.len() < TOP_N {
        largest_files.push(entry);
    } else if let Some(last) = largest_files.last_mut() {
        *last = entry;
    }
    largest_files.sort_by(|a, b| {
        largest_entry_order(
            a.allocated_bytes,
            a.logical_bytes,
            &a.path,
            b.allocated_bytes,
            b.logical_bytes,
            &b.path,
        )
    });
}

fn mark_ancestors_incomplete(folder_map: &mut BTreeMap<PathBuf, FolderAccum>, path: &Path) {
    for ancestor in path.ancestors() {
        if let Some(acc) = folder_map.get_mut(ancestor) {
            acc.incomplete = true;
        }
    }
}

type AggregatedCandidates = (
    u64,
    u64,
    u64,
    u64,
    Vec<PathBuf>,
    Vec<FileSizes>,
    Vec<FileSizeEntry>,
);

fn aggregate_candidates(
    candidates: Vec<RegularFileCandidate>,
    folder_map: &mut BTreeMap<PathBuf, FolderAccum>,
    cancel: Option<&AtomicBool>,
    mut on_candidate: Option<&mut dyn FnMut(&Path)>,
) -> Result<AggregatedCandidates, ScanError> {
    let mut file_count: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut allocated_bytes: u64 = 0;
    let mut deduplicated_hard_links: u64 = 0;
    let mut files: Vec<PathBuf> = Vec::with_capacity(candidates.len());
    let mut file_sizes: Vec<FileSizes> = Vec::with_capacity(candidates.len());
    let mut largest_files: Vec<FileSizeEntry> = Vec::with_capacity(10);
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();

    for candidate in candidates {
        if is_cancelled(cancel) {
            return Err(ScanError::Cancelled);
        }
        if let Some(hook) = on_candidate.as_deref_mut() {
            hook(&candidate.rel_path);
        }
        if seen_inodes.insert((candidate.dev, candidate.ino)) {
            file_count = checked_add_u64(file_count, 1, "file_count")?;
            total_bytes = checked_add_u64(total_bytes, candidate.logical_bytes, "total_bytes")?;
            allocated_bytes = checked_add_u64(
                allocated_bytes,
                candidate.allocated_bytes,
                "allocated_bytes",
            )?;
            for ancestor in candidate.rel_path.ancestors().skip(1) {
                if let Some(acc) = folder_map.get_mut(ancestor) {
                    acc.file_count = checked_add_u64(acc.file_count, 1, "folder.file_count")?;
                    acc.logical_bytes = checked_add_u64(
                        acc.logical_bytes,
                        candidate.logical_bytes,
                        "folder.logical_bytes",
                    )?;
                    acc.allocated_bytes = checked_add_u64(
                        acc.allocated_bytes,
                        candidate.allocated_bytes,
                        "folder.allocated_bytes",
                    )?;
                }
            }
            consider_largest_file(&mut largest_files, &candidate);
            file_sizes.push(FileSizes {
                logical_bytes: candidate.logical_bytes,
                allocated_bytes: candidate.allocated_bytes,
            });
            files.push(candidate.rel_path);
        } else {
            deduplicated_hard_links =
                checked_add_u64(deduplicated_hard_links, 1, "deduplicated_hard_links")?;
        }
    }

    Ok((
        file_count,
        total_bytes,
        allocated_bytes,
        deduplicated_hard_links,
        files,
        file_sizes,
        largest_files,
    ))
}

/// Scan `root` using descriptor-relative `openat2` traversal without following symbolic links.
///
/// M5.3 status: directory traversal is anchored to the retained `root_fd` using
/// `openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS |
/// RESOLVE_NO_XDEV`), single-component child names, `st_dev` verification, and
/// a `MAX_OPEN_DIR_FDS = 64` retained directory FD limit. Child-entry metadata
/// inspection uses `openat2` with `O_PATH | O_NOFOLLOW | O_CLOEXEC` + `fstat()`
/// (closing each temporary metadata FD before opening any child directory),
/// never opening FIFOs, sockets, or devices for ordinary reading.
///
/// Residual limitations:
/// - `RESOLVE_BENEATH` constrains lookups relative to an open directory FD, but
///   if an already-opened directory is moved outside `root` concurrently, it can
///   still be read through its open FD.
#[cfg(test)]
struct TestHooks<'a> {
    on_before_stat: &'a mut dyn FnMut(&Path),
    on_before_dir_open: &'a mut dyn FnMut(&Path),
    inject_openat2_err: &'a mut dyn FnMut(&Path, &str) -> Option<Errno>,
    live_dir_fds: usize,
    peak_dir_fds: usize,
}

#[cfg(test)]
impl<'a> TestHooks<'a> {
    fn record_dir_open(&mut self) {
        self.live_dir_fds += 1;
        if self.live_dir_fds > self.peak_dir_fds {
            self.peak_dir_fds = self.live_dir_fds;
        }
    }

    fn record_dir_close(&mut self) {
        self.live_dir_fds = self.live_dir_fds.saturating_sub(1);
    }
}

pub fn scan_dir(root: &Path) -> Result<ScanReport, ScanError> {
    #[cfg(test)]
    {
        let mut hooks = TestHooks {
            on_before_stat: &mut |_| {},
            on_before_dir_open: &mut |_| {},
            inject_openat2_err: &mut |_, _| None,
            live_dir_fds: 0,
            peak_dir_fds: 0,
        };
        scan_dir_core(root, Some(&mut hooks))
    }
    #[cfg(not(test))]
    {
        scan_dir_impl(root, None)
    }
}

/// Scan `root` using descriptor-relative `openat2` traversal, cancelling promptly
/// when `cancel` is set to `true`.
pub fn scan_dir_cancellable(root: &Path, cancel: &AtomicBool) -> Result<ScanReport, ScanError> {
    #[cfg(test)]
    {
        let mut hooks = TestHooks {
            on_before_stat: &mut |_| {},
            on_before_dir_open: &mut |_| {},
            inject_openat2_err: &mut |_, _| None,
            live_dir_fds: 0,
            peak_dir_fds: 0,
        };
        scan_dir_core_impl(root, Some(cancel), None, Some(&mut hooks)).0
    }
    #[cfg(not(test))]
    {
        scan_dir_impl(root, Some(cancel))
    }
}

/// Scan `root` with cooperative cancellation and a synchronous, time-throttled
/// progress callback invoked on the caller's thread.
///
/// Always shares the exact same descriptor-relative traversal core as [`scan_dir`]
/// and [`scan_dir_cancellable`]. Always invokes `on_progress` with one final
/// snapshot ([`ScanProgressState::Completed`], [`ScanProgressState::Cancelled`],
/// or [`ScanProgressState::Failed`]). Only [`ScanOutcome::Completed`] carries a
/// [`ScanReport`].
///
/// Blocked syscall limitation: a thread blocked inside a kernel syscall
/// (`openat2`, `fstat`, `getdents`) cannot be interrupted, and no progress or
/// elapsed-time updates arrive until that syscall returns.
pub fn scan_dir_with_progress<F>(
    root: &Path,
    cancel: &AtomicBool,
    progress_interval: Duration,
    mut on_progress: F,
) -> ScanOutcome
where
    F: FnMut(ScanProgress),
{
    let mut now = Instant::now;
    scan_dir_with_progress_clock(root, cancel, progress_interval, &mut now, &mut on_progress)
}

fn scan_dir_with_progress_clock(
    root: &Path,
    cancel: &AtomicBool,
    progress_interval: Duration,
    now: &mut dyn FnMut() -> Instant,
    on_progress: &mut dyn FnMut(ScanProgress),
) -> ScanOutcome {
    #[cfg(test)]
    {
        let mut hooks = TestHooks {
            on_before_stat: &mut |_| {},
            on_before_dir_open: &mut |_| {},
            inject_openat2_err: &mut |_, _| None,
            live_dir_fds: 0,
            peak_dir_fds: 0,
        };
        scan_dir_with_progress_clock_with_hooks(
            root,
            cancel,
            progress_interval,
            now,
            on_progress,
            Some(&mut hooks),
        )
    }
    #[cfg(not(test))]
    {
        let mut reporter = ProgressReporter::new(progress_interval, now, on_progress);
        let (res, accum) = scan_dir_core_impl(root, Some(cancel), Some(&mut reporter));
        match res {
            Ok(report) => {
                let progress = reporter.emit_final(&accum, ScanProgressState::Completed);
                ScanOutcome::Completed { report, progress }
            }
            Err(ScanError::Cancelled) => {
                let partial = reporter.emit_final(&accum, ScanProgressState::Cancelled);
                ScanOutcome::Cancelled { partial }
            }
            Err(error) => {
                let partial = reporter.emit_final(&accum, ScanProgressState::Failed);
                ScanOutcome::Failed { error, partial }
            }
        }
    }
}

#[cfg(test)]
fn scan_dir_with_progress_clock_with_hooks(
    root: &Path,
    cancel: &AtomicBool,
    progress_interval: Duration,
    now: &mut dyn FnMut() -> Instant,
    on_progress: &mut dyn FnMut(ScanProgress),
    hooks: Option<&mut TestHooks<'_>>,
) -> ScanOutcome {
    let mut reporter = ProgressReporter::new(progress_interval, now, on_progress);
    let (res, accum) = scan_dir_core_impl(root, Some(cancel), Some(&mut reporter), hooks);
    match res {
        Ok(report) => {
            let progress = reporter.emit_final(&accum, ScanProgressState::Completed);
            ScanOutcome::Completed { report, progress }
        }
        Err(ScanError::Cancelled) => {
            let partial = reporter.emit_final(&accum, ScanProgressState::Cancelled);
            ScanOutcome::Cancelled { partial }
        }
        Err(error) => {
            let partial = reporter.emit_final(&accum, ScanProgressState::Failed);
            ScanOutcome::Failed { error, partial }
        }
    }
}

#[cfg(test)]
fn scan_dir_with_hooks<F1, F2>(
    root: &Path,
    mut on_before_stat: F1,
    mut on_before_dir_open: F2,
) -> Result<ScanReport, ScanError>
where
    F1: FnMut(&Path),
    F2: FnMut(&Path),
{
    let mut hooks = TestHooks {
        on_before_stat: &mut on_before_stat,
        on_before_dir_open: &mut on_before_dir_open,
        inject_openat2_err: &mut |_, _| None,
        live_dir_fds: 0,
        peak_dir_fds: 0,
    };
    scan_dir_core(root, Some(&mut hooks))
}

#[cfg(not(test))]
fn scan_dir_impl(root: &Path, cancel: Option<&AtomicBool>) -> Result<ScanReport, ScanError> {
    scan_dir_core_impl(root, cancel, None).0
}

#[cfg(test)]
fn scan_dir_core(root: &Path, hooks: Option<&mut TestHooks<'_>>) -> Result<ScanReport, ScanError> {
    scan_dir_core_impl(root, None, None, hooks).0
}

fn scan_dir_core_impl(
    root: &Path,
    cancel: Option<&AtomicBool>,
    mut reporter: Option<&mut ProgressReporter<'_>>,
    #[cfg(test)] hooks: Option<&mut TestHooks<'_>>,
) -> (Result<ScanReport, ScanError>, ProgressAccum) {
    let mut accum = ProgressAccum::default();
    let res = scan_dir_core_inner(
        root,
        cancel,
        &mut accum,
        &mut reporter,
        #[cfg(test)]
        hooks,
    );
    (res, accum)
}

fn scan_dir_core_inner(
    root: &Path,
    cancel: Option<&AtomicBool>,
    accum: &mut ProgressAccum,
    reporter: &mut Option<&mut ProgressReporter<'_>>,
    #[cfg(test)] mut hooks: Option<&mut TestHooks<'_>>,
) -> Result<ScanReport, ScanError> {
    if is_cancelled(cancel) {
        return Err(ScanError::Cancelled);
    }

    let (root_fd, root_dev) = open_root_fd(root)?;
    #[cfg(test)]
    if let Some(h) = hooks.as_deref_mut() {
        h.record_dir_open();
    }

    if is_cancelled(cancel) {
        drop(root_fd);
        #[cfg(test)]
        if let Some(h) = hooks.as_deref_mut() {
            h.record_dir_close();
        }
        return Err(ScanError::Cancelled);
    }

    if let Err(err) = probe_openat2_capability(root, &root_fd) {
        drop(root_fd);
        #[cfg(test)]
        if let Some(h) = hooks.as_deref_mut() {
            h.record_dir_close();
        }
        return Err(err);
    }

    let root_children = match list_dir_children_cancellable(&root_fd, cancel) {
        Ok(c) => c,
        Err(ListDirError::Cancelled) => {
            drop(root_fd);
            #[cfg(test)]
            if let Some(h) = hooks.as_deref_mut() {
                h.record_dir_close();
            }
            return Err(ScanError::Cancelled);
        }
        Err(ListDirError::Errno(Errno::NOSYS)) => {
            drop(root_fd);
            #[cfg(test)]
            if let Some(h) = hooks.as_deref_mut() {
                h.record_dir_close();
            }
            return Err(ScanError::UnsupportedKernelOrBlocked {
                path: root.to_path_buf(),
                message: "required openat2 capability unavailable (ENOSYS)".to_string(),
            });
        }
        Err(ListDirError::Errno(err)) => {
            drop(root_fd);
            #[cfg(test)]
            if let Some(h) = hooks.as_deref_mut() {
                h.record_dir_close();
            }
            return Err(ScanError::Io {
                path: root.to_path_buf(),
                message: std::io::Error::from(err).to_string(),
            });
        }
    };

    let mut candidates: Vec<RegularFileCandidate> = Vec::new();
    let mut folder_map: BTreeMap<PathBuf, FolderAccum> = BTreeMap::new();
    folder_map.insert(PathBuf::new(), FolderAccum::default());
    let mut skipped_symlinks: Vec<PathBuf> = Vec::new();
    let mut skipped_mount_points: Vec<PathBuf> = Vec::new();
    let mut errors: Vec<ScanEntryError> = Vec::new();

    let mut stack: Vec<DirFrame> = vec![DirFrame {
        dir_fd: root_fd,
        rel_dir: PathBuf::new(),
        children: root_children,
    }];

    while !stack.is_empty() {
        accum.sync_vec_counts(
            skipped_symlinks.len(),
            skipped_mount_points.len(),
            errors.len(),
        );
        if let Some(rep) = reporter.as_deref_mut() {
            rep.maybe_emit(accum);
        }
        if is_cancelled(cancel) {
            #[cfg(test)]
            if let Some(h) = hooks.as_deref_mut() {
                while !stack.is_empty() {
                    stack.pop();
                    h.record_dir_close();
                }
            }
            return Err(ScanError::Cancelled);
        }
        let stack_len = stack.len();
        let top = stack.last_mut().expect("stack is non-empty");
        let Some(child_name) = top.children.pop() else {
            stack.pop();
            #[cfg(test)]
            if let Some(h) = hooks.as_deref_mut() {
                h.record_dir_close();
            }
            continue;
        };

        let rel_path = top.rel_dir.join(&child_name);
        if !is_single_component_name(&child_name) {
            errors.push(ScanEntryError {
                path: rel_path,
                message: "invalid non-single-component directory entry name".to_string(),
            });
            continue;
        }

        #[cfg(test)]
        if let Some(h) = hooks.as_deref_mut() {
            (h.on_before_stat)(&rel_path);
        }

        let entry_fd = match retry_on_eagain_cancellable(
            || {
                #[cfg(test)]
                if let Some(h) = hooks.as_deref_mut()
                    && let Some(injected) = (h.inject_openat2_err)(&rel_path, "entry_meta")
                {
                    return Err(injected);
                }
                openat2(
                    top.dir_fd.as_fd(),
                    &child_name,
                    ENTRY_META_OPEN_FLAGS,
                    Mode::empty(),
                    TRAVERSAL_RESOLVE_FLAGS,
                )
            },
            cancel,
        ) {
            Ok(fd) => fd,
            Err(RetryError::Cancelled) => {
                #[cfg(test)]
                if let Some(h) = hooks.as_deref_mut() {
                    while !stack.is_empty() {
                        stack.pop();
                        h.record_dir_close();
                    }
                }
                return Err(ScanError::Cancelled);
            }
            Err(RetryError::Errno(Errno::NOSYS)) => {
                #[cfg(test)]
                if let Some(h) = hooks.as_deref_mut() {
                    while !stack.is_empty() {
                        stack.pop();
                        h.record_dir_close();
                    }
                }
                return Err(ScanError::UnsupportedKernelOrBlocked {
                    path: rel_path,
                    message: "required openat2 capability unavailable (ENOSYS)".to_string(),
                });
            }
            Err(RetryError::Errno(Errno::LOOP)) => {
                skipped_symlinks.push(rel_path);
                continue;
            }
            Err(RetryError::Errno(Errno::XDEV)) => {
                errors.push(ScanEntryError {
                    path: rel_path,
                    message: "mount or resolution-boundary violation (EXDEV)".to_string(),
                });
                continue;
            }
            Err(RetryError::Errno(err)) => {
                errors.push(ScanEntryError {
                    path: rel_path,
                    message: std::io::Error::from(err).to_string(),
                });
                continue;
            }
        };

        let st = match fstat(&entry_fd) {
            Ok(st) => st,
            Err(err) => {
                errors.push(ScanEntryError {
                    path: rel_path,
                    message: std::io::Error::from(err).to_string(),
                });
                continue;
            }
        };

        // Save (st_dev, st_ino) before closing the temporary O_PATH metadata FD so
        // directory opening can verify the same inode is opened.
        let expected_identity = (st.st_dev, st.st_ino);

        // Close the temporary O_PATH metadata FD before opening any child directory
        // so total FDs stay within <= 64 retained directory FDs + <= 1 temporary metadata FD.
        drop(entry_fd);

        if !is_same_device(root_dev, st.st_dev) {
            skipped_mount_points.push(rel_path);
            continue;
        }

        let file_type = FileType::from_raw_mode(st.st_mode);
        if file_type == FileType::Symlink {
            skipped_symlinks.push(rel_path);
        } else if file_type == FileType::RegularFile {
            let logical_bytes = u64::try_from(st.st_size).map_err(|_| ScanError::Io {
                path: rel_path.clone(),
                message: "negative file size".to_string(),
            })?;
            let blocks = u64::try_from(st.st_blocks).map_err(|_| ScanError::Io {
                path: rel_path.clone(),
                message: "negative block count".to_string(),
            })?;
            let allocated_bytes = blocks
                .checked_mul(512)
                .ok_or(ScanError::Overflow("allocated_bytes"))?;
            candidates.push(RegularFileCandidate {
                rel_path,
                dev: st.st_dev,
                ino: st.st_ino,
                logical_bytes,
                allocated_bytes,
            });
            accum.record_file(logical_bytes, allocated_bytes);
        } else if file_type == FileType::Directory {
            // Opening `child_fd` plus its temporary `list_fd` requires 2 additional
            // directory FDs alongside the `stack.len()` FDs already retained.
            if stack_len + 2 > MAX_OPEN_DIR_FDS {
                errors.push(ScanEntryError {
                    path: rel_path,
                    message: format!(
                        "directory depth exceeds retained FD limit ({MAX_OPEN_DIR_FDS})"
                    ),
                });
                continue;
            }

            #[cfg(test)]
            if let Some(h) = hooks.as_deref_mut() {
                (h.on_before_dir_open)(&rel_path);
            }

            let child_fd = match retry_on_eagain_cancellable(
                || {
                    #[cfg(test)]
                    if let Some(h) = hooks.as_deref_mut()
                        && let Some(injected) = (h.inject_openat2_err)(&rel_path, "dir_open")
                    {
                        return Err(injected);
                    }
                    openat2(
                        top.dir_fd.as_fd(),
                        &child_name,
                        DIR_OPEN_FLAGS,
                        Mode::empty(),
                        TRAVERSAL_RESOLVE_FLAGS,
                    )
                },
                cancel,
            ) {
                Ok(fd) => fd,
                Err(RetryError::Cancelled) => {
                    #[cfg(test)]
                    if let Some(h) = hooks.as_deref_mut() {
                        while !stack.is_empty() {
                            stack.pop();
                            h.record_dir_close();
                        }
                    }
                    return Err(ScanError::Cancelled);
                }
                Err(RetryError::Errno(Errno::NOSYS)) => {
                    #[cfg(test)]
                    if let Some(h) = hooks.as_deref_mut() {
                        while !stack.is_empty() {
                            stack.pop();
                            h.record_dir_close();
                        }
                    }
                    return Err(ScanError::UnsupportedKernelOrBlocked {
                        path: rel_path,
                        message: "required openat2 capability unavailable (ENOSYS)".to_string(),
                    });
                }
                Err(RetryError::Errno(Errno::LOOP)) => {
                    skipped_symlinks.push(rel_path);
                    continue;
                }
                Err(RetryError::Errno(Errno::XDEV)) => {
                    errors.push(ScanEntryError {
                        path: rel_path,
                        message: "mount or resolution-boundary violation (EXDEV)".to_string(),
                    });
                    continue;
                }
                Err(RetryError::Errno(Errno::NOTDIR)) => {
                    errors.push(ScanEntryError {
                        path: rel_path,
                        message: std::io::Error::from(Errno::NOTDIR).to_string(),
                    });
                    continue;
                }
                Err(RetryError::Errno(err)) => {
                    errors.push(ScanEntryError {
                        path: rel_path,
                        message: std::io::Error::from(err).to_string(),
                    });
                    continue;
                }
            };

            let child_stat = match fstat(&child_fd) {
                Ok(st) => st,
                Err(err) => {
                    errors.push(ScanEntryError {
                        path: rel_path,
                        message: std::io::Error::from(err).to_string(),
                    });
                    continue;
                }
            };

            if (child_stat.st_dev, child_stat.st_ino) != expected_identity {
                drop(child_fd);
                errors.push(ScanEntryError {
                    path: rel_path,
                    message: "directory identity changed between inspection and open".to_string(),
                });
                continue;
            }

            if !is_same_device(root_dev, child_stat.st_dev) {
                drop(child_fd);
                skipped_mount_points.push(rel_path);
                continue;
            }

            let child_children = match list_dir_children_cancellable(&child_fd, cancel) {
                Ok(children) => children,
                Err(ListDirError::Cancelled) => {
                    drop(child_fd);
                    #[cfg(test)]
                    if let Some(h) = hooks.as_deref_mut() {
                        while !stack.is_empty() {
                            stack.pop();
                            h.record_dir_close();
                        }
                    }
                    return Err(ScanError::Cancelled);
                }
                Err(ListDirError::Errno(Errno::NOSYS)) => {
                    drop(child_fd);
                    #[cfg(test)]
                    if let Some(h) = hooks.as_deref_mut() {
                        while !stack.is_empty() {
                            stack.pop();
                            h.record_dir_close();
                        }
                    }
                    return Err(ScanError::UnsupportedKernelOrBlocked {
                        path: rel_path,
                        message: "required openat2 capability unavailable (ENOSYS)".to_string(),
                    });
                }
                Err(ListDirError::Errno(err)) => {
                    drop(child_fd);
                    errors.push(ScanEntryError {
                        path: rel_path,
                        message: std::io::Error::from(err).to_string(),
                    });
                    continue;
                }
            };

            #[cfg(test)]
            if let Some(h) = hooks.as_deref_mut() {
                h.record_dir_open();
            }

            folder_map.entry(rel_path.clone()).or_default();
            stack.push(DirFrame {
                dir_fd: child_fd,
                rel_dir: rel_path,
                children: child_children,
            });
        }
    }

    accum.sync_vec_counts(
        skipped_symlinks.len(),
        skipped_mount_points.len(),
        errors.len(),
    );
    candidates.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let (
        file_count,
        total_bytes,
        allocated_bytes,
        deduplicated_hard_links,
        files,
        file_sizes,
        largest_files,
    ) = aggregate_candidates(candidates, &mut folder_map, cancel, None)?;

    for err in &errors {
        mark_ancestors_incomplete(&mut folder_map, &err.path);
    }
    for mnt in &skipped_mount_points {
        mark_ancestors_incomplete(&mut folder_map, mnt);
    }

    let folders: Vec<FolderSummary> = folder_map
        .into_iter()
        .map(|(path, acc)| FolderSummary {
            path,
            file_count: acc.file_count,
            logical_bytes: acc.logical_bytes,
            allocated_bytes: acc.allocated_bytes,
            incomplete: acc.incomplete,
        })
        .collect();

    skipped_symlinks.sort();
    skipped_mount_points.sort();
    errors.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.message.cmp(&b.message)));

    Ok(ScanReport {
        file_count,
        total_bytes,
        allocated_bytes,
        deduplicated_hard_links,
        largest_files,
        files,
        file_sizes,
        folders,
        skipped_symlinks,
        skipped_mount_points,
        errors,
    })
}

/// Format a human-readable, read-only scan summary.
pub fn format_scan_report(root: &Path, report: &ScanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Scan root: {}", root.display());
    let _ = writeln!(out, "Files (unique inodes): {}", report.file_count);
    let _ = writeln!(
        out,
        "Deduplicated hard links: {}",
        report.deduplicated_hard_links
    );
    let _ = writeln!(out, "Estimated logical size: {} bytes", report.total_bytes);
    let _ = writeln!(
        out,
        "Estimated allocated size: {} bytes",
        report.allocated_bytes
    );

    let _ = writeln!(out, "Largest 10 files (estimated):");
    if report.largest_files.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for entry in &report.largest_files {
            let _ = writeln!(
                out,
                "  {} (estimated allocated: {} bytes, estimated logical: {} bytes)",
                entry.path.display(),
                entry.allocated_bytes,
                entry.logical_bytes
            );
        }
    }

    let _ = writeln!(out, "Skipped symlinks: {}", report.skipped_symlinks.len());
    for path in &report.skipped_symlinks {
        let _ = writeln!(out, "  {}", path.display());
    }

    if report.is_incomplete() {
        let _ = writeln!(out, "WARNING: INCOMPLETE SCAN");
        if !report.skipped_mount_points.is_empty() {
            let _ = writeln!(
                out,
                "Skipped mount points: {}",
                report.skipped_mount_points.len()
            );
            for path in &report.skipped_mount_points {
                let _ = writeln!(out, "  {}", path.display());
            }
        }
        if !report.errors.is_empty() {
            let _ = writeln!(out, "Errors: {}", report.errors.len());
            for err in &report.errors {
                let _ = writeln!(out, "  {}: {}", err.path.display(), err.message);
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // NOTE: These unit tests use synthetic device IDs and `u64::MAX` values to
    // validate the device-comparison and checked-arithmetic helpers only. They
    // do not create real mounts or test traversal across a real mount point.

    #[test]
    fn device_comparison_matches_equal_and_rejects_different_ids() {
        assert!(is_same_device(42, 42));
        assert!(!is_same_device(42, 43));
    }

    #[test]
    fn checked_add_accumulates_within_bounds() {
        assert_eq!(checked_add_u64(0, 1, "file_count"), Ok(1));
        assert_eq!(checked_add_u64(10, 5, "total_bytes"), Ok(15));
    }

    #[test]
    fn checked_add_errors_on_file_count_overflow() {
        assert_eq!(
            checked_add_u64(u64::MAX, 1, "file_count"),
            Err(ScanError::Overflow("file_count"))
        );
    }

    #[test]
    fn checked_add_errors_on_total_bytes_overflow() {
        assert_eq!(
            checked_add_u64(u64::MAX, 1, "total_bytes"),
            Err(ScanError::Overflow("total_bytes"))
        );
        assert_eq!(
            checked_add_u64(u64::MAX - 4, 5, "total_bytes"),
            Err(ScanError::Overflow("total_bytes"))
        );
    }

    #[test]
    fn m5_1_open_root_fd_accepts_dir_and_rejects_final_symlink() {
        use std::fs;
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m5_1_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());

        let real_dir = base.join("real_dir");
        fs::create_dir(&real_dir).expect("create real_dir");
        let link_dir = base.join("link_dir");
        symlink(&real_dir, &link_dir).expect("create symlink to dir");

        let open_ok = open_root_fd(&real_dir);
        assert!(open_ok.is_ok(), "real directory root must open");
        if let Ok((fd, _dev)) = open_ok {
            assert!(
                probe_openat2_capability(&real_dir, &fd).is_ok(),
                "openat2 probe should succeed on supported Linux kernel"
            );
        }

        let open_link = open_root_fd(&link_dir);
        assert_eq!(open_link.err(), Some(ScanError::RootIsSymlink(link_dir)));
    }

    #[test]
    fn m5_1_openat2_probe_fails_closed_on_enosys_and_eperm() {
        let base = std::env::temp_dir();
        let (fd, _) = open_root_fd(&base).expect("open temp dir");

        let enosys = probe_openat2_with(&base, &fd, |_| Err(Errno::NOSYS));
        assert!(matches!(
            enosys,
            Err(ScanError::UnsupportedKernelOrBlocked { .. })
        ));

        let eperm = probe_openat2_with(&base, &fd, |_| Err(Errno::PERM));
        assert!(matches!(
            eperm,
            Err(ScanError::UnsupportedKernelOrBlocked { .. })
        ));
    }

    #[test]
    fn m5_1_openat2_probe_does_not_misclassify_eacces() {
        let base = std::env::temp_dir();
        let (fd, _) = open_root_fd(&base).expect("open temp dir");

        let eacces = probe_openat2_with(&base, &fd, |_| Err(Errno::ACCESS));
        assert!(matches!(eacces, Err(ScanError::Io { .. })));
    }

    #[test]
    fn m5_2_deterministic_dir_to_symlink_replacement_does_not_escape() {
        use std::fs;
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m5_2_race_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());

        let inside = base.join("inside");
        let outside = base.join("outside");
        let victim = inside.join("victim");
        fs::create_dir(&inside).expect("create inside");
        fs::create_dir(&outside).expect("create outside");
        fs::create_dir(&victim).expect("create victim");
        fs::write(outside.join("secret.txt"), b"OUTSIDE_SECRET").expect("write outside");
        fs::write(inside.join("ok.txt"), b"ok").expect("write inside ok");

        let mut swapped = false;
        let report = scan_dir_with_hooks(
            &inside,
            |_| {},
            |rel| {
                if !swapped && rel == Path::new("victim") {
                    fs::remove_dir(&victim).expect("remove victim dir");
                    symlink(&outside, &victim).expect("replace victim with symlink to outside");
                    swapped = true;
                }
            },
        )
        .expect("scan should complete without following replaced symlink");

        assert!(
            swapped,
            "race hook between statat and openat2 must have triggered"
        );
        assert!(report.is_incomplete());
        assert_eq!(report.file_count, 1);
        assert_eq!(report.total_bytes, 2);
        assert_eq!(report.files, vec![PathBuf::from("ok.txt")]);
        assert!(
            report.skipped_symlinks.contains(&PathBuf::from("victim"))
                || report.errors.iter().any(|e| e.path == Path::new("victim")),
            "replaced symlink must be rejected (skipped_symlinks={:?}, errors={:?})",
            report.skipped_symlinks,
            report.errors
        );
    }

    #[test]
    fn m5_2_enforces_max_open_dir_fds_without_fallback() {
        use std::fs;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m5_2_depth_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());

        // `root_fd` occupies stack[0] (stack_len = 1).
        // Descending through `d0`..=`d61` reaches stack_len = 63 (63 + 1 list_fd = 64 <= MAX_OPEN_DIR_FDS).
        // Attempting to descend into `d62` would require 63 + 2 = 65 > MAX_OPEN_DIR_FDS and must stop.
        let mut cur = base.clone();
        let mut expected_ok_rel = PathBuf::new();
        for i in 0..(MAX_OPEN_DIR_FDS - 1) {
            let name = format!("d{i}");
            cur = cur.join(&name);
            fs::create_dir(&cur).expect("create nested dir");
            if i < MAX_OPEN_DIR_FDS - 2 {
                expected_ok_rel.push(&name);
            }
            if i == MAX_OPEN_DIR_FDS - 3 {
                fs::write(cur.join("ok.txt"), b"ok").expect("write ok file at max allowed depth");
                expected_ok_rel.push("ok.txt");
            }
        }
        fs::write(cur.join("too_deep.txt"), b"deep").expect("write deep file");

        let report = scan_dir(&base).expect("scan should report depth limit as incomplete");

        assert!(report.is_incomplete());
        assert_eq!(report.file_count, 1);
        assert_eq!(report.files, vec![expected_ok_rel.clone()]);
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.message.contains("retained FD limit")),
            "expected retained FD limit error, got: {:?}",
            report.errors
        );

        let deepest_visited = expected_ok_rel.parent().expect("parent of ok.txt");
        let unopened_child = deepest_visited.join(format!("d{}", MAX_OPEN_DIR_FDS - 2));
        let root_folder = report
            .folders
            .iter()
            .find(|f| f.path == Path::new(""))
            .expect("root folder summary");
        assert!(root_folder.incomplete);
        let deepest_folder = report
            .folders
            .iter()
            .find(|f| f.path == deepest_visited)
            .expect("deepest visited folder summary");
        assert!(deepest_folder.incomplete);
        assert!(
            !report.folders.iter().any(|f| f.path == unopened_child),
            "unopened child directory must not have a fabricated summary"
        );
    }

    #[test]
    fn m5_3_fifo_inspection_does_not_block() {
        use rustix::fs::mknodat;
        use std::fs;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m5_3_fifo_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());

        fs::write(base.join("ok.txt"), b"hello").expect("write ok.txt");
        let fifo_path = base.join("pipe.fifo");
        mknodat(CWD, &fifo_path, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)
            .expect("create FIFO special file");

        let report = scan_dir(&base).expect("scan with FIFO must not block or fail");

        assert_eq!(report.file_count, 1);
        assert_eq!(report.total_bytes, 5);
        assert_eq!(report.files, vec![PathBuf::from("ok.txt")]);
        assert!(report.skipped_symlinks.is_empty());
        assert!(report.skipped_mount_points.is_empty());
        assert!(report.errors.is_empty());
    }

    #[test]
    fn m5_3_deterministic_dir_to_dir_replacement_is_rejected() {
        use std::fs;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m5_3_dirswap_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());

        let inside = base.join("inside");
        let outside = base.join("outside");
        let victim = inside.join("victim");
        let replacement = outside.join("replacement");
        fs::create_dir(&inside).expect("create inside");
        fs::create_dir(&outside).expect("create outside");
        fs::create_dir(&victim).expect("create victim");
        fs::create_dir(&replacement).expect("create replacement");
        fs::write(inside.join("ok.txt"), b"ok").expect("write ok.txt");
        fs::write(replacement.join("secret.txt"), b"SWAPPED_DIR").expect("write secret.txt");

        let mut swapped = false;
        let report = scan_dir_with_hooks(
            &inside,
            |_| {},
            |rel| {
                if !swapped && rel == Path::new("victim") {
                    fs::remove_dir(&victim).expect("remove original victim");
                    fs::rename(&replacement, &victim)
                        .expect("rename replacement directory onto victim");
                    swapped = true;
                }
            },
        )
        .expect("scan should detect identity change without traversing replacement");

        assert!(swapped, "dir-swap race hook must have triggered");
        assert!(report.is_incomplete());
        assert_eq!(report.file_count, 1);
        assert_eq!(report.files, vec![PathBuf::from("ok.txt")]);
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.path == Path::new("victim") && e.message.contains("identity changed")),
            "expected identity-changed error for victim, got: {:?}",
            report.errors
        );
    }

    #[test]
    fn m5_4_retry_on_eagain_succeeds_on_fourth_call_and_fails_after_four() {
        let mut calls_ok = 0usize;
        let ok_res = retry_on_eagain(|| {
            calls_ok += 1;
            if calls_ok < 4 {
                Err(Errno::AGAIN)
            } else {
                Ok(42u32)
            }
        });
        assert_eq!(ok_res, Ok(42));
        assert_eq!(calls_ok, 4);

        let mut calls_fail = 0usize;
        let fail_res: Result<u32, Errno> = retry_on_eagain(|| {
            calls_fail += 1;
            Err(Errno::AGAIN)
        });
        assert_eq!(fail_res, Err(Errno::AGAIN));
        assert_eq!(calls_fail, 4);
    }

    #[test]
    fn m5_4_child_enosys_is_fatal_and_releases_fds() {
        use std::fs;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m5_4_enosys_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());
        fs::write(base.join("a.txt"), b"hi").expect("write a.txt");

        let mut hooks = TestHooks {
            on_before_stat: &mut |_| {},
            on_before_dir_open: &mut |_| {},
            inject_openat2_err: &mut |_, stage| {
                if stage == "entry_meta" {
                    Some(Errno::NOSYS)
                } else {
                    None
                }
            },
            live_dir_fds: 0,
            peak_dir_fds: 0,
        };
        let res = scan_dir_core(&base, Some(&mut hooks));
        assert!(matches!(
            res,
            Err(ScanError::UnsupportedKernelOrBlocked { .. })
        ));
        assert_eq!(hooks.live_dir_fds, 0, "all dir FDs must be released on Err");
    }

    #[test]
    fn m5_4_child_eperm_and_emfile_mark_scan_incomplete_and_release_fds() {
        use std::fs;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m5_4_errs_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());
        fs::write(base.join("ok.txt"), b"ok").expect("write ok.txt");
        fs::write(base.join("perm.txt"), b"no").expect("write perm.txt");
        fs::create_dir(base.join("mfile_dir")).expect("create mfile_dir");

        let mut hooks = TestHooks {
            on_before_stat: &mut |_| {},
            on_before_dir_open: &mut |_| {},
            inject_openat2_err: &mut |rel, stage| {
                if rel == Path::new("perm.txt") && stage == "entry_meta" {
                    Some(Errno::PERM)
                } else if rel == Path::new("mfile_dir") && stage == "dir_open" {
                    Some(Errno::MFILE)
                } else {
                    None
                }
            },
            live_dir_fds: 0,
            peak_dir_fds: 0,
        };
        let report = scan_dir_core(&base, Some(&mut hooks)).expect("child EPERM/EMFILE non-fatal");
        assert!(report.is_incomplete());
        assert_eq!(report.file_count, 1);
        assert_eq!(report.files, vec![PathBuf::from("ok.txt")]);
        assert_eq!(report.errors.len(), 2);
        assert_eq!(hooks.live_dir_fds, 0, "all dir FDs must be released on Ok");
        assert!(hooks.peak_dir_fds <= MAX_OPEN_DIR_FDS);
    }

    #[test]
    fn m5_4_disappearing_entry_is_recorded_as_non_fatal_error() {
        use std::fs;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m5_4_enoent_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());
        fs::write(base.join("ok.txt"), b"ok").expect("write ok.txt");
        let vanishing = base.join("vanishing.txt");
        fs::write(&vanishing, b"bye").expect("write vanishing.txt");

        let mut removed = false;
        let report = scan_dir_with_hooks(
            &base,
            |rel| {
                if !removed && rel == Path::new("vanishing.txt") {
                    fs::remove_file(&vanishing).expect("remove vanishing.txt");
                    removed = true;
                }
            },
            |_| {},
        )
        .expect("disappearing entry should be non-fatal");

        assert!(removed);
        assert!(report.is_incomplete());
        assert_eq!(report.file_count, 1);
        assert_eq!(report.errors.len(), 1);
        assert_eq!(report.errors[0].path, PathBuf::from("vanishing.txt"));
    }

    #[test]
    fn m6_ancestor_symlink_in_root_path_is_allowed() {
        use std::fs;
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m6_anc_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());

        let real_parent = base.join("real_parent");
        let target = real_parent.join("target");
        fs::create_dir_all(&target).expect("create target");
        fs::write(target.join("ok.txt"), b"ok").expect("write ok.txt");

        let link_parent = base.join("link_parent");
        symlink(&real_parent, &link_parent).expect("create ancestor symlink");

        let report = scan_dir(&link_parent.join("target"))
            .expect("ancestor symlink in root path should be allowed");
        assert_eq!(report.file_count, 1);
        assert_eq!(report.total_bytes, 2);
        assert_eq!(report.files, vec![PathBuf::from("ok.txt")]);
        assert!(!report.is_incomplete());
    }

    #[test]
    fn m6_deterministic_file_to_symlink_replacement_does_not_escape() {
        use std::fs;
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m6_fileswap_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());

        let inside = base.join("inside");
        let outside = base.join("outside");
        fs::create_dir(&inside).expect("create inside");
        fs::create_dir(&outside).expect("create outside");
        let target = inside.join("target.txt");
        fs::write(&target, b"in").expect("write target");
        let secret = outside.join("secret.bin");
        fs::write(&secret, [b'S'; 64]).expect("write outside secret");

        let mut swapped = false;
        let report = scan_dir_with_hooks(
            &inside,
            |rel| {
                if !swapped && rel == Path::new("target.txt") {
                    fs::remove_file(&target).expect("remove target");
                    symlink(&secret, &target).expect("replace file with symlink to outside");
                    swapped = true;
                }
            },
            |_| {},
        )
        .expect("scan should skip replaced file symlink");

        assert!(swapped, "on_before_stat hook must have triggered");
        assert_eq!(report.file_count, 0);
        assert_eq!(report.total_bytes, 0);
        assert_eq!(report.skipped_symlinks, vec![PathBuf::from("target.txt")]);
    }

    #[test]
    fn m6_child_dir_open_enosys_is_fatal_and_releases_fds() {
        use std::fs;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m6_enosys_dir_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());
        fs::create_dir(base.join("sub")).expect("create sub");

        let mut hooks = TestHooks {
            on_before_stat: &mut |_| {},
            on_before_dir_open: &mut |_| {},
            inject_openat2_err: &mut |_, stage| {
                if stage == "dir_open" {
                    Some(Errno::NOSYS)
                } else {
                    None
                }
            },
            live_dir_fds: 0,
            peak_dir_fds: 0,
        };
        let res = scan_dir_core(&base, Some(&mut hooks));
        assert!(matches!(
            res,
            Err(ScanError::UnsupportedKernelOrBlocked { .. })
        ));
        assert_eq!(hooks.live_dir_fds, 0);
    }

    #[test]
    fn m6_scan_retries_eagain_up_to_three_times_and_records_after_four() {
        use std::fs;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m6_eagain_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());
        fs::write(base.join("a.txt"), b"aaa").expect("write a.txt");
        fs::write(base.join("b.txt"), b"bbb").expect("write b.txt");

        let mut a_calls = 0usize;
        let mut b_calls = 0usize;
        let mut hooks = TestHooks {
            on_before_stat: &mut |_| {},
            on_before_dir_open: &mut |_| {},
            inject_openat2_err: &mut |rel, stage| {
                if stage != "entry_meta" {
                    return None;
                }
                if rel == Path::new("a.txt") {
                    a_calls += 1;
                    if a_calls <= MAX_EAGAIN_RETRIES {
                        return Some(Errno::AGAIN);
                    }
                } else if rel == Path::new("b.txt") {
                    b_calls += 1;
                    return Some(Errno::AGAIN);
                }
                None
            },
            live_dir_fds: 0,
            peak_dir_fds: 0,
        };

        let report = scan_dir_core(&base, Some(&mut hooks)).expect("EAGAIN on child is non-fatal");
        assert_eq!(hooks.live_dir_fds, 0);
        assert_eq!(a_calls, 4);
        assert_eq!(b_calls, 4);
        assert_eq!(report.file_count, 1);
        assert_eq!(report.files, vec![PathBuf::from("a.txt")]);
        assert!(report.is_incomplete());
        assert_eq!(report.errors.len(), 1);
        assert_eq!(report.errors[0].path, PathBuf::from("b.txt"));
    }

    #[test]
    fn m6_peak_dir_fds_never_exceeds_max_open_dir_fds() {
        use std::fs;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m6_peak_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());

        let mut cur = base.clone();
        for i in 0..(MAX_OPEN_DIR_FDS + 1) {
            cur = cur.join(format!("d{i}"));
            fs::create_dir(&cur).expect("create nested dir");
        }

        let mut hooks = TestHooks {
            on_before_stat: &mut |_| {},
            on_before_dir_open: &mut |_| {},
            inject_openat2_err: &mut |_, _| None,
            live_dir_fds: 0,
            peak_dir_fds: 0,
        };

        let report = scan_dir_core(&base, Some(&mut hooks)).expect("scan deep tree");
        assert!(report.is_incomplete());
        assert_eq!(hooks.live_dir_fds, 0);
        assert!(
            hooks.peak_dir_fds <= MAX_OPEN_DIR_FDS,
            "peak_dir_fds ({}) exceeded MAX_OPEN_DIR_FDS ({})",
            hooks.peak_dir_fds,
            MAX_OPEN_DIR_FDS
        );
    }

    #[test]
    fn m8_1_file_sizes_align_with_files_and_nested_folders_aggregate_with_hard_links() {
        use std::fs;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m8_1_agg_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());

        fs::create_dir_all(base.join("sub/deep")).expect("create sub/deep");
        fs::create_dir(base.join("empty_dir")).expect("create empty_dir");

        let a = base.join("a.txt");
        fs::write(&a, b"hello").expect("write a.txt");
        fs::hard_link(&a, base.join("sub/a_link.txt")).expect("hard link a.txt");
        fs::write(base.join("sub/deep/c.bin"), b"1234567890").expect("write c.bin");

        let report = scan_dir(&base).expect("scan nested fixture");

        assert_eq!(report.files.len(), report.file_sizes.len());
        assert_eq!(
            report.files,
            vec![PathBuf::from("a.txt"), PathBuf::from("sub/deep/c.bin")]
        );
        assert_eq!(report.file_sizes[0].logical_bytes, 5);
        assert_eq!(report.file_sizes[1].logical_bytes, 10);
        assert_eq!(report.deduplicated_hard_links, 1);

        let find_folder = |p: &str| {
            report
                .folders
                .iter()
                .find(|f| f.path == Path::new(p))
                .expect("folder summary present")
        };

        let root_f = find_folder("");
        assert_eq!(root_f.file_count, 2);
        assert_eq!(root_f.logical_bytes, 15);
        assert_eq!(root_f.allocated_bytes, report.allocated_bytes);
        assert!(!root_f.incomplete);

        let sub_f = find_folder("sub");
        assert_eq!(sub_f.file_count, 1);
        assert_eq!(sub_f.logical_bytes, 10);
        assert!(!sub_f.incomplete);

        let deep_f = find_folder("sub/deep");
        assert_eq!(deep_f.file_count, 1);
        assert_eq!(deep_f.logical_bytes, 10);
        assert!(!deep_f.incomplete);

        let empty_f = find_folder("empty_dir");
        assert_eq!(empty_f.file_count, 0);
        assert_eq!(empty_f.logical_bytes, 0);
        assert_eq!(empty_f.allocated_bytes, 0);
        assert!(!empty_f.incomplete);
    }

    #[test]
    fn m8_1_incomplete_propagates_to_ancestors_without_fabricating_unopened_folders() {
        use std::fs;
        use std::sync::atomic::{AtomicU64, Ordering};

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m8_1_inc_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());

        fs::create_dir_all(base.join("branch_ok")).expect("create branch_ok");
        fs::create_dir_all(base.join("branch_err/unopened_sub")).expect("create branch_err");
        fs::write(base.join("branch_ok/ok.txt"), b"ok").expect("write ok.txt");

        let mut hooks = TestHooks {
            on_before_stat: &mut |_| {},
            on_before_dir_open: &mut |_| {},
            inject_openat2_err: &mut |rel, stage| {
                if rel == Path::new("branch_err/unopened_sub") && stage == "dir_open" {
                    Some(Errno::PERM)
                } else {
                    None
                }
            },
            live_dir_fds: 0,
            peak_dir_fds: 0,
        };

        let report = scan_dir_core(&base, Some(&mut hooks)).expect("scan with child EPERM");
        assert!(report.is_incomplete());

        // Unopened directory must NOT have a fabricated FolderSummary.
        assert!(
            !report
                .folders
                .iter()
                .any(|f| f.path == Path::new("branch_err/unopened_sub"))
        );

        let root_f = report
            .folders
            .iter()
            .find(|f| f.path == Path::new(""))
            .unwrap();
        assert!(root_f.incomplete);

        let err_parent = report
            .folders
            .iter()
            .find(|f| f.path == Path::new("branch_err"))
            .unwrap();
        assert!(err_parent.incomplete);

        let ok_branch = report
            .folders
            .iter()
            .find(|f| f.path == Path::new("branch_ok"))
            .unwrap();
        assert!(!ok_branch.incomplete);
        assert_eq!(ok_branch.file_count, 1);
    }

    #[test]
    fn m8_2_3_cancel_before_scan_begins_returns_cancelled() {
        use std::fs;
        use std::sync::atomic::AtomicU64;

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m8_2_3_pre_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());
        fs::write(base.join("a.txt"), b"hello").expect("write a.txt");

        let cancel = AtomicBool::new(true);
        let res = scan_dir_cancellable(&base, &cancel);
        assert_eq!(res, Err(ScanError::Cancelled));
    }

    #[test]
    fn m8_2_3_cancel_during_controlled_traversal_drops_all_fds() {
        use std::fs;
        use std::sync::atomic::AtomicU64;

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m8_2_3_mid_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());
        fs::create_dir(base.join("sub")).expect("create sub");
        fs::write(base.join("sub/file.txt"), b"data").expect("write file.txt");

        let cancel = AtomicBool::new(false);
        let mut hook_triggered = false;
        let (res, live_dir_fds) = {
            let mut hooks = TestHooks {
                on_before_stat: &mut |rel| {
                    if rel == Path::new("sub/file.txt") {
                        hook_triggered = true;
                        cancel.store(true, Ordering::Release);
                    }
                },
                on_before_dir_open: &mut |_| {},
                inject_openat2_err: &mut |_, _| None,
                live_dir_fds: 0,
                peak_dir_fds: 0,
            };

            let res = scan_dir_core_impl(&base, Some(&cancel), None, Some(&mut hooks)).0;
            (res, hooks.live_dir_fds)
        };
        assert_eq!(res, Err(ScanError::Cancelled));
        assert!(hook_triggered, "traversal should have reached sub/file.txt");
        assert_eq!(
            live_dir_fds, 0,
            "all retained directory FDs must be dropped on cancellation"
        );
    }

    #[test]
    fn m8_2_3_cancel_stops_eagain_retry_loop() {
        let cancel = AtomicBool::new(false);
        let mut calls = 0usize;
        let res: Result<(), RetryError> = retry_on_eagain_cancellable(
            || {
                calls += 1;
                cancel.store(true, Ordering::Release);
                Err(Errno::AGAIN)
            },
            Some(&cancel),
        );
        assert_eq!(res, Err(RetryError::Cancelled));
        assert_eq!(calls, 1, "should stop retrying immediately once cancelled");
    }

    #[test]
    fn m8_2_9_cancel_during_dir_iteration() {
        use std::fs;
        use std::sync::atomic::AtomicU64;

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m8_2_9_list_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());
        for i in 0..5 {
            fs::write(base.join(format!("f{i}.txt")), b"x").expect("write file");
        }

        let (root_fd, _) = open_root_fd(&base).expect("open root");
        let cancel = AtomicBool::new(false);
        let mut seen = 0usize;
        let mut hook = |_name: &OsString| {
            seen += 1;
            cancel.store(true, Ordering::Release);
        };
        let res = list_dir_children_cancellable_with_hook(&root_fd, Some(&cancel), Some(&mut hook));
        assert!(matches!(res, Err(ListDirError::Cancelled)));
        assert_eq!(seen, 1, "iteration must stop after cancellation");
    }

    #[test]
    fn m8_2_9_cancel_during_candidate_aggregation() {
        let mut folder_map = BTreeMap::new();
        folder_map.insert(PathBuf::new(), FolderAccum::default());
        let candidates = (0..5)
            .map(|i| RegularFileCandidate {
                rel_path: PathBuf::from(format!("f{i}.txt")),
                dev: 1,
                ino: i + 1,
                logical_bytes: 10,
                allocated_bytes: 4096,
            })
            .collect();

        let cancel = AtomicBool::new(false);
        let mut seen = 0usize;
        let mut hook = |_path: &Path| {
            seen += 1;
            cancel.store(true, Ordering::Release);
        };
        let res = aggregate_candidates(candidates, &mut folder_map, Some(&cancel), Some(&mut hook));
        assert_eq!(res, Err(ScanError::Cancelled));
        assert_eq!(seen, 1, "aggregation must stop after cancellation");
    }

    #[test]
    fn m10_2_progress_hard_links_observed_gte_report_and_monotonic() {
        use std::fs;
        use std::os::unix::fs::symlink;
        use std::sync::atomic::AtomicU64;

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m10_2_hl_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());

        let a = base.join("a.bin");
        let b = base.join("b.bin");
        let c = base.join("c.bin");
        fs::write(&a, vec![1u8; 1024]).expect("write a");
        fs::hard_link(&a, &b).expect("hard link b");
        fs::write(&c, vec![2u8; 512]).expect("write c");
        symlink(base.join("a.bin"), base.join("sym")).expect("symlink");

        let cancel = AtomicBool::new(false);
        let mut snapshots = Vec::new();
        let outcome = scan_dir_with_progress(&base, &cancel, Duration::ZERO, |snap| {
            snapshots.push(snap);
        });

        let (report, progress) = match outcome {
            ScanOutcome::Completed { report, progress } => (report, progress),
            other => panic!("expected Completed, got {other:?}"),
        };

        assert_eq!(progress.state, ScanProgressState::Completed);
        assert_eq!(report.file_count, 2);
        assert_eq!(report.deduplicated_hard_links, 1);
        assert_eq!(progress.files_observed, 3);
        assert!(progress.files_observed >= report.file_count);
        assert!(progress.logical_bytes_observed >= report.total_bytes);
        assert!(progress.allocated_bytes_observed >= report.allocated_bytes);
        assert_eq!(progress.skipped_symlinks, 1);
        assert_eq!(progress.skipped_mount_points, 0);
        assert_eq!(progress.errors, 0);
        assert!(!progress.saturated);

        assert!(!snapshots.is_empty());
        assert_eq!(
            snapshots.last().unwrap().state,
            ScanProgressState::Completed
        );
        for w in snapshots.windows(2) {
            assert!(w[1].files_observed >= w[0].files_observed);
            assert!(w[1].logical_bytes_observed >= w[0].logical_bytes_observed);
            assert!(w[1].allocated_bytes_observed >= w[0].allocated_bytes_observed);
            assert!(w[1].skipped_symlinks >= w[0].skipped_symlinks);
            assert!(w[1].skipped_mount_points >= w[0].skipped_mount_points);
            assert!(w[1].errors >= w[0].errors);
        }
    }

    #[test]
    fn m10_2_progress_throttling_with_injected_clock() {
        use std::fs;
        use std::sync::atomic::AtomicU64;

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m10_2_throttle_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());
        for i in 0..6 {
            fs::write(base.join(format!("f{i}.txt")), b"hello").expect("write file");
        }

        let origin = Instant::now();
        let mut tick = 0u64;
        let mut now = || {
            let t = origin + Duration::from_millis(tick * 10);
            tick += 1;
            t
        };

        let cancel = AtomicBool::new(false);
        let mut snapshots = Vec::new();
        let mut on_progress = |snap: ScanProgress| snapshots.push(snap);
        let outcome = scan_dir_with_progress_clock(
            &base,
            &cancel,
            Duration::from_millis(30),
            &mut now,
            &mut on_progress,
        );

        assert!(matches!(outcome, ScanOutcome::Completed { .. }));
        let scanning_count = snapshots
            .iter()
            .filter(|s| s.state == ScanProgressState::Scanning)
            .count();
        // Throttled: strictly fewer intermediate snapshots than files processed.
        assert!(
            scanning_count < 6,
            "expected throttling, got {scanning_count}"
        );
        assert_eq!(
            snapshots.last().unwrap().state,
            ScanProgressState::Completed
        );
        assert!(snapshots.last().unwrap().elapsed >= Duration::from_millis(30));
    }

    #[test]
    fn m10_2_progress_cancel_from_callback_returns_partial_and_releases_fds() {
        use std::fs;
        use std::sync::atomic::AtomicU64;

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m10_2_cbcancel_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());
        for i in 0..5 {
            fs::write(base.join(format!("f{i}.txt")), b"abcd").expect("write file");
        }

        let cancel = AtomicBool::new(false);
        let mut seen_final = None;
        let origin = Instant::now();
        let mut now = || origin;
        let mut on_progress = |snap: ScanProgress| {
            if snap.state == ScanProgressState::Scanning && snap.files_observed >= 1 {
                cancel.store(true, Ordering::Release);
            } else if snap.state == ScanProgressState::Cancelled {
                seen_final = Some(snap);
            }
        };
        let mut reporter = ProgressReporter::new(Duration::ZERO, &mut now, &mut on_progress);
        let (res, accum, live_dir_fds) = {
            let mut hooks = TestHooks {
                on_before_stat: &mut |_| {},
                on_before_dir_open: &mut |_| {},
                inject_openat2_err: &mut |_, _| None,
                live_dir_fds: 0,
                peak_dir_fds: 0,
            };
            let (res, accum) =
                scan_dir_core_impl(&base, Some(&cancel), Some(&mut reporter), Some(&mut hooks));
            (res, accum, hooks.live_dir_fds)
        };
        assert_eq!(res, Err(ScanError::Cancelled));
        let partial = reporter.emit_final(&accum, ScanProgressState::Cancelled);
        assert_eq!(partial.state, ScanProgressState::Cancelled);
        assert!(partial.files_observed >= 1);
        assert_eq!(live_dir_fds, 0);
        assert_eq!(seen_final, Some(partial));
    }

    #[test]
    fn m10_2_progress_eagain_retries_never_double_count() {
        use std::fs;
        use std::sync::atomic::AtomicU64;

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m10_2_eagain_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());
        fs::write(base.join("one.txt"), b"12345").expect("write file");

        let mut remaining = 2usize;
        let mut hooks = TestHooks {
            on_before_stat: &mut |_| {},
            on_before_dir_open: &mut |_| {},
            inject_openat2_err: &mut |rel, stage| {
                if rel == Path::new("one.txt") && stage == "entry_meta" && remaining > 0 {
                    remaining -= 1;
                    Some(Errno::AGAIN)
                } else {
                    None
                }
            },
            live_dir_fds: 0,
            peak_dir_fds: 0,
        };
        let (res, accum) = scan_dir_core_impl(&base, None, None, Some(&mut hooks));
        let report = res.expect("scan succeeds after EAGAIN retries");
        assert_eq!(report.file_count, 1);
        assert_eq!(accum.files_observed, 1);
        assert_eq!(accum.logical_bytes_observed, 5);
        assert_eq!(accum.errors, 0);
        assert_eq!(hooks.live_dir_fds, 0);
    }

    #[test]
    fn m10_2_progress_fatal_error_emits_failed_and_releases_fds() {
        use std::sync::atomic::AtomicU64;

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let missing = std::env::temp_dir().join(format!("cl_m10_2_missing_{pid}_{seq}"));

        let cancel = AtomicBool::new(false);
        let mut states = Vec::new();
        let outcome = scan_dir_with_progress(&missing, &cancel, Duration::ZERO, |snap| {
            states.push(snap.state);
        });
        assert!(matches!(
            outcome,
            ScanOutcome::Failed {
                error: ScanError::Io { .. },
                partial: ScanProgress {
                    state: ScanProgressState::Failed,
                    ..
                },
            }
        ));
        assert_eq!(states.last().copied(), Some(ScanProgressState::Failed));
    }

    #[test]
    fn m10_2_progress_saturating_overflow_sets_flag() {
        let mut accum = ProgressAccum {
            files_observed: u64::MAX,
            logical_bytes_observed: u64::MAX - 2,
            allocated_bytes_observed: u64::MAX,
            ..ProgressAccum::default()
        };
        accum.record_file(10, 512);
        assert!(accum.saturated);
        assert_eq!(accum.files_observed, u64::MAX);
        assert_eq!(accum.logical_bytes_observed, u64::MAX);
        assert_eq!(accum.allocated_bytes_observed, u64::MAX);

        // ScanReport checked arithmetic remains strict.
        assert_eq!(
            checked_add_u64(u64::MAX, 1, "total_bytes"),
            Err(ScanError::Overflow("total_bytes"))
        );
    }

    #[test]
    fn m10_2_progress_cancel_during_aggregation_returns_cancelled_outcome() {
        use std::fs;
        use std::sync::atomic::AtomicU64;

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m10_2_agg_cancel_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());
        fs::write(base.join("only.txt"), b"hello").expect("write only file");

        let cancel = AtomicBool::new(false);
        let origin = Instant::now();
        let mut now = || origin;
        let mut states = Vec::new();
        let mut on_progress = |snap: ScanProgress| {
            states.push(snap.state);
            // Trigger cancellation after the sole file has been observed, right
            // before traversal exits into candidate aggregation.
            if snap.state == ScanProgressState::Scanning && snap.files_observed == 1 {
                cancel.store(true, Ordering::Release);
            }
        };

        let (outcome, live_dir_fds) = {
            let mut hooks = TestHooks {
                on_before_stat: &mut |_| {},
                on_before_dir_open: &mut |_| {},
                inject_openat2_err: &mut |_, _| None,
                live_dir_fds: 0,
                peak_dir_fds: 0,
            };
            let outcome = scan_dir_with_progress_clock_with_hooks(
                &base,
                &cancel,
                Duration::ZERO,
                &mut now,
                &mut on_progress,
                Some(&mut hooks),
            );
            (outcome, hooks.live_dir_fds)
        };

        match outcome {
            ScanOutcome::Cancelled { partial } => {
                assert_eq!(partial.state, ScanProgressState::Cancelled);
                assert_eq!(partial.files_observed, 1);
                assert_eq!(partial.logical_bytes_observed, 5);
            }
            other => panic!("expected Cancelled outcome, got {other:?}"),
        }
        assert_eq!(live_dir_fds, 0);
        assert_eq!(states.last().copied(), Some(ScanProgressState::Cancelled));
    }

    #[test]
    fn m10_2_progress_mid_traversal_enosys_emits_failed_partial_and_releases_fds() {
        use std::fs;
        use std::sync::atomic::AtomicU64;

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m10_2_mid_enosys_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());
        fs::write(base.join("a.txt"), b"aaa").expect("write a");
        fs::write(base.join("b.txt"), b"bbb").expect("write b");

        let cancel = AtomicBool::new(false);
        let origin = Instant::now();
        let mut now = || origin;
        let mut states = Vec::new();
        let mut on_progress = |snap: ScanProgress| states.push(snap.state);

        let mut entry_calls = 0usize;
        let (outcome, live_dir_fds) = {
            let mut hooks = TestHooks {
                on_before_stat: &mut |_| {},
                on_before_dir_open: &mut |_| {},
                inject_openat2_err: &mut |_rel, stage| {
                    if stage == "entry_meta" {
                        entry_calls += 1;
                        if entry_calls == 2 {
                            return Some(Errno::NOSYS);
                        }
                    }
                    None
                },
                live_dir_fds: 0,
                peak_dir_fds: 0,
            };
            let outcome = scan_dir_with_progress_clock_with_hooks(
                &base,
                &cancel,
                Duration::ZERO,
                &mut now,
                &mut on_progress,
                Some(&mut hooks),
            );
            (outcome, hooks.live_dir_fds)
        };

        match outcome {
            ScanOutcome::Failed { error, partial } => {
                assert!(matches!(
                    error,
                    ScanError::UnsupportedKernelOrBlocked { .. }
                ));
                assert_eq!(partial.state, ScanProgressState::Failed);
                assert_eq!(partial.files_observed, 1);
                assert_eq!(partial.logical_bytes_observed, 3);
            }
            other => panic!("expected Failed outcome, got {other:?}"),
        }
        assert_eq!(live_dir_fds, 0);
        assert_eq!(states.last().copied(), Some(ScanProgressState::Failed));
    }

    #[test]
    fn m10_2_progress_cancel_during_aggregation_returns_cancelled_outcome() {
        use std::fs;
        use std::sync::atomic::AtomicU64;

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m10_2_agg_cancel_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());
        fs::write(base.join("only.txt"), b"hello").expect("write only file");

        let cancel = AtomicBool::new(false);
        let origin = Instant::now();
        let mut now = || origin;
        let mut states = Vec::new();
        let mut on_progress = |snap: ScanProgress| {
            states.push(snap.state);
            // Trigger cancellation after the sole file has been observed, right
            // before traversal exits into candidate aggregation.
            if snap.state == ScanProgressState::Scanning && snap.files_observed == 1 {
                cancel.store(true, Ordering::Release);
            }
        };

        let (outcome, live_dir_fds) = {
            let mut hooks = TestHooks {
                on_before_stat: &mut |_| {},
                on_before_dir_open: &mut |_| {},
                inject_openat2_err: &mut |_, _| None,
                live_dir_fds: 0,
                peak_dir_fds: 0,
            };
            let outcome = scan_dir_with_progress_clock_with_hooks(
                &base,
                &cancel,
                Duration::ZERO,
                &mut now,
                &mut on_progress,
                Some(&mut hooks),
            );
            (outcome, hooks.live_dir_fds)
        };

        match outcome {
            ScanOutcome::Cancelled { partial } => {
                assert_eq!(partial.state, ScanProgressState::Cancelled);
                assert_eq!(partial.files_observed, 1);
                assert_eq!(partial.logical_bytes_observed, 5);
            }
            other => panic!("expected Cancelled outcome, got {other:?}"),
        }
        assert_eq!(live_dir_fds, 0);
        assert_eq!(states.last().copied(), Some(ScanProgressState::Cancelled));
    }

    #[test]
    fn m10_2_progress_mid_traversal_enosys_emits_failed_partial_and_releases_fds() {
        use std::fs;
        use std::sync::atomic::AtomicU64;

        struct LocalGuard(PathBuf);
        impl Drop for LocalGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("cl_m10_2_mid_enosys_{pid}_{seq}"));
        fs::create_dir(&base).expect("create temp base");
        let _guard = LocalGuard(base.clone());
        fs::write(base.join("a.txt"), b"aaa").expect("write a");
        fs::write(base.join("b.txt"), b"bbb").expect("write b");

        let cancel = AtomicBool::new(false);
        let origin = Instant::now();
        let mut now = || origin;
        let mut states = Vec::new();
        let mut on_progress = |snap: ScanProgress| states.push(snap.state);

        let mut entry_calls = 0usize;
        let (outcome, live_dir_fds) = {
            let mut hooks = TestHooks {
                on_before_stat: &mut |_| {},
                on_before_dir_open: &mut |_| {},
                inject_openat2_err: &mut |_rel, stage| {
                    if stage == "entry_meta" {
                        entry_calls += 1;
                        if entry_calls == 2 {
                            return Some(Errno::NOSYS);
                        }
                    }
                    None
                },
                live_dir_fds: 0,
                peak_dir_fds: 0,
            };
            let outcome = scan_dir_with_progress_clock_with_hooks(
                &base,
                &cancel,
                Duration::ZERO,
                &mut now,
                &mut on_progress,
                Some(&mut hooks),
            );
            (outcome, hooks.live_dir_fds)
        };

        match outcome {
            ScanOutcome::Failed { error, partial } => {
                assert!(matches!(error, ScanError::UnsupportedKernelOrBlocked { .. }));
                assert_eq!(partial.state, ScanProgressState::Failed);
                assert_eq!(partial.files_observed, 1);
                assert_eq!(partial.logical_bytes_observed, 3);
            }
            other => panic!("expected Failed outcome, got {other:?}"),
        }
        assert_eq!(live_dir_fds, 0);
        assert_eq!(states.last().copied(), Some(ScanProgressState::Failed));
    }
}
