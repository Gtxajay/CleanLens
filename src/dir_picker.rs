//! Descriptor-backed, read-only interactive directory picker.
//!
//! Uses retained `OwnedFd` directory frames (`<= MAX_PICKER_DEPTH = 64`),
//! descriptor-relative `openat2` lookups (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
//! RESOLVE_NO_MAGICLINKS`), `O_PATH | O_NOFOLLOW` + `fstat()` metadata inspection,
//! `(st_dev, st_ino)` identity verification on child open, and bounded listing
//! (`MAX_PICKER_ENTRIES = 2000`). Never opens FIFOs, sockets, or devices for reading
//! and never follows symbolic links.

use std::ffi::{CStr, OsStr, OsString};
use std::fmt;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};

use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, ResolveFlags, fstat, openat, openat2, statat,
};
use rustix::io::Errno;

use crate::report::escape_for_terminal;
use crate::scanner::{ScanError, validate_scan_root_with_identity};

/// Maximum retained directory descriptor depth in [`DirPickerState`].
pub const MAX_PICKER_DEPTH: usize = 64;

/// Maximum number of entries retained per directory listing.
pub const MAX_PICKER_ENTRIES: usize = 2000;

const MAX_EAGAIN_RETRIES: usize = 3;

const DIR_OPEN_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

const ENTRY_META_OPEN_FLAGS: OFlags = OFlags::PATH.union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);

const PICKER_RESOLVE_FLAGS: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

/// Classification of a single directory entry in the picker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PickerEntryKind {
    Directory,
    File,
    Symlink,
    Special,
}

/// Single entry inside a directory listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickerEntry {
    /// Lossy terminal-safe display name (escaped on render as well).
    pub name: String,
    /// Exact single-component name for descriptor-relative `openat2` lookup.
    pub raw_name: OsString,
    pub kind: PickerEntryKind,
    pub dev: u64,
    pub ino: u64,
}

/// Retained directory descriptor frame. Dropping it closes `fd` via RAII.
#[derive(Debug)]
pub struct DirFrame {
    pub path: PathBuf,
    fd: OwnedFd,
    pub dev: u64,
    pub ino: u64,
}

/// Pinned directory selection returned by [`DirPickerState::select_for_scan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedRoot {
    pub path: PathBuf,
    pub dev: u64,
    pub ino: u64,
}

/// Bounded result of listing a single directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirListing {
    pub entries: Vec<PickerEntry>,
    pub truncated: bool,
    pub entry_errors: usize,
}

/// Error returned when resolving the initial directory (`HOME` or `/`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PickerStartError {
    MissingOrInvalidHome(String),
    SymlinkRejected(PathBuf),
    PermissionDenied(PathBuf),
    Openat2Unavailable(String),
    Io { path: PathBuf, message: String },
}

impl fmt::Display for PickerStartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingOrInvalidHome(msg) => write!(f, "HOME cannot be used: {msg}"),
            Self::SymlinkRejected(p) => write!(
                f,
                "refusing symlink initial directory '{}'",
                escape_for_terminal(&p.to_string_lossy())
            ),
            Self::PermissionDenied(p) => write!(
                f,
                "permission denied opening '{}'",
                escape_for_terminal(&p.to_string_lossy())
            ),
            Self::Openat2Unavailable(msg) => write!(f, "openat2 unavailable: {msg}"),
            Self::Io { path, message } => write!(
                f,
                "I/O error on '{}': {message}",
                escape_for_terminal(&path.to_string_lossy())
            ),
        }
    }
}

impl std::error::Error for PickerStartError {}

/// Error returned during picker navigation, listing, or selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PickerError {
    MaxDepthReached(usize),
    NotADirectory(String),
    SymlinkRejected(String),
    SpecialFileRejected(String),
    DirectoryReplaced(String),
    AtAnchorRoot,
    PermissionDenied(String),
    Openat2Unavailable(String),
    Cancelled,
    InvalidSelection(String),
    Io(String),
}

impl fmt::Display for PickerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MaxDepthReached(max) => {
                write!(f, "maximum directory depth ({max}) reached")
            }
            Self::NotADirectory(name) => {
                write!(f, "'{}' is not a directory", escape_for_terminal(name))
            }
            Self::SymlinkRejected(name) => write!(
                f,
                "refusing symlink '{}' (symlinks are never followed)",
                escape_for_terminal(name)
            ),
            Self::SpecialFileRejected(name) => {
                write!(f, "refusing special file '{}'", escape_for_terminal(name))
            }
            Self::DirectoryReplaced(name) => write!(
                f,
                "directory '{}' changed concurrently before opening",
                escape_for_terminal(name)
            ),
            Self::AtAnchorRoot => write!(
                f,
                "cannot navigate above initial directory without symlink-free ancestor chain; open '/' explicitly"
            ),
            Self::PermissionDenied(name) => {
                write!(f, "permission denied: {}", escape_for_terminal(name))
            }
            Self::Openat2Unavailable(msg) => write!(f, "openat2 unavailable: {msg}"),
            Self::Cancelled => write!(f, "directory listing cancelled"),
            Self::InvalidSelection(msg) => write!(f, "invalid selection: {msg}"),
            Self::Io(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for PickerError {}

fn retry_eagain<T, F>(cancel: Option<&AtomicBool>, mut op: F) -> Result<T, Errno>
where
    F: FnMut() -> Result<T, Errno>,
{
    let mut retries = 0usize;
    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(Errno::CANCELED);
        }
        match op() {
            Ok(v) => return Ok(v),
            Err(Errno::AGAIN) if retries < MAX_EAGAIN_RETRIES => {
                retries += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

fn open_dir_frame_at_cwd(path: &Path) -> Result<DirFrame, PickerStartError> {
    let fd =
        retry_eagain(None, || openat(CWD, path, DIR_OPEN_FLAGS, Mode::empty())).map_err(|err| {
            match err {
                Errno::LOOP => PickerStartError::SymlinkRejected(path.to_path_buf()),
                Errno::NOTDIR => {
                    if let Ok(st) = statat(CWD, path, AtFlags::SYMLINK_NOFOLLOW)
                        && FileType::from_raw_mode(st.st_mode) == FileType::Symlink
                    {
                        PickerStartError::SymlinkRejected(path.to_path_buf())
                    } else {
                        PickerStartError::Io {
                            path: path.to_path_buf(),
                            message: err.to_string(),
                        }
                    }
                }
                Errno::ACCESS | Errno::PERM => {
                    PickerStartError::PermissionDenied(path.to_path_buf())
                }
                _ => PickerStartError::Io {
                    path: path.to_path_buf(),
                    message: err.to_string(),
                },
            }
        })?;

    // Probe openat2 capability on this FD so fail-closed semantics hold immediately.
    let probe = retry_eagain(None, || {
        openat2(
            fd.as_fd(),
            ".",
            DIR_OPEN_FLAGS,
            Mode::empty(),
            PICKER_RESOLVE_FLAGS,
        )
    });
    match probe {
        Ok(_probe_fd) => {}
        Err(Errno::NOSYS | Errno::PERM) => {
            return Err(PickerStartError::Openat2Unavailable(
                "kernel openat2(2) unavailable or blocked".to_string(),
            ));
        }
        Err(err) => {
            return Err(PickerStartError::Io {
                path: path.to_path_buf(),
                message: err.to_string(),
            });
        }
    }

    let st = fstat(&fd).map_err(|err| PickerStartError::Io {
        path: path.to_path_buf(),
        message: err.to_string(),
    })?;
    Ok(DirFrame {
        path: path.to_path_buf(),
        fd,
        dev: st.st_dev,
        ino: st.st_ino,
    })
}

fn build_anchored_stack(target: &Path) -> Result<Vec<DirFrame>, PickerStartError> {
    let root_frame = open_dir_frame_at_cwd(Path::new("/"))?;
    let mut stack = vec![root_frame];

    for comp in target.components() {
        let Component::Normal(seg) = comp else {
            continue;
        };
        if stack.len() >= MAX_PICKER_DEPTH {
            return Ok(vec![open_dir_frame_at_cwd(target)?]);
        }
        let Some(parent) = stack.last() else {
            break;
        };
        let child_fd = retry_eagain(None, || {
            openat2(
                parent.fd.as_fd(),
                seg,
                DIR_OPEN_FLAGS,
                Mode::empty(),
                PICKER_RESOLVE_FLAGS,
            )
        });
        match child_fd {
            Ok(fd) => {
                let st = fstat(&fd).map_err(|err| PickerStartError::Io {
                    path: parent.path.join(seg),
                    message: err.to_string(),
                })?;
                stack.push(DirFrame {
                    path: parent.path.join(seg),
                    fd,
                    dev: st.st_dev,
                    ino: st.st_ino,
                });
            }
            // If an ancestor is a symlink or unreadable, fall back cleanly to anchoring
            // strictly at `target` (never allowing unsafe path-based parent traversal).
            Err(_) => return Ok(vec![open_dir_frame_at_cwd(target)?]),
        }
    }

    if let Some(last) = stack.last() {
        let direct = open_dir_frame_at_cwd(target)?;
        let matches = (last.dev, last.ino) == (direct.dev, direct.ino);
        drop(direct);
        if !matches {
            return Err(PickerStartError::Io {
                path: target.to_path_buf(),
                message: "resolved directory identity changed concurrently during stack anchoring"
                    .to_string(),
            });
        }
    }

    Ok(stack)
}

/// Resolve a candidate `HOME` environment value safely without ever treating `~` as a literal
/// path or silently falling back to `/usr` or another unexpected directory.
pub fn resolve_home_stack_from(raw: Option<&OsStr>) -> Result<Vec<DirFrame>, PickerStartError> {
    let Some(raw) = raw else {
        return Err(PickerStartError::MissingOrInvalidHome(
            "HOME environment variable is not set".to_string(),
        ));
    };
    if raw.is_empty() {
        return Err(PickerStartError::MissingOrInvalidHome(
            "HOME environment variable is empty".to_string(),
        ));
    }
    let home = PathBuf::from(raw);
    if !home.is_absolute() {
        return Err(PickerStartError::MissingOrInvalidHome(format!(
            "HOME '{}' is not an absolute path",
            escape_for_terminal(&home.to_string_lossy())
        )));
    }
    if home == Path::new("~") {
        return Err(PickerStartError::MissingOrInvalidHome(
            "HOME cannot be literal '~'".to_string(),
        ));
    }
    build_anchored_stack(&home)
}

/// Resolve the user's `HOME` environment variable safely.
pub fn resolve_home_stack() -> Result<Vec<DirFrame>, PickerStartError> {
    resolve_home_stack_from(std::env::var_os("HOME").as_deref())
}

/// Explicit `/` root-browser fallback when `$HOME` is unavailable or the user requests `/`.
pub fn open_root_stack() -> Result<Vec<DirFrame>, PickerStartError> {
    Ok(vec![open_dir_frame_at_cwd(Path::new("/"))?])
}

fn cstr_to_os_string(name: &CStr) -> OsString {
    OsString::from(std::ffi::OsStr::from_bytes(name.to_bytes()))
}

fn inspect_child_entry(dir_fd: &OwnedFd, name: &CStr) -> Result<PickerEntry, PickerError> {
    let raw_name = cstr_to_os_string(name);
    let display = raw_name.to_string_lossy().into_owned();

    let meta_res = retry_eagain(None, || {
        openat2(
            dir_fd.as_fd(),
            name,
            ENTRY_META_OPEN_FLAGS,
            Mode::empty(),
            PICKER_RESOLVE_FLAGS,
        )
    });

    let meta_fd = match meta_res {
        Ok(fd) => fd,
        Err(Errno::LOOP) => {
            return Ok(PickerEntry {
                name: display,
                raw_name,
                kind: PickerEntryKind::Symlink,
                dev: 0,
                ino: 0,
            });
        }
        Err(Errno::NOSYS | Errno::PERM) => {
            return Err(PickerError::Openat2Unavailable(
                "openat2(2) unavailable or blocked".to_string(),
            ));
        }
        Err(Errno::ACCESS) => return Err(PickerError::PermissionDenied(display)),
        Err(err) => return Err(PickerError::Io(err.to_string())),
    };

    let st = fstat(&meta_fd).map_err(|err| PickerError::Io(err.to_string()))?;
    drop(meta_fd);

    let kind = match FileType::from_raw_mode(st.st_mode) {
        FileType::Directory => PickerEntryKind::Directory,
        FileType::Symlink => PickerEntryKind::Symlink,
        FileType::RegularFile => PickerEntryKind::File,
        FileType::Fifo
        | FileType::Socket
        | FileType::BlockDevice
        | FileType::CharacterDevice
        | FileType::Unknown => PickerEntryKind::Special,
    };

    Ok(PickerEntry {
        name: display,
        raw_name,
        kind,
        dev: st.st_dev,
        ino: st.st_ino,
    })
}

/// Enumerate a single directory via a descriptor-relative `openat2(".", ...)` listing FD.
///
/// Stops after [`MAX_PICKER_ENTRIES`] (2,000) entries, marks `truncated = true`, and checks
/// `cancel` before each entry. Note: if the kernel blocks inside `getdents64` or `openat2`,
/// cancellation takes effect once the syscall returns.
pub fn list_dir_fd(
    dir_fd: &OwnedFd,
    cancel: Option<&AtomicBool>,
) -> Result<DirListing, PickerError> {
    list_dir_fd_with_hook(dir_fd, cancel, || {})
}

fn list_dir_fd_with_hook<H>(
    dir_fd: &OwnedFd,
    cancel: Option<&AtomicBool>,
    mut on_entry: H,
) -> Result<DirListing, PickerError>
where
    H: FnMut(),
{
    let list_fd = retry_eagain(cancel, || {
        openat2(
            dir_fd.as_fd(),
            ".",
            DIR_OPEN_FLAGS,
            Mode::empty(),
            PICKER_RESOLVE_FLAGS,
        )
    })
    .map_err(|err| match err {
        Errno::CANCELED => PickerError::Cancelled,
        Errno::NOSYS | Errno::PERM => {
            PickerError::Openat2Unavailable("openat2(2) unavailable or blocked".to_string())
        }
        Errno::ACCESS => PickerError::PermissionDenied(".".to_string()),
        _ => PickerError::Io(err.to_string()),
    })?;

    let dir = Dir::new(list_fd).map_err(|err| PickerError::Io(err.to_string()))?;
    let mut entries = Vec::new();
    let mut truncated = false;
    let mut entry_errors = 0usize;

    for next in dir {
        on_entry();
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(PickerError::Cancelled);
        }
        let item = match next {
            Ok(entry) => entry,
            Err(_) => {
                entry_errors += 1;
                continue;
            }
        };
        let bytes = item.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        if entries.len() >= MAX_PICKER_ENTRIES {
            truncated = true;
            break;
        }
        match inspect_child_entry(dir_fd, item.file_name()) {
            Ok(parsed) => entries.push(parsed),
            Err(PickerError::Openat2Unavailable(msg)) => {
                return Err(PickerError::Openat2Unavailable(msg));
            }
            Err(_) => {
                entry_errors += 1;
            }
        }
    }

    entries.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.raw_name.cmp(&b.raw_name))
    });

    Ok(DirListing {
        entries,
        truncated,
        entry_errors,
    })
}

/// Generation-tagged listing outcome from [`DirListWorker`].
pub type DirListOutcome = (u64, Result<DirListing, PickerError>);

/// Cancellable background worker that enumerates a cloned directory FD without blocking the UI.
pub struct DirListWorker {
    cancel: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl DirListWorker {
    /// Spawn a background listing worker anchored to `dir_fd` via `openat2(".", ...)`,
    /// tagging the result with `generation` so stale listings are ignored.
    pub fn spawn(
        dir_fd: &OwnedFd,
        generation: u64,
    ) -> Result<(Self, Receiver<DirListOutcome>), PickerError> {
        let cloned_fd = retry_eagain(None, || {
            openat2(
                dir_fd.as_fd(),
                ".",
                DIR_OPEN_FLAGS,
                Mode::empty(),
                PICKER_RESOLVE_FLAGS,
            )
        })
        .map_err(|err| match err {
            Errno::NOSYS | Errno::PERM => {
                PickerError::Openat2Unavailable("openat2(2) unavailable or blocked".to_string())
            }
            Errno::ACCESS => PickerError::PermissionDenied(".".to_string()),
            _ => PickerError::Io(err.to_string()),
        })?;

        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let res = list_dir_fd(&cloned_fd, Some(&worker_cancel));
            drop(cloned_fd);
            let _ = tx.send((generation, res));
        });
        Ok((
            Self {
                cancel,
                handle: Some(handle),
            },
            rx,
        ))
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
    }
}

impl Drop for DirListWorker {
    fn drop(&mut self) {
        self.cancel();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Retained descriptor-stack state for interactive directory browsing.
#[derive(Debug)]
pub struct DirPickerState {
    stack: Vec<DirFrame>,
    generation: u64,
    pub show_hidden: bool,
    pub filter_query: String,
    pub filter_active: bool,
    pub listing: Option<DirListing>,
    pub visible_indices: Vec<usize>,
    pub selected: usize,
    pub error: Option<String>,
}

impl DirPickerState {
    /// Construct a [`DirPickerState`] from an already-validated descriptor stack.
    pub fn from_stack(stack: Vec<DirFrame>) -> Result<Self, PickerStartError> {
        if stack.is_empty() {
            return Err(PickerStartError::MissingOrInvalidHome(
                "empty descriptor stack".to_string(),
            ));
        }
        Ok(Self {
            stack,
            generation: 0,
            show_hidden: false,
            filter_query: String::new(),
            filter_active: false,
            listing: None,
            visible_indices: Vec::new(),
            selected: 0,
            error: None,
        })
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Start from resolved `HOME`.
    pub fn from_home() -> Result<Self, PickerStartError> {
        Self::from_stack(resolve_home_stack()?)
    }

    /// Explicit `/` fallback.
    pub fn from_root() -> Result<Self, PickerStartError> {
        Self::from_stack(open_root_stack()?)
    }

    pub fn depth(&self) -> usize {
        self.stack.len()
    }

    pub fn current_path(&self) -> &Path {
        &self
            .stack
            .last()
            .expect("DirPickerState always has >= 1 frame")
            .path
    }

    pub fn current_fd(&self) -> &OwnedFd {
        &self
            .stack
            .last()
            .expect("DirPickerState always has >= 1 frame")
            .fd
    }

    /// Synchronously list the current directory FD (used in tests or direct calls).
    pub fn refresh_sync(&mut self) -> Result<(), PickerError> {
        let listing = list_dir_fd(self.current_fd(), None)?;
        self.apply_listing(listing);
        self.error = None;
        Ok(())
    }

    pub fn apply_listing(&mut self, listing: DirListing) {
        self.listing = Some(listing);
        self.selected = 0;
        self.rebuild_visible();
    }

    /// Apply a generation-tagged worker listing only if it matches the current generation.
    pub fn apply_listing_for_generation(&mut self, generation: u64, listing: DirListing) -> bool {
        if generation != self.generation {
            return false;
        }
        self.apply_listing(listing);
        true
    }

    pub fn rebuild_visible(&mut self) {
        self.visible_indices.clear();
        let Some(ref listing) = self.listing else {
            self.selected = 0;
            return;
        };
        let query_lower = self.filter_query.to_ascii_lowercase();
        for (idx, entry) in listing.entries.iter().enumerate() {
            if !self.show_hidden && entry.name.starts_with('.') {
                continue;
            }
            if !query_lower.is_empty() && !entry.name.to_ascii_lowercase().contains(&query_lower) {
                continue;
            }
            self.visible_indices.push(idx);
        }
        if self.visible_indices.is_empty() {
            self.selected = 0;
        } else if self.selected >= self.visible_indices.len() {
            self.selected = self.visible_indices.len() - 1;
        }
    }

    pub fn toggle_hidden(&mut self) {
        self.show_hidden = !self.show_hidden;
        self.rebuild_visible();
    }

    /// Open `entry` relative to `current_fd` using `openat2`, verifying `(st_dev, st_ino)`.
    pub fn open_child(&mut self, entry: &PickerEntry) -> Result<(), PickerError> {
        self.open_child_with_hook(entry, || {})
    }

    fn open_child_with_hook<H>(&mut self, entry: &PickerEntry, hook: H) -> Result<(), PickerError>
    where
        H: FnOnce(),
    {
        if self.stack.len() >= MAX_PICKER_DEPTH {
            return Err(PickerError::MaxDepthReached(MAX_PICKER_DEPTH));
        }
        match entry.kind {
            PickerEntryKind::Directory => {}
            PickerEntryKind::Symlink => {
                return Err(PickerError::SymlinkRejected(entry.name.clone()));
            }
            PickerEntryKind::Special => {
                return Err(PickerError::SpecialFileRejected(entry.name.clone()));
            }
            PickerEntryKind::File => {
                return Err(PickerError::NotADirectory(entry.name.clone()));
            }
        }

        hook();

        let parent = self
            .stack
            .last()
            .expect("DirPickerState always has >= 1 frame");
        let child_fd = retry_eagain(None, || {
            openat2(
                parent.fd.as_fd(),
                &entry.raw_name,
                DIR_OPEN_FLAGS,
                Mode::empty(),
                PICKER_RESOLVE_FLAGS,
            )
        })
        .map_err(|err| match err {
            Errno::LOOP => PickerError::SymlinkRejected(entry.name.clone()),
            Errno::NOTDIR => PickerError::DirectoryReplaced(entry.name.clone()),
            Errno::ACCESS | Errno::PERM => PickerError::PermissionDenied(entry.name.clone()),
            Errno::NOSYS => PickerError::Openat2Unavailable("openat2(2) unavailable".to_string()),
            _ => PickerError::Io(err.to_string()),
        })?;

        let st = fstat(&child_fd).map_err(|err| PickerError::Io(err.to_string()))?;
        if st.st_dev != entry.dev || st.st_ino != entry.ino {
            drop(child_fd);
            return Err(PickerError::DirectoryReplaced(entry.name.clone()));
        }

        let child_path = parent.path.join(&entry.raw_name);
        self.stack.push(DirFrame {
            path: child_path,
            fd: child_fd,
            dev: st.st_dev,
            ino: st.st_ino,
        });
        self.generation = self.generation.wrapping_add(1);
        self.filter_query.clear();
        self.filter_active = false;
        self.listing = None;
        self.visible_indices.clear();
        self.selected = 0;
        self.error = None;
        Ok(())
    }

    /// Pop to parent `DirFrame` without re-resolving paths from `CWD`.
    pub fn go_parent(&mut self) -> Result<(), PickerError> {
        if self.stack.len() <= 1 {
            return Err(PickerError::AtAnchorRoot);
        }
        self.stack.pop();
        self.generation = self.generation.wrapping_add(1);
        self.filter_query.clear();
        self.filter_active = false;
        self.listing = None;
        self.visible_indices.clear();
        self.selected = 0;
        self.error = None;
        Ok(())
    }

    /// Select the highlighted directory (or `current_path()` if `use_current` is true),
    /// validating both the final root and its `(st_dev, st_ino)` identity via
    /// [`validate_scan_root_with_identity`].
    pub fn select_for_scan(&self, use_current: bool) -> Result<SelectedRoot, PickerError> {
        let current = self
            .stack
            .last()
            .expect("DirPickerState always has >= 1 frame");
        let (target, exp_dev, exp_ino) = if use_current {
            (current.path.clone(), current.dev, current.ino)
        } else if let Some(entry) = self.listing.as_ref().and_then(|l| {
            self.visible_indices
                .get(self.selected)
                .map(|&i| &l.entries[i])
        }) {
            match entry.kind {
                PickerEntryKind::Directory => {
                    (current.path.join(&entry.raw_name), entry.dev, entry.ino)
                }
                PickerEntryKind::Symlink => {
                    return Err(PickerError::SymlinkRejected(entry.name.clone()));
                }
                PickerEntryKind::Special => {
                    return Err(PickerError::SpecialFileRejected(entry.name.clone()));
                }
                PickerEntryKind::File => {
                    return Err(PickerError::NotADirectory(entry.name.clone()));
                }
            }
        } else {
            (current.path.clone(), current.dev, current.ino)
        };

        validate_scan_root_with_identity(&target, Some((exp_dev, exp_ino))).map_err(
            |err| match err {
                ScanError::RootIsSymlink(_) => {
                    PickerError::SymlinkRejected(target.to_string_lossy().into_owned())
                }
                ScanError::Io { message, .. } => PickerError::InvalidSelection(message),
                other => PickerError::InvalidSelection(format!("{other:?}")),
            },
        )?;
        Ok(SelectedRoot {
            path: target,
            dev: exp_dev,
            ino: exp_ino,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicU64, Ordering};

    use rustix::fs::mknodat;
    use rustix::process::geteuid;

    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let pid = std::process::id();
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("cl_dir_picker_{tag}_{pid}_{seq}"));
            fs::create_dir(&path).expect("create temp dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            // Restore permissions if a test chmod'd a subdir 000 before removal.
            if let Ok(rd) = fs::read_dir(&self.0) {
                for entry in rd.flatten() {
                    let _ = fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o755));
                }
            }
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn open_root_stack_works_and_tracks_depth() {
        let mut picker = DirPickerState::from_root().expect("open /");
        assert_eq!(picker.current_path(), Path::new("/"));
        assert_eq!(picker.depth(), 1);
        assert_eq!(picker.go_parent(), Err(PickerError::AtAnchorRoot));
        picker.refresh_sync().expect("list /");
        assert!(picker.listing.is_some());
    }

    #[test]
    fn home_validation_rejects_invalid_and_symlinked_home() {
        let temp = TempDirGuard::new("home");
        let real = temp.path().join("real_home");
        let sym = temp.path().join("sym_home");
        fs::create_dir(&real).unwrap();
        symlink(&real, &sym).unwrap();

        assert!(matches!(
            resolve_home_stack_from(None),
            Err(PickerStartError::MissingOrInvalidHome(_))
        ));
        assert!(matches!(
            resolve_home_stack_from(Some(OsStr::new(""))),
            Err(PickerStartError::MissingOrInvalidHome(_))
        ));
        assert!(matches!(
            resolve_home_stack_from(Some(OsStr::new("relative/home"))),
            Err(PickerStartError::MissingOrInvalidHome(_))
        ));
        assert!(matches!(
            resolve_home_stack_from(Some(OsStr::new("~"))),
            Err(PickerStartError::MissingOrInvalidHome(_))
        ));
        assert!(matches!(
            resolve_home_stack_from(Some(sym.as_os_str())),
            Err(PickerStartError::SymlinkRejected(_))
        ));

        let stack = resolve_home_stack_from(Some(real.as_os_str())).expect("real home stack");
        let picker = DirPickerState::from_stack(stack).expect("picker from real home");
        assert_eq!(picker.current_path(), real);
    }

    #[test]
    fn navigation_parent_symlinks_special_files_and_unusual_names() {
        let temp = TempDirGuard::new("nav");
        let sub = temp.path().join("sub dir");
        let deep = sub.join("café_résumé");
        let outside = temp.path().join("outside");
        fs::create_dir_all(&deep).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(sub.join(".hidden"), b"secret").unwrap();
        fs::write(sub.join("regular.txt"), b"ok").unwrap();
        let non_utf8 = OsStr::from_bytes(b"bad_\xff_name");
        fs::write(sub.join(non_utf8), b"bytes").unwrap();
        symlink(&outside, sub.join("sym_dir")).unwrap();

        // Create a FIFO special file; listing must never block or open it for reading.
        let sub_fd = openat(CWD, &sub, DIR_OPEN_FLAGS, Mode::empty()).unwrap();
        mknodat(
            &sub_fd,
            "pipe.fifo",
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .expect("create fifo");
        drop(sub_fd);

        let stack = build_anchored_stack(temp.path()).unwrap();
        let mut picker = DirPickerState::from_stack(stack).unwrap();
        let base_depth = picker.depth();
        picker.refresh_sync().unwrap();

        let sub_entry = picker
            .listing
            .as_ref()
            .unwrap()
            .entries
            .iter()
            .find(|e| e.name == "sub dir")
            .unwrap()
            .clone();
        picker.open_child(&sub_entry).unwrap();
        assert_eq!(picker.depth(), base_depth + 1);
        picker.refresh_sync().unwrap();

        // Hidden file hidden by default, visible after toggle.
        let visible_names = |p: &DirPickerState| -> Vec<String> {
            p.visible_indices
                .iter()
                .map(|&i| p.listing.as_ref().unwrap().entries[i].name.clone())
                .collect()
        };
        assert!(!visible_names(&picker).contains(&".hidden".to_string()));
        picker.toggle_hidden();
        assert!(visible_names(&picker).contains(&".hidden".to_string()));

        // Symlink and FIFO cannot be entered or selected.
        let entries = &picker.listing.as_ref().unwrap().entries;
        let sym_entry = entries
            .iter()
            .find(|e| e.name == "sym_dir")
            .unwrap()
            .clone();
        let fifo_entry = entries
            .iter()
            .find(|e| e.name == "pipe.fifo")
            .unwrap()
            .clone();
        let uni_entry = entries
            .iter()
            .find(|e| e.name == "café_résumé")
            .unwrap()
            .clone();
        // Non-UTF-8 filename is present and handled cleanly.
        assert!(entries.iter().any(|e| e.raw_name == non_utf8));
        assert_eq!(sym_entry.kind, PickerEntryKind::Symlink);
        assert_eq!(fifo_entry.kind, PickerEntryKind::Special);
        assert!(matches!(
            picker.open_child(&sym_entry),
            Err(PickerError::SymlinkRejected(_))
        ));
        assert!(matches!(
            picker.open_child(&fifo_entry),
            Err(PickerError::SpecialFileRejected(_))
        ));

        // Enter Unicode subdir and pop back with go_parent().
        picker.open_child(&uni_entry).unwrap();
        assert_eq!(picker.depth(), base_depth + 2);
        assert_eq!(picker.select_for_scan(true).unwrap().path, deep);
        picker.go_parent().unwrap();
        assert_eq!(picker.depth(), base_depth + 1);
        assert_eq!(picker.current_path(), sub);
    }

    #[test]
    fn replacement_race_between_metadata_and_open_is_rejected() {
        let temp = TempDirGuard::new("race");
        let victim = temp.path().join("victim");
        let target = temp.path().join("target");
        fs::create_dir(&victim).unwrap();
        fs::create_dir(&target).unwrap();

        let stack = build_anchored_stack(temp.path()).unwrap();
        let mut picker = DirPickerState::from_stack(stack).unwrap();
        picker.refresh_sync().unwrap();
        let victim_entry = picker
            .listing
            .as_ref()
            .unwrap()
            .entries
            .iter()
            .find(|e| e.name == "victim")
            .unwrap()
            .clone();

        // Race 1: directory replaced with symlink -> rejected (kernel may return ELOOP or ENOTDIR).
        let depth_before = picker.depth();
        let res = picker.open_child_with_hook(&victim_entry, || {
            fs::remove_dir(&victim).unwrap();
            symlink(&target, &victim).unwrap();
        });
        assert!(matches!(
            res,
            Err(PickerError::SymlinkRejected(_) | PickerError::DirectoryReplaced(_))
        ));
        assert_eq!(picker.depth(), depth_before);

        // Race 2: directory replaced with a new directory (different inode) -> rejected.
        fs::remove_file(&victim).unwrap();
        fs::create_dir(&victim).unwrap();
        let res2 = picker.open_child(&victim_entry);
        assert!(matches!(res2, Err(PickerError::DirectoryReplaced(_))));
        assert_eq!(picker.depth(), depth_before);
    }

    #[test]
    fn enforces_max_picker_entries_and_max_depth() {
        let temp = TempDirGuard::new("bounds");
        for i in 0..(MAX_PICKER_ENTRIES + 120) {
            fs::write(temp.path().join(format!("f_{i:04}")), b"").unwrap();
        }
        let stack = build_anchored_stack(temp.path()).unwrap();
        let mut picker = DirPickerState::from_stack(stack).unwrap();
        picker.refresh_sync().unwrap();
        let listing = picker.listing.as_ref().unwrap();
        assert_eq!(listing.entries.len(), MAX_PICKER_ENTRIES);
        assert!(listing.truncated);

        // Test MAX_PICKER_DEPTH = 64 boundary.
        let mut nested = temp.path().join("d");
        fs::create_dir(&nested).unwrap();
        let dummy_fd = openat(CWD, &nested, DIR_OPEN_FLAGS, Mode::empty()).unwrap();
        let st = fstat(&dummy_fd).unwrap();
        drop(dummy_fd);
        let mut deep_stack = Vec::with_capacity(MAX_PICKER_DEPTH);
        for i in 0..MAX_PICKER_DEPTH {
            let fd = openat(CWD, &nested, DIR_OPEN_FLAGS, Mode::empty()).unwrap();
            deep_stack.push(DirFrame {
                path: PathBuf::from(format!("/d{i}")),
                fd,
                dev: st.st_dev,
                ino: st.st_ino,
            });
        }
        let mut deep_picker = DirPickerState::from_stack(deep_stack).unwrap();
        let entry = PickerEntry {
            name: "d".to_string(),
            raw_name: OsString::from("d"),
            kind: PickerEntryKind::Directory,
            dev: st.st_dev,
            ino: st.st_ino,
        };
        assert_eq!(
            deep_picker.open_child(&entry),
            Err(PickerError::MaxDepthReached(MAX_PICKER_DEPTH))
        );
        let _ = &mut nested;
    }

    #[test]
    fn permission_denied_handled_honestly_without_root_false_pass() {
        if geteuid().as_raw() == 0 {
            eprintln!("SKIPPED permission_denied test: running as root");
            return;
        }
        let temp = TempDirGuard::new("perm");
        let locked = temp.path().join("locked");
        fs::create_dir(&locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

        let stack = build_anchored_stack(temp.path()).unwrap();
        let mut picker = DirPickerState::from_stack(stack).unwrap();
        picker.refresh_sync().unwrap();
        let locked_entry = picker
            .listing
            .as_ref()
            .unwrap()
            .entries
            .iter()
            .find(|e| e.name == "locked")
            .unwrap()
            .clone();
        assert!(matches!(
            picker.open_child(&locked_entry),
            Err(PickerError::PermissionDenied(_))
        ));
    }

    #[test]
    fn worker_lists_and_drops_fds_cleanly_on_cancel_and_rejects_stale_generation() {
        use crate::scanner::{ScanOutcome, scan_dir_with_progress_pinned};
        use std::time::Duration;

        let temp = TempDirGuard::new("worker");
        let alpha = temp.path().join("alpha");
        fs::create_dir(&alpha).unwrap();
        fs::create_dir(temp.path().join("beta")).unwrap();
        let stack = build_anchored_stack(temp.path()).unwrap();
        let mut picker = DirPickerState::from_stack(stack).unwrap();

        let (worker, rx) = DirListWorker::spawn(picker.current_fd(), picker.generation()).unwrap();
        let (listing_gen, res) = rx.recv().unwrap();
        let listing = res.unwrap();
        assert_eq!(listing.entries.len(), 2);
        assert!(picker.apply_listing_for_generation(listing_gen, listing));
        drop(worker);

        // Stale generation listing is ignored after navigation.
        let stale_gen = picker.generation();
        let alpha_entry = picker
            .listing
            .as_ref()
            .unwrap()
            .entries
            .iter()
            .find(|e| e.name == "alpha")
            .unwrap()
            .clone();
        picker.open_child(&alpha_entry).unwrap();
        assert_ne!(picker.generation(), stale_gen);
        assert!(!picker.apply_listing_for_generation(
            stale_gen,
            DirListing {
                entries: vec![],
                truncated: false,
                entry_errors: 0,
            }
        ));

        // Mid-iteration cancellation returns PickerError::Cancelled cleanly across repeated runs.
        picker.go_parent().unwrap();
        for _ in 0..8 {
            let cancel_flag2 = AtomicBool::new(false);
            let res_cancel2 =
                list_dir_fd_with_hook(picker.current_fd(), Some(&cancel_flag2), || {
                    cancel_flag2.store(true, Ordering::Release);
                });
            assert_eq!(res_cancel2, Err(PickerError::Cancelled));
        }

        // Pre-cancelled worker returns Cancelled and drops its cloned FD.
        let (worker2, rx2) =
            DirListWorker::spawn(picker.current_fd(), picker.generation()).unwrap();
        worker2.cancel();
        let (_g2, r2) = rx2.recv().unwrap();
        assert_eq!(r2, Err(PickerError::Cancelled));
        drop(worker2);

        // SelectedRoot pinned identity rejects concurrently replaced directory in scanner.
        picker.refresh_sync().unwrap();
        let selected = picker.select_for_scan(true).unwrap();
        let cancel_scan = AtomicBool::new(false);
        let wrong_identity = (selected.dev, selected.ino.wrapping_add(1));
        let outcome = scan_dir_with_progress_pinned(
            &selected.path,
            Some(wrong_identity),
            &cancel_scan,
            Duration::from_millis(50),
            |_| {},
        );
        assert!(matches!(outcome, ScanOutcome::Failed { .. }));
    }
}
