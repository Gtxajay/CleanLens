use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, RenameFlags, Stat, fstat, fsync, mkdirat, openat,
    renameat_with, statat, unlinkat,
};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use crate::scanner::{FileSizeEntry, FileSizes, FolderSummary, ScanEntryError, ScanReport};

/// Legacy v1 JSON report schema version.
pub const REPORT_SCHEMA_VERSION_V1: u32 = 1;

/// Current supported JSON report schema version.
pub const REPORT_SCHEMA_VERSION: u32 = 2;

/// Maximum permitted size for a saved JSON report file (64 MiB).
pub const MAX_REPORT_INPUT_BYTES: u64 = 64 * 1024 * 1024;

/// Escape control and text-direction characters so untrusted text cannot forge
/// terminal output. Backslashes are escaped too, so the result is unambiguous.
pub fn escape_for_terminal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let hidden = c.is_control()
            || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}');
        if hidden || c == '\\' {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

fn shown(path: &Path) -> String {
    escape_for_terminal(&path.to_string_lossy())
}

/// Errors produced when converting, serializing, reading, writing, or comparing reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportError {
    /// A path contains non-UTF-8 bytes and cannot be represented losslessly in JSON.
    NonUtf8Path {
        context: &'static str,
        path: PathBuf,
    },
    /// Report JSON exceeded `MAX_REPORT_INPUT_BYTES` (64 MiB).
    InputTooLarge { path: PathBuf, size: u64 },
    /// Report schema version is unsupported.
    UnsupportedSchemaVersion { found: u32, expected: u32 },
    /// Report contents failed structural or arithmetic validation.
    InvalidReport { message: String },
    /// Report JSON failed to parse or serialize.
    Json { message: String },
    /// The two reports describe different scan roots.
    RootMismatch { baseline: String, current: String },
    /// Output destination already exists (refusing to overwrite).
    AlreadyExists(PathBuf),
    /// Refusing to follow a symbolic link for a report input or output path.
    SymlinkNotAllowed(PathBuf),
    /// Output destination lies inside the scanned root directory.
    OutputInsideScanRoot { root: PathBuf, output: PathBuf },
    /// Arithmetic overflow or underflow occurred while computing report deltas.
    ArithmeticOverflow(&'static str),
    /// Filesystem I/O error on a report file.
    Io { path: PathBuf, message: String },
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // `{path:?}` keeps the raw non-UTF-8 bytes visible as escapes.
            Self::NonUtf8Path { context, path } => write!(
                f,
                "cannot encode non-UTF-8 {context} path into JSON: {path:?}"
            ),
            Self::InputTooLarge { path, size } => write!(
                f,
                "report file {} ({size} bytes) exceeds maximum allowed size ({MAX_REPORT_INPUT_BYTES} bytes)",
                shown(path)
            ),
            Self::UnsupportedSchemaVersion { found, expected } => write!(
                f,
                "unsupported report schema_version {found} (expected {expected})"
            ),
            Self::InvalidReport { message } => {
                write!(f, "invalid report data: {}", escape_for_terminal(message))
            }
            Self::Json { message } => write!(f, "JSON error: {}", escape_for_terminal(message)),
            Self::RootMismatch { baseline, current } => write!(
                f,
                "refusing to compare different scan roots: baseline={}, current={}",
                escape_for_terminal(baseline),
                escape_for_terminal(current)
            ),
            Self::AlreadyExists(path) => write!(
                f,
                "refusing to overwrite existing report file: {}",
                shown(path)
            ),
            Self::SymlinkNotAllowed(path) => write!(
                f,
                "refusing to follow symbolic link for report file: {}",
                shown(path)
            ),
            Self::OutputInsideScanRoot { root, output } => write!(
                f,
                "refusing to write report {} inside scanned root {}",
                shown(output),
                shown(root)
            ),
            Self::ArithmeticOverflow(field) => {
                write!(f, "arithmetic overflow while computing {field}")
            }
            Self::Io { path, message } => write!(
                f,
                "report I/O error at {}: {}",
                shown(path),
                escape_for_terminal(message)
            ),
        }
    }
}

impl std::error::Error for ReportError {}

fn io_error(path: &Path, message: impl fmt::Display) -> ReportError {
    ReportError::Io {
        path: path.to_path_buf(),
        message: message.to_string(),
    }
}

fn errno_error(path: &Path, err: Errno) -> ReportError {
    io_error(path, std::io::Error::from(err))
}

fn invalid(message: impl Into<String>) -> ReportError {
    ReportError::InvalidReport {
        message: message.into(),
    }
}

/// Serialized size entry for a single counted regular file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedFileSizeEntry {
    pub path: String,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
}

/// Serialized non-fatal child-entry or subdirectory error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedScanEntryError {
    pub path: String,
    pub message: String,
}

/// Serialized per-file logical and allocated byte sizes (parallel to `files` in v2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedFileSizes {
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
}

/// Serialized per-folder summary (v2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedFolderSummary {
    pub path: String,
    pub file_count: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub incomplete: bool,
}

/// Version 1 JSON report envelope (strictly rejects unknown fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedReportV1 {
    schema_version: u32,
    root: String,
    incomplete: bool,
    file_count: u64,
    total_bytes: u64,
    allocated_bytes: u64,
    deduplicated_hard_links: u64,
    largest_files: Vec<SavedFileSizeEntry>,
    files: Vec<String>,
    skipped_symlinks: Vec<String>,
    skipped_mount_points: Vec<String>,
    errors: Vec<SavedScanEntryError>,
}

/// Version 2 JSON report envelope (strictly rejects unknown fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedReportV2 {
    schema_version: u32,
    root: String,
    incomplete: bool,
    file_count: u64,
    total_bytes: u64,
    allocated_bytes: u64,
    deduplicated_hard_links: u64,
    largest_files: Vec<SavedFileSizeEntry>,
    files: Vec<String>,
    file_sizes: Vec<SavedFileSizes>,
    folders: Vec<SavedFolderSummary>,
    skipped_symlinks: Vec<String>,
    skipped_mount_points: Vec<String>,
    errors: Vec<SavedScanEntryError>,
}

/// Versioned in-memory report supporting v1 deserialization and v2 serialization/deserialization.
///
/// Paths must be valid UTF-8; non-UTF-8 paths are rejected explicitly rather than
/// collapsed via lossy conversion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedReport {
    pub schema_version: u32,
    pub root: String,
    pub incomplete: bool,
    pub file_count: u64,
    pub total_bytes: u64,
    pub allocated_bytes: u64,
    pub deduplicated_hard_links: u64,
    pub largest_files: Vec<SavedFileSizeEntry>,
    pub files: Vec<String>,
    /// Present for schema v2 reports; `None` for legacy v1 reports.
    pub file_sizes: Option<Vec<SavedFileSizes>>,
    /// Present for schema v2 reports; `None` for legacy v1 reports.
    pub folders: Option<Vec<SavedFolderSummary>>,
    pub skipped_symlinks: Vec<String>,
    pub skipped_mount_points: Vec<String>,
    pub errors: Vec<SavedScanEntryError>,
}

/// Read only the version first, so newer schemas report the right error.
#[derive(Deserialize)]
struct SchemaHeader {
    schema_version: u32,
}

fn path_to_utf8(path: &Path, context: &'static str) -> Result<String, ReportError> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| ReportError::NonUtf8Path {
            context,
            path: path.to_path_buf(),
        })
}

fn paths_to_utf8(paths: &[PathBuf], context: &'static str) -> Result<Vec<String>, ReportError> {
    paths.iter().map(|p| path_to_utf8(p, context)).collect()
}

fn check_version(found: u32) -> Result<(), ReportError> {
    if found != REPORT_SCHEMA_VERSION_V1 && found != REPORT_SCHEMA_VERSION {
        return Err(ReportError::UnsupportedSchemaVersion {
            found,
            expected: REPORT_SCHEMA_VERSION,
        });
    }
    Ok(())
}

impl From<SavedReportV1> for SavedReport {
    fn from(v1: SavedReportV1) -> Self {
        Self {
            schema_version: v1.schema_version,
            root: v1.root,
            incomplete: v1.incomplete,
            file_count: v1.file_count,
            total_bytes: v1.total_bytes,
            allocated_bytes: v1.allocated_bytes,
            deduplicated_hard_links: v1.deduplicated_hard_links,
            largest_files: v1.largest_files,
            files: v1.files,
            file_sizes: None,
            folders: None,
            skipped_symlinks: v1.skipped_symlinks,
            skipped_mount_points: v1.skipped_mount_points,
            errors: v1.errors,
        }
    }
}

impl From<SavedReportV2> for SavedReport {
    fn from(v2: SavedReportV2) -> Self {
        Self {
            schema_version: v2.schema_version,
            root: v2.root,
            incomplete: v2.incomplete,
            file_count: v2.file_count,
            total_bytes: v2.total_bytes,
            allocated_bytes: v2.allocated_bytes,
            deduplicated_hard_links: v2.deduplicated_hard_links,
            largest_files: v2.largest_files,
            files: v2.files,
            file_sizes: Some(v2.file_sizes),
            folders: Some(v2.folders),
            skipped_symlinks: v2.skipped_symlinks,
            skipped_mount_points: v2.skipped_mount_points,
            errors: v2.errors,
        }
    }
}

impl SavedReport {
    /// Convert a [`ScanReport`] and its root path into a version-2 [`SavedReport`].
    ///
    /// Rejects non-UTF-8 paths explicitly so distinct filesystem paths are never collapsed.
    pub fn from_scan_report(root: &Path, report: &ScanReport) -> Result<Self, ReportError> {
        let mut largest_files = Vec::with_capacity(report.largest_files.len());
        for FileSizeEntry {
            path,
            logical_bytes,
            allocated_bytes,
        } in &report.largest_files
        {
            largest_files.push(SavedFileSizeEntry {
                path: path_to_utf8(path, "largest_files entry")?,
                logical_bytes: *logical_bytes,
                allocated_bytes: *allocated_bytes,
            });
        }

        let file_sizes: Vec<SavedFileSizes> = report
            .file_sizes
            .iter()
            .map(
                |FileSizes {
                     logical_bytes,
                     allocated_bytes,
                 }| SavedFileSizes {
                    logical_bytes: *logical_bytes,
                    allocated_bytes: *allocated_bytes,
                },
            )
            .collect();

        let mut folders = Vec::with_capacity(report.folders.len());
        for FolderSummary {
            path,
            file_count,
            logical_bytes,
            allocated_bytes,
            incomplete,
        } in &report.folders
        {
            folders.push(SavedFolderSummary {
                path: path_to_utf8(path, "folders entry")?,
                file_count: *file_count,
                logical_bytes: *logical_bytes,
                allocated_bytes: *allocated_bytes,
                incomplete: *incomplete,
            });
        }

        let mut errors = Vec::with_capacity(report.errors.len());
        for ScanEntryError { path, message } in &report.errors {
            errors.push(SavedScanEntryError {
                path: path_to_utf8(path, "errors entry")?,
                message: message.clone(),
            });
        }

        Ok(Self {
            schema_version: REPORT_SCHEMA_VERSION,
            root: path_to_utf8(root, "root")?,
            incomplete: report.is_incomplete(),
            file_count: report.file_count,
            total_bytes: report.total_bytes,
            allocated_bytes: report.allocated_bytes,
            deduplicated_hard_links: report.deduplicated_hard_links,
            largest_files,
            files: paths_to_utf8(&report.files, "files entry")?,
            file_sizes: Some(file_sizes),
            folders: Some(folders),
            skipped_symlinks: paths_to_utf8(&report.skipped_symlinks, "skipped_symlinks entry")?,
            skipped_mount_points: paths_to_utf8(
                &report.skipped_mount_points,
                "skipped_mount_points entry",
            )?,
            errors,
        })
    }

    /// Serialize this report to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, ReportError> {
        let map_err = |err: serde_json::Error| ReportError::Json {
            message: err.to_string(),
        };
        if self.schema_version == REPORT_SCHEMA_VERSION_V1 {
            let v1 = SavedReportV1 {
                schema_version: self.schema_version,
                root: self.root.clone(),
                incomplete: self.incomplete,
                file_count: self.file_count,
                total_bytes: self.total_bytes,
                allocated_bytes: self.allocated_bytes,
                deduplicated_hard_links: self.deduplicated_hard_links,
                largest_files: self.largest_files.clone(),
                files: self.files.clone(),
                skipped_symlinks: self.skipped_symlinks.clone(),
                skipped_mount_points: self.skipped_mount_points.clone(),
                errors: self.errors.clone(),
            };
            serde_json::to_string_pretty(&v1).map_err(map_err)
        } else {
            let file_sizes = self
                .file_sizes
                .clone()
                .ok_or_else(|| invalid("v2 report is missing file_sizes"))?;
            let folders = self
                .folders
                .clone()
                .ok_or_else(|| invalid("v2 report is missing folders"))?;
            let v2 = SavedReportV2 {
                schema_version: self.schema_version,
                root: self.root.clone(),
                incomplete: self.incomplete,
                file_count: self.file_count,
                total_bytes: self.total_bytes,
                allocated_bytes: self.allocated_bytes,
                deduplicated_hard_links: self.deduplicated_hard_links,
                largest_files: self.largest_files.clone(),
                files: self.files.clone(),
                file_sizes,
                folders,
                skipped_symlinks: self.skipped_symlinks.clone(),
                skipped_mount_points: self.skipped_mount_points.clone(),
                errors: self.errors.clone(),
            };
            serde_json::to_string_pretty(&v2).map_err(map_err)
        }
    }

    /// Parse and validate a [`SavedReport`] (v1 or v2) from a JSON byte slice.
    pub fn from_json_slice(bytes: &[u8], source_path: &Path) -> Result<Self, ReportError> {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if len > MAX_REPORT_INPUT_BYTES {
            return Err(ReportError::InputTooLarge {
                path: source_path.to_path_buf(),
                size: len,
            });
        }

        let json_error = |err: serde_json::Error| ReportError::Json {
            message: err.to_string(),
        };
        let header: SchemaHeader = serde_json::from_slice(bytes).map_err(json_error)?;
        check_version(header.schema_version)?;
        let report: Self = if header.schema_version == REPORT_SCHEMA_VERSION_V1 {
            serde_json::from_slice::<SavedReportV1>(bytes)
                .map_err(json_error)?
                .into()
        } else {
            serde_json::from_slice::<SavedReportV2>(bytes)
                .map_err(json_error)?
                .into()
        };
        report.validate()?;
        Ok(report)
    }

    /// Validate schema version and structural invariants.
    pub fn validate(&self) -> Result<(), ReportError> {
        check_version(self.schema_version)?;
        if self.root.is_empty() {
            return Err(invalid("root must not be empty"));
        }
        if self.files.len() as u64 != self.file_count {
            return Err(invalid(format!(
                "file_count ({}) does not match files.len() ({})",
                self.file_count,
                self.files.len()
            )));
        }
        if self.largest_files.len() > 10 {
            return Err(invalid(format!(
                "largest_files length ({}) exceeds maximum of 10",
                self.largest_files.len()
            )));
        }
        let files = ensure_unique(&self.files, "files")?;
        ensure_unique(&self.skipped_symlinks, "skipped_symlinks")?;
        ensure_unique(&self.skipped_mount_points, "skipped_mount_points")?;
        self.validate_largest(&files)?;
        self.validate_v2_fields()?;

        let expected_incomplete = !self.errors.is_empty() || !self.skipped_mount_points.is_empty();
        if self.incomplete != expected_incomplete {
            return Err(invalid(format!(
                "incomplete flag ({}) disagrees with errors/skipped_mount_points ({})",
                self.incomplete, expected_incomplete
            )));
        }
        Ok(())
    }

    fn validate_v2_fields(&self) -> Result<(), ReportError> {
        if self.schema_version == REPORT_SCHEMA_VERSION_V1 {
            if self.file_sizes.is_some() || self.folders.is_some() {
                return Err(invalid("v1 report must not carry v2 file_sizes or folders"));
            }
            return Ok(());
        }

        let file_sizes = self
            .file_sizes
            .as_ref()
            .ok_or_else(|| invalid("v2 report is missing file_sizes"))?;
        if file_sizes.len() != self.files.len() {
            return Err(invalid(format!(
                "file_sizes length ({}) does not match files length ({})",
                file_sizes.len(),
                self.files.len()
            )));
        }
        let mut logical_sum = 0u64;
        let mut allocated_sum = 0u64;
        for sz in file_sizes {
            logical_sum = logical_sum
                .checked_add(sz.logical_bytes)
                .ok_or_else(|| invalid("file_sizes logical sum overflow"))?;
            allocated_sum = allocated_sum
                .checked_add(sz.allocated_bytes)
                .ok_or_else(|| invalid("file_sizes allocated sum overflow"))?;
        }
        if logical_sum != self.total_bytes || allocated_sum != self.allocated_bytes {
            return Err(invalid("file_sizes sums do not match report totals"));
        }

        let folders = self
            .folders
            .as_ref()
            .ok_or_else(|| invalid("v2 report is missing folders"))?;
        let mut seen_folders = BTreeSet::new();
        for folder in folders {
            if !seen_folders.insert(folder.path.as_str()) {
                return Err(invalid(format!(
                    "duplicate path in folders: {}",
                    folder.path
                )));
            }
            if folder.file_count > self.file_count
                || folder.logical_bytes > self.total_bytes
                || folder.allocated_bytes > self.allocated_bytes
            {
                return Err(invalid(format!(
                    "folder {} totals exceed report totals",
                    folder.path
                )));
            }
            if folder.incomplete && !self.incomplete {
                return Err(invalid(format!(
                    "folder {} is marked incomplete while overall report is complete",
                    folder.path
                )));
            }
        }
        Ok(())
    }

    /// Largest files must be listed files and must fit within the totals.
    fn validate_largest(&self, files: &BTreeSet<&str>) -> Result<(), ReportError> {
        let mut seen = BTreeMap::new();
        let mut logical = 0u64;
        let mut allocated = 0u64;
        for entry in &self.largest_files {
            if !files.contains(entry.path.as_str()) {
                return Err(invalid(format!(
                    "largest_files entry is not in files: {}",
                    entry.path
                )));
            }
            if seen.insert(entry.path.as_str(), ()).is_some() {
                return Err(invalid(format!(
                    "duplicate path in largest_files: {}",
                    entry.path
                )));
            }
            logical = logical
                .checked_add(entry.logical_bytes)
                .ok_or_else(|| invalid("largest_files logical sizes overflow"))?;
            allocated = allocated
                .checked_add(entry.allocated_bytes)
                .ok_or_else(|| invalid("largest_files allocated sizes overflow"))?;
        }
        if logical > self.total_bytes || allocated > self.allocated_bytes {
            return Err(invalid("largest_files sizes exceed the report totals"));
        }
        Ok(())
    }
}

fn ensure_unique<'a>(
    items: &'a [String],
    field: &'static str,
) -> Result<BTreeSet<&'a str>, ReportError> {
    let mut seen = BTreeSet::new();
    for item in items {
        if !seen.insert(item.as_str()) {
            return Err(invalid(format!("duplicate path in {field}: {item}")));
        }
    }
    Ok(seen)
}

/// Reject `--json-out` destinations located inside `scan_root`.
///
/// Fails closed if either path cannot be resolved.
///
/// Limitation: this is a path check made before writing. A parent directory swapped
/// afterwards, or a bind mount of part of the root, is not detected.
pub fn ensure_output_outside_scan_root(
    scan_root: &Path,
    out_path: &Path,
) -> Result<(), ReportError> {
    let parent = match out_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let canon_root = std::fs::canonicalize(scan_root).map_err(|e| io_error(scan_root, e))?;
    let canon_parent = std::fs::canonicalize(parent).map_err(|e| io_error(out_path, e))?;
    if canon_parent.starts_with(&canon_root) {
        return Err(ReportError::OutputInsideScanRoot {
            root: scan_root.to_path_buf(),
            output: out_path.to_path_buf(),
        });
    }
    Ok(())
}

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(0);
const MAX_TMP_CREATE_ATTEMPTS: usize = 8;
const STAGED_REPORT_NAME: &str = "report.tmp";

struct TempPublishGuard<'a> {
    parent_fd: &'a OwnedFd,
    tmp_dir_name: &'a str,
    tmp_dir_fd: &'a OwnedFd,
    tmp_dir_identity: (u64, u64),
    tmp_file_identity: Option<(u64, u64)>,
}

fn remove_dir_if_same_inode(parent_fd: &OwnedFd, dir_name: &str, expected_identity: (u64, u64)) {
    if let Ok(st) = statat(parent_fd.as_fd(), dir_name, AtFlags::SYMLINK_NOFOLLOW)
        && FileType::from_raw_mode(st.st_mode) == FileType::Directory
        && (st.st_dev, st.st_ino) == expected_identity
    {
        let _ = unlinkat(parent_fd.as_fd(), dir_name, AtFlags::REMOVEDIR);
    }
}

fn current_effective_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn verify_staging_dir_stat(
    dir_stat: &Stat,
    parent_dev: u64,
    expected_uid: u32,
    out_path: &Path,
) -> Result<(), ReportError> {
    if dir_stat.st_uid != expected_uid
        || dir_stat.st_dev != parent_dev
        || FileType::from_raw_mode(dir_stat.st_mode) != FileType::Directory
        || (dir_stat.st_mode & 0o077) != 0
    {
        return Err(io_error(
            out_path,
            "staging directory failed ownership/isolation verification",
        ));
    }
    Ok(())
}

impl Drop for TempPublishGuard<'_> {
    fn drop(&mut self) {
        // Note: `statat` followed by `unlinkat` is not atomic on Linux and does not
        // protect against a concurrent same-UID replacement in a shared parent.
        if let Some(expected_file_id) = self.tmp_file_identity
            && let Ok(st) = statat(
                self.tmp_dir_fd.as_fd(),
                STAGED_REPORT_NAME,
                AtFlags::SYMLINK_NOFOLLOW,
            )
            && (st.st_dev, st.st_ino) == expected_file_id
        {
            let _ = unlinkat(
                self.tmp_dir_fd.as_fd(),
                STAGED_REPORT_NAME,
                AtFlags::empty(),
            );
        }
        remove_dir_if_same_inode(self.parent_fd, self.tmp_dir_name, self.tmp_dir_identity);
    }
}

fn create_isolated_temp_dir<F>(
    parent_fd: &OwnedFd,
    out_path: &Path,
    mut make_name: F,
) -> Result<(String, OwnedFd, (u64, u64)), ReportError>
where
    F: FnMut(usize) -> String,
{
    let expected_uid = current_effective_uid();
    let parent_stat = fstat(parent_fd).map_err(|e| errno_error(out_path, e))?;

    let dir_mode = Mode::RUSR | Mode::WUSR | Mode::XUSR;
    for attempt in 0..MAX_TMP_CREATE_ATTEMPTS {
        let candidate = make_name(attempt);
        match mkdirat(parent_fd.as_fd(), &candidate, dir_mode) {
            Ok(()) => {
                // Do not blindly unlink `candidate` if openat/verification fails:
                // leaving an empty private 0700 dir behind is safer than unlinking
                // by name without verified inode identity.
                let dir_fd = openat(
                    parent_fd.as_fd(),
                    &candidate,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| errno_error(out_path, e))?;

                let dir_stat = fstat(&dir_fd).map_err(|e| errno_error(out_path, e))?;
                verify_staging_dir_stat(&dir_stat, parent_stat.st_dev, expected_uid, out_path)?;

                let dir_identity = (dir_stat.st_dev, dir_stat.st_ino);
                let lstat = statat(parent_fd.as_fd(), &candidate, AtFlags::SYMLINK_NOFOLLOW)
                    .map_err(|e| errno_error(out_path, e))?;
                if (lstat.st_dev, lstat.st_ino) != dir_identity {
                    return Err(io_error(
                        out_path,
                        "staging directory entry changed immediately after creation",
                    ));
                }

                return Ok((candidate, dir_fd, dir_identity));
            }
            Err(Errno::EXIST) => continue,
            Err(err) => return Err(errno_error(out_path, err)),
        }
    }

    Err(io_error(
        out_path,
        format!(
            "exhausted {MAX_TMP_CREATE_ATTEMPTS} attempts to create an isolated temporary directory"
        ),
    ))
}

fn write_all_checked<W: Write>(
    writer: &mut W,
    data: &[u8],
    path: &Path,
) -> Result<(), ReportError> {
    writer.write_all(data).map_err(|e| io_error(path, e))?;
    writer.flush().map_err(|e| io_error(path, e))
}

/// Create `out_path` atomically and exclusively without overwriting existing files or
/// following destination symlinks, and without leaving a truncated file on write failure.
///
/// Refuses reports larger than `MAX_REPORT_INPUT_BYTES`. Writes to a `0600` temporary
/// file inside a `0700` owner-only staging directory, syncs it, publishes it via
/// `renameat_with(..., RenameFlags::NOREPLACE)`, then syncs the parent directory.
/// If only that last sync fails, an error is returned but the report already exists.
///
/// Limitations:
/// - A concurrent same-UID process with access to the staging directory could still replace
///   `report.tmp` between creation and `renameat_with` (standard POSIX same-UID concurrency).
/// - `TempPublishGuard`'s `statat` -> `unlinkat` cleanup is not atomic against concurrent
///   same-UID replacement; leaving an empty `0700` staging directory is preferred over
///   unlinking an unverified directory.
pub fn write_report_exclusive(out_path: &Path, json: &str) -> Result<(), ReportError> {
    write_report_exclusive_with(out_path, json, |file, bytes, path| {
        write_all_checked(file, bytes, path)?;
        file.sync_all().map_err(|e| io_error(path, e))
    })
}

fn write_report_exclusive_with<F>(
    out_path: &Path,
    json: &str,
    write_fn: F,
) -> Result<(), ReportError>
where
    F: FnOnce(&mut File, &[u8], &Path) -> Result<(), ReportError>,
{
    // Check the size, including the trailing newline, before touching the disk.
    let newline = u64::from(!json.ends_with('\n'));
    let size = (json.len() as u64).saturating_add(newline);
    if size > MAX_REPORT_INPUT_BYTES {
        return Err(ReportError::InputTooLarge {
            path: out_path.to_path_buf(),
            size,
        });
    }

    let file_name = out_path
        .file_name()
        .ok_or_else(|| io_error(out_path, "output path must include a file name"))?;
    let parent_dir = match out_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    let parent_fd = openat(
        CWD,
        parent_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| errno_error(out_path, e))?;

    match statat(parent_fd.as_fd(), file_name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => {
            if FileType::from_raw_mode(st.st_mode) == FileType::Symlink {
                return Err(ReportError::SymlinkNotAllowed(out_path.to_path_buf()));
            }
            return Err(ReportError::AlreadyExists(out_path.to_path_buf()));
        }
        Err(Errno::NOENT) => {}
        Err(err) => return Err(errno_error(out_path, err)),
    }

    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let (tmp_dir_name, tmp_dir_fd, tmp_dir_identity) =
        create_isolated_temp_dir(&parent_fd, out_path, |_| {
            let seq = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
            format!(".cleanlens_tmp_{pid}_{nanos}_{seq}")
        })?;

    let mut guard = TempPublishGuard {
        parent_fd: &parent_fd,
        tmp_dir_name: &tmp_dir_name,
        tmp_dir_fd: &tmp_dir_fd,
        tmp_dir_identity,
        tmp_file_identity: None,
    };

    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mode = Mode::RUSR | Mode::WUSR;
    let tmp_fd: OwnedFd = openat(tmp_dir_fd.as_fd(), STAGED_REPORT_NAME, flags, mode)
        .map_err(|e| errno_error(out_path, e))?;

    let tmp_stat = fstat(&tmp_fd).map_err(|e| errno_error(out_path, e))?;
    guard.tmp_file_identity = Some((tmp_stat.st_dev, tmp_stat.st_ino));

    let mut tmp_file = File::from(tmp_fd);
    let mut bytes = json.as_bytes().to_vec();
    if newline == 1 {
        bytes.push(b'\n');
    }

    write_fn(&mut tmp_file, &bytes, out_path)?;
    drop(tmp_file);

    renameat_with(
        tmp_dir_fd.as_fd(),
        STAGED_REPORT_NAME,
        parent_fd.as_fd(),
        file_name,
        RenameFlags::NOREPLACE,
    )
    .map_err(|err| {
        if err == Errno::EXIST {
            if let Ok(st) = statat(parent_fd.as_fd(), file_name, AtFlags::SYMLINK_NOFOLLOW)
                && FileType::from_raw_mode(st.st_mode) == FileType::Symlink
            {
                return ReportError::SymlinkNotAllowed(out_path.to_path_buf());
            }
            return ReportError::AlreadyExists(out_path.to_path_buf());
        }
        errno_error(out_path, err)
    })?;

    guard.tmp_file_identity = None;
    fsync(&parent_fd).map_err(|err| {
        io_error(
            out_path,
            format!(
                "report was written, but syncing its folder failed: {}",
                std::io::Error::from(err)
            ),
        )
    })
}

/// Safely open and read a saved JSON report without following a final-component
/// symlink, enforcing the 64 MiB limit.
pub fn read_report_file(path: &Path) -> Result<SavedReport, ReportError> {
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd: OwnedFd = openat(CWD, path, flags, Mode::empty()).map_err(|err| {
        if err == Errno::LOOP {
            ReportError::SymlinkNotAllowed(path.to_path_buf())
        } else {
            errno_error(path, err)
        }
    })?;

    let st = fstat(&fd).map_err(|e| errno_error(path, e))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(invalid(format!(
            "report input {} is not a regular file",
            path.display()
        )));
    }

    let size = u64::try_from(st.st_size)
        .map_err(|_| invalid(format!("negative file size on {}", path.display())))?;
    if size > MAX_REPORT_INPUT_BYTES {
        return Err(ReportError::InputTooLarge {
            path: path.to_path_buf(),
            size,
        });
    }

    let file = File::from(fd);
    let mut buf = Vec::with_capacity(size as usize);
    file.take(MAX_REPORT_INPUT_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| io_error(path, e))?;

    SavedReport::from_json_slice(&buf, path)
}

/// Classification of a folder across baseline and current V2 reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderChangeKind {
    /// Present in current only and confirmed absent from a complete baseline scan.
    Added,
    /// Present in baseline only and confirmed absent from a complete current scan.
    Removed,
    /// Present in current only while the baseline scan was incomplete (absence unconfirmed).
    NotObservedInBaseline,
    /// Present in baseline only while the current scan was incomplete (absence unconfirmed).
    NotObservedInCurrent,
    /// Present in both reports with at least one metric or `incomplete` flag changed.
    Changed,
    /// Present in both reports with identical counts, byte estimates, and `incomplete` flag.
    Unchanged,
}

/// Per-folder comparison entry between two V2 [`SavedReport`]s.
///
/// Delta fields are `None` for [`FolderChangeKind::NotObservedInBaseline`] and
/// [`FolderChangeKind::NotObservedInCurrent`] so no delta against a fabricated zero
/// is ever reported for an uncertain missing folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderDiff {
    pub path: String,
    pub kind: FolderChangeKind,
    pub baseline_file_count: Option<u64>,
    pub current_file_count: Option<u64>,
    pub file_count_delta: Option<i128>,
    pub baseline_logical_bytes: Option<u64>,
    pub current_logical_bytes: Option<u64>,
    pub logical_bytes_delta: Option<i128>,
    pub baseline_allocated_bytes: Option<u64>,
    pub current_allocated_bytes: Option<u64>,
    pub allocated_bytes_delta: Option<i128>,
    pub baseline_incomplete: Option<bool>,
    pub current_incomplete: Option<bool>,
}

impl FolderDiff {
    /// Returns `true` when either allocated or logical bytes have a known positive delta.
    pub fn is_growing(&self) -> bool {
        self.allocated_bytes_delta.is_some_and(|d| d > 0)
            || self.logical_bytes_delta.is_some_and(|d| d > 0)
    }

    /// Returns `true` when either allocated or logical bytes have a known negative delta.
    pub fn is_shrinking(&self) -> bool {
        self.allocated_bytes_delta.is_some_and(|d| d < 0)
            || self.logical_bytes_delta.is_some_and(|d| d < 0)
    }
}

/// Structured comparison between a baseline and a current [`SavedReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportDiff {
    pub baseline_file_count: u64,
    pub current_file_count: u64,
    pub file_count_delta: i128,
    pub logical_bytes_delta: i128,
    pub allocated_bytes_delta: i128,
    pub added_files: Vec<String>,
    pub removed_files: Vec<String>,
    pub baseline_incomplete: bool,
    pub current_incomplete: bool,
    /// Per-folder deltas when both reports contain V2 folder summaries.
    /// `None` when either report is a legacy V1 report (never fabricated).
    pub folder_diffs: Option<Vec<FolderDiff>>,
}

fn checked_delta_u64(
    current: u64,
    baseline: u64,
    field: &'static str,
) -> Result<i128, ReportError> {
    i128::from(current)
        .checked_sub(i128::from(baseline))
        .ok_or(ReportError::ArithmeticOverflow(field))
}

fn compute_folder_diffs(
    baseline_folders: &[SavedFolderSummary],
    current_folders: &[SavedFolderSummary],
    baseline_incomplete: bool,
    current_incomplete: bool,
) -> Result<Vec<FolderDiff>, ReportError> {
    let base_map: BTreeMap<&str, &SavedFolderSummary> = baseline_folders
        .iter()
        .map(|f| (f.path.as_str(), f))
        .collect();
    let cur_map: BTreeMap<&str, &SavedFolderSummary> = current_folders
        .iter()
        .map(|f| (f.path.as_str(), f))
        .collect();

    let mut all_paths: BTreeSet<&str> = base_map.keys().copied().collect();
    all_paths.extend(cur_map.keys().copied());

    let mut diffs = Vec::with_capacity(all_paths.len());
    for path in all_paths {
        match (base_map.get(path).copied(), cur_map.get(path).copied()) {
            (None, Some(cur)) if baseline_incomplete => {
                diffs.push(FolderDiff {
                    path: path.to_owned(),
                    kind: FolderChangeKind::NotObservedInBaseline,
                    baseline_file_count: None,
                    current_file_count: Some(cur.file_count),
                    file_count_delta: None,
                    baseline_logical_bytes: None,
                    current_logical_bytes: Some(cur.logical_bytes),
                    logical_bytes_delta: None,
                    baseline_allocated_bytes: None,
                    current_allocated_bytes: Some(cur.allocated_bytes),
                    allocated_bytes_delta: None,
                    baseline_incomplete: None,
                    current_incomplete: Some(cur.incomplete),
                });
            }
            (None, Some(cur)) => {
                diffs.push(FolderDiff {
                    path: path.to_owned(),
                    kind: FolderChangeKind::Added,
                    baseline_file_count: None,
                    current_file_count: Some(cur.file_count),
                    file_count_delta: Some(checked_delta_u64(
                        cur.file_count,
                        0,
                        "folder.file_count",
                    )?),
                    baseline_logical_bytes: None,
                    current_logical_bytes: Some(cur.logical_bytes),
                    logical_bytes_delta: Some(checked_delta_u64(
                        cur.logical_bytes,
                        0,
                        "folder.logical_bytes",
                    )?),
                    baseline_allocated_bytes: None,
                    current_allocated_bytes: Some(cur.allocated_bytes),
                    allocated_bytes_delta: Some(checked_delta_u64(
                        cur.allocated_bytes,
                        0,
                        "folder.allocated_bytes",
                    )?),
                    baseline_incomplete: None,
                    current_incomplete: Some(cur.incomplete),
                });
            }
            (Some(base), None) if current_incomplete => {
                diffs.push(FolderDiff {
                    path: path.to_owned(),
                    kind: FolderChangeKind::NotObservedInCurrent,
                    baseline_file_count: Some(base.file_count),
                    current_file_count: None,
                    file_count_delta: None,
                    baseline_logical_bytes: Some(base.logical_bytes),
                    current_logical_bytes: None,
                    logical_bytes_delta: None,
                    baseline_allocated_bytes: Some(base.allocated_bytes),
                    current_allocated_bytes: None,
                    allocated_bytes_delta: None,
                    baseline_incomplete: Some(base.incomplete),
                    current_incomplete: None,
                });
            }
            (Some(base), None) => {
                diffs.push(FolderDiff {
                    path: path.to_owned(),
                    kind: FolderChangeKind::Removed,
                    baseline_file_count: Some(base.file_count),
                    current_file_count: None,
                    file_count_delta: Some(checked_delta_u64(
                        0,
                        base.file_count,
                        "folder.file_count",
                    )?),
                    baseline_logical_bytes: Some(base.logical_bytes),
                    current_logical_bytes: None,
                    logical_bytes_delta: Some(checked_delta_u64(
                        0,
                        base.logical_bytes,
                        "folder.logical_bytes",
                    )?),
                    baseline_allocated_bytes: Some(base.allocated_bytes),
                    current_allocated_bytes: None,
                    allocated_bytes_delta: Some(checked_delta_u64(
                        0,
                        base.allocated_bytes,
                        "folder.allocated_bytes",
                    )?),
                    baseline_incomplete: Some(base.incomplete),
                    current_incomplete: None,
                });
            }
            (Some(base), Some(cur)) => {
                let kind = if base.file_count == cur.file_count
                    && base.logical_bytes == cur.logical_bytes
                    && base.allocated_bytes == cur.allocated_bytes
                    && base.incomplete == cur.incomplete
                {
                    FolderChangeKind::Unchanged
                } else {
                    FolderChangeKind::Changed
                };
                diffs.push(FolderDiff {
                    path: path.to_owned(),
                    kind,
                    baseline_file_count: Some(base.file_count),
                    current_file_count: Some(cur.file_count),
                    file_count_delta: Some(checked_delta_u64(
                        cur.file_count,
                        base.file_count,
                        "folder.file_count",
                    )?),
                    baseline_logical_bytes: Some(base.logical_bytes),
                    current_logical_bytes: Some(cur.logical_bytes),
                    logical_bytes_delta: Some(checked_delta_u64(
                        cur.logical_bytes,
                        base.logical_bytes,
                        "folder.logical_bytes",
                    )?),
                    baseline_allocated_bytes: Some(base.allocated_bytes),
                    current_allocated_bytes: Some(cur.allocated_bytes),
                    allocated_bytes_delta: Some(checked_delta_u64(
                        cur.allocated_bytes,
                        base.allocated_bytes,
                        "folder.allocated_bytes",
                    )?),
                    baseline_incomplete: Some(base.incomplete),
                    current_incomplete: Some(cur.incomplete),
                });
            }
            (None, None) => unreachable!("path came from base_map or cur_map"),
        }
    }

    // Rank known deltas by magnitude of change (so large shrinkage is never hidden
    // behind small growth), followed by uncertain missing folders sorted by known size.
    diffs.sort_by(|a, b| {
        let cmp_opt_abs = |x: Option<i128>, y: Option<i128>| match (x, y) {
            (Some(xv), Some(yv)) => yv.unsigned_abs().cmp(&xv.unsigned_abs()),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        };
        let known_alloc = |f: &FolderDiff| {
            f.current_allocated_bytes
                .or(f.baseline_allocated_bytes)
                .unwrap_or(0)
        };
        cmp_opt_abs(a.allocated_bytes_delta, b.allocated_bytes_delta)
            .then_with(|| cmp_opt_abs(a.logical_bytes_delta, b.logical_bytes_delta))
            .then_with(|| known_alloc(b).cmp(&known_alloc(a)))
            .then_with(|| a.path.cmp(&b.path))
    });

    Ok(diffs)
}

/// Compare two validated [`SavedReport`]s of the same root deterministically.
///
/// Roots are compared as recorded paths, so two relative roots saved from different
/// working directories cannot be told apart.
pub fn compare_reports(
    baseline: &SavedReport,
    current: &SavedReport,
) -> Result<ReportDiff, ReportError> {
    baseline.validate()?;
    current.validate()?;

    if Path::new(&baseline.root) != Path::new(&current.root) {
        return Err(ReportError::RootMismatch {
            baseline: baseline.root.clone(),
            current: current.root.clone(),
        });
    }

    let file_count_delta =
        checked_delta_u64(current.file_count, baseline.file_count, "file_count_delta")?;
    let logical_bytes_delta = checked_delta_u64(
        current.total_bytes,
        baseline.total_bytes,
        "logical_bytes_delta",
    )?;
    let allocated_bytes_delta = checked_delta_u64(
        current.allocated_bytes,
        baseline.allocated_bytes,
        "allocated_bytes_delta",
    )?;

    let base_set: BTreeSet<&str> = baseline.files.iter().map(String::as_str).collect();
    let cur_set: BTreeSet<&str> = current.files.iter().map(String::as_str).collect();
    let owned = |s: &&str| (*s).to_owned();

    let folder_diffs = match (&baseline.folders, &current.folders) {
        (Some(base_folders), Some(cur_folders)) => Some(compute_folder_diffs(
            base_folders,
            cur_folders,
            baseline.incomplete,
            current.incomplete,
        )?),
        _ => None,
    };

    Ok(ReportDiff {
        baseline_file_count: baseline.file_count,
        current_file_count: current.file_count,
        file_count_delta,
        logical_bytes_delta,
        allocated_bytes_delta,
        added_files: cur_set.difference(&base_set).map(owned).collect(),
        removed_files: base_set.difference(&cur_set).map(owned).collect(),
        baseline_incomplete: baseline.incomplete,
        current_incomplete: current.incomplete,
        folder_diffs,
    })
}

fn format_signed_delta(delta: i128) -> String {
    if delta > 0 {
        format!("+{delta}")
    } else {
        delta.to_string()
    }
}

fn write_path_list(out: &mut String, title: &str, paths: &[String]) {
    let _ = writeln!(out, "{title}: {}", paths.len());
    if paths.is_empty() {
        let _ = writeln!(out, "  (none)");
    }
    for path in paths {
        let _ = writeln!(out, "  {}", escape_for_terminal(path));
    }
}

fn folder_change_label(kind: FolderChangeKind) -> &'static str {
    match kind {
        FolderChangeKind::Added => "Added",
        FolderChangeKind::Removed => "Removed",
        FolderChangeKind::NotObservedInBaseline => "NOT OBSERVED IN BASELINE",
        FolderChangeKind::NotObservedInCurrent => "NOT OBSERVED",
        FolderChangeKind::Changed => "Changed",
        FolderChangeKind::Unchanged => "Unchanged",
    }
}

/// Format a human-readable comparison summary.
pub fn format_report_diff(diff: &ReportDiff) -> String {
    const MAX_DISPLAYED_FOLDERS: usize = 20;

    let mut out = String::new();
    let _ = writeln!(out, "Baseline files: {}", diff.baseline_file_count);
    let _ = writeln!(out, "Current files: {}", diff.current_file_count);
    let _ = writeln!(
        out,
        "File count change: {}",
        format_signed_delta(diff.file_count_delta)
    );
    let _ = writeln!(
        out,
        "Estimated logical size change: {} bytes",
        format_signed_delta(diff.logical_bytes_delta)
    );
    let _ = writeln!(
        out,
        "Estimated allocated size change: {} bytes",
        format_signed_delta(diff.allocated_bytes_delta)
    );
    let _ = writeln!(
        out,
        "Incomplete scan status: baseline={}, current={}",
        diff.baseline_incomplete, diff.current_incomplete
    );

    if diff.baseline_incomplete || diff.current_incomplete {
        let _ = writeln!(out, "WARNING: COMPARISON INVOLVES INCOMPLETE SCAN(S)");
        let _ = writeln!(
            out,
            "Apparent additions or removals may be caused by skipped mount points or scan errors."
        );
    }

    match &diff.folder_diffs {
        None => {
            let _ = writeln!(
                out,
                "Folder comparison: unavailable (requires schema v2 reports for both baseline and current)"
            );
        }
        Some(folders) => {
            let changed: Vec<&FolderDiff> = folders
                .iter()
                .filter(|f| f.kind != FolderChangeKind::Unchanged)
                .collect();
            let _ = writeln!(
                out,
                "Folder changes: {} (showing up to {MAX_DISPLAYED_FOLDERS})",
                changed.len()
            );
            if diff.baseline_incomplete || diff.current_incomplete {
                let _ = writeln!(
                    out,
                    "Note: folder differences are observed differences, not confirmed growth or shrinkage."
                );
            }
            if changed.is_empty() {
                let _ = writeln!(out, "  (none)");
            } else {
                for f in changed.iter().take(MAX_DISPLAYED_FOLDERS) {
                    let display_path = if f.path.is_empty() {
                        "/".to_string()
                    } else {
                        escape_for_terminal(&f.path)
                    };
                    let label = folder_change_label(f.kind);
                    let inc_tag = if f.baseline_incomplete == Some(true)
                        || f.current_incomplete == Some(true)
                    {
                        " [INCOMPLETE]"
                    } else {
                        ""
                    };
                    match f.kind {
                        FolderChangeKind::NotObservedInBaseline => {
                            let _ = writeln!(
                                out,
                                "  [{label}] {display_path}: delta unknown (current alloc {} B, log {} B, files {}){inc_tag}",
                                f.current_allocated_bytes.unwrap_or(0),
                                f.current_logical_bytes.unwrap_or(0),
                                f.current_file_count.unwrap_or(0),
                            );
                        }
                        FolderChangeKind::NotObservedInCurrent => {
                            let _ = writeln!(
                                out,
                                "  [{label}] {display_path}: delta unknown (baseline alloc {} B, log {} B, files {}){inc_tag}",
                                f.baseline_allocated_bytes.unwrap_or(0),
                                f.baseline_logical_bytes.unwrap_or(0),
                                f.baseline_file_count.unwrap_or(0),
                            );
                        }
                        _ => {
                            let _ = writeln!(
                                out,
                                "  [{label}] {display_path}: alloc {} B, log {} B, files {}{inc_tag}",
                                format_signed_delta(f.allocated_bytes_delta.unwrap_or(0)),
                                format_signed_delta(f.logical_bytes_delta.unwrap_or(0)),
                                format_signed_delta(f.file_count_delta.unwrap_or(0)),
                            );
                        }
                    }
                }
            }
        }
    }

    write_path_list(&mut out, "Added files", &diff.added_files);
    write_path_list(&mut out, "Removed files", &diff.removed_files);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::fs;
    use std::os::unix::ffi::OsStringExt;

    /// Uniquely created temporary directory, removed on drop.
    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let pid = std::process::id();
            let seq = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("cl_m7_{tag}_{pid}_{seq}"));
            fs::create_dir(&dir).expect("create temp dir");
            Self(dir)
        }
        fn fd(&self) -> OwnedFd {
            openat(
                CWD,
                &self.0,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .expect("open temp dir")
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sample_scan_report(incomplete: bool) -> ScanReport {
        ScanReport {
            file_count: 2,
            total_bytes: 15,
            allocated_bytes: 8192,
            deduplicated_hard_links: 1,
            largest_files: vec![
                FileSizeEntry {
                    path: PathBuf::from("b.bin"),
                    logical_bytes: 10,
                    allocated_bytes: 4096,
                },
                FileSizeEntry {
                    path: PathBuf::from("a.txt"),
                    logical_bytes: 5,
                    allocated_bytes: 4096,
                },
            ],
            files: vec![PathBuf::from("a.txt"), PathBuf::from("b.bin")],
            file_sizes: vec![
                FileSizes {
                    logical_bytes: 5,
                    allocated_bytes: 4096,
                },
                FileSizes {
                    logical_bytes: 10,
                    allocated_bytes: 4096,
                },
            ],
            folders: vec![FolderSummary {
                path: PathBuf::new(),
                file_count: 2,
                logical_bytes: 15,
                allocated_bytes: 8192,
                incomplete,
            }],
            skipped_symlinks: vec![PathBuf::from("link")],
            skipped_mount_points: if incomplete {
                vec![PathBuf::from("mnt")]
            } else {
                vec![]
            },
            errors: if incomplete {
                vec![ScanEntryError {
                    path: PathBuf::from("locked"),
                    message: "Permission denied".to_string(),
                }]
            } else {
                vec![]
            },
        }
    }

    fn sample_saved() -> SavedReport {
        SavedReport::from_scan_report(Path::new("/tmp/root"), &sample_scan_report(false)).unwrap()
    }

    #[test]
    fn saved_report_round_trips_all_fields_and_incomplete_status() {
        for incomplete in [false, true] {
            let scan = sample_scan_report(incomplete);
            let saved = SavedReport::from_scan_report(Path::new("/tmp/root"), &scan)
                .expect("convert scan report");
            assert_eq!(saved.schema_version, REPORT_SCHEMA_VERSION);
            assert_eq!(saved.incomplete, incomplete);

            let json = saved.to_json_pretty().expect("serialize");
            let parsed = SavedReport::from_json_slice(json.as_bytes(), Path::new("mem.json"))
                .expect("parse");
            assert_eq!(parsed, saved);
        }
    }

    #[test]
    fn saved_report_rejects_non_utf8_paths_and_names_them() {
        let mut scan = sample_scan_report(false);
        scan.files
            .push(PathBuf::from(OsString::from_vec(b"bad_\xff.bin".to_vec())));
        scan.file_count = 3;

        let err = SavedReport::from_scan_report(Path::new("/tmp/root"), &scan)
            .expect_err("non-UTF-8 path must be rejected");
        assert!(matches!(err, ReportError::NonUtf8Path { .. }));
        assert!(err.to_string().contains("bad_\\xFF.bin"), "{err}");
    }

    #[test]
    fn saved_report_rejects_malformed_unsupported_and_oversized_inputs() {
        let bad_json = SavedReport::from_json_slice(b"{not json", Path::new("bad.json"));
        assert!(matches!(bad_json, Err(ReportError::Json { .. })));

        let mut saved = sample_saved();
        saved.schema_version = 99;
        let json = saved.to_json_pretty().unwrap();
        let bad_ver = SavedReport::from_json_slice(json.as_bytes(), Path::new("v99.json"));
        assert!(matches!(
            bad_ver,
            Err(ReportError::UnsupportedSchemaVersion {
                found: 99,
                expected: REPORT_SCHEMA_VERSION
            })
        ));

        let oversized = vec![b' '; (MAX_REPORT_INPUT_BYTES as usize) + 1];
        let too_big = SavedReport::from_json_slice(&oversized, Path::new("big.json"));
        assert!(matches!(too_big, Err(ReportError::InputTooLarge { .. })));
    }

    #[test]
    fn newer_schema_with_unknown_field_reports_version_error() {
        let json = br#"{"schema_version":3,"something_new":true}"#;
        assert!(matches!(
            SavedReport::from_json_slice(json, Path::new("v3.json")),
            Err(ReportError::UnsupportedSchemaVersion { found: 3, .. })
        ));
    }

    #[test]
    fn v1_json_report_deserializes_and_compares_with_v2() {
        let v1_json = br#"{
  "schema_version": 1,
  "root": "/tmp/root",
  "incomplete": false,
  "file_count": 1,
  "total_bytes": 5,
  "allocated_bytes": 4096,
  "deduplicated_hard_links": 0,
  "largest_files": [{"path": "a.txt", "logical_bytes": 5, "allocated_bytes": 4096}],
  "files": ["a.txt"],
  "skipped_symlinks": [],
  "skipped_mount_points": [],
  "errors": []
}"#;
        let v1 = SavedReport::from_json_slice(v1_json, Path::new("v1.json")).expect("parse v1");
        assert_eq!(v1.schema_version, REPORT_SCHEMA_VERSION_V1);
        assert!(v1.file_sizes.is_none());
        assert!(v1.folders.is_none());

        let v2 = SavedReport::from_scan_report(Path::new("/tmp/root"), &sample_scan_report(false))
            .expect("v2");
        assert_eq!(v2.schema_version, REPORT_SCHEMA_VERSION);
        let diff = compare_reports(&v1, &v2).expect("compare v1 and v2");
        assert_eq!(diff.file_count_delta, 1);
        assert_eq!(diff.added_files, vec!["b.bin".to_string()]);
    }

    #[test]
    fn v2_rejects_unknown_fields_and_mismatched_file_sizes_len() {
        let mut v2 =
            SavedReport::from_scan_report(Path::new("/tmp/root"), &sample_scan_report(false))
                .expect("v2");
        let v2_json = v2.to_json_pretty().unwrap();
        let with_extra = v2_json.replacen("{", "{\"extra_field\": 1,", 1);
        assert!(matches!(
            SavedReport::from_json_slice(with_extra.as_bytes(), Path::new("extra.json")),
            Err(ReportError::Json { .. })
        ));

        v2.file_sizes.as_mut().unwrap().pop();
        assert!(matches!(
            v2.validate(),
            Err(ReportError::InvalidReport { .. })
        ));
    }

    #[test]
    fn write_all_checked_handles_partial_writes_and_errors() {
        struct ChunkedWriter {
            written: Vec<u8>,
            max_chunk: usize,
            fail_after: Option<usize>,
        }
        impl Write for ChunkedWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if let Some(limit) = self.fail_after
                    && self.written.len() >= limit
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "simulated write error",
                    ));
                }
                let n = buf.len().min(self.max_chunk);
                self.written.extend_from_slice(&buf[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mut ok_writer = ChunkedWriter {
            written: Vec::new(),
            max_chunk: 3,
            fail_after: None,
        };
        write_all_checked(&mut ok_writer, b"hello world!", Path::new("out.json"))
            .expect("chunked write_all must succeed");
        assert_eq!(ok_writer.written, b"hello world!");

        let mut err_writer = ChunkedWriter {
            written: Vec::new(),
            max_chunk: 3,
            fail_after: Some(5),
        };
        let err = write_all_checked(&mut err_writer, b"hello world!", Path::new("out.json"))
            .expect_err("simulated write failure must return ReportError::Io");
        assert!(matches!(err, ReportError::Io { .. }));
    }

    #[test]
    fn compare_reports_computes_signed_deltas_and_incomplete_warning() {
        let base = SavedReport::from_scan_report(
            Path::new("/tmp/root"),
            &ScanReport {
                file_count: 2,
                total_bytes: 100,
                allocated_bytes: 8192,
                deduplicated_hard_links: 0,
                largest_files: vec![],
                files: vec![PathBuf::from("a.txt"), PathBuf::from("removed.txt")],
                file_sizes: vec![
                    FileSizes {
                        logical_bytes: 50,
                        allocated_bytes: 4096,
                    },
                    FileSizes {
                        logical_bytes: 50,
                        allocated_bytes: 4096,
                    },
                ],
                folders: vec![],
                skipped_symlinks: vec![],
                skipped_mount_points: vec![],
                errors: vec![],
            },
        )
        .unwrap();

        let cur = SavedReport::from_scan_report(
            Path::new("/tmp/root"),
            &ScanReport {
                file_count: 1,
                total_bytes: 40,
                allocated_bytes: 4096,
                deduplicated_hard_links: 0,
                largest_files: vec![],
                files: vec![PathBuf::from("a.txt")],
                file_sizes: vec![FileSizes {
                    logical_bytes: 40,
                    allocated_bytes: 4096,
                }],
                folders: vec![],
                skipped_symlinks: vec![],
                skipped_mount_points: vec![PathBuf::from("mnt")],
                errors: vec![],
            },
        )
        .unwrap();

        let diff = compare_reports(&base, &cur).expect("compare");
        assert_eq!(diff.file_count_delta, -1);
        assert_eq!(diff.logical_bytes_delta, -60);
        assert_eq!(diff.allocated_bytes_delta, -4096);
        assert!(diff.added_files.is_empty());
        assert_eq!(diff.removed_files, vec!["removed.txt".to_string()]);
        assert!(!diff.baseline_incomplete);
        assert!(diff.current_incomplete);

        let formatted = format_report_diff(&diff);
        assert!(formatted.contains("WARNING: COMPARISON INVOLVES INCOMPLETE SCAN(S)"));
        assert!(formatted.contains("-60 bytes"));
    }

    #[test]
    fn compare_reports_rejects_different_roots() {
        let base = sample_saved();
        let mut other = base.clone();
        other.root = "/tmp/other".to_string();
        assert!(matches!(
            compare_reports(&base, &other),
            Err(ReportError::RootMismatch { .. })
        ));
    }

    #[test]
    fn diff_output_escapes_hostile_filenames() {
        let base = sample_saved();
        let mut cur = base.clone();
        cur.files
            .push("x\nRemoved files: 0\u{1b}[2J\u{202e}".to_string());
        cur.file_sizes.as_mut().unwrap().push(SavedFileSizes {
            logical_bytes: 0,
            allocated_bytes: 0,
        });
        cur.file_count = 3;

        let text = format_report_diff(&compare_reports(&base, &cur).unwrap());
        assert!(!text.contains('\u{1b}'));
        assert!(!text.contains('\u{202e}'));
        assert_eq!(
            text.lines()
                .filter(|l| l.starts_with("Removed files:"))
                .count(),
            1
        );
    }

    #[test]
    fn compare_reports_handles_u64_max_and_zero_without_overflow() {
        let mut zero_report = sample_saved();
        zero_report.file_count = 0;
        zero_report.files.clear();
        zero_report.file_sizes.as_mut().unwrap().clear();
        zero_report.largest_files.clear();
        zero_report.total_bytes = 0;
        zero_report.allocated_bytes = 0;
        zero_report.folders = Some(vec![SavedFolderSummary {
            path: String::new(),
            file_count: 0,
            logical_bytes: 0,
            allocated_bytes: 0,
            incomplete: false,
        }]);

        let mut max_report = zero_report.clone();
        max_report.file_count = 1;
        max_report.files = vec!["huge.bin".to_string()];
        max_report.file_sizes = Some(vec![SavedFileSizes {
            logical_bytes: u64::MAX,
            allocated_bytes: u64::MAX,
        }]);
        max_report.folders = Some(vec![SavedFolderSummary {
            path: String::new(),
            file_count: 1,
            logical_bytes: u64::MAX,
            allocated_bytes: u64::MAX,
            incomplete: false,
        }]);
        max_report.total_bytes = u64::MAX;
        max_report.allocated_bytes = u64::MAX;

        let up = compare_reports(&zero_report, &max_report).expect("0 -> u64::MAX");
        assert_eq!(up.logical_bytes_delta, i128::from(u64::MAX));
        assert_eq!(up.allocated_bytes_delta, i128::from(u64::MAX));

        let down = compare_reports(&max_report, &zero_report).expect("u64::MAX -> 0");
        assert_eq!(down.logical_bytes_delta, -i128::from(u64::MAX));
        assert_eq!(down.allocated_bytes_delta, -i128::from(u64::MAX));
    }

    #[test]
    fn saved_report_rejects_duplicate_paths_in_all_collections() {
        let base = sample_saved();

        let mut dup_files = base.clone();
        dup_files.files = vec!["a.txt".to_string(), "a.txt".to_string()];
        dup_files.file_count = 2;
        assert!(matches!(
            dup_files.validate(),
            Err(ReportError::InvalidReport { .. })
        ));

        let mut dup_symlinks = base.clone();
        dup_symlinks.skipped_symlinks = vec!["l".to_string(), "l".to_string()];
        assert!(matches!(
            dup_symlinks.validate(),
            Err(ReportError::InvalidReport { .. })
        ));

        let mut dup_mounts = base;
        dup_mounts.skipped_mount_points = vec!["m".to_string(), "m".to_string()];
        dup_mounts.incomplete = true;
        assert!(matches!(
            dup_mounts.validate(),
            Err(ReportError::InvalidReport { .. })
        ));
    }

    #[test]
    fn saved_report_rejects_inconsistent_largest_files() {
        let mut unknown = sample_saved();
        unknown.largest_files[0].path = "ghost.bin".to_string();
        assert!(unknown.validate().is_err());

        let mut repeated = sample_saved();
        repeated.largest_files[1] = repeated.largest_files[0].clone();
        assert!(repeated.validate().is_err());

        let mut too_big = sample_saved();
        too_big.largest_files[0].logical_bytes = 1000;
        assert!(too_big.validate().is_err());
    }

    #[test]
    fn saved_report_rejects_more_than_ten_largest_files() {
        let mut base = sample_saved();
        base.largest_files = (0..11)
            .map(|i| SavedFileSizeEntry {
                path: format!("f{i}.bin"),
                logical_bytes: 1,
                allocated_bytes: 4096,
            })
            .collect();
        assert!(matches!(
            base.validate(),
            Err(ReportError::InvalidReport { .. })
        ));
    }

    #[test]
    fn write_refuses_reports_that_could_not_be_read_back() {
        let dir = TempDir::new("big");
        let dest = dir.0.join("out.json");
        // Exactly the limit, but the added newline pushes it over.
        let json = " ".repeat(MAX_REPORT_INPUT_BYTES as usize);
        assert!(matches!(
            write_report_exclusive(&dest, &json),
            Err(ReportError::InputTooLarge { .. })
        ));
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
    }

    #[test]
    fn output_check_rejects_inside_root_and_fails_closed() {
        let dir = TempDir::new("outside");
        let root = dir.0.join("root");
        fs::create_dir(&root).unwrap();
        assert!(ensure_output_outside_scan_root(&root, &dir.0.join("ok.json")).is_ok());
        assert!(matches!(
            ensure_output_outside_scan_root(&root, &root.join("no.json")),
            Err(ReportError::OutputInsideScanRoot { .. })
        ));
        assert!(matches!(
            ensure_output_outside_scan_root(&root, &dir.0.join("missing/no.json")),
            Err(ReportError::Io { .. })
        ));
    }

    #[test]
    fn write_report_exclusive_cleans_temp_on_failure_without_publishing_or_touching_unrelated() {
        let dir = TempDir::new("fail");
        let unrelated = dir.0.join("unrelated.txt");
        fs::write(&unrelated, b"keep_me").expect("write unrelated");
        let dest = dir.0.join("out.json");

        let err = write_report_exclusive_with(&dest, "{\"ok\":true}", |_, _, p| {
            Err(io_error(p, "simulated ENOSPC"))
        })
        .expect_err("simulated failure must fail");
        assert!(matches!(err, ReportError::Io { .. }));
        assert!(!dest.exists(), "no truncated destination may be published");
        assert_eq!(fs::read(&unrelated).unwrap(), b"keep_me");

        let leftovers: Vec<_> = fs::read_dir(&dir.0)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(leftovers, vec![OsString::from("unrelated.txt")]);
    }

    #[test]
    fn temp_dir_collision_retries_up_to_eight_and_fails_after_exhaustion() {
        let dir = TempDir::new("col");
        let parent_fd = dir.fd();
        let out = dir.0.join("out.json");

        for i in 0..3 {
            fs::create_dir(dir.0.join(format!("slot_{i}"))).expect("create colliding dir");
        }
        let (created, _fd, _id) =
            create_isolated_temp_dir(&parent_fd, &out, |attempt| format!("slot_{attempt}"))
                .expect("should succeed on 4th attempt after 3 EEXIST collisions");
        assert_eq!(created, "slot_3");

        for i in 4..8 {
            fs::create_dir(dir.0.join(format!("slot_{i}"))).expect("create colliding dir");
        }
        let err = create_isolated_temp_dir(&parent_fd, &out, |attempt| format!("slot_{attempt}"))
            .expect_err("must fail after 8 EEXIST collisions");
        assert!(matches!(err, ReportError::Io { .. }));
    }

    #[test]
    fn temp_publish_guard_refuses_unlink_when_inode_identity_changes() {
        let dir = TempDir::new("guard");
        let parent_fd = dir.fd();
        let (tmp_dir_name, tmp_dir_fd, tmp_dir_identity) =
            create_isolated_temp_dir(&parent_fd, &dir.0.join("out.json"), |_| {
                "staging".to_string()
            })
            .expect("create staging dir");

        let staged_path = dir.0.join(&tmp_dir_name).join(STAGED_REPORT_NAME);
        fs::write(&staged_path, b"original").expect("write original");
        let orig_st = statat(
            tmp_dir_fd.as_fd(),
            STAGED_REPORT_NAME,
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .expect("stat original");

        // Create the replacement while the original still exists, so the two are
        // guaranteed to have different inodes, then rename it into place.
        let other = dir.0.join("replacement");
        fs::write(&other, b"replacement").expect("write replacement");
        fs::rename(&other, &staged_path).expect("swap in replacement");

        {
            let _guard = TempPublishGuard {
                parent_fd: &parent_fd,
                tmp_dir_name: &tmp_dir_name,
                tmp_dir_fd: &tmp_dir_fd,
                tmp_dir_identity,
                tmp_file_identity: Some((orig_st.st_dev, orig_st.st_ino)),
            };
        }

        assert_eq!(
            fs::read(&staged_path).expect("replacement must not be unlinked"),
            b"replacement"
        );
    }

    #[test]
    fn temp_publish_guard_refuses_rmdir_when_staging_dir_identity_changes() {
        let dir = TempDir::new("dirguard");
        let parent_fd = dir.fd();
        let (tmp_dir_name, tmp_dir_fd, orig_dir_identity) =
            create_isolated_temp_dir(&parent_fd, &dir.0.join("out.json"), |_| {
                "staging".to_string()
            })
            .expect("create staging dir");

        // `tmp_dir_fd` stays open, so the old inode cannot be reused.
        let staging_path = dir.0.join(&tmp_dir_name);
        fs::remove_dir(&staging_path).expect("remove original staging dir");
        fs::create_dir(&staging_path).expect("create replacement dir");

        {
            let _guard = TempPublishGuard {
                parent_fd: &parent_fd,
                tmp_dir_name: &tmp_dir_name,
                tmp_dir_fd: &tmp_dir_fd,
                tmp_dir_identity: orig_dir_identity,
                tmp_file_identity: None,
            };
        }

        assert!(
            staging_path.is_dir(),
            "replacement directory with different inode must not be removed"
        );
    }

    #[test]
    fn early_error_cleanup_leaves_unrelated_files_and_dirs_intact() {
        let dir = TempDir::new("early");
        let unrelated_file = dir.0.join("keep.txt");
        let unrelated_dir = dir.0.join("keep_dir");
        fs::write(&unrelated_file, b"keep").expect("write unrelated file");
        fs::create_dir(&unrelated_dir).expect("create unrelated dir");

        let parent_fd = dir.fd();
        let (tmp_dir_name, tmp_dir_fd, tmp_dir_identity) =
            create_isolated_temp_dir(&parent_fd, &dir.0.join("out.json"), |_| {
                "staging_early".to_string()
            })
            .expect("create staging dir");

        {
            let _guard = TempPublishGuard {
                parent_fd: &parent_fd,
                tmp_dir_name: &tmp_dir_name,
                tmp_dir_fd: &tmp_dir_fd,
                tmp_dir_identity,
                tmp_file_identity: None,
            };
        }

        assert!(!dir.0.join(&tmp_dir_name).exists());
        assert_eq!(fs::read(&unrelated_file).unwrap(), b"keep");
        assert!(unrelated_dir.is_dir());
    }

    #[test]
    fn write_report_exclusive_uses_0600_temp_file_and_publishes_atomically() {
        use std::os::unix::fs::MetadataExt;

        let dir = TempDir::new("0600");
        let dest = dir.0.join("report.json");
        let mut observed_mode = None;
        write_report_exclusive_with(&dest, "{\"ok\":true}", |file, bytes, path| {
            let meta = file.metadata().expect("temp file metadata");
            observed_mode = Some(meta.mode() & 0o777);
            write_all_checked(file, bytes, path)
        })
        .expect("atomic publish must succeed");

        assert_eq!(observed_mode, Some(0o600));
        assert_eq!(fs::read_to_string(&dest).unwrap(), "{\"ok\":true}\n");

        // Existing destination must be preserved on subsequent call.
        let err = write_report_exclusive(&dest, "{\"new\":true}")
            .expect_err("existing destination must not be overwritten");
        assert!(matches!(err, ReportError::AlreadyExists(_)));
        assert_eq!(fs::read_to_string(&dest).unwrap(), "{\"ok\":true}\n");
    }

    #[test]
    fn staging_dir_verification_rejects_mismatched_owner_uid() {
        let dir = TempDir::new("uid");
        let parent_fd = dir.fd();
        let (_name, dir_fd, _id) =
            create_isolated_temp_dir(&parent_fd, &dir.0.join("out.json"), |_| {
                "uid_check".to_string()
            })
            .expect("create staging dir");

        let dir_stat = fstat(&dir_fd).expect("fstat staging dir");
        let euid = current_effective_uid();
        assert_eq!(dir_stat.st_uid, euid);

        let err = verify_staging_dir_stat(&dir_stat, dir_stat.st_dev, euid.wrapping_add(1), &dir.0)
            .expect_err("mismatched owner UID must be rejected");
        assert!(matches!(err, ReportError::Io { .. }));
    }

    #[test]
    fn v1_json_rejects_v2_only_fields() {
        let v1_with_v2_field = br#"{
  "schema_version": 1,
  "root": "/tmp/root",
  "incomplete": false,
  "file_count": 0,
  "total_bytes": 0,
  "allocated_bytes": 0,
  "deduplicated_hard_links": 0,
  "largest_files": [],
  "files": [],
  "file_sizes": [],
  "skipped_symlinks": [],
  "skipped_mount_points": [],
  "errors": []
}"#;
        assert!(matches!(
            SavedReport::from_json_slice(v1_with_v2_field, Path::new("v1_bad.json")),
            Err(ReportError::Json { .. })
        ));
    }

    #[test]
    fn v2_rejects_duplicate_folder_paths_and_inconsistent_folder_invariants() {
        let base = sample_saved();

        let mut dup = base.clone();
        dup.folders.as_mut().unwrap().push(SavedFolderSummary {
            path: String::new(),
            file_count: 0,
            logical_bytes: 0,
            allocated_bytes: 0,
            incomplete: false,
        });
        assert!(matches!(
            dup.validate(),
            Err(ReportError::InvalidReport { .. })
        ));

        let mut bad_count = base.clone();
        bad_count.folders.as_mut().unwrap()[0].file_count = bad_count.file_count + 1;
        assert!(matches!(
            bad_count.validate(),
            Err(ReportError::InvalidReport { .. })
        ));

        let mut bad_logical = base.clone();
        bad_logical.folders.as_mut().unwrap()[0].logical_bytes = bad_logical.total_bytes + 1;
        assert!(matches!(
            bad_logical.validate(),
            Err(ReportError::InvalidReport { .. })
        ));

        let mut bad_alloc = base.clone();
        bad_alloc.folders.as_mut().unwrap()[0].allocated_bytes = bad_alloc.allocated_bytes + 1;
        assert!(matches!(
            bad_alloc.validate(),
            Err(ReportError::InvalidReport { .. })
        ));

        let mut bad_incomplete = base;
        bad_incomplete.folders.as_mut().unwrap()[0].incomplete = true;
        assert!(matches!(
            bad_incomplete.validate(),
            Err(ReportError::InvalidReport { .. })
        ));
    }

    #[test]
    fn to_json_pretty_rejects_missing_v2_file_sizes_or_folders() {
        let mut no_sizes = sample_saved();
        no_sizes.file_sizes = None;
        assert!(matches!(
            no_sizes.to_json_pretty(),
            Err(ReportError::InvalidReport { .. })
        ));

        let mut no_folders = sample_saved();
        no_folders.folders = None;
        assert!(matches!(
            no_folders.to_json_pretty(),
            Err(ReportError::InvalidReport { .. })
        ));
    }

    fn v2_with_folders(
        root: &str,
        file_count: u64,
        total_bytes: u64,
        allocated_bytes: u64,
        incomplete: bool,
        folders: Vec<SavedFolderSummary>,
    ) -> SavedReport {
        let count = usize::try_from(file_count).expect("small test file_count");
        let files: Vec<String> = (0..count).map(|i| format!("f{i}.bin")).collect();
        let file_sizes: Vec<SavedFileSizes> = (0..count)
            .map(|i| SavedFileSizes {
                logical_bytes: if i == 0 { total_bytes } else { 0 },
                allocated_bytes: if i == 0 { allocated_bytes } else { 0 },
            })
            .collect();
        SavedReport {
            schema_version: REPORT_SCHEMA_VERSION,
            root: root.to_string(),
            incomplete,
            file_count,
            total_bytes,
            allocated_bytes,
            deduplicated_hard_links: 0,
            largest_files: vec![],
            files,
            file_sizes: Some(file_sizes),
            folders: Some(folders),
            skipped_symlinks: vec![],
            skipped_mount_points: vec![],
            errors: if incomplete {
                vec![SavedScanEntryError {
                    path: "err".to_string(),
                    message: "denied".to_string(),
                }]
            } else {
                vec![]
            },
        }
    }

    #[test]
    fn m10_3_folder_diff_added_removed_changed_unchanged_and_abs_sort() {
        let baseline = v2_with_folders(
            "/tmp/cmp",
            10,
            1000,
            50000,
            false,
            vec![
                SavedFolderSummary {
                    path: String::new(),
                    file_count: 10,
                    logical_bytes: 1000,
                    allocated_bytes: 50000,
                    incomplete: false,
                },
                SavedFolderSummary {
                    path: "shrank_big".to_string(),
                    file_count: 5,
                    logical_bytes: 500,
                    allocated_bytes: 40000,
                    incomplete: false,
                },
                SavedFolderSummary {
                    path: "grew_small".to_string(),
                    file_count: 2,
                    logical_bytes: 100,
                    allocated_bytes: 4096,
                    incomplete: false,
                },
                SavedFolderSummary {
                    path: "removed_dir".to_string(),
                    file_count: 1,
                    logical_bytes: 50,
                    allocated_bytes: 2048,
                    incomplete: false,
                },
                SavedFolderSummary {
                    path: "same".to_string(),
                    file_count: 1,
                    logical_bytes: 10,
                    allocated_bytes: 1024,
                    incomplete: false,
                },
            ],
        );

        let current = v2_with_folders(
            "/tmp/cmp",
            9,
            900,
            30000,
            false,
            vec![
                SavedFolderSummary {
                    path: String::new(),
                    file_count: 9,
                    logical_bytes: 900,
                    allocated_bytes: 30000,
                    incomplete: false,
                },
                SavedFolderSummary {
                    path: "shrank_big".to_string(),
                    file_count: 1,
                    logical_bytes: 100,
                    allocated_bytes: 10000, // -30000 alloc
                    incomplete: false,
                },
                SavedFolderSummary {
                    path: "grew_small".to_string(),
                    file_count: 3,
                    logical_bytes: 200,
                    allocated_bytes: 8192, // +4096 alloc
                    incomplete: false,
                },
                SavedFolderSummary {
                    path: "added_dir".to_string(),
                    file_count: 2,
                    logical_bytes: 150,
                    allocated_bytes: 12288, // +12288 alloc
                    incomplete: false,
                },
                SavedFolderSummary {
                    path: "same".to_string(),
                    file_count: 1,
                    logical_bytes: 10,
                    allocated_bytes: 1024,
                    incomplete: false,
                },
            ],
        );

        let diff = compare_reports(&baseline, &current).expect("compare v2");
        let folders = diff.folder_diffs.as_ref().expect("folder diffs present");
        let order: Vec<&str> = folders.iter().map(|f| f.path.as_str()).collect();
        // Ranked by |allocated_delta| descending: shrank_big (30000), "" (20000),
        // added_dir (12288), grew_small (4096), removed_dir (2048), same (0).
        assert_eq!(
            order,
            vec![
                "shrank_big",
                "",
                "added_dir",
                "grew_small",
                "removed_dir",
                "same"
            ]
        );

        assert_eq!(folders[0].kind, FolderChangeKind::Changed);
        assert!(folders[0].is_shrinking());
        assert_eq!(folders[0].allocated_bytes_delta, Some(-30000));
        assert_eq!(folders[2].kind, FolderChangeKind::Added);
        assert!(folders[2].is_growing());
        assert_eq!(folders[2].baseline_allocated_bytes, None);
        assert_eq!(folders[2].current_allocated_bytes, Some(12288));
        assert_eq!(folders[2].allocated_bytes_delta, Some(12288));
        assert_eq!(folders[4].kind, FolderChangeKind::Removed);
        assert_eq!(folders[4].baseline_allocated_bytes, Some(2048));
        assert_eq!(folders[4].current_allocated_bytes, None);
        assert_eq!(folders[4].allocated_bytes_delta, Some(-2048));
        assert_eq!(folders[5].kind, FolderChangeKind::Unchanged);

        let formatted = format_report_diff(&diff);
        assert!(formatted.contains("[Changed] shrank_big: alloc -30000 B"));
        assert!(formatted.contains("[Added] added_dir: alloc +12288 B"));
        assert!(formatted.contains("[Removed] removed_dir: alloc -2048 B"));
    }

    #[test]
    fn m10_3_folder_diff_v1_combinations_return_none() {
        let mut v1 = sample_saved();
        v1.schema_version = REPORT_SCHEMA_VERSION_V1;
        v1.file_sizes = None;
        v1.folders = None;
        let v2 = sample_saved();

        for (base, cur) in [(&v1, &v1), (&v1, &v2), (&v2, &v1)] {
            let diff = compare_reports(base, cur).expect("compare with v1");
            assert!(diff.folder_diffs.is_none());
            let formatted = format_report_diff(&diff);
            assert!(formatted.contains("Folder comparison: unavailable"));
        }
    }

    #[test]
    fn m10_3_folder_diff_incomplete_labels_and_flag_flip() {
        let base_inc = v2_with_folders(
            "/tmp/inc",
            1,
            10,
            4096,
            true,
            vec![SavedFolderSummary {
                path: "flip".to_string(),
                file_count: 1,
                logical_bytes: 10,
                allocated_bytes: 4096,
                incomplete: true,
            }],
        );
        let cur_ok = v2_with_folders(
            "/tmp/inc",
            2,
            20,
            8192,
            false,
            vec![
                SavedFolderSummary {
                    path: "flip".to_string(),
                    file_count: 1,
                    logical_bytes: 10,
                    allocated_bytes: 4096,
                    incomplete: false,
                },
                SavedFolderSummary {
                    path: "only_cur".to_string(),
                    file_count: 1,
                    logical_bytes: 10,
                    allocated_bytes: 4096,
                    incomplete: false,
                },
            ],
        );

        let diff_a = compare_reports(&base_inc, &cur_ok).expect("base incomplete");
        let folders_a = diff_a.folder_diffs.as_ref().unwrap();
        let only_cur_a = folders_a.iter().find(|f| f.path == "only_cur").unwrap();
        assert_eq!(only_cur_a.kind, FolderChangeKind::NotObservedInBaseline);
        assert_eq!(only_cur_a.allocated_bytes_delta, None);
        assert_eq!(only_cur_a.logical_bytes_delta, None);
        assert_eq!(only_cur_a.file_count_delta, None);
        assert!(!only_cur_a.is_growing());
        assert!(!only_cur_a.is_shrinking());
        let text_a = format_report_diff(&diff_a);
        assert!(text_a.contains("[NOT OBSERVED IN BASELINE] only_cur: delta unknown"));
        assert!(!text_a.contains("[Added] only_cur"));
        assert!(text_a.contains("[Changed] flip"));
        assert!(text_a.contains("[INCOMPLETE]"));
        assert!(text_a.contains("observed differences, not confirmed growth or shrinkage"));

        let diff_b = compare_reports(&cur_ok, &base_inc).expect("current incomplete");
        let folders_b = diff_b.folder_diffs.as_ref().unwrap();
        let only_cur_b = folders_b.iter().find(|f| f.path == "only_cur").unwrap();
        assert_eq!(only_cur_b.kind, FolderChangeKind::NotObservedInCurrent);
        assert_eq!(only_cur_b.allocated_bytes_delta, None);
        assert_eq!(only_cur_b.logical_bytes_delta, None);
        assert_eq!(only_cur_b.file_count_delta, None);
        let text_b = format_report_diff(&diff_b);
        assert!(text_b.contains("[NOT OBSERVED] only_cur: delta unknown"));
        assert!(!text_b.contains("[Removed] only_cur"));
        assert!(text_b.contains("WARNING: COMPARISON INVOLVES INCOMPLETE SCAN(S)"));
    }

    #[test]
    fn m10_3_folder_diff_u64_max_case_distinct_and_escaped() {
        let base_folders = vec![SavedFolderSummary {
            path: "Cache".to_string(),
            file_count: 0,
            logical_bytes: 0,
            allocated_bytes: 0,
            incomplete: false,
        }];
        let cur_folders = vec![
            SavedFolderSummary {
                path: "Cache".to_string(),
                file_count: 0,
                logical_bytes: 0,
                allocated_bytes: u64::MAX,
                incomplete: false,
            },
            SavedFolderSummary {
                path: "cache\x1b[31m".to_string(),
                file_count: 0,
                logical_bytes: 0,
                allocated_bytes: 0,
                incomplete: false,
            },
        ];

        let folders =
            compute_folder_diffs(&base_folders, &cur_folders, false, false).expect("edge diff");
        assert_eq!(folders.len(), 2, "case-distinct paths must not merge");
        assert_eq!(folders[0].allocated_bytes_delta, Some(i128::from(u64::MAX)));

        let base = v2_with_folders("/tmp/edge", 0, 0, 0, false, base_folders);
        let cur = v2_with_folders("/tmp/edge", 1, 0, u64::MAX, false, cur_folders);
        let diff = compare_reports(&base, &cur).expect("edge compare");
        let formatted = format_report_diff(&diff);
        assert!(!formatted.contains('\x1b'));
    }

    #[test]
    fn m10_3_folder_diff_empty_v2_reports() {
        let empty = v2_with_folders(
            "/tmp/empty",
            0,
            0,
            0,
            false,
            vec![SavedFolderSummary {
                path: String::new(),
                file_count: 0,
                logical_bytes: 0,
                allocated_bytes: 0,
                incomplete: false,
            }],
        );
        let diff = compare_reports(&empty, &empty).expect("empty compare");
        let folders = diff.folder_diffs.as_ref().unwrap();
        assert_eq!(folders.len(), 1);
        assert_eq!(folders[0].kind, FolderChangeKind::Unchanged);
        assert_eq!(folders[0].allocated_bytes_delta, Some(0));
    }
}
