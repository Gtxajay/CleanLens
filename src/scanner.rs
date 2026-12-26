use std::path::{Path, PathBuf};

/// Summary of a completed directory scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanReport {
    /// Number of regular files counted under the scan root.
    pub file_count: u64,
    /// Total byte size of all counted regular files.
    pub total_bytes: u64,
    /// Paths of counted regular files, relative to the scan root, sorted deterministically.
    pub files: Vec<PathBuf>,
    /// Paths of skipped symlinks, relative to the scan root, sorted deterministically.
    pub skipped_symlinks: Vec<PathBuf>,
}

/// Errors that can prevent a directory scan from starting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanError {
    /// The provided scan root itself is a symbolic link.
    RootIsSymlink(PathBuf),
    /// An I/O error occurred while accessing the scan root.
    Io { path: PathBuf, message: String },
}

/// Scan `root` without following symbolic links.
pub fn scan_dir(_root: &Path) -> Result<ScanReport, ScanError> {
    todo!("M2 scanner not implemented yet")
}
