use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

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
    /// Number of regular files counted under the scan root.
    pub file_count: u64,
    /// Total byte size of all counted regular files.
    pub total_bytes: u64,
    /// Paths of counted regular files, relative to the scan root, sorted deterministically.
    pub files: Vec<PathBuf>,
    /// Paths of skipped symlinks, relative to the scan root, sorted deterministically.
    pub skipped_symlinks: Vec<PathBuf>,
    /// Paths of skipped mount points (entries whose device ID differs from the scan root),
    /// relative to the scan root, sorted deterministically.
    pub skipped_mount_points: Vec<PathBuf>,
    /// Non-fatal errors encountered while scanning child entries or subdirectories,
    /// sorted deterministically by relative path and message.
    pub errors: Vec<ScanEntryError>,
}

/// Errors that can prevent or abort a directory scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanError {
    /// The provided scan root itself is a symbolic link.
    RootIsSymlink(PathBuf),
    /// An I/O error occurred while accessing the scan root or an entry.
    Io { path: PathBuf, message: String },
    /// A counter overflowed `u64::MAX` while accumulating scan totals.
    Overflow(&'static str),
}

fn is_same_device(root_dev: u64, entry_dev: u64) -> bool {
    root_dev == entry_dev
}

fn checked_add_u64(current: u64, delta: u64, counter: &'static str) -> Result<u64, ScanError> {
    current
        .checked_add(delta)
        .ok_or(ScanError::Overflow(counter))
}

/// Scan `root` without following symbolic links.
pub fn scan_dir(root: &Path) -> Result<ScanReport, ScanError> {
    let root_meta = fs::symlink_metadata(root).map_err(|err| ScanError::Io {
        path: root.to_path_buf(),
        message: err.to_string(),
    })?;

    if root_meta.file_type().is_symlink() {
        return Err(ScanError::RootIsSymlink(root.to_path_buf()));
    }

    let root_dev = root_meta.dev();
    let mut file_count: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut files: Vec<PathBuf> = Vec::new();
    let mut skipped_symlinks: Vec<PathBuf> = Vec::new();
    let mut skipped_mount_points: Vec<PathBuf> = Vec::new();
    let mut errors: Vec<ScanEntryError> = Vec::new();

    let mut stack: Vec<(PathBuf, PathBuf)> = vec![(root.to_path_buf(), PathBuf::new())];

    while let Some((abs_dir, rel_dir)) = stack.pop() {
        let entries = match fs::read_dir(&abs_dir) {
            Ok(entries) => entries,
            Err(err) => {
                if rel_dir.as_os_str().is_empty() {
                    return Err(ScanError::Io {
                        path: abs_dir,
                        message: err.to_string(),
                    });
                }
                errors.push(ScanEntryError {
                    path: rel_dir,
                    message: err.to_string(),
                });
                continue;
            }
        };

        for entry_res in entries {
            let entry = match entry_res {
                Ok(entry) => entry,
                Err(err) => {
                    errors.push(ScanEntryError {
                        path: rel_dir.clone(),
                        message: err.to_string(),
                    });
                    continue;
                }
            };

            let entry_path = entry.path();
            let rel_path = rel_dir.join(entry.file_name());

            let meta = match fs::symlink_metadata(&entry_path) {
                Ok(meta) => meta,
                Err(err) => {
                    errors.push(ScanEntryError {
                        path: rel_path,
                        message: err.to_string(),
                    });
                    continue;
                }
            };

            if !is_same_device(root_dev, meta.dev()) {
                skipped_mount_points.push(rel_path);
                continue;
            }

            let file_type = meta.file_type();
            if file_type.is_symlink() {
                skipped_symlinks.push(rel_path);
            } else if file_type.is_file() {
                file_count = checked_add_u64(file_count, 1, "file_count")?;
                total_bytes = checked_add_u64(total_bytes, meta.size(), "total_bytes")?;
                files.push(rel_path);
            } else if file_type.is_dir() {
                stack.push((entry_path, rel_path));
            }
        }
    }

    files.sort();
    skipped_symlinks.sort();
    skipped_mount_points.sort();
    errors.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.message.cmp(&b.message)));

    Ok(ScanReport {
        file_count,
        total_bytes,
        files,
        skipped_symlinks,
        skipped_mount_points,
        errors,
    })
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
}
