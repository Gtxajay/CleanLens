use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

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

struct RegularFileCandidate {
    rel_path: PathBuf,
    dev: u64,
    ino: u64,
    logical_bytes: u64,
    allocated_bytes: u64,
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
    let mut candidates: Vec<RegularFileCandidate> = Vec::new();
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
                let allocated_bytes = meta
                    .blocks()
                    .checked_mul(512)
                    .ok_or(ScanError::Overflow("allocated_bytes"))?;
                candidates.push(RegularFileCandidate {
                    rel_path,
                    dev: meta.dev(),
                    ino: meta.ino(),
                    logical_bytes: meta.size(),
                    allocated_bytes,
                });
            } else if file_type.is_dir() {
                stack.push((entry_path, rel_path));
            }
        }
    }

    candidates.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let mut file_count: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut allocated_bytes: u64 = 0;
    let mut deduplicated_hard_links: u64 = 0;
    let mut files: Vec<PathBuf> = Vec::with_capacity(candidates.len());
    let mut largest_files: Vec<FileSizeEntry> = Vec::with_capacity(candidates.len());
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();

    for candidate in candidates {
        if seen_inodes.insert((candidate.dev, candidate.ino)) {
            file_count = checked_add_u64(file_count, 1, "file_count")?;
            total_bytes = checked_add_u64(total_bytes, candidate.logical_bytes, "total_bytes")?;
            allocated_bytes =
                checked_add_u64(allocated_bytes, candidate.allocated_bytes, "allocated_bytes")?;
            files.push(candidate.rel_path.clone());
            largest_files.push(FileSizeEntry {
                path: candidate.rel_path,
                logical_bytes: candidate.logical_bytes,
                allocated_bytes: candidate.allocated_bytes,
            });
        } else {
            deduplicated_hard_links =
                checked_add_u64(deduplicated_hard_links, 1, "deduplicated_hard_links")?;
        }
    }

    largest_files.sort_by(|a, b| {
        b.allocated_bytes
            .cmp(&a.allocated_bytes)
            .then_with(|| b.logical_bytes.cmp(&a.logical_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });
    largest_files.truncate(10);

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
    let _ = writeln!(
        out,
        "Estimated logical size: {} bytes",
        report.total_bytes
    );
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
}
