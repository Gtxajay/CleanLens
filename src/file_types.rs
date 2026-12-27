//! Pure, bounded-memory file-type distribution aggregation from filename metadata only.
//!
//! This module never accesses the filesystem, reads file contents, or performs MIME
//! detection. It consumes already-deduplicated [`ScanReport::files`] and parallel
//! [`ScanReport::file_sizes`] entries.

use std::collections::BTreeMap;
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::scanner::{FileSizes, ScanReport};

/// Maximum number of distinct buckets returned by [`compute_file_type_distribution`],
/// including [`OTHER_BUCKET_LABEL`].
pub const MAX_FILE_TYPE_BUCKETS: usize = 256;

/// Bucket label for unclassified, invalid-UTF-8, overlong, or overflowed extensions.
pub const OTHER_BUCKET_LABEL: &str = "(other / unknown)";

/// Bucket label for dotfiles without an additional extension (e.g., `.gitignore`).
pub const HIDDEN_NO_EXT_LABEL: &str = "(hidden / no ext)";

/// Bucket label for extensionless regular filenames or trailing-dot names (e.g., `Makefile`, `a.`).
pub const NO_EXT_LABEL: &str = "(no extension)";

/// Maximum allowed length (in ASCII bytes) for a single-dot extension after the dot.
const MAX_EXT_LEN: usize = 16;

/// Fixed compound archive extensions matched before falling back to a single extension.
const COMPOUND_EXTENSIONS: [&str; 4] = [".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst"];

/// Aggregated file count and byte estimates for a single filename-derived type bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTypeSummary {
    /// Normalized bucket label (e.g., `.rs`, `.tar.gz`, `(no extension)`, `(other / unknown)`).
    pub label: String,
    /// Number of unique counted regular files attributed to this bucket.
    pub file_count: u64,
    /// Sum of estimated logical bytes (`st_size`) for files in this bucket.
    pub logical_bytes: u64,
    /// Sum of estimated allocated bytes (`st_blocks * 512`) for files in this bucket.
    pub allocated_bytes: u64,
}

/// Error returned when file-type aggregation encounters inconsistent input or integer overflow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileTypeError {
    /// `files.len()` and `file_sizes.len()` did not match.
    LengthMismatch { files: usize, file_sizes: usize },
    /// Checked `u64` addition overflowed while aggregating a bucket.
    Overflow { field: &'static str, label: String },
}

impl fmt::Display for FileTypeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LengthMismatch { files, file_sizes } => write!(
                f,
                "file_sizes length ({file_sizes}) does not match files length ({files})"
            ),
            Self::Overflow { field, label } => {
                write!(f, "overflow aggregating {field} for bucket {label}")
            }
        }
    }
}

impl std::error::Error for FileTypeError {}

#[derive(Default)]
struct BucketAcc {
    file_count: u64,
    logical_bytes: u64,
    allocated_bytes: u64,
}

fn checked_add(a: u64, b: u64, field: &'static str, label: &str) -> Result<u64, FileTypeError> {
    a.checked_add(b).ok_or_else(|| FileTypeError::Overflow {
        field,
        label: label.to_owned(),
    })
}

fn is_valid_ext_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'_')
}

/// Classify a file path using its basename only (no filesystem access or content reads).
pub fn classify_file_type(path: &Path) -> String {
    let Some(name_os) = path.file_name() else {
        return NO_EXT_LABEL.to_owned();
    };
    let name_bytes = name_os.as_bytes();
    if name_bytes.is_empty() {
        return NO_EXT_LABEL.to_owned();
    }
    let Ok(name) = std::str::from_utf8(name_bytes) else {
        return OTHER_BUCKET_LABEL.to_owned();
    };
    if name == "." || name == ".." {
        return NO_EXT_LABEL.to_owned();
    }

    // Check fixed compound extensions (ASCII case-insensitive). Require a non-empty
    // stem before the compound suffix so a bare dotfile like `.tar.gz` stays hidden/no-ext.
    for suffix in COMPOUND_EXTENSIONS {
        if name.eq_ignore_ascii_case(suffix) {
            return HIDDEN_NO_EXT_LABEL.to_owned();
        }
        if name.len() > suffix.len() {
            let split = name.len() - suffix.len();
            if name.is_char_boundary(split) && name[split..].eq_ignore_ascii_case(suffix) {
                return suffix.to_owned();
            }
        }
    }

    let Some(dot_idx) = name.rfind('.') else {
        return NO_EXT_LABEL.to_owned();
    };
    if dot_idx == 0 {
        return HIDDEN_NO_EXT_LABEL.to_owned();
    }
    let ext = &name[dot_idx + 1..];
    if ext.is_empty() {
        return NO_EXT_LABEL.to_owned();
    }
    if ext.len() > MAX_EXT_LEN || !ext.bytes().all(is_valid_ext_byte) {
        return OTHER_BUCKET_LABEL.to_owned();
    }

    let mut label = String::with_capacity(ext.len() + 1);
    label.push('.');
    label.push_str(&ext.to_ascii_lowercase());
    label
}

/// Compute bounded, deterministically sorted file-type summaries from deduplicated report arrays.
///
/// Overflow policy: at most [`MAX_FILE_TYPE_BUCKETS`] (256) buckets are retained at all times,
/// reserving one slot for [`OTHER_BUCKET_LABEL`]. Once 255 distinct non-overflow buckets exist,
/// any newly encountered label is deterministically folded into [`OTHER_BUCKET_LABEL`] without
/// growing the map further. Because iteration follows the input slice order and uses a
/// `BTreeMap`, output is deterministic across runs.
///
/// Output ordering: `allocated_bytes` descending, `logical_bytes` descending, `file_count`
/// descending, then `label` ascending.
pub fn compute_file_type_distribution(
    report: &ScanReport,
) -> Result<Vec<FileTypeSummary>, FileTypeError> {
    aggregate_file_types(&report.files, &report.file_sizes)
}

/// Aggregate file-type summaries directly from parallel `files` and `file_sizes` slices.
pub fn aggregate_file_types<P: AsRef<Path>>(
    files: &[P],
    file_sizes: &[FileSizes],
) -> Result<Vec<FileTypeSummary>, FileTypeError> {
    if files.len() != file_sizes.len() {
        return Err(FileTypeError::LengthMismatch {
            files: files.len(),
            file_sizes: file_sizes.len(),
        });
    }

    let mut buckets: BTreeMap<String, BucketAcc> = BTreeMap::new();
    for (path, sizes) in files.iter().zip(file_sizes.iter()) {
        let candidate = classify_file_type(path.as_ref());
        let can_keep = candidate == OTHER_BUCKET_LABEL
            || buckets.contains_key(&candidate)
            || buckets.len() < MAX_FILE_TYPE_BUCKETS - 1
            || (buckets.len() == MAX_FILE_TYPE_BUCKETS - 1
                && buckets.contains_key(OTHER_BUCKET_LABEL));
        let label = if can_keep {
            candidate
        } else {
            OTHER_BUCKET_LABEL.to_owned()
        };

        let acc = buckets.entry(label.clone()).or_default();
        acc.file_count = checked_add(acc.file_count, 1, "file_count", &label)?;
        acc.logical_bytes = checked_add(
            acc.logical_bytes,
            sizes.logical_bytes,
            "logical_bytes",
            &label,
        )?;
        acc.allocated_bytes = checked_add(
            acc.allocated_bytes,
            sizes.allocated_bytes,
            "allocated_bytes",
            &label,
        )?;
    }

    let mut summaries: Vec<FileTypeSummary> = buckets
        .into_iter()
        .map(|(label, acc)| FileTypeSummary {
            label,
            file_count: acc.file_count,
            logical_bytes: acc.logical_bytes,
            allocated_bytes: acc.allocated_bytes,
        })
        .collect();

    summaries.sort_by(|a, b| {
        b.allocated_bytes
            .cmp(&a.allocated_bytes)
            .then_with(|| b.logical_bytes.cmp(&a.logical_bytes))
            .then_with(|| b.file_count.cmp(&a.file_count))
            .then_with(|| a.label.cmp(&b.label))
    });

    Ok(summaries)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;

    use super::*;

    fn empty_report(files: Vec<PathBuf>, file_sizes: Vec<FileSizes>) -> ScanReport {
        ScanReport {
            file_count: files.len() as u64,
            total_bytes: file_sizes.iter().map(|s| s.logical_bytes).sum(),
            allocated_bytes: file_sizes.iter().map(|s| s.allocated_bytes).sum(),
            deduplicated_hard_links: 0,
            largest_files: Vec::new(),
            files,
            file_sizes,
            folders: Vec::new(),
            skipped_symlinks: Vec::new(),
            skipped_mount_points: Vec::new(),
            errors: Vec::new(),
        }
    }

    #[test]
    fn classifies_all_filename_cases() {
        assert_eq!(classify_file_type(Path::new("src/main.rs")), ".rs");
        assert_eq!(classify_file_type(Path::new("DOC.PDF")), ".pdf");
        assert_eq!(classify_file_type(Path::new("a.tar.gz")), ".tar.gz");
        assert_eq!(classify_file_type(Path::new("A.TAR.XZ")), ".tar.xz");
        assert_eq!(classify_file_type(Path::new("b.tar.bz2")), ".tar.bz2");
        assert_eq!(classify_file_type(Path::new("c.Tar.Zst")), ".tar.zst");
        assert_eq!(classify_file_type(Path::new(".a.tar.gz")), ".tar.gz");
        assert_eq!(
            classify_file_type(Path::new(".tar.gz")),
            HIDDEN_NO_EXT_LABEL
        );
        assert_eq!(
            classify_file_type(Path::new(".gitignore")),
            HIDDEN_NO_EXT_LABEL
        );
        assert_eq!(classify_file_type(Path::new(".config.json")), ".json");
        assert_eq!(classify_file_type(Path::new("Makefile")), NO_EXT_LABEL);
        assert_eq!(classify_file_type(Path::new("trailing.")), NO_EXT_LABEL);
        assert_eq!(classify_file_type(Path::new(".")), NO_EXT_LABEL);
        assert_eq!(classify_file_type(Path::new("..")), NO_EXT_LABEL);
        assert_eq!(classify_file_type(Path::new("")), NO_EXT_LABEL);
        assert_eq!(
            classify_file_type(Path::new("file.thisextensioniswaytoolong")),
            OTHER_BUCKET_LABEL
        );
        assert_eq!(
            classify_file_type(Path::new("file.bad!ext")),
            OTHER_BUCKET_LABEL
        );
        let non_utf8 = Path::new(OsStr::from_bytes(b"dir/bad.\xff"));
        assert_eq!(classify_file_type(non_utf8), OTHER_BUCKET_LABEL);
    }

    #[test]
    fn empty_report_and_length_mismatch() {
        let report = empty_report(Vec::new(), Vec::new());
        assert_eq!(compute_file_type_distribution(&report).unwrap(), Vec::new());

        let bad = empty_report(vec![PathBuf::from("a.rs")], Vec::new());
        assert_eq!(
            compute_file_type_distribution(&bad),
            Err(FileTypeError::LengthMismatch {
                files: 1,
                file_sizes: 0
            })
        );
    }

    #[test]
    fn preserves_deduplicated_hard_link_input_and_sparse_files() {
        // Hard link to same inode already deduplicated to lexicographically first path `a.bin`.
        let mut report = empty_report(
            vec![PathBuf::from("a.bin"), PathBuf::from("sparse.dat")],
            vec![
                FileSizes {
                    logical_bytes: 100,
                    allocated_bytes: 4096,
                },
                FileSizes {
                    logical_bytes: 1_048_576,
                    allocated_bytes: 0,
                },
            ],
        );
        report.deduplicated_hard_links = 1;

        let dist = compute_file_type_distribution(&report).unwrap();
        assert_eq!(
            dist,
            vec![
                FileTypeSummary {
                    label: ".bin".to_owned(),
                    file_count: 1,
                    logical_bytes: 100,
                    allocated_bytes: 4096,
                },
                FileTypeSummary {
                    label: ".dat".to_owned(),
                    file_count: 1,
                    logical_bytes: 1_048_576,
                    allocated_bytes: 0,
                },
            ]
        );
    }

    #[test]
    fn enforces_max_bucket_cap_and_folds_overflow_deterministically() {
        let total_files = MAX_FILE_TYPE_BUCKETS + 40;
        let files: Vec<PathBuf> = (0..total_files)
            .map(|i| PathBuf::from(format!("f.e{i:04}")))
            .collect();
        let file_sizes: Vec<FileSizes> = (0..total_files)
            .map(|_| FileSizes {
                logical_bytes: 10,
                allocated_bytes: 4096,
            })
            .collect();
        let report = empty_report(files, file_sizes);

        let dist1 = compute_file_type_distribution(&report).unwrap();
        let dist2 = compute_file_type_distribution(&report).unwrap();
        assert_eq!(dist1, dist2);
        assert_eq!(dist1.len(), MAX_FILE_TYPE_BUCKETS);

        let sum_files: u64 = dist1.iter().map(|s| s.file_count).sum();
        let sum_log: u64 = dist1.iter().map(|s| s.logical_bytes).sum();
        let sum_alloc: u64 = dist1.iter().map(|s| s.allocated_bytes).sum();
        assert_eq!(sum_files, total_files as u64);
        assert_eq!(sum_log, total_files as u64 * 10);
        assert_eq!(sum_alloc, total_files as u64 * 4096);

        let other = dist1
            .iter()
            .find(|s| s.label == OTHER_BUCKET_LABEL)
            .expect("overflow bucket present");
        // 255 distinct buckets kept; remaining 41 files folded into OTHER_BUCKET_LABEL.
        assert_eq!(other.file_count, 41);
        assert_eq!(dist1[0].label, OTHER_BUCKET_LABEL);
    }

    #[test]
    fn returns_error_on_checked_arithmetic_overflow() {
        let files = vec![PathBuf::from("a.rs"), PathBuf::from("b.rs")];
        let sizes = vec![
            FileSizes {
                logical_bytes: u64::MAX,
                allocated_bytes: 4096,
            },
            FileSizes {
                logical_bytes: 1,
                allocated_bytes: 4096,
            },
        ];
        assert_eq!(
            aggregate_file_types(&files, &sizes),
            Err(FileTypeError::Overflow {
                field: "logical_bytes",
                label: ".rs".to_owned(),
            })
        );

        let alloc_sizes = vec![
            FileSizes {
                logical_bytes: 1,
                allocated_bytes: u64::MAX,
            },
            FileSizes {
                logical_bytes: 1,
                allocated_bytes: 1,
            },
        ];
        assert_eq!(
            aggregate_file_types(&files, &alloc_sizes),
            Err(FileTypeError::Overflow {
                field: "allocated_bytes",
                label: ".rs".to_owned(),
            })
        );
    }

    #[test]
    fn sorts_by_allocated_logical_count_then_label() {
        let files = vec![
            PathBuf::from("a.z"),
            PathBuf::from("a.a"),
            PathBuf::from("a.c"),
            PathBuf::from("b.c"),
            PathBuf::from("a.biglog"),
            PathBuf::from("a.bigalloc"),
        ];
        let sizes = vec![
            FileSizes {
                logical_bytes: 100,
                allocated_bytes: 4096,
            },
            FileSizes {
                logical_bytes: 100,
                allocated_bytes: 4096,
            },
            FileSizes {
                logical_bytes: 50,
                allocated_bytes: 2048,
            },
            FileSizes {
                logical_bytes: 50,
                allocated_bytes: 2048,
            },
            FileSizes {
                logical_bytes: 500,
                allocated_bytes: 4096,
            },
            FileSizes {
                logical_bytes: 10,
                allocated_bytes: 8192,
            },
        ];
        let dist = aggregate_file_types(&files, &sizes).unwrap();
        let labels: Vec<&str> = dist.iter().map(|s| s.label.as_str()).collect();
        // .bigalloc (8192) -> .biglog (4096, 500) -> .c (4096, 100, count 2) -> .a/.z (4096, 100, count 1)
        assert_eq!(labels, vec![".bigalloc", ".biglog", ".c", ".a", ".z"]);
    }
}
