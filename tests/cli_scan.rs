use std::fs::{self, File};
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use cleanlens::scanner::{ScanEntryError, ScanReport, format_scan_report, scan_dir};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

/// Owns a unique temporary root directory and removes only that directory on drop.
struct TempRootGuard {
    root: PathBuf,
}

impl TempRootGuard {
    fn new() -> Self {
        let pid = std::process::id();
        let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("cl_m4_{pid}_{seq}"));
        fs::create_dir(&root).expect("failed to create unique temp root");
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TempRootGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn scan_sparse_file_reports_logical_and_smaller_allocated_size() {
    let temp = TempRootGuard::new();
    let sparse_path = temp.path().join("sparse.bin");
    let file = File::create(&sparse_path).expect("create sparse file");
    file.set_len(1024 * 1024).expect("set sparse length");
    drop(file);

    let report = scan_dir(temp.path()).expect("scan sparse file");

    assert_eq!(report.file_count, 1);
    assert_eq!(report.total_bytes, 1_048_576);
    assert!(report.allocated_bytes < report.total_bytes);
}

#[test]
fn scan_deduplicates_hard_links_deterministically() {
    let temp = TempRootGuard::new();
    let a = temp.path().join("a.bin");
    let b = temp.path().join("b.bin");

    fs::write(&a, [b'x'; 128]).expect("write a.bin");
    fs::hard_link(&a, &b).expect("create hard link b.bin");

    let report = scan_dir(temp.path()).expect("scan hard links");

    assert_eq!(report.file_count, 1);
    assert_eq!(report.total_bytes, 128);
    assert_eq!(report.deduplicated_hard_links, 1);
    assert_eq!(report.files, vec![PathBuf::from("a.bin")]);
    assert_eq!(report.largest_files.len(), 1);
    assert_eq!(report.largest_files[0].path, PathBuf::from("a.bin"));
}

#[test]
fn scan_largest_files_caps_at_ten_in_descending_order() {
    let temp = TempRootGuard::new();
    for size in 1u64..=12 {
        let name = format!("file_{size:02}.bin");
        fs::write(temp.path().join(name), vec![b'z'; size as usize]).expect("write file");
    }

    let report = scan_dir(temp.path()).expect("scan 12 files");

    assert_eq!(report.file_count, 12);
    assert_eq!(report.largest_files.len(), 10);
    let logical_sizes: Vec<u64> = report
        .largest_files
        .iter()
        .map(|entry| entry.logical_bytes)
        .collect();
    assert_eq!(logical_sizes, vec![12, 11, 10, 9, 8, 7, 6, 5, 4, 3]);
}

#[test]
fn format_report_incomplete_scan_and_estimate_labels() {
    let temp = TempRootGuard::new();
    fs::write(temp.path().join("ok.txt"), b"hello").expect("write ok.txt");
    symlink(Path::new("missing"), temp.path().join("bad_link")).expect("create symlink");

    let symlink_only = scan_dir(temp.path()).expect("scan with symlink only");
    assert!(!symlink_only.is_incomplete());

    let symlink_output = format_scan_report(temp.path(), &symlink_only);
    assert!(symlink_output.contains("Skipped symlinks: 1"));
    assert!(symlink_output.contains("bad_link"));
    assert!(!symlink_output.contains("INCOMPLETE SCAN"));
    assert!(symlink_output.contains("Estimated logical size:"));
    assert!(symlink_output.contains("Estimated allocated size:"));
    let lower = symlink_output.to_lowercase();
    assert!(!lower.contains("physical usage"));
    assert!(!lower.contains("reclaimable"));

    let partial = ScanReport {
        file_count: 1,
        total_bytes: 5,
        allocated_bytes: 4096,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files: vec![PathBuf::from("ok.txt")],
        file_sizes: vec![],
        folders: vec![],
        skipped_symlinks: vec![PathBuf::from("bad_link")],
        skipped_mount_points: vec![PathBuf::from("mnt_sub")],
        errors: vec![ScanEntryError {
            path: PathBuf::from("locked"),
            message: "Permission denied".to_string(),
        }],
    };
    assert!(partial.is_incomplete());
    let partial_output = format_scan_report(temp.path(), &partial);
    assert!(partial_output.contains("INCOMPLETE SCAN"));
    assert!(partial_output.contains("Skipped mount points: 1"));
    assert!(partial_output.contains("mnt_sub"));
    assert!(partial_output.contains("Errors: 1"));
    assert!(partial_output.contains("locked: Permission denied"));
}

#[test]
fn cli_scan_subcommand_prints_report_and_rejects_bad_args() {
    let temp = TempRootGuard::new();
    fs::write(temp.path().join("sample.txt"), b"cleanlens").expect("write sample.txt");

    let bin = env!("CARGO_BIN_EXE_cleanlens");

    let ok = Command::new(bin)
        .arg("scan")
        .arg(temp.path())
        .output()
        .expect("run cleanlens scan");
    assert_eq!(
        ok.status.code(),
        Some(0),
        "expected exit 0, stderr: {:?}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(
        ok.stderr.is_empty(),
        "complete scan should not write stderr"
    );
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(stdout.contains("Files (unique inodes): 1"));
    assert!(stdout.contains("Estimated logical size: 9 bytes"));
    assert!(stdout.contains("Estimated allocated size:"));
    assert!(stdout.contains("sample.txt"));
    assert!(!stdout.contains("WARNING: INCOMPLETE SCAN"));

    let bad = Command::new(bin)
        .output()
        .expect("run cleanlens with no args");
    assert_eq!(bad.status.code(), Some(1));
    assert!(bad.stdout.is_empty());
    let bad_stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(bad_stderr.contains("Usage:") && bad_stderr.contains("cleanlens scan <path>"));
}

#[test]
fn cli_scan_exits_one_on_fatal_error_and_two_on_incomplete_scan() {
    use cleanlens::scanner::MAX_OPEN_DIR_FDS;

    let bin = env!("CARGO_BIN_EXE_cleanlens");

    // Fatal error: missing root -> exit code 1.
    let missing_temp = TempRootGuard::new();
    let missing_root = missing_temp.path().join("does_not_exist");
    let fatal = Command::new(bin)
        .arg("scan")
        .arg(&missing_root)
        .output()
        .expect("run cleanlens scan on missing root");
    assert_eq!(fatal.status.code(), Some(1));
    assert!(fatal.stdout.is_empty());
    assert!(String::from_utf8_lossy(&fatal.stderr).contains("Scan failed:"));

    // Incomplete scan: depth exceeding MAX_OPEN_DIR_FDS -> exit code 2.
    let deep_temp = TempRootGuard::new();
    let mut cur = deep_temp.path().to_path_buf();
    for i in 0..(MAX_OPEN_DIR_FDS - 1) {
        cur = cur.join(format!("d{i}"));
        fs::create_dir(&cur).expect("create nested dir");
    }
    fs::write(cur.join("too_deep.txt"), b"deep").expect("write deep file");

    let incomplete = Command::new(bin)
        .arg("scan")
        .arg(deep_temp.path())
        .output()
        .expect("run cleanlens scan on over-deep tree");
    assert_eq!(
        incomplete.status.code(),
        Some(2),
        "expected exit 2 for incomplete scan, stderr: {:?}",
        String::from_utf8_lossy(&incomplete.stderr)
    );
    assert!(
        incomplete.stderr.is_empty(),
        "incomplete scan report should go to stdout, not stderr"
    );
    let stdout = String::from_utf8_lossy(&incomplete.stdout);
    assert!(stdout.contains("WARNING: INCOMPLETE SCAN"));
    assert!(stdout.contains("retained FD limit"));
}

#[test]
fn scan_hand_calculated_accuracy_with_sparse_and_nested_hard_links() {
    let temp = TempRootGuard::new();
    let sub = temp.path().join("sub");
    fs::create_dir(&sub).expect("create sub");

    let a = temp.path().join("a.txt");
    fs::write(&a, b"hello").expect("write a.txt");
    fs::hard_link(&a, sub.join("a_link1.txt")).expect("create hard link 1");
    fs::hard_link(&a, sub.join("a_link2.txt")).expect("create hard link 2");

    let b_path = sub.join("b.bin");
    fs::write(&b_path, b"nested_data").expect("write b.bin");

    let sparse_path = temp.path().join("sparse.bin");
    let sparse = File::create(&sparse_path).expect("create sparse.bin");
    sparse.set_len(1_048_576).expect("set sparse length");
    drop(sparse);

    // Sum st_blocks * 512 from actual fixture metadata, counting unique inodes once.
    let expected_allocated = [a, b_path, sparse_path]
        .iter()
        .map(|p| fs::symlink_metadata(p).expect("stat fixture file").blocks() * 512)
        .sum::<u64>();

    let report = scan_dir(temp.path()).expect("scan accuracy fixture");

    assert_eq!(report.file_count, 3);
    assert_eq!(report.deduplicated_hard_links, 2);
    assert_eq!(report.total_bytes, 5 + 11 + 1_048_576);
    assert_eq!(report.allocated_bytes, expected_allocated);
    assert_eq!(
        report.files,
        vec![
            PathBuf::from("a.txt"),
            PathBuf::from("sparse.bin"),
            PathBuf::from("sub/b.bin"),
        ]
    );
}
