use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use cleanlens::scanner::{ScanError, scan_dir};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

/// Owns a unique temporary root directory and removes only that directory on drop.
struct TempRootGuard {
    root: PathBuf,
}

impl TempRootGuard {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time before UNIX_EPOCH")
            .as_nanos();
        let pid = std::process::id();
        let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("cleanlens_symlink_test_{pid}_{nanos}_{seq}"));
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
fn scan_skips_symlinks_without_following_or_escaping() {
    let temp = TempRootGuard::new();
    let inside = temp.path().join("inside");
    let outside = temp.path().join("outside");

    fs::create_dir(&inside).expect("create inside dir");
    fs::create_dir(&outside).expect("create outside dir");

    let inside_data = b"hello";
    fs::write(inside.join("normal.txt"), inside_data).expect("write inside file");

    let outside_data = vec![b'X'; 64];
    fs::write(outside.join("secret.bin"), &outside_data).expect("write outside file");

    symlink(Path::new("../outside"), inside.join("link_to_outside_dir"))
        .expect("create symlink to outside dir");
    symlink(
        Path::new("../outside/secret.bin"),
        inside.join("link_to_outside_file"),
    )
    .expect("create symlink to outside file");
    symlink(Path::new("does_not_exist"), inside.join("broken_link"))
        .expect("create broken symlink");
    symlink(Path::new("../inside"), inside.join("loop_link"))
        .expect("create looping symlink");

    let report = scan_dir(&inside).expect("scan should finish without error on broken/loop links");

    assert_eq!(report.file_count, 1);
    assert_eq!(report.total_bytes, inside_data.len() as u64);
    assert_eq!(report.files, vec![PathBuf::from("normal.txt")]);
    assert_eq!(
        report.skipped_symlinks,
        vec![
            PathBuf::from("broken_link"),
            PathBuf::from("link_to_outside_dir"),
            PathBuf::from("link_to_outside_file"),
            PathBuf::from("loop_link"),
        ]
    );
}

#[test]
fn scan_rejects_symlink_root() {
    let temp = TempRootGuard::new();
    let target = temp.path().join("inside");
    let root_symlink = temp.path().join("root_symlink");

    fs::create_dir(&target).expect("create target dir");
    symlink(&target, &root_symlink).expect("create root symlink");

    let err = scan_dir(&root_symlink).expect_err("symlinked scan root must be rejected");
    assert_eq!(err, ScanError::RootIsSymlink(root_symlink));
}
