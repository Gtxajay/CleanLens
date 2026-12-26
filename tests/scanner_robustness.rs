use std::ffi::OsString;
use std::fs::{self, Permissions};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use cleanlens::scanner::{ScanError, scan_dir};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

/// Owns a unique temporary root directory and removes only that directory on drop,
/// restoring permissions on any chmod-ed subdirectories first.
struct TempRootGuard {
    root: PathBuf,
    protected_dirs: Vec<PathBuf>,
}

impl TempRootGuard {
    fn new() -> Self {
        let pid = std::process::id();
        let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("cl_rob_{pid}_{seq}"));
        fs::create_dir(&root).expect("failed to create unique temp root");
        Self {
            root,
            protected_dirs: Vec::new(),
        }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn track_protected_dir(&mut self, dir: PathBuf) {
        self.protected_dirs.push(dir);
    }
}

impl Drop for TempRootGuard {
    fn drop(&mut self) {
        for dir in self.protected_dirs.iter().rev() {
            let _ = fs::set_permissions(dir, Permissions::from_mode(0o700));
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn scan_nested_folders_with_spaces_and_non_utf8_filename() {
    let temp = TempRootGuard::new();
    let root = temp.path();

    let sub_dir = root.join("sub dir");
    let deep_dir = sub_dir.join("deep folder");
    fs::create_dir_all(&deep_dir).expect("create nested dirs");

    let non_utf8_name = OsString::from_vec(b"bad_\xff_name.dat".to_vec());

    fs::write(root.join("a file.txt"), [b'a'; 3]).expect("write root file");
    fs::write(sub_dir.join("nested one.bin"), [b'b'; 11]).expect("write nested file");
    fs::write(deep_dir.join(&non_utf8_name), [b'c'; 17]).expect("write non-utf8 file");

    let report = scan_dir(root).expect("scan nested directories");

    assert_eq!(report.file_count, 3);
    assert_eq!(report.total_bytes, 31);
    assert_eq!(
        report.files,
        vec![
            PathBuf::from("a file.txt"),
            PathBuf::from("sub dir/deep folder").join(&non_utf8_name),
            PathBuf::from("sub dir/nested one.bin"),
        ]
    );
    assert!(report.skipped_symlinks.is_empty());
    assert!(report.skipped_mount_points.is_empty());
    assert!(report.errors.is_empty());
}

#[test]
fn scan_empty_root_and_nested_empty_folders() {
    let empty_temp = TempRootGuard::new();
    let empty_report = scan_dir(empty_temp.path()).expect("scan empty root");
    assert_eq!(empty_report.file_count, 0);
    assert_eq!(empty_report.total_bytes, 0);
    assert!(empty_report.files.is_empty());
    assert!(empty_report.skipped_symlinks.is_empty());
    assert!(empty_report.skipped_mount_points.is_empty());
    assert!(empty_report.errors.is_empty());

    let nested_temp = TempRootGuard::new();
    fs::create_dir(nested_temp.path().join("empty_a")).expect("create empty_a");
    fs::create_dir_all(nested_temp.path().join("empty_b/deep_empty"))
        .expect("create empty_b/deep_empty");

    let nested_report = scan_dir(nested_temp.path()).expect("scan nested empty dirs");
    assert_eq!(nested_report.file_count, 0);
    assert_eq!(nested_report.total_bytes, 0);
    assert!(nested_report.files.is_empty());
    assert!(nested_report.skipped_symlinks.is_empty());
    assert!(nested_report.skipped_mount_points.is_empty());
    assert!(nested_report.errors.is_empty());
}

#[test]
fn scan_ignores_unix_socket_special_file() {
    let temp = TempRootGuard::new();
    let root = temp.path();

    fs::write(root.join("regular.txt"), [b'r'; 7]).expect("write regular file");
    let sock_path = root.join("s.sock");
    let _listener = UnixListener::bind(&sock_path).expect("bind unix socket");

    let report = scan_dir(root).expect("scan with unix socket");

    assert_eq!(report.file_count, 1);
    assert_eq!(report.total_bytes, 7);
    assert_eq!(report.files, vec![PathBuf::from("regular.txt")]);
    assert!(report.skipped_symlinks.is_empty());
    assert!(report.skipped_mount_points.is_empty());
    assert!(report.errors.is_empty());
}

#[test]
fn scan_missing_root_returns_io_error() {
    let temp = TempRootGuard::new();
    let missing = temp.path().join("does_not_exist");

    match scan_dir(&missing) {
        Err(ScanError::Io { path, message }) => {
            assert_eq!(path, missing);
            assert!(!message.is_empty());
        }
        other => panic!("expected ScanError::Io, got {other:?}"),
    }
}

#[test]
fn scan_sorts_paths_deterministically_by_component_order() {
    let temp = TempRootGuard::new();
    let root = temp.path();

    fs::create_dir(root.join("a")).expect("create a dir");
    fs::create_dir(root.join("d")).expect("create d dir");

    fs::write(root.join("B"), [b'1'; 1]).expect("write B");
    fs::write(root.join("a/z"), [b'2'; 2]).expect("write a/z");
    fs::write(root.join("a.txt"), [b'3'; 3]).expect("write a.txt");
    fs::write(root.join("d/B"), [b'4'; 1]).expect("write d/B");
    fs::write(root.join("d/a"), [b'5'; 1]).expect("write d/a");
    fs::write(root.join("d/a.txt"), [b'6'; 1]).expect("write d/a.txt");

    let report = scan_dir(root).expect("scan sorting fixture");

    assert_eq!(report.file_count, 6);
    assert_eq!(report.total_bytes, 9);
    assert_eq!(
        report.files,
        vec![
            PathBuf::from("B"),
            PathBuf::from("a/z"),
            PathBuf::from("a.txt"),
            PathBuf::from("d/B"),
            PathBuf::from("d/a"),
            PathBuf::from("d/a.txt"),
        ]
    );
    assert!(report.errors.is_empty());
}

#[test]
#[ignore = "requires an unprivileged user so chmod 000 denies read_dir; run with: cargo test --test scanner_robustness -- --ignored"]
fn scan_continues_past_unreadable_subfolder_and_records_error() {
    let mut temp = TempRootGuard::new();
    let root = temp.path().to_path_buf();

    fs::write(root.join("readable_sibling.txt"), [b's'; 9]).expect("write sibling");

    let locked_dir = root.join("locked_dir");
    fs::create_dir(&locked_dir).expect("create locked_dir");
    fs::write(locked_dir.join("hidden.txt"), [b'h'; 13]).expect("write hidden file");

    temp.track_protected_dir(locked_dir.clone());
    fs::set_permissions(&locked_dir, Permissions::from_mode(0o000))
        .expect("chmod 000 locked_dir");

    let report = scan_dir(&root).expect("scan should continue past unreadable subfolder");

    assert_eq!(report.file_count, 1);
    assert_eq!(report.total_bytes, 9);
    assert_eq!(report.files, vec![PathBuf::from("readable_sibling.txt")]);
    assert_eq!(report.errors.len(), 1);
    assert_eq!(report.errors[0].path, PathBuf::from("locked_dir"));
    assert!(!report.errors[0].message.is_empty());
}
