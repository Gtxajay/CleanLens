use std::ffi::OsString;
use std::fs::{self, File};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use cleanlens::report::{
    MAX_REPORT_INPUT_BYTES, REPORT_SCHEMA_VERSION, ReportError, SavedReport, compare_reports,
    read_report_file, write_report_exclusive,
};
use cleanlens::scanner::{FileSizes, MAX_OPEN_DIR_FDS, ScanEntryError, ScanReport};
use rustix::fs::{CWD, FileType, Mode, mknodat};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

/// Owns a unique temporary root directory and removes only that directory on drop.
struct TempRootGuard {
    root: PathBuf,
}

impl TempRootGuard {
    fn new() -> Self {
        let pid = std::process::id();
        let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("cl_m7_{pid}_{seq}"));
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
fn serialization_handles_empty_and_incomplete_reports_and_rejects_invalid_inputs() {
    let empty_scan = ScanReport {
        file_count: 0,
        total_bytes: 0,
        allocated_bytes: 0,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files: vec![],
        file_sizes: vec![],
        folders: vec![],
        skipped_symlinks: vec![],
        skipped_mount_points: vec![],
        errors: vec![],
    };
    let saved_empty =
        SavedReport::from_scan_report(Path::new("/tmp/empty"), &empty_scan).expect("empty convert");
    let json = saved_empty.to_json_pretty().expect("serialize empty");
    let round_trip =
        SavedReport::from_json_slice(json.as_bytes(), Path::new("empty.json")).expect("round trip");
    assert_eq!(round_trip, saved_empty);
    assert!(!round_trip.incomplete);

    // Mismatched incomplete flag rejected by validation.
    let mut bad_incomplete = saved_empty.clone();
    bad_incomplete.incomplete = true;
    let bad_json = bad_incomplete.to_json_pretty().unwrap();
    assert!(matches!(
        SavedReport::from_json_slice(bad_json.as_bytes(), Path::new("bad_inc.json")),
        Err(ReportError::InvalidReport { .. })
    ));

    // Non-UTF-8 path rejected.
    let mut non_utf8 = empty_scan;
    non_utf8.file_count = 1;
    non_utf8
        .files
        .push(PathBuf::from(OsString::from_vec(b"bad_\xff.txt".to_vec())));
    assert!(matches!(
        SavedReport::from_scan_report(Path::new("/tmp/nonutf8"), &non_utf8),
        Err(ReportError::NonUtf8Path { .. })
    ));
}

#[test]
fn cli_json_stdout_emits_pure_json_and_preserves_exit_codes() {
    let temp = TempRootGuard::new();
    let scan_dir_path = temp.path().join("data");
    fs::create_dir(&scan_dir_path).expect("create data");
    fs::write(scan_dir_path.join("a.txt"), b"hello").expect("write a.txt");

    let bin = env!("CARGO_BIN_EXE_cleanlens");
    let out = Command::new(bin)
        .arg("scan")
        .arg(&scan_dir_path)
        .arg("--json")
        .output()
        .expect("run scan --json");
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());

    let stdout_str = String::from_utf8(out.stdout).expect("valid utf8 stdout");
    assert!(!stdout_str.contains("Estimated logical size:"));
    let parsed = SavedReport::from_json_slice(stdout_str.as_bytes(), Path::new("stdout"))
        .expect("stdout must be valid SavedReport JSON");
    assert_eq!(parsed.schema_version, REPORT_SCHEMA_VERSION);
    assert_eq!(parsed.file_count, 1);
    assert_eq!(parsed.total_bytes, 5);
    assert!(!parsed.incomplete);

    // Incomplete scan with --json exits 2 and puts warning on stderr, keeping stdout valid JSON.
    let deep_dir = temp.path().join("deep");
    fs::create_dir(&deep_dir).expect("create deep");
    let mut cur = deep_dir.clone();
    for i in 0..(MAX_OPEN_DIR_FDS - 1) {
        cur = cur.join(format!("d{i}"));
        fs::create_dir(&cur).expect("create nested dir");
    }
    let inc = Command::new(bin)
        .arg("scan")
        .arg(&deep_dir)
        .arg("--json")
        .output()
        .expect("run incomplete scan --json");
    assert_eq!(inc.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&inc.stderr).contains("WARNING: INCOMPLETE SCAN"));
    let parsed_inc = SavedReport::from_json_slice(&inc.stdout, Path::new("stdout"))
        .expect("incomplete stdout must still be valid JSON");
    assert!(parsed_inc.incomplete);
}

#[test]
fn cli_json_out_never_overwrites_follows_symlinks_or_creates_parents() {
    let temp = TempRootGuard::new();
    let src = temp.path().join("src");
    fs::create_dir(&src).expect("create src");
    fs::write(src.join("keep.txt"), b"untouched").expect("write keep.txt");

    let bin = env!("CARGO_BIN_EXE_cleanlens");

    // 1. Valid export creates file.
    let report_path = temp.path().join("report.json");
    let ok = Command::new(bin)
        .arg("scan")
        .arg(&src)
        .arg("--json-out")
        .arg(&report_path)
        .output()
        .expect("run scan --json-out");
    assert_eq!(ok.status.code(), Some(0));
    let saved = read_report_file(&report_path).expect("read exported report");
    assert_eq!(saved.file_count, 1);

    // 2. Existing destination is never overwritten.
    let existing = temp.path().join("existing.json");
    let sentinel = b"DO_NOT_OVERWRITE_SENTINEL";
    fs::write(&existing, sentinel).expect("write sentinel");
    let fail_exist = Command::new(bin)
        .arg("scan")
        .arg(&src)
        .arg("--json-out")
        .arg(&existing)
        .output()
        .expect("run --json-out on existing");
    assert_eq!(fail_exist.status.code(), Some(1));
    assert_eq!(fs::read(&existing).expect("read sentinel"), sentinel);

    // 3. Symlink destination is rejected and target remains unchanged.
    let target = temp.path().join("target.json");
    fs::write(&target, sentinel).expect("write target");
    let sym = temp.path().join("sym.json");
    symlink(&target, &sym).expect("create symlink");
    let fail_sym = Command::new(bin)
        .arg("scan")
        .arg(&src)
        .arg("--json-out")
        .arg(&sym)
        .output()
        .expect("run --json-out on symlink");
    assert_eq!(fail_sym.status.code(), Some(1));
    assert_eq!(fs::read(&target).expect("read target"), sentinel);

    // 4. Missing parent directory fails safely without creating parent.
    let missing_parent = temp.path().join("no_such_dir/report.json");
    let fail_parent = Command::new(bin)
        .arg("scan")
        .arg(&src)
        .arg("--json-out")
        .arg(&missing_parent)
        .output()
        .expect("run --json-out with missing parent");
    assert_eq!(fail_parent.status.code(), Some(1));
    assert!(!temp.path().join("no_such_dir").exists());

    // 5. Output inside scan root is rejected.
    let inside_out = src.join("inside_report.json");
    let fail_inside = Command::new(bin)
        .arg("scan")
        .arg(&src)
        .arg("--json-out")
        .arg(&inside_out)
        .output()
        .expect("run --json-out inside scan root");
    assert_eq!(fail_inside.status.code(), Some(1));
    assert!(!inside_out.exists());

    // Source files remain untouched after all failures.
    assert_eq!(fs::read(src.join("keep.txt")).unwrap(), b"untouched");
}

#[test]
fn cli_compare_reports_deltas_warnings_and_rejects_bad_inputs() {
    let temp = TempRootGuard::new();
    let old_file = temp.path().join("old.json");
    let new_file = temp.path().join("new.json");

    let old_report = SavedReport::from_scan_report(
        Path::new("/tmp/proj"),
        &ScanReport {
            file_count: 2,
            total_bytes: 30,
            allocated_bytes: 8192,
            deduplicated_hard_links: 0,
            largest_files: vec![],
            files: vec![PathBuf::from("keep.txt"), PathBuf::from("gone.txt")],
            file_sizes: vec![
                FileSizes {
                    logical_bytes: 15,
                    allocated_bytes: 4096,
                },
                FileSizes {
                    logical_bytes: 15,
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
    let new_report = SavedReport::from_scan_report(
        Path::new("/tmp/proj"),
        &ScanReport {
            file_count: 3,
            total_bytes: 55,
            allocated_bytes: 12288,
            deduplicated_hard_links: 0,
            largest_files: vec![],
            files: vec![
                PathBuf::from("added_a.txt"),
                PathBuf::from("added_b.txt"),
                PathBuf::from("keep.txt"),
            ],
            file_sizes: vec![
                FileSizes {
                    logical_bytes: 20,
                    allocated_bytes: 4096,
                },
                FileSizes {
                    logical_bytes: 20,
                    allocated_bytes: 4096,
                },
                FileSizes {
                    logical_bytes: 15,
                    allocated_bytes: 4096,
                },
            ],
            folders: vec![],
            skipped_symlinks: vec![],
            skipped_mount_points: vec![],
            errors: vec![ScanEntryError {
                path: PathBuf::from("locked"),
                message: "Permission denied".to_string(),
            }],
        },
    )
    .unwrap();

    write_report_exclusive(&old_file, &old_report.to_json_pretty().unwrap()).unwrap();
    write_report_exclusive(&new_file, &new_report.to_json_pretty().unwrap()).unwrap();

    let bin = env!("CARGO_BIN_EXE_cleanlens");
    let cmp_out = Command::new(bin)
        .arg("compare")
        .arg(&old_file)
        .arg(&new_file)
        .output()
        .expect("run compare");
    assert_eq!(cmp_out.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&cmp_out.stdout);
    assert!(stdout.contains("Baseline files: 2"));
    assert!(stdout.contains("Current files: 3"));
    assert!(stdout.contains("File count change: +1"));
    assert!(stdout.contains("Estimated logical size change: +25 bytes"));
    assert!(stdout.contains("Estimated allocated size change: +4096 bytes"));
    assert!(stdout.contains("WARNING: COMPARISON INVOLVES INCOMPLETE SCAN(S)"));
    assert!(stdout.contains("added_a.txt"));
    assert!(stdout.contains("added_b.txt"));
    assert!(stdout.contains("gone.txt"));

    // Identical reports -> zero deltas and no incomplete warning.
    let same = compare_reports(&old_report, &old_report).expect("compare identical");
    assert_eq!(same.file_count_delta, 0);
    assert_eq!(same.logical_bytes_delta, 0);
    assert_eq!(same.allocated_bytes_delta, 0);
    assert!(same.added_files.is_empty());
    assert!(same.removed_files.is_empty());

    // Symlink input rejected.
    let sym_in = temp.path().join("sym_in.json");
    symlink(&old_file, &sym_in).expect("create symlink input");
    let cmp_sym = Command::new(bin)
        .arg("compare")
        .arg(&sym_in)
        .arg(&new_file)
        .output()
        .expect("run compare with symlink");
    assert_eq!(cmp_sym.status.code(), Some(1));

    // Malformed input rejected.
    let bad_file = temp.path().join("bad.json");
    fs::write(&bad_file, b"{invalid").expect("write bad json");
    let cmp_bad = Command::new(bin)
        .arg("compare")
        .arg(&bad_file)
        .arg(&new_file)
        .output()
        .expect("run compare with malformed");
    assert_eq!(cmp_bad.status.code(), Some(1));

    // Oversized input (> 64 MiB) rejected via sparse file without allocating 64 MiB in memory.
    let big_file = temp.path().join("big.json");
    let f = File::create(&big_file).expect("create big.json");
    f.set_len(MAX_REPORT_INPUT_BYTES + 1).expect("set big len");
    drop(f);
    assert!(matches!(
        read_report_file(&big_file),
        Err(ReportError::InputTooLarge { .. })
    ));
}

#[test]
fn cli_rejects_conflicting_unknown_and_extra_arguments() {
    let temp = TempRootGuard::new();
    let bin = env!("CARGO_BIN_EXE_cleanlens");

    let conflict = Command::new(bin)
        .arg("scan")
        .arg(temp.path())
        .arg("--json")
        .arg("--json-out")
        .arg(temp.path().join("out.json"))
        .output()
        .expect("run conflicting flags");
    assert_eq!(conflict.status.code(), Some(1));

    let unknown = Command::new(bin)
        .arg("scan")
        .arg(temp.path())
        .arg("--bogus")
        .output()
        .expect("run unknown flag");
    assert_eq!(unknown.status.code(), Some(1));

    let extra_cmp = Command::new(bin)
        .arg("compare")
        .arg("a.json")
        .arg("b.json")
        .arg("c.json")
        .output()
        .expect("run compare with extra arg");
    assert_eq!(extra_cmp.status.code(), Some(1));
}

#[test]
fn cli_json_out_handles_incomplete_scan_with_exit_two_and_stderr_warning() {
    let temp = TempRootGuard::new();
    let deep = temp.path().join("deep");
    fs::create_dir(&deep).expect("create deep");
    let mut cur = deep.clone();
    for i in 0..(MAX_OPEN_DIR_FDS - 1) {
        cur = cur.join(format!("d{i}"));
        fs::create_dir(&cur).expect("create nested dir");
    }

    let out_file = temp.path().join("incomplete.json");
    let bin = env!("CARGO_BIN_EXE_cleanlens");
    let out = Command::new(bin)
        .arg("scan")
        .arg(&deep)
        .arg("--json-out")
        .arg(&out_file)
        .output()
        .expect("run scan --json-out on incomplete tree");

    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("WARNING: INCOMPLETE SCAN"));
    let parsed = read_report_file(&out_file).expect("written report must be valid JSON");
    assert!(parsed.incomplete);
}

#[test]
fn read_report_file_rejects_directory_and_fifo_without_blocking() {
    let temp = TempRootGuard::new();
    let dir = temp.path().join("subdir");
    fs::create_dir(&dir).expect("create subdir");
    assert!(matches!(
        read_report_file(&dir),
        Err(ReportError::InvalidReport { .. })
    ));

    let fifo = temp.path().join("pipe.fifo");
    mknodat(CWD, &fifo, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0).expect("create FIFO");
    assert!(matches!(
        read_report_file(&fifo),
        Err(ReportError::InvalidReport { .. })
    ));
}

#[test]
fn cli_json_stdout_rejects_non_utf8_filename_with_exit_one() {
    let temp = TempRootGuard::new();
    let scan_dir = temp.path().join("nonutf8");
    fs::create_dir(&scan_dir).expect("create scan_dir");
    let bad_name = OsString::from_vec(b"bad_\xff.txt".to_vec());
    fs::write(scan_dir.join(bad_name), b"x").expect("write non-utf8 file");

    let bin = env!("CARGO_BIN_EXE_cleanlens");
    let out = Command::new(bin)
        .arg("scan")
        .arg(&scan_dir)
        .arg("--json")
        .output()
        .expect("run scan --json on non-utf8");

    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&out.stderr).is_empty());
}

#[test]
fn cli_compare_works_between_v1_and_v2_reports() {
    let temp = TempRootGuard::new();
    let v1_path = temp.path().join("v1.json");
    let v2_path = temp.path().join("v2.json");

    let scan_root = temp.path().join("proj");
    fs::create_dir(&scan_root).expect("create proj");
    fs::write(scan_root.join("keep.txt"), b"hello").expect("write keep.txt");
    fs::write(scan_root.join("added.txt"), b"world!!").expect("write added.txt");

    let v1_json = format!(
        r#"{{
  "schema_version": 1,
  "root": "{}",
  "incomplete": false,
  "file_count": 2,
  "total_bytes": 10,
  "allocated_bytes": 8192,
  "deduplicated_hard_links": 0,
  "largest_files": [],
  "files": ["keep.txt", "removed.txt"],
  "skipped_symlinks": [],
  "skipped_mount_points": [],
  "errors": []
}}"#,
        scan_root.display()
    );
    fs::write(&v1_path, v1_json).expect("write v1.json");

    let bin = env!("CARGO_BIN_EXE_cleanlens");
    let exp = Command::new(bin)
        .arg("scan")
        .arg(&scan_root)
        .arg("--json-out")
        .arg(&v2_path)
        .output()
        .expect("export v2 report");
    assert_eq!(exp.status.code(), Some(0));

    let cmp = Command::new(bin)
        .arg("compare")
        .arg(&v1_path)
        .arg(&v2_path)
        .output()
        .expect("compare v1 and v2");
    assert_eq!(cmp.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&cmp.stdout);
    assert!(stdout.contains("Baseline files: 2"));
    assert!(stdout.contains("Current files: 2"));
    assert!(stdout.contains("File count change: 0"));
    assert!(stdout.contains("Estimated logical size change: +2 bytes"));
    assert!(stdout.contains("added.txt"));
    assert!(stdout.contains("removed.txt"));
    assert!(stdout.contains("Folder comparison: unavailable"));
}

#[test]
fn cli_compare_v2_reports_folder_changes_and_abs_sort() {
    let temp = TempRootGuard::new();
    let scan_root = temp.path().join("tree");
    fs::create_dir(&scan_root).expect("create tree");
    fs::create_dir(scan_root.join("big_drop")).expect("create big_drop");
    fs::write(scan_root.join("big_drop/data.bin"), vec![1u8; 16384]).expect("write big_drop");

    let base_json = temp.path().join("base.json");
    let cur_json = temp.path().join("cur.json");
    let bin = env!("CARGO_BIN_EXE_cleanlens");

    let s1 = Command::new(bin)
        .arg("scan")
        .arg(&scan_root)
        .arg("--json-out")
        .arg(&base_json)
        .output()
        .expect("baseline scan");
    assert_eq!(s1.status.code(), Some(0));

    fs::write(scan_root.join("big_drop/data.bin"), b"x").expect("shrink big_drop");
    fs::create_dir(scan_root.join("new_dir")).expect("create new_dir");
    fs::write(scan_root.join("new_dir/n.txt"), b"hi").expect("write new_dir file");

    let s2 = Command::new(bin)
        .arg("scan")
        .arg(&scan_root)
        .arg("--json-out")
        .arg(&cur_json)
        .output()
        .expect("current scan");
    assert_eq!(s2.status.code(), Some(0));

    let cmp = Command::new(bin)
        .arg("compare")
        .arg(&base_json)
        .arg(&cur_json)
        .output()
        .expect("compare v2 reports");
    assert_eq!(cmp.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&cmp.stdout);
    assert!(stdout.contains("Folder changes:"));
    assert!(stdout.contains("[Changed] big_drop:"));
    assert!(stdout.contains("[Added] new_dir:"));
}

#[test]
fn cli_compare_exit_codes_for_complete_and_incomplete_reports() {
    let temp = TempRootGuard::new();
    let complete_a = temp.path().join("complete_a.json");
    let complete_b = temp.path().join("complete_b.json");
    let incomplete = temp.path().join("incomplete.json");

    let make_saved = |is_incomplete: bool| {
        let errors = if is_incomplete {
            vec![ScanEntryError {
                path: PathBuf::from("locked"),
                message: "Permission denied".to_string(),
            }]
        } else {
            vec![]
        };
        SavedReport::from_scan_report(
            Path::new("/tmp/cmp_exit"),
            &ScanReport {
                file_count: 1,
                total_bytes: 10,
                allocated_bytes: 4096,
                deduplicated_hard_links: 0,
                largest_files: vec![],
                files: vec![PathBuf::from("a.txt")],
                file_sizes: vec![FileSizes {
                    logical_bytes: 10,
                    allocated_bytes: 4096,
                }],
                folders: vec![],
                skipped_symlinks: vec![],
                skipped_mount_points: vec![],
                errors,
            },
        )
        .unwrap()
    };

    let json_complete = make_saved(false).to_json_pretty().unwrap();
    let json_incomplete = make_saved(true).to_json_pretty().unwrap();
    write_report_exclusive(&complete_a, &json_complete).unwrap();
    write_report_exclusive(&complete_b, &json_complete).unwrap();
    write_report_exclusive(&incomplete, &json_incomplete).unwrap();

    let bin = env!("CARGO_BIN_EXE_cleanlens");

    // Complete vs complete -> exit 0, no warning.
    let ok = Command::new(bin)
        .args(["compare"])
        .arg(&complete_a)
        .arg(&complete_b)
        .output()
        .expect("compare complete");
    assert_eq!(ok.status.code(), Some(0));
    let ok_stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(ok_stdout.contains("Baseline files: 1"));
    assert!(!ok_stdout.contains("WARNING: COMPARISON INVOLVES INCOMPLETE SCAN(S)"));

    // Incomplete baseline -> exit 2, full output preserved.
    let inc_base = Command::new(bin)
        .args(["compare"])
        .arg(&incomplete)
        .arg(&complete_b)
        .output()
        .expect("compare incomplete baseline");
    assert_eq!(inc_base.status.code(), Some(2));
    let inc_base_stdout = String::from_utf8_lossy(&inc_base.stdout);
    assert!(inc_base_stdout.contains("Baseline files: 1"));
    assert!(inc_base_stdout.contains("WARNING: COMPARISON INVOLVES INCOMPLETE SCAN(S)"));

    // Incomplete current -> exit 2, full output preserved.
    let inc_cur = Command::new(bin)
        .args(["compare"])
        .arg(&complete_a)
        .arg(&incomplete)
        .output()
        .expect("compare incomplete current");
    assert_eq!(inc_cur.status.code(), Some(2));
    let inc_cur_stdout = String::from_utf8_lossy(&inc_cur.stdout);
    assert!(inc_cur_stdout.contains("Current files: 1"));
    assert!(inc_cur_stdout.contains("WARNING: COMPARISON INVOLVES INCOMPLETE SCAN(S)"));
}
