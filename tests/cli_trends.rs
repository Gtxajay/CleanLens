use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("cleanlens_cli_trends_{tag}_{pid}_{seq}"));
        fs::create_dir(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_cleanlens"))
}

fn write_v2(
    path: &Path,
    root: &str,
    incomplete: bool,
    folders: &[(&str, u64, u64, u64, bool)],
    files: &[(&str, u64, u64)],
) {
    let total_bytes: u64 = files.iter().map(|(_, l, _)| *l).sum();
    let allocated_bytes: u64 = files.iter().map(|(_, _, a)| *a).sum();
    let files_json: Vec<String> = files.iter().map(|(p, _, _)| format!("\"{p}\"")).collect();
    let sizes_json: Vec<String> = files
        .iter()
        .map(|(_, l, a)| format!("{{\"logical_bytes\":{l},\"allocated_bytes\":{a}}}"))
        .collect();
    let folders_json: Vec<String> = folders
        .iter()
        .map(|(p, fc, l, a, inc)| {
            format!(
                "{{\"path\":\"{p}\",\"file_count\":{fc},\"logical_bytes\":{l},\"allocated_bytes\":{a},\"incomplete\":{inc}}}"
            )
        })
        .collect();
    let errors_json = if incomplete {
        "[{\"path\":\"err\",\"message\":\"denied\"}]"
    } else {
        "[]"
    };
    let json = format!(
        r#"{{
  "schema_version": 2,
  "root": "{root}",
  "incomplete": {incomplete},
  "file_count": {},
  "total_bytes": {total_bytes},
  "allocated_bytes": {allocated_bytes},
  "deduplicated_hard_links": 0,
  "largest_files": [],
  "files": [{}],
  "file_sizes": [{}],
  "folders": [{}],
  "skipped_symlinks": [],
  "skipped_mount_points": [],
  "errors": {errors_json}
}}"#,
        files.len(),
        files_json.join(","),
        sizes_json.join(","),
        folders_json.join(",")
    );
    fs::write(path, json).expect("write v2 json");
}

fn write_v1(path: &Path, root: &str, files: &[&str], total_bytes: u64, allocated_bytes: u64) {
    let files_json: Vec<String> = files.iter().map(|p| format!("\"{p}\"")).collect();
    let json = format!(
        r#"{{
  "schema_version": 1,
  "root": "{root}",
  "incomplete": false,
  "file_count": {},
  "total_bytes": {total_bytes},
  "allocated_bytes": {allocated_bytes},
  "deduplicated_hard_links": 0,
  "largest_files": [],
  "files": [{}],
  "skipped_symlinks": [],
  "skipped_mount_points": [],
  "errors": []
}}"#,
        files.len(),
        files_json.join(",")
    );
    fs::write(path, json).expect("write v1 json");
}

#[test]
fn cli_trends_two_and_three_reports_in_order() {
    let dir = TempDirGuard::new("ok");
    let r1 = dir.path().join("r1.json");
    let r2 = dir.path().join("r2.json");
    let r3 = dir.path().join("r3.json");

    write_v2(
        &r1,
        "/tmp/root",
        false,
        &[("", 1, 100, 4096, false), ("a", 1, 100, 4096, false)],
        &[("a/1", 100, 4096)],
    );
    write_v2(
        &r2,
        "/tmp/root",
        false,
        &[("", 2, 250, 12288, false), ("a", 2, 250, 12288, false)],
        &[("a/1", 100, 4096), ("a/2", 150, 8192)],
    );
    write_v2(
        &r3,
        "/tmp/root",
        false,
        &[("", 1, 100, 4096, false), ("a", 1, 100, 4096, false)],
        &[("a/1", 100, 4096)],
    );

    // Two reports: Growth.
    let out2 = bin().arg("trends").arg(&r1).arg(&r2).output().unwrap();
    assert_eq!(out2.status.code(), Some(0));
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(stdout2.contains("explicit order: oldest -> newest"));
    assert!(stdout2.contains("[oldest]"));
    assert!(stdout2.contains("[newest]"));
    assert!(stdout2.contains("[Growth] a: alloc +8192 B | log +150 B | files +1"));

    // Three reports: Fluctuating, net zero.
    let out3 = bin()
        .arg("trends")
        .arg(&r1)
        .arg(&r2)
        .arg(&r3)
        .output()
        .unwrap();
    assert_eq!(out3.status.code(), Some(0));
    let stdout3 = String::from_utf8_lossy(&out3.stdout);
    assert!(stdout3.contains("Snapshots: 3"));
    assert!(stdout3.contains("[Fluctuating] a: alloc 0 B | log 0 B | files 0"));
}

#[test]
fn cli_trends_rejects_bad_counts_missing_invalid_and_mismatched_roots() {
    let dir = TempDirGuard::new("errs");
    let r1 = dir.path().join("r1.json");
    let other = dir.path().join("other.json");
    let bad = dir.path().join("bad.json");
    write_v2(&r1, "/tmp/root", false, &[("", 0, 0, 0, false)], &[]);
    write_v2(&other, "/tmp/other", false, &[("", 0, 0, 0, false)], &[]);
    fs::write(&bad, b"{bad json").unwrap();

    // 0 and 1 paths -> exit 1.
    assert_eq!(bin().arg("trends").output().unwrap().status.code(), Some(1));
    assert_eq!(
        bin().arg("trends").arg(&r1).output().unwrap().status.code(),
        Some(1)
    );

    // 17 paths -> exit 1.
    let mut too_many = bin();
    too_many.arg("trends");
    for _ in 0..17 {
        too_many.arg(&r1);
    }
    assert_eq!(too_many.output().unwrap().status.code(), Some(1));

    // Missing report -> exit 1 and path mentioned.
    let missing = dir.path().join("nope.json");
    let out_miss = bin().arg("trends").arg(&r1).arg(&missing).output().unwrap();
    assert_eq!(out_miss.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out_miss.stderr).contains("nope.json"));

    // Invalid JSON -> exit 1 and path mentioned.
    let out_bad = bin().arg("trends").arg(&r1).arg(&bad).output().unwrap();
    assert_eq!(out_bad.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out_bad.stderr).contains("bad.json"));

    // Mismatched roots -> exit 1.
    let out_root = bin().arg("trends").arg(&r1).arg(&other).output().unwrap();
    assert_eq!(out_root.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out_root.stderr).contains("does not match"));
}

#[test]
fn cli_trends_handles_v1_mix_and_incomplete_exit_code_two() {
    let dir = TempDirGuard::new("mix_inc");
    let v1 = dir.path().join("v1.json");
    let v2 = dir.path().join("v2.json");
    let inc = dir.path().join("inc.json");
    write_v1(&v1, "/tmp/root", &["a"], 100, 4096);
    write_v2(
        &v2,
        "/tmp/root",
        false,
        &[("", 1, 200, 8192, false)],
        &[("a", 200, 8192)],
    );
    write_v2(
        &inc,
        "/tmp/root",
        true,
        &[("", 1, 200, 8192, true)],
        &[("a", 200, 8192)],
    );

    // Mixed V1/V2: exit 0, global deltas shown, folder trends unavailable.
    let out_mix = bin().arg("trends").arg(&v1).arg(&v2).output().unwrap();
    assert_eq!(out_mix.status.code(), Some(0));
    let stdout_mix = String::from_utf8_lossy(&out_mix.stdout);
    assert!(stdout_mix.contains("Folder trend analysis unavailable"));
    assert!(stdout_mix.contains("allocated=+4096 B"));

    // Incomplete snapshot in series: exit 2 and warning printed.
    let out_inc = bin().arg("trends").arg(&v2).arg(&inc).output().unwrap();
    assert_eq!(out_inc.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out_inc.stdout)
            .contains("WARNING: TREND INCLUDES INCOMPLETE SCAN(S)")
    );
}
