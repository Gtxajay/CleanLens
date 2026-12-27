use std::path::{Path, PathBuf};

use ratatui::Terminal;
use ratatui::backend::TestBackend;

use cleanlens::scanner::{FileSizes, FolderSummary, ScanEntryError, ScanReport};
use cleanlens::tui::{TuiApp, render_tui};

fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn tui_renders_empty_report_as_complete() {
    let report = ScanReport {
        file_count: 0,
        total_bytes: 0,
        allocated_bytes: 0,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files: vec![],
        file_sizes: vec![],
        folders: vec![FolderSummary {
            path: PathBuf::new(),
            file_count: 0,
            logical_bytes: 0,
            allocated_bytes: 0,
            incomplete: false,
        }],
        skipped_symlinks: vec![],
        skipped_mount_points: vec![],
        errors: vec![],
    };

    let app = TuiApp::new(Path::new("/tmp/empty"), report);
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw empty report");

    let text = buffer_text(&terminal);
    assert!(text.contains("Status: COMPLETE"));
    assert!(text.contains("Files (unique inodes): 0"));
    assert!(text.contains("Estimated logical size: 0 bytes"));
    assert!(text.contains("Estimated allocated size: 0 bytes"));
    assert!(!text.contains("INCOMPLETE"));
}

#[test]
fn tui_renders_complete_report_totals() {
    let report = ScanReport {
        file_count: 2,
        total_bytes: 15,
        allocated_bytes: 8192,
        deduplicated_hard_links: 1,
        largest_files: vec![],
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
            incomplete: false,
        }],
        skipped_symlinks: vec![PathBuf::from("link")],
        skipped_mount_points: vec![],
        errors: vec![],
    };

    let app = TuiApp::new(Path::new("/tmp/complete"), report);
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw complete report");

    let text = buffer_text(&terminal);
    assert!(text.contains("Status: COMPLETE"));
    assert!(text.contains("Files (unique inodes): 2"));
    assert!(text.contains("Deduplicated hard links: 1"));
    assert!(text.contains("Estimated logical size: 15 bytes"));
    assert!(text.contains("Estimated allocated size: 8192 bytes"));
    assert!(text.contains("Skipped symlinks: 1"));
}

#[test]
fn tui_renders_incomplete_report_and_escapes_hostile_text() {
    let report = ScanReport {
        file_count: 1,
        total_bytes: 5,
        allocated_bytes: 4096,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files: vec![PathBuf::from("ok.txt")],
        file_sizes: vec![FileSizes {
            logical_bytes: 5,
            allocated_bytes: 4096,
        }],
        folders: vec![FolderSummary {
            path: PathBuf::new(),
            file_count: 1,
            logical_bytes: 5,
            allocated_bytes: 4096,
            incomplete: true,
        }],
        skipped_symlinks: vec![],
        skipped_mount_points: vec![PathBuf::from("mnt\u{1b}[31m")],
        errors: vec![ScanEntryError {
            path: PathBuf::from("bad\u{202e}dir"),
            message: "Permission denied\x1b[2J".to_string(),
        }],
    };

    let app = TuiApp::new(Path::new("/tmp/hostile\u{1b}[32m"), report);
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw incomplete report");

    let text = buffer_text(&terminal);
    assert!(text.contains("Status: INCOMPLETE / PARTIAL"));
    assert!(text.contains("Skipped mount points: 1"));
    assert!(text.contains("Non-fatal errors: 1"));
    assert!(!text.contains('\u{1b}'));
    assert!(!text.contains('\u{202e}'));
}

#[test]
fn tui_renders_scanning_cancelled_and_fatal_error_states() {
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");

    let scanning = TuiApp::scanning(Path::new("/tmp/scanning"));
    terminal
        .draw(|frame| render_tui(frame, &scanning))
        .expect("draw scanning");
    let text = buffer_text(&terminal);
    assert!(text.contains("Status: SCANNING"));
    assert!(text.contains("Scan in progress..."));

    let cancelled = TuiApp::cancelled(Path::new("/tmp/cancelled"));
    terminal
        .draw(|frame| render_tui(frame, &cancelled))
        .expect("draw cancelled");
    let text = buffer_text(&terminal);
    assert!(text.contains("Status: CANCELLED"));
    assert!(text.contains("Scan cancelled by user."));

    let fatal = TuiApp::fatal_error(Path::new("/tmp/fatal"), "bad\x1b[31merror\u{202e}");
    terminal
        .draw(|frame| render_tui(frame, &fatal))
        .expect("draw fatal");
    let text = buffer_text(&terminal);
    assert!(text.contains("Status: FATAL ERROR"));
    assert!(!text.contains('\u{1b}'));
    assert!(!text.contains('\u{202e}'));
}

#[test]
fn tui_worker_completes_scan_and_exits_zero_on_q() {
    use std::fs;
    use std::process::ExitCode;
    use std::sync::atomic::{AtomicU64, Ordering};

    use ratatui::crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};

    use cleanlens::tui::run_tui_with_backend;

    struct LocalGuard(PathBuf);
    impl Drop for LocalGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!("cl_m8_2_3_tui_ok_{pid}_{seq}"));
    fs::create_dir(&base).expect("create temp base");
    let _guard = LocalGuard(base.clone());
    fs::write(base.join("alpha.txt"), b"12345").expect("write alpha");

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");
    let start = std::time::Instant::now();
    let max_wait = std::time::Duration::from_millis(200);
    let res = run_tui_with_backend(&base, &mut terminal, |_| {
        if start.elapsed() >= max_wait {
            Ok(Some(Event::Key(KeyEvent::new(
                KeyCode::Char('q'),
                KeyModifiers::NONE,
            ))))
        } else {
            std::thread::sleep(std::time::Duration::from_millis(5));
            Ok(None)
        }
    });

    assert_eq!(res.expect("tui ok"), ExitCode::SUCCESS);
    let text = buffer_text(&terminal);
    assert!(text.contains("Status: COMPLETE"));
    assert!(text.contains("Files (unique inodes): 1"));
    assert!(text.contains("Estimated logical size: 5 bytes"));
}

#[test]
fn tui_worker_propagates_fatal_error_and_exits_with_scan_error() {
    use std::sync::atomic::{AtomicU64, Ordering};

    use ratatui::crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};

    use cleanlens::scanner::ScanError;
    use cleanlens::tui::{TuiRunError, run_tui_with_backend};

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let missing = std::env::temp_dir().join(format!("cl_m8_2_3_tui_missing_{pid}_{seq}"));

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");
    let start = std::time::Instant::now();
    let max_wait = std::time::Duration::from_millis(200);
    let res = run_tui_with_backend(&missing, &mut terminal, |_| {
        if start.elapsed() >= max_wait {
            Ok(Some(Event::Key(KeyEvent::new(
                KeyCode::Char('q'),
                KeyModifiers::NONE,
            ))))
        } else {
            std::thread::sleep(std::time::Duration::from_millis(5));
            Ok(None)
        }
    });

    assert!(matches!(res, Err(TuiRunError::Scan(ScanError::Io { .. }))));
    let text = buffer_text(&terminal);
    assert!(text.contains("Status: FATAL ERROR"));
}

#[test]
fn tui_cancels_with_ctrl_c_and_handles_poll_error_cleanly() {
    use std::fs;
    use std::io;
    use std::process::ExitCode;
    use std::sync::atomic::{AtomicU64, Ordering};

    use ratatui::crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};

    use cleanlens::tui::{TuiRunError, run_tui_with_backend};

    struct LocalGuard(PathBuf);
    impl Drop for LocalGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!("cl_m8_2_3_tui_cancel_{pid}_{seq}"));
    fs::create_dir(&base).expect("create temp base");
    let _guard = LocalGuard(base.clone());
    fs::write(base.join("beta.txt"), b"abcdef").expect("write beta");

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");
    let res = run_tui_with_backend(&base, &mut terminal, |_| {
        Ok(Some(Event::Key(KeyEvent::new(
            KeyCode::Char('c'),
            KeyModifiers::CONTROL,
        ))))
    });
    assert_eq!(res.expect("ctrl-c exit"), ExitCode::SUCCESS);

    let mut err_terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");
    let err_res = run_tui_with_backend(&base, &mut err_terminal, |_| {
        Err(io::Error::other("simulated poll failure"))
    });
    assert!(matches!(err_res, Err(TuiRunError::Terminal(_))));
}

#[test]
fn tui_navigates_nested_folders_and_back_to_parent() {
    use cleanlens::tui::BrowseEntry;

    let report = ScanReport {
        file_count: 2,
        total_bytes: 300,
        allocated_bytes: 12288,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files: vec![
            PathBuf::from("alpha/nested/deep.bin"),
            PathBuf::from("top.txt"),
        ],
        file_sizes: vec![
            FileSizes {
                logical_bytes: 250,
                allocated_bytes: 8192,
            },
            FileSizes {
                logical_bytes: 50,
                allocated_bytes: 4096,
            },
        ],
        folders: vec![
            FolderSummary {
                path: PathBuf::new(),
                file_count: 2,
                logical_bytes: 300,
                allocated_bytes: 12288,
                incomplete: false,
            },
            FolderSummary {
                path: PathBuf::from("alpha"),
                file_count: 1,
                logical_bytes: 250,
                allocated_bytes: 8192,
                incomplete: false,
            },
            FolderSummary {
                path: PathBuf::from("alpha/nested"),
                file_count: 1,
                logical_bytes: 250,
                allocated_bytes: 8192,
                incomplete: false,
            },
        ],
        skipped_symlinks: vec![],
        skipped_mount_points: vec![],
        errors: vec![],
    };

    let mut app = TuiApp::new(Path::new("/tmp/nav"), report);
    assert_eq!(app.browse.current_dir, Path::new(""));
    assert_eq!(app.browse.entries.len(), 2);
    // alpha (8192 alloc) should sort before top.txt (4096 alloc).
    assert_eq!(app.browse.entries[0], BrowseEntry::Folder(1));

    assert!(app.enter_selected());
    assert_eq!(app.browse.current_dir, Path::new("alpha"));
    assert_eq!(app.browse.entries, vec![BrowseEntry::Folder(2)]);

    assert!(app.enter_selected());
    assert_eq!(app.browse.current_dir, Path::new("alpha/nested"));
    assert_eq!(app.browse.entries, vec![BrowseEntry::File(0)]);

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw nested folder");
    let text = buffer_text(&terminal);
    assert!(text.contains("Entries: alpha/nested"));
    assert!(
        text.contains(
            "Current folder: files=1, est. logical=250 B, est. allocated=8192 B [COMPLETE]"
        )
    );
    assert!(text.contains("deep.bin"));

    assert!(app.go_parent());
    assert_eq!(app.browse.current_dir, Path::new("alpha"));
    assert_eq!(app.browse.selected, 0);

    assert!(app.go_parent());
    assert_eq!(app.browse.current_dir, Path::new(""));
    assert_eq!(app.browse.selected, 0);
    assert!(!app.go_parent());
}

#[test]
fn tui_sorts_by_all_four_modes() {
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    use cleanlens::tui::{BrowseEntry, SortMode};

    let report = ScanReport {
        file_count: 13,
        total_bytes: 1600,
        allocated_bytes: 28672,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files: vec![PathBuf::from("a_small_file.txt")],
        file_sizes: vec![FileSizes {
            logical_bytes: 1000,   // largest logical
            allocated_bytes: 4096, // smallest allocated
        }],
        folders: vec![
            FolderSummary {
                path: PathBuf::new(),
                file_count: 13,
                logical_bytes: 1600,
                allocated_bytes: 28672,
                incomplete: false,
            },
            FolderSummary {
                path: PathBuf::from("m_many"),
                file_count: 10, // largest file count
                logical_bytes: 100,
                allocated_bytes: 8192,
                incomplete: false,
            },
            FolderSummary {
                path: PathBuf::from("z_big_alloc"),
                file_count: 2,
                logical_bytes: 500,
                allocated_bytes: 16384, // largest allocated
                incomplete: false,
            },
        ],
        skipped_symlinks: vec![],
        skipped_mount_points: vec![],
        errors: vec![],
    };

    let mut app = TuiApp::new(Path::new("/tmp/sort"), report);

    // Default: AllocatedBytes desc -> z_big_alloc, m_many, a_small_file.txt
    assert_eq!(app.browse.sort_mode, SortMode::AllocatedBytes);
    assert_eq!(
        app.browse.entries,
        vec![
            BrowseEntry::Folder(2),
            BrowseEntry::Folder(1),
            BrowseEntry::File(0),
        ]
    );

    // Press '2' -> LogicalBytes desc -> a_small_file.txt, z_big_alloc, m_many
    app.handle_browse_key(KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE));
    assert_eq!(app.browse.sort_mode, SortMode::LogicalBytes);
    assert_eq!(
        app.browse.entries,
        vec![
            BrowseEntry::File(0),
            BrowseEntry::Folder(2),
            BrowseEntry::Folder(1),
        ]
    );

    // Press '3' -> FileCount desc -> m_many, z_big_alloc, a_small_file.txt
    app.handle_browse_key(KeyEvent::new(KeyCode::Char('3'), KeyModifiers::NONE));
    assert_eq!(app.browse.sort_mode, SortMode::FileCount);
    assert_eq!(
        app.browse.entries,
        vec![
            BrowseEntry::Folder(1),
            BrowseEntry::Folder(2),
            BrowseEntry::File(0),
        ]
    );

    // Press '4' -> Name asc -> a_small_file.txt, m_many, z_big_alloc
    app.handle_browse_key(KeyEvent::new(KeyCode::Char('4'), KeyModifiers::NONE));
    assert_eq!(app.browse.sort_mode, SortMode::Name);
    assert_eq!(
        app.browse.entries,
        vec![
            BrowseEntry::File(0),
            BrowseEntry::Folder(1),
            BrowseEntry::Folder(2),
        ]
    );

    // Press 's' -> cycles back to AllocatedBytes
    app.handle_browse_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE));
    assert_eq!(app.browse.sort_mode, SortMode::AllocatedBytes);
}

#[test]
fn tui_handles_empty_folder_and_incomplete_folder_indicator() {
    let report = ScanReport {
        file_count: 0,
        total_bytes: 0,
        allocated_bytes: 0,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files: vec![],
        file_sizes: vec![],
        folders: vec![
            FolderSummary {
                path: PathBuf::new(),
                file_count: 0,
                logical_bytes: 0,
                allocated_bytes: 0,
                incomplete: true,
            },
            FolderSummary {
                path: PathBuf::from("empty_inc"),
                file_count: 0,
                logical_bytes: 0,
                allocated_bytes: 0,
                incomplete: true,
            },
        ],
        skipped_symlinks: vec![],
        skipped_mount_points: vec![],
        errors: vec![ScanEntryError {
            path: PathBuf::from("empty_inc/locked"),
            message: "Permission denied".to_string(),
        }],
    };

    let mut app = TuiApp::new(Path::new("/tmp/empty_inc"), report);
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw root with incomplete folder");
    let text = buffer_text(&terminal);
    assert!(text.contains("[DIR]  empty_inc/"));
    assert!(text.contains("[INCOMPLETE]"));

    assert!(app.enter_selected());
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw empty incomplete folder");
    let text = buffer_text(&terminal);
    assert!(text.contains("(empty folder)"));
    assert!(
        text.contains("Current folder: files=0, est. logical=0 B, est. allocated=0 B [INCOMPLETE]")
    );
}

#[test]
fn tui_handles_legacy_v1_missing_folder_and_file_size_data() {
    let report = ScanReport {
        file_count: 2,
        total_bytes: 120,
        allocated_bytes: 8192,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files: vec![PathBuf::from("dir/a.txt"), PathBuf::from("b.txt")],
        file_sizes: vec![], // missing V1 per-file sizes
        folders: vec![],    // missing V1 folder summaries
        skipped_symlinks: vec![],
        skipped_mount_points: vec![],
        errors: vec![],
    };

    let mut app = TuiApp::new(Path::new("/tmp/v1"), report);
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw legacy v1 report");
    let text = buffer_text(&terminal);
    assert!(text.contains("Folder summaries: unavailable (legacy report data)"));
    assert!(text.contains("dir/a.txt | alloc: n/a | log: n/a"));
    assert!(text.contains("b.txt | alloc: n/a | log: n/a"));
    assert!(!text.contains("[DIR]"));
    assert!(!app.enter_selected());
}

#[test]
fn tui_renders_large_list_with_bounded_viewport() {
    let count = 5_000usize;
    let mut files = Vec::with_capacity(count);
    let mut file_sizes = Vec::with_capacity(count);
    for i in 0..count {
        files.push(PathBuf::from(format!("file_{i:05}.bin")));
        file_sizes.push(FileSizes {
            logical_bytes: i as u64,
            allocated_bytes: (i as u64) * 512,
        });
    }

    let report = ScanReport {
        file_count: count as u64,
        total_bytes: 0,
        allocated_bytes: 0,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files,
        file_sizes,
        folders: vec![FolderSummary {
            path: PathBuf::new(),
            file_count: count as u64,
            logical_bytes: 0,
            allocated_bytes: 0,
            incomplete: false,
        }],
        skipped_symlinks: vec![],
        skipped_mount_points: vec![],
        errors: vec![],
    };

    let mut app = TuiApp::new(Path::new("/tmp/large"), report);
    assert_eq!(app.browse.entries.len(), count);
    // Move selection to index 50 and verify viewport scrolls cleanly.
    for _ in 0..50 {
        app.select_next();
    }
    assert_eq!(app.browse.selected, 50);

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw large list");
    let text = buffer_text(&terminal);
    // Allocated bytes descending puts file_04999 at index 0, so index 50 is file_04949.
    assert!(text.contains("> [FILE] file_04949.bin"));
    // Entry 0 (file_04999) should be scrolled out of the bounded viewport.
    assert!(!text.contains("file_04999.bin"));
}

#[test]
fn tui_search_case_insensitive_matches_folders_and_files_and_clears() {
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    use cleanlens::tui::BrowseEntry;

    let report = ScanReport {
        file_count: 3,
        total_bytes: 300,
        allocated_bytes: 12288,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files: vec![PathBuf::from("Query.txt"), PathBuf::from("other.bin")],
        file_sizes: vec![
            FileSizes {
                logical_bytes: 100,
                allocated_bytes: 4096,
            },
            FileSizes {
                logical_bytes: 100,
                allocated_bytes: 4096,
            },
        ],
        folders: vec![
            FolderSummary {
                path: PathBuf::new(),
                file_count: 3,
                logical_bytes: 300,
                allocated_bytes: 12288,
                incomplete: false,
            },
            FolderSummary {
                path: PathBuf::from("my_query_dir"),
                file_count: 1,
                logical_bytes: 100,
                allocated_bytes: 4096,
                incomplete: false,
            },
        ],
        skipped_symlinks: vec![],
        skipped_mount_points: vec![],
        errors: vec![],
    };

    let mut app = TuiApp::new(Path::new("/tmp/search"), report);
    assert_eq!(app.browse.entries.len(), 3);

    // Enter search mode and type "QUx", Backspace 'x', type "ery" (case-insensitive, includes 'q').
    app.handle_browse_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
    assert!(app.browse.search_active);
    for ch in ['Q', 'U', 'x'] {
        app.handle_browse_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
    }
    app.handle_browse_key(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
    for ch in ['e', 'r', 'y'] {
        app.handle_browse_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
    }
    assert_eq!(app.browse.search_query, "QUery");
    assert_eq!(app.browse.entries.len(), 2);
    assert!(app.browse.entries.contains(&BrowseEntry::Folder(1)));
    assert!(app.browse.entries.contains(&BrowseEntry::File(0)));

    // Enter keeps the query and exits search input mode.
    app.handle_browse_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(!app.browse.search_active);
    assert_eq!(app.browse.search_query, "QUery");

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw filtered list");
    let text = buffer_text(&terminal);
    assert!(text.contains("2 matches"));
    assert!(text.contains("my_query_dir/"));
    assert!(text.contains("Query.txt"));
    assert!(!text.contains("other.bin"));

    // Clear with 'c'.
    app.handle_browse_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE));
    assert!(app.browse.search_query.is_empty());
    assert_eq!(app.browse.entries.len(), 3);

    // Hostile query text is escaped and Esc in search mode clears without quitting.
    app.handle_browse_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
    app.set_search_query("x\u{1b}[31m");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw hostile query");
    let text = buffer_text(&terminal);
    assert!(!text.contains('\u{1b}'));
    assert!(text.contains("0 matches"));
    assert!(text.contains("(no matching entries)"));

    app.handle_browse_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(!app.browse.search_active);
    assert!(app.browse.search_query.is_empty());
    assert_eq!(app.browse.entries.len(), 3);
}

#[test]
fn tui_search_clamps_selection_sorts_and_preserves_navigation() {
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    use cleanlens::tui::BrowseEntry;

    let report = ScanReport {
        file_count: 7,
        total_bytes: 1700,
        allocated_bytes: 36864,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files: vec![
            PathBuf::from("match_log.txt"),
            PathBuf::from("match_dir/child.bin"),
            PathBuf::from("skip.txt"),
        ],
        file_sizes: vec![
            FileSizes {
                logical_bytes: 1000,
                allocated_bytes: 4096,
            },
            FileSizes {
                logical_bytes: 500,
                allocated_bytes: 16384,
            },
            FileSizes {
                logical_bytes: 200,
                allocated_bytes: 16384,
            },
        ],
        folders: vec![
            FolderSummary {
                path: PathBuf::new(),
                file_count: 7,
                logical_bytes: 1700,
                allocated_bytes: 36864,
                incomplete: false,
            },
            FolderSummary {
                path: PathBuf::from("match_dir"),
                file_count: 5,
                logical_bytes: 500,
                allocated_bytes: 16384,
                incomplete: false,
            },
        ],
        skipped_symlinks: vec![],
        skipped_mount_points: vec![],
        errors: vec![],
    };

    let mut app = TuiApp::new(Path::new("/tmp/search_sort"), report);
    app.select_next();
    app.select_next();
    assert_eq!(app.browse.selected, 2);

    // Filtering down to 2 entries must clamp selection to valid index 1.
    app.set_search_query("MATCH");
    assert_eq!(app.browse.entries.len(), 2);
    assert_eq!(app.browse.selected, 1);

    // AllocatedBytes desc -> match_dir, match_log.txt
    assert_eq!(
        app.browse.entries,
        vec![BrowseEntry::Folder(1), BrowseEntry::File(0)]
    );

    // LogicalBytes desc -> match_log.txt, match_dir
    app.handle_browse_key(KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE));
    assert_eq!(
        app.browse.entries,
        vec![BrowseEntry::File(0), BrowseEntry::Folder(1)]
    );

    // FileCount desc -> match_dir, match_log.txt
    app.handle_browse_key(KeyEvent::new(KeyCode::Char('3'), KeyModifiers::NONE));
    assert_eq!(
        app.browse.entries,
        vec![BrowseEntry::Folder(1), BrowseEntry::File(0)]
    );

    // Name asc -> match_dir, match_log.txt
    app.handle_browse_key(KeyEvent::new(KeyCode::Char('4'), KeyModifiers::NONE));
    assert_eq!(
        app.browse.entries,
        vec![BrowseEntry::Folder(1), BrowseEntry::File(0)]
    );

    // Selecting and entering the matched folder clears the query and shows its child.
    app.select_prev();
    assert_eq!(app.browse.selected, 0);
    assert!(app.enter_selected());
    assert_eq!(app.browse.current_dir, Path::new("match_dir"));
    assert!(app.browse.search_query.is_empty());
    assert_eq!(app.browse.entries, vec![BrowseEntry::File(1)]);
}

#[test]
fn tui_search_large_list_remains_bounded_in_viewport() {
    let count = 5_000usize;
    let mut files = Vec::with_capacity(count);
    let mut file_sizes = Vec::with_capacity(count);
    for i in 0..count {
        let prefix = if i % 10 == 0 { "hit" } else { "miss" };
        files.push(PathBuf::from(format!("{prefix}_{i:05}.bin")));
        file_sizes.push(FileSizes {
            logical_bytes: i as u64,
            allocated_bytes: (i as u64) * 512,
        });
    }

    let report = ScanReport {
        file_count: count as u64,
        total_bytes: 0,
        allocated_bytes: 0,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files,
        file_sizes,
        folders: vec![FolderSummary {
            path: PathBuf::new(),
            file_count: count as u64,
            logical_bytes: 0,
            allocated_bytes: 0,
            incomplete: false,
        }],
        skipped_symlinks: vec![],
        skipped_mount_points: vec![],
        errors: vec![],
    };

    let mut app = TuiApp::new(Path::new("/tmp/large_search"), report);
    app.set_search_query("HIT");
    assert_eq!(app.browse.entries.len(), 500);
    for _ in 0..40 {
        app.select_next();
    }
    assert_eq!(app.browse.selected, 40);

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw filtered large list");
    let text = buffer_text(&terminal);
    assert!(text.contains("500 matches"));
    // Highest hit is hit_04990 (index 0); index 40 is hit_04590.
    assert!(text.contains("> [FILE] hit_04590.bin"));
    assert!(!text.contains("hit_04990.bin"));
}

fn find_text_cell(terminal: &Terminal<TestBackend>, needle: &str) -> Option<(u16, u16)> {
    let buf = terminal.backend().buffer();
    for y in 0..buf.area.height {
        let mut row = String::new();
        for x in 0..buf.area.width {
            row.push_str(buf[(x, y)].symbol());
        }
        if let Some(pos) = row.find(needle) {
            return Some((row[..pos].chars().count() as u16, y));
        }
    }
    None
}

#[test]
fn tui_styles_selected_entry_and_distinguishes_folders_from_files() {
    use ratatui::style::{Color, Modifier};

    let report = ScanReport {
        file_count: 2,
        total_bytes: 200,
        allocated_bytes: 12288,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files: vec![PathBuf::from("file.txt"), PathBuf::from("sub/in.txt")],
        file_sizes: vec![
            FileSizes {
                logical_bytes: 100,
                allocated_bytes: 4096,
            },
            FileSizes {
                logical_bytes: 100,
                allocated_bytes: 8192,
            },
        ],
        folders: vec![
            FolderSummary {
                path: PathBuf::new(),
                file_count: 2,
                logical_bytes: 200,
                allocated_bytes: 12288,
                incomplete: false,
            },
            FolderSummary {
                path: PathBuf::from("sub"),
                file_count: 1,
                logical_bytes: 100,
                allocated_bytes: 8192,
                incomplete: false,
            },
        ],
        skipped_symlinks: vec![],
        skipped_mount_points: vec![],
        errors: vec![],
    };

    let app = TuiApp::new(Path::new("/tmp/style"), report);
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw styled entries");

    let buf = terminal.backend().buffer();
    let (dir_x, dir_y) = find_text_cell(&terminal, "[DIR]").expect("find [DIR]");
    let dir_cell = &buf[(dir_x, dir_y)];
    assert_eq!(dir_cell.bg, Color::DarkGray);
    assert!(dir_cell.modifier.contains(Modifier::BOLD));
    assert_eq!(dir_cell.fg, Color::White);

    let (file_x, file_y) = find_text_cell(&terminal, "[FILE]").expect("find [FILE]");
    let file_cell = &buf[(file_x, file_y)];
    assert_ne!(file_cell.bg, Color::DarkGray);
    assert!(!file_cell.modifier.contains(Modifier::BOLD));
}

#[test]
fn tui_styles_all_five_status_states() {
    use ratatui::style::{Color, Modifier};

    let make_report = |incomplete: bool| ScanReport {
        file_count: 0,
        total_bytes: 0,
        allocated_bytes: 0,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files: vec![],
        file_sizes: vec![],
        folders: vec![FolderSummary {
            path: PathBuf::new(),
            file_count: 0,
            logical_bytes: 0,
            allocated_bytes: 0,
            incomplete,
        }],
        skipped_symlinks: vec![],
        skipped_mount_points: vec![],
        errors: if incomplete {
            vec![ScanEntryError {
                path: PathBuf::from("err"),
                message: "denied".to_string(),
            }]
        } else {
            vec![]
        },
    };

    let cases = [
        (
            TuiApp::new(Path::new("/tmp/ok"), make_report(false)),
            "COMPLETE",
            Color::Green,
        ),
        (
            TuiApp::new(Path::new("/tmp/inc"), make_report(true)),
            "INCOMPLETE / PARTIAL",
            Color::Yellow,
        ),
        (
            TuiApp::scanning(Path::new("/tmp/scan")),
            "SCANNING",
            Color::Cyan,
        ),
        (
            TuiApp::cancelled(Path::new("/tmp/cancel")),
            "CANCELLED",
            Color::Magenta,
        ),
        (
            TuiApp::fatal_error(Path::new("/tmp/fatal"), "boom"),
            "FATAL ERROR",
            Color::Red,
        ),
    ];

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");
    for (app, label, expected_fg) in cases {
        terminal
            .draw(|frame| render_tui(frame, &app))
            .expect("draw state");
        let (x, y) = find_text_cell(&terminal, label).expect("find status label");
        let cell = &terminal.backend().buffer()[(x, y)];
        assert_eq!(cell.fg, expected_fg, "fg mismatch for {label}");
        assert!(
            cell.modifier.contains(Modifier::BOLD),
            "bold expected for {label}"
        );
    }
}

#[test]
fn tui_styles_search_mode_and_active_filter() {
    use ratatui::style::Color;

    let report = ScanReport {
        file_count: 1,
        total_bytes: 10,
        allocated_bytes: 4096,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files: vec![PathBuf::from("alpha.txt")],
        file_sizes: vec![FileSizes {
            logical_bytes: 10,
            allocated_bytes: 4096,
        }],
        folders: vec![FolderSummary {
            path: PathBuf::new(),
            file_count: 1,
            logical_bytes: 10,
            allocated_bytes: 4096,
            incomplete: false,
        }],
        skipped_symlinks: vec![],
        skipped_mount_points: vec![],
        errors: vec![],
    };

    let mut app = TuiApp::new(Path::new("/tmp/search_style"), report);
    app.start_search();
    app.set_search_query("alp");

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw search active");
    let (x, y) = find_text_cell(&terminal, "Filter:").expect("find Filter label");
    assert_eq!(terminal.backend().buffer()[(x, y)].fg, Color::Yellow);

    // Apply filter (search_active = false, search_query non-empty).
    app.browse.search_active = false;
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw active filter");
    let (x, y) = find_text_cell(&terminal, "Filter:").expect("find Filter label");
    assert_eq!(terminal.backend().buffer()[(x, y)].fg, Color::Cyan);
}

#[test]
fn tui_handles_narrow_terminals_without_panic() {
    let report = ScanReport {
        file_count: 1,
        total_bytes: 42,
        allocated_bytes: 4096,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files: vec![PathBuf::from("very_long_filename_for_narrow_terminal.txt")],
        file_sizes: vec![FileSizes {
            logical_bytes: 42,
            allocated_bytes: 4096,
        }],
        folders: vec![FolderSummary {
            path: PathBuf::new(),
            file_count: 1,
            logical_bytes: 42,
            allocated_bytes: 4096,
            incomplete: false,
        }],
        skipped_symlinks: vec![],
        skipped_mount_points: vec![],
        errors: vec![],
    };

    let app = TuiApp::new(Path::new("/tmp/narrow"), report);
    for (w, h) in [(30, 10), (15, 5)] {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).expect("narrow terminal");
        terminal
            .draw(|frame| render_tui(frame, &app))
            .expect("draw narrow terminal");
    }
}

#[test]
fn m10_5a_dashboard_initial_state_and_prefill_no_auto_scan() {
    use cleanlens::tui::{TuiScanState, run_tui_interactive_with_backend};
    use ratatui::crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
    use std::process::ExitCode;

    let empty_app = TuiApp::dashboard(None);
    assert!(matches!(empty_app.state, TuiScanState::Dashboard { .. }));
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("terminal");
    terminal
        .draw(|frame| render_tui(frame, &empty_app))
        .expect("draw dashboard");
    let text = buffer_text(&terminal);
    assert!(text.contains("Status: DASHBOARD"));
    assert!(text.contains("No scan has started."));
    assert!(text.contains("Read-only scan"));

    // Prefilled path stays on Dashboard until Enter is pressed.
    let prefilled = TuiApp::dashboard(Some(Path::new("/tmp/prefill")));
    assert!(matches!(
        &prefilled.state,
        TuiScanState::Dashboard { input, editing_path: false, .. } if input == "/tmp/prefill"
    ));

    // Pressing q immediately exits 0 without ever starting a scan.
    let res = run_tui_interactive_with_backend(
        Some(Path::new("/tmp/nonexistent_should_not_scan")),
        &mut terminal,
        |_| {
            Ok(Some(Event::Key(KeyEvent::new(
                KeyCode::Char('q'),
                KeyModifiers::NONE,
            ))))
        },
    );
    assert_eq!(res.expect("quit from dashboard"), ExitCode::SUCCESS);
    assert!(buffer_text(&terminal).contains("Status: DASHBOARD"));
}

#[test]
fn m10_5a_missing_path_and_symlink_root_rejected_and_confirm_revalidates() {
    use cleanlens::tui::TuiScanState;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct LocalGuard(PathBuf);
    impl Drop for LocalGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!("cl_m10_5a_{pid}_{seq}"));
    fs::create_dir(&base).expect("create temp base");
    let _guard = LocalGuard(base.clone());

    let missing = base.join("does_not_exist");
    let mut app = TuiApp::dashboard(Some(&missing));
    assert!(!app.validate_and_confirm());
    assert!(matches!(
        app.state,
        TuiScanState::Dashboard {
            validation_error: Some(_),
            ..
        }
    ));

    let real_dir = base.join("real");
    fs::create_dir(&real_dir).expect("create real dir");
    let sym_root = base.join("sym_root");
    symlink(&real_dir, &sym_root).expect("create symlink root");
    let mut app = TuiApp::dashboard(Some(&sym_root));
    assert!(!app.validate_and_confirm());
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("terminal");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw symlink error");
    assert!(buffer_text(&terminal).contains("RootIsSymlink"));

    // Valid directory moves to Confirm screen showing safety wording.
    let target = base.join("target");
    fs::create_dir(&target).expect("create target");
    let mut app = TuiApp::dashboard(Some(&target));
    assert!(app.validate_and_confirm());
    assert!(matches!(app.state, TuiScanState::Confirm { .. }));
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw confirm");
    let text = buffer_text(&terminal);
    assert!(text.contains("Status: CONFIRM"));
    assert!(text.contains("Read-Only Safety Checklist"));
    assert!(text.contains("Symlinks are not followed"));
    assert!(text.contains("Not an atomic snapshot"));

    // Replace target with symlink before confirming -> revalidation rejects!
    fs::remove_dir(&target).expect("remove target dir");
    symlink(&real_dir, &target).expect("replace target with symlink");
    let started = app.handle_confirm_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(started.is_none());
    assert!(matches!(
        app.state,
        TuiScanState::Dashboard {
            validation_error: Some(_),
            ..
        }
    ));
}

#[test]
fn m10_5a_live_progress_partial_cancelled_and_fatal_rendering() {
    use cleanlens::scanner::{ScanError, ScanOutcome, ScanProgress, ScanProgressState};
    use std::time::Duration;

    let snap = ScanProgress {
        state: ScanProgressState::Scanning,
        files_observed: 42,
        logical_bytes_observed: 1234,
        allocated_bytes_observed: 8192,
        skipped_symlinks: 3,
        skipped_mount_points: 1,
        errors: 2,
        elapsed: Duration::from_millis(1250),
        saturated: true,
    };

    let mut app = TuiApp::scanning(Path::new("/tmp/live"));
    app.live_progress = Some(snap);
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("terminal");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw live progress");
    let text = buffer_text(&terminal);
    assert!(text.contains("Files found so far (pre-dedup): 42"));
    assert!(text.contains("Skipped Entries & Errors"));
    assert!(text.contains("Logical bytes found so far (est.): 1234 B"));
    assert!(text.contains("Allocated bytes found so far (est.): 8192 B"));
    assert!(text.contains("Skipped symlinks: 3 | Skipped mounts: 1 | Errors: 2"));
    assert!(text.contains("no percentage or ETA"));
    assert!(text.contains("repeated hard links"));
    assert!(text.contains("saturated at u64::MAX"));
    assert!(!text.contains('%'));

    // Cancelled partial snapshot.
    let partial = ScanProgress {
        state: ScanProgressState::Cancelled,
        ..snap
    };
    app.apply_scan_outcome(ScanOutcome::Cancelled { partial });
    assert!(app.report().is_none());
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw cancelled partial");
    let text = buffer_text(&terminal);
    assert!(text.contains("Status: CANCELLED / PARTIAL"));
    assert!(text.contains("Files found so far (pre-dedup): 42"));
    assert!(text.contains("Skipped Entries & Errors"));

    // Fatal error with partial progress.
    let failed_partial = ScanProgress {
        state: ScanProgressState::Failed,
        ..snap
    };
    let err = app.apply_scan_outcome(ScanOutcome::Failed {
        error: ScanError::Io {
            path: PathBuf::from("/tmp/live"),
            message: "boom".to_string(),
        },
        partial: failed_partial,
    });
    assert!(err.is_some());
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw fatal partial");
    let text = buffer_text(&terminal);
    assert!(text.contains("Status: FATAL ERROR"));
    assert!(text.contains("Files found so far (pre-dedup): 42"));
    assert!(text.contains("Skipped Entries & Errors"));
}

#[test]
fn m10_5a_narrow_terminals_render_new_states_without_panic() {
    use cleanlens::tui::TuiScanState;

    let states = [
        TuiApp::dashboard(Some(Path::new("/tmp/very/long/path/for/narrow/terminal"))),
        TuiApp {
            root: "/tmp/confirm".to_string(),
            state: TuiScanState::Confirm {
                root: PathBuf::from("/tmp/confirm"),
            },
            browse: Default::default(),
            results_view: cleanlens::tui::ResultsView::Browse,
            largest_folder_indices: Vec::new(),
            largest_selected: 0,
            file_types: Ok(Vec::new()),
            file_types_selected: 0,
            live_progress: None,
            partial_progress: None,
            compare: Default::default(),
            save: Default::default(),
            dir_picker: None,
            pending_identity: None,
            show_help: false,
        },
        TuiApp::scanning(Path::new("/tmp/scan")),
        TuiApp::cancelled(Path::new("/tmp/cancel")),
    ];

    for app in states {
        for (w, h) in [(30, 10), (15, 5)] {
            let mut terminal = Terminal::new(TestBackend::new(w, h)).expect("narrow terminal");
            terminal
                .draw(|frame| render_tui(frame, &app))
                .expect("draw narrow state");
        }
    }
}

#[test]
fn m10_5b_largest_folders_ranking_ties_and_nested_warning() {
    use cleanlens::tui::ResultsView;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    let report = ScanReport {
        file_count: 4,
        total_bytes: 900,
        allocated_bytes: 28672,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files: vec![
            PathBuf::from("big/a.bin"),
            PathBuf::from("alpha/x.bin"),
            PathBuf::from("beta/y.bin"),
        ],
        file_sizes: vec![
            FileSizes {
                logical_bytes: 500,
                allocated_bytes: 16384,
            },
            FileSizes {
                logical_bytes: 200,
                allocated_bytes: 4096,
            },
            FileSizes {
                logical_bytes: 200,
                allocated_bytes: 4096,
            },
        ],
        folders: vec![
            FolderSummary {
                path: PathBuf::from("beta"),
                file_count: 1,
                logical_bytes: 200,
                allocated_bytes: 4096,
                incomplete: false,
            },
            FolderSummary {
                path: PathBuf::from("big"),
                file_count: 1,
                logical_bytes: 500,
                allocated_bytes: 16384,
                incomplete: false,
            },
            FolderSummary {
                path: PathBuf::new(),
                file_count: 4,
                logical_bytes: 900,
                allocated_bytes: 28672,
                incomplete: false,
            },
            FolderSummary {
                path: PathBuf::from("alpha"),
                file_count: 1,
                logical_bytes: 200,
                allocated_bytes: 4096,
                incomplete: false,
            },
        ],
        skipped_symlinks: vec![],
        skipped_mount_points: vec![],
        errors: vec![],
    };

    let mut app = TuiApp::new(Path::new("/"), report);
    app.handle_browse_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
    assert_eq!(app.results_view, ResultsView::LargestFolders);

    let ordered: Vec<&Path> = app
        .largest_folder_indices
        .iter()
        .map(|&i| app.report().unwrap().folders[i].path.as_path())
        .collect();
    assert_eq!(
        ordered,
        vec![
            Path::new(""),
            Path::new("big"),
            Path::new("alpha"),
            Path::new("beta"),
        ]
    );

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("terminal");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw largest folders");
    let text = buffer_text(&terminal);
    assert!(text.contains("Folder totals are nested; do not add rows together."));

    // Move to "big" and press Enter -> opens "big" in Browse view.
    app.handle_browse_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    app.handle_browse_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(app.results_view, ResultsView::Browse);
    assert_eq!(app.browse.current_dir, Path::new("big"));
}

#[test]
fn m10_5b_explanations_confirmed_likely_unknown_and_incomplete() {
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    let report = ScanReport {
        file_count: 0,
        total_bytes: 0,
        allocated_bytes: 0,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files: vec![],
        file_sizes: vec![],
        folders: vec![
            FolderSummary {
                path: PathBuf::from("etc"),
                file_count: 0,
                logical_bytes: 0,
                allocated_bytes: 0,
                incomplete: false,
            },
            FolderSummary {
                path: PathBuf::from("home/alice"),
                file_count: 0,
                logical_bytes: 0,
                allocated_bytes: 0,
                incomplete: false,
            },
            FolderSummary {
                path: PathBuf::from("mystery"),
                file_count: 0,
                logical_bytes: 0,
                allocated_bytes: 0,
                incomplete: true,
            },
        ],
        skipped_symlinks: vec![],
        skipped_mount_points: vec![],
        errors: vec![ScanEntryError {
            path: PathBuf::from("mystery/err"),
            message: "denied".to_string(),
        }],
    };

    let mut app = TuiApp::new(Path::new("/"), report);
    app.toggle_results_view();
    let mut terminal = Terminal::new(TestBackend::new(120, 32)).expect("terminal");

    // etc -> Confirmed (appears exactly once, no duplicate badge)
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw etc");
    let etc_text = buffer_text(&terminal);
    assert_eq!(etc_text.matches("[Confirmed]").count(), 1);
    assert!(!etc_text.to_lowercase().contains("reclaimable"));

    // home/alice -> Likely
    app.handle_browse_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw home/alice");
    assert!(buffer_text(&terminal).contains("[Likely]"));

    // mystery (incomplete) -> Unknown + incomplete uncertainty
    app.handle_browse_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw mystery");
    let myst_text = buffer_text(&terminal);
    assert!(myst_text.contains("[Unknown]"));
    assert!(myst_text.contains("incomplete"));
}

#[test]
fn m10_5b_empty_folders_return_to_dashboard_and_narrow_render() {
    use cleanlens::scanner::{ScanOutcome, ScanProgress, ScanProgressState};
    use cleanlens::tui::TuiScanState;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::time::Duration;

    let empty = ScanReport {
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

    let mut app = TuiApp::new(Path::new("/tmp/empty"), empty);
    app.toggle_results_view();
    for (w, h) in [(100, 30), (30, 10), (15, 5)] {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).expect("terminal");
        terminal
            .draw(|frame| render_tui(frame, &app))
            .expect("draw empty largest folders");
        if w == 100 {
            assert!(buffer_text(&terminal).contains("(folder summaries unavailable)"));
        }
    }

    // Pressing 'd' returns to Dashboard without auto-scanning.
    app.handle_browse_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));
    assert!(matches!(app.state, TuiScanState::Dashboard { .. }));
    assert!(app.report().is_none());

    // Cancelled partial outcome never becomes a complete Results report.
    let partial = ScanProgress {
        state: ScanProgressState::Cancelled,
        files_observed: 3,
        logical_bytes_observed: 30,
        allocated_bytes_observed: 4096,
        skipped_symlinks: 0,
        skipped_mount_points: 0,
        errors: 0,
        elapsed: Duration::from_millis(100),
        saturated: false,
    };
    app.apply_scan_outcome(ScanOutcome::Cancelled { partial });
    assert!(app.report().is_none());
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("terminal");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw cancelled");
    assert!(buffer_text(&terminal).contains("CANCELLED / PARTIAL"));
}

#[test]
fn m10_5p_largest_folders_logical_tie_breaker_and_path_order() {
    let report = ScanReport {
        file_count: 3,
        total_bytes: 900,
        allocated_bytes: 12288,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files: vec![],
        file_sizes: vec![],
        folders: vec![
            FolderSummary {
                path: PathBuf::from("z_small_log"),
                file_count: 1,
                logical_bytes: 100,
                allocated_bytes: 4096,
                incomplete: false,
            },
            FolderSummary {
                path: PathBuf::from("b_big_log"),
                file_count: 1,
                logical_bytes: 500,
                allocated_bytes: 4096,
                incomplete: false,
            },
            FolderSummary {
                path: PathBuf::from("a_big_log"),
                file_count: 1,
                logical_bytes: 500,
                allocated_bytes: 4096,
                incomplete: false,
            },
        ],
        skipped_symlinks: vec![],
        skipped_mount_points: vec![],
        errors: vec![],
    };

    let app = TuiApp::new(Path::new("/tmp/ties"), report);
    let ordered: Vec<&Path> = app
        .largest_folder_indices
        .iter()
        .map(|&i| app.report().unwrap().folders[i].path.as_path())
        .collect();
    // Same allocated_bytes (4096): logical_bytes desc (500 before 100), then path asc.
    assert_eq!(
        ordered,
        vec![
            Path::new("a_big_log"),
            Path::new("b_big_log"),
            Path::new("z_small_log"),
        ]
    );
}

#[test]
fn m10_5p_tab_toggles_non_empty_largest_folders_and_d_cleans_up() {
    use cleanlens::scanner::{ScanProgress, ScanProgressState};
    use cleanlens::tui::{ResultsView, TuiScanState};
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::time::Duration;

    let report = ScanReport {
        file_count: 2,
        total_bytes: 200,
        allocated_bytes: 8192,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files: vec![PathBuf::from("sub/a.txt"), PathBuf::from("b.txt")],
        file_sizes: vec![
            FileSizes {
                logical_bytes: 100,
                allocated_bytes: 4096,
            },
            FileSizes {
                logical_bytes: 100,
                allocated_bytes: 4096,
            },
        ],
        folders: vec![
            FolderSummary {
                path: PathBuf::new(),
                file_count: 2,
                logical_bytes: 200,
                allocated_bytes: 8192,
                incomplete: false,
            },
            FolderSummary {
                path: PathBuf::from("sub"),
                file_count: 1,
                logical_bytes: 100,
                allocated_bytes: 4096,
                incomplete: false,
            },
        ],
        skipped_symlinks: vec![],
        skipped_mount_points: vec![],
        errors: vec![],
    };

    let mut app = TuiApp::new(Path::new("/tmp/nav_tab"), report);
    app.live_progress = Some(ScanProgress {
        state: ScanProgressState::Completed,
        files_observed: 2,
        logical_bytes_observed: 200,
        allocated_bytes_observed: 8192,
        skipped_symlinks: 0,
        skipped_mount_points: 0,
        errors: 0,
        elapsed: Duration::from_millis(10),
        saturated: false,
    });

    // Tab switches to non-empty LargestFolders view.
    app.handle_browse_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
    assert_eq!(app.results_view, ResultsView::LargestFolders);
    assert_eq!(app.largest_folder_indices.len(), 2);

    // Move selection in LargestFolders, then press 'd' to return to Dashboard.
    app.handle_browse_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    assert_eq!(app.largest_selected, 1);
    app.handle_browse_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));

    assert!(matches!(app.state, TuiScanState::Dashboard { .. }));
    assert!(app.report().is_none());
    assert_eq!(app.results_view, ResultsView::Browse);
    assert!(app.largest_folder_indices.is_empty());
    assert_eq!(app.largest_selected, 0);
    assert!(app.browse.entries.is_empty());
    assert!(app.live_progress.is_none());
    assert!(app.partial_progress.is_none());
}

fn write_v2_report_json(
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
    std::fs::write(path, json).expect("write v2 report json");
}

fn write_v1_report_json(path: &Path, root: &str, files: &[&str]) {
    let files_json: Vec<String> = files.iter().map(|p| format!("\"{p}\"")).collect();
    let json = format!(
        r#"{{
  "schema_version": 1,
  "root": "{root}",
  "incomplete": false,
  "file_count": {},
  "total_bytes": 100,
  "allocated_bytes": 4096,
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
    std::fs::write(path, json).expect("write v1 report json");
}

#[test]
fn m10_6_dashboard_c_opens_compare_and_d_cleans_up() {
    use cleanlens::tui::TuiScanState;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    let mut app = TuiApp::dashboard(Some(Path::new("/tmp/root")));
    app.handle_dashboard_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE));
    assert!(matches!(app.state, TuiScanState::CompareInput));
    assert!(app.report().is_none());

    app.compare.baseline_input = "/tmp/a.json".to_string();
    app.compare.current_input = "/tmp/b.json".to_string();
    app.compare.editing = false;
    app.handle_compare_input_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));
    assert!(matches!(app.state, TuiScanState::Dashboard { .. }));
    assert!(app.compare.baseline_input.is_empty());
    assert!(app.compare.current_input.is_empty());
    assert!(app.compare.diff.is_none());
}

#[test]
fn m10_6_v2_comparison_filters_and_uncertain_exclusion() {
    use cleanlens::tui::{CompareFilter, TuiScanState};
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct LocalGuard(PathBuf);
    impl Drop for LocalGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!("cl_m10_6_v2_{pid}_{seq}"));
    fs::create_dir(&base).expect("create temp base");
    let _guard = LocalGuard(base.clone());

    let p1 = base.join("base.json");
    let p2 = base.join("cur.json");
    // Baseline is complete; current is incomplete -> removed_maybe becomes NotObservedInCurrent.
    write_v2_report_json(
        &p1,
        "/tmp/cmp",
        false,
        &[
            ("", 3, 300, 16384, false),
            ("shrank", 1, 200, 12288, false),
            ("missing_cur", 1, 50, 2048, false),
            ("same", 1, 50, 2048, false),
        ],
        &[
            ("shrank/a", 200, 12288),
            ("missing_cur/b", 50, 2048),
            ("same/c", 50, 2048),
        ],
    );
    write_v2_report_json(
        &p2,
        "/tmp/cmp",
        true,
        &[
            ("", 3, 250, 8192, true),
            ("shrank", 1, 50, 2048, false),
            ("grew", 1, 150, 4096, false),
            ("same", 1, 50, 2048, false),
        ],
        &[
            ("shrank/a", 50, 2048),
            ("grew/d", 150, 4096),
            ("same/c", 50, 2048),
        ],
    );

    let mut app = TuiApp::dashboard(None);
    app.open_compare();
    app.compare.baseline_input = p1.to_string_lossy().into_owned();
    app.compare.current_input = p2.to_string_lossy().into_owned();
    assert!(app.load_comparison());
    assert!(matches!(app.state, TuiScanState::CompareResults));
    assert_eq!(app.compare.filter, CompareFilter::ChangesOnly);

    let mut terminal = Terminal::new(TestBackend::new(110, 32)).expect("terminal");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw compare results");
    let text = buffer_text(&terminal);
    assert!(text.contains("Status: COMPARE"));
    assert!(text.contains("WARNING: COMPARISON INVOLVES INCOMPLETE SCAN(S)"));
    assert!(text.contains("Folder totals are nested; do not add rows together."));
    assert!(text.contains("[NOT OBSERVED] missing_cur: delta unknown"));
    assert!(!text.contains("[Removed] missing_cur"));

    // Verify filter cycle: Growing -> Shrinking -> Uncertain -> All -> ChangesOnly
    app.handle_compare_results_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
    assert_eq!(app.compare.filter, CompareFilter::Growing);
    {
        let folders = app
            .compare
            .diff
            .as_ref()
            .unwrap()
            .folder_diffs
            .as_ref()
            .unwrap();
        assert!(
            app.compare
                .visible_indices
                .iter()
                .all(|&i| folders[i].is_growing())
        );
        assert!(
            app.compare
                .visible_indices
                .iter()
                .all(|&i| folders[i].path != "missing_cur")
        );
    }

    app.handle_compare_results_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
    assert_eq!(app.compare.filter, CompareFilter::Shrinking);
    {
        let folders = app
            .compare
            .diff
            .as_ref()
            .unwrap()
            .folder_diffs
            .as_ref()
            .unwrap();
        assert!(
            app.compare
                .visible_indices
                .iter()
                .all(|&i| folders[i].is_shrinking())
        );
    }

    app.handle_compare_results_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
    assert_eq!(app.compare.filter, CompareFilter::Uncertain);
    {
        let folders = app
            .compare
            .diff
            .as_ref()
            .unwrap()
            .folder_diffs
            .as_ref()
            .unwrap();
        assert_eq!(app.compare.visible_indices.len(), 1);
        assert_eq!(folders[app.compare.visible_indices[0]].path, "missing_cur");
    }

    app.handle_compare_results_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
    assert_eq!(app.compare.filter, CompareFilter::All);
    {
        let folders = app
            .compare
            .diff
            .as_ref()
            .unwrap()
            .folder_diffs
            .as_ref()
            .unwrap();
        assert_eq!(app.compare.visible_indices.len(), folders.len());
    }
}

#[test]
fn m10_6_v1_combinations_and_error_cases_and_narrow_render() {
    use cleanlens::tui::TuiScanState;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct LocalGuard(PathBuf);
    impl Drop for LocalGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!("cl_m10_6_v1_{pid}_{seq}"));
    fs::create_dir(&base).expect("create temp base");
    let _guard = LocalGuard(base.clone());

    let v1 = base.join("v1.json");
    let v2 = base.join("v2.json");
    let v2_other_root = base.join("v2_other.json");
    let bad = base.join("bad.json");
    let sym = base.join("sym.json");
    write_v1_report_json(&v1, "/tmp/r", &["a.txt"]);
    write_v2_report_json(
        &v2,
        "/tmp/r",
        false,
        &[("", 1, 100, 4096, false)],
        &[("a.txt", 100, 4096)],
    );
    write_v2_report_json(
        &v2_other_root,
        "/tmp/other",
        false,
        &[("", 1, 100, 4096, false)],
        &[("a.txt", 100, 4096)],
    );
    fs::write(&bad, b"{not json").expect("write bad json");
    symlink(&v1, &sym).expect("symlink report");

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("terminal");

    // V1/V1, V1/V2, V2/V1 all show folder comparison unavailable.
    for (a, b) in [(&v1, &v1), (&v1, &v2), (&v2, &v1)] {
        let mut app = TuiApp::dashboard(None);
        app.open_compare();
        app.compare.baseline_input = a.to_string_lossy().into_owned();
        app.compare.current_input = b.to_string_lossy().into_owned();
        assert!(app.load_comparison());
        terminal
            .draw(|frame| render_tui(frame, &app))
            .expect("draw v1 combo");
        assert!(buffer_text(&terminal).contains("Folder comparison unavailable"));
    }

    // Error cases: missing, malformed, symlink, mismatched root, hostile path escaped.
    for (a, b) in [
        (base.join("missing\x1b[31m.json"), v1.clone()),
        (bad.clone(), v1.clone()),
        (sym.clone(), v1.clone()),
        (v2.clone(), v2_other_root.clone()),
    ] {
        let mut app = TuiApp::dashboard(None);
        app.open_compare();
        app.compare.baseline_input = a.to_string_lossy().into_owned();
        app.compare.current_input = b.to_string_lossy().into_owned();
        assert!(!app.load_comparison());
        assert!(matches!(app.state, TuiScanState::CompareInput));
        assert!(app.compare.error.is_some());
        terminal
            .draw(|frame| render_tui(frame, &app))
            .expect("draw compare error");
        assert!(!buffer_text(&terminal).contains('\x1b'));
    }

    // Narrow terminals render both CompareInput and CompareResults without panicking.
    let mut app = TuiApp::dashboard(None);
    app.open_compare();
    for (w, h) in [(30, 10), (15, 5)] {
        let mut narrow = Terminal::new(TestBackend::new(w, h)).expect("narrow terminal");
        narrow
            .draw(|frame| render_tui(frame, &app))
            .expect("draw narrow compare input");
    }
    app.compare.baseline_input = v1.to_string_lossy().into_owned();
    app.compare.current_input = v2.to_string_lossy().into_owned();
    assert!(app.load_comparison());
    for (w, h) in [(30, 10), (15, 5)] {
        let mut narrow = Terminal::new(TestBackend::new(w, h)).expect("narrow terminal");
        narrow
            .draw(|frame| render_tui(frame, &app))
            .expect("draw narrow compare results");
    }
}

#[test]
fn m10_6_complete_added_removed_all_filters_clamping_and_truncation() {
    use cleanlens::tui::{CompareFilter, TuiScanState};
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct LocalGuard(PathBuf);
    impl Drop for LocalGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!("cl_m10_6_complete_{pid}_{seq}"));
    fs::create_dir(&base).expect("create temp base");
    let _guard = LocalGuard(base.clone());

    let p1 = base.join("base.json");
    let p2 = base.join("cur.json");
    // Complete vs complete: confirmed Removed ("gone"), confirmed Added ("newdir"),
    // Changed ("grew" and "shrank"), Unchanged ("same"). Also 4 removed / 4 added files.
    write_v2_report_json(
        &p1,
        "/tmp/cmp2",
        false,
        &[
            ("", 6, 300, 16384, false),
            ("gone", 4, 200, 8192, false),
            ("shrank", 1, 80, 4096, false),
            ("same", 1, 20, 4096, false),
        ],
        &[
            ("gone/r1", 50, 2048),
            ("gone/r2", 50, 2048),
            ("gone/r3", 50, 2048),
            ("gone/r4", 50, 2048),
            ("shrank/s", 80, 4096),
            ("same/u", 20, 4096),
        ],
    );
    write_v2_report_json(
        &p2,
        "/tmp/cmp2",
        false,
        &[
            ("", 6, 260, 20480, false),
            ("newdir", 4, 200, 12288, false),
            ("shrank", 1, 40, 4096, false),
            ("same", 1, 20, 4096, false),
        ],
        &[
            ("newdir/a1", 50, 2048),
            ("newdir/a2", 50, 2048),
            ("newdir/a3", 50, 2048),
            ("newdir/a4", 50, 6144),
            ("shrank/s", 40, 4096),
            ("same/u", 20, 4096),
        ],
    );

    let mut app = TuiApp::dashboard(None);
    app.open_compare();
    app.compare.baseline_input = p1.to_string_lossy().into_owned();
    app.compare.current_input = p2.to_string_lossy().into_owned();
    assert!(app.load_comparison());
    assert!(matches!(app.state, TuiScanState::CompareResults));

    let mut terminal = Terminal::new(TestBackend::new(110, 36)).expect("terminal");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw complete compare");
    let text = buffer_text(&terminal);
    assert!(text.contains("Comparison Details"), "screen:\n{text}");
    assert!(
        !text.contains("Skipped Entries & Errors"),
        "screen:\n{text}"
    );
    assert!(text.contains("[Added] newdir"), "screen:\n{text}");
    assert!(text.contains("[Removed] gone"), "screen:\n{text}");
    assert!(!text.contains("[Unchanged] same"), "screen:\n{text}");
    assert!(text.contains("(+2 more added)"), "screen:\n{text}");
    assert!(text.contains("(+2 more removed)"), "screen:\n{text}");

    // Move to All, select last item, verify clamping when cycling back to Uncertain (empty).
    for _ in 0..4 {
        app.handle_compare_results_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
    }
    assert_eq!(app.compare.filter, CompareFilter::All);
    let all_len = app.compare.visible_indices.len();
    assert_eq!(all_len, 5); // "", newdir, gone, shrank, same
    for _ in 0..10 {
        app.handle_compare_results_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    }
    assert_eq!(app.compare.selected, all_len - 1);

    // Cycle back to ChangesOnly -> Growing -> Shrinking -> Uncertain (0 items).
    app.handle_compare_results_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
    assert_eq!(app.compare.filter, CompareFilter::ChangesOnly);
    assert_eq!(app.compare.visible_indices.len(), 4);
    assert!(app.compare.selected < app.compare.visible_indices.len());

    app.handle_compare_results_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
    assert_eq!(app.compare.filter, CompareFilter::Growing);
    assert!(app.compare.selected < app.compare.visible_indices.len());

    app.handle_compare_results_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
    assert_eq!(app.compare.filter, CompareFilter::Shrinking);
    assert!(app.compare.selected < app.compare.visible_indices.len());

    app.handle_compare_results_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
    assert_eq!(app.compare.filter, CompareFilter::Uncertain);
    assert_eq!(app.compare.visible_indices.len(), 0);
    assert_eq!(app.compare.selected, 0);

    // Short terminal viewport renders cleanly without panicking.
    let mut short = Terminal::new(TestBackend::new(80, 12)).expect("short terminal");
    short
        .draw(|frame| render_tui(frame, &app))
        .expect("draw short compare");
}

#[test]
fn m10_6_not_observed_in_baseline_bidi_escaping_and_error_recovery() {
    use cleanlens::tui::{CompareFilter, TuiScanState};
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct LocalGuard(PathBuf);
    impl Drop for LocalGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!("cl_m10_6_unc_{pid}_{seq}"));
    fs::create_dir(&base).expect("create temp base");
    let _guard = LocalGuard(base.clone());

    let p1 = base.join("base_inc.json");
    let p2 = base.join("cur_ok.json");
    let bidi_name = "dir\u{202e}txt\u{2066}x\u{2069}";
    // Baseline is incomplete; current is complete -> new folder becomes NotObservedInBaseline.
    write_v2_report_json(
        &p1,
        "/tmp/bidi",
        true,
        &[("", 1, 50, 4096, true)],
        &[("keep/a", 50, 4096)],
    );
    write_v2_report_json(
        &p2,
        "/tmp/bidi",
        false,
        &[("", 2, 100, 8192, false), (bidi_name, 1, 50, 4096, false)],
        &[("keep/a", 50, 4096), (&format!("{bidi_name}/f"), 50, 4096)],
    );

    let mut app = TuiApp::dashboard(None);
    app.open_compare();
    app.compare.baseline_input = p1.to_string_lossy().into_owned();
    app.compare.current_input = p2.to_string_lossy().into_owned();
    assert!(app.load_comparison());
    assert!(matches!(app.state, TuiScanState::CompareResults));

    let mut terminal = Terminal::new(TestBackend::new(120, 28)).expect("terminal");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw uncertain baseline");
    let text = buffer_text(&terminal);
    assert!(text.contains("[NOT OBSERVED IN BASELINE]"));
    assert!(!text.contains("[Added] dir"));
    // Bidi override/isolate chars must be escaped, never rendered raw.
    assert!(!text.contains('\u{202e}'));
    assert!(!text.contains('\u{2066}'));
    assert!(!text.contains('\u{2069}'));

    // Uncertain filter includes NotObservedInBaseline.
    app.compare.filter = CompareFilter::Uncertain;
    app.compare.rebuild_visible();
    assert_eq!(app.compare.visible_indices.len(), 1);

    // CompareResults -> 'e' -> CompareInput preserves both paths.
    app.handle_compare_results_key(KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE));
    assert!(matches!(app.state, TuiScanState::CompareInput));
    assert_eq!(app.compare.baseline_input, p1.to_string_lossy());
    assert_eq!(app.compare.current_input, p2.to_string_lossy());

    // Failed load clears stale diff while preserving both paths.
    let bad_path = base.join("does_not_exist.json");
    app.compare.current_input = bad_path.to_string_lossy().into_owned();
    assert!(!app.load_comparison());
    assert!(matches!(app.state, TuiScanState::CompareInput));
    assert!(app.compare.diff.is_none());
    assert!(app.compare.visible_indices.is_empty());
    assert_eq!(app.compare.baseline_input, p1.to_string_lossy());
    assert_eq!(app.compare.current_input, bad_path.to_string_lossy());

    // Fixing the path and pressing Enter succeeds cleanly.
    app.compare.current_input = p2.to_string_lossy().into_owned();
    app.handle_compare_input_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(matches!(app.state, TuiScanState::CompareResults));
    assert!(app.compare.diff.is_some());
    assert!(app.compare.error.is_none());
}

#[test]
fn m10_6_ctrl_c_exits_from_compare_input_while_editing() {
    use cleanlens::tui::run_tui_interactive_with_backend;
    use ratatui::crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
    use std::process::ExitCode;

    let mut events = vec![
        Event::Key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE)),
        Event::Key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
    ]
    .into_iter();
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("terminal");
    let result =
        run_tui_interactive_with_backend(None, &mut terminal, |_timeout| Ok(events.next()));
    assert_eq!(result.expect("ctrl-c exits cleanly"), ExitCode::SUCCESS);
}

#[test]
fn m11_2_file_types_view_cycling_sorting_navigation_and_caveats() {
    use cleanlens::tui::ResultsView;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    let report = ScanReport {
        file_count: 3,
        total_bytes: 1_200,
        allocated_bytes: 20_480,
        deduplicated_hard_links: 1,
        largest_files: vec![],
        files: vec![
            PathBuf::from("a.tar.gz"),
            PathBuf::from("b.rs"),
            PathBuf::from("c.rs"),
        ],
        file_sizes: vec![
            FileSizes {
                logical_bytes: 500,
                allocated_bytes: 12_288,
            },
            FileSizes {
                logical_bytes: 300,
                allocated_bytes: 4_096,
            },
            FileSizes {
                logical_bytes: 400,
                allocated_bytes: 4_096,
            },
        ],
        folders: vec![],
        skipped_symlinks: vec![],
        skipped_mount_points: vec![],
        errors: vec![],
    };

    let mut app = TuiApp::new(Path::new("/tmp/m11"), report);
    assert_eq!(app.results_view, ResultsView::Browse);

    // Cycle Browse -> LargestFolders -> FileTypes -> Browse with 'f' and Tab.
    app.handle_browse_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
    assert_eq!(app.results_view, ResultsView::LargestFolders);
    app.handle_browse_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
    assert_eq!(app.results_view, ResultsView::FileTypes);
    assert!(app.selected_folder().is_none());

    let mut terminal = Terminal::new(TestBackend::new(110, 30)).expect("terminal");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw file types");
    let text = buffer_text(&terminal);
    assert!(text.contains("File Types (2)"));
    assert!(text.contains("hard links attributed to first path"));
    assert!(text.contains(".tar.gz | files: 1 | alloc: 12288 B | log: 500 B"));
    assert!(text.contains(".rs | files: 2 | alloc: 8192 B | log: 700 B"));
    // .tar.gz (12288) appears before .rs (8192)
    assert!(text.find(".tar.gz").unwrap() < text.find(".rs").unwrap());

    // Bounded Up/Down and j/k navigation.
    app.handle_browse_key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
    assert_eq!(app.file_types_selected, 0);
    app.handle_browse_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
    assert_eq!(app.file_types_selected, 1);
    app.handle_browse_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    assert_eq!(app.file_types_selected, 1);
    app.handle_browse_key(KeyEvent::new(KeyCode::Char('k'), KeyModifiers::NONE));
    assert_eq!(app.file_types_selected, 0);

    // Cycle back to Browse.
    app.handle_browse_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
    assert_eq!(app.results_view, ResultsView::Browse);
}

#[test]
fn m11_2_file_types_empty_error_incomplete_and_narrow_render() {
    use cleanlens::tui::ResultsView;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    // Empty complete report.
    let empty = ScanReport {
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
    let mut app = TuiApp::new(Path::new("/tmp/empty"), empty);
    app.results_view = ResultsView::FileTypes;
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("terminal");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw empty file types");
    assert!(buffer_text(&terminal).contains("(no files in distribution)"));

    // Aggregation error (mismatched lengths) renders explicit unavailable message.
    let bad = ScanReport {
        file_count: 1,
        total_bytes: 10,
        allocated_bytes: 4096,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files: vec![PathBuf::from("a.rs")],
        file_sizes: vec![],
        folders: vec![],
        skipped_symlinks: vec![],
        skipped_mount_points: vec![],
        errors: vec![],
    };
    let mut bad_app = TuiApp::new(Path::new("/tmp/bad"), bad);
    assert!(bad_app.file_types.is_err());
    bad_app.results_view = ResultsView::FileTypes;
    terminal
        .draw(|frame| render_tui(frame, &bad_app))
        .expect("draw error file types");
    assert!(buffer_text(&terminal).contains("Unavailable:"));

    // Incomplete scan shows PARTIAL DISTRIBUTION banner and narrow/short terminals render safely.
    let inc = ScanReport {
        file_count: 1,
        total_bytes: 10,
        allocated_bytes: 4096,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files: vec![PathBuf::from("a.rs")],
        file_sizes: vec![FileSizes {
            logical_bytes: 10,
            allocated_bytes: 4096,
        }],
        folders: vec![],
        skipped_symlinks: vec![],
        skipped_mount_points: vec![],
        errors: vec![ScanEntryError {
            path: PathBuf::from("x"),
            message: "denied".to_string(),
        }],
    };
    let mut inc_app = TuiApp::new(Path::new("/tmp/inc"), inc);
    inc_app.results_view = ResultsView::FileTypes;
    terminal
        .draw(|frame| render_tui(frame, &inc_app))
        .expect("draw incomplete file types");
    assert!(buffer_text(&terminal).contains("PARTIAL DISTRIBUTION"));

    for (w, h) in [(30, 10), (15, 5)] {
        let mut narrow = Terminal::new(TestBackend::new(w, h)).expect("narrow terminal");
        narrow
            .draw(|frame| render_tui(frame, &inc_app))
            .expect("draw narrow file types");
    }

    // Pressing 'd' returns to Dashboard and clears file_types state.
    inc_app.handle_browse_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));
    assert!(inc_app.file_types.as_ref().unwrap().is_empty());
    assert_eq!(inc_app.file_types_selected, 0);
}

#[test]
fn m13_2_save_report_confirm_cancel_rejections_and_recovery() {
    use cleanlens::report::read_report_file;
    use cleanlens::tui::SavePhase;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct LocalGuard(PathBuf);
    impl Drop for LocalGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!("cl_m13_2_save_{pid}_{seq}"));
    let scan_root = base.join("root");
    fs::create_dir_all(&scan_root).expect("create temp dirs");
    let _guard = LocalGuard(base.clone());

    let existing = base.join("existing.json");
    fs::write(&existing, b"keep-me").expect("write existing file");
    let out_file = base.join("saved.json");
    let inside_file = scan_root.join("inside.json");

    let report = ScanReport {
        file_count: 1,
        total_bytes: 12,
        allocated_bytes: 4096,
        deduplicated_hard_links: 0,
        largest_files: vec![],
        files: vec![PathBuf::from("a.txt")],
        file_sizes: vec![FileSizes {
            logical_bytes: 12,
            allocated_bytes: 4096,
        }],
        folders: vec![FolderSummary {
            path: PathBuf::new(),
            file_count: 1,
            logical_bytes: 12,
            allocated_bytes: 4096,
            incomplete: false,
        }],
        skipped_symlinks: vec![],
        skipped_mount_points: vec![],
        errors: vec![],
    };

    let mut app = TuiApp::new(&scan_root, report);
    let mut terminal = Terminal::new(TestBackend::new(110, 32)).expect("terminal");

    // 1. Open save prompt with 'w', cancel with Esc -> no file written, Results preserved.
    app.handle_browse_key(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::NONE));
    assert_eq!(app.save.phase, SavePhase::Input);
    app.handle_browse_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert_eq!(app.save.phase, SavePhase::Inactive);
    assert!(app.report().is_some());

    // 2. Inside-root path is rejected before confirmation.
    app.handle_browse_key(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::NONE));
    app.save.input = inside_file.to_string_lossy().into_owned();
    app.handle_browse_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(app.save.phase, SavePhase::Input);
    assert!(
        app.save
            .error
            .as_deref()
            .unwrap_or("")
            .contains("Output path rejected")
    );
    assert!(!inside_file.exists());
    assert!(app.report().is_some());

    // 3. Existing destination passes outside-root check -> Confirm -> cancel with 'n'.
    app.save.input = existing.to_string_lossy().into_owned();
    app.handle_browse_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(matches!(app.save.phase, SavePhase::Confirm { .. }));
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw confirm save");
    assert!(buffer_text(&terminal).contains("Confirm Save Report"));
    app.handle_browse_key(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE));
    assert_eq!(app.save.phase, SavePhase::Inactive);
    assert_eq!(fs::read(&existing).unwrap(), b"keep-me");

    // 4. Existing destination confirmed -> refused by write_report_exclusive, file untouched.
    app.handle_browse_key(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::NONE));
    app.handle_browse_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(matches!(app.save.phase, SavePhase::Confirm { .. }));
    app.handle_browse_key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE));
    assert_eq!(app.save.phase, SavePhase::Input);
    assert!(
        app.save
            .error
            .as_deref()
            .unwrap_or("")
            .contains("Save failed")
    );
    assert_eq!(fs::read(&existing).unwrap(), b"keep-me");
    assert!(app.report().is_some());

    // 5. Error recovery: edit to a valid new path -> confirm -> saved cleanly as valid v2 JSON.
    app.save.input = out_file.to_string_lossy().into_owned();
    app.handle_browse_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(matches!(app.save.phase, SavePhase::Confirm { .. }));
    app.handle_browse_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(app.save.phase, SavePhase::Inactive);
    assert!(app.save.error.is_none());
    assert!(
        app.save
            .success
            .as_deref()
            .unwrap_or("")
            .contains("Saved report to")
    );
    let loaded = read_report_file(&out_file).expect("read back saved report");
    assert_eq!(loaded.schema_version, 2);
    assert_eq!(loaded.file_count, 1);
    assert_eq!(loaded.allocated_bytes, 4096);

    // Narrow terminals render Save Input and Confirm cleanly without panic.
    app.open_save_report();
    for (w, h) in [(30, 10), (15, 5)] {
        let mut narrow = Terminal::new(TestBackend::new(w, h)).expect("narrow terminal");
        narrow
            .draw(|frame| render_tui(frame, &app))
            .expect("draw narrow save input");
    }
}

#[test]
fn m16_3_welcome_dashboard_shortcuts_and_help_toggle_without_auto_scan() {
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    let mut app = TuiApp::dashboard(None);
    assert!(matches!(
        app.state,
        cleanlens::tui::TuiScanState::Dashboard {
            editing_path: false,
            ..
        }
    ));
    assert!(app.dir_picker.is_none());
    assert!(app.pending_identity.is_none());
    assert!(!app.show_help);

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw welcome dashboard");
    let rendered = buffer_text(&terminal);
    assert!(rendered.contains("Browse Home"), "{rendered}");
    assert!(rendered.contains("Browse Filesystem"), "{rendered}");
    assert!(rendered.contains("Compare Saved Reports"), "{rendered}");

    // Toggle Help with '?'.
    app.handle_dashboard_key(KeyEvent::new(KeyCode::Char('?'), KeyModifiers::NONE));
    assert!(app.show_help);
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw dashboard help");
    let help_rendered = buffer_text(&terminal);
    assert!(help_rendered.contains("Help"), "{help_rendered}");

    // Close Help, switch to CompareInput with 'c', return with Esc.
    app.handle_dashboard_key(KeyEvent::new(KeyCode::Char('?'), KeyModifiers::NONE));
    assert!(!app.show_help);
    app.handle_dashboard_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE));
    assert!(matches!(
        app.state,
        cleanlens::tui::TuiScanState::CompareInput
    ));
    app.handle_compare_input_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    app.handle_compare_input_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));
    assert!(matches!(
        app.state,
        cleanlens::tui::TuiScanState::Dashboard { .. }
    ));

    // 'e' starts path editing; Esc exits path editing without scanning.
    app.handle_dashboard_key(KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE));
    assert!(matches!(
        app.state,
        cleanlens::tui::TuiScanState::Dashboard {
            editing_path: true,
            ..
        }
    ));
    app.handle_dashboard_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(matches!(
        app.state,
        cleanlens::tui::TuiScanState::Dashboard {
            editing_path: false,
            ..
        }
    ));
    assert!(app.pending_identity.is_none());

    // 'r' opens root filesystem browser without starting a scan.
    app.handle_dashboard_key(KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE));
    assert!(matches!(app.state, cleanlens::tui::TuiScanState::DirPicker));
    assert!(app.dir_picker.is_some());
    assert!(app.pending_identity.is_none());
}

#[test]
fn m16_3_dir_picker_navigation_hidden_filter_and_special_entry_refusal() {
    use cleanlens::dir_picker::{DirPickerState, PickerEntryKind, resolve_home_stack_from};
    use cleanlens::tui::TuiScanState;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::os::unix::fs::symlink;

    let unique = format!(
        "cleanlens_m16_3_picker_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    );
    let root = std::env::temp_dir().join(unique);
    let alpha = root.join("alpha");
    let nested = alpha.join("nested");
    let hidden_dir = root.join(".hidden_dir");
    std::fs::create_dir_all(&nested).expect("create nested");
    std::fs::create_dir_all(&hidden_dir).expect("create hidden");
    std::fs::write(root.join("beta.txt"), b"hello").expect("write beta");
    std::fs::write(nested.join("inner.txt"), b"world").expect("write inner");
    symlink(&alpha, root.join("link_to_alpha")).expect("create symlink");
    let fifo_path = root.join("pipe_node");
    let fifo_created = std::process::Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    let stack = resolve_home_stack_from(Some(root.as_os_str())).expect("resolve test stack");
    let mut picker = DirPickerState::from_stack(stack).expect("from_stack");
    picker.refresh_sync().expect("refresh_sync");

    let mut app = TuiApp::dashboard(None);
    app.dir_picker = Some(picker);
    app.state = TuiScanState::DirPicker;

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw dir picker");
    let text = buffer_text(&terminal);
    assert!(text.contains("[DIR]"), "{text}");
    assert!(text.contains("[FILE]"), "{text}");
    assert!(text.contains("[SYMLINK]"), "{text}");
    if fifo_created {
        assert!(text.contains("[SPECIAL]"), "{text}");
    }
    // Hidden entries are hidden initially.
    assert!(!text.contains(".hidden_dir"), "{text}");

    // Toggle hidden entries with '.'.
    app.handle_dir_picker_key(KeyEvent::new(KeyCode::Char('.'), KeyModifiers::NONE));
    assert!(app.dir_picker.as_ref().expect("picker").show_hidden);
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw with hidden");
    let text_hidden = buffer_text(&terminal);
    assert!(text_hidden.contains(".hidden_dir"), "{text_hidden}");

    // Select the symlink entry and verify Enter/Space refuse it.
    let link_pos = {
        let p = app.dir_picker.as_ref().expect("picker");
        let listing = p.listing.as_ref().expect("listing");
        p.visible_indices
            .iter()
            .position(|&idx| listing.entries[idx].kind == PickerEntryKind::Symlink)
            .expect("symlink visible")
    };
    app.dir_picker.as_mut().expect("picker").selected = link_pos;
    app.handle_dir_picker_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
    assert!(matches!(app.state, TuiScanState::DirPicker));
    assert!(app.dir_picker.as_ref().expect("picker").error.is_some());

    // Enter on a regular file is also refused.
    let file_pos = {
        let p = app.dir_picker.as_ref().expect("picker");
        let listing = p.listing.as_ref().expect("listing");
        p.visible_indices
            .iter()
            .position(|&idx| listing.entries[idx].kind == PickerEntryKind::File)
            .expect("file visible")
    };
    app.dir_picker.as_mut().expect("picker").selected = file_pos;
    app.handle_dir_picker_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(matches!(app.state, TuiScanState::DirPicker));
    assert!(app.dir_picker.as_ref().expect("picker").error.is_some());

    // Filter with '/' for "alpha", move selection to alpha (index 0), then Enter to descend.
    app.handle_dir_picker_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
    for ch in "alpha".chars() {
        app.handle_dir_picker_key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
    }
    app.handle_dir_picker_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    app.handle_dir_picker_key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
    app.handle_dir_picker_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert_eq!(
        app.dir_picker.as_ref().expect("picker").current_path(),
        alpha.as_path()
    );

    // Backspace returns to parent (root), then refresh_sync reloads parent entries.
    app.handle_dir_picker_key(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
    assert_eq!(
        app.dir_picker.as_ref().expect("picker").current_path(),
        root.as_path()
    );
    app.dir_picker
        .as_mut()
        .expect("picker")
        .refresh_sync()
        .expect("refresh parent");

    // Narrow terminals render DirPicker cleanly without panic.
    for (w, h) in [(30, 10), (15, 5)] {
        let mut narrow = Terminal::new(TestBackend::new(w, h)).expect("narrow terminal");
        narrow
            .draw(|frame| render_tui(frame, &app))
            .expect("draw narrow dir picker");
    }

    // Space on current directory (or selected dir) transitions to Confirm with pinned identity.
    // Move selection to alpha directory first.
    let alpha_pos = {
        let p = app.dir_picker.as_ref().expect("picker");
        let listing = p.listing.as_ref().expect("listing");
        p.visible_indices
            .iter()
            .position(|&idx| listing.entries[idx].name == "alpha")
            .expect("alpha visible")
    };
    app.dir_picker.as_mut().expect("picker").selected = alpha_pos;
    app.handle_dir_picker_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
    assert!(matches!(
        app.state,
        TuiScanState::Confirm { ref root } if root == &alpha
    ));
    assert!(app.pending_identity.is_some());
    assert!(app.dir_picker.is_none());

    // Esc from DirPicker cancels back to Dashboard.
    app.dir_picker = Some({
        let s = resolve_home_stack_from(Some(root.as_os_str())).expect("stack");
        let mut p = DirPickerState::from_stack(s).expect("from_stack");
        p.refresh_sync().expect("refresh");
        p
    });
    app.state = TuiScanState::DirPicker;
    app.handle_dir_picker_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(matches!(app.state, TuiScanState::Dashboard { .. }));
    assert!(app.dir_picker.is_none());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn m16_3_pinned_identity_scan_runs_and_stale_generation_listing_is_ignored() {
    use cleanlens::dir_picker::{DirListing, DirPickerState, resolve_home_stack_from};
    use cleanlens::tui::TuiScanState;
    use ratatui::crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
    use std::process::ExitCode;
    use std::time::{Duration, Instant};

    let unique = format!(
        "cleanlens_m16_3_pinned_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    );
    let root = std::env::temp_dir().join(unique);
    let target = root.join("target_dir");
    std::fs::create_dir_all(&target).expect("create target");
    std::fs::write(target.join("sample.txt"), b"abcdef").expect("write sample");

    let stack = resolve_home_stack_from(Some(root.as_os_str())).expect("stack");
    let mut picker = DirPickerState::from_stack(stack).expect("from_stack");
    picker.refresh_sync().expect("refresh");

    // Stale generation listing is ignored when generation does not match.
    let current_gen = picker.generation();
    let empty_listing = DirListing {
        entries: vec![],
        truncated: false,
        entry_errors: 0,
    };
    assert!(!picker.apply_listing_for_generation(current_gen + 1, empty_listing));
    assert!(!picker.visible_indices.is_empty());

    // Select target_dir via Space -> Confirm -> pinned identity is preserved.
    let target_pos = {
        let listing = picker.listing.as_ref().expect("listing");
        picker
            .visible_indices
            .iter()
            .position(|&idx| listing.entries[idx].name == "target_dir")
            .expect("target_dir visible")
    };
    picker.selected = target_pos;

    let mut app = TuiApp::dashboard(None);
    app.dir_picker = Some(picker);
    app.state = TuiScanState::DirPicker;
    app.handle_dir_picker_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
    assert!(matches!(
        app.state,
        TuiScanState::Confirm { ref root } if root == &target
    ));
    assert!(app.pending_identity.is_some());
    assert!(app.revalidate_for_scan().is_some());

    // Directory replacement at target_dir is rejected by pinned identity revalidation.
    let moved = root.join("moved_dir");
    std::fs::rename(&target, &moved).expect("rename target");
    std::fs::create_dir_all(&target).expect("recreate target");
    assert!(app.revalidate_for_scan().is_none());

    // Restore original target for interactive scan run.
    std::fs::remove_dir_all(&target).expect("remove replacement");
    std::fs::rename(&moved, &target).expect("restore target");

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("terminal");
    let mut step = 0usize;
    let start = Instant::now();
    let outcome = cleanlens::tui::run_tui_interactive_with_backend(
        Some(&target),
        &mut terminal,
        |_timeout| match step {
            0 => {
                step = 1;
                Ok(Some(Event::Key(KeyEvent::new(
                    KeyCode::Enter,
                    KeyModifiers::NONE,
                ))))
            }
            1 => {
                step = 2;
                Ok(Some(Event::Key(KeyEvent::new(
                    KeyCode::Enter,
                    KeyModifiers::NONE,
                ))))
            }
            _ => {
                if start.elapsed() >= Duration::from_millis(250) {
                    Ok(Some(Event::Key(KeyEvent::new(
                        KeyCode::Char('q'),
                        KeyModifiers::NONE,
                    ))))
                } else {
                    std::thread::sleep(Duration::from_millis(10));
                    Ok(None)
                }
            }
        },
    );
    assert_eq!(outcome.expect("tui run"), ExitCode::SUCCESS);
    let rendered = buffer_text(&terminal);
    assert!(rendered.contains("sample.txt"), "{rendered}");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn m16_4_space_and_s_select_current_dir_filter_resets_selection_and_feedback() {
    use cleanlens::dir_picker::{DirListing, DirPickerState, resolve_home_stack_from};
    use cleanlens::tui::TuiScanState;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::os::unix::fs::symlink;

    let unique = format!(
        "cleanlens_m16_4_ux_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    );
    let root = std::env::temp_dir().join(unique);
    let only_files = root.join("only_files");
    let empty_dir = root.join("empty_dir");
    let sub_dir = root.join("sub_dir");
    std::fs::create_dir_all(&only_files).expect("create only_files");
    std::fs::create_dir_all(&empty_dir).expect("create empty_dir");
    std::fs::create_dir_all(&sub_dir).expect("create sub_dir");
    std::fs::write(only_files.join("readme.txt"), b"hello").expect("write readme");
    symlink(&sub_dir, root.join("link_sub")).expect("create symlink");

    // 1. Entering a directory with only files: Space selects the currently browsed directory.
    let stack = resolve_home_stack_from(Some(only_files.as_os_str())).expect("stack");
    let mut picker = DirPickerState::from_stack(stack).expect("from_stack");
    picker.refresh_sync().expect("refresh");
    assert_eq!(picker.visible_indices.len(), 1);

    let mut app = TuiApp::dashboard(None);
    app.dir_picker = Some(picker);
    app.state = TuiScanState::DirPicker;
    app.handle_dir_picker_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
    assert!(matches!(
        app.state,
        TuiScanState::Confirm { ref root } if root == &only_files
    ));
    assert!(app.pending_identity.is_some());

    // 2. 's' always selects the currently browsed directory even when subdirectories are present.
    let root_stack = resolve_home_stack_from(Some(root.as_os_str())).expect("root stack");
    let mut root_picker = DirPickerState::from_stack(root_stack).expect("from_stack");
    root_picker.refresh_sync().expect("refresh root");
    app.dir_picker = Some(root_picker);
    app.state = TuiScanState::DirPicker;
    app.pending_identity = None;
    app.handle_dir_picker_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE));
    assert!(matches!(
        app.state,
        TuiScanState::Confirm { root: ref confirmed_root } if confirmed_root == &root
    ));
    assert!(app.pending_identity.is_some());

    // 3. Filtering resets selected index to 0 on every query change.
    let filter_stack = resolve_home_stack_from(Some(root.as_os_str())).expect("filter stack");
    let mut filter_picker = DirPickerState::from_stack(filter_stack).expect("from_stack");
    filter_picker.refresh_sync().expect("refresh");
    filter_picker.selected = 2;
    app.dir_picker = Some(filter_picker);
    app.state = TuiScanState::DirPicker;
    app.handle_dir_picker_key(KeyEvent::new(KeyCode::Char('/'), KeyModifiers::NONE));
    app.handle_dir_picker_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE));
    assert_eq!(app.dir_picker.as_ref().expect("picker").selected, 0);
    app.handle_dir_picker_key(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
    assert_eq!(app.dir_picker.as_ref().expect("picker").selected, 0);
    app.handle_dir_picker_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert_eq!(app.dir_picker.as_ref().expect("picker").selected, 0);

    // 4. Empty directory, loading, permission-denied error, and truncated listing feedback.
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("terminal");

    // Empty directory feedback.
    let empty_stack = resolve_home_stack_from(Some(empty_dir.as_os_str())).expect("empty stack");
    let mut empty_picker = DirPickerState::from_stack(empty_stack).expect("from_stack");
    empty_picker.refresh_sync().expect("refresh empty");
    app.dir_picker = Some(empty_picker);
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw empty dir");
    assert!(buffer_text(&terminal).contains("empty directory"));

    // Permission-denied / error when listing is None.
    app.dir_picker.as_mut().expect("picker").listing = None;
    app.dir_picker.as_mut().expect("picker").error = Some("Permission denied".to_string());
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw error dir");
    let err_text = buffer_text(&terminal);
    assert!(err_text.contains("Unable to list directory: Permission denied"));

    // Truncated listing + entry errors feedback.
    app.dir_picker.as_mut().expect("picker").error = None;
    app.dir_picker
        .as_mut()
        .expect("picker")
        .apply_listing(DirListing {
            entries: vec![],
            truncated: true,
            entry_errors: 2,
        });
    terminal
        .draw(|frame| render_tui(frame, &app))
        .expect("draw truncated");
    let trunc_text = buffer_text(&terminal);
    assert!(trunc_text.contains("Listing truncated at 2000 entries"));
    assert!(trunc_text.contains("2 entry inspection error(s)"));

    // Narrow terminals render DirPicker cleanly without panic.
    for (w, h) in [(30, 10), (15, 5)] {
        let mut narrow = Terminal::new(TestBackend::new(w, h)).expect("narrow terminal");
        narrow
            .draw(|frame| render_tui(frame, &app))
            .expect("draw narrow dir picker");
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn m16_4_end_to_end_dir_worker_listing_and_pinned_scan_on_synthetic_tmp() {
    use cleanlens::dir_picker::{DirListWorker, DirPickerState, resolve_home_stack_from};
    use cleanlens::tui::TuiScanState;
    use ratatui::crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
    use std::process::ExitCode;
    use std::time::{Duration, Instant};

    let unique = format!(
        "cleanlens_m16_4_e2e_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    );
    let root = std::env::temp_dir().join(unique);
    let data_dir = root.join("workspace_data");
    std::fs::create_dir_all(&data_dir).expect("create data_dir");
    std::fs::write(data_dir.join("payload.bin"), vec![b'x'; 256]).expect("write payload");

    let stack = resolve_home_stack_from(Some(root.as_os_str())).expect("stack");
    let mut picker = DirPickerState::from_stack(stack).expect("from_stack");

    let (worker, rx) =
        DirListWorker::spawn(picker.current_fd(), picker.generation()).expect("spawn worker");
    let (gen_id, res) = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("recv listing");
    drop(worker);
    let listing = res.expect("listing ok");
    assert!(picker.apply_listing_for_generation(gen_id, listing));
    assert_eq!(picker.visible_indices.len(), 1);

    let mut app = TuiApp::dashboard(None);
    app.dir_picker = Some(picker);
    app.state = TuiScanState::DirPicker;
    app.handle_dir_picker_key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
    let selected_root = match &app.state {
        TuiScanState::Confirm { root } => root.clone(),
        other => panic!("expected Confirm, got {other:?}"),
    };
    assert_eq!(selected_root, data_dir);

    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("terminal");
    let mut step = 0usize;
    let start = Instant::now();
    let outcome = cleanlens::tui::run_tui_interactive_with_backend(
        Some(&selected_root),
        &mut terminal,
        |_timeout| match step {
            0 => {
                step = 1;
                Ok(Some(Event::Key(KeyEvent::new(
                    KeyCode::Enter,
                    KeyModifiers::NONE,
                ))))
            }
            1 => {
                step = 2;
                Ok(Some(Event::Key(KeyEvent::new(
                    KeyCode::Enter,
                    KeyModifiers::NONE,
                ))))
            }
            _ => {
                if start.elapsed() >= Duration::from_millis(250) {
                    Ok(Some(Event::Key(KeyEvent::new(
                        KeyCode::Char('q'),
                        KeyModifiers::NONE,
                    ))))
                } else {
                    std::thread::sleep(Duration::from_millis(10));
                    Ok(None)
                }
            }
        },
    );
    assert_eq!(outcome.expect("tui run"), ExitCode::SUCCESS);
    let rendered = buffer_text(&terminal);
    assert!(rendered.contains("payload.bin"), "{rendered}");

    let _ = std::fs::remove_dir_all(&root);
}
