use std::cmp::Ordering as CmpOrdering;
use std::fmt::Display;
use std::io::{self, Stdout};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, TryRecvError};
use std::thread::JoinHandle;
use std::time::Duration;

use ratatui::backend::Backend;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::crossterm::execute;
use ratatui::crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::prelude::CrosstermBackend;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, Wrap};
use ratatui::{Frame, Terminal};

use crate::report::escape_for_terminal;
use crate::scanner::{ScanError, ScanReport, scan_dir_cancellable};

/// Active sort order for the TUI browse list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortMode {
    AllocatedBytes,
    LogicalBytes,
    FileCount,
    Name,
}

impl SortMode {
    /// Human-readable label for the sort mode.
    pub fn label(self) -> &'static str {
        match self {
            Self::AllocatedBytes => "Allocated bytes",
            Self::LogicalBytes => "Logical bytes",
            Self::FileCount => "File count",
            Self::Name => "Name",
        }
    }

    /// Cycle to the next sort mode.
    pub fn next(self) -> Self {
        match self {
            Self::AllocatedBytes => Self::LogicalBytes,
            Self::LogicalBytes => Self::FileCount,
            Self::FileCount => Self::Name,
            Self::Name => Self::AllocatedBytes,
        }
    }
}

/// Index reference to a direct child entry in the active [`ScanReport`],
/// avoiding per-entry `PathBuf` cloning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowseEntry {
    /// Index into `ScanReport::folders`.
    Folder(usize),
    /// Index into `ScanReport::files` (and parallel `ScanReport::file_sizes` when present).
    File(usize),
}

/// Browsing, sorting, and filtering state scoped strictly to the current directory.
#[derive(Debug, Clone)]
pub struct BrowseState {
    /// Current directory path relative to the scan root (`""` for root).
    pub current_dir: PathBuf,
    /// Active sort mode.
    pub sort_mode: SortMode,
    /// Case-insensitive substring query applied to direct entries of `current_dir`.
    pub search_query: String,
    /// Whether keystrokes are currently captured into `search_query`.
    pub search_active: bool,
    /// Selected index within `entries`.
    pub selected: usize,
    /// Filtered and sorted direct child entries (folders and files) of `current_dir`.
    pub entries: Vec<BrowseEntry>,
    /// Index into `ScanReport::folders` for `current_dir`, if folder data is available.
    pub current_folder_idx: Option<usize>,
}

impl Default for BrowseState {
    fn default() -> Self {
        Self {
            current_dir: PathBuf::new(),
            sort_mode: SortMode::AllocatedBytes,
            search_query: String::new(),
            search_active: false,
            selected: 0,
            entries: Vec::new(),
            current_folder_idx: None,
        }
    }
}

fn has_valid_file_sizes(report: &ScanReport) -> bool {
    report.file_sizes.len() == report.files.len()
}

fn entry_display_name(report: &ScanReport, entry: BrowseEntry) -> String {
    let path = match entry {
        BrowseEntry::Folder(idx) => report.folders[idx].path.as_path(),
        BrowseEntry::File(idx) => report.files[idx].as_path(),
    };
    if report.folders.is_empty() {
        path.to_string_lossy().into_owned()
    } else {
        path.file_name()
            .unwrap_or(path.as_os_str())
            .to_string_lossy()
            .into_owned()
    }
}

fn entry_sort_key(
    report: &ScanReport,
    has_sizes: bool,
    entry: BrowseEntry,
) -> (Option<u64>, Option<u64>, u64, &Path) {
    match entry {
        BrowseEntry::Folder(idx) => {
            let folder = &report.folders[idx];
            (
                Some(folder.allocated_bytes),
                Some(folder.logical_bytes),
                folder.file_count,
                folder.path.as_path(),
            )
        }
        BrowseEntry::File(idx) => {
            let path = report.files[idx].as_path();
            if has_sizes {
                let sz = report.file_sizes[idx];
                (Some(sz.allocated_bytes), Some(sz.logical_bytes), 1, path)
            } else {
                (None, None, 1, path)
            }
        }
    }
}

fn cmp_opt_desc(a: Option<u64>, b: Option<u64>) -> CmpOrdering {
    match (a, b) {
        (Some(av), Some(bv)) => bv.cmp(&av),
        (Some(_), None) => CmpOrdering::Less,
        (None, Some(_)) => CmpOrdering::Greater,
        (None, None) => CmpOrdering::Equal,
    }
}

fn cmp_browse_entries(
    report: &ScanReport,
    has_sizes: bool,
    mode: SortMode,
    a: BrowseEntry,
    b: BrowseEntry,
) -> CmpOrdering {
    let (a_alloc, a_log, a_count, a_path) = entry_sort_key(report, has_sizes, a);
    let (b_alloc, b_log, b_count, b_path) = entry_sort_key(report, has_sizes, b);
    let name_cmp = || {
        let a_name = a_path.file_name().unwrap_or(a_path.as_os_str());
        let b_name = b_path.file_name().unwrap_or(b_path.as_os_str());
        if report.folders.is_empty() {
            a_path.cmp(b_path)
        } else {
            a_name.cmp(b_name).then_with(|| a_path.cmp(b_path))
        }
    };

    match mode {
        SortMode::AllocatedBytes => cmp_opt_desc(a_alloc, b_alloc)
            .then_with(|| cmp_opt_desc(a_log, b_log))
            .then_with(name_cmp),
        SortMode::LogicalBytes => cmp_opt_desc(a_log, b_log)
            .then_with(|| cmp_opt_desc(a_alloc, b_alloc))
            .then_with(name_cmp),
        SortMode::FileCount => b_count
            .cmp(&a_count)
            .then_with(|| cmp_opt_desc(a_alloc, b_alloc))
            .then_with(name_cmp),
        SortMode::Name => name_cmp(),
    }
}

fn entry_matches_query(report: &ScanReport, entry: BrowseEntry, query_lower: &str) -> bool {
    if query_lower.is_empty() {
        return true;
    }
    let path = match entry {
        BrowseEntry::Folder(idx) => report.folders[idx].path.as_path(),
        BrowseEntry::File(idx) => report.files[idx].as_path(),
    };
    let name = if report.folders.is_empty() {
        path.as_os_str()
    } else {
        path.file_name().unwrap_or(path.as_os_str())
    };
    name.to_string_lossy().to_lowercase().contains(query_lower)
}

impl BrowseState {
    fn rebuild(&mut self, report: &ScanReport) {
        self.entries.clear();
        self.current_folder_idx = None;
        let query_lower = self.search_query.to_lowercase();

        let has_folders = !report.folders.is_empty();
        if has_folders {
            let current = self.current_dir.as_path();
            for (idx, folder) in report.folders.iter().enumerate() {
                if folder.path.as_path() == current {
                    self.current_folder_idx = Some(idx);
                } else if folder.path.parent() == Some(current) {
                    let entry = BrowseEntry::Folder(idx);
                    if entry_matches_query(report, entry, &query_lower) {
                        self.entries.push(entry);
                    }
                }
            }
            for (idx, file) in report.files.iter().enumerate() {
                if file.parent() == Some(current) {
                    let entry = BrowseEntry::File(idx);
                    if entry_matches_query(report, entry, &query_lower) {
                        self.entries.push(entry);
                    }
                }
            }
        } else {
            // Legacy V1 report without folder summaries: expose files directly
            // without fabricating any folder entries or sizes.
            self.current_dir.clear();
            for idx in 0..report.files.len() {
                let entry = BrowseEntry::File(idx);
                if entry_matches_query(report, entry, &query_lower) {
                    self.entries.push(entry);
                }
            }
        }

        let has_sizes = has_valid_file_sizes(report);
        let mode = self.sort_mode;
        self.entries
            .sort_by(|&a, &b| cmp_browse_entries(report, has_sizes, mode, a, b));

        if self.entries.is_empty() {
            self.selected = 0;
        } else if self.selected >= self.entries.len() {
            self.selected = self.entries.len() - 1;
        }
    }
}

/// Lifecycle state of the TUI's background directory scan.
#[derive(Debug, Clone)]
pub enum TuiScanState {
    Scanning,
    Completed(ScanReport),
    Incomplete(ScanReport),
    Cancelled,
    FatalError(String),
}

/// TUI application state backed strictly by an in-memory [`ScanReport`].
#[derive(Debug, Clone)]
pub struct TuiApp {
    pub root: String,
    pub state: TuiScanState,
    pub browse: BrowseState,
}

impl TuiApp {
    /// Construct a [`TuiApp`] from a scan root and completed [`ScanReport`].
    pub fn new(root: &Path, report: ScanReport) -> Self {
        let mut browse = BrowseState::default();
        browse.rebuild(&report);
        let state = if report.is_incomplete() {
            TuiScanState::Incomplete(report)
        } else {
            TuiScanState::Completed(report)
        };
        Self {
            root: root.to_string_lossy().into_owned(),
            state,
            browse,
        }
    }

    /// Construct a [`TuiApp`] in the initial [`TuiScanState::Scanning`] state.
    pub fn scanning(root: &Path) -> Self {
        Self {
            root: root.to_string_lossy().into_owned(),
            state: TuiScanState::Scanning,
            browse: BrowseState::default(),
        }
    }

    /// Construct a [`TuiApp`] in the [`TuiScanState::Cancelled`] state.
    pub fn cancelled(root: &Path) -> Self {
        Self {
            root: root.to_string_lossy().into_owned(),
            state: TuiScanState::Cancelled,
            browse: BrowseState::default(),
        }
    }

    /// Construct a [`TuiApp`] in the [`TuiScanState::FatalError`] state.
    pub fn fatal_error(root: &Path, message: impl Into<String>) -> Self {
        Self {
            root: root.to_string_lossy().into_owned(),
            state: TuiScanState::FatalError(message.into()),
            browse: BrowseState::default(),
        }
    }

    /// Return the underlying [`ScanReport`] when a scan has finished.
    pub fn report(&self) -> Option<&ScanReport> {
        match &self.state {
            TuiScanState::Completed(report) | TuiScanState::Incomplete(report) => Some(report),
            TuiScanState::Scanning | TuiScanState::Cancelled | TuiScanState::FatalError(_) => None,
        }
    }

    /// Returns `true` when the underlying scan report is incomplete.
    pub fn is_incomplete(&self) -> bool {
        matches!(self.state, TuiScanState::Incomplete(_))
    }

    /// Apply a worker result, returning any fatal non-cancellation [`ScanError`].
    pub fn apply_worker_result(
        &mut self,
        result: Result<ScanReport, ScanError>,
    ) -> Option<ScanError> {
        match result {
            Ok(report) => {
                self.browse.current_dir.clear();
                self.browse.search_query.clear();
                self.browse.search_active = false;
                self.browse.selected = 0;
                self.browse.rebuild(&report);
                self.state = if report.is_incomplete() {
                    TuiScanState::Incomplete(report)
                } else {
                    TuiScanState::Completed(report)
                };
                None
            }
            Err(ScanError::Cancelled) => {
                self.browse.entries.clear();
                self.browse.search_query.clear();
                self.browse.search_active = false;
                self.browse.current_folder_idx = None;
                self.browse.selected = 0;
                self.state = TuiScanState::Cancelled;
                None
            }
            Err(err) => {
                self.browse.entries.clear();
                self.browse.search_query.clear();
                self.browse.search_active = false;
                self.browse.current_folder_idx = None;
                self.browse.selected = 0;
                self.state = TuiScanState::FatalError(format!("{err:?}"));
                Some(err)
            }
        }
    }

    /// Move selection up by one row in the browse list.
    pub fn select_prev(&mut self) {
        if self.browse.selected > 0 {
            self.browse.selected -= 1;
        }
    }

    /// Move selection down by one row in the browse list.
    pub fn select_next(&mut self) {
        if self.browse.selected + 1 < self.browse.entries.len() {
            self.browse.selected += 1;
        }
    }

    /// Enter the currently selected folder if it is a [`BrowseEntry::Folder`].
    pub fn enter_selected(&mut self) -> bool {
        let Some(report) = self.report() else {
            return false;
        };
        let Some(&BrowseEntry::Folder(folder_idx)) = self.browse.entries.get(self.browse.selected)
        else {
            return false;
        };
        let next_dir = report.folders[folder_idx].path.clone();
        self.browse.current_dir = next_dir;
        self.browse.search_query.clear();
        self.browse.search_active = false;
        self.browse.selected = 0;
        let report_ref = match &self.state {
            TuiScanState::Completed(r) | TuiScanState::Incomplete(r) => r,
            _ => return false,
        };
        self.browse.rebuild(report_ref);
        true
    }

    /// Navigate up to the parent folder if not already at the root.
    pub fn go_parent(&mut self) -> bool {
        if self.browse.current_dir.as_os_str().is_empty() {
            return false;
        }
        let prev_dir = self.browse.current_dir.clone();
        let parent = self
            .browse
            .current_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        self.browse.current_dir = parent;
        self.browse.search_query.clear();
        self.browse.search_active = false;
        let report_ref = match &self.state {
            TuiScanState::Completed(r) | TuiScanState::Incomplete(r) => r,
            _ => return false,
        };
        self.browse.rebuild(report_ref);
        if let Some(pos) = self.browse.entries.iter().position(|entry| {
            matches!(entry, BrowseEntry::Folder(idx) if report_ref.folders[*idx].path == prev_dir)
        }) {
            self.browse.selected = pos;
        } else {
            self.browse.selected = 0;
        }
        true
    }

    /// Set the active sort mode and re-sort the current directory entries.
    pub fn set_sort_mode(&mut self, mode: SortMode) {
        self.browse.sort_mode = mode;
        let report_ref = match &self.state {
            TuiScanState::Completed(r) | TuiScanState::Incomplete(r) => r,
            _ => return,
        };
        self.browse.rebuild(report_ref);
    }

    /// Cycle to the next sort mode and re-sort the current directory entries.
    pub fn cycle_sort_mode(&mut self) {
        self.set_sort_mode(self.browse.sort_mode.next());
    }

    /// Enter interactive search input mode.
    pub fn start_search(&mut self) {
        if self.report().is_some() {
            self.browse.search_active = true;
        }
    }

    /// Set the search query directly and rebuild filtered entries.
    pub fn set_search_query(&mut self, query: impl Into<String>) {
        self.browse.search_query = query.into();
        let report_ref = match &self.state {
            TuiScanState::Completed(r) | TuiScanState::Incomplete(r) => r,
            _ => return,
        };
        self.browse.rebuild(report_ref);
    }

    /// Clear the active search query, exit search input mode, and rebuild entries.
    pub fn clear_search(&mut self) {
        self.browse.search_active = false;
        if self.browse.search_query.is_empty() {
            return;
        }
        self.browse.search_query.clear();
        let report_ref = match &self.state {
            TuiScanState::Completed(r) | TuiScanState::Incomplete(r) => r,
            _ => return,
        };
        self.browse.rebuild(report_ref);
    }

    /// Handle a key press while browsing or searching a finished scan report.
    pub fn handle_browse_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        if self.browse.search_active {
            match key.code {
                KeyCode::Esc => self.clear_search(),
                KeyCode::Enter => {
                    self.browse.search_active = false;
                }
                KeyCode::Backspace => {
                    self.browse.search_query.pop();
                    let report_ref = match &self.state {
                        TuiScanState::Completed(r) | TuiScanState::Incomplete(r) => r,
                        _ => return,
                    };
                    self.browse.rebuild(report_ref);
                }
                KeyCode::Char(ch)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    self.browse.search_query.push(ch);
                    let report_ref = match &self.state {
                        TuiScanState::Completed(r) | TuiScanState::Incomplete(r) => r,
                        _ => return,
                    };
                    self.browse.rebuild(report_ref);
                }
                _ => {}
            }
            return;
        }

        match key.code {
            KeyCode::Up | KeyCode::Char('k') => self.select_prev(),
            KeyCode::Down | KeyCode::Char('j') => self.select_next(),
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => {
                self.enter_selected();
            }
            KeyCode::Backspace | KeyCode::Left | KeyCode::Char('h') => {
                self.go_parent();
            }
            KeyCode::Char('/') => self.start_search(),
            KeyCode::Char('c') => self.clear_search(),
            KeyCode::Char('s') => self.cycle_sort_mode(),
            KeyCode::Char('1') => self.set_sort_mode(SortMode::AllocatedBytes),
            KeyCode::Char('2') => self.set_sort_mode(SortMode::LogicalBytes),
            KeyCode::Char('3') => self.set_sort_mode(SortMode::FileCount),
            KeyCode::Char('4') => self.set_sort_mode(SortMode::Name),
            _ => {}
        }
    }
}

static TERMINAL_ACTIVE: AtomicBool = AtomicBool::new(false);

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        if let Err(err) = execute!(stdout, EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(err);
        }
        TERMINAL_ACTIVE.store(true, Ordering::Release);
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        if TERMINAL_ACTIVE.swap(false, Ordering::AcqRel) {
            let _ = disable_raw_mode();
            let _ = execute!(io::stdout(), LeaveAlternateScreen);
        }
    }
}

struct WorkerGuard {
    cancel: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl WorkerGuard {
    fn spawn(root: &Path) -> io::Result<(Self, mpsc::Receiver<Result<ScanReport, ScanError>>)> {
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let worker_root = root.to_path_buf();
        let (tx, rx) = mpsc::channel();
        let handle = std::thread::Builder::new()
            .name("cleanlens-scan".to_string())
            .spawn(move || {
                let result = scan_dir_cancellable(&worker_root, &worker_cancel);
                let _ = tx.send(result);
            })?;
        Ok((
            Self {
                cancel,
                handle: Some(handle),
            },
            rx,
        ))
    }

    fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
    }

    fn join(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        self.cancel();
        self.join();
    }
}

fn install_panic_hook() {
    static INSTALL_ONCE: std::sync::Once = std::sync::Once::new();
    INSTALL_ONCE.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if TERMINAL_ACTIVE.swap(false, Ordering::AcqRel) {
                let _ = disable_raw_mode();
                let _ = execute!(io::stdout(), LeaveAlternateScreen);
            }
            previous(info);
        }));
    });
}

fn status_style(label: &str) -> Style {
    match label {
        "COMPLETE" => Style::default()
            .fg(Color::Green)
            .add_modifier(Modifier::BOLD),
        "INCOMPLETE / PARTIAL" => Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
        "SCANNING" => Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
        "CANCELLED" => Style::default()
            .fg(Color::Magenta)
            .add_modifier(Modifier::BOLD),
        "FATAL ERROR" => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        _ => Style::default().add_modifier(Modifier::BOLD),
    }
}

fn render_report_summary(
    report: &ScanReport,
    browse: &BrowseState,
) -> (Vec<Line<'static>>, Vec<Line<'static>>) {
    let mut summary_lines = vec![
        Line::from(format!("Files (unique inodes): {}", report.file_count)),
        Line::from(format!(
            "Deduplicated hard links: {}",
            report.deduplicated_hard_links
        )),
        Line::from(vec![
            Span::raw("Estimated logical size: "),
            Span::styled(
                format!("{} bytes", report.total_bytes),
                Style::default().fg(Color::Cyan),
            ),
        ]),
        Line::from(vec![
            Span::raw("Estimated allocated size: "),
            Span::styled(
                format!("{} bytes", report.allocated_bytes),
                Style::default().fg(Color::Green),
            ),
        ]),
        Line::from(format!("Folders visited: {}", report.folders.len())),
        Line::from(format!(
            "Skipped symlinks: {}",
            report.skipped_symlinks.len()
        )),
    ];

    if let Some(folder_idx) = browse.current_folder_idx {
        let folder = &report.folders[folder_idx];
        let (folder_status, folder_style) = if folder.incomplete {
            ("INCOMPLETE", status_style("INCOMPLETE / PARTIAL"))
        } else {
            ("COMPLETE", status_style("COMPLETE"))
        };
        summary_lines.push(Line::from(vec![
            Span::raw(format!("Current folder: files={}, ", folder.file_count)),
            Span::styled(
                format!("est. logical={} B", folder.logical_bytes),
                Style::default().fg(Color::Cyan),
            ),
            Span::raw(", "),
            Span::styled(
                format!("est. allocated={} B", folder.allocated_bytes),
                Style::default().fg(Color::Green),
            ),
            Span::raw(" ["),
            Span::styled(folder_status, folder_style),
            Span::raw("]"),
        ]));
    } else if report.folders.is_empty() {
        summary_lines.push(Line::from(Span::styled(
            "Folder summaries: unavailable (legacy report data)",
            Style::default().fg(Color::Yellow),
        )));
    }

    let mut details_lines = vec![
        Line::from(format!(
            "Skipped mount points: {}",
            report.skipped_mount_points.len()
        )),
        Line::from(format!("Non-fatal errors: {}", report.errors.len())),
    ];
    for mnt in report.skipped_mount_points.iter().take(3) {
        details_lines.push(Line::from(vec![
            Span::styled("  [mount] ", Style::default().fg(Color::Yellow)),
            Span::raw(escape_for_terminal(&mnt.to_string_lossy())),
        ]));
    }
    for err in report.errors.iter().take(3) {
        details_lines.push(Line::from(vec![
            Span::styled("  [error] ", Style::default().fg(Color::Red)),
            Span::raw(format!(
                "{}: {}",
                escape_for_terminal(&err.path.to_string_lossy()),
                escape_for_terminal(&err.message)
            )),
        ]));
    }

    (summary_lines, details_lines)
}

fn render_browse_lines(
    report: &ScanReport,
    browse: &BrowseState,
    viewport_rows: usize,
) -> Vec<Line<'static>> {
    if browse.entries.is_empty() {
        if !browse.search_query.is_empty() {
            return vec![Line::from(Span::styled(
                "  (no matching entries)",
                Style::default().fg(Color::Yellow),
            ))];
        }
        if report.folders.is_empty() {
            return vec![Line::from(Span::styled(
                "  (no file entries; folder summaries unavailable)",
                Style::default().fg(Color::DarkGray),
            ))];
        }
        return vec![Line::from(Span::styled(
            "  (empty folder)",
            Style::default().fg(Color::DarkGray),
        ))];
    }

    let max_rows = viewport_rows.max(1);
    let total = browse.entries.len();
    let scroll_start = if browse.selected >= max_rows {
        (browse.selected + 1).saturating_sub(max_rows)
    } else {
        0
    };
    let scroll_end = (scroll_start + max_rows).min(total);
    let has_sizes = has_valid_file_sizes(report);

    let selected_row_style = Style::default()
        .bg(Color::DarkGray)
        .fg(Color::White)
        .add_modifier(Modifier::BOLD);

    let mut lines = Vec::with_capacity(scroll_end - scroll_start);
    for (offset, &entry) in browse.entries[scroll_start..scroll_end].iter().enumerate() {
        let idx = scroll_start + offset;
        let is_selected = idx == browse.selected;
        let marker = if is_selected { ">" } else { " " };
        let raw_name = entry_display_name(report, entry);
        let safe_name = escape_for_terminal(&raw_name);

        let mut spans = match entry {
            BrowseEntry::Folder(folder_idx) => {
                let folder = &report.folders[folder_idx];
                let mut row = vec![
                    Span::styled(
                        format!("{marker} [DIR]  {safe_name}/"),
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(format!(" | files: {} | ", folder.file_count)),
                    Span::styled(
                        format!("alloc: {} B", folder.allocated_bytes),
                        Style::default().fg(Color::Green),
                    ),
                    Span::raw(" | "),
                    Span::styled(
                        format!("log: {} B", folder.logical_bytes),
                        Style::default().fg(Color::Cyan),
                    ),
                ];
                if folder.incomplete {
                    row.push(Span::styled(
                        " [INCOMPLETE]",
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                row
            }
            BrowseEntry::File(file_idx) => {
                if has_sizes {
                    let sz = report.file_sizes[file_idx];
                    vec![
                        Span::raw(format!("{marker} [FILE] {safe_name} | ")),
                        Span::styled(
                            format!("alloc: {} B", sz.allocated_bytes),
                            Style::default().fg(Color::Green),
                        ),
                        Span::raw(" | "),
                        Span::styled(
                            format!("log: {} B", sz.logical_bytes),
                            Style::default().fg(Color::Cyan),
                        ),
                    ]
                } else {
                    vec![
                        Span::raw(format!("{marker} [FILE] {safe_name} | ")),
                        Span::styled("alloc: n/a", Style::default().fg(Color::DarkGray)),
                        Span::raw(" | "),
                        Span::styled("log: n/a", Style::default().fg(Color::DarkGray)),
                    ]
                }
            }
        };

        if is_selected {
            for span in &mut spans {
                span.style = span.style.patch(selected_row_style);
            }
            lines.push(Line::from(spans).style(selected_row_style));
        } else {
            lines.push(Line::from(spans));
        }
    }
    lines
}

fn browse_panel_title(app: &TuiApp) -> (String, Style) {
    let dir_label = if app.browse.current_dir.as_os_str().is_empty() {
        "/".to_string()
    } else {
        escape_for_terminal(&app.browse.current_dir.to_string_lossy())
    };
    if app.browse.search_active {
        (
            format!(
                " Entries: {dir_label} | Filter: \"{}\" _| {} matches | Sort: {} ",
                escape_for_terminal(&app.browse.search_query),
                app.browse.entries.len(),
                app.browse.sort_mode.label(),
            ),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
    } else if !app.browse.search_query.is_empty() {
        (
            format!(
                " Entries: {dir_label} | Filter: \"{}\" | {} matches | Sort: {} ",
                escape_for_terminal(&app.browse.search_query),
                app.browse.entries.len(),
                app.browse.sort_mode.label(),
            ),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        (
            format!(
                " Entries: {dir_label} | Sort: {} ({} matches) ",
                app.browse.sort_mode.label(),
                app.browse.entries.len()
            ),
            Style::default().fg(Color::Blue),
        )
    }
}

/// Render the TUI screen into a Ratatui frame.
///
/// Uses a btop-inspired ANSI-16-compatible theme so colours remain readable on
/// limited-colour terminals, and escapes all paths and error strings with
/// [`escape_for_terminal`] before rendering.
pub fn render_tui(frame: &mut Frame<'_>, app: &TuiApp) {
    let area = frame.area();
    let (header_h, summary_h, details_h, footer_h) = if area.height < 24 {
        (3, 5, 3, 3)
    } else {
        (4, 9, 6, 3)
    };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(header_h),
            Constraint::Length(summary_h),
            Constraint::Min(3),
            Constraint::Length(details_h),
            Constraint::Length(footer_h),
        ])
        .split(area);

    let (
        status_label,
        summary_lines,
        browse_title,
        browse_border_style,
        browse_lines,
        details_lines,
        details_border_style,
        footer_text,
        footer_border_style,
    ) = match &app.state {
        TuiScanState::Scanning => (
            "SCANNING",
            vec![
                Line::from(Span::styled(
                    "Scan in progress...",
                    Style::default().fg(Color::Cyan),
                )),
                Line::from("Reading directory tree safely in background."),
            ],
            " Entries ".to_string(),
            Style::default().fg(Color::Cyan),
            vec![Line::from(Span::styled(
                "  (waiting for scan to complete)",
                Style::default().fg(Color::DarkGray),
            ))],
            vec![Line::from("Waiting for background scan to finish.")],
            Style::default().fg(Color::DarkGray),
            "Press q, Esc, or Ctrl+C to cancel and exit.",
            Style::default().fg(Color::DarkGray),
        ),
        TuiScanState::Completed(report) => {
            let (summary, details) = render_report_summary(report, &app.browse);
            let (title, title_border_style) = browse_panel_title(app);
            let viewport_rows = chunks[2].height.saturating_sub(2) as usize;
            let browse_lines = render_browse_lines(report, &app.browse, viewport_rows);
            let (footer, footer_style) = if app.browse.search_active {
                (
                    "Search: type filter | Bksp del | Enter apply | Esc clear",
                    Style::default().fg(Color::Yellow),
                )
            } else {
                (
                    "↑/↓ move | Enter open | Bksp up | / search | c clear | s/1-4 sort | q quit",
                    Style::default().fg(Color::DarkGray),
                )
            };
            let details_border = if report.is_incomplete() {
                Style::default().fg(Color::Yellow)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            (
                "COMPLETE",
                summary,
                title,
                title_border_style,
                browse_lines,
                details,
                details_border,
                footer,
                footer_style,
            )
        }
        TuiScanState::Incomplete(report) => {
            let (summary, details) = render_report_summary(report, &app.browse);
            let (title, title_border_style) = browse_panel_title(app);
            let viewport_rows = chunks[2].height.saturating_sub(2) as usize;
            let browse_lines = render_browse_lines(report, &app.browse, viewport_rows);
            let (footer, footer_style) = if app.browse.search_active {
                (
                    "Search: type filter | Bksp del | Enter apply | Esc clear",
                    Style::default().fg(Color::Yellow),
                )
            } else {
                (
                    "↑/↓ move | Enter open | Bksp up | / search | c clear | s/1-4 sort | q quit",
                    Style::default().fg(Color::DarkGray),
                )
            };
            (
                "INCOMPLETE / PARTIAL",
                summary,
                title,
                title_border_style,
                browse_lines,
                details,
                Style::default().fg(Color::Yellow),
                footer,
                footer_style,
            )
        }
        TuiScanState::Cancelled => (
            "CANCELLED",
            vec![Line::from(Span::styled(
                "Scan cancelled by user.",
                Style::default().fg(Color::Magenta),
            ))],
            " Entries ".to_string(),
            Style::default().fg(Color::Magenta),
            vec![Line::from(Span::styled(
                "  (scan cancelled)",
                Style::default().fg(Color::DarkGray),
            ))],
            vec![Line::from("No report produced.")],
            Style::default().fg(Color::DarkGray),
            "Press q, Esc, or Ctrl+C to exit.",
            Style::default().fg(Color::DarkGray),
        ),
        TuiScanState::FatalError(err) => (
            "FATAL ERROR",
            vec![Line::from(Span::styled(
                "Scan failed with a fatal error.",
                Style::default().fg(Color::Red),
            ))],
            " Entries ".to_string(),
            Style::default().fg(Color::Red),
            vec![Line::from(Span::styled(
                "  (no report available)",
                Style::default().fg(Color::DarkGray),
            ))],
            vec![Line::from(vec![
                Span::styled("Error: ", Style::default().fg(Color::Red)),
                Span::raw(escape_for_terminal(err)),
            ])],
            Style::default().fg(Color::Red),
            "Press q, Esc, or Ctrl+C to exit.",
            Style::default().fg(Color::DarkGray),
        ),
    };

    let st_style = status_style(status_label);
    let header_lines = vec![
        Line::from(vec![
            Span::styled("Root: ", Style::default().fg(Color::Cyan)),
            Span::raw(escape_for_terminal(&app.root)),
        ]),
        Line::from(vec![
            Span::styled("Status: ", Style::default().fg(Color::Cyan)),
            Span::styled(status_label, st_style),
        ]),
    ];
    let header_border = if status_label == "INCOMPLETE / PARTIAL" || status_label == "FATAL ERROR" {
        st_style
    } else {
        Style::default().fg(Color::Cyan)
    };
    let header = Paragraph::new(header_lines)
        .block(
            Block::default()
                .title(Span::styled(
                    " CleanLens (Read-Only) ",
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(header_border),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(header, chunks[0]);

    let summary = Paragraph::new(summary_lines)
        .block(
            Block::default()
                .title(Span::styled(
                    " Summary ",
                    Style::default()
                        .fg(Color::Blue)
                        .add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(Color::Blue)),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(summary, chunks[1]);

    let browse_widget = Paragraph::new(browse_lines).block(
        Block::default()
            .title(browse_title)
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(browse_border_style),
    );
    frame.render_widget(browse_widget, chunks[2]);

    let details_widget = Paragraph::new(details_lines)
        .block(
            Block::default()
                .title(Span::styled(
                    " Skipped Entries & Errors ",
                    Style::default().add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(details_border_style),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(details_widget, chunks[3]);

    let footer = Paragraph::new(Line::from(Span::raw(footer_text)))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(footer_border_style),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(footer, chunks[4]);
}

/// Run the TUI event loop against an arbitrary Ratatui backend and event source.
///
/// Spawns the background scanner thread, supports `q` / `Esc` / `Ctrl+C`
/// cancellation, folder navigation and sorting once complete, joins the worker
/// on every exit path, and returns `0` (complete or cancelled), `2` (incomplete),
/// or `Err(TuiRunError::Scan(_))` on fatal scan error.
fn run_tui_loop<B, F>(
    root: &Path,
    terminal: &mut Terminal<B>,
    worker: &mut WorkerGuard,
    rx: &mpsc::Receiver<Result<ScanReport, ScanError>>,
    mut poll_event: F,
) -> Result<ExitCode, TuiRunError>
where
    B: Backend,
    B::Error: Display,
    F: FnMut(Duration) -> io::Result<Option<Event>>,
{
    let mut app = TuiApp::scanning(root);
    let mut fatal_err: Option<ScanError> = None;

    loop {
        if matches!(app.state, TuiScanState::Scanning) {
            match rx.try_recv() {
                Ok(result) => {
                    worker.cancel();
                    worker.join();
                    fatal_err = app.apply_worker_result(result);
                }
                Err(TryRecvError::Disconnected) => {
                    worker.cancel();
                    worker.join();
                    let err = ScanError::Io {
                        path: root.to_path_buf(),
                        message: "scan worker terminated unexpectedly".to_string(),
                    };
                    fatal_err = app.apply_worker_result(Err(err));
                }
                Err(TryRecvError::Empty) => {}
            }
        }

        terminal
            .draw(|frame| render_tui(frame, &app))
            .map_err(|err| TuiRunError::Terminal(io::Error::other(err.to_string())))?;

        if let Some(Event::Key(key)) =
            poll_event(Duration::from_millis(50)).map_err(TuiRunError::Terminal)?
            && key.kind == KeyEventKind::Press
        {
            let ctrl_c =
                key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL);
            if app.browse.search_active && !ctrl_c {
                app.handle_browse_key(key);
            } else {
                let quit = matches!(key.code, KeyCode::Char('q') | KeyCode::Esc) || ctrl_c;
                if quit {
                    if matches!(app.state, TuiScanState::Scanning) {
                        worker.cancel();
                        worker.join();
                        match rx.try_recv() {
                            Ok(result) => {
                                fatal_err = app.apply_worker_result(result);
                            }
                            Err(TryRecvError::Disconnected) => {
                                let err = ScanError::Io {
                                    path: root.to_path_buf(),
                                    message: "scan worker terminated unexpectedly".to_string(),
                                };
                                fatal_err = app.apply_worker_result(Err(err));
                            }
                            Err(TryRecvError::Empty) => {
                                app.state = TuiScanState::Cancelled;
                            }
                        }
                        let _ = terminal.draw(|frame| render_tui(frame, &app));
                    }
                    break;
                }
                app.handle_browse_key(key);
            }
        }
    }

    worker.join();

    if let Some(err) = fatal_err {
        return Err(TuiRunError::Scan(err));
    }

    if app.is_incomplete() {
        Ok(ExitCode::from(2))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

pub fn run_tui_with_backend<B, F>(
    root: &Path,
    terminal: &mut Terminal<B>,
    poll_event: F,
) -> Result<ExitCode, TuiRunError>
where
    B: Backend,
    B::Error: Display,
    F: FnMut(Duration) -> io::Result<Option<Event>>,
{
    let (mut worker, rx) = WorkerGuard::spawn(root).map_err(TuiRunError::Terminal)?;
    run_tui_loop(root, terminal, &mut worker, &rx, poll_event)
}

/// Run the read-only TUI for `root`, returning exit code `0` (complete/cancelled) or `2` (incomplete).
pub fn run_tui(root: &Path) -> Result<ExitCode, TuiRunError> {
    install_panic_hook();
    let _guard = TerminalGuard::enter().map_err(TuiRunError::Terminal)?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal: Terminal<CrosstermBackend<Stdout>> =
        Terminal::new(backend).map_err(TuiRunError::Terminal)?;

    run_tui_with_backend(root, &mut terminal, |timeout| {
        if event::poll(timeout)? {
            Ok(Some(event::read()?))
        } else {
            Ok(None)
        }
    })
}

/// Errors that can occur when launching or running the TUI.
#[derive(Debug)]
pub enum TuiRunError {
    Scan(ScanError),
    Terminal(io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_guard_drop_cancels_and_joins_thread() {
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let finished = Arc::new(AtomicBool::new(false));
        let worker_finished = Arc::clone(&finished);

        let handle = std::thread::spawn(move || {
            while !worker_cancel.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(1));
            }
            worker_finished.store(true, Ordering::Release);
        });

        let guard = WorkerGuard {
            cancel: Arc::clone(&cancel),
            handle: Some(handle),
        };
        drop(guard);

        assert!(cancel.load(Ordering::Acquire));
        assert!(finished.load(Ordering::Acquire));
    }

    fn buffer_text(terminal: &Terminal<ratatui::backend::TestBackend>) -> String {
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

    fn sample_incomplete_report() -> ScanReport {
        ScanReport {
            file_count: 1,
            total_bytes: 10,
            allocated_bytes: 4096,
            deduplicated_hard_links: 0,
            largest_files: vec![],
            files: vec![PathBuf::from("ok.txt")],
            file_sizes: vec![crate::scanner::FileSizes {
                logical_bytes: 10,
                allocated_bytes: 4096,
            }],
            folders: vec![crate::scanner::FolderSummary {
                path: PathBuf::new(),
                file_count: 1,
                logical_bytes: 10,
                allocated_bytes: 4096,
                incomplete: true,
            }],
            skipped_symlinks: vec![],
            skipped_mount_points: vec![],
            errors: vec![crate::scanner::ScanEntryError {
                path: PathBuf::from("locked"),
                message: "Permission denied".to_string(),
            }],
        }
    }

    fn idle_worker() -> WorkerGuard {
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let handle = std::thread::spawn(move || {
            while !worker_cancel.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        WorkerGuard {
            cancel,
            handle: Some(handle),
        }
    }

    #[test]
    fn tui_loop_q_and_esc_cancel_while_scanning() {
        for key_code in [KeyCode::Char('q'), KeyCode::Esc] {
            let mut worker = idle_worker();
            let (_tx, rx) = mpsc::channel();
            let mut terminal =
                Terminal::new(ratatui::backend::TestBackend::new(100, 30)).expect("terminal");

            let res = run_tui_loop(
                Path::new("/tmp/cancel"),
                &mut terminal,
                &mut worker,
                &rx,
                |_| {
                    Ok(Some(Event::Key(KeyEvent::new(
                        key_code,
                        KeyModifiers::NONE,
                    ))))
                },
            );

            assert_eq!(res.expect("cancelled exit"), ExitCode::SUCCESS);
            assert!(worker.cancel.load(Ordering::Acquire));
            assert!(worker.handle.is_none(), "worker thread must be joined");
            assert!(buffer_text(&terminal).contains("Status: CANCELLED"));
        }
    }

    #[test]
    fn tui_loop_incomplete_scan_returns_exit_code_two() {
        let mut worker = idle_worker();
        let (tx, rx) = mpsc::channel();
        tx.send(Ok(sample_incomplete_report()))
            .expect("send report");
        let mut terminal =
            Terminal::new(ratatui::backend::TestBackend::new(100, 30)).expect("terminal");

        let res = run_tui_loop(
            Path::new("/tmp/inc"),
            &mut terminal,
            &mut worker,
            &rx,
            |_| {
                Ok(Some(Event::Key(KeyEvent::new(
                    KeyCode::Char('q'),
                    KeyModifiers::NONE,
                ))))
            },
        );

        assert_eq!(res.expect("incomplete exit"), ExitCode::from(2));
        assert!(buffer_text(&terminal).contains("Status: INCOMPLETE / PARTIAL"));
    }

    #[test]
    fn tui_loop_worker_disconnect_reports_fatal_error() {
        let mut worker = idle_worker();
        let (tx, rx) = mpsc::channel::<Result<ScanReport, ScanError>>();
        drop(tx);
        let mut terminal =
            Terminal::new(ratatui::backend::TestBackend::new(100, 30)).expect("terminal");

        let res = run_tui_loop(
            Path::new("/tmp/disc"),
            &mut terminal,
            &mut worker,
            &rx,
            |_| {
                Ok(Some(Event::Key(KeyEvent::new(
                    KeyCode::Char('q'),
                    KeyModifiers::NONE,
                ))))
            },
        );

        assert!(matches!(res, Err(TuiRunError::Scan(ScanError::Io { .. }))));
        assert!(buffer_text(&terminal).contains("Status: FATAL ERROR"));
    }

    #[test]
    fn tui_loop_preserves_completed_result_on_quit_race() {
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let (tx, rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            while !worker_cancel.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(1));
            }
            let _ = tx.send(Ok(sample_incomplete_report()));
        });
        let mut worker = WorkerGuard {
            cancel,
            handle: Some(handle),
        };
        let mut terminal =
            Terminal::new(ratatui::backend::TestBackend::new(100, 30)).expect("terminal");

        let res = run_tui_loop(
            Path::new("/tmp/race"),
            &mut terminal,
            &mut worker,
            &rx,
            |_| {
                Ok(Some(Event::Key(KeyEvent::new(
                    KeyCode::Char('q'),
                    KeyModifiers::NONE,
                ))))
            },
        );

        assert_eq!(res.expect("preserved result"), ExitCode::from(2));
        assert!(buffer_text(&terminal).contains("Status: INCOMPLETE / PARTIAL"));
    }

    #[test]
    fn install_panic_hook_is_idempotent() {
        install_panic_hook();
        install_panic_hook();
        assert!(!TERMINAL_ACTIVE.load(Ordering::Acquire));
    }
}
