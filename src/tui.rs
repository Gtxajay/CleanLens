use std::cmp::Ordering as CmpOrdering;
use std::fmt::Display;
use std::io::{self, Stdout};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, TryRecvError};
use std::sync::{Arc, Mutex};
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

use crate::dir_picker::{
    DirListOutcome, DirListWorker, DirPickerState, PickerEntryKind, PickerError,
};
use crate::explain::{EvidenceLevel, explain_folder};
use crate::file_types::{FileTypeError, FileTypeSummary, compute_file_type_distribution};
use crate::report::{
    FolderChangeKind, FolderDiff, ReportDiff, SavedReport, compare_reports,
    ensure_output_outside_scan_root, escape_for_terminal, read_report_file, write_report_exclusive,
};
use crate::scanner::{
    FolderSummary, ScanError, ScanOutcome, ScanProgress, ScanReport, scan_dir_cancellable,
    scan_dir_with_progress_pinned, validate_scan_root_with_identity,
};

/// Active report-path field on the comparison input screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareField {
    Baseline,
    Current,
}

/// Filter applied to folder diffs in the comparison results view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareFilter {
    /// Hide `Unchanged` folders (default).
    ChangesOnly,
    /// Show only folders with known positive deltas (`is_growing()`).
    Growing,
    /// Show only folders with known negative deltas (`is_shrinking()`).
    Shrinking,
    /// Show only `NotObservedInBaseline` / `NotObservedInCurrent` folders.
    Uncertain,
    /// Show all folders including `Unchanged`.
    All,
}

impl CompareFilter {
    pub fn label(self) -> &'static str {
        match self {
            Self::ChangesOnly => "Changes only",
            Self::Growing => "Growing",
            Self::Shrinking => "Shrinking",
            Self::Uncertain => "Uncertain",
            Self::All => "All",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::ChangesOnly => Self::Growing,
            Self::Growing => Self::Shrinking,
            Self::Shrinking => Self::Uncertain,
            Self::Uncertain => Self::All,
            Self::All => Self::ChangesOnly,
        }
    }
}

/// In-memory state for comparing two saved JSON reports without scanning.
#[derive(Debug, Clone)]
pub struct CompareState {
    pub baseline_input: String,
    pub current_input: String,
    pub active_field: CompareField,
    pub editing: bool,
    pub error: Option<String>,
    pub diff: Option<ReportDiff>,
    pub filter: CompareFilter,
    /// Indices into `diff.folder_diffs` matching `filter` (zero `PathBuf` cloning).
    pub visible_indices: Vec<usize>,
    pub selected: usize,
}

impl Default for CompareState {
    fn default() -> Self {
        Self {
            baseline_input: String::new(),
            current_input: String::new(),
            active_field: CompareField::Baseline,
            editing: true,
            error: None,
            diff: None,
            filter: CompareFilter::ChangesOnly,
            visible_indices: Vec::new(),
            selected: 0,
        }
    }
}

impl CompareState {
    /// Recompute `visible_indices` from `diff.folder_diffs` using `self.filter`.
    pub fn rebuild_visible(&mut self) {
        self.visible_indices.clear();
        let Some(folders) = self.diff.as_ref().and_then(|d| d.folder_diffs.as_ref()) else {
            self.selected = 0;
            return;
        };
        for (idx, f) in folders.iter().enumerate() {
            let matches = match self.filter {
                CompareFilter::ChangesOnly => f.kind != FolderChangeKind::Unchanged,
                CompareFilter::Growing => f.is_growing(),
                CompareFilter::Shrinking => f.is_shrinking(),
                CompareFilter::Uncertain => matches!(
                    f.kind,
                    FolderChangeKind::NotObservedInBaseline
                        | FolderChangeKind::NotObservedInCurrent
                ),
                CompareFilter::All => true,
            };
            if matches {
                self.visible_indices.push(idx);
            }
        }
        if self.visible_indices.is_empty() {
            self.selected = 0;
        } else if self.selected >= self.visible_indices.len() {
            self.selected = self.visible_indices.len() - 1;
        }
    }

    pub fn active_input_mut(&mut self) -> &mut String {
        match self.active_field {
            CompareField::Baseline => &mut self.baseline_input,
            CompareField::Current => &mut self.current_input,
        }
    }
}

/// Active phase of the explicit save-report workflow on Results screens.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum SavePhase {
    /// Save prompt is closed.
    #[default]
    Inactive,
    /// User is entering a destination JSON file path.
    Input,
    /// Path passed outside-root validation; awaiting explicit `Enter` / `y` confirmation.
    Confirm { output_path: PathBuf },
}

/// In-memory state for explicitly saving the active Results [`ScanReport`] to JSON.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SaveReportState {
    pub phase: SavePhase,
    pub input: String,
    pub error: Option<String>,
    pub success: Option<String>,
}

/// Active sub-view within a finished Results screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultsView {
    /// Direct-child browsing with sorting and search.
    Browse,
    /// Global largest-folders list ranked across all `FolderSummary` entries.
    LargestFolders,
    /// Filename-derived file-type distribution across deduplicated report files.
    FileTypes,
}

fn build_largest_folder_indices(report: &ScanReport) -> Vec<usize> {
    let mut indices: Vec<usize> = (0..report.folders.len()).collect();
    indices.sort_by(|&a, &b| {
        let fa = &report.folders[a];
        let fb = &report.folders[b];
        fb.allocated_bytes
            .cmp(&fa.allocated_bytes)
            .then_with(|| fb.logical_bytes.cmp(&fa.logical_bytes))
            .then_with(|| fa.path.cmp(&fb.path))
    });
    indices
}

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

/// Lifecycle state of the TUI's scan workflow.
#[derive(Debug, Clone)]
pub enum TuiScanState {
    /// Initial pre-scan screen with directory path entry and no automatic scan.
    Dashboard {
        input: String,
        editing_path: bool,
        validation_error: Option<String>,
    },
    /// Pre-scan interactive descriptor-backed directory browser (no scanning).
    DirPicker,
    /// Pre-scan confirmation showing read-only safety guarantees before starting.
    Confirm {
        root: PathBuf,
    },
    /// Path-entry screen for comparing two saved JSON reports (no scanning).
    CompareInput,
    /// Results screen displaying a `ReportDiff` loaded from saved reports.
    CompareResults,
    Scanning,
    Completed(ScanReport),
    Incomplete(ScanReport),
    Cancelled,
    FatalError(String),
}

/// TUI application state backed strictly by an in-memory [`ScanReport`] or
/// bounded [`ScanProgress`] snapshot.
#[derive(Debug)]
pub struct TuiApp {
    pub root: String,
    pub state: TuiScanState,
    pub browse: BrowseState,
    /// Active sub-view on the Results screen (`Browse` or `LargestFolders`).
    pub results_view: ResultsView,
    /// Indices into `ScanReport::folders` ranked by allocated bytes desc,
    /// logical bytes desc, path asc.
    pub largest_folder_indices: Vec<usize>,
    /// Selected index inside `largest_folder_indices`.
    pub largest_selected: usize,
    /// Cached file-type distribution computed once from the active `ScanReport`.
    pub file_types: Result<Vec<FileTypeSummary>, FileTypeError>,
    /// Selected index inside `file_types` when `Ok`.
    pub file_types_selected: usize,
    /// Latest throttled live progress snapshot while scanning (or on completion).
    pub live_progress: Option<ScanProgress>,
    /// Partial progress snapshot retained when a scan is cancelled or fails.
    pub partial_progress: Option<ScanProgress>,
    /// Saved-report comparison state (`CompareInput` / `CompareResults`).
    pub compare: CompareState,
    /// Explicit save-report state on Results screens (`w`).
    pub save: SaveReportState,
    /// Descriptor-backed interactive directory picker state (`b` / `r`).
    pub dir_picker: Option<DirPickerState>,
    /// Pinned `(st_dev, st_ino)` of the confirmed scan root, verified by the scanner.
    pub pending_identity: Option<(u64, u64)>,
    /// Context-sensitive help overlay toggle (`?`).
    pub show_help: bool,
}

impl TuiApp {
    /// Construct a [`TuiApp`] on the initial [`TuiScanState::Dashboard`] screen.
    ///
    /// A supplied `initial_path` prefills the input field without starting a scan.
    pub fn dashboard(initial_path: Option<&Path>) -> Self {
        let input = initial_path
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        Self {
            root: input.clone(),
            state: TuiScanState::Dashboard {
                input,
                editing_path: false,
                validation_error: None,
            },
            browse: BrowseState::default(),
            results_view: ResultsView::Browse,
            largest_folder_indices: Vec::new(),
            largest_selected: 0,
            file_types: Ok(Vec::new()),
            file_types_selected: 0,
            live_progress: None,
            partial_progress: None,
            compare: CompareState::default(),
            save: SaveReportState::default(),
            dir_picker: None,
            pending_identity: None,
            show_help: false,
        }
    }

    /// Construct a [`TuiApp`] from a scan root and completed [`ScanReport`].
    pub fn new(root: &Path, report: ScanReport) -> Self {
        let mut browse = BrowseState::default();
        browse.rebuild(&report);
        let largest_folder_indices = build_largest_folder_indices(&report);
        let file_types = compute_file_type_distribution(&report);
        let state = if report.is_incomplete() {
            TuiScanState::Incomplete(report)
        } else {
            TuiScanState::Completed(report)
        };
        Self {
            root: root.to_string_lossy().into_owned(),
            state,
            browse,
            results_view: ResultsView::Browse,
            largest_folder_indices,
            largest_selected: 0,
            file_types,
            file_types_selected: 0,
            live_progress: None,
            partial_progress: None,
            compare: CompareState::default(),
            save: SaveReportState::default(),
            dir_picker: None,
            pending_identity: None,
            show_help: false,
        }
    }

    /// Construct a [`TuiApp`] in the initial [`TuiScanState::Scanning`] state.
    pub fn scanning(root: &Path) -> Self {
        Self {
            root: root.to_string_lossy().into_owned(),
            state: TuiScanState::Scanning,
            browse: BrowseState::default(),
            results_view: ResultsView::Browse,
            largest_folder_indices: Vec::new(),
            largest_selected: 0,
            file_types: Ok(Vec::new()),
            file_types_selected: 0,
            live_progress: None,
            partial_progress: None,
            compare: CompareState::default(),
            save: SaveReportState::default(),
            dir_picker: None,
            pending_identity: None,
            show_help: false,
        }
    }

    /// Construct a [`TuiApp`] in the [`TuiScanState::Cancelled`] state.
    pub fn cancelled(root: &Path) -> Self {
        Self {
            root: root.to_string_lossy().into_owned(),
            state: TuiScanState::Cancelled,
            browse: BrowseState::default(),
            results_view: ResultsView::Browse,
            largest_folder_indices: Vec::new(),
            largest_selected: 0,
            file_types: Ok(Vec::new()),
            file_types_selected: 0,
            live_progress: None,
            partial_progress: None,
            compare: CompareState::default(),
            save: SaveReportState::default(),
            dir_picker: None,
            pending_identity: None,
            show_help: false,
        }
    }

    /// Construct a [`TuiApp`] in the [`TuiScanState::FatalError`] state.
    pub fn fatal_error(root: &Path, message: impl Into<String>) -> Self {
        Self {
            root: root.to_string_lossy().into_owned(),
            state: TuiScanState::FatalError(message.into()),
            browse: BrowseState::default(),
            results_view: ResultsView::Browse,
            largest_folder_indices: Vec::new(),
            largest_selected: 0,
            file_types: Ok(Vec::new()),
            file_types_selected: 0,
            live_progress: None,
            partial_progress: None,
            compare: CompareState::default(),
            save: SaveReportState::default(),
            dir_picker: None,
            pending_identity: None,
            show_help: false,
        }
    }

    /// Open the saved-report comparison input screen without starting a scan.
    pub fn open_compare(&mut self) {
        self.compare.error = None;
        self.compare.editing = true;
        self.state = TuiScanState::CompareInput;
    }

    /// Load both saved JSON reports via [`read_report_file`] and compare them
    /// via [`compare_reports`]. Never triggers a filesystem scan.
    pub fn load_comparison(&mut self) -> bool {
        self.compare.diff = None;
        self.compare.visible_indices.clear();
        self.compare.selected = 0;
        if self.compare.baseline_input.is_empty() || self.compare.current_input.is_empty() {
            self.compare.error =
                Some("Please enter paths for both baseline and current reports.".to_string());
            self.compare.editing = true;
            return false;
        }
        let baseline = match read_report_file(Path::new(&self.compare.baseline_input)) {
            Ok(r) => r,
            Err(err) => {
                self.compare.error = Some(format!("Baseline report error: {err}"));
                self.compare.editing = false;
                return false;
            }
        };
        let current = match read_report_file(Path::new(&self.compare.current_input)) {
            Ok(r) => r,
            Err(err) => {
                self.compare.error = Some(format!("Current report error: {err}"));
                self.compare.editing = false;
                return false;
            }
        };
        match compare_reports(&baseline, &current) {
            Ok(diff) => {
                self.compare.error = None;
                self.compare.editing = false;
                self.compare.filter = CompareFilter::ChangesOnly;
                self.compare.selected = 0;
                self.compare.diff = Some(diff);
                self.compare.rebuild_visible();
                self.state = TuiScanState::CompareResults;
                true
            }
            Err(err) => {
                self.compare.error = Some(format!("Comparison error: {err}"));
                self.compare.editing = false;
                false
            }
        }
    }

    /// Handle a key press on the `CompareInput` screen.
    pub fn handle_compare_input_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        if self.compare.editing {
            match key.code {
                KeyCode::Esc => {
                    self.compare.editing = false;
                }
                KeyCode::Tab | KeyCode::Down | KeyCode::Up => {
                    self.compare.active_field = match self.compare.active_field {
                        CompareField::Baseline => CompareField::Current,
                        CompareField::Current => CompareField::Baseline,
                    };
                }
                KeyCode::Enter => {
                    self.load_comparison();
                }
                KeyCode::Backspace => {
                    self.compare.active_input_mut().pop();
                    self.compare.error = None;
                }
                KeyCode::Char(ch)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    self.compare.active_input_mut().push(ch);
                    self.compare.error = None;
                }
                _ => {}
            }
        } else {
            match key.code {
                KeyCode::Tab | KeyCode::Down | KeyCode::Up => {
                    self.compare.active_field = match self.compare.active_field {
                        CompareField::Baseline => CompareField::Current,
                        CompareField::Current => CompareField::Baseline,
                    };
                }
                KeyCode::Char('e') | KeyCode::Char('/') => {
                    self.compare.editing = true;
                    self.compare.error = None;
                }
                KeyCode::Enter => {
                    self.load_comparison();
                }
                KeyCode::Char('d') | KeyCode::Esc => {
                    self.return_to_dashboard();
                }
                _ => {}
            }
        }
    }

    /// Handle a key press on the `CompareResults` screen.
    pub fn handle_compare_results_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                if self.compare.selected > 0 {
                    self.compare.selected -= 1;
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.compare.selected + 1 < self.compare.visible_indices.len() {
                    self.compare.selected += 1;
                }
            }
            KeyCode::Char('f') => {
                self.compare.filter = self.compare.filter.next();
                self.compare.rebuild_visible();
            }
            KeyCode::Char('e') => {
                self.compare.editing = true;
                self.compare.error = None;
                self.state = TuiScanState::CompareInput;
            }
            KeyCode::Char('d') => {
                self.return_to_dashboard();
            }
            _ => {}
        }
    }

    /// Return from Results or Compare back to the Dashboard without starting a scan.
    pub fn return_to_dashboard(&mut self) {
        let input = self.root.clone();
        self.browse = BrowseState::default();
        self.results_view = ResultsView::Browse;
        self.largest_folder_indices.clear();
        self.largest_selected = 0;
        self.file_types = Ok(Vec::new());
        self.file_types_selected = 0;
        self.live_progress = None;
        self.partial_progress = None;
        self.compare = CompareState::default();
        self.save = SaveReportState::default();
        self.dir_picker = None;
        self.pending_identity = None;
        self.show_help = false;
        self.state = TuiScanState::Dashboard {
            input,
            editing_path: false,
            validation_error: None,
        };
    }

    /// Cycle between `Browse`, `LargestFolders`, and `FileTypes` views on the Results screen.
    pub fn toggle_results_view(&mut self) {
        if self.report().is_none() {
            return;
        }
        self.results_view = match self.results_view {
            ResultsView::Browse => ResultsView::LargestFolders,
            ResultsView::LargestFolders => ResultsView::FileTypes,
            ResultsView::FileTypes => ResultsView::Browse,
        };
    }

    /// Return the currently highlighted [`FolderSummary`] for explanation display.
    pub fn selected_folder(&self) -> Option<&FolderSummary> {
        let report = self.report()?;
        match self.results_view {
            ResultsView::FileTypes => None,
            ResultsView::LargestFolders => self
                .largest_folder_indices
                .get(self.largest_selected)
                .and_then(|&idx| report.folders.get(idx)),
            ResultsView::Browse => match self.browse.entries.get(self.browse.selected) {
                Some(&BrowseEntry::Folder(idx)) => report.folders.get(idx),
                _ => self
                    .browse
                    .current_folder_idx
                    .and_then(|idx| report.folders.get(idx)),
            },
        }
    }

    /// Return the underlying [`ScanReport`] when a scan has finished.
    pub fn report(&self) -> Option<&ScanReport> {
        match &self.state {
            TuiScanState::Completed(report) | TuiScanState::Incomplete(report) => Some(report),
            TuiScanState::Dashboard { .. }
            | TuiScanState::DirPicker
            | TuiScanState::Confirm { .. }
            | TuiScanState::CompareInput
            | TuiScanState::CompareResults
            | TuiScanState::Scanning
            | TuiScanState::Cancelled
            | TuiScanState::FatalError(_) => None,
        }
    }

    /// Returns `true` when the underlying scan report is incomplete.
    pub fn is_incomplete(&self) -> bool {
        matches!(self.state, TuiScanState::Incomplete(_))
    }

    /// Validate the Dashboard path with [`validate_scan_root`] and move to
    /// [`TuiScanState::Confirm`] on success.
    pub fn validate_and_confirm(&mut self) -> bool {
        let input = match &self.state {
            TuiScanState::Dashboard { input, .. } => input.clone(),
            _ => return false,
        };
        if input.is_empty() {
            self.state = TuiScanState::Dashboard {
                input,
                editing_path: true,
                validation_error: Some("Please enter a directory path.".to_string()),
            };
            return false;
        }
        let path = PathBuf::from(&input);
        match validate_scan_root_with_identity(&path, None) {
            Ok((dev, ino)) => {
                self.root = input;
                self.pending_identity = Some((dev, ino));
                self.state = TuiScanState::Confirm { root: path };
                true
            }
            Err(err) => {
                self.pending_identity = None;
                self.state = TuiScanState::Dashboard {
                    input,
                    editing_path: false,
                    validation_error: Some(format!("{err:?}")),
                };
                false
            }
        }
    }

    /// Revalidate the confirmed root immediately before spawning the scan worker.
    ///
    /// On failure, transitions back to [`TuiScanState::Dashboard`] with the error.
    pub fn revalidate_for_scan(&mut self) -> Option<PathBuf> {
        let root = match &self.state {
            TuiScanState::Confirm { root } => root.clone(),
            _ => return None,
        };
        match validate_scan_root_with_identity(&root, self.pending_identity) {
            Ok((dev, ino)) => {
                self.pending_identity = Some((dev, ino));
                self.root = root.to_string_lossy().into_owned();
                self.live_progress = None;
                self.partial_progress = None;
                self.state = TuiScanState::Scanning;
                Some(root)
            }
            Err(err) => {
                self.pending_identity = None;
                let input = root.to_string_lossy().into_owned();
                self.state = TuiScanState::Dashboard {
                    input,
                    editing_path: false,
                    validation_error: Some(format!("Root revalidation failed: {err:?}")),
                };
                None
            }
        }
    }

    /// Open the interactive descriptor-backed directory picker at `$HOME` (or `/` if `from_root`).
    pub fn open_dir_picker(&mut self, from_root: bool) {
        let res = if from_root {
            DirPickerState::from_root()
        } else {
            DirPickerState::from_home()
        };
        match res {
            Ok(picker) => {
                self.dir_picker = Some(picker);
                self.show_help = false;
                self.state = TuiScanState::DirPicker;
            }
            Err(err) => {
                let input = self.root.clone();
                self.dir_picker = None;
                self.state = TuiScanState::Dashboard {
                    input,
                    editing_path: false,
                    validation_error: Some(format!(
                        "{err} (press r to browse from '/' or e to enter a path)"
                    )),
                };
            }
        }
    }

    /// Handle a key press while in `TuiScanState::DirPicker`.
    pub fn handle_dir_picker_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        if self.show_help {
            if matches!(key.code, KeyCode::Char('?') | KeyCode::Esc) {
                self.show_help = false;
            }
            return;
        }
        let Some(ref mut picker) = self.dir_picker else {
            self.return_to_dashboard();
            return;
        };

        if picker.filter_active {
            match key.code {
                KeyCode::Esc => {
                    picker.filter_active = false;
                    picker.filter_query.clear();
                    picker.rebuild_visible();
                    picker.selected = 0;
                }
                KeyCode::Enter => {
                    picker.filter_active = false;
                }
                KeyCode::Backspace => {
                    picker.filter_query.pop();
                    picker.rebuild_visible();
                    picker.selected = 0;
                }
                KeyCode::Char(ch)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    picker.filter_query.push(ch);
                    picker.rebuild_visible();
                    picker.selected = 0;
                }
                _ => {}
            }
            return;
        }

        match key.code {
            KeyCode::Esc => {
                self.dir_picker = None;
                self.return_to_dashboard();
            }
            KeyCode::Char('?') => {
                self.show_help = true;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if picker.selected > 0 {
                    picker.selected -= 1;
                }
                picker.error = None;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if picker.selected + 1 < picker.visible_indices.len() {
                    picker.selected += 1;
                }
                picker.error = None;
            }
            KeyCode::Char('.') => {
                picker.toggle_hidden();
                picker.error = None;
            }
            KeyCode::Char('/') => {
                picker.filter_active = true;
                picker.error = None;
            }
            KeyCode::Backspace | KeyCode::Left => {
                if let Err(err) = picker.go_parent() {
                    picker.error = Some(err.to_string());
                }
            }
            KeyCode::Enter => {
                let target = picker.listing.as_ref().and_then(|l| {
                    picker
                        .visible_indices
                        .get(picker.selected)
                        .map(|&i| l.entries[i].clone())
                });
                if let Some(entry) = target
                    && let Err(err) = picker.open_child(&entry)
                {
                    picker.error = Some(err.to_string());
                }
            }
            KeyCode::Char(' ') | KeyCode::Char('s') => {
                let use_current = if key.code == KeyCode::Char('s') {
                    true
                } else {
                    match picker.listing.as_ref().and_then(|l| {
                        picker
                            .visible_indices
                            .get(picker.selected)
                            .map(|&i| &l.entries[i].kind)
                    }) {
                        // Selecting a highlighted directory scans that directory;
                        // symlinks/special files are explicitly refused;
                        // files or empty listings select the currently browsed directory.
                        Some(PickerEntryKind::Directory)
                        | Some(PickerEntryKind::Symlink)
                        | Some(PickerEntryKind::Special) => false,
                        Some(PickerEntryKind::File) | None => true,
                    }
                };
                match picker.select_for_scan(use_current) {
                    Ok(selected) => {
                        self.root = selected.path.to_string_lossy().into_owned();
                        self.pending_identity = Some((selected.dev, selected.ino));
                        self.dir_picker = None;
                        self.state = TuiScanState::Confirm {
                            root: selected.path,
                        };
                    }
                    Err(err) => {
                        if let Some(ref mut p) = self.dir_picker {
                            p.error = Some(err.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// Apply a [`ScanOutcome`] from [`scan_dir_with_progress`].
    pub fn apply_scan_outcome(&mut self, outcome: ScanOutcome) -> Option<ScanError> {
        match outcome {
            ScanOutcome::Completed { report, progress } => {
                self.live_progress = Some(progress);
                self.partial_progress = None;
                self.apply_worker_result(Ok(report))
            }
            ScanOutcome::Cancelled { partial } => {
                self.live_progress = Some(partial);
                self.partial_progress = Some(partial);
                self.apply_worker_result(Err(ScanError::Cancelled))
            }
            ScanOutcome::Failed { error, partial } => {
                self.live_progress = Some(partial);
                self.partial_progress = Some(partial);
                self.apply_worker_result(Err(error))
            }
        }
    }

    /// Handle a key press on the Dashboard screen.
    pub fn handle_dashboard_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        let (mut input, editing_path) = match &self.state {
            TuiScanState::Dashboard {
                input,
                editing_path,
                ..
            } => (input.clone(), *editing_path),
            _ => return,
        };

        if editing_path {
            match key.code {
                KeyCode::Esc => {
                    self.state = TuiScanState::Dashboard {
                        input,
                        editing_path: false,
                        validation_error: None,
                    };
                }
                KeyCode::Enter => {
                    self.state = TuiScanState::Dashboard {
                        input,
                        editing_path: false,
                        validation_error: None,
                    };
                    self.validate_and_confirm();
                }
                KeyCode::Backspace => {
                    input.pop();
                    self.state = TuiScanState::Dashboard {
                        input,
                        editing_path: true,
                        validation_error: None,
                    };
                }
                KeyCode::Char(ch)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    input.push(ch);
                    self.state = TuiScanState::Dashboard {
                        input,
                        editing_path: true,
                        validation_error: None,
                    };
                }
                _ => {}
            }
        } else {
            match key.code {
                KeyCode::Enter => {
                    self.validate_and_confirm();
                }
                KeyCode::Char('b') => {
                    self.open_dir_picker(false);
                }
                KeyCode::Char('r') => {
                    self.open_dir_picker(true);
                }
                KeyCode::Char('?') => {
                    self.show_help = !self.show_help;
                }
                KeyCode::Char('e') | KeyCode::Char('/') => {
                    self.show_help = false;
                    self.state = TuiScanState::Dashboard {
                        input,
                        editing_path: true,
                        validation_error: None,
                    };
                }
                KeyCode::Char('c') => {
                    self.show_help = false;
                    self.open_compare();
                }
                _ => {}
            }
        }
    }

    /// Handle a key press on the Confirmation screen.
    ///
    /// Returns `Some(root)` only when the user explicitly confirms AND immediate
    /// revalidation via [`validate_scan_root`] succeeds.
    pub fn handle_confirm_key(&mut self, key: KeyEvent) -> Option<PathBuf> {
        if key.kind != KeyEventKind::Press {
            return None;
        }
        let root = match &self.state {
            TuiScanState::Confirm { root } => root.clone(),
            _ => return None,
        };
        match key.code {
            KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('Y') => self.revalidate_for_scan(),
            KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                self.pending_identity = None;
                self.state = TuiScanState::Dashboard {
                    input: root.to_string_lossy().into_owned(),
                    editing_path: false,
                    validation_error: None,
                };
                None
            }
            _ => None,
        }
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
                self.largest_folder_indices = build_largest_folder_indices(&report);
                self.largest_selected = 0;
                self.file_types = compute_file_type_distribution(&report);
                self.file_types_selected = 0;
                self.results_view = ResultsView::Browse;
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

    /// Open the explicit save-report prompt without writing anything to disk.
    pub fn open_save_report(&mut self) {
        if self.report().is_none() {
            return;
        }
        self.save.phase = SavePhase::Input;
        self.save.error = None;
        self.save.success = None;
    }

    /// Validate the entered destination path and move to `SavePhase::Confirm`.
    fn validate_save_input(&mut self) {
        let trimmed = self.save.input.trim();
        if trimmed.is_empty() {
            self.save.error = Some("Please enter a destination JSON file path.".to_string());
            return;
        }
        let out_path = PathBuf::from(trimmed);
        let root_path = Path::new(&self.root);
        if let Err(err) = ensure_output_outside_scan_root(root_path, &out_path) {
            self.save.error = Some(format!("Output path rejected: {err}"));
            return;
        }
        self.save.error = None;
        self.save.phase = SavePhase::Confirm {
            output_path: out_path,
        };
    }

    /// Revalidate and atomically save the active `ScanReport` using existing exclusive
    /// report-writing helpers. Never overwrites existing files or drops scan results.
    fn execute_save_report(&mut self, output_path: PathBuf) {
        let root_path = Path::new(&self.root);
        if let Err(err) = ensure_output_outside_scan_root(root_path, &output_path) {
            self.save.error = Some(format!("Output path rejected: {err}"));
            self.save.phase = SavePhase::Input;
            return;
        }
        let Some(report) = self.report() else {
            self.save.error = Some("No scan report available to save.".to_string());
            self.save.phase = SavePhase::Inactive;
            return;
        };
        let json = match SavedReport::from_scan_report(root_path, report)
            .and_then(|saved| saved.to_json_pretty())
        {
            Ok(json) => json,
            Err(err) => {
                self.save.error = Some(format!("Serialization failed: {err}"));
                self.save.phase = SavePhase::Input;
                return;
            }
        };
        if let Err(err) = write_report_exclusive(&output_path, &json) {
            self.save.error = Some(format!("Save failed: {err}"));
            self.save.phase = SavePhase::Input;
            return;
        }
        self.save.error = None;
        self.save.success = Some(format!("Saved report to {}", output_path.to_string_lossy()));
        self.save.phase = SavePhase::Inactive;
    }

    fn handle_save_key(&mut self, key: KeyEvent) {
        match self.save.phase.clone() {
            SavePhase::Inactive => {}
            SavePhase::Input => match key.code {
                KeyCode::Esc => {
                    self.save.phase = SavePhase::Inactive;
                    self.save.error = None;
                }
                KeyCode::Enter => self.validate_save_input(),
                KeyCode::Backspace => {
                    self.save.input.pop();
                    self.save.error = None;
                }
                KeyCode::Char(ch)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    self.save.input.push(ch);
                    self.save.error = None;
                }
                _ => {}
            },
            SavePhase::Confirm { output_path } => match key.code {
                KeyCode::Enter | KeyCode::Char('y') => self.execute_save_report(output_path),
                KeyCode::Char('e') => {
                    self.save.phase = SavePhase::Input;
                    self.save.error = None;
                }
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('b') => {
                    self.save.phase = SavePhase::Inactive;
                    self.save.error = None;
                }
                _ => {}
            },
        }
    }

    /// Handle a key press while browsing or searching a finished scan report.
    pub fn handle_browse_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        if self.save.phase != SavePhase::Inactive {
            self.handle_save_key(key);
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

        if self.results_view == ResultsView::FileTypes {
            let len = self.file_types.as_ref().map_or(0, Vec::len);
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    if self.file_types_selected > 0 {
                        self.file_types_selected -= 1;
                    }
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    if self.file_types_selected + 1 < len {
                        self.file_types_selected += 1;
                    }
                }
                KeyCode::Char('f') | KeyCode::Tab => self.toggle_results_view(),
                KeyCode::Char('w') => self.open_save_report(),
                KeyCode::Char('d') => self.return_to_dashboard(),
                _ => {}
            }
            return;
        }

        if self.results_view == ResultsView::LargestFolders {
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    if self.largest_selected > 0 {
                        self.largest_selected -= 1;
                    }
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    if self.largest_selected + 1 < self.largest_folder_indices.len() {
                        self.largest_selected += 1;
                    }
                }
                KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => {
                    let target = self
                        .largest_folder_indices
                        .get(self.largest_selected)
                        .and_then(|&idx| self.report().map(|r| r.folders[idx].path.clone()));
                    if let Some(dir) = target {
                        self.browse.current_dir = dir;
                        self.browse.search_query.clear();
                        self.browse.search_active = false;
                        self.browse.selected = 0;
                        if let Some(report_ref) = match &self.state {
                            TuiScanState::Completed(r) | TuiScanState::Incomplete(r) => Some(r),
                            _ => None,
                        } {
                            self.browse.rebuild(report_ref);
                        }
                        self.results_view = ResultsView::Browse;
                    }
                }
                KeyCode::Char('f') | KeyCode::Tab => self.toggle_results_view(),
                KeyCode::Char('w') => self.open_save_report(),
                KeyCode::Char('d') => self.return_to_dashboard(),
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
            KeyCode::Char('f') | KeyCode::Tab => self.toggle_results_view(),
            KeyCode::Char('w') => self.open_save_report(),
            KeyCode::Char('d') => self.return_to_dashboard(),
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
    latest_progress: Arc<Mutex<Option<ScanProgress>>>,
}

impl WorkerGuard {
    fn spawn(root: &Path) -> io::Result<(Self, mpsc::Receiver<Result<ScanReport, ScanError>>)> {
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let worker_root = root.to_path_buf();
        let latest_progress = Arc::new(Mutex::new(None));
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
                latest_progress,
            },
            rx,
        ))
    }

    fn spawn_with_progress_pinned(
        root: &Path,
        expected_identity: Option<(u64, u64)>,
    ) -> io::Result<(Self, mpsc::Receiver<ScanOutcome>)> {
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let worker_root = root.to_path_buf();
        let latest_progress = Arc::new(Mutex::new(None));
        let worker_progress = Arc::clone(&latest_progress);
        let (tx, rx) = mpsc::channel();
        let handle = std::thread::Builder::new()
            .name("cleanlens-scan".to_string())
            .spawn(move || {
                let outcome = scan_dir_with_progress_pinned(
                    &worker_root,
                    expected_identity,
                    &worker_cancel,
                    Duration::from_millis(100),
                    |snap| {
                        // Constant-memory latest-snapshot overwrite; never blocks on a full queue.
                        if let Ok(mut slot) = worker_progress.try_lock() {
                            *slot = Some(snap);
                        }
                    },
                );
                let _ = tx.send(outcome);
            })?;
        Ok((
            Self {
                cancel,
                handle: Some(handle),
                latest_progress,
            },
            rx,
        ))
    }

    fn take_latest_progress(&self) -> Option<ScanProgress> {
        self.latest_progress.try_lock().ok().and_then(|g| *g)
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
        "DASHBOARD" | "BROWSE FOLDERS" => Style::default()
            .fg(Color::Blue)
            .add_modifier(Modifier::BOLD),
        "CONFIRM" => Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
        "COMPARE INPUT" | "COMPARE" => Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
        "COMPLETE" => Style::default()
            .fg(Color::Green)
            .add_modifier(Modifier::BOLD),
        "INCOMPLETE / PARTIAL" => Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
        "SCANNING" => Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
        "CANCELLED" | "CANCELLED / PARTIAL" => Style::default()
            .fg(Color::Magenta)
            .add_modifier(Modifier::BOLD),
        "FATAL ERROR" => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        _ => Style::default().add_modifier(Modifier::BOLD),
    }
}

fn format_progress_lines(progress: &ScanProgress, header_line: &str) -> Vec<Line<'static>> {
    let mut lines = vec![
        Line::from(Span::styled(
            header_line.to_string(),
            Style::default().fg(Color::Cyan),
        )),
        Line::from(format!(
            "Files found so far (pre-dedup): {}",
            progress.files_observed
        )),
        Line::from(vec![
            Span::raw("Logical bytes found so far (est.): "),
            Span::styled(
                format!("{} B", progress.logical_bytes_observed),
                Style::default().fg(Color::Cyan),
            ),
        ]),
        Line::from(vec![
            Span::raw("Allocated bytes found so far (est.): "),
            Span::styled(
                format!("{} B", progress.allocated_bytes_observed),
                Style::default().fg(Color::Green),
            ),
        ]),
        Line::from(format!(
            "Skipped symlinks: {} | Skipped mounts: {} | Errors: {}",
            progress.skipped_symlinks, progress.skipped_mount_points, progress.errors
        )),
        Line::from(format!(
            "Elapsed: {:.2}s (no percentage or ETA)",
            progress.elapsed.as_secs_f64()
        )),
        Line::from(Span::styled(
            "Note: live counts include repeated hard links and may exceed final totals.",
            Style::default().fg(Color::DarkGray),
        )),
    ];
    if progress.saturated {
        lines.push(Line::from(Span::styled(
            "WARNING: one or more live progress counters saturated at u64::MAX.",
            Style::default().fg(Color::Yellow),
        )));
    }
    lines
}

fn fmt_signed_i128(delta: i128) -> String {
    if delta > 0 {
        format!("+{delta}")
    } else {
        delta.to_string()
    }
}

fn render_compare_folder_lines(
    folders: &[FolderDiff],
    compare: &CompareState,
    viewport_rows: usize,
) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from(Span::styled(
        "Folder totals are nested; do not add rows together.",
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
    ))];
    if compare.visible_indices.is_empty() {
        lines.push(Line::from(Span::styled(
            "  (no folders match current filter)",
            Style::default().fg(Color::DarkGray),
        )));
        return lines;
    }
    let max_rows = viewport_rows.saturating_sub(1).max(1);
    let total = compare.visible_indices.len();
    let scroll_start = if compare.selected >= max_rows {
        (compare.selected + 1).saturating_sub(max_rows)
    } else {
        0
    };
    let scroll_end = (scroll_start + max_rows).min(total);
    let selected_row_style = Style::default()
        .bg(Color::DarkGray)
        .fg(Color::White)
        .add_modifier(Modifier::BOLD);

    for (offset, &folder_idx) in compare.visible_indices[scroll_start..scroll_end]
        .iter()
        .enumerate()
    {
        let idx = scroll_start + offset;
        let is_selected = idx == compare.selected;
        let marker = if is_selected { ">" } else { " " };
        let f = &folders[folder_idx];
        let display_path = if f.path.is_empty() {
            "/".to_string()
        } else {
            escape_for_terminal(&f.path)
        };
        let (label, label_style) = match f.kind {
            FolderChangeKind::Added => ("Added", Style::default().fg(Color::Green)),
            FolderChangeKind::Removed => ("Removed", Style::default().fg(Color::Red)),
            FolderChangeKind::NotObservedInBaseline => (
                "NOT OBSERVED IN BASELINE",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            FolderChangeKind::NotObservedInCurrent => (
                "NOT OBSERVED",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            FolderChangeKind::Changed => ("Changed", Style::default().fg(Color::Cyan)),
            FolderChangeKind::Unchanged => ("Unchanged", Style::default().fg(Color::DarkGray)),
        };
        let inc_tag = if f.baseline_incomplete == Some(true) || f.current_incomplete == Some(true) {
            " [INCOMPLETE]"
        } else {
            ""
        };
        let body = match f.kind {
            FolderChangeKind::NotObservedInBaseline => format!(
                ": delta unknown (cur alloc {} B, log {} B, files {}){inc_tag}",
                f.current_allocated_bytes.unwrap_or(0),
                f.current_logical_bytes.unwrap_or(0),
                f.current_file_count.unwrap_or(0),
            ),
            FolderChangeKind::NotObservedInCurrent => format!(
                ": delta unknown (base alloc {} B, log {} B, files {}){inc_tag}",
                f.baseline_allocated_bytes.unwrap_or(0),
                f.baseline_logical_bytes.unwrap_or(0),
                f.baseline_file_count.unwrap_or(0),
            ),
            _ => format!(
                ": alloc {} B | log {} B | files {}{inc_tag}",
                fmt_signed_i128(f.allocated_bytes_delta.unwrap_or(0)),
                fmt_signed_i128(f.logical_bytes_delta.unwrap_or(0)),
                fmt_signed_i128(f.file_count_delta.unwrap_or(0)),
            ),
        };
        let mut spans = vec![
            Span::raw(format!("{marker} ")),
            Span::styled(format!("[{label}]"), label_style),
            Span::raw(format!(" {display_path}{body}")),
        ];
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

fn render_compare_details(diff: &ReportDiff) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from(format!(
        "Added files: {} | Removed files: {}",
        diff.added_files.len(),
        diff.removed_files.len()
    ))];
    for path in diff.added_files.iter().take(2) {
        lines.push(Line::from(vec![
            Span::styled("  [+] ", Style::default().fg(Color::Green)),
            Span::raw(escape_for_terminal(path)),
        ]));
    }
    if diff.added_files.len() > 2 {
        lines.push(Line::from(Span::styled(
            format!("  ... (+{} more added)", diff.added_files.len() - 2),
            Style::default().fg(Color::DarkGray),
        )));
    }
    for path in diff.removed_files.iter().take(2) {
        lines.push(Line::from(vec![
            Span::styled("  [-] ", Style::default().fg(Color::Red)),
            Span::raw(escape_for_terminal(path)),
        ]));
    }
    if diff.removed_files.len() > 2 {
        lines.push(Line::from(Span::styled(
            format!("  ... (+{} more removed)", diff.removed_files.len() - 2),
            Style::default().fg(Color::DarkGray),
        )));
    }
    lines
}

fn render_dir_picker_lines(picker: &DirPickerState, viewport_rows: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let Some(ref listing) = picker.listing else {
        if let Some(ref err) = picker.error {
            lines.push(Line::from(Span::styled(
                format!("Unable to list directory: {}", escape_for_terminal(err)),
                Style::default().fg(Color::Red),
            )));
            lines.push(Line::from(Span::styled(
                "Press Bksp/← for parent, s to select current directory, or Esc for Dashboard.",
                Style::default().fg(Color::DarkGray),
            )));
        } else {
            lines.push(Line::from(Span::styled(
                "Loading directory entries safely (O_PATH | O_NOFOLLOW)...",
                Style::default().fg(Color::Cyan),
            )));
        }
        return lines;
    };
    if picker.visible_indices.is_empty() {
        let msg = if listing.entries.is_empty() {
            "  (empty directory — press s or Space to scan this folder, or Bksp/← for parent)"
        } else {
            "  (no matching entries — press . for dotfiles, / to filter, or s to scan current folder)"
        };
        lines.push(Line::from(Span::styled(
            msg,
            Style::default().fg(Color::DarkGray),
        )));
        return lines;
    }

    let max_rows = viewport_rows.max(1);
    let total = picker.visible_indices.len();
    let scroll_start = if picker.selected >= max_rows {
        (picker.selected + 1).saturating_sub(max_rows)
    } else {
        0
    };
    let scroll_end = (scroll_start + max_rows).min(total);
    let selected_row_style = Style::default()
        .bg(Color::DarkGray)
        .fg(Color::White)
        .add_modifier(Modifier::BOLD);

    for (offset, &entry_idx) in picker.visible_indices[scroll_start..scroll_end]
        .iter()
        .enumerate()
    {
        let idx = scroll_start + offset;
        let is_selected = idx == picker.selected;
        let marker = if is_selected { ">" } else { " " };
        let entry = &listing.entries[entry_idx];
        let name = escape_for_terminal(&entry.name);
        let line = match entry.kind {
            PickerEntryKind::Directory => Line::from(vec![Span::styled(
                format!("{marker} [DIR]     {name}/"),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )]),
            PickerEntryKind::File => Line::from(Span::styled(
                format!("{marker} [FILE]    {name}"),
                Style::default().fg(Color::DarkGray),
            )),
            PickerEntryKind::Symlink => Line::from(Span::styled(
                format!("{marker} [SYMLINK] {name} (not followed)"),
                Style::default().fg(Color::Yellow),
            )),
            PickerEntryKind::Special => Line::from(Span::styled(
                format!("{marker} [SPECIAL] {name} (pipe/sock/device)"),
                Style::default().fg(Color::Magenta),
            )),
        };
        if is_selected {
            lines.push(line.style(selected_row_style));
        } else {
            lines.push(line);
        }
    }
    lines
}

fn render_save_overlay_panel(save: &SaveReportState) -> (String, Style, Vec<Line<'static>>) {
    match &save.phase {
        SavePhase::Inactive => (String::new(), Style::default(), Vec::new()),
        SavePhase::Input => {
            let mut lines = vec![
                Line::from(Span::styled(
                    "Save current scan report as schema v2 JSON (exclusive, no overwrite).",
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(format!(
                    "> Output path: {}_",
                    escape_for_terminal(&save.input)
                )),
                Line::from("• Refuses paths inside the scanned root."),
                Line::from("• Never overwrites an existing file or follows symlinks."),
            ];
            if let Some(ref err) = save.error {
                lines.push(Line::from(vec![
                    Span::styled("Error: ", Style::default().fg(Color::Red)),
                    Span::raw(escape_for_terminal(err)),
                ]));
            }
            (
                " Save Report (Enter path) ".to_string(),
                Style::default().fg(Color::Yellow),
                lines,
            )
        }
        SavePhase::Confirm { output_path } => {
            let shown = escape_for_terminal(&output_path.to_string_lossy());
            let mut lines = vec![
                Line::from(Span::styled(
                    "Confirm writing schema v2 JSON report:",
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(format!("  Destination: {shown}")),
                Line::from("• Exclusive atomic write (0600 temp + RENAME_NOREPLACE)."),
                Line::from("• Will not overwrite existing files or follow symlinks."),
                Line::from("• Scan results remain open in the TUI afterward."),
            ];
            if let Some(ref err) = save.error {
                lines.push(Line::from(vec![
                    Span::styled("Error: ", Style::default().fg(Color::Red)),
                    Span::raw(escape_for_terminal(err)),
                ]));
            }
            (
                " Confirm Save Report ".to_string(),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
                lines,
            )
        }
    }
}

fn render_file_types_lines(
    file_types: &Result<Vec<FileTypeSummary>, FileTypeError>,
    incomplete: bool,
    selected: usize,
    viewport_rows: usize,
) -> Vec<Line<'static>> {
    let header_line = if incomplete {
        Line::from(Span::styled(
            "PARTIAL DISTRIBUTION (incomplete scan) — hard links attributed to first path.",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ))
    } else {
        Line::from(Span::styled(
            "Filename-only (no content reads) — hard links attributed to first path.",
            Style::default().fg(Color::Cyan),
        ))
    };
    let mut lines = vec![header_line];
    let list = match file_types {
        Err(err) => {
            lines.push(Line::from(vec![
                Span::styled("Unavailable: ", Style::default().fg(Color::Red)),
                Span::raw(escape_for_terminal(&err.to_string())),
            ]));
            return lines;
        }
        Ok(list) => list,
    };
    if list.is_empty() {
        lines.push(Line::from(Span::styled(
            "  (no files in distribution)",
            Style::default().fg(Color::DarkGray),
        )));
        return lines;
    }

    let max_rows = viewport_rows.saturating_sub(1).max(1);
    let total = list.len();
    let clamped = selected.min(total - 1);
    let scroll_start = if clamped >= max_rows {
        (clamped + 1).saturating_sub(max_rows)
    } else {
        0
    };
    let scroll_end = (scroll_start + max_rows).min(total);
    let selected_row_style = Style::default()
        .bg(Color::DarkGray)
        .fg(Color::White)
        .add_modifier(Modifier::BOLD);

    for (offset, item) in list[scroll_start..scroll_end].iter().enumerate() {
        let idx = scroll_start + offset;
        let is_selected = idx == clamped;
        let marker = if is_selected { ">" } else { " " };
        let label = escape_for_terminal(&item.label);
        let mut spans = vec![
            Span::styled(
                format!("{marker} {label}"),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(" | files: {} | ", item.file_count)),
            Span::styled(
                format!("alloc: {} B", item.allocated_bytes),
                Style::default().fg(Color::Green),
            ),
            Span::raw(" | "),
            Span::styled(
                format!("log: {} B", item.logical_bytes),
                Style::default().fg(Color::Cyan),
            ),
        ];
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

fn render_largest_folders_lines(
    report: &ScanReport,
    indices: &[usize],
    selected: usize,
    viewport_rows: usize,
) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from(Span::styled(
        "Folder totals are nested; do not add rows together.",
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
    ))];
    if indices.is_empty() {
        lines.push(Line::from(Span::styled(
            "  (folder summaries unavailable)",
            Style::default().fg(Color::DarkGray),
        )));
        return lines;
    }

    let max_rows = viewport_rows.saturating_sub(1).max(1);
    let total = indices.len();
    let scroll_start = if selected >= max_rows {
        (selected + 1).saturating_sub(max_rows)
    } else {
        0
    };
    let scroll_end = (scroll_start + max_rows).min(total);
    let selected_row_style = Style::default()
        .bg(Color::DarkGray)
        .fg(Color::White)
        .add_modifier(Modifier::BOLD);

    for (offset, &folder_idx) in indices[scroll_start..scroll_end].iter().enumerate() {
        let idx = scroll_start + offset;
        let is_selected = idx == selected;
        let marker = if is_selected { ">" } else { " " };
        let folder = &report.folders[folder_idx];
        let display_path = if folder.path.as_os_str().is_empty() {
            "/".to_string()
        } else {
            escape_for_terminal(&folder.path.to_string_lossy())
        };
        let mut spans = vec![
            Span::styled(
                format!("{marker} [DIR]  {display_path}"),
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
            spans.push(Span::styled(
                " [INCOMPLETE]",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ));
        }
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

fn append_selected_explanation(details: &mut Vec<Line<'static>>, app: &TuiApp) {
    let Some(folder) = app.selected_folder() else {
        return;
    };
    let explanation = explain_folder(Path::new(&app.root), folder);
    let level_style = match explanation.evidence_level {
        EvidenceLevel::Confirmed => Style::default()
            .fg(Color::Green)
            .add_modifier(Modifier::BOLD),
        EvidenceLevel::Likely => Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
        EvidenceLevel::Unknown => Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    };
    let display_path = if explanation.rel_path.is_empty() {
        "/".to_string()
    } else {
        escape_for_terminal(&explanation.rel_path)
    };
    let mut body = format!(
        ": {display_path} — {} (Evidence: {})",
        escape_for_terminal(&explanation.purpose),
        escape_for_terminal(&explanation.evidence),
    );
    if let Some(ref uncertainty) = explanation.uncertainty {
        body.push_str(" Note: ");
        body.push_str(&escape_for_terminal(uncertainty));
    }
    details.push(Line::from(vec![
        Span::styled(
            "Explanation ",
            Style::default().add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("[{}]", explanation.evidence_level.label()),
            level_style,
        ),
        Span::raw(body),
    ]));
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
    } else if matches!(app.state, TuiScanState::CompareResults) {
        (4, 7, 9, 3)
    } else if matches!(
        app.state,
        TuiScanState::Completed(_) | TuiScanState::Incomplete(_)
    ) {
        (4, 9, 8, 3)
    } else {
        (4, 10, 6, 3)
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
        TuiScanState::Dashboard {
            input,
            editing_path,
            validation_error,
        } => {
            let cursor = if *editing_path { "_" } else { "" };
            let target_line = if input.is_empty() {
                format!("Directory: {cursor}(enter a path)")
            } else {
                format!("Directory: {}{cursor}", escape_for_terminal(input))
            };
            let mut summary = vec![
                Line::from(Span::styled(
                    "CleanLens — See clearly. Understand storage.",
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(target_line),
                Line::from("No scan has started. Press Enter to validate and review safety."),
            ];
            if let Some(err) = validation_error {
                summary.push(Line::from(vec![
                    Span::styled("Validation error: ", Style::default().fg(Color::Red)),
                    Span::raw(escape_for_terminal(err)),
                ]));
            }
            let footer = if *editing_path {
                if area.width < 68 {
                    "Type path | Enter validate | Esc stop"
                } else {
                    "Type path | Bksp delete | Enter validate | Esc stop editing | Ctrl+C quit"
                }
            } else if area.width < 68 {
                "b home | r / | c cmp | e edit | ? help | q quit"
            } else {
                "b home | r / | c compare | e edit | Enter start | ? help | q quit"
            };
            let info = if app.show_help {
                vec![
                    Line::from(Span::styled(
                        "CleanLens Help — Keyboard Shortcuts",
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    )),
                    Line::from("  b : Browse folders starting from $HOME (descriptor-safe)"),
                    Line::from("  r : Browse folders starting from /"),
                    Line::from("  e : Edit directory path manually"),
                    Line::from("  c : Compare two saved JSON reports (no scan)"),
                    Line::from("  Enter : Validate selected/entered path -> Confirm"),
                    Line::from("  ? / Esc : Close help"),
                ]
            } else {
                vec![
                    Line::from(Span::styled(
                        "Choose an action (no scan starts automatically):",
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    )),
                    Line::from("  [b] Browse Home ($HOME)       [r] Browse Filesystem (/)"),
                    Line::from("  [c] Compare Saved Reports     [e] Edit Path Manually"),
                    Line::from("  [?] Help                      [q] Quit"),
                    Line::from(
                        "• Read-only scan (no deletion or modification); symlinks never followed.",
                    ),
                ]
            };
            (
                "DASHBOARD",
                summary,
                if app.show_help {
                    " Help ".to_string()
                } else {
                    " Welcome — Select Action ".to_string()
                },
                Style::default().fg(Color::Blue),
                info,
                vec![Line::from("Ready — waiting for explicit user start.")],
                Style::default().fg(Color::DarkGray),
                footer,
                if *editing_path {
                    Style::default().fg(Color::Yellow)
                } else {
                    Style::default().fg(Color::DarkGray)
                },
            )
        }
        TuiScanState::DirPicker => {
            let Some(ref picker) = app.dir_picker else {
                return;
            };
            let hidden_label = if picker.show_hidden {
                "shown"
            } else {
                "hidden"
            };
            let mut summary = vec![
                Line::from(format!(
                    "Current directory: {}",
                    escape_for_terminal(&picker.current_path().to_string_lossy())
                )),
                Line::from(format!(
                    "Depth: {} / {} | Dotfiles: {} | Filter: {}",
                    picker.depth(),
                    crate::dir_picker::MAX_PICKER_DEPTH,
                    hidden_label,
                    if picker.filter_query.is_empty() {
                        "(none)".to_string()
                    } else {
                        escape_for_terminal(&picker.filter_query)
                    }
                )),
            ];
            if let Some(ref listing) = picker.listing {
                if listing.truncated {
                    summary.push(Line::from(Span::styled(
                        format!(
                            "Listing truncated at {} entries (sorted); narrow with / filter.",
                            crate::dir_picker::MAX_PICKER_ENTRIES
                        ),
                        Style::default().fg(Color::Yellow),
                    )));
                }
                if listing.entry_errors > 0 {
                    summary.push(Line::from(Span::styled(
                        format!(
                            "{} entry inspection error(s) (permission denied or raced).",
                            listing.entry_errors
                        ),
                        Style::default().fg(Color::Yellow),
                    )));
                }
            }
            if let Some(ref err) = picker.error {
                summary.push(Line::from(vec![
                    Span::styled("Notice: ", Style::default().fg(Color::Red)),
                    Span::raw(escape_for_terminal(err)),
                ]));
            }
            let viewport_rows = chunks[2].height.saturating_sub(2) as usize;
            let (title, body) = if app.show_help {
                (
                    " Directory Picker Help ".to_string(),
                    vec![
                        Line::from("  ↑/↓ or j/k : Move selection"),
                        Line::from("  Enter      : Open highlighted directory"),
                        Line::from(
                            "  Space      : Select highlighted dir (or current dir if on file/empty)",
                        ),
                        Line::from(
                            "  s          : Always select currently browsed directory -> Confirm",
                        ),
                        Line::from("  Bksp/Left  : Parent directory"),
                        Line::from("  .          : Toggle hidden dotfiles"),
                        Line::from("  /          : Filter current directory"),
                        Line::from("  Esc        : Cancel back to Dashboard"),
                    ],
                )
            } else {
                (
                    format!(" Browse Directories ({}) ", picker.visible_indices.len()),
                    render_dir_picker_lines(picker, viewport_rows),
                )
            };
            let footer = if picker.filter_active {
                if area.width < 68 {
                    "Filter: type | Enter apply | Esc clear"
                } else {
                    "Filter: type text | Bksp del | Enter apply | Esc clear"
                }
            } else if area.width < 76 {
                "↑/↓ move | Enter open | Space/s select | Bksp parent | Esc back"
            } else {
                "↑/↓ move | Enter open | Space select | s current dir | Bksp/← parent | . hidden | / filter | Esc back"
            };
            let picker_details = if picker.listing.is_none() && picker.error.is_none() {
                vec![Line::from(
                    "Waiting for descriptor-relative directory listing...",
                )]
            } else {
                vec![Line::from(
                    "s selects current dir | Space selects highlighted dir | Symlinks & special files refused.",
                )]
            };
            (
                "BROWSE FOLDERS",
                summary,
                title,
                Style::default().fg(Color::Cyan),
                body,
                picker_details,
                if picker.error.is_some() {
                    Style::default().fg(Color::Red)
                } else {
                    Style::default().fg(Color::DarkGray)
                },
                footer,
                if picker.filter_active {
                    Style::default().fg(Color::Yellow)
                } else {
                    Style::default().fg(Color::DarkGray)
                },
            )
        }
        TuiScanState::Confirm { root } => {
            let safe_root = escape_for_terminal(&root.to_string_lossy());
            let summary = vec![
                Line::from(Span::styled(
                    "Confirm Read-Only Scan",
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(format!("Target: {safe_root}")),
                Line::from("Press Enter or y to revalidate root and start scanning."),
            ];
            let safety = vec![
                Line::from("• Read-only: never deletes or modifies files"),
                Line::from("• Symlinks are not followed"),
                Line::from("• Descendant mount boundaries are skipped by default"),
                Line::from("• Scan may be incomplete due to permissions or changes"),
                Line::from("• Not an atomic snapshot; cancellation is available"),
            ];
            (
                "CONFIRM",
                summary,
                " Read-Only Safety Checklist ".to_string(),
                Style::default().fg(Color::Yellow),
                safety,
                vec![Line::from(
                    "Root will be revalidated immediately before start.",
                )],
                Style::default().fg(Color::Yellow),
                if area.width < 60 {
                    "Enter/y scan | Esc/n back | Ctrl+C quit"
                } else {
                    "Enter/y start scan | Esc/n back to Dashboard | Ctrl+C quit"
                },
                Style::default().fg(Color::Yellow),
            )
        }
        TuiScanState::CompareInput => {
            let base_cursor =
                if app.compare.editing && app.compare.active_field == CompareField::Baseline {
                    "_"
                } else {
                    ""
                };
            let cur_cursor =
                if app.compare.editing && app.compare.active_field == CompareField::Current {
                    "_"
                } else {
                    ""
                };
            let base_mark = if app.compare.active_field == CompareField::Baseline {
                ">"
            } else {
                " "
            };
            let cur_mark = if app.compare.active_field == CompareField::Current {
                ">"
            } else {
                " "
            };
            let mut summary = vec![
                Line::from(Span::styled(
                    "Compare two saved JSON reports (no filesystem scan).",
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(format!(
                    "{base_mark} Baseline: {}{base_cursor}",
                    escape_for_terminal(&app.compare.baseline_input)
                )),
                Line::from(format!(
                    "{cur_mark} Current:  {}{cur_cursor}",
                    escape_for_terminal(&app.compare.current_input)
                )),
            ];
            if let Some(ref err) = app.compare.error {
                summary.push(Line::from(vec![
                    Span::styled("Error: ", Style::default().fg(Color::Red)),
                    Span::raw(escape_for_terminal(err)),
                ]));
            }
            let info = vec![
                Line::from("• Uses existing safe report loader (O_NOFOLLOW, 64 MiB limit)."),
                Line::from("• Never triggers a filesystem scan or modifies files."),
                Line::from("• Folder comparison requires schema v2 for both reports."),
            ];
            let footer = if app.compare.editing {
                "Type path | Tab switch | Bksp del | Enter compare | Esc stop edit | Ctrl+C quit"
            } else {
                "Tab switch | e edit | Enter compare | d/Esc dash | q/Ctrl+C quit"
            };
            (
                "COMPARE INPUT",
                summary,
                " Report Comparison ".to_string(),
                Style::default().fg(Color::Cyan),
                info,
                vec![Line::from(
                    "Ready — press Enter to load and compare reports.",
                )],
                Style::default().fg(Color::DarkGray),
                footer,
                if app.compare.editing {
                    Style::default().fg(Color::Yellow)
                } else {
                    Style::default().fg(Color::DarkGray)
                },
            )
        }
        TuiScanState::CompareResults => {
            let Some(ref diff) = app.compare.diff else {
                return;
            };
            let inc = diff.baseline_incomplete || diff.current_incomplete;
            let mut summary = vec![
                Line::from(format!(
                    "Files: {} -> {} ({})",
                    diff.baseline_file_count,
                    diff.current_file_count,
                    fmt_signed_i128(diff.file_count_delta)
                )),
                Line::from(vec![
                    Span::raw("Logical size change (est.): "),
                    Span::styled(
                        format!("{} B", fmt_signed_i128(diff.logical_bytes_delta)),
                        Style::default().fg(Color::Cyan),
                    ),
                ]),
                Line::from(vec![
                    Span::raw("Allocated size change (est.): "),
                    Span::styled(
                        format!("{} B", fmt_signed_i128(diff.allocated_bytes_delta)),
                        Style::default().fg(Color::Green),
                    ),
                ]),
                Line::from(format!(
                    "Incomplete: baseline={}, current={}",
                    diff.baseline_incomplete, diff.current_incomplete
                )),
            ];
            if inc {
                summary.push(Line::from(Span::styled(
                    "WARNING: COMPARISON INVOLVES INCOMPLETE SCAN(S) — observed only.",
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                )));
            }
            let viewport_rows = chunks[2].height.saturating_sub(2) as usize;
            let (title, folder_lines) = match &diff.folder_diffs {
                None => (
                    " Folder Comparison (unavailable) ".to_string(),
                    vec![Line::from(Span::styled(
                        "Folder comparison unavailable (requires schema v2 reports for both baseline and current).",
                        Style::default().fg(Color::Yellow),
                    ))],
                ),
                Some(folders) => (
                    format!(
                        " Folders | Filter: {} ({}) ",
                        app.compare.filter.label(),
                        app.compare.visible_indices.len()
                    ),
                    render_compare_folder_lines(folders, &app.compare, viewport_rows),
                ),
            };
            let details = render_compare_details(diff);
            (
                "COMPARE",
                summary,
                title,
                if inc {
                    Style::default().fg(Color::Yellow)
                } else {
                    Style::default().fg(Color::Cyan)
                },
                folder_lines,
                details,
                if inc {
                    Style::default().fg(Color::Yellow)
                } else {
                    Style::default().fg(Color::DarkGray)
                },
                "↑/↓ move | f filter | e edit paths | d dashboard | q/Esc/Ctrl+C quit",
                Style::default().fg(Color::DarkGray),
            )
        }
        TuiScanState::Scanning => {
            let summary = if let Some(ref progress) = app.live_progress {
                format_progress_lines(progress, "Scan in progress...")
            } else {
                vec![
                    Line::from(Span::styled(
                        "Scan in progress...",
                        Style::default().fg(Color::Cyan),
                    )),
                    Line::from("Reading directory tree safely in background."),
                ]
            };
            (
                "SCANNING",
                summary,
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
            )
        }
        TuiScanState::Completed(report) => {
            let (mut summary, mut details) = render_report_summary(report, &app.browse);
            if let Some(ref msg) = app.save.success {
                summary.push(Line::from(vec![
                    Span::styled("Saved: ", Style::default().fg(Color::Green)),
                    Span::raw(escape_for_terminal(msg)),
                ]));
            }
            append_selected_explanation(&mut details, app);
            let viewport_rows = chunks[2].height.saturating_sub(2) as usize;
            let (title, title_border_style, browse_lines) = if app.save.phase != SavePhase::Inactive
            {
                render_save_overlay_panel(&app.save)
            } else {
                match app.results_view {
                    ResultsView::Browse => {
                        let (t, s) = browse_panel_title(app);
                        (
                            t,
                            s,
                            render_browse_lines(report, &app.browse, viewport_rows),
                        )
                    }
                    ResultsView::LargestFolders => (
                        format!(
                            " Largest Folders ({}) — nested totals ",
                            app.largest_folder_indices.len()
                        ),
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                        render_largest_folders_lines(
                            report,
                            &app.largest_folder_indices,
                            app.largest_selected,
                            viewport_rows,
                        ),
                    ),
                    ResultsView::FileTypes => (
                        format!(
                            " File Types ({}) — filename-based ",
                            app.file_types.as_ref().map_or(0, Vec::len)
                        ),
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                        render_file_types_lines(
                            &app.file_types,
                            false,
                            app.file_types_selected,
                            viewport_rows,
                        ),
                    ),
                }
            };
            let (footer, footer_style) = match app.save.phase {
                SavePhase::Input => (
                    "Save: type path | Bksp del | Enter validate | Esc cancel | Ctrl+C quit",
                    Style::default().fg(Color::Yellow),
                ),
                SavePhase::Confirm { .. } => (
                    "Enter/y confirm save | e edit path | Esc/n cancel | Ctrl+C quit",
                    Style::default().fg(Color::Yellow),
                ),
                SavePhase::Inactive if app.browse.search_active => (
                    "Search: type filter | Bksp del | Enter apply | Esc clear",
                    Style::default().fg(Color::Yellow),
                ),
                SavePhase::Inactive => (
                    if area.width < 72 {
                        "↑/↓ | f/Tab view | w save | / find | d dash | q quit"
                    } else {
                        "↑/↓ move | f/Tab view | w save | / search | s/1-4 sort | d dash | q quit"
                    },
                    Style::default().fg(Color::DarkGray),
                ),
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
            let (mut summary, mut details) = render_report_summary(report, &app.browse);
            if let Some(ref msg) = app.save.success {
                summary.push(Line::from(vec![
                    Span::styled("Saved: ", Style::default().fg(Color::Green)),
                    Span::raw(escape_for_terminal(msg)),
                ]));
            }
            append_selected_explanation(&mut details, app);
            let viewport_rows = chunks[2].height.saturating_sub(2) as usize;
            let (title, title_border_style, browse_lines) = if app.save.phase != SavePhase::Inactive
            {
                render_save_overlay_panel(&app.save)
            } else {
                match app.results_view {
                    ResultsView::Browse => {
                        let (t, s) = browse_panel_title(app);
                        (
                            t,
                            s,
                            render_browse_lines(report, &app.browse, viewport_rows),
                        )
                    }
                    ResultsView::LargestFolders => (
                        format!(
                            " Largest Folders ({}) — nested totals ",
                            app.largest_folder_indices.len()
                        ),
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                        render_largest_folders_lines(
                            report,
                            &app.largest_folder_indices,
                            app.largest_selected,
                            viewport_rows,
                        ),
                    ),
                    ResultsView::FileTypes => (
                        format!(
                            " File Types ({}) — PARTIAL ",
                            app.file_types.as_ref().map_or(0, Vec::len)
                        ),
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                        render_file_types_lines(
                            &app.file_types,
                            true,
                            app.file_types_selected,
                            viewport_rows,
                        ),
                    ),
                }
            };
            let (footer, footer_style) = match app.save.phase {
                SavePhase::Input => (
                    "Save: type path | Bksp del | Enter validate | Esc cancel | Ctrl+C quit",
                    Style::default().fg(Color::Yellow),
                ),
                SavePhase::Confirm { .. } => (
                    "Enter/y confirm save | e edit path | Esc/n cancel | Ctrl+C quit",
                    Style::default().fg(Color::Yellow),
                ),
                SavePhase::Inactive if app.browse.search_active => (
                    "Search: type filter | Bksp del | Enter apply | Esc clear",
                    Style::default().fg(Color::Yellow),
                ),
                SavePhase::Inactive => (
                    if area.width < 72 {
                        "↑/↓ | f/Tab view | w save | / find | d dash | q quit"
                    } else {
                        "↑/↓ move | f/Tab view | w save | / search | s/1-4 sort | d dash | q quit"
                    },
                    Style::default().fg(Color::DarkGray),
                ),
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
        TuiScanState::Cancelled => {
            let (label, summary) = if let Some(ref partial) = app.partial_progress {
                (
                    "CANCELLED / PARTIAL",
                    format_progress_lines(
                        partial,
                        "Scan cancelled by user — partial counts only (not a complete report).",
                    ),
                )
            } else {
                (
                    "CANCELLED",
                    vec![Line::from(Span::styled(
                        "Scan cancelled by user.",
                        Style::default().fg(Color::Magenta),
                    ))],
                )
            };
            (
                label,
                summary,
                " Entries ".to_string(),
                Style::default().fg(Color::Magenta),
                vec![Line::from(Span::styled(
                    "  (scan cancelled; no complete report produced)",
                    Style::default().fg(Color::DarkGray),
                ))],
                vec![Line::from("No report produced.")],
                Style::default().fg(Color::DarkGray),
                "Press q, Esc, or Ctrl+C to exit.",
                Style::default().fg(Color::DarkGray),
            )
        }
        TuiScanState::FatalError(err) => {
            let summary = if let Some(ref partial) = app.partial_progress {
                format_progress_lines(partial, "Scan failed with a fatal error (partial counts).")
            } else {
                vec![Line::from(Span::styled(
                    "Scan failed with a fatal error.",
                    Style::default().fg(Color::Red),
                ))]
            };
            (
                "FATAL ERROR",
                summary,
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
            )
        }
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

    let details_title = if matches!(app.state, TuiScanState::CompareResults) {
        " Comparison Details "
    } else {
        " Skipped Entries & Errors "
    };
    let details_widget = Paragraph::new(details_lines)
        .block(
            Block::default()
                .title(Span::styled(
                    details_title,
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

fn cancel_and_drain_worker(
    app: &mut TuiApp,
    mut worker: WorkerGuard,
    rx: mpsc::Receiver<ScanOutcome>,
) -> Option<ScanError> {
    worker.cancel();
    worker.join();
    match rx.try_recv() {
        Ok(outcome) => app.apply_scan_outcome(outcome),
        Err(TryRecvError::Disconnected) => {
            app.partial_progress = worker.take_latest_progress();
            let err = ScanError::Io {
                path: PathBuf::from(&app.root),
                message: "scan worker terminated unexpectedly".to_string(),
            };
            app.apply_worker_result(Err(err))
        }
        Err(TryRecvError::Empty) => {
            app.partial_progress = worker.take_latest_progress();
            app.state = TuiScanState::Cancelled;
            None
        }
    }
}

/// Run the interactive TUI starting on the Dashboard (never auto-scanning).
pub fn run_tui_interactive_with_backend<B, F>(
    initial_path: Option<&Path>,
    terminal: &mut Terminal<B>,
    mut poll_event: F,
) -> Result<ExitCode, TuiRunError>
where
    B: Backend,
    B::Error: Display,
    F: FnMut(Duration) -> io::Result<Option<Event>>,
{
    let mut app = TuiApp::dashboard(initial_path);
    let mut worker: Option<WorkerGuard> = None;
    let mut outcome_rx: Option<mpsc::Receiver<ScanOutcome>> = None;
    let mut dir_worker: Option<DirListWorker> = None;
    let mut dir_rx: Option<mpsc::Receiver<DirListOutcome>> = None;
    let mut fatal_err: Option<ScanError> = None;

    loop {
        if matches!(app.state, TuiScanState::DirPicker) {
            if let Some((dw, rx)) = dir_worker.as_ref().zip(dir_rx.as_ref()) {
                match rx.try_recv() {
                    Ok((gen_id, res)) => {
                        let _ = dw;
                        dir_rx = None;
                        dir_worker = None;
                        if let Some(ref mut picker) = app.dir_picker {
                            match res {
                                Ok(listing) => {
                                    let _ = picker.apply_listing_for_generation(gen_id, listing);
                                }
                                Err(PickerError::Cancelled) => {}
                                Err(err) => {
                                    picker.error = Some(err.to_string());
                                }
                            }
                        }
                    }
                    Err(TryRecvError::Disconnected) => {
                        dir_rx = None;
                        dir_worker = None;
                        if let Some(ref mut picker) = app.dir_picker {
                            picker.error =
                                Some("directory listing worker disconnected".to_string());
                        }
                    }
                    Err(TryRecvError::Empty) => {}
                }
            }
            if dir_worker.is_none()
                && let Some(ref mut picker) = app.dir_picker
                && picker.listing.is_none()
                && picker.error.is_none()
            {
                match DirListWorker::spawn(picker.current_fd(), picker.generation()) {
                    Ok((dw, rx)) => {
                        dir_worker = Some(dw);
                        dir_rx = Some(rx);
                    }
                    Err(err) => {
                        picker.error = Some(err.to_string());
                    }
                }
            }
        } else if dir_worker.is_some() {
            dir_rx = None;
            dir_worker = None;
        }

        if matches!(app.state, TuiScanState::Scanning)
            && let (Some(w), Some(rx)) = (worker.as_mut(), outcome_rx.as_ref())
        {
            if let Some(progress) = w.take_latest_progress() {
                app.live_progress = Some(progress);
            }
            match rx.try_recv() {
                Ok(outcome) => {
                    w.cancel();
                    w.join();
                    outcome_rx = None;
                    worker = None;
                    fatal_err = app.apply_scan_outcome(outcome);
                }
                Err(TryRecvError::Disconnected) => {
                    w.cancel();
                    w.join();
                    let partial = w.take_latest_progress();
                    outcome_rx = None;
                    worker = None;
                    app.partial_progress = partial;
                    let err = ScanError::Io {
                        path: PathBuf::from(&app.root),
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
            if ctrl_c {
                drop(dir_rx.take());
                drop(dir_worker.take());
                if let (Some(w), Some(rx)) = (worker.take(), outcome_rx.take()) {
                    fatal_err = cancel_and_drain_worker(&mut app, w, rx);
                    let _ = terminal.draw(|frame| render_tui(frame, &app));
                }
                break;
            }

            match &app.state {
                TuiScanState::Dashboard { editing_path, .. } => {
                    if !*editing_path && matches!(key.code, KeyCode::Char('q') | KeyCode::Esc) {
                        if app.show_help && key.code == KeyCode::Esc {
                            app.show_help = false;
                        } else {
                            break;
                        }
                    } else {
                        app.handle_dashboard_key(key);
                    }
                }
                TuiScanState::DirPicker => {
                    let prev_gen = app.dir_picker.as_ref().map(|p| p.generation());
                    app.handle_dir_picker_key(key);
                    let new_gen = app.dir_picker.as_ref().map(|p| p.generation());
                    if !matches!(app.state, TuiScanState::DirPicker) || prev_gen != new_gen {
                        dir_rx = None;
                        dir_worker = None;
                    }
                }
                TuiScanState::Confirm { .. } => {
                    if key.code == KeyCode::Char('q') {
                        break;
                    }
                    if let Some(root) = app.handle_confirm_key(key) {
                        let (w, rx) =
                            WorkerGuard::spawn_with_progress_pinned(&root, app.pending_identity)
                                .map_err(TuiRunError::Terminal)?;
                        worker = Some(w);
                        outcome_rx = Some(rx);
                    }
                }
                TuiScanState::CompareInput => {
                    if !app.compare.editing && key.code == KeyCode::Char('q') {
                        break;
                    }
                    app.handle_compare_input_key(key);
                }
                TuiScanState::CompareResults => {
                    if matches!(key.code, KeyCode::Char('q') | KeyCode::Esc) {
                        break;
                    }
                    app.handle_compare_results_key(key);
                }
                TuiScanState::Scanning => {
                    if matches!(key.code, KeyCode::Char('q') | KeyCode::Esc) {
                        if let (Some(w), Some(rx)) = (worker.take(), outcome_rx.take()) {
                            fatal_err = cancel_and_drain_worker(&mut app, w, rx);
                            let _ = terminal.draw(|frame| render_tui(frame, &app));
                        }
                        break;
                    }
                }
                _ => {
                    if app.browse.search_active || app.save.phase != SavePhase::Inactive {
                        app.handle_browse_key(key);
                    } else if matches!(key.code, KeyCode::Char('q') | KeyCode::Esc) {
                        break;
                    } else {
                        app.handle_browse_key(key);
                    }
                }
            }
        }
    }

    if let Some(mut w) = worker.take() {
        w.cancel();
        w.join();
    }

    if let Some(err) = fatal_err {
        return Err(TuiRunError::Scan(err));
    }

    if app.is_incomplete() {
        Ok(ExitCode::from(2))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

/// Run the interactive Dashboard-first TUI.
pub fn run_tui_interactive(initial_path: Option<&Path>) -> Result<ExitCode, TuiRunError> {
    install_panic_hook();
    let _guard = TerminalGuard::enter().map_err(TuiRunError::Terminal)?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal: Terminal<CrosstermBackend<Stdout>> =
        Terminal::new(backend).map_err(TuiRunError::Terminal)?;

    run_tui_interactive_with_backend(initial_path, &mut terminal, |timeout| {
        if event::poll(timeout)? {
            Ok(Some(event::read()?))
        } else {
            Ok(None)
        }
    })
}

/// Run the read-only TUI for `root` starting on the Dashboard with `root` prefilled.
pub fn run_tui(root: &Path) -> Result<ExitCode, TuiRunError> {
    run_tui_interactive(Some(root))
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
            latest_progress: Arc::new(Mutex::new(None)),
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
            latest_progress: Arc::new(Mutex::new(None)),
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
            latest_progress: Arc::new(Mutex::new(None)),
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
