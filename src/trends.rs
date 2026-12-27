//! Pure, stateless multi-report storage trend analysis.
//!
//! This module performs no filesystem access, environment access, network access,
//! or system calls. It analyzes 2..=[`MAX_TREND_REPORTS`] validated [`SavedReport`]
//! values passed in explicit oldest-to-newest order without inferring timestamps
//! or persisting history.

use std::fmt::{self, Write as _};
use std::path::Path;

use crate::report::{
    REPORT_SCHEMA_VERSION, REPORT_SCHEMA_VERSION_V1, ReportError, SavedFolderSummary, SavedReport,
    escape_for_terminal,
};

/// Maximum number of snapshots accepted by [`analyze_trends`].
pub const MAX_TREND_REPORTS: usize = 16;

/// Minimum number of snapshots required by [`analyze_trends`].
pub const MIN_TREND_REPORTS: usize = 2;

/// Maximum number of folder trend entries retained in [`FolderTrendAnalysis::trends`].
///
/// Additional folders beyond this cap are truncated deterministically and counted in
/// [`FolderTrendAnalysis::omitted_folders`].
pub const MAX_TREND_FOLDERS: usize = 100;

/// Errors returned by [`analyze_trends`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrendError {
    /// Fewer than [`MIN_TREND_REPORTS`] or more than [`MAX_TREND_REPORTS`] reports were provided.
    InvalidReportCount {
        found: usize,
        min: usize,
        max: usize,
    },
    /// A report's recorded root differed from the baseline (oldest) report's root.
    RootMismatch {
        expected: String,
        found: String,
        snapshot_index: usize,
    },
    /// A report failed [`SavedReport::validate`].
    InvalidReport {
        snapshot_index: usize,
        source: ReportError,
    },
    /// Checked `i128` arithmetic overflowed while computing a delta.
    ArithmeticOverflow(&'static str),
    /// A schema v2 report was unexpectedly missing its `folders` collection.
    MissingFolderData { snapshot_index: usize },
    /// A schema v2 report's `folders` slice was not strictly sorted by ascending path.
    UnsortedFolders { snapshot_index: usize },
}

/// Error returned by [`analyze_trends_from_loader`], preserving loader errors with snapshot index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrendLoadError<E> {
    /// Failed to load snapshot `snapshot_index`.
    Load { snapshot_index: usize, source: E },
    /// Failed to validate or analyze the trend series.
    Trend(TrendError),
}

impl<E: fmt::Display> fmt::Display for TrendLoadError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Load {
                snapshot_index,
                source,
            } => write!(f, "failed to load snapshot {snapshot_index}: {source}"),
            Self::Trend(err) => write!(f, "{err}"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for TrendLoadError<E> {}

/// Compact owned representation of a validated [`SavedReport`] for trend analysis.
///
/// Retains only global scalar metrics and (for schema v2 when all snapshots are v2)
/// strictly sorted folder summaries. Large per-file arrays (`files`, `file_sizes`,
/// `largest_files`, `skipped_symlinks`, `skipped_mount_points`, `errors`) are dropped
/// immediately upon conversion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrendSnapshot {
    pub root: String,
    pub schema_version: u32,
    pub incomplete: bool,
    pub file_count: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    /// Strictly ascending folder summaries for schema v2; `None` for schema v1 or once
    /// a mixed v1/v2 series disables folder trends.
    pub folders: Option<Vec<SavedFolderSummary>>,
}

impl TrendSnapshot {
    /// Validate and extract a compact [`TrendSnapshot`] from an owned [`SavedReport`],
    /// releasing all non-trend fields before returning.
    pub fn from_saved_report(
        report: SavedReport,
        snapshot_index: usize,
    ) -> Result<Self, TrendError> {
        report
            .validate()
            .map_err(|source| TrendError::InvalidReport {
                snapshot_index,
                source,
            })?;

        let folders = if report.schema_version == REPORT_SCHEMA_VERSION_V1 {
            None
        } else if report.schema_version == REPORT_SCHEMA_VERSION {
            let folders = report
                .folders
                .ok_or(TrendError::MissingFolderData { snapshot_index })?;
            if folders.windows(2).any(|w| w[0].path >= w[1].path) {
                return Err(TrendError::UnsortedFolders { snapshot_index });
            }
            Some(folders)
        } else {
            None
        };

        Ok(Self {
            root: report.root,
            schema_version: report.schema_version,
            incomplete: report.incomplete,
            file_count: report.file_count,
            logical_bytes: report.total_bytes,
            allocated_bytes: report.allocated_bytes,
            folders,
        })
    }
}

impl fmt::Display for TrendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidReportCount { found, min, max } => {
                write!(
                    f,
                    "expected between {min} and {max} reports for trend analysis, found {found}"
                )
            }
            Self::RootMismatch {
                expected,
                found,
                snapshot_index,
            } => write!(
                f,
                "snapshot {snapshot_index} root '{}' does not match baseline root '{}'",
                escape_for_terminal(found),
                escape_for_terminal(expected)
            ),
            Self::InvalidReport {
                snapshot_index,
                source,
            } => write!(f, "snapshot {snapshot_index} is invalid: {source}"),
            Self::ArithmeticOverflow(field) => {
                write!(f, "arithmetic overflow computing {field}")
            }
            Self::MissingFolderData { snapshot_index } => {
                write!(
                    f,
                    "snapshot {snapshot_index} claims schema v2 but is missing folder summaries"
                )
            }
            Self::UnsortedFolders { snapshot_index } => {
                write!(
                    f,
                    "snapshot {snapshot_index} folder summaries are not sorted strictly ascending by path"
                )
            }
        }
    }
}

impl std::error::Error for TrendError {}

/// Global metrics captured for a single snapshot in explicit oldest-to-newest order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotPoint {
    /// Zero-based position in the caller-supplied input slice.
    pub index: usize,
    /// Schema version of the source [`SavedReport`].
    pub schema_version: u32,
    /// Unique counted regular files in this snapshot.
    pub file_count: u64,
    /// Total estimated logical bytes (`st_size`) in this snapshot.
    pub logical_bytes: u64,
    /// Total estimated allocated bytes (`st_blocks * 512`) in this snapshot.
    pub allocated_bytes: u64,
    /// `true` if this snapshot encountered traversal errors or skipped mount points.
    pub incomplete: bool,
}

/// Observation status of a single folder inside one snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderObservation {
    /// The folder summary was present in this snapshot.
    Present {
        file_count: u64,
        logical_bytes: u64,
        allocated_bytes: u64,
        incomplete: bool,
    },
    /// The folder was not present in a **complete** snapshot (established absence).
    Absent,
    /// The folder was not present in an **incomplete** snapshot (never treated as zero).
    Unknown,
}

/// Overall classification of a folder across a sequence of snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderTrendKind {
    /// Observed completely across all snapshots with non-decreasing growth and at least one increase.
    Growth,
    /// Observed completely across all snapshots with non-increasing shrinkage and at least one decrease.
    Shrinkage,
    /// Observed completely across all snapshots with both increases and decreases.
    Fluctuating,
    /// Observed completely across all snapshots with identical values throughout.
    Unchanged,
    /// One or more snapshots were incomplete or missing this folder under an incomplete scan.
    Uncertain,
}

/// Per-folder trend across all snapshots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderTrend {
    /// Folder path relative to the recorded scan root (`""` for the root itself).
    pub path: String,
    /// Trend classification derived from `observations`.
    pub kind: FolderTrendKind,
    /// One observation per snapshot, in explicit oldest-to-newest order.
    pub observations: Vec<FolderObservation>,
    /// Checked start-to-end file-count delta (`None` when endpoints are uncertain).
    pub net_file_count_delta: Option<i128>,
    /// Checked start-to-end logical-byte delta (`None` when endpoints are uncertain).
    pub net_logical_bytes_delta: Option<i128>,
    /// Checked start-to-end allocated-byte delta (`None` when endpoints are uncertain).
    pub net_allocated_bytes_delta: Option<i128>,
}

/// Bounded per-folder trend results for an all-V2 report series.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderTrendAnalysis {
    /// Up to [`MAX_TREND_FOLDERS`] deterministically ordered folder trends.
    pub trends: Vec<FolderTrend>,
    /// Total distinct folder paths discovered across the series before truncation.
    pub total_folders: usize,
    /// Number of folder trends omitted due to [`MAX_TREND_FOLDERS`].
    pub omitted_folders: usize,
}

/// Complete result of analyzing 2..=[`MAX_TREND_REPORTS`] saved reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrendReport {
    /// Recorded scan root shared by all snapshots.
    pub root: String,
    /// Per-snapshot global metrics in explicit oldest-to-newest order.
    pub snapshots: Vec<SnapshotPoint>,
    /// `true` if any snapshot in the series was incomplete.
    pub any_incomplete: bool,
    /// Checked start-to-end global file-count delta.
    pub net_file_count_delta: i128,
    /// Checked start-to-end global logical-byte delta.
    pub net_logical_bytes_delta: i128,
    /// Checked start-to-end global allocated-byte delta.
    pub net_allocated_bytes_delta: i128,
    /// Folder-level trends when all snapshots are schema v2; `None` if any snapshot is v1.
    pub folder_trends: Option<FolderTrendAnalysis>,
}

fn checked_delta_u64(current: u64, baseline: u64, field: &'static str) -> Result<i128, TrendError> {
    i128::from(current)
        .checked_sub(i128::from(baseline))
        .ok_or(TrendError::ArithmeticOverflow(field))
}

fn signed_step_dir(alloc_d: i128, log_d: i128, files_d: i128) -> i8 {
    let cmp = (alloc_d, log_d, files_d);
    if cmp > (0, 0, 0) {
        1
    } else if cmp < (0, 0, 0) {
        -1
    } else {
        0
    }
}

fn observation_metrics_for_complete(obs: FolderObservation) -> Option<(u64, u64, u64)> {
    match obs {
        FolderObservation::Present {
            file_count,
            logical_bytes,
            allocated_bytes,
            incomplete: false,
        } => Some((allocated_bytes, logical_bytes, file_count)),
        FolderObservation::Absent => Some((0, 0, 0)),
        FolderObservation::Unknown
        | FolderObservation::Present {
            incomplete: true, ..
        } => None,
    }
}

fn classify_folder(observations: Vec<FolderObservation>) -> Result<FolderTrend, TrendError> {
    let first_metrics = observation_metrics_for_complete(observations[0]);
    let last_metrics = observation_metrics_for_complete(observations[observations.len() - 1]);

    let has_uncertainty = observations
        .iter()
        .any(|o| observation_metrics_for_complete(*o).is_none());

    let (net_alloc, net_log, net_files) = match (first_metrics, last_metrics) {
        (Some((fa, fl, ff)), Some((la, ll, lf))) if !has_uncertainty => (
            Some(checked_delta_u64(
                la,
                fa,
                "folder.net_allocated_bytes_delta",
            )?),
            Some(checked_delta_u64(ll, fl, "folder.net_logical_bytes_delta")?),
            Some(checked_delta_u64(lf, ff, "folder.net_file_count_delta")?),
        ),
        _ => (None, None, None),
    };

    if has_uncertainty {
        return Ok(FolderTrend {
            path: String::new(),
            kind: FolderTrendKind::Uncertain,
            observations,
            net_file_count_delta: None,
            net_logical_bytes_delta: None,
            net_allocated_bytes_delta: None,
        });
    }

    let mut saw_up = false;
    let mut saw_down = false;
    for pair in observations.windows(2) {
        let (pa, pl, pf) = observation_metrics_for_complete(pair[0])
            .ok_or(TrendError::ArithmeticOverflow("unexpected uncertain step"))?;
        let (ca, cl, cf) = observation_metrics_for_complete(pair[1])
            .ok_or(TrendError::ArithmeticOverflow("unexpected uncertain step"))?;
        let alloc_d = checked_delta_u64(ca, pa, "folder.step_allocated_bytes_delta")?;
        let log_d = checked_delta_u64(cl, pl, "folder.step_logical_bytes_delta")?;
        let files_d = checked_delta_u64(cf, pf, "folder.step_file_count_delta")?;
        match signed_step_dir(alloc_d, log_d, files_d) {
            1 => saw_up = true,
            -1 => saw_down = true,
            _ => {}
        }
    }

    let kind = match (saw_up, saw_down) {
        (true, true) => FolderTrendKind::Fluctuating,
        (true, false) => FolderTrendKind::Growth,
        (false, true) => FolderTrendKind::Shrinkage,
        (false, false) => FolderTrendKind::Unchanged,
    };

    Ok(FolderTrend {
        path: String::new(),
        kind,
        observations,
        net_file_count_delta: net_files,
        net_logical_bytes_delta: net_log,
        net_allocated_bytes_delta: net_alloc,
    })
}

fn cmp_trend_with_path(
    a: &FolderTrend,
    a_path: &str,
    b: &FolderTrend,
    b_path: &str,
) -> std::cmp::Ordering {
    u8::from(a.net_allocated_bytes_delta.is_none())
        .cmp(&u8::from(b.net_allocated_bytes_delta.is_none()))
        .then_with(|| {
            b.net_allocated_bytes_delta
                .map(i128::unsigned_abs)
                .cmp(&a.net_allocated_bytes_delta.map(i128::unsigned_abs))
        })
        .then_with(|| {
            b.net_logical_bytes_delta
                .map(i128::unsigned_abs)
                .cmp(&a.net_logical_bytes_delta.map(i128::unsigned_abs))
        })
        .then_with(|| {
            b.net_file_count_delta
                .map(i128::unsigned_abs)
                .cmp(&a.net_file_count_delta.map(i128::unsigned_abs))
        })
        .then_with(|| a_path.cmp(b_path))
}

fn cmp_folder_trend(a: &FolderTrend, b: &FolderTrend) -> std::cmp::Ordering {
    cmp_trend_with_path(a, &a.path, b, &b.path)
}

fn consider_top_trend(top: &mut Vec<FolderTrend>, path: &str, mut trend: FolderTrend) {
    let qualifies = if top.len() < MAX_TREND_FOLDERS {
        true
    } else if let Some(worst) = top.last() {
        cmp_trend_with_path(&trend, path, worst, &worst.path) == std::cmp::Ordering::Less
    } else {
        false
    };
    if !qualifies {
        return;
    }

    trend.path = path.to_owned();
    let pos = top.partition_point(|existing| cmp_folder_trend(existing, &trend).is_lt());
    if top.len() < MAX_TREND_FOLDERS {
        top.insert(pos, trend);
    } else {
        top.pop();
        top.insert(pos, trend);
    }
}

fn analyze_folder_slices(
    slices: &[&[SavedFolderSummary]],
    incomplete_flags: &[bool],
) -> Result<FolderTrendAnalysis, TrendError> {
    let mut cursors = vec![0usize; slices.len()];
    let mut top_trends: Vec<FolderTrend> = Vec::with_capacity(MAX_TREND_FOLDERS);
    let mut total_folders: usize = 0;

    loop {
        let mut min_path: Option<&str> = None;
        for (i, slice) in slices.iter().enumerate() {
            if let Some(folder) = slice.get(cursors[i]) {
                let p = folder.path.as_str();
                min_path = Some(match min_path {
                    Some(cur) if cur <= p => cur,
                    _ => p,
                });
            }
        }
        let Some(path) = min_path else {
            break;
        };

        total_folders += 1;
        let mut observations = Vec::with_capacity(slices.len());
        for (i, slice) in slices.iter().enumerate() {
            if let Some(folder) = slice.get(cursors[i])
                && folder.path.as_str() == path
            {
                observations.push(FolderObservation::Present {
                    file_count: folder.file_count,
                    logical_bytes: folder.logical_bytes,
                    allocated_bytes: folder.allocated_bytes,
                    incomplete: folder.incomplete,
                });
                cursors[i] += 1;
            } else if incomplete_flags[i] {
                observations.push(FolderObservation::Unknown);
            } else {
                observations.push(FolderObservation::Absent);
            }
        }
        let trend = classify_folder(observations)?;
        consider_top_trend(&mut top_trends, path, trend);
    }

    let omitted_folders = total_folders.saturating_sub(MAX_TREND_FOLDERS);

    Ok(FolderTrendAnalysis {
        trends: top_trends,
        total_folders,
        omitted_folders,
    })
}

fn analyze_folders(reports: &[SavedReport]) -> Result<FolderTrendAnalysis, TrendError> {
    let slices: Vec<&[SavedFolderSummary]> = reports
        .iter()
        .enumerate()
        .map(|(idx, report)| {
            let folders = report
                .folders
                .as_deref()
                .ok_or(TrendError::MissingFolderData {
                    snapshot_index: idx,
                })?;
            if folders.windows(2).any(|w| w[0].path >= w[1].path) {
                return Err(TrendError::UnsortedFolders {
                    snapshot_index: idx,
                });
            }
            Ok(folders)
        })
        .collect::<Result<Vec<_>, TrendError>>()?;
    let incomplete_flags: Vec<bool> = reports.iter().map(|r| r.incomplete).collect();
    analyze_folder_slices(&slices, &incomplete_flags)
}

/// Analyze trends from 2..=[`MAX_TREND_REPORTS`] compact [`TrendSnapshot`] values.
pub fn analyze_trend_snapshots(snapshots_in: &[TrendSnapshot]) -> Result<TrendReport, TrendError> {
    if snapshots_in.len() < MIN_TREND_REPORTS || snapshots_in.len() > MAX_TREND_REPORTS {
        return Err(TrendError::InvalidReportCount {
            found: snapshots_in.len(),
            min: MIN_TREND_REPORTS,
            max: MAX_TREND_REPORTS,
        });
    }

    let expected_root = &snapshots_in[0].root;
    let expected_root_path = Path::new(expected_root);
    for (idx, snap) in snapshots_in.iter().enumerate().skip(1) {
        if Path::new(&snap.root) != expected_root_path {
            return Err(TrendError::RootMismatch {
                expected: expected_root.clone(),
                found: snap.root.clone(),
                snapshot_index: idx,
            });
        }
    }

    let all_v2 = snapshots_in
        .iter()
        .all(|s| s.schema_version != REPORT_SCHEMA_VERSION_V1);
    let mut any_incomplete = false;
    let mut snapshots = Vec::with_capacity(snapshots_in.len());
    for (idx, snap) in snapshots_in.iter().enumerate() {
        if all_v2 && snap.schema_version == REPORT_SCHEMA_VERSION {
            let Some(folders) = snap.folders.as_deref() else {
                return Err(TrendError::MissingFolderData {
                    snapshot_index: idx,
                });
            };
            if folders.windows(2).any(|w| w[0].path >= w[1].path) {
                return Err(TrendError::UnsortedFolders {
                    snapshot_index: idx,
                });
            }
        }
        any_incomplete |= snap.incomplete;
        snapshots.push(SnapshotPoint {
            index: idx,
            schema_version: snap.schema_version,
            file_count: snap.file_count,
            logical_bytes: snap.logical_bytes,
            allocated_bytes: snap.allocated_bytes,
            incomplete: snap.incomplete,
        });
    }

    let first = &snapshots_in[0];
    let last = &snapshots_in[snapshots_in.len() - 1];
    let net_file_count_delta =
        checked_delta_u64(last.file_count, first.file_count, "net_file_count_delta")?;
    let net_logical_bytes_delta = checked_delta_u64(
        last.logical_bytes,
        first.logical_bytes,
        "net_logical_bytes_delta",
    )?;
    let net_allocated_bytes_delta = checked_delta_u64(
        last.allocated_bytes,
        first.allocated_bytes,
        "net_allocated_bytes_delta",
    )?;

    let folder_trends = if all_v2 {
        let slices: Vec<&[SavedFolderSummary]> = snapshots_in
            .iter()
            .enumerate()
            .map(|(idx, s)| {
                s.folders.as_deref().ok_or(TrendError::MissingFolderData {
                    snapshot_index: idx,
                })
            })
            .collect::<Result<Vec<_>, TrendError>>()?;
        let incomplete_flags: Vec<bool> = snapshots_in.iter().map(|s| s.incomplete).collect();
        Some(analyze_folder_slices(&slices, &incomplete_flags)?)
    } else {
        None
    };

    Ok(TrendReport {
        root: expected_root.clone(),
        snapshots,
        any_incomplete,
        net_file_count_delta,
        net_logical_bytes_delta,
        net_allocated_bytes_delta,
        folder_trends,
    })
}

/// Load and analyze 2..=[`MAX_TREND_REPORTS`] reports one at a time, releasing each full
/// [`SavedReport`] immediately after extracting its compact [`TrendSnapshot`].
///
/// Never retains more than one full `SavedReport` at a time. If any snapshot is schema v1,
/// folder slices already retained from earlier snapshots are immediately dropped.
pub fn analyze_trends_from_loader<E, F>(
    count: usize,
    load_one: F,
) -> Result<TrendReport, TrendLoadError<E>>
where
    F: FnMut(usize) -> Result<SavedReport, E>,
{
    analyze_trends_from_loader_inner(count, load_one, |_| {})
}

fn analyze_trends_from_loader_inner<E, F, R>(
    count: usize,
    mut load_one: F,
    mut on_report_released: R,
) -> Result<TrendReport, TrendLoadError<E>>
where
    F: FnMut(usize) -> Result<SavedReport, E>,
    R: FnMut(usize),
{
    if !(MIN_TREND_REPORTS..=MAX_TREND_REPORTS).contains(&count) {
        return Err(TrendLoadError::Trend(TrendError::InvalidReportCount {
            found: count,
            min: MIN_TREND_REPORTS,
            max: MAX_TREND_REPORTS,
        }));
    }

    let mut retained: Vec<TrendSnapshot> = Vec::with_capacity(count);
    let mut all_v2 = true;
    for idx in 0..count {
        let report = load_one(idx).map_err(|source| TrendLoadError::Load {
            snapshot_index: idx,
            source,
        })?;
        let mut snap =
            TrendSnapshot::from_saved_report(report, idx).map_err(TrendLoadError::Trend)?;
        // `report` has been consumed and its large per-file vectors dropped here.
        on_report_released(idx);

        if let Some(first) = retained.first()
            && Path::new(&snap.root) != Path::new(&first.root)
        {
            return Err(TrendLoadError::Trend(TrendError::RootMismatch {
                expected: first.root.clone(),
                found: snap.root,
                snapshot_index: idx,
            }));
        }

        if snap.schema_version == REPORT_SCHEMA_VERSION_V1 {
            if all_v2 {
                all_v2 = false;
                for prev in &mut retained {
                    prev.folders = None;
                }
            }
            snap.folders = None;
        } else if !all_v2 {
            snap.folders = None;
        }

        retained.push(snap);
    }

    analyze_trend_snapshots(&retained).map_err(TrendLoadError::Trend)
}

/// Analyze global and (when all reports are schema v2) folder-level storage trends across
/// 2..=[`MAX_TREND_REPORTS`] saved reports supplied in explicit oldest-to-newest order.
pub fn analyze_trends(reports: &[SavedReport]) -> Result<TrendReport, TrendError> {
    if reports.len() < MIN_TREND_REPORTS || reports.len() > MAX_TREND_REPORTS {
        return Err(TrendError::InvalidReportCount {
            found: reports.len(),
            min: MIN_TREND_REPORTS,
            max: MAX_TREND_REPORTS,
        });
    }

    for (idx, report) in reports.iter().enumerate() {
        report
            .validate()
            .map_err(|source| TrendError::InvalidReport {
                snapshot_index: idx,
                source,
            })?;
    }

    let expected_root = &reports[0].root;
    let expected_root_path = Path::new(expected_root);
    for (idx, report) in reports.iter().enumerate().skip(1) {
        if Path::new(&report.root) != expected_root_path {
            return Err(TrendError::RootMismatch {
                expected: expected_root.clone(),
                found: report.root.clone(),
                snapshot_index: idx,
            });
        }
    }

    let mut all_v2 = true;
    let mut any_incomplete = false;
    let mut snapshots = Vec::with_capacity(reports.len());
    for (idx, report) in reports.iter().enumerate() {
        if report.schema_version == REPORT_SCHEMA_VERSION_V1 {
            all_v2 = false;
        } else if report.schema_version == REPORT_SCHEMA_VERSION && report.folders.is_none() {
            return Err(TrendError::MissingFolderData {
                snapshot_index: idx,
            });
        }
        any_incomplete |= report.incomplete;
        snapshots.push(SnapshotPoint {
            index: idx,
            schema_version: report.schema_version,
            file_count: report.file_count,
            logical_bytes: report.total_bytes,
            allocated_bytes: report.allocated_bytes,
            incomplete: report.incomplete,
        });
    }

    let first = &reports[0];
    let last = &reports[reports.len() - 1];
    let net_file_count_delta =
        checked_delta_u64(last.file_count, first.file_count, "net_file_count_delta")?;
    let net_logical_bytes_delta = checked_delta_u64(
        last.total_bytes,
        first.total_bytes,
        "net_logical_bytes_delta",
    )?;
    let net_allocated_bytes_delta = checked_delta_u64(
        last.allocated_bytes,
        first.allocated_bytes,
        "net_allocated_bytes_delta",
    )?;

    let folder_trends = if all_v2 {
        Some(analyze_folders(reports)?)
    } else {
        None
    };

    Ok(TrendReport {
        root: expected_root.clone(),
        snapshots,
        any_incomplete,
        net_file_count_delta,
        net_logical_bytes_delta,
        net_allocated_bytes_delta,
        folder_trends,
    })
}

fn fmt_signed_i128(delta: i128) -> String {
    if delta > 0 {
        format!("+{delta}")
    } else {
        delta.to_string()
    }
}

fn trend_kind_label(kind: FolderTrendKind) -> &'static str {
    match kind {
        FolderTrendKind::Growth => "Growth",
        FolderTrendKind::Shrinkage => "Shrinkage",
        FolderTrendKind::Fluctuating => "Fluctuating",
        FolderTrendKind::Unchanged => "Unchanged",
        FolderTrendKind::Uncertain => "Uncertain",
    }
}

/// Format a [`TrendReport`] as human-readable text with all paths escaped for terminal safety.
///
/// Omits percentages and timestamps because snapshots carry no recorded timestamps and
/// incomplete scans cannot represent full totals.
pub fn format_trend_report(trend: &TrendReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Storage Trend Report (explicit order: oldest -> newest)"
    );
    let _ = writeln!(out, "Root: {}", escape_for_terminal(&trend.root));
    let _ = writeln!(out, "Snapshots: {}", trend.snapshots.len());
    for snap in &trend.snapshots {
        let status = if snap.incomplete {
            "INCOMPLETE"
        } else {
            "complete"
        };
        let role = if snap.index == 0 {
            " [oldest]"
        } else if snap.index + 1 == trend.snapshots.len() {
            " [newest]"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "  #{}{role} (v{}, {status}): files={}, logical={} B (est.), allocated={} B (est.)",
            snap.index + 1,
            snap.schema_version,
            snap.file_count,
            snap.logical_bytes,
            snap.allocated_bytes
        );
    }

    let _ = writeln!(
        out,
        "Net change (oldest -> newest): files={}, logical={} B (est.), allocated={} B (est.)",
        fmt_signed_i128(trend.net_file_count_delta),
        fmt_signed_i128(trend.net_logical_bytes_delta),
        fmt_signed_i128(trend.net_allocated_bytes_delta)
    );
    if trend.any_incomplete {
        let _ = writeln!(
            out,
            "WARNING: TREND INCLUDES INCOMPLETE SCAN(S) — observed only."
        );
    }

    match &trend.folder_trends {
        None => {
            let _ = writeln!(
                out,
                "Folder trend analysis unavailable (requires schema v2 reports for all snapshots)."
            );
        }
        Some(analysis) => {
            let _ = writeln!(out, "Folder trends ({}):", analysis.total_folders);
            if analysis.trends.is_empty() {
                let _ = writeln!(out, "  (none)");
            }
            for ft in &analysis.trends {
                let display_path = if ft.path.is_empty() {
                    "/".to_owned()
                } else {
                    escape_for_terminal(&ft.path)
                };
                let label = trend_kind_label(ft.kind);
                match (
                    ft.net_allocated_bytes_delta,
                    ft.net_logical_bytes_delta,
                    ft.net_file_count_delta,
                ) {
                    (Some(a), Some(l), Some(f)) => {
                        let _ = writeln!(
                            out,
                            "  [{label}] {display_path}: alloc {} B | log {} B | files {}",
                            fmt_signed_i128(a),
                            fmt_signed_i128(l),
                            fmt_signed_i128(f)
                        );
                    }
                    _ => {
                        let _ = writeln!(
                            out,
                            "  [{label}] {display_path}: delta unknown (incomplete or unobserved)"
                        );
                    }
                }
            }
            if analysis.omitted_folders > 0 {
                let _ = writeln!(
                    out,
                    "  ... ({} additional folder(s) omitted; cap: {MAX_TREND_FOLDERS})",
                    analysis.omitted_folders
                );
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::report::{SavedFileSizes, compare_reports};

    fn v2_report(
        root: &str,
        incomplete: bool,
        folders: Vec<(&str, u64, u64, u64, bool)>,
    ) -> SavedReport {
        // Derive global totals from root folder if present, else from summing non-nested folders.
        let (fc, log, alloc) =
            if let Some((_, fc, l, a, _)) = folders.iter().find(|f| f.0.is_empty()) {
                (*fc, *l, *a)
            } else {
                folders.iter().fold((0u64, 0u64, 0u64), |acc, f| {
                    (acc.0 + f.1, acc.1 + f.2, acc.2 + f.3)
                })
            };
        let mut files = Vec::new();
        let mut file_sizes = Vec::new();
        let remaining_files = fc;
        let mut remaining_log = log;
        let mut remaining_alloc = alloc;
        for i in 0..remaining_files {
            files.push(format!("f{i}"));
            if i + 1 == remaining_files {
                file_sizes.push(SavedFileSizes {
                    logical_bytes: remaining_log,
                    allocated_bytes: remaining_alloc,
                });
            } else {
                let l = if remaining_log > 0 { 1 } else { 0 };
                let a = if remaining_alloc > 0 { 1 } else { 0 };
                remaining_log -= l;
                remaining_alloc -= a;
                file_sizes.push(SavedFileSizes {
                    logical_bytes: l,
                    allocated_bytes: a,
                });
            }
        }
        let errors = if incomplete {
            vec![crate::report::SavedScanEntryError {
                path: "err".to_owned(),
                message: "denied".to_owned(),
            }]
        } else {
            Vec::new()
        };

        SavedReport {
            schema_version: REPORT_SCHEMA_VERSION,
            root: root.to_owned(),
            incomplete,
            file_count: fc,
            total_bytes: log,
            allocated_bytes: alloc,
            deduplicated_hard_links: 0,
            largest_files: Vec::new(),
            files,
            file_sizes: Some(file_sizes),
            folders: Some(
                folders
                    .into_iter()
                    .map(|(p, c, l, a, inc)| SavedFolderSummary {
                        path: p.to_owned(),
                        file_count: c,
                        logical_bytes: l,
                        allocated_bytes: a,
                        incomplete: inc,
                    })
                    .collect(),
            ),
            skipped_symlinks: Vec::new(),
            skipped_mount_points: Vec::new(),
            errors,
        }
    }

    fn v1_report(root: &str, fc: u64, log: u64, alloc: u64) -> SavedReport {
        SavedReport {
            schema_version: REPORT_SCHEMA_VERSION_V1,
            root: root.to_owned(),
            incomplete: false,
            file_count: fc,
            total_bytes: log,
            allocated_bytes: alloc,
            deduplicated_hard_links: 0,
            largest_files: Vec::new(),
            files: (0..fc).map(|i| format!("f{i}")).collect(),
            file_sizes: None,
            folders: None,
            skipped_symlinks: Vec::new(),
            skipped_mount_points: Vec::new(),
            errors: Vec::new(),
        }
    }

    #[test]
    fn two_report_parity_with_compare_reports() {
        let r1 = v2_report(
            "/tmp/t",
            false,
            vec![("", 2, 200, 8192, false), ("a", 2, 200, 8192, false)],
        );
        let r2 = v2_report(
            "/tmp/t",
            false,
            vec![("", 3, 350, 12288, false), ("a", 3, 350, 12288, false)],
        );
        let diff = compare_reports(&r1, &r2).unwrap();
        let trend = analyze_trends(&[r1, r2]).unwrap();
        assert_eq!(trend.net_file_count_delta, diff.file_count_delta);
        assert_eq!(trend.net_logical_bytes_delta, diff.logical_bytes_delta);
        assert_eq!(trend.net_allocated_bytes_delta, diff.allocated_bytes_delta);
        assert!(!trend.any_incomplete);
        let folders = trend.folder_trends.unwrap();
        assert_eq!(folders.trends[0].kind, FolderTrendKind::Growth);
        assert_eq!(folders.trends[0].net_allocated_bytes_delta, Some(4096));
    }

    #[test]
    fn three_snapshot_growth_shrinkage_fluctuating_unchanged() {
        let r1 = v2_report(
            "/tmp/t",
            false,
            vec![
                ("fluct", 1, 100, 4096, false),
                ("grow", 1, 100, 4096, false),
                ("same", 1, 50, 4096, false),
                ("shrink", 3, 300, 12288, false),
            ],
        );
        let r2 = v2_report(
            "/tmp/t",
            false,
            vec![
                ("fluct", 3, 300, 12288, false),
                ("grow", 2, 200, 8192, false),
                ("same", 1, 50, 4096, false),
                ("shrink", 2, 200, 8192, false),
            ],
        );
        let r3 = v2_report(
            "/tmp/t",
            false,
            vec![
                ("fluct", 1, 100, 4096, false),
                ("grow", 3, 300, 12288, false),
                ("same", 1, 50, 4096, false),
                ("shrink", 1, 100, 4096, false),
            ],
        );
        let trend = analyze_trends(&[r1, r2, r3]).unwrap();
        let by_path: BTreeMap<&str, &FolderTrend> = trend
            .folder_trends
            .as_ref()
            .unwrap()
            .trends
            .iter()
            .map(|t| (t.path.as_str(), t))
            .collect();
        assert_eq!(by_path["grow"].kind, FolderTrendKind::Growth);
        assert_eq!(by_path["shrink"].kind, FolderTrendKind::Shrinkage);
        assert_eq!(by_path["fluct"].kind, FolderTrendKind::Fluctuating);
        assert_eq!(by_path["same"].kind, FolderTrendKind::Unchanged);
        assert_eq!(by_path["fluct"].net_allocated_bytes_delta, Some(0));
    }

    #[test]
    fn missing_folder_complete_vs_incomplete() {
        // Complete series: missing folder is Absent (established), so appearing = Growth.
        let c1 = v2_report("/tmp/t", false, vec![("keep", 1, 10, 4096, false)]);
        let c2 = v2_report(
            "/tmp/t",
            false,
            vec![("keep", 1, 10, 4096, false), ("new", 1, 20, 4096, false)],
        );
        let ct = analyze_trends(&[c1, c2]).unwrap();
        let cnew = ct
            .folder_trends
            .unwrap()
            .trends
            .into_iter()
            .find(|t| t.path == "new")
            .unwrap();
        assert_eq!(cnew.observations[0], FolderObservation::Absent);
        assert_eq!(cnew.kind, FolderTrendKind::Growth);
        assert_eq!(cnew.net_allocated_bytes_delta, Some(4096));

        // Incomplete baseline: missing folder is Unknown -> Uncertain, no delta.
        let i1 = v2_report("/tmp/t", true, vec![("keep", 1, 10, 4096, true)]);
        let i2 = v2_report(
            "/tmp/t",
            false,
            vec![("keep", 1, 10, 4096, false), ("maybe", 1, 20, 4096, false)],
        );
        let it = analyze_trends(&[i1, i2]).unwrap();
        assert!(it.any_incomplete);
        let imaybe = it
            .folder_trends
            .unwrap()
            .trends
            .into_iter()
            .find(|t| t.path == "maybe")
            .unwrap();
        assert_eq!(imaybe.observations[0], FolderObservation::Unknown);
        assert_eq!(imaybe.kind, FolderTrendKind::Uncertain);
        assert_eq!(imaybe.net_allocated_bytes_delta, None);
    }

    #[test]
    fn mixed_v1_v2_disables_folder_trends() {
        let r1 = v1_report("/tmp/t", 1, 10, 4096);
        let r2 = v2_report("/tmp/t", false, vec![("a", 2, 30, 8192, false)]);
        let trend = analyze_trends(&[r1, r2]).unwrap();
        assert!(trend.folder_trends.is_none());
        assert_eq!(trend.net_file_count_delta, 1);
        assert_eq!(trend.net_logical_bytes_delta, 20);
        assert_eq!(trend.net_allocated_bytes_delta, 4096);
        let formatted = format_trend_report(&trend);
        assert!(formatted.contains("Folder trend analysis unavailable"));
    }

    #[test]
    fn rejects_invalid_counts_and_mismatched_roots() {
        let r = v2_report("/tmp/t", false, vec![]);
        assert!(matches!(
            analyze_trends(std::slice::from_ref(&r)),
            Err(TrendError::InvalidReportCount { found: 1, .. })
        ));
        let many: Vec<SavedReport> = (0..=MAX_TREND_REPORTS).map(|_| r.clone()).collect();
        assert!(matches!(
            analyze_trends(&many),
            Err(TrendError::InvalidReportCount { found: 17, .. })
        ));
        let other = v2_report("/tmp/other", false, vec![]);
        assert!(matches!(
            analyze_trends(&[r, other]),
            Err(TrendError::RootMismatch {
                snapshot_index: 1,
                ..
            })
        ));
    }

    #[test]
    fn handles_u64_max_boundary_with_i128_deltas() {
        let r1 = v1_report("/tmp/u", 0, u64::MAX, 0);
        let r2 = v1_report("/tmp/u", 0, 0, u64::MAX);
        let trend = analyze_trends(&[r1, r2]).unwrap();
        assert_eq!(trend.net_logical_bytes_delta, -i128::from(u64::MAX));
        assert_eq!(trend.net_allocated_bytes_delta, i128::from(u64::MAX));
    }

    #[test]
    fn enforces_max_trend_folders_and_escapes_hostile_paths() {
        let total = MAX_TREND_FOLDERS + 15;
        let folders1: Vec<String> = (0..total).map(|i| format!("d{i:03}")).collect();
        let f1: Vec<(&str, u64, u64, u64, bool)> = folders1
            .iter()
            .map(|p| (p.as_str(), 1, 10, 4096, false))
            .collect();
        let f2: Vec<(&str, u64, u64, u64, bool)> = folders1
            .iter()
            .enumerate()
            .map(|(i, p)| (p.as_str(), 1, 10, 4096 + (i as u64) * 512, false))
            .collect();
        let r1 = v2_report("/tmp/cap\x1b[31m\u{202e}", false, f1);
        let r2 = v2_report("/tmp/cap\x1b[31m\u{202e}", false, f2);
        let trend = analyze_trends(&[r1, r2]).unwrap();
        let analysis = trend.folder_trends.as_ref().unwrap();
        assert_eq!(analysis.trends.len(), MAX_TREND_FOLDERS);
        assert_eq!(analysis.total_folders, total);
        assert_eq!(analysis.omitted_folders, 15);
        let formatted = format_trend_report(&trend);
        assert!(formatted.contains("15 additional folder(s) omitted"));
        assert!(!formatted.contains('\x1b'));
        assert!(!formatted.contains('\u{202e}'));
        assert!(!formatted.contains('%'));
    }

    #[test]
    fn handles_empty_folder_sets_and_escapes_bidi_folder_name() {
        let r1 = v2_report("/tmp/e", false, vec![]);
        let r2 = v2_report(
            "/tmp/e",
            true,
            vec![("bad\u{202e}\u{2066}\x07name", 0, 0, 0, true)],
        );
        let trend = analyze_trends(&[r1, r2]).unwrap();
        assert!(trend.any_incomplete);
        let formatted = format_trend_report(&trend);
        assert!(formatted.contains("WARNING: TREND INCLUDES INCOMPLETE SCAN(S)"));
        assert!(formatted.contains("delta unknown"));
        assert!(!formatted.contains('\u{202e}'));
        assert!(!formatted.contains('\u{2066}'));
        assert!(!formatted.contains('\x07'));
    }

    #[test]
    fn intermediate_incomplete_snapshot_forces_uncertain_without_net_delta() {
        // Endpoints are both complete and present, but snapshot #2 is incomplete.
        let r1 = v2_report("/tmp/mid", false, vec![("a", 1, 100, 4096, false)]);
        let r2 = v2_report("/tmp/mid", true, vec![("a", 2, 200, 8192, true)]);
        let r3 = v2_report("/tmp/mid", false, vec![("a", 3, 300, 12288, false)]);
        let trend = analyze_trends(&[r1, r2, r3]).unwrap();
        assert!(trend.any_incomplete);
        let ft = &trend.folder_trends.unwrap().trends[0];
        assert_eq!(ft.path, "a");
        assert_eq!(ft.kind, FolderTrendKind::Uncertain);
        assert_eq!(ft.net_file_count_delta, None);
        assert_eq!(ft.net_logical_bytes_delta, None);
        assert_eq!(ft.net_allocated_bytes_delta, None);
    }

    #[test]
    fn large_synthetic_series_is_bounded_deterministic_and_sorted() {
        let total = 500;
        let names: Vec<String> = (0..total).map(|i| format!("dir_{i:04}")).collect();
        let f1: Vec<(&str, u64, u64, u64, bool)> = names
            .iter()
            .map(|p| (p.as_str(), 1, 10, 4096, false))
            .collect();
        let f2: Vec<(&str, u64, u64, u64, bool)> = names
            .iter()
            .enumerate()
            .map(|(i, p)| (p.as_str(), 1, 10, 4096 + (i as u64) * 1024, false))
            .collect();
        let r1 = v2_report("/tmp/large", false, f1);
        let r2 = v2_report("/tmp/large", false, f2);

        let t1 = analyze_trends(&[r1.clone(), r2.clone()]).unwrap();
        let t2 = analyze_trends(&[r1, r2]).unwrap();
        assert_eq!(t1, t2);
        let analysis = t1.folder_trends.unwrap();
        assert_eq!(analysis.trends.len(), MAX_TREND_FOLDERS);
        assert_eq!(analysis.total_folders, total);
        assert_eq!(analysis.omitted_folders, total - MAX_TREND_FOLDERS);
        // Highest absolute delta (dir_0499) is first; 100th entry is dir_0400.
        assert_eq!(analysis.trends[0].path, "dir_0499");
        assert_eq!(analysis.trends[MAX_TREND_FOLDERS - 1].path, "dir_0400");
    }

    #[test]
    fn rejects_unsorted_folders_without_cloning_or_sorting() {
        let r1 = v2_report(
            "/tmp/unsorted",
            false,
            vec![("z", 1, 10, 4096, false), ("a", 1, 10, 4096, false)],
        );
        let r2 = v2_report(
            "/tmp/unsorted",
            false,
            vec![("a", 1, 10, 4096, false), ("z", 1, 10, 4096, false)],
        );
        assert_eq!(
            analyze_trends(&[r1, r2]),
            Err(TrendError::UnsortedFolders { snapshot_index: 0 })
        );
    }

    #[test]
    fn k_way_merge_handles_added_removed_changed_and_missing_across_four_snapshots() {
        let r1 = v2_report(
            "/tmp/kway",
            false,
            vec![
                ("changed", 1, 10, 4096, false),
                ("removed", 2, 20, 8192, false),
            ],
        );
        let r2 = v2_report(
            "/tmp/kway",
            false,
            vec![
                ("added", 1, 50, 4096, false),
                ("changed", 3, 30, 12288, false),
            ],
        );
        let r3 = v2_report(
            "/tmp/kway",
            false,
            vec![
                ("added", 2, 100, 8192, false),
                ("changed", 2, 20, 8192, false),
            ],
        );
        let r4 = v2_report(
            "/tmp/kway",
            false,
            vec![
                ("added", 3, 150, 12288, false),
                ("changed", 2, 20, 8192, false),
            ],
        );
        let t1 = analyze_trends(&[r1.clone(), r2.clone(), r3.clone(), r4.clone()]).unwrap();
        let t2 = analyze_trends(&[r1, r2, r3, r4]).unwrap();
        assert_eq!(t1, t2);
        let analysis = t1.folder_trends.unwrap();
        assert_eq!(analysis.total_folders, 3);
        assert_eq!(analysis.omitted_folders, 0);
        let by_path: BTreeMap<&str, &FolderTrend> = analysis
            .trends
            .iter()
            .map(|t| (t.path.as_str(), t))
            .collect();
        assert_eq!(by_path["added"].kind, FolderTrendKind::Growth);
        assert_eq!(by_path["added"].observations[0], FolderObservation::Absent);
        assert_eq!(by_path["added"].net_allocated_bytes_delta, Some(12288));
        assert_eq!(by_path["removed"].kind, FolderTrendKind::Shrinkage);
        assert_eq!(
            by_path["removed"].observations[3],
            FolderObservation::Absent
        );
        assert_eq!(by_path["removed"].net_allocated_bytes_delta, Some(-8192));
        assert_eq!(by_path["changed"].kind, FolderTrendKind::Fluctuating);
        assert_eq!(by_path["changed"].net_allocated_bytes_delta, Some(4096));
    }

    #[test]
    fn loader_releases_each_saved_report_before_loading_next() {
        use std::cell::Cell;

        let live = Cell::new(0usize);
        let peak_live = Cell::new(0usize);
        let reports = [
            v2_report("/tmp/stream", false, vec![("a", 1, 10, 4096, false)]),
            v2_report("/tmp/stream", false, vec![("a", 2, 20, 8192, false)]),
            v2_report("/tmp/stream", false, vec![("a", 3, 30, 12288, false)]),
        ];

        let trend = analyze_trends_from_loader_inner(
            reports.len(),
            |idx| {
                let now = live.get() + 1;
                live.set(now);
                peak_live.set(peak_live.get().max(now));
                Ok::<SavedReport, &str>(reports[idx].clone())
            },
            |_idx| {
                live.set(live.get() - 1);
            },
        )
        .unwrap();

        assert_eq!(live.get(), 0);
        assert_eq!(peak_live.get(), 1);
        assert_eq!(trend.net_allocated_bytes_delta, 8192);
        assert_eq!(
            trend.folder_trends.unwrap().trends[0].kind,
            FolderTrendKind::Growth
        );
    }

    #[test]
    fn loader_rejects_bad_counts_before_calling_loader_and_handles_v1_mix() {
        let mut called = 0usize;
        let err = analyze_trends_from_loader(1, |_idx| {
            called += 1;
            Ok::<SavedReport, &str>(v1_report("/tmp/x", 1, 1, 1))
        });
        assert_eq!(called, 0);
        assert!(matches!(
            err,
            Err(TrendLoadError::Trend(TrendError::InvalidReportCount {
                found: 1,
                ..
            }))
        ));

        let reports = [
            v2_report("/tmp/mix", false, vec![("a", 1, 10, 4096, false)]),
            v1_report("/tmp/mix", 2, 30, 8192),
        ];
        let trend =
            analyze_trends_from_loader(2, |idx| Ok::<SavedReport, &str>(reports[idx].clone()))
                .unwrap();
        assert!(trend.folder_trends.is_none());
        assert_eq!(trend.net_allocated_bytes_delta, 4096);
    }
}
