use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cleanlens::report::{
    SavedReport, compare_reports, ensure_output_outside_scan_root, escape_for_terminal,
    format_report_diff, read_report_file, write_report_exclusive,
};
use cleanlens::scanner::{format_scan_report, scan_dir};
use cleanlens::trends::{
    MAX_TREND_REPORTS, MIN_TREND_REPORTS, TrendLoadError, analyze_trends_from_loader,
    format_trend_report,
};
use cleanlens::tui::{TuiRunError, run_tui_interactive};

fn print_usage() {
    eprintln!(
        "Usage:\n  \
         cleanlens scan <path> [--json | --json-out <file>]\n  \
         cleanlens compare <old.json> <new.json>\n  \
         cleanlens trends <r1.json> <r2.json> [r3.json ...]\n  \
         cleanlens tui [<path>]"
    );
}

enum ScanOutputMode {
    Human,
    JsonStdout,
    JsonFile(PathBuf),
}

fn run_scan(args: &[OsString]) -> ExitCode {
    if args.is_empty() {
        print_usage();
        return ExitCode::from(1);
    }

    let root = Path::new(&args[0]);
    let rest = &args[1..];
    let mode = match rest {
        [] => ScanOutputMode::Human,
        [flag] if flag == "--json" => ScanOutputMode::JsonStdout,
        [flag, out] if flag == "--json-out" => ScanOutputMode::JsonFile(PathBuf::from(out)),
        _ => {
            print_usage();
            return ExitCode::from(1);
        }
    };

    if let ScanOutputMode::JsonFile(ref out_path) = mode
        && let Err(err) = ensure_output_outside_scan_root(root, out_path)
    {
        eprintln!("Report export failed: {err}");
        return ExitCode::from(1);
    }

    let report = match scan_dir(root) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("Scan failed: {err:?}");
            return ExitCode::from(1);
        }
    };

    let incomplete = report.is_incomplete();

    match mode {
        ScanOutputMode::Human => {
            print!("{}", format_scan_report(root, &report));
        }
        ScanOutputMode::JsonStdout => {
            let json = match SavedReport::from_scan_report(root, &report)
                .and_then(|saved| saved.to_json_pretty())
            {
                Ok(json) => json,
                Err(err) => {
                    eprintln!("Report serialization failed: {err}");
                    return ExitCode::from(1);
                }
            };
            println!("{json}");
            if incomplete {
                eprintln!("WARNING: INCOMPLETE SCAN");
            }
        }
        ScanOutputMode::JsonFile(out_path) => {
            let json = match SavedReport::from_scan_report(root, &report)
                .and_then(|saved| saved.to_json_pretty())
            {
                Ok(json) => json,
                Err(err) => {
                    eprintln!("Report serialization failed: {err}");
                    return ExitCode::from(1);
                }
            };
            if let Err(err) = write_report_exclusive(&out_path, &json) {
                eprintln!("Report export failed: {err}");
                return ExitCode::from(1);
            }
            if incomplete {
                eprintln!("WARNING: INCOMPLETE SCAN");
            }
        }
    }

    if incomplete {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

fn run_compare(args: &[OsString]) -> ExitCode {
    if args.len() != 2 {
        print_usage();
        return ExitCode::from(1);
    }

    let old_path = Path::new(&args[0]);
    let new_path = Path::new(&args[1]);

    let baseline = match read_report_file(old_path) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("Failed to read baseline report: {err}");
            return ExitCode::from(1);
        }
    };

    let current = match read_report_file(new_path) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("Failed to read current report: {err}");
            return ExitCode::from(1);
        }
    };

    let diff = match compare_reports(&baseline, &current) {
        Ok(diff) => diff,
        Err(err) => {
            eprintln!("Report comparison failed: {err}");
            return ExitCode::from(1);
        }
    };

    print!("{}", format_report_diff(&diff));
    if diff.baseline_incomplete || diff.current_incomplete {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

fn run_trends(args: &[OsString]) -> ExitCode {
    if !(MIN_TREND_REPORTS..=MAX_TREND_REPORTS).contains(&args.len()) {
        eprintln!(
            "Invalid argument count for trends: expected {MIN_TREND_REPORTS}-{MAX_TREND_REPORTS} report paths, got {}.",
            args.len()
        );
        print_usage();
        return ExitCode::from(1);
    }

    let trend =
        match analyze_trends_from_loader(args.len(), |idx| read_report_file(Path::new(&args[idx])))
        {
            Ok(trend) => trend,
            Err(TrendLoadError::Load {
                snapshot_index,
                source,
            }) => {
                let shown_path =
                    escape_for_terminal(&Path::new(&args[snapshot_index]).to_string_lossy());
                eprintln!("Failed to read report '{shown_path}': {source}");
                return ExitCode::from(1);
            }
            Err(TrendLoadError::Trend(err)) => {
                eprintln!("Trend analysis failed: {err}");
                return ExitCode::from(1);
            }
        };

    print!("{}", format_trend_report(&trend));
    if trend.any_incomplete {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

fn run_tui_cmd(args: &[OsString]) -> ExitCode {
    let initial_path = match args {
        [] => None,
        [path] => Some(Path::new(path)),
        _ => {
            print_usage();
            return ExitCode::from(1);
        }
    };

    match run_tui_interactive(initial_path) {
        Ok(code) => code,
        Err(TuiRunError::Scan(err)) => {
            eprintln!("Scan failed: {err:?}");
            ExitCode::from(1)
        }
        Err(TuiRunError::Terminal(err)) => {
            eprintln!("TUI terminal error: {err}");
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    if args.len() < 2 {
        print_usage();
        return ExitCode::from(1);
    }

    if args[1] == "scan" {
        run_scan(&args[2..])
    } else if args[1] == "compare" {
        run_compare(&args[2..])
    } else if args[1] == "trends" {
        run_trends(&args[2..])
    } else if args[1] == "tui" {
        run_tui_cmd(&args[2..])
    } else {
        print_usage();
        ExitCode::from(1)
    }
}
