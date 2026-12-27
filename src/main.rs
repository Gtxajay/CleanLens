use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

use cleanlens::scanner::{format_scan_report, scan_dir};

fn print_usage() {
    eprintln!("Usage: cleanlens scan <path>");
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    if args.len() != 3 || args[1] != "scan" {
        print_usage();
        return ExitCode::from(1);
    }

    let root = Path::new(&args[2]);
    match scan_dir(root) {
        Ok(report) => {
            let incomplete = report.is_incomplete();
            print!("{}", format_scan_report(root, &report));
            if incomplete {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(err) => {
            eprintln!("Scan failed: {err:?}");
            ExitCode::from(1)
        }
    }
}
