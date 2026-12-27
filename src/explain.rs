use std::path::{Component, Path, PathBuf};

use crate::report::escape_for_terminal;
use crate::scanner::FolderSummary;

/// How strongly available path and metadata evidence supports an explanation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceLevel {
    /// Standard Linux filesystem layout path verified against an absolute root.
    Confirmed,
    /// Heuristic match based on a recognizable directory name or nested pattern.
    Likely,
    /// Insufficient evidence to identify the directory's purpose.
    Unknown,
}

impl EvidenceLevel {
    /// Short display label for CLI or TUI rendering.
    pub fn label(self) -> &'static str {
        match self {
            Self::Confirmed => "Confirmed",
            Self::Likely => "Likely",
            Self::Unknown => "Unknown",
        }
    }
}

/// Read-only, evidence-based explanation of a scanned folder.
///
/// Distinguishes confirmed facts, heuristic interpretations, and explicit
/// uncertainty. Never inspects file contents, accesses the network, or
/// recommends deleting or modifying files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderExplanation {
    /// Root-relative path of the explained folder (`""` for scan root).
    pub rel_path: String,
    /// Concise summary of the directory's likely or standard role.
    pub purpose: String,
    /// Strength of the evidence backing `purpose`.
    pub evidence_level: EvidenceLevel,
    /// Observed path or structural evidence behind this explanation.
    pub evidence: String,
    /// Explicit caveat describing what is uncertain or unverified.
    pub uncertainty: Option<String>,
}

/// Resolve `root` + `rel_path` strictly without touching the filesystem.
///
/// Returns `None` if `root` is relative or either path contains ambiguous
/// traversal components (`..`).
fn resolve_unambiguous_absolute(root: &Path, rel_path: &Path) -> Option<PathBuf> {
    if !root.is_absolute() || rel_path.is_absolute() {
        return None;
    }

    let mut out = PathBuf::new();
    for comp in root.components() {
        match comp {
            Component::RootDir => out.push(comp.as_os_str()),
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    for comp in rel_path.components() {
        match comp {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            Component::RootDir | Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

fn append_incomplete_note(base: Option<String>, incomplete: bool) -> Option<String> {
    if !incomplete {
        return base;
    }
    let note = "This folder's scan was incomplete; size and file counts are partial.";
    match base {
        Some(existing) => Some(format!("{existing} {note}")),
        None => Some(note.to_string()),
    }
}

/// Explain a folder using only the recorded scan root, relative path, and
/// [`FolderSummary`] metadata.
///
/// Relative paths like `"etc"` are matched as `/etc` **only** when the resolved
/// path is unambiguously `/etc` (e.g. `root` is `/`). Relative or ambiguous roots
/// always yield [`EvidenceLevel::Unknown`].
pub fn explain_folder(root: &Path, folder: &FolderSummary) -> FolderExplanation {
    let rel_display = if folder.path.as_os_str().is_empty() {
        String::new()
    } else {
        folder.path.to_string_lossy().into_owned()
    };

    let Some(full_path) = resolve_unambiguous_absolute(root, &folder.path) else {
        return FolderExplanation {
            rel_path: rel_display,
            purpose: "Unrecognized folder (scan root is relative or ambiguous).".to_string(),
            evidence_level: EvidenceLevel::Unknown,
            evidence: "Recorded scan root is not an unambiguous absolute path.".to_string(),
            uncertainty: append_incomplete_note(
                Some(
                    "Without an unambiguous absolute root, relative names like 'etc' cannot be mapped to system directories."
                        .to_string(),
                ),
                folder.incomplete,
            ),
        };
    };

    let (purpose, evidence_level, evidence, base_uncertainty) = classify_absolute_path(&full_path);
    FolderExplanation {
        rel_path: rel_display,
        purpose: purpose.to_string(),
        evidence_level,
        evidence: evidence.to_string(),
        uncertainty: append_incomplete_note(
            base_uncertainty.map(str::to_string),
            folder.incomplete,
        ),
    }
}

fn classify_absolute_path(
    full_path: &Path,
) -> (
    &'static str,
    EvidenceLevel,
    &'static str,
    Option<&'static str>,
) {
    let components: Vec<&str> = full_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .collect();

    match components.as_slice() {
        [] => (
            "Filesystem root directory.",
            EvidenceLevel::Confirmed,
            "Exact path matches '/'.",
            Some("Contains many system and user locations; inspect subfolders for details."),
        ),
        ["home"] => (
            "Parent directory for standard user home directories.",
            EvidenceLevel::Confirmed,
            "Exact path matches standard Linux path '/home'.",
            None,
        ),
        ["etc"] => (
            "System-wide configuration files.",
            EvidenceLevel::Confirmed,
            "Exact path matches standard Linux path '/etc'.",
            None,
        ),
        ["var"] => (
            "Variable system data such as logs, caches, spools, and runtime state.",
            EvidenceLevel::Confirmed,
            "Exact path matches standard Linux path '/var'.",
            None,
        ),
        ["usr"] => (
            "Userland programs, libraries, and shared read-only system resources.",
            EvidenceLevel::Confirmed,
            "Exact path matches standard Linux path '/usr'.",
            None,
        ),
        ["opt"] => (
            "Optional add-on software packages installed outside standard system prefixes.",
            EvidenceLevel::Confirmed,
            "Exact path matches standard Linux path '/opt'.",
            None,
        ),
        ["tmp"] => (
            "Shared temporary files directory.",
            EvidenceLevel::Confirmed,
            "Exact path matches standard Linux path '/tmp'.",
            Some("Individual files may still be in use by running processes."),
        ),
        ["boot"] => (
            "Kernel images, initramfs, and bootloader files.",
            EvidenceLevel::Confirmed,
            "Exact path matches standard Linux path '/boot'.",
            None,
        ),
        ["root"] => (
            "Home directory for the root (superuser) account.",
            EvidenceLevel::Confirmed,
            "Exact path matches standard Linux path '/root'.",
            None,
        ),
        ["var", "log"] => (
            "System and service log files.",
            EvidenceLevel::Confirmed,
            "Exact path matches standard Linux path '/var/log'.",
            None,
        ),
        ["var", "cache"] => (
            "System-wide application cache directory.",
            EvidenceLevel::Confirmed,
            "Exact path matches standard Linux path '/var/cache'.",
            Some("Actual contents and active usage were not inspected."),
        ),
        ["home", "etc"] => (
            "Purpose unknown from path and metadata alone.",
            EvidenceLevel::Unknown,
            "Path '/home/etc' is not a confirmed system directory or assumed user home.",
            Some("No file contents were read; purpose cannot be determined from name alone."),
        ),
        ["home", _user] => (
            "Likely a user home directory.",
            EvidenceLevel::Likely,
            "Direct child of standard Linux path '/home'.",
            Some("Directory ownership and account existence were not verified."),
        ),
        [.., ".cache"] => (
            "Likely a per-user or tool cache directory.",
            EvidenceLevel::Likely,
            "Directory name matches common XDG/Linux '.cache' pattern.",
            Some("Based on directory name only; contents were not inspected."),
        ),
        [.., ".local", "share"] => (
            "Likely a per-user application data directory (XDG convention).",
            EvidenceLevel::Likely,
            "Path suffix matches '.local/share' pattern.",
            Some("Based on path pattern only; contents and owning applications were not verified."),
        ),
        [.., ".config"] => (
            "Likely a per-user application configuration directory (XDG convention).",
            EvidenceLevel::Likely,
            "Directory name matches common '.config' pattern.",
            Some("Based on directory name only; contents were not inspected."),
        ),
        [.., "cache"] => (
            "Likely a cache directory.",
            EvidenceLevel::Likely,
            "Directory name matches 'cache' (case-sensitive).",
            Some("Based on directory name only; could be unrelated data with a similar name."),
        ),
        _ => (
            "Purpose unknown from path and metadata alone.",
            EvidenceLevel::Unknown,
            "Path does not match a recognized standard Linux directory pattern.",
            Some("No file contents were read; purpose cannot be determined from name alone."),
        ),
    }
}

/// Format a [`FolderExplanation`] safely for terminal display.
pub fn format_folder_explanation(explanation: &FolderExplanation) -> String {
    let display_path = if explanation.rel_path.is_empty() {
        "/".to_string()
    } else {
        escape_for_terminal(&explanation.rel_path)
    };
    let mut out = format!(
        "{display_path} [{}]: {} (Evidence: {})",
        explanation.evidence_level.label(),
        escape_for_terminal(&explanation.purpose),
        escape_for_terminal(&explanation.evidence),
    );
    if let Some(ref uncertainty) = explanation.uncertainty {
        out.push_str(" Note: ");
        out.push_str(&escape_for_terminal(uncertainty));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(path: &str, incomplete: bool) -> FolderSummary {
        FolderSummary {
            path: PathBuf::from(path),
            file_count: 1,
            logical_bytes: 100,
            allocated_bytes: 4096,
            incomplete,
        }
    }

    fn assert_no_cleanup_language(text: &str) {
        let lower = text.to_lowercase();
        for forbidden in [
            "delete",
            "safe to remove",
            "reclaimable",
            "unnecessary",
            "clean up",
        ] {
            assert!(
                !lower.contains(forbidden),
                "explanation must not contain cleanup claim '{forbidden}': {text}"
            );
        }
    }

    #[test]
    fn confirms_standard_linux_dirs_only_under_root() {
        for name in ["home", "etc", "var", "usr", "opt", "tmp", "boot", "root"] {
            let exp = explain_folder(Path::new("/"), &summary(name, false));
            assert_eq!(exp.evidence_level, EvidenceLevel::Confirmed, "{name}");
            assert_no_cleanup_language(&format_folder_explanation(&exp));
        }
    }

    #[test]
    fn relative_or_ambiguous_root_is_always_unknown() {
        for root in [
            Path::new("snapshot"),
            Path::new("./root"),
            Path::new("/a/../b"),
        ] {
            let exp = explain_folder(root, &summary("etc", false));
            assert_eq!(exp.evidence_level, EvidenceLevel::Unknown, "{root:?}");
            assert!(exp.uncertainty.is_some());
            assert_no_cleanup_language(&format_folder_explanation(&exp));
        }
    }

    #[test]
    fn misleading_name_and_case_sensitivity() {
        // "etc" under /tmp/fake is NOT /etc.
        let fake_etc = explain_folder(Path::new("/tmp/fake"), &summary("etc", false));
        assert_eq!(fake_etc.evidence_level, EvidenceLevel::Unknown);

        // Case-sensitive: /ETC is NOT /etc.
        let upper_etc = explain_folder(Path::new("/"), &summary("ETC", false));
        assert_eq!(upper_etc.evidence_level, EvidenceLevel::Unknown);
    }

    #[test]
    fn nested_patterns_are_likely_not_confirmed() {
        let cache = explain_folder(Path::new("/home/alice"), &summary(".cache", false));
        assert_eq!(cache.evidence_level, EvidenceLevel::Likely);
        assert!(cache.uncertainty.is_some());
        assert_no_cleanup_language(&format_folder_explanation(&cache));

        let data = explain_folder(Path::new("/home/alice"), &summary(".local/share", false));
        assert_eq!(data.evidence_level, EvidenceLevel::Likely);
        assert!(data.uncertainty.is_some());

        let var_log = explain_folder(Path::new("/"), &summary("var/log", false));
        assert_eq!(var_log.evidence_level, EvidenceLevel::Confirmed);
    }

    #[test]
    fn incomplete_folder_adds_uncertainty_and_escapes_hostile_paths() {
        let exp = explain_folder(Path::new("/"), &summary("mystery\x1b[31m\u{202e}", true));
        assert_eq!(exp.evidence_level, EvidenceLevel::Unknown);
        let uncertainty = exp.uncertainty.as_deref().unwrap_or("");
        assert!(uncertainty.contains("incomplete"));

        let formatted = format_folder_explanation(&exp);
        assert!(!formatted.contains('\x1b'));
        assert!(!formatted.contains('\u{202e}'));
        assert_no_cleanup_language(&formatted);
    }

    #[test]
    fn absolute_rel_path_dot_parent_and_separators() {
        // Absolute rel_path is always rejected (must never override root).
        let abs_under_home = explain_folder(Path::new("/home"), &summary("/etc", false));
        assert_eq!(abs_under_home.evidence_level, EvidenceLevel::Unknown);
        let abs_under_root = explain_folder(Path::new("/"), &summary("/etc", false));
        assert_eq!(abs_under_root.evidence_level, EvidenceLevel::Unknown);

        // root="/home" + rel_path="etc" must be Unknown (not /etc or a user home).
        let home_etc = explain_folder(Path::new("/home"), &summary("etc", false));
        assert_eq!(home_etc.evidence_level, EvidenceLevel::Unknown);
        // Genuine /home/<user> stays Likely.
        let home_user = explain_folder(Path::new("/home"), &summary("alice", false));
        assert_eq!(home_user.evidence_level, EvidenceLevel::Likely);

        // "." resolves to the root itself; ".." is rejected as Unknown.
        let dot_root = explain_folder(Path::new("/"), &summary(".", false));
        assert_eq!(dot_root.evidence_level, EvidenceLevel::Confirmed);
        let dot_home = explain_folder(Path::new("/home"), &summary(".", false));
        assert_eq!(dot_home.evidence_level, EvidenceLevel::Confirmed);
        let parent = explain_folder(Path::new("/home"), &summary("..", false));
        assert_eq!(parent.evidence_level, EvidenceLevel::Unknown);

        // Repeated separators and trailing slashes normalize cleanly.
        let trailing = explain_folder(Path::new("/"), &summary("etc/", false));
        assert_eq!(trailing.evidence_level, EvidenceLevel::Confirmed);
        let repeated = explain_folder(Path::new("/"), &summary("var//log/", false));
        assert_eq!(repeated.evidence_level, EvidenceLevel::Confirmed);
    }
}
