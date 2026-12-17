//! Temp-directory reclamation at file granularity.
//!
//! A temp root holds hundreds of thousands of unrelated files written by
//! different programs, so nothing here operates on directories. Each file is
//! classified by age, re-checked for protection and occupancy, and removed
//! individually. A file that another process holds open is counted and skipped
//! without aborting the batch.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{
    Error, Result, anchors,
    dev::rules,
    platform,
    safety::{self, DEFAULT_AGE_DAYS, ProcessPaths},
};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TempOptions {
    /// Root to walk. Defaults to the process temp directory.
    pub root: Option<String>,
    /// Only files older than this are touched. Defaults to [`DEFAULT_AGE_DAYS`].
    pub older_than_days: Option<u64>,
    /// Number of sample paths printed by a plan. Zero prints all of them.
    pub sample_limit: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TempCleanOptions {
    pub root: Option<String>,
    pub older_than_days: Option<u64>,
    /// Timestamp from the plan. Candidates are derived from it so the plan and
    /// the execution cover the same files even when the clock moves on.
    pub cutoff_unix_ms: Option<u64>,
    pub confirm: bool,
}

/// Counters for files and directories the walk refused to select. File-scoped
/// categories carry their byte total because an operator reading "0 candidates"
/// must be able to see where the scanned bytes went. Directory-scoped
/// categories (dev roots, shields, unreadable directories) are counted only:
/// their subtrees are deliberately never entered, so no byte total exists for
/// them and inventing one would mean walking what the rule protects.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TempSkips {
    pub recent: u64,
    pub recent_bytes: u64,
    pub symlink: u64,
    pub symlink_bytes: u64,
    pub protected: u64,
    pub protected_bytes: u64,
    pub in_use: u64,
    pub in_use_bytes: u64,
    pub cwd_shielded: u64,
    /// Directories under a running process's own `TEMP`/`TMP` value.
    pub process_temp: u64,
    /// Directories hosting the executable image of a running process.
    pub program_shielded: u64,
    /// Files whose own timestamp is old while a directory on their path, below
    /// the root, holds content written inside the age threshold.
    pub dir_recent: u64,
    pub dir_recent_bytes: u64,
    /// Directories excluded because they hold a project manifest anchor.
    pub dev_root: u64,
    /// Files inside an operator-declared build root.
    pub build_root: u64,
    pub build_root_bytes: u64,
    pub unreadable: u64,
    pub unreadable_bytes: u64,
}

impl TempSkips {
    pub(crate) fn add(&mut self, category: SkipCategory, bytes: u64) {
        match category {
            SkipCategory::Recent => {
                self.recent += 1;
                self.recent_bytes = self.recent_bytes.saturating_add(bytes);
            }
            SkipCategory::DirRecent => {
                self.dir_recent += 1;
                self.dir_recent_bytes = self.dir_recent_bytes.saturating_add(bytes);
            }
            SkipCategory::InUse => {
                self.in_use += 1;
                self.in_use_bytes = self.in_use_bytes.saturating_add(bytes);
            }
            SkipCategory::Symlink => {
                self.symlink += 1;
                self.symlink_bytes = self.symlink_bytes.saturating_add(bytes);
            }
            SkipCategory::Protected => {
                self.protected += 1;
                self.protected_bytes = self.protected_bytes.saturating_add(bytes);
            }
            SkipCategory::BuildRoot => {
                self.build_root += 1;
                self.build_root_bytes = self.build_root_bytes.saturating_add(bytes);
            }
            SkipCategory::Unreadable => {
                self.unreadable += 1;
                self.unreadable_bytes = self.unreadable_bytes.saturating_add(bytes);
            }
            SkipCategory::CwdShielded => self.cwd_shielded += 1,
            SkipCategory::ProcessTemp => self.process_temp += 1,
            SkipCategory::ProgramShielded => self.program_shielded += 1,
            SkipCategory::DevRoot => self.dev_root += 1,
        }
    }
}

pub(crate) enum SkipCategory {
    Recent,
    DirRecent,
    InUse,
    Symlink,
    Protected,
    BuildRoot,
    Unreadable,
    CwdShielded,
    ProcessTemp,
    ProgramShielded,
    DevRoot,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TempGroup {
    pub label: String,
    pub files: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TempFile {
    pub path: String,
    pub bytes: u64,
    pub age_days: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TempPlan {
    pub root: String,
    pub older_than_days: u64,
    pub cutoff_unix_ms: u64,
    pub scanned_files: u64,
    pub scanned_bytes: u64,
    pub candidate_files: u64,
    pub candidate_bytes: u64,
    pub skipped: TempSkips,
    pub age_groups: Vec<TempGroup>,
    pub extension_groups: Vec<TempGroup>,
    pub samples: Vec<TempFile>,
    pub samples_truncated: bool,
    pub cwd_probe: CwdProbeReport,
    pub warnings: Vec<String>,
    pub scanned_at_unix_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CwdProbeReport {
    pub supported: bool,
    pub processes: u32,
    pub resolved: u32,
    pub failed: u32,
    /// Distinct in-root process temp directories that were excluded.
    pub temp_dirs: u32,
    /// Distinct in-root directories hosting a running process image that were
    /// excluded.
    pub program_dirs: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TempFailure {
    pub path: String,
    pub reason: String,
}

/// One file that reached the removal pass, reported individually because a
/// single counter cannot tell an operator which file stayed behind or why.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TempCleanItem {
    pub path: String,
    pub bytes: u64,
    /// `deleted`, `skipped`, or `failed`.
    pub status: String,
    /// Empty for deleted files.
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TempCleanReport {
    pub root: String,
    pub older_than_days: u64,
    pub cutoff_unix_ms: u64,
    pub executed: bool,
    pub candidate_files: u64,
    pub deleted_files: u64,
    pub freed_bytes: u64,
    pub skipped: TempSkips,
    /// Every file that reached the removal pass, including skipped and failed
    /// ones. Filters applied before that pass stay in [`TempSkips`].
    pub items: Vec<TempCleanItem>,
    pub failures: Vec<TempFailure>,
    pub warnings: Vec<String>,
    pub finished_at_unix_ms: u64,
}

struct ScanOutput {
    candidates: Vec<Candidate>,
    scanned_files: u64,
    scanned_bytes: u64,
    skipped: TempSkips,
    warnings: Vec<String>,
    paths: ProcessPaths,
    /// Working directories of running processes that live strictly inside the
    /// root. A process elsewhere on the machine is not using the temp tree and
    /// must not shield it: a shell started in the home directory would
    /// otherwise exclude every directory under the root.
    cwd_dirs: Vec<PathBuf>,
    /// Process `TEMP`/`TMP` directories inside the root, excluding the root
    /// itself. Anything below these is never entered.
    temp_dirs: Vec<PathBuf>,
    /// Directories that host a running process image and live inside the root.
    program_dirs: Vec<PathBuf>,
}

struct Candidate {
    path: PathBuf,
    bytes: u64,
    age_days: u64,
}

fn threshold_days(value: Option<u64>) -> u64 {
    value.unwrap_or(DEFAULT_AGE_DAYS).clamp(1, 365)
}

fn resolve_root(root: Option<&str>) -> PathBuf {
    root.map(PathBuf::from).unwrap_or_else(std::env::temp_dir)
}

fn age_days(cutoff_ms: u64, threshold_ms: u64, modified_ms: u64) -> u64 {
    cutoff_ms.saturating_sub(modified_ms).max(threshold_ms) / safety::DAY_MS
}

fn modified_unix_ms(meta: &std::fs::Metadata) -> Option<u64> {
    meta.modified().ok().and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok()).map(|elapsed| elapsed.as_millis() as u64)
}

fn is_cwd_shielded(dir: &Path, cwd_dirs: &[PathBuf]) -> bool {
    cwd_dirs.iter().any(|cwd| safety::is_within(cwd, dir))
}

fn is_in_shielded_dir(dir: &Path, shielded: &[PathBuf]) -> bool {
    shielded.iter().any(|entry| safety::is_within(entry, dir))
}

/// A directory is a project root when a manifest anchor sits directly inside
/// it. Such a tree is never temp garbage: its files are the project's, and its
/// `node_modules` or `build` belong to the dev domain, not to file reclamation.
fn holds_manifest(dir: &Path) -> bool {
    let Ok(read) = boost_fs::read_dir(dir)
    else {
        return false;
    };
    read.flatten()
        .any(|entry| entry.metadata().is_ok_and(|meta| meta.is_file()) && rules::ManifestKind::from_os_name(&entry.file_name()).is_some())
}

/// What one directory says about itself, read from its direct entries only.
/// A directory count is not a file count: the newest direct entry decides
/// whether the directory is still being written to, and any manifest name
/// marks it as a project root.
#[derive(Debug, Clone, Copy, Default)]
struct DirState {
    newest_entry_recent: bool,
    project_root: bool,
}

/// Directory activity uses the same age cutoff as the files themselves: only
/// content newer than the caller's threshold makes a directory active. A fixed
/// window would both keep a 60-day file protected by a 10-day sibling and hide
/// an old file behind content the caller already considers stale.
fn inspect_dir(dir: &Path, cutoff_ms: u64, threshold_ms: u64) -> DirState {
    let project_root = holds_manifest(dir);
    let newest_entry_recent = safety::newest_entry_unix_ms(dir).map(|stamp| stamp.saturating_add(threshold_ms) > cutoff_ms).unwrap_or(false);
    DirState { newest_entry_recent, project_root }
}

fn declared_build_roots(warnings: &mut Vec<String>) -> Vec<PathBuf> {
    let config = match anchors::build_root_config(anchors::BuildRootOptions::default()) {
        Ok(config) => config,
        Err(error) => {
            warnings.push(format!("declared build roots could not be read, none are excluded: {error}"));
            return Vec::new();
        }
    };
    if !config.exists {
        return Vec::new();
    }
    config.declarations.into_iter().map(|entry| PathBuf::from(entry.path)).filter(|path| path.is_absolute()).collect()
}

/// The process-path shields are injected so a plan can be reproduced without
/// depending on which programs happen to run on the machine: an IDE whose
/// working directory is an ancestor of the fixture root would otherwise
/// shield the whole tree and turn a hermetic test into a host probe.
fn walk_with(root: &Path, threshold_days_value: u64, cutoff_ms: u64, paths: ProcessPaths) -> Result<ScanOutput> {
    // A root that carries an anchor is a project checkout. Its files belong to
    // the project and its artifacts belong to the dev domain, so it is rejected
    // instead of being treated as a temp directory full of unrelated files.
    if holds_manifest(root) {
        return Err(Error::Message(format!(
            "temp: root holds a project manifest anchor and is never treated as a temp root: {}",
            root.display()
        )));
    }
    let cwd_dirs: Vec<PathBuf> =
        paths.dirs.iter().filter(|cwd| safety::is_within(root, cwd) && safety::path_key(cwd) != safety::path_key(root)).cloned().collect();
    let temp_dirs: Vec<PathBuf> = paths
        .temp_dirs
        .iter()
        .filter(|temp| safety::is_within(root, temp) && safety::path_key(temp) != safety::path_key(root))
        .cloned()
        .collect();
    let program_dirs: Vec<PathBuf> = paths
        .image_dirs
        .iter()
        .filter(|dir| safety::is_within(root, dir) && safety::path_key(dir) != safety::path_key(root))
        .cloned()
        .collect();
    let mut output = ScanOutput {
        candidates: Vec::new(),
        scanned_files: 0,
        scanned_bytes: 0,
        skipped: TempSkips::default(),
        warnings: Vec::new(),
        paths,
        cwd_dirs,
        temp_dirs,
        program_dirs,
    };
    if !output.paths.supported {
        output.warnings.push("process working directories could not be enumerated on this platform".to_string());
    }
    else if output.paths.failed > 0 {
        output.warnings.push(format!(
            "{} of {} processes could not be read, their working and temp directories are unknown",
            output.paths.failed, output.paths.processes
        ));
    }

    let threshold_ms = threshold_days_value * safety::DAY_MS;
    let build_roots = declared_build_roots(&mut output.warnings);
    let mut stack = vec![(root.to_path_buf(), false)];
    while let Some((dir, dir_recent)) = stack.pop() {
        let is_root = safety::path_key(&dir) == safety::path_key(root);
        let state = if is_root { DirState::default() } else { inspect_dir(&dir, cutoff_ms, threshold_ms) };
        if state.project_root {
            output.skipped.add(SkipCategory::DevRoot, 0);
            continue;
        }
        let dir_recent = dir_recent || state.newest_entry_recent;
        let read = match boost_fs::read_dir(&dir) {
            Ok(read) => read,
            Err(error) => {
                output.skipped.add(SkipCategory::Unreadable, 0);
                output.warnings.push(format!("cannot read {}: {error}", dir.display()));
                continue;
            }
        };
        for entry in read {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    output.skipped.add(SkipCategory::Unreadable, 0);
                    output.warnings.push(format!("cannot read an entry in {}: {error}", dir.display()));
                    continue;
                }
            };
            let meta = match entry.metadata() {
                Ok(meta) => meta,
                Err(error) => {
                    output.skipped.add(SkipCategory::Unreadable, 0);
                    output.warnings.push(format!("cannot stat {}: {error}", entry.path().display()));
                    continue;
                }
            };
            if platform::is_link_like(&meta) || meta.file_type().is_symlink() {
                output.skipped.add(SkipCategory::Symlink, if meta.is_file() { meta.len() } else { 0 });
                continue;
            }
            let path = entry.path();
            if meta.is_dir() {
                if safety::has_protected_component(&path) {
                    output.skipped.add(SkipCategory::Protected, 0);
                    continue;
                }
                if is_cwd_shielded(&path, &output.cwd_dirs) {
                    output.skipped.add(SkipCategory::CwdShielded, 0);
                    continue;
                }
                if is_in_shielded_dir(&path, &output.temp_dirs) {
                    output.skipped.add(SkipCategory::ProcessTemp, 0);
                    continue;
                }
                if is_in_shielded_dir(&path, &output.program_dirs) {
                    output.skipped.add(SkipCategory::ProgramShielded, 0);
                    continue;
                }
                stack.push((path, dir_recent));
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            if !safety::is_within(root, &path) {
                output.skipped.add(SkipCategory::Protected, meta.len());
                continue;
            }
            if rules::is_protected(&path) {
                output.skipped.add(SkipCategory::Protected, meta.len());
                continue;
            }
            if build_roots.iter().any(|entry| safety::is_within(entry, &path)) {
                output.skipped.add(SkipCategory::BuildRoot, meta.len());
                continue;
            }
            output.scanned_files += 1;
            output.scanned_bytes = output.scanned_bytes.saturating_add(meta.len());
            let Some(modified_ms) = modified_unix_ms(&meta)
            else {
                output.skipped.add(SkipCategory::Unreadable, meta.len());
                continue;
            };
            if modified_ms.saturating_add(threshold_ms) > cutoff_ms {
                output.skipped.add(SkipCategory::Recent, meta.len());
                continue;
            }
            if dir_recent {
                output.skipped.add(SkipCategory::DirRecent, meta.len());
                continue;
            }
            output.candidates.push(Candidate { path, bytes: meta.len(), age_days: age_days(cutoff_ms, threshold_ms, modified_ms) });
        }
    }
    Ok(output)
}

fn age_bucket(days: u64) -> &'static str {
    match days {
        0..=6 => "under 7 days",
        7..=13 => "7-14 days",
        14..=29 => "14-30 days",
        30..=89 => "30-90 days",
        _ => "90 days and older",
    }
}

fn extension_key(path: &Path) -> String {
    path.extension()
        .map(|value| value.to_string_lossy().to_ascii_lowercase())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "(none)".to_string())
}

fn group_by<F: Fn(&Candidate) -> String>(candidates: &[Candidate], key: F) -> Vec<TempGroup> {
    let mut groups: std::collections::BTreeMap<String, TempGroup> = std::collections::BTreeMap::new();
    for candidate in candidates {
        let label = key(candidate);
        let group = groups.entry(label.clone()).or_insert_with(|| TempGroup { label, files: 0, bytes: 0 });
        group.files += 1;
        group.bytes = group.bytes.saturating_add(candidate.bytes);
    }
    let mut groups: Vec<TempGroup> = groups.into_values().collect();
    groups.sort_by(|left, right| right.bytes.cmp(&left.bytes).then_with(|| left.label.cmp(&right.label)));
    groups
}

/// Read-only plan. Occupancy is probed per file, and probed files are counted,
/// never deleted.
pub fn temp_plan(options: TempOptions) -> Result<TempPlan> {
    plan_with(options, safety::process_paths())
}

fn plan_with(options: TempOptions, paths: ProcessPaths) -> Result<TempPlan> {
    let root = resolve_root(options.root.as_deref());
    let meta = safety::ensure_cleanup_root(&root, "temp-plan")?;
    if !meta.is_dir() {
        return Err(Error::Message(format!("temp-plan: root is not a directory: {}", root.display())));
    }
    let older_than_days = threshold_days(options.older_than_days);
    let cutoff_ms = safety::now_unix_ms();
    let scanned = walk_with(&root, older_than_days, cutoff_ms, paths)?;

    let mut accepted = Vec::new();
    let mut skipped = scanned.skipped;
    for candidate in scanned.candidates {
        if safety::probe_file_in_use(&candidate.path) {
            skipped.add(SkipCategory::InUse, candidate.bytes);
            continue;
        }
        accepted.push(candidate);
    }

    let candidate_bytes = accepted.iter().fold(0u64, |total, item| total.saturating_add(item.bytes));
    let age_groups = group_by(&accepted, |item| age_bucket(item.age_days).to_string());
    let extension_groups = group_by(&accepted, |item| extension_key(&item.path));
    let mut sorted = accepted.iter().collect::<Vec<_>>();
    sorted.sort_by(|left, right| right.bytes.cmp(&left.bytes).then_with(|| left.path.cmp(&right.path)));
    let sample_limit = options.sample_limit.unwrap_or(50) as usize;
    let samples = if sample_limit == 0 { sorted.len() } else { sample_limit.min(sorted.len()) };
    let sample_items: Vec<TempFile> = sorted
        .iter()
        .take(samples)
        .map(|item| TempFile { path: item.path.display().to_string(), bytes: item.bytes, age_days: item.age_days })
        .collect();

    Ok(TempPlan {
        root: root.display().to_string(),
        older_than_days,
        cutoff_unix_ms: cutoff_ms,
        scanned_files: scanned.scanned_files,
        scanned_bytes: scanned.scanned_bytes,
        candidate_files: sorted.len() as u64,
        candidate_bytes,
        skipped,
        age_groups,
        extension_groups,
        samples: sample_items,
        samples_truncated: samples < sorted.len(),
        cwd_probe: CwdProbeReport {
            supported: scanned.paths.supported,
            processes: scanned.paths.processes,
            resolved: scanned.paths.resolved,
            failed: scanned.paths.failed,
            temp_dirs: scanned.temp_dirs.len() as u32,
            program_dirs: scanned.program_dirs.len() as u32,
        },
        warnings: scanned.warnings,
        scanned_at_unix_ms: safety::now_unix_ms(),
    })
}

fn clean_item(path: &Path, bytes: u64, status: &str, reason: &str) -> TempCleanItem {
    TempCleanItem { path: path.display().to_string(), bytes, status: status.to_string(), reason: reason.to_string() }
}

/// Removes the candidate files derived from `cutoff_unix_ms`. Every file is
/// re-validated, re-probed, and reported individually with its outcome so a
/// caller can show which file was deleted, which was skipped and why.
pub fn temp_clean(options: TempCleanOptions) -> Result<TempCleanReport> {
    clean_with(options, safety::process_paths())
}

fn clean_with(options: TempCleanOptions, paths: ProcessPaths) -> Result<TempCleanReport> {
    if !options.confirm {
        return Err(Error::Message("temp-clean: refusing to delete without confirm".to_string()));
    }
    let root = resolve_root(options.root.as_deref());
    safety::ensure_cleanup_root(&root, "temp-clean")?;
    let older_than_days = threshold_days(options.older_than_days);
    let cutoff_ms = options.cutoff_unix_ms.ok_or_else(|| Error::Message("temp-clean: cutoff_unix_ms is required".to_string()))?;
    let cutoff_ms = cutoff_ms.min(safety::now_unix_ms());
    let threshold_ms = older_than_days * safety::DAY_MS;
    let scanned = walk_with(&root, older_than_days, cutoff_ms, paths)?;
    let warnings = scanned.warnings;

    let mut skipped = scanned.skipped;
    let mut items: Vec<TempCleanItem> = Vec::new();
    let mut deleted_files = 0u64;
    let mut freed_bytes = 0u64;
    let mut failures: Vec<TempFailure> = Vec::new();
    let mut candidates = 0u64;

    for candidate in scanned.candidates {
        let meta = match boost_fs::symlink_metadata(&candidate.path) {
            Ok(meta) => meta,
            Err(error) => {
                let reason = error.to_string();
                items.push(clean_item(&candidate.path, candidate.bytes, "failed", &reason));
                failures.push(TempFailure { path: candidate.path.display().to_string(), reason });
                continue;
            }
        };
        if platform::is_link_like(&meta) || meta.file_type().is_symlink() {
            skipped.add(SkipCategory::Symlink, if meta.is_file() { meta.len() } else { 0 });
            items.push(clean_item(&candidate.path, meta.len(), "skipped", "symbolic link or junction"));
            continue;
        }
        if !meta.is_file() || !safety::is_within(&root, &candidate.path) || rules::is_protected(&candidate.path) {
            skipped.add(SkipCategory::Protected, meta.len());
            items.push(clean_item(&candidate.path, meta.len(), "skipped", "protected path"));
            continue;
        }
        let Some(modified_ms) = modified_unix_ms(&meta)
        else {
            skipped.add(SkipCategory::Unreadable, meta.len());
            items.push(clean_item(&candidate.path, meta.len(), "skipped", "modification time unavailable"));
            continue;
        };
        if modified_ms.saturating_add(threshold_ms) > cutoff_ms {
            skipped.add(SkipCategory::Recent, meta.len());
            items.push(clean_item(&candidate.path, meta.len(), "skipped", "modified within the age threshold"));
            continue;
        }
        candidates += 1;
        if safety::probe_file_in_use(&candidate.path) {
            skipped.add(SkipCategory::InUse, meta.len());
            items.push(clean_item(&candidate.path, meta.len(), "skipped", "open by another process"));
            continue;
        }
        match boost_fs::remove_file(&candidate.path) {
            Ok(()) => {
                deleted_files += 1;
                let bytes = meta.len();
                freed_bytes = freed_bytes.saturating_add(bytes);
                items.push(clean_item(&candidate.path, bytes, "deleted", ""));
            }
            Err(error) => {
                let reason = error.to_string();
                items.push(clean_item(&candidate.path, meta.len(), "failed", &reason));
                failures.push(TempFailure { path: candidate.path.display().to_string(), reason });
            }
        }
    }

    Ok(TempCleanReport {
        root: root.display().to_string(),
        older_than_days,
        cutoff_unix_ms: cutoff_ms,
        executed: true,
        candidate_files: candidates,
        deleted_files,
        freed_bytes,
        skipped,
        items,
        failures,
        warnings,
        finished_at_unix_ms: safety::now_unix_ms(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn unique_root(label: &str) -> PathBuf {
        crate::fixtures::fixture_dir(&format!("test-{label}"))
    }

    fn write_file(path: &Path, bytes: usize, age_days: u64) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create fixture dirs");
        }
        let mut file = std::fs::File::create(path).expect("create fixture file");
        file.write_all(&vec![b'x'; bytes]).expect("write fixture file");
        let stamp = std::time::SystemTime::now() - std::time::Duration::from_secs(age_days * 24 * 60 * 60);
        file.set_modified(stamp).expect("set fixture mtime");
    }

    #[test]
    fn plan_keeps_recent_files_and_groups_candidates() {
        let root = unique_root("temp-plan");
        write_file(&root.join("old.bin"), 4096, 20);
        write_file(&root.join("older.log"), 2048, 40);
        write_file(&root.join("fresh.tmp"), 1024, 0);
        let report = plan_with(
            TempOptions { root: Some(root.display().to_string()), older_than_days: Some(7), sample_limit: Some(0) },
            ProcessPaths::default(),
        )
        .expect("plan");
        assert_eq!(report.candidate_files, 2);
        assert_eq!(report.candidate_bytes, 6144);
        assert_eq!(report.skipped.recent, 1);
        assert_eq!(report.skipped.recent_bytes, 1024, "the recent counter names the bytes it holds back");
        assert!(report.extension_groups.iter().any(|group| group.label == "bin" && group.files == 1));
        assert!(report.age_groups.iter().any(|group| group.label == "14-30 days"));
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn clean_removes_only_files_older_than_the_threshold() {
        let root = unique_root("temp-clean");
        let old = root.join("old.tmp");
        let fresh = root.join("fresh.tmp");
        write_file(&old, 1024, 20);
        write_file(&fresh, 1024, 0);
        let plan = plan_with(
            TempOptions { root: Some(root.display().to_string()), older_than_days: Some(7), sample_limit: Some(0) },
            ProcessPaths::default(),
        )
        .expect("plan");
        let report = clean_with(
            TempCleanOptions {
                root: Some(root.display().to_string()),
                older_than_days: Some(7),
                cutoff_unix_ms: Some(plan.cutoff_unix_ms),
                confirm: true,
            },
            ProcessPaths::default(),
        )
        .expect("clean");
        assert_eq!(report.deleted_files, 1);
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].status, "deleted");
        assert_eq!(report.items[0].bytes, 1024);
        assert!(report.items[0].reason.is_empty());
        assert!(!old.exists());
        assert!(fresh.exists());
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn stale_file_in_a_directory_with_newer_content_is_skipped() {
        let root = unique_root("temp-dir-recent");
        write_file(&root.join("active").join("stale.bin"), 1024, 60);
        write_file(&root.join("active").join("fresh.log"), 512, 0);
        let report = plan_with(
            TempOptions { root: Some(root.display().to_string()), older_than_days: Some(7), sample_limit: Some(0) },
            ProcessPaths::default(),
        )
        .expect("plan");
        assert_eq!(report.candidate_files, 0);
        assert_eq!(report.skipped.dir_recent, 1);
        assert_eq!(report.skipped.dir_recent_bytes, 1024, "a held-back stale file reports its bytes");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn stale_directory_without_newer_content_stays_a_candidate() {
        let root = unique_root("temp-dir-idle");
        write_file(&root.join("idle").join("stale.bin"), 1024, 60);
        let report = plan_with(
            TempOptions { root: Some(root.display().to_string()), older_than_days: Some(7), sample_limit: Some(0) },
            ProcessPaths::default(),
        )
        .expect("plan");
        assert_eq!(report.candidate_files, 1);
        assert_eq!(report.skipped.dir_recent, 0);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn nested_stale_file_under_an_active_ancestor_is_skipped() {
        let root = unique_root("temp-dir-nested");
        write_file(&root.join("active").join("fresh.log"), 512, 0);
        write_file(&root.join("active").join("nested").join("stale.bin"), 1024, 60);
        let report = plan_with(
            TempOptions { root: Some(root.display().to_string()), older_than_days: Some(7), sample_limit: Some(0) },
            ProcessPaths::default(),
        )
        .expect("plan");
        assert_eq!(report.candidate_files, 0);
        assert_eq!(report.skipped.dir_recent, 1);
        std::fs::remove_dir_all(&root).ok();
    }

    /// Directory activity uses the caller's cutoff, not a fixed window. In
    /// `mixed`, the 10-day sibling is itself past the 7-day cutoff, so it does
    /// not protect the 60-day file; in `active`, a 3-day write does.
    #[test]
    fn directory_activity_uses_the_same_age_cutoff_as_files() {
        let root = unique_root("temp-dir-threshold");
        write_file(&root.join("mixed").join("ten-days.log"), 512, 10);
        write_file(&root.join("mixed").join("sixty-days.bin"), 1024, 60);
        write_file(&root.join("active").join("three-days.log"), 512, 3);
        write_file(&root.join("active").join("sixty-days.bin"), 1024, 60);
        let report = plan_with(
            TempOptions { root: Some(root.display().to_string()), older_than_days: Some(7), sample_limit: Some(0) },
            ProcessPaths::default(),
        )
        .expect("plan");
        let candidates: Vec<&str> = report.samples.iter().map(|sample| sample.path.as_str()).collect();
        assert_eq!(report.candidate_files, 2, "{candidates:?}");
        assert!(candidates.iter().any(|path| path.contains("mixed") && path.ends_with("ten-days.log")), "{candidates:?}");
        assert!(candidates.iter().any(|path| path.contains("mixed") && path.ends_with("sixty-days.bin")), "{candidates:?}");
        assert!(candidates.iter().all(|path| !path.contains("active")), "{candidates:?}");
        assert_eq!(report.skipped.recent, 1);
        assert_eq!(report.skipped.dir_recent, 1);
        std::fs::remove_dir_all(&root).ok();
    }

    /// A root that is itself a project checkout is rejected: its direct files
    /// are project files and its subdirectories hold dev artifacts, so no file
    /// below it may be treated as unrelated temp garbage.
    #[test]
    fn a_project_root_is_never_a_temp_root() {
        let root = unique_root("temp-root-project");
        write_file(&root.join("package.json"), 8, 60);
        write_file(&root.join("old.log"), 1024, 60);
        let error = plan_with(
            TempOptions { root: Some(root.display().to_string()), older_than_days: Some(7), sample_limit: Some(0) },
            ProcessPaths::default(),
        )
        .expect_err("a project root must be rejected");
        assert!(error.to_string().contains("manifest anchor"), "{error}");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn project_anchor_directory_is_excluded() {
        let root = unique_root("temp-dev-root");
        write_file(&root.join("project").join("stale.bin"), 1024, 60);
        write_file(&root.join("project").join("package.json"), 8, 60);
        write_file(&root.join("plain").join("stale.bin"), 1024, 60);
        let report = plan_with(
            TempOptions { root: Some(root.display().to_string()), older_than_days: Some(7), sample_limit: Some(0) },
            ProcessPaths::default(),
        )
        .expect("plan");
        assert_eq!(report.candidate_files, 1);
        assert_eq!(report.skipped.dev_root, 1);
        std::fs::remove_dir_all(&root).ok();
    }

    /// A shell or service whose working directory is an ancestor of the temp
    /// root (a very common state: a process started from the home directory)
    /// must not shield the whole tree. Only a working directory that lives
    /// inside the root marks a process as using that temp workspace.
    #[test]
    fn a_process_working_directory_above_the_root_does_not_shield_it() {
        let root = unique_root("temp-cwd-ancestor");
        write_file(&root.join("old.bin"), 1024, 60);
        let ancestor = root.parent().expect("root parent").to_path_buf();
        let report = plan_with(
            TempOptions { root: Some(root.display().to_string()), older_than_days: Some(7), sample_limit: Some(0) },
            ProcessPaths { dirs: vec![ancestor], ..ProcessPaths::default() },
        )
        .expect("plan");
        assert_eq!(report.skipped.cwd_shielded, 0, "an ancestor cwd must not shield the temp root");
        assert_eq!(report.candidate_files, 1);
        std::fs::remove_dir_all(&root).ok();
    }

    /// A process working inside a temp subdirectory still shields that
    /// workspace and only that workspace.
    #[test]
    fn a_process_working_directory_inside_the_root_shields_only_its_subtree() {
        let root = unique_root("temp-cwd-inside");
        let workspace = root.join("workspace");
        write_file(&workspace.join("stale.bin"), 1024, 60);
        write_file(&root.join("outside").join("stale.bin"), 1024, 60);
        let report = plan_with(
            TempOptions { root: Some(root.display().to_string()), older_than_days: Some(7), sample_limit: Some(0) },
            ProcessPaths { dirs: vec![workspace.clone()], ..ProcessPaths::default() },
        )
        .expect("plan");
        assert_eq!(report.skipped.cwd_shielded, 1);
        assert_eq!(report.candidate_files, 1);
        assert!(report.samples.iter().all(|sample| !sample.path.contains("workspace")), "{:?}", report.samples);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn clean_requires_confirmation() {
        let error = temp_clean(TempCleanOptions::default()).unwrap_err();
        assert!(error.to_string().contains("confirm"), "{error}");
    }
}
