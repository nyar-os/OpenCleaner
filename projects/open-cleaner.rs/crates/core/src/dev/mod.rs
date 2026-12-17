//! Developer artifact cleanup domain.
//!
//! Pipeline: manifest-anchored scan → dry-run plan → explicit clean. No
//! candidate is ever derived from a bare directory name.

mod cache;
mod global;
pub mod rules;
mod trash;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::{
        Condvar, Mutex, OnceLock,
        atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use boost_fs::walk::parallel::{ScanOptions, TopKind, scan as parallel_scan};
use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    locations::{BaseDirs, base_dirs},
    platform, safety, usn,
};

use self::rules::{Ecosystem, ManifestKind, ProjectRule};

/// Default cleanup workers. Serial on purpose: on a local volume the metadata
/// work of deletion is already serialized, and parallel measurement of one
/// artifact interleaving with deletion of another measured slower at every
/// worker count above one. High-latency volumes can opt in via `concurrency`.
const DEFAULT_CLEAN_CONCURRENCY: usize = 1;
/// Upper bound for a caller-supplied worker count.
const MAX_CLEAN_CONCURRENCY: usize = 8;
/// Parent-directory lock stripes. Siblings hash to one stripe and serialize.
const PARENT_STRIPES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RiskLevel {
    /// Level 1: project-local, rebuildable without downloading.
    ProjectLocal,
    /// Level 2: global cache; rebuildable but requires network again.
    GlobalCache,
}

impl RiskLevel {
    pub const fn level(self) -> u8 {
        match self {
            Self::ProjectLocal => 1,
            Self::GlobalCache => 2,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevStageTiming {
    pub name: String,
    pub elapsed_ms: f64,
}

/// Opt-in cleanup measurements. Absent unless `OPEN_CLEANER_PROFILE` is set to
/// a non-empty value other than `0`, so normal runs pay no measurement cost.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DevProfile {
    pub stages: Vec<DevStageTiming>,
    /// Directories listed by the project walk.
    pub dirs_visited: u64,
    /// Directories listed again while sizing an artifact subtree.
    pub measured_dirs: u64,
    /// Files sized inside artifact subtrees.
    pub files_visited: u64,
    pub bytes_measured: u64,
    pub peak_working_set_bytes: Option<u64>,
    pub peak_handle_count: Option<u32>,
}

impl DevProfile {
    fn add(&mut self, name: &str, elapsed: Duration) {
        self.stages.push(DevStageTiming { name: name.to_string(), elapsed_ms: elapsed.as_secs_f64() * 1000.0 });
    }

    fn sample_peak(&mut self) {
        let (working_set, handles) = platform::process_peak_usage();
        if let Some(bytes) = working_set {
            self.peak_working_set_bytes = Some(self.peak_working_set_bytes.unwrap_or(0).max(bytes));
        }
        if let Some(count) = handles {
            self.peak_handle_count = Some(self.peak_handle_count.unwrap_or(0).max(count));
        }
    }
}

fn profiling_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var("OPEN_CLEANER_PROFILE").is_ok_and(|value| !value.is_empty() && value != "0"))
}

/// Whether the caller opted out of the verified scan cache. The CLI sets this
/// from `--no-cache`; the environment form lets a host disable it too.
fn cache_disabled() -> bool {
    std::env::var_os("OPEN_CLEANER_NO_CACHE").is_some_and(|value| !value.is_empty() && value != "0")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CacheStatus {
    /// The cached walk was reused; every artifact was measured again.
    Hit,
    /// A cache exists but could not be trusted, so the roots were walked.
    Miss,
    /// No cache is possible here (no readable journal, or roots on several
    /// volumes). The walk ran as usual.
    Unavailable,
}

/// How the scan related to the verified cache. Read-only: it never changes
/// which paths are candidates.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevCacheState {
    pub status: CacheStatus,
    /// Why the cache was not reused, e.g. `no-cache-file` or `changed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Directories the cached scan covered, proven unchanged by the journal.
    #[serde(default)]
    pub verified_dirs: u64,
    /// Journal cursor the walk result was recorded at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<u64>,
}

impl DevCacheState {
    fn hit(verified_dirs: u64, cursor: u64) -> Self {
        Self { status: CacheStatus::Hit, reason: None, verified_dirs, cursor: Some(cursor) }
    }

    fn miss(reason: impl Into<String>) -> Self {
        Self { status: CacheStatus::Miss, reason: Some(reason.into()), verified_dirs: 0, cursor: None }
    }

    fn unavailable(reason: impl Into<String>) -> Self {
        Self { status: CacheStatus::Unavailable, reason: Some(reason.into()), verified_dirs: 0, cursor: None }
    }
}

#[derive(Debug, Clone, Default)]
struct ScanProfile {
    /// Time spent reading and verifying (or writing) the cache.
    cache: Duration,
    walk: Duration,
    measure: Duration,
    /// Directories listed by the walk itself.
    dirs: u64,
    /// Directories listed again while sizing artifact subtrees.
    measured_dirs: u64,
    files: u64,
    bytes: u64,
}

#[derive(Debug, Clone, Default)]
struct SizeStats {
    bytes: u64,
    dirs: u64,
    files: u64,
    /// Snapshot of the measured directory's own entries. Absent when the
    /// listing itself failed, which forces a re-measure at delete time.
    stamp: Option<DirStamp>,
}

/// Entry count plus a digest of one directory's immediate entries: name, kind,
/// size and modified time. Cheap to re-derive, so a delete can prove that the
/// directory did not change since it was measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DirStamp {
    entries: u64,
    digest: u64,
}

/// Scan-time measurement handed back to `dev_clean`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevSizeBaseline {
    /// Bytes measured during the scan.
    pub bytes: u64,
    /// Immediate entry count of the artifact directory when it was measured.
    pub entries: u64,
    /// Hex digest of those entries. A mismatch means "measure again".
    /// Encoded as text because a 64-bit value does not survive the round trip
    /// through a host number that only holds 53 bits of precision.
    pub stamp: String,
}

/// One path handed to `dev_clean`, optionally carrying its scan-time size.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevCleanTarget {
    pub path: String,
    /// When the artifact directory still matches `baseline`, the delete reuses
    /// the scan-time bytes instead of walking the tree again. Without a
    /// baseline the tree is always measured again.
    #[serde(default)]
    pub baseline: Option<DevSizeBaseline>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DevScanOptions {
    /// Directories searched for projects. Empty = current working directory.
    pub roots: Vec<String>,
    /// Include level-2 global caches (requires an anchor in the scanned roots).
    pub include_global: bool,
    pub max_depth: Option<usize>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevArtifact {
    pub path: String,
    pub bytes: u64,
    pub level: u8,
    pub risk: RiskLevel,
    pub ecosystem: Ecosystem,
    /// Why this path is a candidate, e.g. `Cargo.toml → target/`.
    pub rule: String,
    /// The manifest anchor that justified the hit.
    pub anchor: String,
    /// Owning project root for level 1; `None` for global caches.
    pub project_root: Option<String>,
    pub volume: Option<String>,
    /// The artifact lives on a different volume than its anchor/scan root.
    pub cross_volume: bool,
    /// Whether a plan may select this artifact without an explicit per-path
    /// choice. Level 2 caches are never preselected: rebuilding them means
    /// downloading again.
    #[serde(default = "preselected_by_default")]
    pub default_selected: bool,
    /// What `bytes` was measured from, so `dev_clean` can reuse it when the
    /// directory has not changed in between.
    #[serde(default)]
    pub baseline: Option<DevSizeBaseline>,
    pub warnings: Vec<String>,
}

/// Older plan payloads predate the flag and always selected level-1 artifacts.
fn preselected_by_default() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevScanReport {
    pub roots: Vec<String>,
    pub scanned_projects: usize,
    pub anchors: Vec<String>,
    pub artifacts: Vec<DevArtifact>,
    pub warnings: Vec<String>,
    pub scanned_at_unix_ms: u64,
    /// How the verified cache was used. `None` when the caller disabled it.
    #[serde(default)]
    pub cache: Option<DevCacheState>,
    pub profile: Option<DevProfile>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeleteMode {
    Trash,
    Permanent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SkipReason {
    SymlinkNotFollowed,
    ProtectedPath,
    ManifestMissing,
    RuleMismatch,
    NotFound,
    NotADirectory,
    Empty,
    InUseOrLocked,
}

impl SkipReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SymlinkNotFollowed => "symlink-not-followed",
            Self::ProtectedPath => "protected-path",
            Self::ManifestMissing => "manifest-missing",
            Self::RuleMismatch => "rule-mismatch",
            Self::NotFound => "not-found",
            Self::NotADirectory => "not-a-directory",
            Self::Empty => "empty",
            Self::InUseOrLocked => "in-use-or-locked",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevPlanItem {
    pub artifact: DevArtifact,
    pub removable: bool,
    pub skip_reason: Option<SkipReason>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevPlan {
    pub roots: Vec<String>,
    pub mode: DeleteMode,
    /// False when the requested mode cannot run on this platform/build. The
    /// plan stays inspectable; execution must fail instead of downgrading.
    pub mode_supported: bool,
    pub items: Vec<DevPlanItem>,
    pub total_bytes: u64,
    pub removable_bytes: u64,
    pub skipped_bytes: u64,
    pub warnings: Vec<String>,
    pub scanned_at_unix_ms: u64,
    /// How the scan that produced these items related to the cache.
    #[serde(default)]
    pub cache: Option<DevCacheState>,
    pub profile: Option<DevProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevCleanOptions {
    /// Targets taken from a dry-run plan. Every one is re-validated against the
    /// filesystem before anything is deleted.
    pub targets: Vec<DevCleanTarget>,
    pub mode: DeleteMode,
    pub confirm: bool,
    /// Cleanup workers. Defaults to 1 (serial) and is clamped to 1..=8. Values
    /// above 1 only help when probe latency dominates a slow volume.
    #[serde(default)]
    pub concurrency: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CleanStatus {
    Deleted,
    Trashed,
    Skipped,
    Failed,
}

/// Where an item's byte count came from. Audit output must keep this visible:
/// a reused number was measured before the delete, not during it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SizeSource {
    /// Reused the scan-time measurement after the entry snapshot matched.
    Scanned,
    /// Measured again immediately before deletion because the directory
    /// changed, or because no scan-time baseline was supplied.
    Remeasured,
    /// No measurement: the candidate failed a gate before sizing.
    NotMeasured,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevCleanItem {
    pub path: String,
    pub bytes: u64,
    pub status: CleanStatus,
    pub reason: Option<String>,
    pub size_source: SizeSource,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevCleanReport {
    pub mode: DeleteMode,
    /// True only when the requested mode was available and `confirm` was set.
    pub executed: bool,
    pub items: Vec<DevCleanItem>,
    pub freed_bytes: u64,
    /// Part of `freed_bytes` reused from the scan-time measurement.
    pub freed_bytes_scanned: u64,
    /// Part of `freed_bytes` measured again right before deletion.
    pub freed_bytes_remeasured: u64,
    pub warnings: Vec<String>,
    pub profile: Option<DevProfile>,
}

pub fn dev_scan(options: DevScanOptions) -> Result<DevScanReport> {
    dev_scan_with(options, &base_dirs())
}

pub fn dev_plan(options: DevScanOptions, mode: DeleteMode) -> Result<DevPlan> {
    let dirs = base_dirs();
    let mut report = dev_scan_with(options, &dirs)?;
    let mut warnings = report.warnings.clone();
    let mode_supported = match mode {
        DeleteMode::Permanent => true,
        DeleteMode::Trash => trash::supported(),
    };
    if !mode_supported {
        warnings.push(format!("recycle bin is unavailable on {}; this plan can only be executed with permanent deletion", platform::name()));
    }

    let mut profile = report.profile.take();
    let analysis_start = profile.as_ref().map(|_| Instant::now());
    // Each check renames a distinct directory (the occupancy probe), so the
    // artifacts are independent and can be probed in parallel.
    let reasons = evaluate_all(&report.artifacts, &dirs, walk_worker_count().min(8));
    let mut items = Vec::with_capacity(report.artifacts.len());
    for (artifact, skip_reason) in report.artifacts.into_iter().zip(reasons) {
        items.push(DevPlanItem { removable: skip_reason.is_none(), artifact, skip_reason });
    }
    if let (Some(profile), Some(start)) = (profile.as_mut(), analysis_start) {
        profile.add("analysis", start.elapsed());
        profile.sample_peak();
    }

    let total_bytes: u64 = items.iter().map(|item| item.artifact.bytes).sum();
    let removable_bytes: u64 = items.iter().filter(|item| item.removable).map(|item| item.artifact.bytes).sum();
    let skipped_bytes = total_bytes.saturating_sub(removable_bytes);

    let volumes: BTreeSet<String> = items.iter().filter_map(|item| item.artifact.volume.clone()).collect();
    if volumes.len() > 1 {
        warnings.push(format!("candidates span multiple volumes: {}", volumes.into_iter().collect::<Vec<_>>().join(", ")));
    }
    if mode == DeleteMode::Trash {
        warnings.push(safety::TRASH_VOLUME_NOTE.to_string());
    }

    Ok(DevPlan {
        roots: report.roots,
        mode,
        mode_supported,
        items,
        total_bytes,
        removable_bytes,
        skipped_bytes,
        warnings,
        scanned_at_unix_ms: report.scanned_at_unix_ms,
        cache: report.cache,
        profile,
    })
}

pub fn dev_clean(options: DevCleanOptions) -> Result<DevCleanReport> {
    dev_clean_with(options, &base_dirs(), &default_remover)
}

/// The real removal. Kept behind a seam so a test can inject a failing delete
/// instead of waiting for the host to produce a lock.
fn default_remover(path: &Path, mode: DeleteMode) -> Result<CleanStatus> {
    match mode {
        DeleteMode::Trash => trash::trash_path(path).map(|()| CleanStatus::Trashed),
        DeleteMode::Permanent => trash::remove_permanently(path).map(|()| CleanStatus::Deleted),
    }
}

/// Shared removal entry for the other cleanup domains, so every domain deletes
/// through the same trash/permanent implementation instead of growing its own.
pub(crate) fn remove_artifact(path: &Path, mode: DeleteMode) -> Result<CleanStatus> {
    default_remover(path, mode)
}

/// Whether the recycle-bin path exists on this build and platform.
pub(crate) fn trash_supported() -> bool {
    trash::supported()
}

fn dev_clean_with(
    options: DevCleanOptions,
    dirs: &BaseDirs,
    remove: &(dyn Fn(&Path, DeleteMode) -> Result<CleanStatus> + Sync),
) -> Result<DevCleanReport> {
    if !options.confirm {
        return Err(Error::Message("dev clean requires explicit confirmation (confirm=true)".to_string()));
    }
    if options.mode == DeleteMode::Trash && !trash::supported() {
        return Err(Error::not_implemented("dev-trash"));
    }

    let total = options.targets.len();
    let degree = clean_concurrency(options.concurrency).min(total.max(1));

    // Tasks are dispatched dynamically so a single large tree never blocks the
    // remaining work, and siblings under one parent share a stripe so two
    // deletions never race for the same directory handle.
    let cursor = AtomicUsize::new(0);
    let results = Mutex::new(Vec::with_capacity(total));
    let stripes: Vec<Mutex<()>> = (0..PARENT_STRIPES).map(|_| Mutex::new(())).collect();
    let profile_on = profiling_enabled();
    let validate_nanos = AtomicU64::new(0);
    let measure_nanos = AtomicU64::new(0);
    let delete_nanos = AtomicU64::new(0);
    let peak = PeakSample::default();

    std::thread::scope(|scope| {
        for _ in 0..degree {
            scope.spawn(|| {
                let mut outcomes = Vec::new();
                let mut validate = Duration::ZERO;
                let mut measure = Duration::ZERO;
                let mut delete = Duration::ZERO;
                loop {
                    let index = cursor.fetch_add(1, Ordering::Relaxed);
                    let Some(target) = options.targets.get(index)
                    else {
                        break;
                    };

                    let path = PathBuf::from(&target.path);
                    let stripe = &stripes[parent_stripe(&path)];
                    let _stripe_guard = stripe.lock().unwrap_or_else(|poisoned| poisoned.into_inner());

                    // 1. Cheap safety gates only. The occupancy probe is not
                    // part of them: it stays next to the removal.
                    let validate_start = profile_on.then(Instant::now);
                    let skip = gate_path(&path, dirs).or_else(|| resolve_artifact(&path, dirs).err());
                    if let Some(start) = validate_start {
                        validate += start.elapsed();
                    }
                    if let Some(reason) = skip {
                        outcomes.push(CleanOutcome {
                            index,
                            item: DevCleanItem {
                                path: target.path.clone(),
                                bytes: target.baseline.as_ref().map_or(0, |baseline| baseline.bytes),
                                status: CleanStatus::Skipped,
                                reason: Some(reason.as_str().to_string()),
                                size_source: SizeSource::NotMeasured,
                            },
                            warnings: Vec::new(),
                        });
                        peak.sample();
                        continue;
                    }

                    // 2. Size. A scan-time number is reused when the directory
                    // still shows the same entries, so an unchanged tree is
                    // never walked twice. Anything else is measured again.
                    let measure_start = profile_on.then(Instant::now);
                    let mut item_warnings = Vec::new();
                    let (bytes, size_source) = match &target.baseline {
                        Some(baseline) if stamp_matches(&path, baseline) => (baseline.bytes, SizeSource::Scanned),
                        _ => (dir_size(&path, &mut item_warnings).bytes, SizeSource::Remeasured),
                    };
                    if let Some(start) = measure_start {
                        measure += start.elapsed();
                    }

                    // 3. Probe then delete, back to back. The window in which
                    // another process can take the directory is one item wide.
                    let delete_start = profile_on.then(Instant::now);
                    if probe_in_use(&path) {
                        if let Some(start) = delete_start {
                            delete += start.elapsed();
                        }
                        outcomes.push(CleanOutcome {
                            index,
                            item: DevCleanItem {
                                path: target.path.clone(),
                                bytes,
                                status: CleanStatus::Skipped,
                                reason: Some(SkipReason::InUseOrLocked.as_str().to_string()),
                                size_source,
                            },
                            warnings: item_warnings,
                        });
                        peak.sample();
                        continue;
                    }

                    let result = remove(&path, options.mode);
                    if let Some(start) = delete_start {
                        delete += start.elapsed();
                    }

                    // One failing item never stops the batch and is always
                    // reported individually.
                    let (status, reason, warning) = match result {
                        Ok(status) if !path.exists() => (status, None, None),
                        Ok(_) => (CleanStatus::Failed, Some("path still exists after deletion".to_string()), None),
                        Err(err) => (CleanStatus::Failed, Some(err.to_string()), Some(format!("{}: {err}", target.path))),
                    };
                    if let Some(warning) = warning {
                        item_warnings.push(warning);
                    }
                    outcomes.push(CleanOutcome {
                        index,
                        item: DevCleanItem { path: target.path.clone(), bytes, status, reason, size_source },
                        warnings: item_warnings,
                    });
                    peak.sample();
                }

                results.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).extend(outcomes);
                validate_nanos.fetch_add(validate.as_nanos().min(u64::MAX as u128) as u64, Ordering::Relaxed);
                measure_nanos.fetch_add(measure.as_nanos().min(u64::MAX as u128) as u64, Ordering::Relaxed);
                delete_nanos.fetch_add(delete.as_nanos().min(u64::MAX as u128) as u64, Ordering::Relaxed);
            });
        }
    });

    let mut outcomes = results.into_inner().unwrap_or_else(|poisoned| poisoned.into_inner());
    outcomes.sort_by_key(|outcome| outcome.index);

    let mut warnings = Vec::new();
    for outcome in &outcomes {
        warnings.extend(outcome.warnings.iter().cloned());
    }
    let items: Vec<DevCleanItem> = outcomes.into_iter().map(|outcome| outcome.item).collect();
    let freed_bytes = items
        .iter()
        .filter(|item| matches!(item.status, CleanStatus::Deleted | CleanStatus::Trashed))
        .map(|item| item.bytes)
        .fold(0u64, u64::saturating_add);
    let freed_bytes_scanned = items
        .iter()
        .filter(|item| matches!(item.status, CleanStatus::Deleted | CleanStatus::Trashed) && item.size_source == SizeSource::Scanned)
        .map(|item| item.bytes)
        .fold(0u64, u64::saturating_add);
    let freed_bytes_remeasured = items
        .iter()
        .filter(|item| matches!(item.status, CleanStatus::Deleted | CleanStatus::Trashed) && item.size_source == SizeSource::Remeasured)
        .map(|item| item.bytes)
        .fold(0u64, u64::saturating_add);

    let mut profile = profile_on.then(DevProfile::default);
    if let Some(profile) = profile.as_mut() {
        profile.add("validate", Duration::from_nanos(validate_nanos.load(Ordering::Relaxed)));
        profile.add("measure", Duration::from_nanos(measure_nanos.load(Ordering::Relaxed)));
        profile.add("delete", Duration::from_nanos(delete_nanos.load(Ordering::Relaxed)));
        profile.peak_working_set_bytes = peak.working_set();
        profile.peak_handle_count = peak.handles();
    }

    Ok(DevCleanReport {
        mode: options.mode,
        executed: true,
        items,
        freed_bytes,
        freed_bytes_scanned,
        freed_bytes_remeasured,
        warnings,
        profile,
    })
}

struct CleanOutcome {
    index: usize,
    item: DevCleanItem,
    warnings: Vec<String>,
}

/// Requested worker count, clamped so small or slow volumes are not flooded.
fn clean_concurrency(requested: Option<usize>) -> usize {
    requested.unwrap_or(DEFAULT_CLEAN_CONCURRENCY).clamp(1, MAX_CLEAN_CONCURRENCY)
}

/// Stable shard key for the parent directory of an artifact. Siblings resolve
/// to the same stripe and are serialized, everything else runs in parallel.
fn parent_stripe(path: &Path) -> usize {
    let parent = path.parent().unwrap_or(path);
    (fnv1a(parent.as_os_str().as_encoded_bytes()) % PARENT_STRIPES as u64) as usize
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in bytes {
        hash ^= u64::from(byte.to_ascii_lowercase());
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[derive(Default)]
struct PeakSample {
    working_set: AtomicU64,
    handles: AtomicU32,
}

impl PeakSample {
    fn sample(&self) {
        let (working_set, handles) = platform::process_peak_usage();
        if let Some(bytes) = working_set {
            self.working_set.fetch_max(bytes, Ordering::Relaxed);
        }
        if let Some(count) = handles {
            self.handles.fetch_max(count, Ordering::Relaxed);
        }
    }

    fn working_set(&self) -> Option<u64> {
        match self.working_set.load(Ordering::Relaxed) {
            0 => None,
            bytes => Some(bytes),
        }
    }

    fn handles(&self) -> Option<u32> {
        match self.handles.load(Ordering::Relaxed) {
            0 => None,
            count => Some(count),
        }
    }
}

fn dev_scan_with(options: DevScanOptions, dirs: &BaseDirs) -> Result<DevScanReport> {
    let roots = resolve_roots(&options.roots)?;
    let max_depth = options.max_depth.unwrap_or(5).max(1);
    let cache_roots: Vec<PathBuf> = global::specs(dirs).into_iter().map(|spec| spec.path).collect();
    let mut profile = profiling_enabled().then(ScanProfile::default);

    // 1. Try the verified cache. A hit skips the walk, never the measurement.
    let mut journal: Option<usn::Journal> = None;
    let mut cache_state: Option<DevCacheState> = None;
    let mut cached: Option<cache::ScanCache> = None;
    let mut cache_volume_name: Option<String> = None;
    let mut cache_serial: Option<u32> = None;
    let mut cache_cursor: Option<u64> = None;

    if !cache_disabled() {
        let started = Instant::now();
        match cache_volume(&roots, dirs, options.include_global) {
            None => cache_state = Some(DevCacheState::unavailable("multiple-volumes")),
            Some(volume) => match usn::Journal::open(&volume) {
                None => cache_state = Some(DevCacheState::unavailable("usn-unavailable")),
                Some(mut handle) => {
                    let state = handle.state();
                    // The cursor is taken before any listing, so the next scan
                    // replays everything this run could have missed.
                    cache_cursor = Some(state.next_usn);
                    cache_serial = usn::volume_serial(&volume);
                    let scope =
                        CacheScope { volume: &volume, serial: cache_serial, roots: &roots, max_depth, include_global: options.include_global };
                    let scope_roots = root_keys(&roots);
                    let outcome =
                        match cache::path(dirs).and_then(|file| cache::load(&file, &volume, &scope_roots, max_depth, options.include_global)) {
                            None => Err("no-cache-file".to_string()),
                            Some(entry) => cache_verify(&entry, &mut handle, state, &scope).map(|()| entry),
                        };
                    match outcome {
                        Ok(entry) => {
                            cache_state = Some(DevCacheState::hit(entry.dir_ids.len() as u64, state.next_usn));
                            cached = Some(entry);
                        }
                        Err(reason) => cache_state = Some(DevCacheState::miss(reason)),
                    }
                    cache_volume_name = Some(volume);
                    journal = Some(handle);
                }
            },
        }
        if let Some(profile) = profile.as_mut() {
            profile.cache = started.elapsed();
        }
    }

    // 2. Reuse the cached walk or run it. Either way every artifact is measured
    // in this run, so no size in the report predates the scan.
    let (artifacts, anchors, scanned_projects, mut warnings, mut dir_ids, mut artifact_ids, coverage) = match cached {
        Some(entry) => {
            let artifacts = remeasure_artifacts(&entry.artifacts, &mut profile);
            let anchors: BTreeSet<ManifestKind> = entry.anchors.into_iter().collect();
            (artifacts, anchors, entry.scanned_projects, entry.warnings, entry.dir_ids, entry.artifact_ids, true)
        }
        None => {
            let mut collector = walk_projects(&roots, max_depth, dirs, &cache_roots, profile.take(), journal.is_some());
            if options.include_global {
                collector.collect_global();
            }
            profile = collector.profile.take();
            let coverage = collector.capture_complete;
            let artifacts = collector.artifacts.into_values().collect();
            (artifacts, collector.anchors, collector.scanned_projects, collector.warnings, collector.dir_ids, collector.artifact_ids, coverage)
        }
    };
    dir_ids.sort_unstable();
    dir_ids.dedup();
    artifact_ids.sort_unstable();
    artifact_ids.dedup();

    let profile = profile.map(|profile| {
        let mut report = DevProfile {
            stages: Vec::new(),
            dirs_visited: profile.dirs,
            measured_dirs: profile.measured_dirs,
            files_visited: profile.files,
            bytes_measured: profile.bytes,
            peak_working_set_bytes: None,
            peak_handle_count: None,
        };
        report.add("cache", profile.cache);
        report.add("scan", profile.walk);
        report.add("measurement", profile.measure);
        report.sample_peak();
        report
    });

    let mut artifacts: Vec<DevArtifact> = artifacts;
    artifacts.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));

    // 3. Persist the walk result for the next run. Only a complete directory
    // id set is written: one unreadable id would make the cache unsound.
    if coverage
        && let (Some(handle), Some(file), Some(volume), Some(serial), Some(cursor)) =
            (journal.as_mut(), cache::path(dirs), cache_volume_name.as_ref(), cache_serial, cache_cursor)
    {
        let entry = cache::ScanCache {
            version: cache::VERSION,
            volume: volume.clone(),
            volume_serial: serial,
            journal_id: handle.state().id,
            cursor,
            roots: root_keys(&roots),
            max_depth,
            include_global: options.include_global,
            scanned_projects,
            anchors: anchors.iter().copied().collect(),
            artifacts: artifacts.clone(),
            warnings: warnings.clone(),
            dir_ids,
            artifact_ids,
        };
        cache::store(&file, &entry);
    }

    let available = artifacts.len();
    let limit = options.limit.unwrap_or(0);
    if limit > 0 && artifacts.len() > limit {
        artifacts.truncate(limit);
        warnings.push(format!("{available} artifacts found; showing the largest {limit}"));
    }

    Ok(DevScanReport {
        roots: roots.iter().map(|root| root.display().to_string()).collect(),
        scanned_projects,
        anchors: anchors.iter().map(|kind| kind.id().to_string()).collect(),
        artifacts,
        warnings,
        scanned_at_unix_ms: epoch_millis(),
        cache: cache_state,
        profile,
    })
}

/// The one volume a cache can describe: every scan root, and every level-2
/// cache when `include_global` is set, must live on it. A cache is never
/// written for a multi-volume scan, because one journal cannot cover it.
fn cache_volume(roots: &[PathBuf], dirs: &BaseDirs, include_global: bool) -> Option<String> {
    let volume = platform::volume_of(roots.first()?)?;
    if roots.iter().any(|root| platform::volume_of(root).as_deref() != Some(volume.as_str())) {
        return None;
    }
    if include_global {
        for spec in global::specs(dirs) {
            if let Some(other) = platform::volume_of(&spec.path)
                && other != volume
            {
                return None;
            }
        }
    }
    Some(volume)
}

/// Normalized, sorted scan roots. Both sides of a cache comparison use this,
/// so input order never matters.
fn root_keys(roots: &[PathBuf]) -> Vec<String> {
    let mut keys: Vec<String> = roots.iter().map(|root| safety::path_key(root)).collect();
    keys.sort();
    keys
}

/// Whether a cache still describes the filesystem.
///
/// Everything the cache depends on must match, and the journal must not hold a
/// single record that could have changed the artifact set since the walk: a
/// listed directory was renamed or removed, a directory was created inside one,
/// or a manifest appeared or vanished. Ordinary file writes and changes inside
/// an artifact subtree are ignored, because those artifacts are measured again
/// on every scan.
/// Cache key besides the journal state: the same volume, roots and options.
struct CacheScope<'a> {
    volume: &'a str,
    serial: Option<u32>,
    roots: &'a [PathBuf],
    max_depth: usize,
    include_global: bool,
}

fn cache_verify(
    entry: &cache::ScanCache,
    journal: &mut usn::Journal,
    state: usn::State,
    scope: &CacheScope<'_>,
) -> std::result::Result<(), String> {
    if !entry.volume.eq_ignore_ascii_case(scope.volume) {
        return Err("volume-changed".to_string());
    }
    if scope.serial != Some(entry.volume_serial) {
        return Err("volume-serial-changed".to_string());
    }
    if entry.journal_id != state.id {
        return Err("journal-changed".to_string());
    }
    if entry.cursor < state.first_usn {
        return Err("journal-wrapped".to_string());
    }
    if entry.cursor > state.next_usn {
        return Err("cursor-ahead".to_string());
    }
    if entry.roots != root_keys(scope.roots) {
        return Err("roots-changed".to_string());
    }
    if entry.max_depth != scope.max_depth {
        return Err("depth-changed".to_string());
    }
    if entry.include_global != scope.include_global {
        return Err("scope-changed".to_string());
    }

    let dirs: HashSet<u64> = entry.dir_ids.iter().copied().collect();
    let artifacts: HashSet<u64> = entry.artifact_ids.iter().copied().collect();
    // A journal rename of an artifact directory is ambiguous: the occupancy
    // probe renames every artifact and restores the name immediately, so the
    // records describe a change that never persisted. Resolve that per record
    // against the filesystem instead of trusting the journal alone.
    let artifact_paths: HashMap<u64, PathBuf> = entry
        .artifacts
        .iter()
        .filter_map(|artifact| {
            let path = PathBuf::from(&artifact.path);
            let id = usn::file_id(&path)?;
            Some((id, path))
        })
        .collect();
    let mut changed: Option<String> = None;
    let completed = journal.replay(entry.cursor, |record| match record_invalidates(&dirs, &artifacts, &artifact_paths, record) {
        Some(rule) => {
            changed = Some(format!("{rule}: {}", record.name));
            false
        }
        None => true,
    });
    if completed.is_none() {
        return Err("journal-read-failed".to_string());
    }
    if let Some(detail) = changed {
        return Err(format!("changed ({detail})"));
    }
    Ok(())
}

fn record_invalidates(
    dirs: &HashSet<u64>,
    artifacts: &HashSet<u64>,
    artifact_paths: &HashMap<u64, PathBuf>,
    record: &usn::Record,
) -> Option<&'static str> {
    if let Some(path) = artifact_paths.get(&record.frn) {
        // Only a rename that left the artifact under the same path is our own
        // probe round trip. Anything else removes the cached artifact.
        if usn::file_id(path) == Some(record.frn) {
            return None;
        }
        return Some("artifact");
    }
    if dirs.contains(&record.frn) {
        // A listed directory itself was renamed, deleted or re-tagged.
        return Some("listed-directory");
    }
    if dirs.contains(&record.parent_frn) {
        // A direct child of a listed directory appeared, vanished or changed
        // shape. Files only matter when they are (or stop being) an anchor:
        // ordinary file churn cannot change which artifacts exist.
        if record.is_directory() {
            return Some("entry");
        }
        if ManifestKind::from_os_name(std::ffi::OsStr::new(&record.name)).is_some() {
            return Some("anchor");
        }
        if record.name.eq_ignore_ascii_case(".git") {
            return Some("worktree");
        }
        return None;
    }
    // Outside the walked tree only the artifact directories are recorded, so a
    // level-2 cache that was renamed or removed still invalidates.
    (artifacts.contains(&record.frn) && record.removes()).then_some("artifact")
}

/// Measure cached artifacts again. A reused walk keeps its paths, but never a
/// size: the bytes and the delete-time baseline are derived from this run.
///
/// With several artifacts the trees are measured one per worker, mirroring the
/// walk. A single tree keeps the host-wide parallelism of the scan kernel.
fn remeasure_artifacts(cached: &[DevArtifact], profile: &mut Option<ScanProfile>) -> Vec<DevArtifact> {
    if cached.is_empty() {
        return Vec::new();
    }
    let workers = walk_worker_count().min(8).min(cached.len());
    let threads = if workers > 1 { 1 } else { 0 };
    let measure = |artifact: &DevArtifact| {
        let started = Instant::now();
        let mut warnings = Vec::new();
        let stats = dir_size_with(Path::new(&artifact.path), &mut warnings, threads);
        let measured = DevArtifact { bytes: stats.bytes, baseline: baseline_of(&stats), warnings, ..artifact.clone() };
        (measured, stats, started.elapsed())
    };

    let results: Vec<(DevArtifact, SizeStats, Duration)> = if workers <= 1 {
        cached.iter().map(measure).collect()
    }
    else {
        let next = AtomicUsize::new(0);
        let measured: Mutex<Vec<(DevArtifact, SizeStats, Duration)>> = Mutex::new(Vec::with_capacity(cached.len()));
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    loop {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        let Some(artifact) = cached.get(index)
                        else {
                            break;
                        };
                        let result = measure(artifact);
                        measured.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).push(result);
                    }
                });
            }
        });
        measured.into_inner().unwrap_or_else(|poisoned| poisoned.into_inner())
    };

    if let Some(profile) = profile.as_mut() {
        for (_, stats, elapsed) in &results {
            profile.measure += *elapsed;
            profile.measured_dirs += stats.dirs;
            profile.files += stats.files;
            profile.bytes += stats.bytes;
        }
    }
    results.into_iter().map(|(artifact, _, _)| artifact).collect()
}

struct Collector<'a> {
    artifacts: BTreeMap<String, DevArtifact>,
    anchors: BTreeSet<ManifestKind>,
    scanned_projects: usize,
    warnings: Vec<String>,
    dirs: &'a BaseDirs,
    /// Package-manager cache roots as normalized keys. Their content is a
    /// global cache, never a rebuildable project of the user's, so the project
    /// walk never enters them. Storing keys costs one conversion per root
    /// instead of one per directory under test.
    cache_keys: Vec<String>,
    root_volume: Option<String>,
    profile: Option<ScanProfile>,
    /// File record numbers are only captured when a journal is readable,
    /// because each one costs a directory handle.
    capture_ids: bool,
    /// Every directory the walk listed, as a 48-bit file record number.
    dir_ids: Vec<u64>,
    /// Artifact directories themselves, so a level-2 cache whose parent was
    /// never walked still invalidates when it is removed.
    artifact_ids: Vec<u64>,
    /// False when a directory id could not be read. An incomplete set can only
    /// describe a smaller tree than the walk saw, so it is never cached.
    capture_complete: bool,
}

/// One directory waiting to be listed by the project walk.
struct WalkJob {
    path: PathBuf,
    depth: usize,
}

/// One artifact measured by a walk worker, ready to merge.
struct BuiltArtifact {
    key: String,
    artifact: DevArtifact,
    stats: SizeStats,
    measured: Duration,
    /// 48-bit file record number of the artifact directory.
    id: Option<u64>,
}

/// Upper bound on project-walk workers. A walk is metadata-bound, so a handful
/// of workers hides the per-request latency without flooding one device queue.
const MAX_WALK_THREADS: usize = 16;

/// Walk every project root with several workers and return the merged results.
///
/// Listing, manifest detection and artifact measurement of one directory all
/// happen on the worker that claimed it, so no lock is held while the disk is
/// answering. Workers share only the queue and the short artifact insert.
fn walk_projects<'a>(
    roots: &[PathBuf],
    max_depth: usize,
    dirs: &'a BaseDirs,
    cache_roots: &[PathBuf],
    profile: Option<ScanProfile>,
    capture_ids: bool,
) -> Collector<'a> {
    let collector = Collector {
        artifacts: BTreeMap::new(),
        anchors: BTreeSet::new(),
        scanned_projects: 0,
        warnings: Vec::new(),
        dirs,
        cache_keys: cache_roots.iter().map(|path| safety::path_key(path)).collect(),
        root_volume: roots.first().and_then(|root| platform::volume_of(root)),
        profile,
        capture_ids,
        dir_ids: Vec::new(),
        artifact_ids: Vec::new(),
        capture_complete: true,
    };
    let walk = WalkShared {
        collector: Mutex::new(collector),
        max_depth,
        queue: Mutex::new(Vec::new()),
        wake: Condvar::new(),
        outstanding: AtomicUsize::new(roots.len()),
        capture: capture_ids,
    };
    let started = Instant::now();
    let workers = walk_worker_count();

    if workers == 1 {
        let mut stack: Vec<WalkJob> = roots.iter().rev().map(|path| WalkJob { path: path.clone(), depth: 0 }).collect();
        while let Some(job) = stack.pop() {
            stack.extend(walk.visit(job));
        }
    }
    else if !roots.is_empty() {
        // The initial outstanding count stands for these roots, so they are
        // queued before any worker looks for work.
        walk.queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .extend(roots.iter().rev().map(|path| WalkJob { path: path.clone(), depth: 0 }));
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| walk.run());
            }
        });
    }

    let mut collector = walk.collector.into_inner().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(profile) = collector.profile.as_mut() {
        // The stage is wall clock: it is what the operator waits for. The
        // per-worker sums live in the measurement stage instead.
        profile.walk = started.elapsed();
    }
    collector
}

/// Worker count for the walk, clamped so a wide machine does not open a
/// disproportionate number of directory handles for one tree.
fn walk_worker_count() -> usize {
    std::thread::available_parallelism().map_or(1, |width| width.get()).clamp(1, MAX_WALK_THREADS)
}

/// Shared queue and merged results of one project walk.
struct WalkShared<'a> {
    collector: Mutex<Collector<'a>>,
    max_depth: usize,
    queue: Mutex<Vec<WalkJob>>,
    wake: Condvar,
    /// Directories queued or being listed. The walk ends when it reaches zero.
    outstanding: AtomicUsize,
    /// Capture file record numbers for the cache. Mirrors the collector flag so
    /// a worker can skip the extra handle without taking the lock.
    capture: bool,
}

impl WalkShared<'_> {
    /// Worker loop: claim one directory, list it, publish its children.
    fn run(&self) {
        loop {
            let job = {
                let mut queue = self.queue.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                loop {
                    if let Some(job) = queue.pop() {
                        break job;
                    }
                    if self.outstanding.load(Ordering::Acquire) == 0 {
                        return;
                    }
                    queue = self.wake.wait(queue).unwrap_or_else(|poisoned| poisoned.into_inner());
                }
            };

            let children = self.visit(job);

            let mut queue = self.queue.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            // A worker only waits on an empty queue, so only that state needs a
            // wake-up. Notifying after every directory would wake the whole
            // pool to let one worker claim one job.
            let was_empty = queue.is_empty();
            let queued = !children.is_empty();
            if queued {
                self.outstanding.fetch_add(children.len(), Ordering::AcqRel);
                queue.extend(children);
            }
            // The last decrement closes the walk and every waiter must observe
            // it.
            let closed = self.outstanding.fetch_sub(1, Ordering::AcqRel) == 1;
            drop(queue);
            if closed || (was_empty && queued) {
                self.wake.notify_all();
            }
        }
    }

    /// List one directory, register what it justifies, and hand its
    /// subdirectories back to the queue.
    fn visit(&self, job: WalkJob) -> Vec<WalkJob> {
        if self.is_cache(&job.path) {
            return Vec::new();
        }

        // Only captured when a journal is readable: one directory handle per
        // listed directory buys the next scan's verified hit.
        let file_id = if self.capture { usn::file_id(&job.path) } else { None };

        let mut manifests = BTreeSet::new();
        let mut children: Vec<PathBuf> = Vec::new();
        let mut git_file = false;
        let mut unreadable = false;

        // One listing per directory answers three questions at once: which
        // anchors live here, which subdirectories exist, and which of them may
        // be an artifact. Files that are not manifests are never stat'ed.
        match boost_fs::read_dir(&job.path) {
            Ok(read) => {
                for item in read.flatten() {
                    let Ok(file_type) = item.file_type()
                    else {
                        continue;
                    };
                    if file_type.is_dir() {
                        // Reparse points are never descended into.
                        let path = item.path();
                        let Ok(meta) = item.metadata()
                        else {
                            continue;
                        };
                        if !meta.is_dir() || platform::is_link_like(&meta) {
                            continue;
                        }
                        children.push(path);
                    }
                    else if file_type.is_file() {
                        if os_eq_ignore_ascii(&item.file_name(), ".git") {
                            git_file = true;
                        }
                        if let Some(kind) = ManifestKind::from_os_name(&item.file_name()) {
                            manifests.insert(kind);
                        }
                    }
                }
            }
            Err(_) => unreadable = true,
        }

        {
            let mut collector = self.collector.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(profile) = collector.profile.as_mut() {
                profile.dirs += 1;
            }
            if collector.capture_ids {
                match file_id {
                    Some(id) => collector.dir_ids.push(id),
                    None => collector.capture_complete = false,
                }
            }
        }

        // A linked worktree whose gitdir is gone is one whole-tree artifact:
        // no git command runs in the directory anymore, so its manifest, if
        // any, cannot justify keeping the checkout.
        if git_file && rules::dead_worktree(&job.path) {
            self.add_dead_worktree(&job.path);
            return Vec::new();
        }

        if !manifests.is_empty() {
            // A manifest inside an installed program or an editor extension
            // belongs to a shipped product, so neither its artifacts nor its
            // children are user-rebuildable projects.
            if rules::is_installed_program_path(&job.path) {
                return Vec::new();
            }
            {
                let mut collector = self.collector.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                collector.scanned_projects += 1;
                collector.anchors.extend(manifests.iter().copied());
            }
            for manifest in &manifests {
                for rule in rules::project_rules(*manifest) {
                    self.add_project_artifact(&job.path, &children, rule);
                }
            }
        }

        if unreadable {
            self.warn(format!("cannot read {}; subtree skipped", job.path.display()));
        }

        if job.depth >= self.max_depth {
            return Vec::new();
        }
        children
            .into_iter()
            .filter(|child| child.file_name().is_some_and(|name| !rules::should_skip_descend(name)))
            .map(|path| WalkJob { path, depth: job.depth + 1 })
            .collect()
    }

    /// A package-manager cache root is never a user project, so its subtree is
    /// not listed.
    fn is_cache(&self, dir: &Path) -> bool {
        let collector = self.collector.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if collector.cache_keys.is_empty() {
            return false;
        }
        let key = safety::path_key(dir);
        collector.cache_keys.iter().any(|cache| key == *cache || (key.starts_with(cache) && key.as_bytes().get(cache.len()) == Some(&b'\\')))
    }

    fn add_project_artifact(&self, root: &Path, children: &[PathBuf], rule: &ProjectRule) {
        let Some(path) = artifact_candidate(root, children, rule)
        else {
            return;
        };
        let key = path.to_string_lossy().to_ascii_lowercase();
        if self.is_known(&key) {
            return;
        }

        let id = if self.capture { usn::file_id(&path) } else { None };
        let mut warnings = Vec::new();
        let started = Instant::now();
        let stats = dir_size_with(&path, &mut warnings, 1);
        let measured = started.elapsed();
        let volume = platform::volume_of(&path);
        let root_volume = platform::volume_of(root);
        let cross_volume = match (&volume, &root_volume) {
            (Some(a), Some(b)) => a != b,
            _ => false,
        };
        let artifact = DevArtifact {
            path: path.display().to_string(),
            bytes: stats.bytes,
            level: 1,
            risk: RiskLevel::ProjectLocal,
            ecosystem: rule.ecosystem,
            rule: format!("{} → {}/", rule.anchor.id(), rule.artifact),
            anchor: rule.anchor.id().to_string(),
            project_root: Some(root.display().to_string()),
            volume,
            cross_volume,
            default_selected: true,
            baseline: baseline_of(&stats),
            warnings,
        };
        self.insert(BuiltArtifact { key, artifact, stats, measured, id });
    }

    /// Register a dead linked worktree as one whole-tree level-1 artifact. The
    /// claim is the `.git` file's missing `gitdir:`, re-derived before any
    /// delete, and the worktree never feeds the global-cache anchor gate.
    fn add_dead_worktree(&self, root: &Path) {
        if rules::is_protected(root) {
            return;
        }
        let key = root.to_string_lossy().to_ascii_lowercase();
        if self.is_known(&key) {
            return;
        }
        let id = if self.capture { usn::file_id(root) } else { None };
        let mut warnings = Vec::new();
        let started = Instant::now();
        let stats = dir_size_with(root, &mut warnings, 1);
        let measured = started.elapsed();
        let artifact = DevArtifact {
            path: root.display().to_string(),
            bytes: stats.bytes,
            level: 1,
            risk: RiskLevel::ProjectLocal,
            ecosystem: Ecosystem::Git,
            rule: ".git → dead worktree".to_string(),
            anchor: ".git".to_string(),
            project_root: Some(root.display().to_string()),
            volume: platform::volume_of(root),
            cross_volume: false,
            default_selected: true,
            baseline: baseline_of(&stats),
            warnings,
        };
        self.insert(BuiltArtifact { key, artifact, stats, measured, id });
    }

    fn is_known(&self, key: &str) -> bool {
        self.collector.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).artifacts.contains_key(key)
    }

    fn insert(&self, built: BuiltArtifact) {
        let BuiltArtifact { key, artifact, stats, measured, id } = built;
        let mut collector = self.collector.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(profile) = collector.profile.as_mut() {
            profile.measure += measured;
            profile.measured_dirs += stats.dirs;
            profile.files += stats.files;
            profile.bytes += stats.bytes;
        }
        if collector.capture_ids {
            match id {
                Some(id) => collector.artifact_ids.push(id),
                None => collector.capture_complete = false,
            }
        }
        // The first hit for a path wins: two anchors in one directory can name
        // the same artifact, and it is measured once.
        collector.artifacts.entry(key).or_insert(artifact);
    }

    fn warn(&self, warning: String) {
        self.collector.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).warnings.push(warning);
    }
}

/// The artifact path one rule justifies in a directory, after the path-only
/// gates. No measurement happens here, so a caller can reject a known artifact
/// first.
fn artifact_candidate(root: &Path, children: &[PathBuf], rule: &ProjectRule) -> Option<PathBuf> {
    let mut parts = rule.artifact.split('/');
    let first = parts.next().unwrap_or(rule.artifact);
    let path = if parts.next().is_some() {
        rules::artifact_path(root, rule.artifact)
    }
    else {
        let child = children.iter().find(|child| child.file_name().is_some_and(|name| os_eq_ignore_ascii(name, first)))?;
        child.clone()
    };

    let meta = boost_fs::symlink_metadata(&path).ok()?;
    if !meta.is_dir() || platform::is_link_like(&meta) {
        return None;
    }
    if rules::is_protected(&path) {
        return None;
    }
    Some(path)
}

impl Collector<'_> {
    /// Size one artifact subtree in a single dive. Every artifact found during
    /// the walk is measured exactly once, and the measurement is not skipped
    /// for subtrees that did not become candidates.
    fn measure(&mut self, path: &Path, warnings: &mut Vec<String>) -> SizeStats {
        let started = self.profile.as_ref().map(|_| Instant::now());
        let stats = dir_size(path, warnings);
        if let (Some(profile), Some(start)) = (self.profile.as_mut(), started) {
            profile.measure += start.elapsed();
            profile.measured_dirs += stats.dirs;
            profile.files += stats.files;
            profile.bytes += stats.bytes;
        }
        stats
    }

    fn collect_global(&mut self) {
        let specs = global::specs(self.dirs);
        for spec in specs {
            if !self.anchors.contains(&spec.anchor) {
                continue;
            }
            let Ok(meta) = boost_fs::symlink_metadata(&spec.path)
            else {
                continue;
            };
            if !meta.is_dir() || platform::is_link_like(&meta) {
                continue;
            }
            let key = spec.path.to_string_lossy().to_ascii_lowercase();
            if self.artifacts.contains_key(&key) {
                continue;
            }
            let mut warnings = Vec::new();
            let stats = self.measure(&spec.path, &mut warnings);
            let bytes = stats.bytes;
            let volume = platform::volume_of(&spec.path);
            let cross_volume = match (&volume, &self.root_volume) {
                (Some(a), Some(b)) => a != b,
                _ => false,
            };
            let artifact = DevArtifact {
                path: spec.path.display().to_string(),
                bytes,
                level: 2,
                risk: RiskLevel::GlobalCache,
                ecosystem: spec.ecosystem,
                rule: spec.rule.to_string(),
                anchor: spec.anchor.id().to_string(),
                project_root: None,
                volume,
                cross_volume,
                default_selected: false,
                baseline: baseline_of(&stats),
                warnings,
            };
            self.artifacts.insert(key, artifact);
            // The parent of a level-2 cache is never walked, so its own id is
            // what proves later that the directory was not renamed or removed.
            if self.capture_ids {
                match usn::file_id(&spec.path) {
                    Some(id) => self.artifact_ids.push(id),
                    None => self.capture_complete = false,
                }
            }
        }
    }
}

/// The scan-time number plus the evidence needed to trust it later.
fn baseline_of(stats: &SizeStats) -> Option<DevSizeBaseline> {
    stats.stamp.map(|stamp| DevSizeBaseline { bytes: stats.bytes, entries: stamp.entries, stamp: hex_digest(stamp.digest) })
}

fn hex_digest(digest: u64) -> String {
    format!("{digest:016x}")
}

fn os_eq_ignore_ascii(name: &std::ffi::OsStr, expected: &str) -> bool {
    match name.to_str() {
        Some(text) => text.eq_ignore_ascii_case(expected),
        None => name.to_string_lossy().eq_ignore_ascii_case(expected),
    }
}

fn resolve_roots(input: &[String]) -> Result<Vec<PathBuf>> {
    let candidates: Vec<PathBuf> = if input.is_empty() {
        vec![std::env::current_dir().map_err(|source| Error::Io { path: ".".to_string(), source })?]
    }
    else {
        input.iter().map(PathBuf::from).collect()
    };

    let mut roots: Vec<PathBuf> = Vec::new();
    for candidate in candidates {
        if !candidate.exists() {
            return Err(Error::Message(format!("scan root does not exist: {}", candidate.display())));
        }
        let absolute = std::path::absolute(&candidate).map_err(|source| Error::Io { path: candidate.display().to_string(), source })?;
        if !absolute.is_dir() {
            return Err(Error::Message(format!("scan root is not a directory: {}", absolute.display())));
        }
        let key = absolute.to_string_lossy().to_ascii_lowercase();
        if !roots.iter().any(|root| root.to_string_lossy().to_ascii_lowercase() == key) {
            roots.push(absolute);
        }
    }
    Ok(roots)
}

/// Path-only safety gates: never a repository or SDK root, never a link, and
/// always a directory. Cheap enough to run for every item right before the
/// probe.
pub(crate) fn gate_path(path: &Path, dirs: &BaseDirs) -> Option<SkipReason> {
    if rules::is_protected(path) || is_base_dir(path, dirs) || rules::is_installed_program_path(path) {
        return Some(SkipReason::ProtectedPath);
    }
    let Ok(meta) = boost_fs::symlink_metadata(path)
    else {
        return Some(SkipReason::NotFound);
    };
    if platform::is_link_like(&meta) || meta.file_type().is_symlink() {
        return Some(SkipReason::SymlinkNotFollowed);
    }
    if !meta.is_dir() {
        return Some(SkipReason::NotADirectory);
    }
    None
}

/// Execution-time rule gate: the path must still be justified by an anchor in
/// its owning project, or be a declared level-2 cache. Re-derived from the
/// filesystem so a caller cannot hand in an arbitrary directory.
pub(crate) fn resolve_artifact(path: &Path, dirs: &BaseDirs) -> std::result::Result<(), SkipReason> {
    if !path.is_absolute() {
        return Err(SkipReason::RuleMismatch);
    }
    // A dead linked worktree justifies itself from its `.git` file, without
    // any suffix rule.
    if rules::dead_worktree(path) {
        return Ok(());
    }
    let matches = rules::match_rules_suffix(path);
    if !matches.is_empty() {
        // Several ecosystems can declare the same suffix; the path is accepted
        // when any of their anchors exists in the owning project root.
        return if matches.iter().any(|(rule, root)| rules::detect_manifests(root).contains(&rule.anchor)) {
            Ok(())
        }
        else {
            Err(SkipReason::ManifestMissing)
        };
    }
    let specs = global::specs(dirs);
    if specs.iter().any(|spec| spec.path == path) { Ok(()) } else { Err(SkipReason::RuleMismatch) }
}

/// Evaluate artifacts with up to `workers` threads, keeping the input order.
///
/// Every check renames its own directory for the occupancy probe, so two
/// artifacts never touch the same path. A probe that fails is still a skip,
/// exactly as in the serial path.
fn evaluate_all(artifacts: &[DevArtifact], dirs: &BaseDirs, workers: usize) -> Vec<Option<SkipReason>> {
    if workers <= 1 || artifacts.len() < 2 {
        return artifacts.iter().map(|artifact| evaluate(artifact, dirs)).collect();
    }
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<Option<SkipReason>>>> = Mutex::new(vec![None; artifacts.len()]);
    std::thread::scope(|scope| {
        for _ in 0..workers.min(artifacts.len()) {
            scope.spawn(|| {
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(artifact) = artifacts.get(index)
                    else {
                        break;
                    };
                    let reason = evaluate(artifact, dirs);
                    results.lock().unwrap_or_else(|poisoned| poisoned.into_inner())[index] = Some(reason);
                }
            });
        }
    });
    results.into_inner().unwrap_or_else(|poisoned| poisoned.into_inner()).into_iter().flatten().collect()
}

fn evaluate(artifact: &DevArtifact, dirs: &BaseDirs) -> Option<SkipReason> {
    let path = Path::new(&artifact.path);
    if let Some(reason) = gate_path(path, dirs) {
        return Some(reason);
    }

    // A zero-byte artifact holds nothing: a pnpm-style link farm and an
    // already-empty directory measure the same. It stays in the report, but a
    // plan never selects it, so `removable_bytes` is a sum of real bytes.
    if artifact.bytes == 0 {
        return Some(SkipReason::Empty);
    }

    if artifact.level == 1 {
        if artifact.anchor == ".git" {
            // A worktree whose gitdir came back is a live checkout again and
            // loses its claim.
            if !rules::dead_worktree(path) {
                return Some(SkipReason::RuleMismatch);
            }
        }
        else {
            let matches = rules::match_rules_suffix(path);
            if matches.is_empty() {
                return Some(SkipReason::RuleMismatch);
            }
            // `build/` and `target/` are declared by more than one ecosystem,
            // so any of the matching anchors keeps the candidate legitimate.
            if !matches.iter().any(|(rule, root)| rules::detect_manifests(root).contains(&rule.anchor)) {
                return Some(SkipReason::ManifestMissing);
            }
        }
    }
    else {
        let specs = global::specs(dirs);
        let ecosystem = artifact.ecosystem;
        if !specs.iter().any(|spec| spec.path == path && spec.ecosystem == ecosystem) {
            return Some(SkipReason::RuleMismatch);
        }
    }

    if probe_in_use(path) {
        return Some(SkipReason::InUseOrLocked);
    }
    None
}

fn is_base_dir(path: &Path, dirs: &BaseDirs) -> bool {
    [
        dirs.home.as_ref(),
        dirs.local_app_data.as_ref(),
        dirs.app_data.as_ref(),
        dirs.program_data.as_ref(),
        dirs.program_files.as_ref(),
        dirs.cache_dir.as_ref(),
        dirs.data_dir.as_ref(),
        dirs.cargo_home.as_ref(),
    ]
    .into_iter()
    .flatten()
    .any(|dir| paths_equal(path, dir))
}

fn paths_equal(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())
}

/// Rename probe: an occupied or locked directory cannot be renamed on Windows.
/// The original name is restored immediately; the probe never deletes data.
fn probe_in_use(path: &Path) -> bool {
    let Some(parent) = path.parent()
    else {
        return true;
    };
    let Some(name) = path.file_name()
    else {
        return true;
    };
    let probe = parent.join(format!(".{}.open-cleaner-probe", name.to_string_lossy()));
    if probe.exists() {
        return true;
    }
    if boost_fs::rename(path, &probe).is_err() {
        return true;
    }
    boost_fs::rename(&probe, path).is_err()
}

/// Size one artifact subtree with the `boost-fs` parallel walk kernel. Folder
/// listings run on several workers, entry attributes come from the listing that
/// produced the entry so the dive costs no separate stat, and reparse points are
/// pruned by the walk itself instead of being descended into and measured.
fn dir_size(path: &Path, warnings: &mut Vec<String>) -> SizeStats {
    dir_size_with(path, warnings, 0)
}

/// `threads == 0` asks for the host's parallelism. A project-walk worker passes
/// `1` because it already runs beside the other walkers.
fn dir_size_with(path: &Path, warnings: &mut Vec<String>, threads: usize) -> SizeStats {
    let scan = parallel_scan(path, &ScanOptions { threads, ..ScanOptions::default() });
    let mut stats = SizeStats { bytes: scan.bytes, dirs: scan.folders, files: scan.files, stamp: None };

    // The stamp replays exactly what the listing reported, so a later re-measure
    // can prove the directory did not change instead of walking it again.
    if scan.root_readable {
        let entries = scan
            .top
            .into_iter()
            .map(|entry| {
                let kind = match entry.kind {
                    TopKind::File => 0,
                    TopKind::Folder => 1,
                    TopKind::Link => 2,
                };
                let modified = if kind == 0 {
                    entry.modified.and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok()).map_or(0, |age| age.as_nanos() as u64)
                }
                else {
                    0
                };
                StampEntry { name: entry.name.as_encoded_bytes().to_vec(), kind, len: entry.len, modified }
            })
            .collect();
        stats.stamp = Some(stamp_of(entries));
    }

    // Every unreadable entry makes the byte total a lower bound, and the report
    // says so instead of presenting an understated size as exact.
    for dir in &scan.error_paths {
        warnings.push(format!("cannot read {}; size is a lower bound", dir.display()));
    }
    let unreported = scan.errors.saturating_sub(scan.error_paths.len() as u64);
    if unreported > 0 {
        warnings.push(format!("{unreported} further entries could not be read; size is a lower bound"));
    }

    stats
}

/// One immediate entry of an artifact directory. Kept as raw bytes so the
/// digest is stable across names that cannot be rendered as UTF-8.
struct StampEntry {
    name: Vec<u8>,
    kind: u8,
    len: u64,
    modified: u64,
}

fn stamp_entry(name: &std::ffi::OsStr, meta: &fs::Metadata) -> StampEntry {
    let kind = if platform::is_link_like(meta) {
        2
    }
    else if meta.is_dir() {
        1
    }
    else {
        0
    };
    // Only files carry a timestamp. NTFS updates directory timestamps lazily,
    // so a directory written moments ago can still report a different time on
    // the next read, which would turn fresh trees into false "changed" hits.
    let modified = if kind == 0 {
        meta.modified().ok().and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok()).map_or(0, |age| age.as_nanos() as u64)
    }
    else {
        0
    };
    // The scan-time stamp comes from a listing, which reports a length only for
    // files. A folder or link records `0` here too, so a re-measure of the same
    // directory always reproduces the scan-time digest.
    let len = if kind == 0 { meta.len() } else { 0 };
    StampEntry { name: name.as_encoded_bytes().to_vec(), kind, len, modified }
}

/// Order-independent digest: entries are sorted by name first, so the same
/// directory always produces the same stamp.
fn stamp_of(mut entries: Vec<StampEntry>) -> DirStamp {
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let mut digest = 0xcbf2_9ce4_8422_2325u64;
    for entry in &entries {
        digest = fnv1a_step(digest, &entry.name);
        digest = fnv1a_step(digest, &[entry.kind]);
        digest = fnv1a_step(digest, &entry.len.to_le_bytes());
        digest = fnv1a_step(digest, &entry.modified.to_le_bytes());
    }
    DirStamp { entries: entries.len() as u64, digest }
}

fn fnv1a_step(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Stamp of one directory's immediate entries. One listing, no recursion: the
/// caller compares it with a scan-time stamp to decide between reusing and
/// re-measuring.
fn dir_stamp(dir: &Path) -> Option<DirStamp> {
    let read = boost_fs::read_dir(dir).ok()?;
    let mut entries = Vec::new();
    for item in read.flatten() {
        let Ok(meta) = item.metadata()
        else {
            continue;
        };
        entries.push(stamp_entry(&item.file_name(), &meta));
    }
    Some(stamp_of(entries))
}

fn stamp_matches(path: &Path, baseline: &DevSizeBaseline) -> bool {
    dir_stamp(path).is_some_and(|stamp| stamp.entries == baseline.entries && hex_digest(stamp.digest) == baseline.stamp)
}

fn epoch_millis() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::{io::Write, sync::Mutex};

    use super::*;

    /// Serialize tests that touch the process environment or shared fixture
    /// roots; `cargo test` runs them in parallel otherwise.
    static FIXTURE_LOCK: Mutex<()> = Mutex::new(());

    fn fixture(name: &str) -> PathBuf {
        crate::fixtures::fixture_dir(&format!("dev-{name}"))
    }

    fn touch(path: &Path, bytes: usize) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut file = fs::File::create(path).unwrap();
        file.write_all(&vec![0u8; bytes]).unwrap();
    }

    fn base(root: &Path) -> BaseDirs {
        BaseDirs {
            home: Some(root.join("home")),
            local_app_data: Some(root.join("local")),
            app_data: Some(root.join("roaming")),
            program_data: None,
            program_files: None,
            cache_dir: Some(root.join("cache")),
            data_dir: Some(root.join("data")),
            cargo_home: Some(root.join("home").join(".cargo")),
        }
    }

    /// A target without a scan-time baseline: the tree must be measured again.
    fn target(path: &Path) -> DevCleanTarget {
        DevCleanTarget { path: path.display().to_string(), baseline: None }
    }

    #[test]
    fn scan_uses_manifest_anchors_and_ignores_bare_names() {
        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("scan");

        // Anchored Cargo project with target.
        touch(&root.join("cargo-app").join("Cargo.toml"), 16);
        touch(&root.join("cargo-app").join("target").join("debug").join("app.bin"), 1024);
        touch(&root.join("cargo-app").join("Cargo.lock"), 32);
        touch(&root.join("cargo-app").join("src").join("main.rs"), 64);
        touch(&root.join("cargo-app").join(".git").join("config"), 8);

        // Anchored node project with several artifacts plus a source tree.
        touch(&root.join("node-app").join("package.json"), 16);
        touch(&root.join("node-app").join("node_modules").join("dep").join("index.js"), 2048);
        touch(&root.join("node-app").join("dist").join("bundle.js"), 512);
        touch(&root.join("node-app").join("src").join("index.js"), 128);

        // Same names without a manifest must be ignored.
        touch(&root.join("fake").join("target").join("data.bin"), 4096);
        touch(&root.join("fake").join("node_modules").join("dep").join("index.js"), 4096);

        let report = dev_scan_with(
            DevScanOptions { roots: vec![root.display().to_string()], include_global: false, max_depth: None, limit: None },
            &base(&root),
        )
        .unwrap();

        let paths: Vec<&str> = report.artifacts.iter().map(|a| a.path.as_str()).collect();
        let target = root.join("cargo-app").join("target").display().to_string();
        let modules = root.join("node-app").join("node_modules").display().to_string();
        let dist = root.join("node-app").join("dist").display().to_string();

        assert!(paths.contains(&target.as_str()), "missing target: {paths:?}");
        assert!(paths.contains(&modules.as_str()), "missing node_modules: {paths:?}");
        assert!(paths.contains(&dist.as_str()), "missing dist: {paths:?}");
        assert!(!paths.iter().any(|path| path.contains("fake")), "bare names must not be candidates: {paths:?}");
        assert!(!paths.iter().any(|path| path.contains("src")), "sources must not be candidates: {paths:?}");
        assert!(!paths.iter().any(|path| path.contains(".git")), ".git must not be candidates: {paths:?}");
        assert!(!paths.iter().any(|path| path.contains("Cargo.lock")), "lockfiles must not be candidates: {paths:?}");

        let target_entry = report.artifacts.iter().find(|a| a.path == target).unwrap();
        assert_eq!(target_entry.bytes, 1024);
        assert_eq!(target_entry.level, 1);
        assert_eq!(target_entry.risk, RiskLevel::ProjectLocal);
        assert_eq!(target_entry.ecosystem, Ecosystem::Cargo);
        assert_eq!(target_entry.rule, "Cargo.toml → target/");
        assert_eq!(target_entry.anchor, "Cargo.toml");
        assert_eq!(target_entry.project_root.as_deref(), Some(root.join("cargo-app").display().to_string().as_str()));

        assert_eq!(report.scanned_projects, 2);
        assert_eq!(report.anchors, vec!["Cargo.toml".to_string(), "package.json".to_string()]);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_dead_worktree_is_one_whole_tree_claim_and_a_live_one_keeps_its_checkout() {
        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("dead-worktree");

        // A linked worktree whose gitdir is gone: the whole checkout becomes
        // one artifact, and its inner `target` is not claimed separately.
        let dead = root.join("rb-a2wt");
        touch(&dead.join("Cargo.toml"), 16);
        touch(&dead.join("src").join("main.rs"), 64);
        touch(&dead.join("target").join("debug").join("app.bin"), 1024);
        let git_link = format!("gitdir: {}\n", root.join("gone").join("worktrees").join("rb-a2wt").display());
        fs::write(dead.join(".git"), &git_link).unwrap();

        // A live linked worktree keeps its checkout; only its artifacts remain.
        let live = root.join("live-wt");
        let live_gitdir = root.join("repo").join(".git").join("worktrees").join("live-wt");
        fs::create_dir_all(&live_gitdir).unwrap();
        touch(&live.join("package.json"), 16);
        touch(&live.join("node_modules").join("dep").join("index.js"), 512);
        fs::write(live.join(".git"), format!("gitdir: {}\n", live_gitdir.display())).unwrap();

        let report = dev_scan_with(
            DevScanOptions { roots: vec![root.display().to_string()], include_global: false, max_depth: None, limit: None },
            &base(&root),
        )
        .unwrap();

        let dead_path = dead.display().to_string();
        let artifact = report.artifacts.iter().find(|entry| entry.path == dead_path).expect("the dead worktree is one artifact");
        assert_eq!(artifact.anchor, ".git");
        assert_eq!(artifact.ecosystem, Ecosystem::Git);
        assert_eq!(artifact.bytes, 16 + 64 + 1024 + git_link.len() as u64, "the whole tree is measured, the `.git` file included");
        assert!(
            report.artifacts.iter().all(|entry| entry.path == dead_path || !entry.path.starts_with(&dead_path)),
            "the whole-tree claim subsumes the inner artifacts"
        );
        assert!(!report.artifacts.iter().any(|entry| entry.path == live.display().to_string()), "a live worktree keeps its checkout");
        assert!(report.artifacts.iter().any(|entry| entry.path == live.join("node_modules").display().to_string()));

        let dirs = base(&root);
        assert!(resolve_artifact(&dead, &dirs).is_ok(), "the dead worktree re-derives its claim at clean time");
        assert!(resolve_artifact(&live, &dirs).is_err(), "a live worktree is not deletable as a whole tree");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn real_projects_outside_install_roots_keep_their_artifacts() {
        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("real-project");

        touch(&root.join("work").join("web").join("package.json"), 16);
        touch(&root.join("work").join("web").join("node_modules").join("dep").join("index.js"), 1024);
        touch(&root.join("work").join("web").join("dist").join("bundle.js"), 512);
        touch(&root.join("work").join("rust").join("Cargo.toml"), 16);
        touch(&root.join("work").join("rust").join("target").join("debug").join("app.bin"), 2048);

        let report = dev_scan_with(
            DevScanOptions { roots: vec![root.join("work").display().to_string()], include_global: false, max_depth: None, limit: None },
            &base(&root),
        )
        .unwrap();

        let paths: Vec<&str> = report.artifacts.iter().map(|a| a.path.as_str()).collect();
        assert!(paths.contains(&root.join("work").join("web").join("node_modules").display().to_string().as_str()), "{paths:?}");
        assert!(paths.contains(&root.join("work").join("web").join("dist").display().to_string().as_str()), "{paths:?}");
        assert!(paths.contains(&root.join("work").join("rust").join("target").display().to_string().as_str()), "{paths:?}");
        assert_eq!(report.scanned_projects, 2);

        let _ = fs::remove_dir_all(&root);
    }

    /// A source tree under a folder that happens to be named `extensions` is an
    /// ordinary project, not an editor extension installation. Excluding it
    /// would silently hide real artifacts.
    #[test]
    fn a_source_folder_named_extensions_is_not_an_install_tree() {
        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("extensions-source");

        touch(&root.join("extensions").join("my-extension").join("package.json"), 16);
        touch(&root.join("extensions").join("my-extension").join("node_modules").join("dep").join("index.js"), 1024);

        let report = dev_scan_with(
            DevScanOptions { roots: vec![root.display().to_string()], include_global: false, max_depth: None, limit: None },
            &base(&root),
        )
        .unwrap();

        let modules = root.join("extensions").join("my-extension").join("node_modules").display().to_string();
        assert!(report.artifacts.iter().any(|artifact| artifact.path == modules), "{:?}", report.artifacts);

        let _ = fs::remove_dir_all(&root);
    }

    /// Package-manager cache content is a global cache, not a project. A
    /// `package.json` inside it must never become a level-1 candidate, and the
    /// walk must not descend into the cache at all.
    #[test]
    fn package_manager_cache_content_is_never_a_level_one_project() {
        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("cache-tree");
        let pnpm_cache = root.join("local").join("pnpm-cache").join("dlx").join("1a1b");
        touch(&pnpm_cache.join("package.json"), 16);
        touch(&pnpm_cache.join("node_modules").join("dep").join("index.js"), 2048);
        let store = root.join("local").join("pnpm").join("store").join("v10").join("files").join("ab");
        touch(&store.join("package.json"), 16);
        touch(&store.join("dist").join("index.js"), 2048);
        touch(&root.join("project").join("package.json"), 16);
        touch(&root.join("project").join("node_modules").join("dep").join("index.js"), 1024);

        let report = dev_scan_with(
            DevScanOptions { roots: vec![root.display().to_string()], include_global: false, max_depth: None, limit: None },
            &base(&root),
        )
        .unwrap();

        let modules = root.join("project").join("node_modules").display().to_string();
        assert!(report.artifacts.iter().any(|artifact| artifact.path == modules), "{:?}", report.artifacts);
        assert!(report.artifacts.iter().all(|artifact| !artifact.path.contains("pnpm-cache")), "{:?}", report.artifacts);
        assert!(report.artifacts.iter().all(|artifact| !artifact.path.contains("store")), "{:?}", report.artifacts);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn global_caches_require_an_anchor_and_the_opt_in() {
        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("global");
        touch(&root.join("project").join("Cargo.toml"), 16);
        touch(&root.join("home").join(".cargo").join("registry").join("cache").join("a.bin"), 700);

        let dirs = BaseDirs { cargo_home: Some(root.join("home").join(".cargo")), ..BaseDirs::default() };
        let options = DevScanOptions { roots: vec![root.display().to_string()], include_global: true, max_depth: None, limit: None };

        let report = dev_scan_with(options.clone(), &dirs).unwrap();
        let registry = root.join("home").join(".cargo").join("registry").display().to_string();
        let artifact = report.artifacts.iter().find(|a| a.path == registry && a.level == 2).expect("cargo registry candidate");
        assert!(!artifact.default_selected, "level-2 caches are never preselected: rebuilding downloads again");

        // `.cargo` is protected by path, not as a whole directory: the registry
        // cache is removable although credentials and config are not.
        let plan = dev_plan_with(report.clone(), DeleteMode::Permanent, &dirs);
        assert!(
            plan.items.iter().any(|item| item.artifact.path == registry && item.removable),
            "cargo registry must pass the protection gate: {:?}",
            plan.items
        );

        let without_anchor =
            DevScanOptions { roots: vec![root.join("home").display().to_string()], include_global: true, max_depth: None, limit: None };
        let report = dev_scan_with(without_anchor, &dirs).unwrap();
        assert!(report.artifacts.is_empty(), "no Cargo.toml means no cargo cache: {:?}", report.artifacts);

        let without_opt_in = DevScanOptions { include_global: false, ..options };
        let report = dev_scan_with(without_opt_in, &dirs).unwrap();
        assert!(report.artifacts.iter().all(|a| a.level == 1));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn plan_reports_missing_manifest_and_protected_paths() {
        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("plan-skip");
        touch(&root.join("app").join("Cargo.toml"), 16);
        touch(&root.join("app").join("target").join("a.bin"), 100);
        touch(&root.join("app").join("Cargo.lock"), 10);

        let report = dev_scan_with(
            DevScanOptions { roots: vec![root.display().to_string()], include_global: false, max_depth: None, limit: None },
            &base(&root),
        )
        .unwrap();
        let artifact = report.artifacts.into_iter().find(|a| a.path.contains("target")).unwrap();

        fs::remove_file(root.join("app").join("Cargo.toml")).unwrap();
        let plan = dev_plan_with(report_of(vec![artifact], &root), DeleteMode::Permanent, &base(&root));
        assert_eq!(plan.items[0].skip_reason, Some(SkipReason::ManifestMissing));
        assert!(!plan.items[0].removable);
        assert_eq!(plan.removable_bytes, 0);
        assert_eq!(plan.total_bytes, 100);

        let lockfile = DevArtifact {
            path: root.join("app").join("Cargo.lock").display().to_string(),
            bytes: 10,
            level: 1,
            risk: RiskLevel::ProjectLocal,
            ecosystem: Ecosystem::Cargo,
            rule: "Cargo.toml → target/".to_string(),
            anchor: "Cargo.toml".to_string(),
            project_root: None,
            volume: None,
            cross_volume: false,
            default_selected: true,
            baseline: None,
            warnings: Vec::new(),
        };
        assert_eq!(evaluate(&lockfile, &base(&root)), Some(SkipReason::ProtectedPath));

        let _ = fs::remove_dir_all(&root);
    }

    /// An artifact that measured zero bytes holds nothing: a pnpm-style link
    /// farm and an already-empty folder look the same. It stays in the report,
    /// but a plan never selects it and it adds nothing to `removable_bytes`.
    #[test]
    fn plan_skips_zero_byte_artifacts() {
        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("plan-empty");
        touch(&root.join("app").join("Cargo.toml"), 16);
        fs::create_dir_all(root.join("app").join("target")).unwrap();

        let report = dev_scan_with(
            DevScanOptions { roots: vec![root.display().to_string()], include_global: false, max_depth: None, limit: None },
            &base(&root),
        )
        .unwrap();
        let artifact = report.artifacts.into_iter().find(|a| a.path.contains("target")).unwrap();
        assert_eq!(artifact.bytes, 0);

        let plan = dev_plan_with(report_of(vec![artifact], &root), DeleteMode::Permanent, &base(&root));
        assert_eq!(plan.items[0].skip_reason, Some(SkipReason::Empty));
        assert!(!plan.items[0].removable);
        assert_eq!(plan.removable_bytes, 0);
        assert_eq!(plan.total_bytes, 0);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn shared_suffix_resolves_against_whichever_anchor_exists() {
        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("shared-suffix");
        let gradle = root.join("gradle-app");
        touch(&gradle.join("build.gradle"), 8);
        touch(&gradle.join("build").join("classes").join("a.class"), 400);
        let node = root.join("node-app");
        touch(&node.join("package.json"), 8);
        touch(&node.join("build").join("bundle.js"), 200);
        touch(&root.join("bare").join("build").join("out.bin"), 100);

        let report = dev_scan_with(
            DevScanOptions { roots: vec![root.display().to_string()], include_global: false, max_depth: None, limit: None },
            &base(&root),
        )
        .unwrap();
        assert_eq!(report.artifacts.len(), 2, "a `build` without any anchor is never a candidate: {:?}", report.artifacts);

        let plan = dev_plan_with(report, DeleteMode::Permanent, &base(&root));
        assert!(plan.items.iter().all(|item| item.removable), "each anchor keeps its own `build` removable: {:?}", plan.items);
        assert_eq!(plan.removable_bytes, 600);

        // Execution re-derives the rule from the path, and `build/` matches the
        // Node rule first. The Gradle anchor must still legitimize the path.
        let gradle_build = gradle.join("build");
        let report =
            dev_clean(DevCleanOptions { targets: vec![target(&gradle_build)], mode: DeleteMode::Permanent, confirm: true, concurrency: None })
                .unwrap();
        assert_eq!(report.items[0].status, CleanStatus::Deleted, "{:?}", report.items[0]);
        assert!(!gradle_build.exists());
        assert!(node.join("build").join("bundle.js").exists(), "the other project's `build` must survive");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn probe_detects_leftover_marker_and_skips() {
        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("probe");
        let dir = root.join("target");
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(root.join(".target.open-cleaner-probe")).unwrap();
        assert!(probe_in_use(&dir));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn clean_requires_confirmation_and_rejects_unverified_paths() {
        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("clean-guard");
        let source = root.join("app");
        fs::create_dir_all(source.join("target")).unwrap();
        touch(&source.join("target").join("a.bin"), 256);
        touch(&source.join("Cargo.toml"), 8);

        let err = dev_clean(DevCleanOptions {
            targets: vec![target(&source.join("target"))],
            mode: DeleteMode::Permanent,
            confirm: false,
            concurrency: None,
        })
        .unwrap_err();
        assert!(err.to_string().contains("confirmation"), "{err}");
        assert!(source.join("target").exists(), "dry-run guard must not delete");

        let outside = root.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let report =
            dev_clean(DevCleanOptions { targets: vec![target(&outside)], mode: DeleteMode::Permanent, confirm: true, concurrency: None })
                .unwrap();
        assert_eq!(report.items[0].status, CleanStatus::Skipped);
        assert!(outside.exists(), "unverified path must survive");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn clean_deletes_only_anchored_artifact_and_matches_plan_bytes() {
        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("clean");
        touch(&root.join("app").join("Cargo.toml"), 8);
        touch(&root.join("app").join("target").join("debug").join("a.bin"), 300);
        touch(&root.join("app").join("src").join("main.rs"), 32);

        let target_path = root.join("app").join("target");
        let report =
            dev_clean(DevCleanOptions { targets: vec![target(&target_path)], mode: DeleteMode::Permanent, confirm: true, concurrency: None })
                .unwrap();

        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].status, CleanStatus::Deleted);
        assert_eq!(report.items[0].size_source, SizeSource::Remeasured);
        assert_eq!(report.items[0].bytes, 300);
        assert_eq!(report.freed_bytes, 300);
        assert!(!target_path.exists());
        assert!(root.join("app").join("src").join("main.rs").exists(), "sources must survive");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn clean_reuses_the_scan_size_while_the_directory_is_unchanged() {
        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("size-reuse");
        let app = root.join("app");
        touch(&app.join("Cargo.toml"), 8);
        touch(&app.join("target").join("debug").join("a.bin"), 300);
        touch(&app.join("target").join("deps").join("b.bin"), 700);

        let scan = dev_scan_with(
            DevScanOptions { roots: vec![root.display().to_string()], include_global: false, max_depth: None, limit: None },
            &base(&root),
        )
        .unwrap();
        let artifact = scan.artifacts.into_iter().find(|artifact| artifact.path.ends_with("target")).unwrap();
        assert_eq!(artifact.bytes, 1_000);
        let baseline = artifact.baseline.expect("the scan records a baseline");
        assert_eq!(baseline.bytes, artifact.bytes);

        let artifact_path = PathBuf::from(&artifact.path);
        assert_eq!(dir_size(&artifact_path, &mut Vec::new()).bytes, baseline.bytes, "reuse must agree with a fresh walk");

        let report = dev_clean_with(
            DevCleanOptions {
                targets: vec![DevCleanTarget { path: artifact.path.clone(), baseline: Some(baseline) }],
                mode: DeleteMode::Permanent,
                confirm: true,
                concurrency: None,
            },
            &base(&root),
            &default_remover,
        )
        .unwrap();

        assert_eq!(report.items[0].status, CleanStatus::Deleted);
        assert_eq!(report.items[0].size_source, SizeSource::Scanned);
        assert_eq!(report.items[0].bytes, 1_000);
        assert_eq!(report.freed_bytes, 1_000);
        assert_eq!(report.freed_bytes_scanned, 1_000, "the audit labels a reused number");
        assert_eq!(report.freed_bytes_remeasured, 0);
        assert!(!artifact_path.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn baseline_digest_survives_a_json_round_trip() {
        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("baseline-json");
        let artifact = root.join("artifact");
        touch(&artifact.join("a.bin"), 100);
        touch(&artifact.join("nested").join("b.bin"), 40);

        let baseline = baseline_of(&dir_size(&artifact, &mut Vec::new())).expect("the root listing records a stamp");
        let json = serde_json::to_string(&baseline).unwrap();
        let restored: DevSizeBaseline = serde_json::from_str(&json).unwrap();
        assert!(stamp_matches(&artifact, &restored), "the digest must survive the host round trip: {json}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn clean_remeasures_the_size_after_the_directory_changed() {
        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("size-change");
        let app = root.join("app");
        touch(&app.join("Cargo.toml"), 8);
        touch(&app.join("target").join("debug").join("a.bin"), 300);

        let scan = dev_scan_with(
            DevScanOptions { roots: vec![root.display().to_string()], include_global: false, max_depth: None, limit: None },
            &base(&root),
        )
        .unwrap();
        let artifact = scan.artifacts.into_iter().find(|artifact| artifact.path.ends_with("target")).unwrap();
        let baseline = artifact.baseline.expect("the scan records a baseline");
        assert_eq!(baseline.bytes, 300);

        // Something wrote into the artifact after the scan, so the scan-time
        // number is stale and must not be reused.
        touch(&app.join("target").join("late.bin"), 900);

        let report = dev_clean_with(
            DevCleanOptions {
                targets: vec![DevCleanTarget { path: artifact.path.clone(), baseline: Some(baseline) }],
                mode: DeleteMode::Permanent,
                confirm: true,
                concurrency: None,
            },
            &base(&root),
            &default_remover,
        )
        .unwrap();

        assert_eq!(report.items[0].status, CleanStatus::Deleted);
        assert_eq!(report.items[0].size_source, SizeSource::Remeasured);
        assert_eq!(report.items[0].bytes, 1_200);
        assert_eq!(report.freed_bytes, 1_200);
        assert_eq!(report.freed_bytes_remeasured, 1_200);
        assert_eq!(report.freed_bytes_scanned, 0, "a changed directory is never labelled scanned");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn failing_delete_is_recorded_per_item_and_the_batch_continues() {
        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("injected-failure");
        let mut targets = Vec::new();
        for project in 0..4 {
            let app = root.join(format!("app{project}"));
            touch(&app.join("Cargo.toml"), 8);
            touch(&app.join("target").join("a.bin"), 128);
            targets.push(target(&app.join("target")));
        }

        let failing = PathBuf::from(&targets[1].path);
        let lying = PathBuf::from(&targets[2].path);
        let report = dev_clean_with(
            DevCleanOptions { targets, mode: DeleteMode::Permanent, confirm: true, concurrency: Some(2) },
            &base(&root),
            &|path: &Path, mode: DeleteMode| {
                if path == failing.as_path() {
                    return Err(crate::Error::Message("injected delete failure".to_string()));
                }
                if path == lying.as_path() {
                    // Claiming success without removing anything must be caught.
                    return Ok(CleanStatus::Deleted);
                }
                default_remover(path, mode)
            },
        )
        .unwrap();

        assert_eq!(report.items.len(), 4);
        assert_eq!(
            report.items.iter().map(|item| item.status).collect::<Vec<_>>(),
            vec![CleanStatus::Deleted, CleanStatus::Failed, CleanStatus::Failed, CleanStatus::Deleted],
            "a failing item must not stop the batch"
        );
        assert!(report.items[1].reason.as_deref().is_some_and(|reason| reason.contains("injected delete failure")));
        assert_eq!(report.items[2].reason.as_deref(), Some("path still exists after deletion"));
        assert_eq!(report.warnings.len(), 1, "each failure is recorded once: {:?}", report.warnings);
        assert!(report.warnings[0].contains("injected delete failure"));
        assert_eq!(report.freed_bytes, 256, "failed items contribute no freed bytes");
        assert!(failing.exists(), "a failed item must survive");
        assert!(lying.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(not(windows))]
    #[test]
    fn trash_mode_fails_explicitly_outside_windows() {
        let err = dev_clean(DevCleanOptions {
            targets: vec![target(&std::env::temp_dir())],
            mode: DeleteMode::Trash,
            confirm: true,
            concurrency: None,
        })
        .unwrap_err();
        assert_eq!(crate::capability_code(&err), Some("not_implemented"), "{err}");
    }

    #[test]
    fn artifact_sizing_covers_nested_content_without_becoming_projects() {
        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("sizing");
        let app = root.join("app");
        touch(&app.join("Cargo.toml"), 8);
        touch(&app.join("target").join("debug").join("a.bin"), 512);
        touch(&app.join("target").join("incremental").join("deep").join("b.bin"), 700);
        // A nested project inside an artifact is never discovered, yet its
        // bytes still belong to the parent artifact.
        touch(&app.join("target").join("node_modules").join("dep").join("package.json"), 40);
        touch(&app.join("target").join("node_modules").join("dep").join("index.js"), 1_024);

        let report = dev_scan_with(
            DevScanOptions { roots: vec![root.display().to_string()], include_global: false, max_depth: None, limit: None },
            &base(&root),
        )
        .unwrap();

        assert_eq!(report.artifacts.len(), 1, "only the anchored target may be a candidate: {:?}", report.artifacts);
        assert_eq!(report.scanned_projects, 1, "nested projects must not be discovered");
        let artifact = &report.artifacts[0];
        assert_eq!(artifact.bytes, 512 + 700 + 40 + 1_024);
        assert_eq!(dir_size(Path::new(&artifact.path), &mut Vec::new()).bytes, artifact.bytes);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn concurrent_clean_deletes_every_artifact_and_reports_order() {
        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("concurrent-clean");

        let mut targets = Vec::new();
        let mut expected = 0u64;
        for project in 0..8 {
            let app = root.join(format!("app{project}"));
            touch(&app.join("Cargo.toml"), 8);
            for index in 0..5 {
                touch(&app.join("target").join("debug").join(format!("f{index}.bin")), 256);
            }
            targets.push(target(&app.join("target")));
            expected += 5 * 256;

            // Two artifacts sharing one parent exercise the sibling stripe.
            touch(&app.join("package.json"), 16);
            touch(&app.join("node_modules").join("dep").join("index.js"), 512);
            touch(&app.join("dist").join("bundle.js"), 128);
            targets.push(target(&app.join("node_modules")));
            targets.push(target(&app.join("dist")));
            expected += 512 + 128;
        }

        let task_count = targets.len();
        let target_paths: Vec<String> = targets.iter().map(|item| item.path.clone()).collect();
        let report = dev_clean(DevCleanOptions { targets, mode: DeleteMode::Permanent, confirm: true, concurrency: Some(4) }).unwrap();

        assert_eq!(report.items.len(), task_count);
        assert!(report.items.iter().all(|item| item.status == CleanStatus::Deleted), "{:?}", report.items);
        assert_eq!(report.freed_bytes, expected);
        assert_eq!(report.freed_bytes_remeasured, expected);
        assert_eq!(report.freed_bytes_scanned, 0);
        for (index, item) in report.items.iter().enumerate() {
            assert_eq!(item.path, target_paths[index], "results stay in input order");
            assert!(!Path::new(&item.path).exists(), "{} survived", item.path);
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn locked_artifact_is_skipped_and_deleted_once_released() {
        use std::os::windows::fs::OpenOptionsExt;

        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("locked");
        let app = root.join("app");
        touch(&app.join("Cargo.toml"), 8);
        touch(&app.join("target").join("debug").join("a.bin"), 256);
        let target_path = app.join("target");

        let lock = fs::OpenOptions::new().read(true).share_mode(0).open(target_path.join("debug").join("a.bin")).unwrap();
        let report = dev_clean(DevCleanOptions {
            targets: vec![target(&target_path)],
            mode: DeleteMode::Permanent,
            confirm: true,
            concurrency: Some(2),
        })
        .unwrap();
        assert_eq!(report.items[0].status, CleanStatus::Skipped);
        assert_eq!(report.items[0].reason.as_deref(), Some("in-use-or-locked"));
        assert_eq!(report.items[0].size_source, SizeSource::Remeasured);
        assert!(target_path.exists(), "an occupied artifact must survive");
        assert_eq!(report.freed_bytes, 0);
        drop(lock);

        let report = dev_clean(DevCleanOptions {
            targets: vec![target(&target_path)],
            mode: DeleteMode::Permanent,
            confirm: true,
            concurrency: Some(2),
        })
        .unwrap();
        assert_eq!(report.items[0].status, CleanStatus::Deleted);
        assert!(!target_path.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn symlinked_artifact_is_never_reported_or_deleted() {
        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("symlink");
        let store = root.join("store");
        touch(&store.join("data.bin"), 4_096);
        let app = root.join("app");
        touch(&app.join("Cargo.toml"), 8);
        let target_path = app.join("target");
        if std::os::windows::fs::symlink_dir(&store, &target_path).is_err() {
            // A host without symlink privilege cannot exercise this gate.
            let _ = fs::remove_dir_all(&root);
            return;
        }

        let report = dev_scan_with(
            DevScanOptions { roots: vec![root.display().to_string()], include_global: false, max_depth: None, limit: None },
            &base(&root),
        )
        .unwrap();
        assert!(report.artifacts.is_empty(), "a linked artifact must not be reported: {:?}", report.artifacts);

        let report = dev_clean(DevCleanOptions {
            targets: vec![target(&target_path)],
            mode: DeleteMode::Permanent,
            confirm: true,
            concurrency: Some(2),
        })
        .unwrap();
        assert_eq!(report.items[0].status, CleanStatus::Skipped);
        assert_eq!(report.items[0].reason.as_deref(), Some("symlink-not-followed"));
        assert!(target_path.exists(), "the link itself must survive");
        assert!(store.join("data.bin").exists(), "the link target must survive");

        fs::remove_dir(&target_path).unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    // Helpers that bypass environment-dependent base dirs.
    fn report_of(artifacts: Vec<DevArtifact>, root: &Path) -> DevScanReport {
        DevScanReport {
            roots: vec![root.display().to_string()],
            scanned_projects: 1,
            anchors: vec!["Cargo.toml".to_string()],
            artifacts,
            warnings: Vec::new(),
            scanned_at_unix_ms: 0,
            cache: None,
            profile: None,
        }
    }

    fn dev_plan_with(report: DevScanReport, mode: DeleteMode, dirs: &BaseDirs) -> DevPlan {
        let mut items = Vec::new();
        for artifact in report.artifacts {
            let skip_reason = evaluate(&artifact, dirs);
            items.push(DevPlanItem { removable: skip_reason.is_none(), artifact, skip_reason });
        }
        let total_bytes: u64 = items.iter().map(|item| item.artifact.bytes).sum();
        let removable_bytes: u64 = items.iter().filter(|item| item.removable).map(|item| item.artifact.bytes).sum();
        DevPlan {
            roots: report.roots,
            mode,
            mode_supported: mode == DeleteMode::Permanent || trash::supported(),
            items,
            total_bytes,
            removable_bytes,
            skipped_bytes: total_bytes - removable_bytes,
            warnings: Vec::new(),
            scanned_at_unix_ms: report.scanned_at_unix_ms,
            cache: report.cache,
            profile: None,
        }
    }

    fn usn_record(frn: u64, parent_frn: u64, attributes: u32, name: &str, reason: u32) -> usn::Record {
        usn::Record { frn, parent_frn, reason, attributes, name: name.to_string() }
    }

    #[test]
    fn cache_invalidation_follows_the_shape_of_the_walked_tree() {
        const DIRECTORY: u32 = 0x10;
        let dirs: HashSet<u64> = [10, 20].into_iter().collect();
        let artifacts: HashSet<u64> = [30].into_iter().collect();
        let paths: HashMap<u64, PathBuf> = HashMap::new();
        let invalidates = |record: &usn::Record| record_invalidates(&dirs, &artifacts, &paths, record).is_some();

        // A new project directory inside a listed directory changes the tree.
        assert!(invalidates(&usn_record(99, 10, DIRECTORY, "new-project", 0x100)));
        // A deleted listed directory changes it too.
        assert!(invalidates(&usn_record(10, 1, DIRECTORY, "gone", 0x200)));
        // Ordinary files never do.
        assert!(!invalidates(&usn_record(99, 10, 0, "notes.txt", 0x100)));
        assert!(!invalidates(&usn_record(99, 10, 0, "notes.txt", 0x6)));
        // Anchor files do, because they justify artifacts and level-2 scope.
        assert!(invalidates(&usn_record(99, 10, 0, "Cargo.toml", 0x100)));
        assert!(invalidates(&usn_record(99, 10, 0, ".git", 0x100)));
        // Content churn inside an artifact is remeasured, not cached.
        assert!(!invalidates(&usn_record(99, 30, 0, "index.js", 0x6)));
        // Removing a level-2 cache whose parent was never walked invalidates.
        assert!(invalidates(&usn_record(30, 1, DIRECTORY, "pnpm-store", 0x200)));
        assert!(!invalidates(&usn_record(30, 1, DIRECTORY, "pnpm-store", 0x8000)));
        // Everything else on the volume is unrelated.
        assert!(!invalidates(&usn_record(77, 66, 0, "other.txt", 0x100)));
    }

    #[test]
    fn an_artifact_rename_that_was_restored_does_not_invalidate() {
        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("cache-probe");
        let dist = root.join("dist");
        touch(&dist.join("bundle.js"), 8);
        let Some(id) = usn::file_id(&dist)
        else {
            let _ = fs::remove_dir_all(&root);
            return;
        };

        let dirs = HashSet::new();
        let artifacts: HashSet<u64> = [id].into_iter().collect();
        let paths: HashMap<u64, PathBuf> = [(id, dist.clone())].into_iter().collect();
        // The occupancy probe renames the artifact and restores the name; the
        // journal reports both directions of that rename.
        let rename = usn_record(id, 4242, 0x10, "dist", usn::REASON_RENAME_OLD_NAME);
        assert!(record_invalidates(&dirs, &artifacts, &paths, &rename).is_none(), "a rename that left the artifact in place is not a removal");

        // Once the directory is really gone, the same record invalidates.
        fs::remove_dir_all(&dist).unwrap();
        assert!(record_invalidates(&dirs, &artifacts, &paths, &rename).is_some());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_cached_artifact_is_measured_again_and_gets_a_fresh_baseline() {
        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("cache-remeasure");
        let dist = root.join("dist");
        touch(&dist.join("bundle.js"), 128);

        let cached = DevArtifact {
            path: dist.display().to_string(),
            bytes: 1,
            level: 1,
            risk: RiskLevel::ProjectLocal,
            ecosystem: Ecosystem::Node,
            rule: "package.json → dist/".to_string(),
            anchor: "package.json".to_string(),
            project_root: Some(root.display().to_string()),
            volume: platform::volume_of(&dist),
            cross_volume: false,
            default_selected: true,
            baseline: None,
            warnings: Vec::new(),
        };

        let measured = remeasure_artifacts(std::slice::from_ref(&cached), &mut None);
        assert_eq!(measured[0].bytes, 128, "the cached byte count must not survive");
        assert_eq!(measured[0].path, cached.path);
        assert!(measured[0].baseline.is_some(), "the fresh measurement must carry a delete-time baseline");

        touch(&dist.join("extra.js"), 64);
        let again = remeasure_artifacts(&measured, &mut None);
        assert_eq!(again[0].bytes, 192);
        assert_ne!(again[0].baseline.as_ref().unwrap().stamp, measured[0].baseline.as_ref().unwrap().stamp);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_cache_only_covers_one_volume() {
        let _guard = FIXTURE_LOCK.lock().unwrap();
        let root = fixture("cache-volume");
        let home = BaseDirs { home: Some(root.clone()), ..BaseDirs::default() };
        assert_eq!(cache_volume(std::slice::from_ref(&root), &home, false), platform::volume_of(&root));

        // A second root on another volume disables the cache instead of
        // pretending one journal describes both.
        #[cfg(windows)]
        {
            let other = PathBuf::from(r"D:\");
            if platform::volume_of(&other) != platform::volume_of(&root) {
                assert_eq!(cache_volume(&[root.clone(), other], &home, false), None);
            }
        }
        let _ = fs::remove_dir_all(&root);
    }
}
