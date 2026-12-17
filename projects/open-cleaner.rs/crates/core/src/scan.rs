//! Portable directory scan kernel: traversal, size aggregation, and
//! classification. No platform API is called directly here.

use std::{
    cmp::Ordering,
    collections::BinaryHeap,
    path::{Component, Path, PathBuf},
    time::SystemTime,
};

use boost_fs::walk::{ErrorPolicy, Walker};
use serde::{Deserialize, Serialize};

use crate::{Error, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanOptions {
    /// Root directory to scan. Defaults to the process temp directory.
    pub root: Option<String>,
    /// Maximum number of entries to return (largest first).
    pub limit: Option<usize>,
    /// Also aggregate every file's bytes under its first-level directory below
    /// the root. Locating what fills a volume needs directory totals: a top-N
    /// file list cannot answer "which subtree owns this 79 GB".
    #[serde(default)]
    pub by_dir: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanEntry {
    pub path: String,
    pub bytes: u64,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub root: String,
    pub total_bytes: u64,
    /// Directories whose listing was denied. Their subtrees are skipped rather
    /// than failing the whole scan, so `total_bytes` is a lower bound whenever
    /// this is non-zero.
    pub unreadable_dirs: usize,
    /// The denied directory at the top of each skipped subtree. Nothing below
    /// it was measured.
    pub unreadable_paths: Vec<String>,
    pub entries: Vec<ScanEntry>,
    /// First-level directory totals, largest first, when `by_dir` was requested.
    #[serde(default)]
    pub dirs: Vec<ScanEntry>,
    pub scanned_at_unix_ms: u64,
}

pub fn default_scan_root() -> PathBuf {
    std::env::temp_dir()
}

/// One file retained by the bounded top-N selection. The ordering is reversed,
/// so the heap root is the smallest retained file and can be evicted in
/// `O(log n)` when a larger file appears.
#[derive(Debug, PartialEq, Eq)]
struct Ranked {
    bytes: u64,
    path: PathBuf,
}

impl PartialOrd for Ranked {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Ranked {
    fn cmp(&self, other: &Self) -> Ordering {
        other.bytes.cmp(&self.bytes).then_with(|| other.path.cmp(&self.path))
    }
}

/// Depth cap of the scan. Reparse points are pruned by the walker, so the cap
/// only bounds genuinely deep trees. It used to be 9, which silently dropped
/// real content: a whole-volume scan reported 165 GB on a volume holding
/// 363 GB, because package caches and build trees nest far deeper than nine
/// levels. The total now covers realistic nesting while still keeping a
/// pathological tree finite.
const MAX_DEPTH: usize = 32;

pub fn scan(options: ScanOptions) -> Result<ScanReport> {
    let root = options.root.map(PathBuf::from).unwrap_or_else(default_scan_root);
    let limit = options.limit.unwrap_or(50).max(1);

    if !root.exists() {
        return Err(Error::Message(format!("scan root does not exist: {}", root.display())));
    }

    // The `boost-fs` walk kernel owns the traversal: the depth bound, the pruning of
    // reparse points that often loop on Windows temp trees, and the listing itself.
    // Entry sizes come from the listing attributes, so the scan never stats twice.
    //
    // Only the largest `limit` files are kept. A whole-volume scan walks millions of
    // files, and holding a path for each of them costs far more than the report it
    // produces. The heap keeps at most `limit` paths, so memory stays flat while the
    // total still counts every file.
    let mut ranked: BinaryHeap<Ranked> = BinaryHeap::with_capacity(limit.min(4096));
    let mut total_bytes = 0u64;
    let mut unreadable: Vec<PathBuf> = Vec::new();
    let mut dir_bytes: std::collections::BTreeMap<String, u64> = Default::default();

    for item in Walker::new(&root).max_depth(MAX_DEPTH).error_policy(ErrorPolicy::Lenient) {
        match item {
            Ok(entry) => {
                if !entry.is_file() {
                    continue;
                }
                // An entry whose attributes cannot be read cannot be measured, so it is
                // skipped like an unreadable subtree.
                let Ok(meta) = entry.metadata()
                else {
                    continue;
                };
                let bytes = meta.len();
                total_bytes = total_bytes.saturating_add(bytes);
                if options.by_dir {
                    // Attribute the file to its first-level directory below the root;
                    // files sitting directly in the root share the `(root)` bucket.
                    // A relative path with more than one component lives in a directory.
                    let bucket = match path_below(&root, entry.path()) {
                        Some(relative) if relative.components().count() > 1 => match relative.components().next() {
                            Some(Component::Normal(name)) => name.to_string_lossy().into_owned(),
                            _ => "(root)".to_string(),
                        },
                        _ => "(root)".to_string(),
                    };
                    *dir_bytes.entry(bucket).or_insert(0) += bytes;
                }
                // Strictly greater keeps the first file met among equal sizes,
                // which is what a stable sort of the whole list would report.
                if ranked.len() < limit || ranked.peek().is_some_and(|smallest| bytes > smallest.bytes) {
                    if ranked.len() == limit {
                        ranked.pop();
                    }
                    ranked.push(Ranked { bytes, path: entry.path().to_path_buf() });
                }
            }
            Err(error) => {
                let Some(path) = error.path()
                else {
                    continue;
                };
                // The root itself must be listable, otherwise there is no scan to report.
                if path == root.as_path() {
                    return Err(Error::Io { path: root.display().to_string(), source: error.into() });
                }
                // A denied directory skips only its own subtree. The rest of
                // the scan continues and the report says what was skipped.
                unreadable.push(path.to_path_buf());
            }
        }
    }

    let unreadable_dirs = unreadable.len();
    let mut unreadable_paths: Vec<String> = unreadable.iter().map(|path| path.display().to_string()).collect();

    // Highest level first, so the report starts at the subtree boundary.
    unreadable_paths.sort_by_key(|path| (Path::new(path).components().count(), path.clone()));
    unreadable_paths.dedup();

    let mut entries: Vec<ScanEntry> = ranked
        .into_vec()
        .into_iter()
        .map(|ranked| ScanEntry {
            path: ranked.path.display().to_string(),
            bytes: ranked.bytes,
            kind: classify(&ranked.path, &root).to_string(),
        })
        .collect();
    entries.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));

    let scanned_at_unix_ms = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);

    let mut dirs: Vec<ScanEntry> =
        dir_bytes.into_iter().map(|(name, bytes)| ScanEntry { path: name, bytes, kind: "dir".to_string() }).collect();
    dirs.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    if options.by_dir && dirs.len() > limit {
        dirs.truncate(limit);
    }

    Ok(ScanReport { root: root.display().to_string(), total_bytes, unreadable_dirs, unreadable_paths, entries, dirs, scanned_at_unix_ms })
}

/// The path of `path` relative to `root`, or `None` when `path` is not below
/// `root` (which on Windows still compares components case-insensitively).
fn path_below<'a>(root: &Path, path: &'a Path) -> Option<&'a Path> {
    path.strip_prefix(root).ok()
}

/// Directory names that mark a file as cache content. A component must equal
/// one of them, so a file whose name merely contains `cache` stays a plain file.
const CACHE_DIRS: &[&str] = &["cache", "caches", ".cache"];

/// Directory names that mark a file as temporary content.
const TEMP_DIRS: &[&str] = &["temp", "tmp"];

fn classify(path: &Path, root: &Path) -> &'static str {
    if path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("log")) {
        return "log";
    }
    if has_component(path, CACHE_DIRS) {
        return "cache";
    }
    if has_component(path, TEMP_DIRS)
        || root.file_name().is_some_and(|name| TEMP_DIRS.iter().any(|candidate| name.eq_ignore_ascii_case(*candidate)))
    {
        return "temp";
    }
    "file"
}

/// Whole-component match, so `mycachedata.json` is never mistaken for cache
/// content and `attempts/` never for a temp directory.
fn has_component(path: &Path, names: &[&str]) -> bool {
    path.components().any(|component| match component {
        Component::Normal(name) => names.iter().any(|candidate| name.eq_ignore_ascii_case(*candidate)),
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Write};

    #[test]
    fn scans_fixture_directory() {
        let dir = crate::fixtures::fixture_dir("scan");
        fs::create_dir_all(dir.join("cache")).unwrap();
        {
            let mut f = fs::File::create(dir.join("cache").join("a.bin")).unwrap();
            f.write_all(&[0u8; 2048]).unwrap();
            f.sync_all().unwrap();
        }

        let report = scan(ScanOptions { root: Some(dir.display().to_string()), limit: Some(10), by_dir: false }).unwrap();

        assert!(
            report.total_bytes >= 2048,
            "unexpected report: root={} total={} entries={:?}",
            report.root,
            report.total_bytes,
            report.entries
        );
        assert!(!report.entries.is_empty());
        assert!(report.entries.iter().any(|e| e.kind == "cache"));

        let _ = fs::remove_dir_all(&dir);
    }

    /// A directory held so that listing it fails while its attributes stay readable.
    ///
    /// On Windows an exclusive handle makes `ReadDirectory` fail with a sharing
    /// violation. On Unix the mode is cleared and restored on drop, which fails
    /// only where the test does not run with privileges that bypass it.
    struct LockedDir {
        /// Only read when restoring the mode on Unix; the Windows handle drops itself.
        #[cfg_attr(windows, allow(dead_code))]
        path: PathBuf,
        #[cfg(windows)]
        _handle: fs::File,
        #[cfg(not(windows))]
        restore: fs::Permissions,
    }

    impl LockedDir {
        fn new(path: &Path) -> Self {
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
                // A directory listing needs backup semantics, and an exclusive
                // listing handle makes every later `ReadDirectory` fail.
                let _handle = fs::OpenOptions::new()
                    .read(true)
                    .share_mode(0)
                    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                    .open(path)
                    .expect("lock directory");
                Self { path: path.to_path_buf(), _handle }
            }
            #[cfg(not(windows))]
            {
                use std::os::unix::fs::PermissionsExt;
                let restore = fs::metadata(path).expect("read permissions").permissions();
                fs::set_permissions(path, fs::Permissions::from_mode(0o000)).expect("clear permissions");
                Self { path: path.to_path_buf(), restore }
            }
        }
    }

    impl Drop for LockedDir {
        fn drop(&mut self) {
            #[cfg(not(windows))]
            {
                let _ = fs::set_permissions(&self.path, self.restore.clone());
            }
        }
    }

    #[test]
    fn unreadable_subtrees_are_skipped_and_reported() {
        let dir = crate::fixtures::fixture_dir("scan-unreadable");
        fs::create_dir_all(dir.join("free").join("nested")).unwrap();
        fs::create_dir_all(dir.join("locked")).unwrap();
        fs::create_dir_all(dir.join("free").join("locked")).unwrap();
        for (path, bytes) in [
            (dir.join("free").join("nested").join("a.bin"), 512usize),
            (dir.join("locked").join("b.bin"), 4096usize),
            (dir.join("free").join("locked").join("c.bin"), 4096usize),
        ] {
            let mut file = fs::File::create(path).unwrap();
            file.write_all(&vec![0u8; bytes]).unwrap();
            file.sync_all().unwrap();
        }

        let _locked = LockedDir::new(&dir.join("locked"));
        let _locked_nested = LockedDir::new(&dir.join("free").join("locked"));

        let report = scan(ScanOptions { root: Some(dir.display().to_string()), limit: Some(10), by_dir: false }).unwrap();

        // A denied directory skips only its own subtree: the readable sibling
        // is still measured and the denied bytes are not counted.
        assert_eq!(report.unreadable_dirs, 2, "{report:#?}");
        assert_eq!(
            report.unreadable_paths,
            vec![dir.join("locked").display().to_string(), dir.join("free").join("locked").display().to_string()]
        );
        assert_eq!(report.total_bytes, 512, "{report:#?}");
        assert!(report.entries.iter().any(|entry| entry.path.ends_with("a.bin")));
        assert!(!report.entries.iter().any(|entry| entry.path.ends_with("b.bin") || entry.path.ends_with("c.bin")));

        drop(_locked);
        drop(_locked_nested);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The bounded selection keeps exactly the largest files, still reports the
    /// total of every file, and orders ties by path.
    #[test]
    fn limit_keeps_the_largest_files() {
        let dir = crate::fixtures::fixture_dir("scan-limit");
        for (name, bytes) in [("a.bin", 1usize), ("b.bin", 2), ("c.bin", 3), ("d.bin", 4), ("e.bin", 5)] {
            let mut file = fs::File::create(dir.join(name)).unwrap();
            file.write_all(&vec![0u8; bytes]).unwrap();
        }

        let report = scan(ScanOptions { root: Some(dir.display().to_string()), limit: Some(3), by_dir: false }).unwrap();
        let sizes: Vec<u64> = report.entries.iter().map(|entry| entry.bytes).collect();
        assert_eq!(sizes, vec![5, 4, 3], "{report:#?}");
        assert_eq!(report.total_bytes, 15);
        assert!(report.dirs.is_empty(), "no aggregation was requested");

        let _ = fs::remove_dir_all(&dir);
    }

    /// Locating what fills a volume needs per-directory totals: every file's
    /// bytes land in its first-level bucket, root-level files share `(root)`,
    /// and the buckets sum to the same total the walk reports.
    #[test]
    fn by_dir_aggregates_bytes_per_first_level_directory() {
        let dir = crate::fixtures::fixture_dir("scan-by-dir");
        let write = |path: &Path, bytes: usize| {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, vec![0u8; bytes]).unwrap();
        };
        write(&dir.join("big").join("nested").join("deep.bin"), 7);
        write(&dir.join("big").join("top.bin"), 3);
        write(&dir.join("small").join("x.bin"), 1);
        write(&dir.join("loose.bin"), 2);

        let report = scan(ScanOptions { root: Some(dir.display().to_string()), limit: Some(10), by_dir: true }).unwrap();
        let buckets: Vec<(&str, u64)> = report.dirs.iter().map(|entry| (entry.path.as_str(), entry.bytes)).collect();
        assert_eq!(buckets, vec![("big", 10), ("(root)", 2), ("small", 1)], "{report:#?}");
        assert_eq!(report.dirs.iter().map(|entry| entry.bytes).sum::<u64>(), report.total_bytes);

        let _ = fs::remove_dir_all(&dir);
    }

    /// Deep package and build trees (node_modules, cargo checkouts, toolchains)
    /// nest far beyond nine levels. A scan cap that low silently reported a
    /// fraction of the real size: a whole-volume scan showed 165 GB on a volume
    /// holding 363 GB. Every nested file must contribute to the total and to
    /// its first-level bucket.
    #[test]
    fn deeply_nested_files_count_toward_the_total() {
        let dir = crate::fixtures::fixture_dir("scan-deep");
        let mut deep = dir.join("top");
        for level in 0..12 {
            deep = deep.join(format!("d{level}"));
        }
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("deep.bin"), vec![0u8; 1024]).unwrap();

        let report = scan(ScanOptions { root: Some(dir.display().to_string()), limit: Some(10), by_dir: true }).unwrap();
        assert_eq!(report.total_bytes, 1024, "{report:#?}");
        assert_eq!(report.entries.len(), 1, "{report:#?}");
        let buckets: Vec<(&str, u64)> = report.dirs.iter().map(|entry| (entry.path.as_str(), entry.bytes)).collect();
        assert_eq!(buckets, vec![("top", 1024)], "{report:#?}");

        let _ = fs::remove_dir_all(&dir);
    }

    /// Classification reads whole path components, so a name that merely
    /// contains `cache` or `temp` is not misfiled.
    #[test]
    fn classify_matches_whole_components() {
        let root = Path::new("C:/work/project");
        assert_eq!(classify(Path::new("C:/work/project/mycachedata.json"), root), "file");
        assert_eq!(classify(Path::new("C:/work/project/attempts/plan.bin"), root), "file");
        assert_eq!(classify(Path::new("C:/work/project/cache/blob.bin"), root), "cache");
        assert_eq!(classify(Path::new("C:/work/project/.cache/blob.bin"), root), "cache");
        assert_eq!(classify(Path::new("C:/work/project/logs/run.log"), root), "log");
        assert_eq!(classify(Path::new("C:/work/project/tmp/blob.bin"), root), "temp");
        assert_eq!(classify(Path::new("C:/work/project/blob.bin"), Path::new("C:/Users/dev/AppData/Local/Temp")), "temp");
    }
}
