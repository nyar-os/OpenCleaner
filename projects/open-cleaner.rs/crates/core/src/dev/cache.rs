//! On-disk scan cache for the developer-artifact walk.
//!
//! A cached scan is only a shortcut for the project walk: it stores the
//! artifacts and anchors that a full walk found, together with the file record
//! numbers of every directory that walk listed. A later scan replays the USN
//! journal from the stored cursor and reuses the result only when no listed
//! directory — and no manifest entry inside one — changed in between. Every
//! cached artifact is measured again before it reaches the report, so a reused
//! scan never reports a stale size.

use std::{
    fs,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::{
    dev::{DevArtifact, rules::ManifestKind},
    locations::BaseDirs,
};

/// Bumped whenever the payload no longer means what an older file means.
pub(super) const VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanCache {
    pub version: u32,
    /// Volume label such as `C:`, the volume the cursor belongs to.
    pub volume: String,
    pub volume_serial: u32,
    pub journal_id: u64,
    /// Journal cursor observed *before* the walk. Replaying from here covers
    /// everything that happened while the walk and its measurements ran.
    pub cursor: u64,
    /// Normalized scan roots, sorted.
    pub roots: Vec<String>,
    pub max_depth: usize,
    pub include_global: bool,
    pub scanned_projects: usize,
    pub anchors: Vec<ManifestKind>,
    pub artifacts: Vec<DevArtifact>,
    pub warnings: Vec<String>,
    /// Sorted file record numbers of every directory the walk listed.
    pub dir_ids: Vec<u64>,
    /// Sorted file record numbers of the artifact directories themselves, so a
    /// renamed or removed level-2 cache is noticed even though its parent was
    /// never walked.
    pub artifact_ids: Vec<u64>,
}

/// One entry per volume. A machine whose workflow alternates between the
/// system volume and a workspace volume would otherwise lose the cache on
/// every switch: the first full-disk cleanup after a workspace scan reported
/// `volume-changed` and re-walked 148k directories for nothing.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CacheFile {
    pub version: u32,
    pub volumes: std::collections::BTreeMap<String, ScanCache>,
}

/// Normalized key: `c:` and `C:` are the same volume.
fn volume_key(volume: &str) -> String {
    volume.to_ascii_uppercase()
}

/// Location of the cache for these base directories.
pub fn path(dirs: &BaseDirs) -> Option<PathBuf> {
    dirs.local_app_data.as_ref().map(|dir| dir.join("open-cleaner").join("scan-cache.json"))
}

/// Read the cache entry for one volume. Any decode problem is a miss, never an
/// error: the file is a hint and the walk is the source of truth.
pub fn load(path: &Path, volume: &str) -> Option<ScanCache> {
    let text = fs::read_to_string(path).ok()?;
    let file: CacheFile = serde_json::from_str(&text).ok()?;
    (file.version == VERSION).then(|| file.volumes.get(&volume_key(volume)).cloned()).flatten()
}

/// Write the cache atomically: a crash leaves either the old file or none.
/// Entries for other volumes survive, so alternating scans stay warm.
///
/// Failures are deliberately silent. A cache that cannot be written costs one
/// walk on the next run, which is not worth failing a scan over.
pub fn store(path: &Path, cache: &ScanCache) -> bool {
    let Some(parent) = path.parent()
    else {
        return false;
    };
    if fs::create_dir_all(parent).is_err() {
        return false;
    }
    let mut file = fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<CacheFile>(&text).ok())
        .filter(|file| file.version == VERSION)
        .unwrap_or_default();
    file.version = VERSION;
    file.volumes.insert(volume_key(&cache.volume), cache.clone());
    let Ok(bytes) = serde_json::to_vec(&file)
    else {
        return false;
    };
    let temp = path.with_extension("json.tmp");
    if fs::write(&temp, bytes).is_err() {
        return false;
    }
    if fs::rename(&temp, path).is_err() {
        let _ = fs::remove_file(&temp);
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cache() -> ScanCache {
        ScanCache {
            version: VERSION,
            volume: "C:".to_string(),
            volume_serial: 0x1234,
            journal_id: 9,
            cursor: 512,
            roots: vec![r"c:\users\dev".to_string()],
            max_depth: 5,
            include_global: false,
            scanned_projects: 3,
            anchors: vec![ManifestKind::CargoToml, ManifestKind::PackageJson],
            artifacts: Vec::new(),
            warnings: vec!["cannot read x".to_string()],
            dir_ids: vec![10, 12, 14],
            artifact_ids: vec![20],
        }
    }

    #[test]
    fn a_stored_cache_loads_back_unchanged() {
        let dir = crate::fixtures::fixture_dir("cache-round-trip");
        let file = dir.join("open-cleaner").join("scan-cache.json");
        let expected = cache();

        assert!(store(&file, &expected));
        let loaded = load(&file, "C:").expect("cache must load");
        assert_eq!(loaded.version, VERSION);
        assert_eq!(loaded.volume, expected.volume);
        assert_eq!(loaded.volume_serial, expected.volume_serial);
        assert_eq!(loaded.journal_id, expected.journal_id);
        assert_eq!(loaded.cursor, expected.cursor);
        assert_eq!(loaded.roots, expected.roots);
        assert_eq!(loaded.max_depth, expected.max_depth);
        assert_eq!(loaded.scanned_projects, expected.scanned_projects);
        assert_eq!(loaded.anchors, expected.anchors);
        assert_eq!(loaded.warnings, expected.warnings);
        assert_eq!(loaded.dir_ids, expected.dir_ids);
        assert_eq!(loaded.artifact_ids, expected.artifact_ids);
        // No stray temporary file is left behind by the atomic write.
        assert!(!file.with_extension("json.tmp").exists());
        // Lookup is case-insensitive on the volume label.
        assert!(load(&file, "c:").is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    /// The cleanup workflow alternates between the system volume and a
    /// workspace volume; one entry per volume keeps both scans warm.
    #[test]
    fn entries_for_different_volumes_coexist() {
        let dir = crate::fixtures::fixture_dir("cache-multi-volume");
        let file = dir.join("scan-cache.json");
        let first = cache();
        let mut second = cache();
        second.volume = "E:".to_string();
        second.volume_serial = 0x9999;

        assert!(store(&file, &first));
        assert!(store(&file, &second));
        assert_eq!(load(&file, "C:").expect("c entry").volume_serial, first.volume_serial);
        assert_eq!(load(&file, "E:").expect("e entry").volume_serial, second.volume_serial);
        assert!(load(&file, "F:").is_none(), "an unscanned volume is a miss, not an error");

        // Rewriting one volume must not evict the other.
        let mut updated = first.clone();
        updated.cursor += 1;
        assert!(store(&file, &updated));
        assert_eq!(load(&file, "C:").expect("updated entry").cursor, updated.cursor);
        assert_eq!(load(&file, "E:").expect("e entry survives").cursor, second.cursor);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_older_payload_is_ignored() {
        let dir = crate::fixtures::fixture_dir("cache-version");
        let file = dir.join("scan-cache.json");
        // The single-object v1 layout predates the per-volume map.
        fs::write(&file, serde_json::to_vec(&cache()).unwrap()).unwrap();
        assert!(load(&file, "C:").is_none());
        fs::write(&file, br#"{"version":99,"volumes":{}}"#).unwrap();
        assert!(load(&file, "C:").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_corrupt_file_is_a_miss() {
        let dir = crate::fixtures::fixture_dir("cache-corrupt");
        let file = dir.join("scan-cache.json");
        fs::write(&file, b"{not json").unwrap();
        assert!(load(&file, "C:").is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
