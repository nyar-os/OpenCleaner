//! Windows USN change journal access.
//!
//! The journal is only an accelerator for the developer-artifact cache: it
//! answers "did anything change under the scanned roots since the last scan?".
//! Opening the volume requires elevation, so every entry point reports
//! unavailability as `None` and the caller keeps walking normally. Nothing here
//! is ever used as proof for a deletion; a stale cache only costs a re-walk.

use std::path::Path;

use serde::Serialize;

/// `FSCTL_QUERY_USN_JOURNAL`.
const FSCTL_QUERY_USN_JOURNAL: u32 = 0x0009_00F4;
/// `FSCTL_READ_USN_JOURNAL`.
const FSCTL_READ_USN_JOURNAL: u32 = 0x0009_00BB;

/// Journal state reported by `FSCTL_QUERY_USN_JOURNAL`.
#[derive(Debug, Clone, Copy, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct State {
    /// Journal id required when reading.
    pub id: u64,
    /// Oldest USN still available.
    pub first_usn: u64,
    /// Next USN the volume will write.
    pub next_usn: u64,
}

/// `USN_REASON_FILE_DELETE`.
pub const REASON_FILE_DELETE: u32 = 0x0000_0200;
/// `USN_REASON_RENAME_OLD_NAME`.
pub const REASON_RENAME_OLD_NAME: u32 = 0x0000_1000;
/// `FILE_ATTRIBUTE_DIRECTORY`.
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;

/// One parsed `USN_RECORD_V2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// File record number (the low 48 bits of the file reference).
    pub frn: u64,
    /// Parent file record number.
    pub parent_frn: u64,
    /// USN reason flags.
    pub reason: u32,
    /// File attributes.
    pub attributes: u32,
    /// File name at the time of the change.
    pub name: String,
}

impl Record {
    /// Whether the record describes a directory.
    pub const fn is_directory(&self) -> bool {
        self.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
    }

    /// Whether the record removes the entry or its previous name.
    pub const fn removes(&self) -> bool {
        self.reason & (REASON_FILE_DELETE | REASON_RENAME_OLD_NAME) != 0
    }
}

/// Parse a journal page: an eight-byte next-start cursor followed by
/// `USN_RECORD_V2` entries. A truncated trailing record ends the page instead
/// of failing it.
pub fn parse_page(bytes: &[u8]) -> Option<(u64, Vec<Record>)> {
    if bytes.len() < 8 {
        return None;
    }
    let next = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
    let mut records = Vec::new();
    let mut offset = 8usize;
    while offset + 60 <= bytes.len() {
        let length = read_u32(bytes, offset) as usize;
        if length == 0 || offset + length > bytes.len() {
            break;
        }
        if read_u16(bytes, offset + 4) == 2 {
            records.push(parse_record(bytes, offset, length)?);
        }
        offset += length;
    }
    Some((next, records))
}

fn parse_record(bytes: &[u8], offset: usize, length: usize) -> Option<Record> {
    let file_reference = read_u64(bytes, offset + 8);
    let parent_reference = read_u64(bytes, offset + 16);
    // `FileNameLength` counts bytes, not characters.
    let name_bytes = read_u16(bytes, offset + 56) as usize;
    let name_offset = read_u16(bytes, offset + 58) as usize;
    if name_bytes == 0 || name_offset + name_bytes > length {
        return None;
    }
    let mut units = Vec::with_capacity(name_bytes / 2);
    for index in 0..name_bytes / 2 {
        let position = offset + name_offset + index * 2;
        units.push(u16::from_le_bytes([bytes[position], bytes[position + 1]]));
    }
    Some(Record {
        frn: file_reference & 0x0000_FFFF_FFFF_FFFF,
        parent_frn: parent_reference & 0x0000_FFFF_FFFF_FFFF,
        reason: read_u32(bytes, offset + 40),
        attributes: read_u32(bytes, offset + 52),
        name: String::from_utf16_lossy(&units),
    })
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]])
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    let mut value = [0u8; 8];
    value.copy_from_slice(&bytes[offset..offset + 8]);
    u64::from_le_bytes(value)
}

/// Bytes requested per read page. A page costs one control call and one
/// allocation; larger pages are only useful for a journal that is far behind.
const PAGE_BYTES: u32 = 1 << 20;
/// Bound on pages replayed in one verification. A cache older than this much
/// journal traffic is not worth replaying: the walk is cheaper.
const MAX_PAGES: usize = 256;
/// Bound on records replayed for the same reason.
const MAX_RECORDS: usize = 4_000_000;

/// `READ_USN_JOURNAL_DATA_V1` is 44 bytes; the driver rejects a short input,
/// so the buffer carries the trailing padding too.
const READ_INPUT_SIZE: usize = 48;

/// Build the `READ_USN_JOURNAL_DATA_V1` input buffer. Both version bounds are
/// `2` because only `USN_RECORD_V2` is parsed.
fn build_read_input(journal_id: u64, start_usn: u64) -> [u8; READ_INPUT_SIZE] {
    let mut input = [0u8; READ_INPUT_SIZE];
    input[0..8].copy_from_slice(&start_usn.to_le_bytes());
    // ReasonMask: every change. ReturnOnlyOnClose: every record, not only closes.
    input[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    input[12..16].copy_from_slice(&0u32.to_le_bytes());
    // Timeout and BytesToWaitFor stay zero so the call returns immediately.
    input[16..24].copy_from_slice(&0i64.to_le_bytes());
    input[24..32].copy_from_slice(&0u64.to_le_bytes());
    input[32..40].copy_from_slice(&journal_id.to_le_bytes());
    input[40..42].copy_from_slice(&2u16.to_le_bytes());
    input[42..44].copy_from_slice(&2u16.to_le_bytes());
    input
}

/// An open change journal on one volume.
pub struct Journal {
    #[cfg(windows)]
    handle: win::Handle,
    state: State,
}

impl Journal {
    /// Open the change journal of a volume such as `C:`.
    ///
    /// Returns `None` when the volume cannot be opened (no elevation), is not
    /// NTFS, or has no active journal. That is a normal state, not an error.
    pub fn open(volume: &str) -> Option<Self> {
        #[cfg(windows)]
        {
            let handle = win::open_volume(volume)?;
            let state = win::query_state(handle)?;
            Some(Self { handle, state })
        }
        #[cfg(not(windows))]
        {
            let _ = volume;
            None
        }
    }

    /// Journal state as of the last query.
    pub fn state(&self) -> State {
        self.state
    }

    /// Replay every record written after `cursor`, calling `visit` for each.
    ///
    /// Returns the cursor the replay reached once the journal is exhausted, or
    /// `None` when the journal could not be read or the batch bound was hit.
    /// `visit` returning `false` stops the replay early; the returned cursor is
    /// then the start of the page that was interrupted.
    pub fn replay(&mut self, cursor: u64, mut visit: impl FnMut(&Record) -> bool) -> Option<u64> {
        #[cfg(windows)]
        {
            let mut start = cursor;
            let mut seen = 0usize;
            for _ in 0..MAX_PAGES {
                let (next, records) = win::read_page(self.handle, self.state.id, start)?;
                seen += records.len();
                if seen > MAX_RECORDS {
                    return None;
                }
                if records.iter().any(|record| !visit(record)) {
                    return Some(start);
                }
                if next <= start {
                    return Some(next);
                }
                start = next;
            }
            None
        }
        #[cfg(not(windows))]
        {
            let _ = (cursor, &mut visit);
            None
        }
    }
}

/// Volume serial number, used to prove a cache still describes the same volume.
#[cfg(windows)]
pub fn volume_serial(volume: &str) -> Option<u32> {
    win::volume_serial(volume)
}

/// Volume serial number. Always unavailable off Windows.
#[cfg(not(windows))]
pub fn volume_serial(volume: &str) -> Option<u32> {
    let _ = volume;
    None
}

/// 48-bit file record number of one directory or file.
///
/// The id matches the `frn` in a USN record, so a cached directory set can be
/// compared with journal traffic. Off Windows, or when the path cannot be
/// opened for attribute access, the answer is `None`.
pub fn file_id(path: &Path) -> Option<u64> {
    #[cfg(windows)]
    {
        win::file_id(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

#[cfg(windows)]
mod win {
    use std::{ffi::c_void, os::windows::ffi::OsStrExt, path::Path};

    use super::{PAGE_BYTES, Record, State, build_read_input, parse_page};

    pub type Handle = isize;

    const INVALID_HANDLE_VALUE: Handle = -1;
    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_SHARE_DELETE: u32 = 0x0000_0004;
    const OPEN_EXISTING: u32 = 3;
    /// Required to open a directory handle.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

    /// `FILETIME` and friends as they appear in `BY_HANDLE_FILE_INFORMATION`.
    #[repr(C)]
    #[derive(Default)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_low: u32,
        creation_high: u32,
        access_low: u32,
        access_high: u32,
        write_low: u32,
        write_high: u32,
        volume_serial: u32,
        size_high: u32,
        size_low: u32,
        links: u32,
        index_high: u32,
        index_low: u32,
    }

    // The same Win32 entry points are declared by other crates in the build
    // with their own pointer types. Both declarations call the same export.
    #[allow(clashing_extern_declarations)]
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *mut c_void,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: Handle,
        ) -> Handle;
        fn DeviceIoControl(
            handle: Handle,
            code: u32,
            in_buffer: *const c_void,
            in_size: u32,
            out_buffer: *mut c_void,
            out_size: u32,
            bytes_returned: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn GetFileInformationByHandle(handle: Handle, information: *mut ByHandleFileInformation) -> i32;
        fn GetVolumeInformationW(
            root: *const u16,
            volume_name: *mut u16,
            volume_name_size: u32,
            serial: *mut u32,
            max_component_length: *mut u32,
            flags: *mut u32,
            file_system_name: *mut u16,
            file_system_name_size: u32,
        ) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }

    /// Open `\\.\C:` for journal control.
    pub fn open_volume(volume: &str) -> Option<Handle> {
        let device = if volume.starts_with("\\\\") { volume.to_string() } else { format!("\\\\.\\{}", volume.trim_end_matches(['\\', '/'])) };
        let wide = encode(&device);
        // SAFETY: the wide string outlives the call and every other argument is null or a plain integer.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                0,
                0,
            )
        };
        (handle != INVALID_HANDLE_VALUE).then_some(handle)
    }

    /// `FSCTL_QUERY_USN_JOURNAL`.
    pub fn query_state(handle: Handle) -> Option<State> {
        let output = control(handle, super::FSCTL_QUERY_USN_JOURNAL, &[], 64)?;
        if output.len() < 24 {
            return None;
        }
        Some(State {
            id: u64::from_le_bytes(output[0..8].try_into().ok()?),
            first_usn: u64::from_le_bytes(output[8..16].try_into().ok()?),
            next_usn: u64::from_le_bytes(output[16..24].try_into().ok()?),
        })
    }

    /// `FSCTL_READ_USN_JOURNAL`, one page at a time.
    pub fn read_page(handle: Handle, journal_id: u64, start: u64) -> Option<(u64, Vec<Record>)> {
        let input = build_read_input(journal_id, start);
        let output = control(handle, super::FSCTL_READ_USN_JOURNAL, &input, PAGE_BYTES.saturating_add(8))?;
        parse_page(&output)
    }

    fn control(handle: Handle, code: u32, input: &[u8], output_len: u32) -> Option<Vec<u8>> {
        let mut output = vec![0u8; output_len as usize];
        let mut returned = 0u32;
        // SAFETY: both buffers are valid for their stated lengths for the duration of the call.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                code,
                input.as_ptr().cast(),
                input.len() as u32,
                output.as_mut_ptr().cast(),
                output_len,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return None;
        }
        output.truncate(returned as usize);
        Some(output)
    }

    pub fn volume_serial(volume: &str) -> Option<u32> {
        let root = format!("{}\\", volume.trim_end_matches(['\\', '/']));
        let wide = encode(&root);
        let mut serial = 0u32;
        // SAFETY: only `lpVolumeSerialNumber` is written; every buffer pointer is null with size zero.
        let ok = unsafe {
            GetVolumeInformationW(
                wide.as_ptr(),
                std::ptr::null_mut(),
                0,
                &mut serial,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
            )
        };
        (ok != 0).then_some(serial)
    }

    pub fn file_id(path: &Path) -> Option<u64> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        // SAFETY: the wide string outlives the call; no access rights are requested,
        // because file attributes need none.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                0,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut information = ByHandleFileInformation::default();
        // SAFETY: the out parameter is a valid stack slot owned by this frame.
        let ok = unsafe { GetFileInformationByHandle(handle, &mut information) };
        // SAFETY: the handle is owned by this frame and closed exactly once.
        unsafe {
            CloseHandle(handle);
        }
        (ok != 0).then(|| ((u64::from(information.index_high) << 32) | u64::from(information.index_low)) & 0x0000_FFFF_FFFF_FFFF)
    }

    fn encode(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn close(handle: Handle) {
        // SAFETY: the caller owns the handle and closes it exactly once.
        unsafe {
            CloseHandle(handle);
        }
    }
}

#[cfg(windows)]
impl Drop for Journal {
    fn drop(&mut self) {
        win::close(self.handle);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(usn: u64, frn: u64, parent_frn: u64, attributes: u32, name: &str, reason: u32) -> Vec<u8> {
        let name_bytes = name.len() * 2;
        let length = 60 + name_bytes;
        let mut bytes = vec![0u8; length];
        bytes[0..4].copy_from_slice(&(length as u32).to_le_bytes());
        bytes[4..6].copy_from_slice(&2u16.to_le_bytes());
        bytes[8..16].copy_from_slice(&(frn | (7u64 << 48)).to_le_bytes());
        bytes[16..24].copy_from_slice(&parent_frn.to_le_bytes());
        bytes[24..32].copy_from_slice(&usn.to_le_bytes());
        bytes[40..44].copy_from_slice(&reason.to_le_bytes());
        bytes[52..56].copy_from_slice(&attributes.to_le_bytes());
        bytes[56..58].copy_from_slice(&(name_bytes as u16).to_le_bytes());
        bytes[58..60].copy_from_slice(&60u16.to_le_bytes());
        for (index, byte) in name.encode_utf16().enumerate() {
            bytes[60 + index * 2..60 + index * 2 + 2].copy_from_slice(&byte.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn page_decodes_v2_records_and_masks_the_sequence() {
        let mut page = vec![0u8; 8];
        page[0..8].copy_from_slice(&101u64.to_le_bytes());
        page.extend(record(100, 9, 5, 0x10, "project", 0x100));
        page.extend(record(101, 11, 9, 0x0, "Cargo.toml", 0x200));

        let (next, records) = parse_page(&page).unwrap();
        assert_eq!(next, 101);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].frn, 9);
        assert_eq!(records[0].parent_frn, 5);
        assert!(records[0].is_directory());
        assert_eq!(records[0].name, "project");
        assert_eq!(records[1].name, "Cargo.toml");
        assert!(records[1].removes());
        assert!(!records[1].is_directory());
    }

    #[test]
    fn page_stops_at_a_truncated_record() {
        let mut page = vec![0u8; 8];
        page.extend(record(1, 2, 3, 0, "one.txt", 0x100));
        page.truncate(page.len() - 3);
        let (_, records) = parse_page(&page).unwrap();
        assert!(records.is_empty());
    }

    #[test]
    fn read_input_matches_read_usn_journal_data_v1() {
        let input = build_read_input(0x0123_4567_89AB_CDEF, 0x1_0000_0000);
        assert_eq!(input.len(), 48);
        assert_eq!(u64::from_le_bytes(input[0..8].try_into().unwrap()), 0x1_0000_0000);
        assert_eq!(u32::from_le_bytes(input[8..12].try_into().unwrap()), u32::MAX);
        assert_eq!(u64::from_le_bytes(input[32..40].try_into().unwrap()), 0x0123_4567_89AB_CDEF);
    }

    /// The cache compares directory ids from `GetFileInformationByHandle` with
    /// `frn` values from the journal, so the two must be the same number.
    /// Skipped when the journal cannot be read (no elevation, non-NTFS, or no
    /// active journal), which is exactly the state in which no cache is used.
    #[test]
    fn directory_ids_match_journal_frns() {
        let dir = crate::fixtures::fixture_dir("usn-frns");
        let volume = crate::platform::volume_of(&dir).expect("fixture has a volume");
        let Some(mut journal) = Journal::open(&volume)
        else {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        };
        // Everything recorded from here on is newer than the cursor.
        let cursor = journal.state().next_usn;
        let sub = dir.join("probe-sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(dir.join("marker.txt"), b"x").unwrap();

        let dir_id = file_id(&dir).expect("a readable directory has a file id");
        let sub_id = file_id(&sub).expect("a readable directory has a file id");
        let mut child_seen = false;
        let mut self_seen = false;
        for _ in 0..40 {
            child_seen = false;
            self_seen = false;
            let _ = journal.replay(cursor, |record| {
                // A child of the fixture must name the fixture's file id as its
                // parent, and the new subdirectory must carry its own id.
                child_seen |= record.parent_frn == dir_id && record.name == "marker.txt";
                self_seen |= record.frn == sub_id && record.is_directory();
                !(child_seen && self_seen)
            });
            if child_seen && self_seen {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert!(child_seen, "a child record must name the directory id as its parent");
        assert!(self_seen, "a directory record must carry the directory's own file id");
    }
}
