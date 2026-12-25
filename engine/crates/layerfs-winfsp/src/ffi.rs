//! Minimal hand-written FFI for WinFsp's native file system API.
//!
//! Every structure layout and signature below follows WinFsp 2.2's
//! `inc/winfsp/winfsp.h` and `inc/winfsp/fsctl.h`. The interface has exactly
//! 64 entries (WinFsp asserts `sizeof(FSP_FILE_SYSTEM_INTERFACE) == 64 *
//! sizeof(pointer)`).
#![allow(non_snake_case, non_camel_case_types, dead_code)]

use std::ffi::c_void;

pub type NTSTATUS = i32;
pub type BOOLEAN = u8;
pub type ULONG = u32;
pub type UINT32 = u32;
pub type UINT64 = u64;
pub type UINT16 = u16;
pub type WCHAR = u16;
pub type PWSTR = *mut WCHAR;
pub type PCWSTR = *const WCHAR;
pub type SIZE_T = usize;
pub type PVOID = *mut c_void;
pub type PSECURITY_DESCRIPTOR = *mut c_void;

pub const STATUS_SUCCESS: NTSTATUS = 0;
pub const STATUS_NOT_IMPLEMENTED: NTSTATUS = 0xC000_0002u32 as i32;
pub const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000Du32 as i32;
pub const STATUS_ACCESS_DENIED: NTSTATUS = 0xC000_0022u32 as i32;
pub const STATUS_OBJECT_NAME_NOT_FOUND: NTSTATUS = 0xC000_0034u32 as i32;
pub const STATUS_OBJECT_NAME_COLLISION: NTSTATUS = 0xC000_0035u32 as i32;
pub const STATUS_OBJECT_PATH_NOT_FOUND: NTSTATUS = 0xC000_003Au32 as i32;
pub const STATUS_NOT_A_DIRECTORY: NTSTATUS = 0xC000_0103u32 as i32;
pub const STATUS_FILE_IS_A_DIRECTORY: NTSTATUS = 0xC000_00BAu32 as i32;
pub const STATUS_DIRECTORY_NOT_EMPTY: NTSTATUS = 0xC000_0101u32 as i32;
pub const STATUS_END_OF_FILE: NTSTATUS = 0xC000_0011u32 as i32;
pub const STATUS_DISK_FULL: NTSTATUS = 0xC000_007Fu32 as i32;
pub const STATUS_BUFFER_TOO_SMALL: NTSTATUS = 0xC000_0023u32 as i32;
pub const STATUS_NOT_SUPPORTED: NTSTATUS = 0xC000_00BBu32 as i32;
pub const STATUS_UNSUCCESSFUL: NTSTATUS = 0xC000_0001u32 as i32;
pub const STATUS_RETRY: NTSTATUS = 0xC000_022Du32 as i32;
pub const STATUS_TOO_MANY_LINKS: NTSTATUS = 0xC000_0264u32 as i32;
pub const STATUS_NO_MORE_FILES: NTSTATUS = 0x8000_0006u32 as i32;

pub const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
pub const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
pub const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;
pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
pub const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x0000_0020;
pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

pub const FILE_WRITE_DATA: u32 = 0x0000_0002;
pub const FILE_APPEND_DATA: u32 = 0x0000_0004;
pub const DELETE: u32 = 0x0001_0000;
pub const GENERIC_WRITE: u32 = 0x4000_0000;
pub const GENERIC_READ: u32 = 0x8000_0000;
pub const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
pub const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;

pub const FSP_CLEANUP_DELETE: u32 = 0x01;

/// `FSP_FSCTL_VOLUME_PARAMS` (504 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FSP_FSCTL_VOLUME_PARAMS {
    pub Version: UINT16,
    pub SectorSize: UINT16,
    pub SectorsPerAllocationUnit: UINT16,
    pub MaxComponentLength: UINT16,
    pub VolumeCreationTime: UINT64,
    pub VolumeSerialNumber: UINT32,
    pub TransactTimeout: UINT32,
    pub IrpTimeout: UINT32,
    pub IrpCapacity: UINT32,
    pub FileInfoTimeout: UINT32,
    pub Flags: UINT32,
    pub Prefix: [WCHAR; 192],
    pub FileSystemName: [WCHAR; 16],
    pub VolumeInfoTimeoutValid: UINT32,
    pub VolumeInfoTimeout: UINT32,
    pub DirInfoTimeout: UINT32,
    pub SecurityTimeout: UINT32,
    pub StreamInfoTimeout: UINT32,
    pub EaTimeout: UINT32,
    pub FsextControlCode: UINT32,
    pub Reserved32: [UINT32; 1],
    pub Reserved64: [UINT64; 2],
}

impl Default for FSP_FSCTL_VOLUME_PARAMS {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

// Flag bit positions in the shared `Flags` word (fsctl.h V0 field list).
pub const VOLUME_FLAG_CASE_SENSITIVE_SEARCH: u32 = 1 << 0;
pub const VOLUME_FLAG_CASE_PRESERVED_NAMES: u32 = 1 << 1;
pub const VOLUME_FLAG_UNICODE_ON_DISK: u32 = 1 << 2;
pub const VOLUME_FLAG_PERSISTENT_ACLS: u32 = 1 << 3;
pub const VOLUME_FLAG_REPARSE_POINTS: u32 = 1 << 4;
pub const VOLUME_FLAG_NAMED_STREAMS: u32 = 1 << 6;
pub const VOLUME_FLAG_HARD_LINKS: u32 = 1 << 7;
pub const VOLUME_FLAG_EXTENDED_ATTRIBUTES: u32 = 1 << 8;
pub const VOLUME_FLAG_READ_ONLY_VOLUME: u32 = 1 << 9;
pub const VOLUME_FLAG_SUPPORTS_POSIX_UNLINK_RENAME: u32 = 1 << 29;

/// `FSP_FSCTL_VOLUME_INFO` (88 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FSP_FSCTL_VOLUME_INFO {
    pub TotalSize: UINT64,
    pub FreeSize: UINT64,
    pub VolumeLabelLength: UINT16,
    pub VolumeLabel: [WCHAR; 32],
}

/// `FSP_FSCTL_FILE_INFO` (72 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FSP_FSCTL_FILE_INFO {
    pub FileAttributes: UINT32,
    pub ReparseTag: UINT32,
    pub AllocationSize: UINT64,
    pub FileSize: UINT64,
    pub CreationTime: UINT64,
    pub LastAccessTime: UINT64,
    pub LastWriteTime: UINT64,
    pub ChangeTime: UINT64,
    pub IndexNumber: UINT64,
    pub HardLinks: UINT32,
    pub EaSize: UINT32,
}

/// `FSP_FSCTL_DIR_INFO` (104 bytes header, then the file name).
#[repr(C)]
pub struct FSP_FSCTL_DIR_INFO {
    pub Size: UINT16,
    pub FileInfo: FSP_FSCTL_FILE_INFO,
    pub DUMMYUNIONNAME: [u8; 24],
}

const _: () = assert!(std::mem::size_of::<FSP_FSCTL_VOLUME_PARAMS>() == 504);
const _: () = assert!(std::mem::size_of::<FSP_FSCTL_VOLUME_INFO>() == 88);
const _: () = assert!(std::mem::size_of::<FSP_FSCTL_FILE_INFO>() == 72);
const _: () = assert!(std::mem::size_of::<FSP_FSCTL_DIR_INFO>() == 104);
const _: () = assert!(std::mem::size_of::<FSP_FSCTL_DIR_INFO>() % 8 == 0);

/// Opaque WinFsp file system handle.
#[repr(C)]
pub struct FSP_FILE_SYSTEM {
    _private: [u8; 0],
}

pub type FileContext = PVOID;

type FnGeneric = Option<unsafe extern "system" fn()>;
type FnGetVolumeInfo =
    Option<unsafe extern "system" fn(*mut FSP_FILE_SYSTEM, *mut FSP_FSCTL_VOLUME_INFO) -> NTSTATUS>;
type FnSetVolumeLabel = Option<
    unsafe extern "system" fn(
        *mut FSP_FILE_SYSTEM,
        PWSTR,
        *mut FSP_FSCTL_VOLUME_INFO,
    ) -> NTSTATUS,
>;
type FnGetSecurityByName = Option<
    unsafe extern "system" fn(
        *mut FSP_FILE_SYSTEM,
        PWSTR,
        *mut UINT32,
        PSECURITY_DESCRIPTOR,
        *mut SIZE_T,
    ) -> NTSTATUS,
>;
type FnCreate = Option<
    unsafe extern "system" fn(
        *mut FSP_FILE_SYSTEM,
        PWSTR,
        UINT32,
        UINT32,
        UINT32,
        PSECURITY_DESCRIPTOR,
        UINT64,
        *mut PVOID,
        *mut FSP_FSCTL_FILE_INFO,
    ) -> NTSTATUS,
>;
type FnOpen = Option<
    unsafe extern "system" fn(
        *mut FSP_FILE_SYSTEM,
        PWSTR,
        UINT32,
        UINT32,
        *mut PVOID,
        *mut FSP_FSCTL_FILE_INFO,
    ) -> NTSTATUS,
>;
type FnOverwrite = Option<
    unsafe extern "system" fn(
        *mut FSP_FILE_SYSTEM,
        PVOID,
        UINT32,
        BOOLEAN,
        UINT64,
        *mut FSP_FSCTL_FILE_INFO,
    ) -> NTSTATUS,
>;
type FnCleanup =
    Option<unsafe extern "system" fn(*mut FSP_FILE_SYSTEM, PVOID, PWSTR, ULONG)>;
type FnClose = Option<unsafe extern "system" fn(*mut FSP_FILE_SYSTEM, PVOID)>;
type FnRead = Option<
    unsafe extern "system" fn(
        *mut FSP_FILE_SYSTEM,
        PVOID,
        PVOID,
        UINT64,
        ULONG,
        *mut ULONG,
    ) -> NTSTATUS,
>;
type FnWrite = Option<
    unsafe extern "system" fn(
        *mut FSP_FILE_SYSTEM,
        PVOID,
        PVOID,
        UINT64,
        ULONG,
        BOOLEAN,
        BOOLEAN,
        *mut ULONG,
        *mut FSP_FSCTL_FILE_INFO,
    ) -> NTSTATUS,
>;
type FnFlush = Option<
    unsafe extern "system" fn(*mut FSP_FILE_SYSTEM, PVOID, *mut FSP_FSCTL_FILE_INFO) -> NTSTATUS,
>;
type FnGetFileInfo = Option<
    unsafe extern "system" fn(*mut FSP_FILE_SYSTEM, PVOID, *mut FSP_FSCTL_FILE_INFO) -> NTSTATUS,
>;
type FnSetBasicInfo = Option<
    unsafe extern "system" fn(
        *mut FSP_FILE_SYSTEM,
        PVOID,
        UINT32,
        UINT64,
        UINT64,
        UINT64,
        UINT64,
        *mut FSP_FSCTL_FILE_INFO,
    ) -> NTSTATUS,
>;
type FnSetFileSize = Option<
    unsafe extern "system" fn(
        *mut FSP_FILE_SYSTEM,
        PVOID,
        UINT64,
        BOOLEAN,
        *mut FSP_FSCTL_FILE_INFO,
    ) -> NTSTATUS,
>;
type FnCanDelete =
    Option<unsafe extern "system" fn(*mut FSP_FILE_SYSTEM, PVOID, PWSTR) -> NTSTATUS>;
type FnRename = Option<
    unsafe extern "system" fn(*mut FSP_FILE_SYSTEM, PVOID, PWSTR, PWSTR, BOOLEAN) -> NTSTATUS,
>;
type FnGetSecurity = Option<
    unsafe extern "system" fn(*mut FSP_FILE_SYSTEM, PVOID, PSECURITY_DESCRIPTOR, *mut SIZE_T) -> NTSTATUS,
>;
type FnSetSecurity = Option<
    unsafe extern "system" fn(*mut FSP_FILE_SYSTEM, PVOID, ULONG, PSECURITY_DESCRIPTOR) -> NTSTATUS,
>;
type FnReadDirectory = Option<
    unsafe extern "system" fn(
        *mut FSP_FILE_SYSTEM,
        PVOID,
        PWSTR,
        PWSTR,
        PVOID,
        ULONG,
        *mut ULONG,
    ) -> NTSTATUS,
>;
type FnSetDelete =
    Option<unsafe extern "system" fn(*mut FSP_FILE_SYSTEM, PVOID, PWSTR, BOOLEAN) -> NTSTATUS>;

/// `FSP_FILE_SYSTEM_INTERFACE`, 64 pointer-sized entries.
#[repr(C)]
pub struct FSP_FILE_SYSTEM_INTERFACE {
    pub GetVolumeInfo: FnGetVolumeInfo,
    pub SetVolumeLabel: FnSetVolumeLabel,
    pub GetSecurityByName: FnGetSecurityByName,
    pub Create: FnCreate,
    pub Open: FnOpen,
    pub Overwrite: FnOverwrite,
    pub Cleanup: FnCleanup,
    pub Close: FnClose,
    pub Read: FnRead,
    pub Write: FnWrite,
    pub Flush: FnFlush,
    pub GetFileInfo: FnGetFileInfo,
    pub SetBasicInfo: FnSetBasicInfo,
    pub SetFileSize: FnSetFileSize,
    pub CanDelete: FnCanDelete,
    pub Rename: FnRename,
    pub GetSecurity: FnGetSecurity,
    pub SetSecurity: FnSetSecurity,
    pub ReadDirectory: FnReadDirectory,
    pub ResolveReparsePoints: FnGeneric,
    pub GetReparsePoint: FnGeneric,
    pub SetReparsePoint: FnGeneric,
    pub DeleteReparsePoint: FnGeneric,
    pub GetStreamInfo: FnGeneric,
    pub GetDirInfoByName: FnGeneric,
    pub Control: FnGeneric,
    pub SetDelete: FnSetDelete,
    pub CreateEx: FnGeneric,
    pub OverwriteEx: FnGeneric,
    pub GetEa: FnGeneric,
    pub SetEa: FnGeneric,
    pub Obsolete0: FnGeneric,
    pub DispatcherStopped: FnGeneric,
    pub Reserved: [FnGeneric; 31],
}

const _: () = assert!(std::mem::size_of::<FSP_FILE_SYSTEM_INTERFACE>() == 64 * std::mem::size_of::<usize>());

type FspFileSystemCreateFn = unsafe extern "system" fn(
    PWSTR,
    *const FSP_FSCTL_VOLUME_PARAMS,
    *const FSP_FILE_SYSTEM_INTERFACE,
    *mut *mut FSP_FILE_SYSTEM,
) -> NTSTATUS;
type FspFileSystemSetMountPointFn =
    unsafe extern "system" fn(*mut FSP_FILE_SYSTEM, PWSTR) -> NTSTATUS;
type FspFileSystemStartDispatcherFn =
    unsafe extern "system" fn(*mut FSP_FILE_SYSTEM, ULONG) -> NTSTATUS;
type FspFileSystemStopDispatcherFn = unsafe extern "system" fn(*mut FSP_FILE_SYSTEM);
type FspFileSystemRemoveMountPointFn = unsafe extern "system" fn(*mut FSP_FILE_SYSTEM);
type FspFileSystemDeleteFn = unsafe extern "system" fn(*mut FSP_FILE_SYSTEM);
type FspFileSystemAddDirInfoFn =
    unsafe extern "system" fn(*mut FSP_FSCTL_DIR_INFO, PVOID, ULONG, *mut ULONG) -> BOOLEAN;

pub struct WinFsp {
    _handle: isize,
    pub create: FspFileSystemCreateFn,
    pub set_mount_point: FspFileSystemSetMountPointFn,
    pub start_dispatcher: FspFileSystemStartDispatcherFn,
    pub stop_dispatcher: FspFileSystemStopDispatcherFn,
    pub remove_mount_point: FspFileSystemRemoveMountPointFn,
    pub delete: FspFileSystemDeleteFn,
    pub add_dir_info: FspFileSystemAddDirInfoFn,
}

unsafe extern "system" {
    fn LoadLibraryW(name: PCWSTR) -> isize;
    fn GetProcAddress(module: isize, name: *const u8) -> *mut c_void;
}

fn wide(value: &str) -> Vec<WCHAR> {
    value.encode_utf16().chain(Some(0)).collect()
}

impl WinFsp {
    /// Loads `winfsp-x64.dll` from the application directory, the PATH, the
    /// standard install directory, or the path in `WINFSP_DLL`.
    pub fn load() -> Result<Self, String> {
        let mut candidates = vec!["winfsp-x64.dll".to_string()];
        if let Ok(path) = std::env::var("WINFSP_DLL") {
            candidates.push(path);
        }
        candidates.push(r"C:\Program Files (x86)\WinFsp\bin\winfsp-x64.dll".to_string());
        candidates.push(r"C:\Program Files\WinFsp\bin\winfsp-x64.dll".to_string());
        let mut handle = 0;
        for candidate in &candidates {
            let w = wide(candidate);
            handle = unsafe { LoadLibraryW(w.as_ptr()) };
            if handle != 0 {
                break;
            }
        }
        if handle == 0 {
            return Err("cannot load winfsp-x64.dll; is WinFsp installed?".to_string());
        }
        unsafe fn sym(handle: isize, name: &str) -> Result<*mut c_void, String> {
            let c = std::ffi::CString::new(name).unwrap();
            let p = GetProcAddress(handle, c.as_ptr() as *const u8);
            if p.is_null() {
                Err(format!("winfsp-x64.dll has no export {name}"))
            } else {
                Ok(p)
            }
        }
        unsafe {
            Ok(Self {
                _handle: handle,
                create: std::mem::transmute(sym(handle, "FspFileSystemCreate")?),
                set_mount_point: std::mem::transmute(sym(handle, "FspFileSystemSetMountPoint")?),
                start_dispatcher: std::mem::transmute(sym(handle, "FspFileSystemStartDispatcher")?),
                stop_dispatcher: std::mem::transmute(sym(handle, "FspFileSystemStopDispatcher")?),
                remove_mount_point: std::mem::transmute(sym(handle, "FspFileSystemRemoveMountPoint")?),
                delete: std::mem::transmute(sym(handle, "FspFileSystemDelete")?),
                add_dir_info: std::mem::transmute(sym(handle, "FspFileSystemAddDirInfo")?),
            })
        }
    }
}


static API: std::sync::OnceLock<Result<WinFsp, String>> = std::sync::OnceLock::new();

/// The process-wide WinFsp dynamic library handle.
pub fn winfsp_api() -> Result<&'static WinFsp, String> {
    API.get_or_init(WinFsp::load).as_ref().map_err(|e| e.clone())
}
