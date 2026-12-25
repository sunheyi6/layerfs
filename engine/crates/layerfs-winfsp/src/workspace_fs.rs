//! WinFsp file system backed by one LayerFS Workspace over the layerfs-vfs ports.
#![cfg(windows)]
use crate::ffi::*;
use crate::spike::{block_on, Bound};
use layerfs_content::filesystem::PathName;
use layerfs_content::object::inode_leaf::InodeKind;
use layerfs_overlay::{READ_WINDOW, WRITE_WINDOW};
use layerfs_vfs::ports::mount::{Fence, RequestServices, ServiceError};
use layerfs_vfs::requests::create as create_ops;
use layerfs_vfs::requests::remove as remove_ops;
use layerfs_vfs::requests::rename as rename_ops;
use layerfs_vfs::requests::write::{self as write_ops, AttributeChange, Stamp};
use layerfs_vfs::requests::{
    Declined, DirectoryStep, DirectoryStream, KernelData, KernelMutation, KernelRead,
    MutationInput, MutationRequest, ReadDataInput,
};
use layerfs_vfs::{KernelReadOperation, Position, Refusal, Time, ViewStat};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const WINDOWS_EPOCH_DIFF: i64 = 116_444_736_000_000_000; // 100ns ticks 1601 -> 1970

#[derive(Debug)]
pub enum FsError {
    Refusal(Refusal),
    Declined(Declined),
    Status(NTSTATUS),
    Service(String),
}

impl FsError {
    fn service(e: ServiceError) -> Self {
        FsError::Service(e.to_string())
    }
    fn read_failure(e: layerfs_vfs::requests::ReadFailure) -> Self {
        FsError::Service(e.to_string())
    }
    fn mutation_failure(e: layerfs_vfs::requests::MutationFailure) -> Self {
        FsError::Service(e.to_string())
    }
    fn directory_failure(e: layerfs_vfs::requests::DirectoryFailure) -> Self {
        FsError::Service(e.to_string())
    }
}

impl From<Refusal> for FsError {
    fn from(value: Refusal) -> Self {
        FsError::Refusal(value)
    }
}

impl From<Declined> for FsError {
    fn from(value: Declined) -> Self {
        FsError::Declined(value)
    }
}

fn refusal_status(value: Refusal) -> NTSTATUS {
    match value {
        Refusal::Exists => STATUS_OBJECT_NAME_COLLISION,
        Refusal::Missing => STATUS_OBJECT_NAME_NOT_FOUND,
        Refusal::NotDirectory => STATUS_NOT_A_DIRECTORY,
        Refusal::IsDirectory => STATUS_FILE_IS_A_DIRECTORY,
        Refusal::NotEmpty => STATUS_DIRECTORY_NOT_EMPTY,
        Refusal::NotPermitted => STATUS_ACCESS_DENIED,
        Refusal::Unsupported => STATUS_NOT_SUPPORTED,
        Refusal::Invalid | Refusal::AncestryRequired | Refusal::AncestryMismatch => {
            STATUS_INVALID_PARAMETER
        }
        Refusal::TooManyLinks => STATUS_TOO_MANY_LINKS,
        Refusal::TooLarge => STATUS_INVALID_PARAMETER,
    }
}

fn declined_status(value: Declined) -> NTSTATUS {
    match value {
        Declined::Refused(r) => refusal_status(r),
        Declined::NoSpace => STATUS_DISK_FULL,
        Declined::Contended => STATUS_RETRY,
        Declined::TargetTooLong => STATUS_INVALID_PARAMETER,
    }
}

impl FsError {
    fn status(&self) -> NTSTATUS {
        match self {
            FsError::Refusal(r) => refusal_status(*r),
            FsError::Declined(d) => declined_status(*d),
            FsError::Status(s) => *s,
            FsError::Service(_) => STATUS_UNSUCCESSFUL,
        }
    }
}

fn unix_to_filetime(seconds: i64, nanos: u32) -> u64 {
    let ticks = (seconds as i128 + 11_644_473_600i128) * 10_000_000i128
        + (nanos as i128) / 100i128;
    ticks.clamp(0, u64::MAX as i128) as u64
}

fn filetime_to_time(ft: u64) -> Option<Time> {
    let ticks = ft as i128 - WINDOWS_EPOCH_DIFF as i128;
    let mut seconds = ticks.div_euclid(10_000_000);
    let rem = ticks.rem_euclid(10_000_000) as u32;
    let mut nanoseconds = rem * 100;
    if nanoseconds >= 1_000_000_000 {
        seconds += 1;
        nanoseconds -= 1_000_000_000;
    }
    Some(Time {
        seconds: i64::try_from(seconds).ok()?,
        nanoseconds,
    })
}

fn file_info_of(stat: &ViewStat) -> FSP_FSCTL_FILE_INFO {
    let dir = stat.kind == InodeKind::Directory;
    let mut attrs = if dir {
        FILE_ATTRIBUTE_DIRECTORY
    } else {
        FILE_ATTRIBUTE_ARCHIVE
    };
    if stat.metadata.mode & 0o200 == 0 {
        attrs |= FILE_ATTRIBUTE_READONLY;
    }
    let time = unix_to_filetime(
        stat.metadata.mtime_seconds,
        stat.metadata.mtime_nanoseconds,
    );
    FSP_FSCTL_FILE_INFO {
        FileAttributes: attrs,
        ReparseTag: 0,
        AllocationSize: ((stat.logical_len + 4095) / 4096) * 4096,
        FileSize: if dir { 0 } else { stat.logical_len },
        CreationTime: time,
        LastAccessTime: time,
        LastWriteTime: time,
        ChangeTime: time,
        IndexNumber: stat.serial,
        HardLinks: 0,
        EaSize: 0,
    }
}

struct FsHandle {
    path: String,
    serial: u64,
    is_dir: bool,
    writable: bool,
    open_handle: Option<u64>,
    dir_handle: Option<u64>,
}

struct FsInner {
    bound: Bound,
    paths: Mutex<HashMap<String, u64>>,
    seq: AtomicU64,
}

impl FsInner {
    fn next_request(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }
    fn services(&self) -> Result<std::sync::Arc<dyn RequestServices>, FsError> {
        self.bound
            .services
            .request(&self.bound.fence)
            .map_err(FsError::service)
    }
    fn now(&self) -> Result<Time, FsError> {
        write_ops::time(SystemTime::now()).ok_or(FsError::Status(STATUS_INVALID_PARAMETER))
    }
    fn stat(&self, serial: u64) -> Result<ViewStat, FsError> {
        let services = self.services()?;
        let answer = block_on(KernelRead::prepare(
            services,
            self.bound.mount,
            self.next_request(),
            serial,
            None,
            KernelReadOperation::Getattr { serial },
        ))
        .map_err(FsError::read_failure)?;
        let stat = match answer.value() {
            Ok(v) => (v.stat.clone(), Ok(())),
            Err(r) => (ViewStat::zero_placeholder(), Err(FsError::Refusal(r))),
        };
        let _ = block_on(answer.dispose());
        match stat {
            (s, Ok(())) => Ok(s),
            (_, Err(e)) => Err(e),
        }
    }
    fn lookup_child(&self, parent: u64, name: &str) -> Result<u64, FsError> {
        let path_name =
            PathName::new(name).map_err(|_| FsError::Status(STATUS_INVALID_PARAMETER))?;
        let services = self.services()?;
        let answer = block_on(KernelRead::prepare(
            services,
            self.bound.mount,
            self.next_request(),
            parent,
            None,
            KernelReadOperation::Lookup {
                parent,
                name: path_name,
            },
        ))
        .map_err(FsError::read_failure)?;
        let serial = match answer.value() {
            Ok(v) => Ok(v.stat.serial),
            Err(r) => Err(FsError::Refusal(r)),
        };
        let _ = block_on(answer.dispose());
        serial
    }
    fn resolve(&self, path: &str) -> Result<u64, FsError> {
        {
            let paths = self.paths.lock().unwrap();
            if let Some(serial) = paths.get(path) {
                return Ok(*serial);
            }
        }
        let mut parent = self.bound.mount.root_serial();
        let mut acc = String::new();
        if path.is_empty() {
            return Ok(parent);
        }
        for component in path.split('/').filter(|c| !c.is_empty()) {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(component);
            let cached = self.paths.lock().unwrap().get(&acc).copied();
            let serial = match cached {
                Some(serial) => serial,
                None => {
                    let serial = self.lookup_child(parent, component)?;
                    self.paths.lock().unwrap().insert(acc.clone(), serial);
                    serial
                }
            };
            parent = serial;
        }
        Ok(parent)
    }
    fn resolve_parent(&self, path: &str) -> Result<(u64, String), FsError> {
        match path.rfind('/') {
            Some(i) => {
                let parent = self.resolve(&path[..i])?;
                Ok((parent, path[i + 1..].to_string()))
            }
            None => Ok((self.bound.mount.root_serial(), path.to_string())),
        }
    }
    fn mutate(
        &self,
        protected: u64,
        handle: Option<u64>,
        open: Option<bool>,
        input: MutationInput,
    ) -> Result<Option<ViewStat>, FsError> {
        let services = self.services()?;
        let now = self.now()?;
        let request = MutationRequest {
            mount: self.bound.mount,
            request: self.next_request(),
            protected,
            handle,
            input,
            open,
            now,
        };
        let mutation = match block_on(KernelMutation::perform(services, request)) {
            Ok(m) => m,
            Err(f) => return Err(FsError::mutation_failure(f)),
        };
        let stat = match mutation.value() {
            Ok(published) => published.stat.clone(),
            Err(declined) => return Err(FsError::Declined(declined)),
        };
        block_on(mutation.replied()).map_err(FsError::mutation_failure)?;
        Ok(stat)
    }
}

// WinFsp cannot give a ViewStat for a failed lookup; keep a placeholder.
trait PlaceholderStat {
    fn zero_placeholder() -> ViewStat;
}
impl PlaceholderStat for ViewStat {
    fn zero_placeholder() -> ViewStat {
        // Never constructed except on the error path where it is discarded.
        unsafe { std::mem::zeroed() }
    }
}

fn wide_to_path(name: PWSTR) -> Result<String, NTSTATUS> {
    if name.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    unsafe {
        let mut len = 0usize;
        while *name.add(len) != 0 {
            len += 1;
        }
        let text =
            String::from_utf16(std::slice::from_raw_parts(name, len)).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let mut parts = Vec::new();
        for part in text.split(|c| c == '\\' || c == '/') {
            if part.is_empty() || part == "." {
                continue;
            }
            if part == ".." {
                return Err(STATUS_INVALID_PARAMETER);
            }
            parts.push(part);
        }
        Ok(parts.join("/"))
    }
}

static CURRENT: OnceLock<usize> = OnceLock::new();
static ACTIVE: OnceLock<Mutex<std::collections::HashSet<usize>>> = OnceLock::new();

fn active() -> &'static Mutex<std::collections::HashSet<usize>> {
    ACTIVE.get_or_init(|| Mutex::new(std::collections::HashSet::new()))
}

fn inner() -> &'static FsInner {
    let ptr = *CURRENT.get().expect("workspace file system not started");
    unsafe { &*(ptr as *const FsInner) }
}

fn handle_of(ctx: FileContext) -> Option<&'static mut FsHandle> {
    if ctx.is_null() {
        None
    } else {
        Some(unsafe { &mut *(ctx as *mut FsHandle) })
    }
}

unsafe extern "system" fn get_volume_info(
    _fs: *mut FSP_FILE_SYSTEM,
    out: *mut FSP_FSCTL_VOLUME_INFO,
) -> NTSTATUS {
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let label: Vec<u16> = "LayerFS".encode_utf16().collect();
    let mut info = FSP_FSCTL_VOLUME_INFO {
        TotalSize: 1 << 40,
        FreeSize: 1 << 39,
        VolumeLabelLength: (label.len() * 2) as u16,
        VolumeLabel: [0; 32],
    };
    for (i, c) in label.iter().enumerate() {
        info.VolumeLabel[i] = *c;
    }
    *out = info;
    STATUS_SUCCESS
}

unsafe extern "system" fn get_security_by_name(
    _fs: *mut FSP_FILE_SYSTEM,
    name: PWSTR,
    attrs: *mut u32,
    _sd: PSECURITY_DESCRIPTOR,
    sd_size: *mut usize,
) -> NTSTATUS {
    let path = match wide_to_path(name) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let serial = match inner().resolve(&path) {
        Ok(s) => s,
        Err(e) => {
            return e.status();
        }
    };
    let stat = match inner().stat(serial) {
        Ok(s) => s,
        Err(e) => {
            return e.status();
        }
    };
    if !attrs.is_null() {
        *attrs = file_info_of(&stat).FileAttributes;
    }
    if !sd_size.is_null() {
        *sd_size = 0;
    }
    STATUS_SUCCESS
}

unsafe extern "system" fn create(
    _fs: *mut FSP_FILE_SYSTEM,
    name: PWSTR,
    create_options: u32,
    granted_access: u32,
    _file_attributes: u32,
    _sd: PSECURITY_DESCRIPTOR,
    _allocation_size: u64,
    out_ctx: *mut PVOID,
    out_info: *mut FSP_FSCTL_FILE_INFO,
) -> NTSTATUS {
    let path = match wide_to_path(name) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if path.is_empty() {
        return STATUS_OBJECT_NAME_COLLISION;
    }
    // WinFsp posts Create only when the name does not exist; keep the check.
    if inner().resolve(&path).is_ok() {
        return STATUS_OBJECT_NAME_COLLISION;
    }
    let (parent, leaf) = match inner().resolve_parent(&path) {
        Ok(v) => v,
        Err(e) => return e.status(),
    };
    let dir = create_options & FILE_DIRECTORY_FILE != 0;
    let writable = granted_access & (FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE) != 0;
    let leaf_path = match PathName::new(&leaf) {
        Ok(n) => n,
        Err(_) => return STATUS_INVALID_PARAMETER,
    };
    let input = if dir {
        MutationInput::Named(create_ops::mkdir(parent, leaf_path, 0o755))
    } else {
        MutationInput::Named(create_ops::create(parent, leaf_path, 0o644))
    };
    let stat = match inner().mutate(parent, None, if dir { None } else { Some(writable) }, input) {
        Ok(s) => s,
        Err(e) => return e.status(),
    };
    let serial = match stat.as_ref().map(|s| s.serial) {
        Some(s) => s,
        None => return STATUS_UNSUCCESSFUL,
    };
    inner().paths.lock().unwrap().insert(path.clone(), serial);
    let handle = Box::new(FsHandle {
        path: path.clone(),
        serial,
        is_dir: dir,
        writable,
        open_handle: None,
        dir_handle: None,
    });
    *out_ctx = Box::into_raw(handle) as PVOID;
    active().lock().unwrap().insert(*out_ctx as usize);
    if !out_info.is_null() {
        if let Some(stat) = &stat {
            *out_info = file_info_of(stat);
        }
    }
    // A freshly created non-directory needs its file descriptor for writes.
    if !dir {
        let open = open_custody(inner(), serial, true);
        match open {
            Ok(handle_id) => {
                if let Some(h) = handle_of(*out_ctx) {
                    h.open_handle = Some(handle_id);
                    h.writable = true;
                }
            }
            Err(e) => return e,
        }
    }
    STATUS_SUCCESS
}

unsafe extern "system" fn open(
    _fs: *mut FSP_FILE_SYSTEM,
    name: PWSTR,
    create_options: u32,
    granted_access: u32,
    out_ctx: *mut PVOID,
    out_info: *mut FSP_FSCTL_FILE_INFO,
) -> NTSTATUS {
    let path = match wide_to_path(name) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let serial = match inner().resolve(&path) {
        Ok(s) => s,
        Err(e) => {
            return e.status();
        }
    };
    let stat = match inner().stat(serial) {
        Ok(s) => s,
        Err(e) => {
            return e.status();
        }
    };
    let is_dir = stat.kind == InodeKind::Directory;
    let wants_dir = create_options & FILE_DIRECTORY_FILE != 0;
    let wants_file = create_options & FILE_NON_DIRECTORY_FILE != 0;
    if is_dir && wants_file {
        return STATUS_FILE_IS_A_DIRECTORY;
    }
    if !is_dir && wants_dir {
        return STATUS_NOT_A_DIRECTORY;
    }
    let writable = granted_access & (FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE) != 0;
    let (open_handle, dir_handle) = if is_dir {
        match open_directory(inner(), serial) {
            Ok(h) => (None, Some(h)),
            Err(e) => return e.status(),
        }
    } else {
        match open_custody(inner(), serial, writable) {
            Ok(h) => (Some(h), None),
            Err(e) => return e,
        }
    };
    if !out_info.is_null() {
        *out_info = file_info_of(&stat);
    }
    let handle = Box::new(FsHandle {
        path,
        serial,
        is_dir,
        writable,
        open_handle,
        dir_handle,
    });
    *out_ctx = Box::into_raw(handle) as PVOID;
    active().lock().unwrap().insert(*out_ctx as usize);
    STATUS_SUCCESS
}

fn open_custody(inner: &FsInner, serial: u64, writable: bool) -> Result<u64, NTSTATUS> {
    let services = inner.services().map_err(|e| e.status())?;
    let answer = block_on(KernelRead::prepare(
        services,
        inner.bound.mount,
        inner.next_request(),
        serial,
        None,
        KernelReadOperation::Open { serial, writable },
    ))
    .map_err(|e| FsError::read_failure(e).status())?;
    let handle = match answer.value() {
        Ok(v) => Ok(v.file.map(|f| f.owner_id())),
        Err(r) => Err(r),
    };
    let _ = block_on(answer.dispose());
    match handle {
        Ok(Some(h)) => Ok(h),
        Ok(None) => Err(STATUS_UNSUCCESSFUL),
        Err(r) => Err(refusal_status(r)),
    }
}

fn open_directory(inner: &FsInner, serial: u64) -> Result<u64, FsError> {
    let services = inner.services()?;
    let answer = block_on(KernelRead::prepare(
        services,
        inner.bound.mount,
        inner.next_request(),
        serial,
        None,
        KernelReadOperation::Opendir { serial },
    ))
    .map_err(FsError::read_failure)?;
    let handle: Result<Option<u64>, FsError> = match answer.value() {
        Ok(v) => Ok(v.directory.map(|d| d.owner_id())),
        Err(r) => Err(FsError::Refusal(r)),
    };
    let _ = block_on(answer.dispose());
    handle
        .map_err(|e| e)?
        .ok_or(FsError::Status(STATUS_UNSUCCESSFUL))
}

unsafe extern "system" fn overwrite(
    _fs: *mut FSP_FILE_SYSTEM,
    ctx: PVOID,
    _file_attributes: u32,
    _replace: BOOLEAN,
    _allocation_size: u64,
    out_info: *mut FSP_FSCTL_FILE_INFO,
) -> NTSTATUS {
    let h = match handle_of(ctx) {
        Some(h) => h,
        None => return STATUS_INVALID_PARAMETER,
    };
    if h.is_dir {
        return STATUS_FILE_IS_A_DIRECTORY;
    }
    let change = AttributeChange {
        size: Some(0),
        ..Default::default()
    };
    let ((_services_ok, stat)) = set_attributes_result(inner(), h, true, change);
    match stat {
        Ok(Some(s)) => {
            if !out_info.is_null() {
                *out_info = file_info_of(&s);
            }
            STATUS_SUCCESS
        }
        Ok(None) => STATUS_SUCCESS,
        Err(e) => e.status(),
    }
}

fn set_attributes_result(
    inner: &FsInner,
    h: &FsHandle,
    via_handle: bool,
    change: AttributeChange,
) -> ((), Result<Option<ViewStat>, FsError>) {
    let now = match inner.now() {
        Ok(t) => t,
        Err(e) => return ((), Err(e)),
    };
    let handle = if via_handle && change.size.is_some() {
        h.open_handle
    } else {
        None
    };
    let input = match write_ops::set_attributes(h.serial, handle.is_some(), (0, 0), change, now) {
        Ok(i) => i,
        Err(d) => return ((), Err(FsError::Declined(d))),
    };
    // For descriptor-addressed attributes the serial is `h.serial` and the
    // handle is the open file id.
    let result = inner.mutate(h.serial, handle, None, input);
    ((), result.map_err(|e| e))
}

unsafe extern "system" fn cleanup(
    _fs: *mut FSP_FILE_SYSTEM,
    ctx: PVOID,
    _name: PWSTR,
    flags: u32,
) {
    if flags & FSP_CLEANUP_DELETE == 0 {
        return;
    }
    let h = match handle_of(ctx) {
        Some(h) => h,
        None => return,
    };
    let (parent, leaf) = match inner().resolve_parent(&h.path) {
        Ok(v) => v,
        Err(_) => return,
    };
    let leaf_path = match PathName::new(&leaf) {
        Ok(n) => n,
        Err(_) => return,
    };
    let input = if h.is_dir {
        MutationInput::Named(remove_ops::rmdir(parent, leaf_path))
    } else {
        MutationInput::Named(remove_ops::unlink(parent, leaf_path))
    };
    if inner().mutate(parent, None, None, input).is_ok() {
        let mut paths = inner().paths.lock().unwrap();
        let prefix = format!("{}/", h.path);
        paths.retain(|k, _| k != &h.path && !k.starts_with(&prefix));
    }
}

unsafe extern "system" fn close(_fs: *mut FSP_FILE_SYSTEM, ctx: PVOID) {
    if ctx.is_null() {
        return;
    }
    if !active().lock().unwrap().remove(&(ctx as usize)) {
        return;
    }
    let h = Box::from_raw(ctx as *mut FsHandle);
    if let Some(handle_id) = h.open_handle {
        if let Ok(services) = inner().services() {
            let _ = block_on(services.close_file(inner().bound.mount, h.serial, handle_id));
        }
    }
    if let Some(dir_handle) = h.dir_handle {
        if let Ok(services) = inner().services() {
            let _ = block_on(services.close_directory(inner().bound.mount, h.serial, dir_handle));
        }
    }
}

unsafe extern "system" fn read(
    _fs: *mut FSP_FILE_SYSTEM,
    ctx: PVOID,
    buffer: PVOID,
    offset: u64,
    length: u32,
    transferred: *mut u32,
) -> NTSTATUS {
    if !transferred.is_null() {
        *transferred = 0;
    }
    let h = match handle_of(ctx) {
        Some(h) => h,
        None => return STATUS_INVALID_PARAMETER,
    };
    if h.is_dir {
        return STATUS_INVALID_PARAMETER;
    }
    let mut done = 0u32;
    while done < length {
        let want = ((length - done) as usize).min(READ_WINDOW) as u32;
        let services = match inner().services() {
            Ok(s) => s,
            Err(e) => return e.status(),
        };
        let data = block_on(KernelData::read(
            services,
            inner().bound.mount,
            inner().next_request(),
            h.serial,
            h.open_handle,
            ReadDataInput::File {
                offset: offset + done as u64,
                length: want,
            },
        ));
        match data {
            Ok(Ok(bytes)) => {
                let slice = bytes.bytes();
                if slice.is_empty() {
                    break;
                }
                std::ptr::copy_nonoverlapping(
                    slice.as_ptr(),
                    (buffer as *mut u8).add(done as usize),
                    slice.len(),
                );
                done += slice.len() as u32;
                if slice.len() < want as usize {
                    break;
                }
            }
            Ok(Err(r)) => {
                if done > 0 {
                    break;
                }
                return refusal_status(r);
            }
            Err(e) => {
                if done > 0 {
                    break;
                }
                return FsError::read_failure(e).status();
            }
        }
    }
    if !transferred.is_null() {
        *transferred = done;
    }
    if done == 0 {
        STATUS_END_OF_FILE
    } else {
        STATUS_SUCCESS
    }
}

unsafe extern "system" fn write(
    _fs: *mut FSP_FILE_SYSTEM,
    ctx: PVOID,
    buffer: PVOID,
    offset: u64,
    length: u32,
    write_to_eof: BOOLEAN,
    _constrained: BOOLEAN,
    transferred: *mut u32,
    out_info: *mut FSP_FSCTL_FILE_INFO,
) -> NTSTATUS {
    if !transferred.is_null() {
        *transferred = 0;
    }
    let h = match handle_of(ctx) {
        Some(h) => h,
        None => return STATUS_INVALID_PARAMETER,
    };
    if h.is_dir {
        return STATUS_FILE_IS_A_DIRECTORY;
    }
    if !h.writable {
        return STATUS_ACCESS_DENIED;
    }
    let Some(handle_id) = h.open_handle else {
        return STATUS_UNSUCCESSFUL;
    };
    let data = std::slice::from_raw_parts(buffer as *const u8, length as usize);
    let mut done = 0usize;
    let mut last_stat = None;
    while done < data.len() {
        let chunk = &data[done..(done + WRITE_WINDOW).min(data.len())];
        let position = if write_to_eof != 0 {
            Position::End
        } else {
            Position::At(offset + done as u64)
        };
        let input = match write_ops::write(position, chunk, false) {
            Ok(i) => i,
            Err(d) => return declined_status(d),
        };
        match inner().mutate(h.serial, Some(handle_id), None, input) {
            Ok(stat) => {
                last_stat = stat;
                done += chunk.len();
            }
            Err(e) => {
                if done > 0 {
                    break;
                }
                return e.status();
            }
        }
    }
    if !transferred.is_null() {
        *transferred = done as u32;
    }
    if let Some(stat) = last_stat {
        if !out_info.is_null() {
            *out_info = file_info_of(&stat);
        }
    }
    STATUS_SUCCESS
}

unsafe extern "system" fn flush(
    _fs: *mut FSP_FILE_SYSTEM,
    ctx: PVOID,
    out_info: *mut FSP_FSCTL_FILE_INFO,
) -> NTSTATUS {
    if let Some(h) = handle_of(ctx) {
        if let Ok(stat) = inner().stat(h.serial) {
            if !out_info.is_null() {
                *out_info = file_info_of(&stat);
            }
        }
    }
    STATUS_SUCCESS
}

unsafe extern "system" fn get_file_info(
    _fs: *mut FSP_FILE_SYSTEM,
    ctx: PVOID,
    out_info: *mut FSP_FSCTL_FILE_INFO,
) -> NTSTATUS {
    let h = match handle_of(ctx) {
        Some(h) => h,
        None => return STATUS_INVALID_PARAMETER,
    };
    match inner().stat(h.serial) {
        Ok(stat) => {
            if !out_info.is_null() {
                *out_info = file_info_of(&stat);
            }
            STATUS_SUCCESS
        }
        Err(e) => e.status(),
    }
}

unsafe extern "system" fn set_basic_info(
    _fs: *mut FSP_FILE_SYSTEM,
    ctx: PVOID,
    _file_attributes: u32,
    _creation_time: u64,
    _last_access_time: u64,
    last_write_time: u64,
    _change_time: u64,
    out_info: *mut FSP_FSCTL_FILE_INFO,
) -> NTSTATUS {
    let h = match handle_of(ctx) {
        Some(h) => h,
        None => return STATUS_INVALID_PARAMETER,
    };
    let mtime = if last_write_time != u64::MAX {
        match filetime_to_time(last_write_time) {
            Some(t) => Some(t),
            None => return STATUS_INVALID_PARAMETER,
        }
    } else {
        None
    };
    if mtime.is_none() {
        return get_file_info(std::ptr::null_mut(), ctx, out_info);
    }
    let change = AttributeChange {
        mtime: mtime.map(Stamp::At),
        ..Default::default()
    };
    match set_attributes_result(inner(), h, false, change).1 {
        Ok(stat) => {
            if let Some(stat) = stat {
                if !out_info.is_null() {
                    *out_info = file_info_of(&stat);
                }
            }
            STATUS_SUCCESS
        }
        Err(e) => e.status(),
    }
}

unsafe extern "system" fn set_file_size(
    _fs: *mut FSP_FILE_SYSTEM,
    ctx: PVOID,
    new_size: u64,
    _set_allocation_size: BOOLEAN,
    out_info: *mut FSP_FSCTL_FILE_INFO,
) -> NTSTATUS {
    let h = match handle_of(ctx) {
        Some(h) => h,
        None => return STATUS_INVALID_PARAMETER,
    };
    if h.is_dir {
        return STATUS_INVALID_PARAMETER;
    }
    let change = AttributeChange {
        size: Some(new_size),
        ..Default::default()
    };
    match set_attributes_result(inner(), h, true, change).1 {
        Ok(stat) => {
            if let Some(stat) = stat {
                if !out_info.is_null() {
                    *out_info = file_info_of(&stat);
                }
            }
            STATUS_SUCCESS
        }
        Err(e) => e.status(),
    }
}

unsafe extern "system" fn can_delete(
    _fs: *mut FSP_FILE_SYSTEM,
    ctx: PVOID,
    _name: PWSTR,
) -> NTSTATUS {
    let h = match handle_of(ctx) {
        Some(h) => h,
        None => return STATUS_INVALID_PARAMETER,
    };
    if h.is_dir {
        // The engine enforces emptiness at Rmdir; allow the disposition.
        return STATUS_SUCCESS;
    }
    STATUS_SUCCESS
}

unsafe extern "system" fn rename(
    _fs: *mut FSP_FILE_SYSTEM,
    ctx: PVOID,
    name: PWSTR,
    new_name: PWSTR,
    replace_if_exists: BOOLEAN,
) -> NTSTATUS {
    let old_path = match wide_to_path(name) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let new_path = match wide_to_path(new_name) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let (old_parent, old_leaf) = match inner().resolve_parent(&old_path) {
        Ok(v) => v,
        Err(e) => return e.status(),
    };
    let (new_parent, new_leaf) = match inner().resolve_parent(&new_path) {
        Ok(v) => v,
        Err(e) => return e.status(),
    };
    let old_name = match PathName::new(&old_leaf) {
        Ok(n) => n,
        Err(_) => return STATUS_INVALID_PARAMETER,
    };
    let new_name_p = match PathName::new(&new_leaf) {
        Ok(n) => n,
        Err(_) => return STATUS_INVALID_PARAMETER,
    };
    let flags = if replace_if_exists != 0 { 0 } else { 1 };
    let operation = match rename_ops::rename(old_parent, old_name, new_parent, new_name_p, flags) {
        Ok(op) => op,
        Err(d) => return declined_status(d),
    };
    let serial = match inner().resolve(&old_path) {
        Ok(s) => s,
        Err(e) => return e.status(),
    };
    match inner().mutate(old_parent, None, None, MutationInput::Named(operation)) {
        Ok(_) => {
            let mut paths = inner().paths.lock().unwrap();
            let prefix = format!("{old_path}/");
            let moved: Vec<(String, u64)> = paths
                .iter()
                .filter(|(k, _)| *k == &old_path || k.starts_with(&prefix))
                .map(|(k, v)| (format!("{new_path}{}", &k[old_path.len()..]), *v))
                .collect();
            paths.retain(|k, _| k != &old_path && !k.starts_with(&prefix));
            for (k, v) in moved {
                paths.insert(k, v);
            }
            let _ = serial;
            if let Some(h) = handle_of(ctx) {
                h.path = new_path;
            }
            STATUS_SUCCESS
        }
        Err(e) => e.status(),
    }
}

fn wildcard_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let n: Vec<char> = name.to_lowercase().chars().collect();
    let (mut pi, mut ni) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn optional_path(name: PWSTR) -> Option<String> {
    if name.is_null() {
        return None;
    }
    let p = wide_to_path(name).ok()?;
    (!p.is_empty()).then_some(p)
}

unsafe extern "system" fn read_directory(
    _fs: *mut FSP_FILE_SYSTEM,
    ctx: PVOID,
    pattern: PWSTR,
    marker: PWSTR,
    buffer: PVOID,
    length: u32,
    transferred: *mut u32,
) -> NTSTATUS {
    let api = match crate::ffi::winfsp_api() {
        Ok(a) => a,
        Err(_) => return STATUS_NOT_IMPLEMENTED,
    };
    if !transferred.is_null() {
        *transferred = 0;
    }
    let h = match handle_of(ctx) {
        Some(h) => h,
        None => return STATUS_INVALID_PARAMETER,
    };
    if !h.is_dir {
        return STATUS_NOT_A_DIRECTORY;
    }
    // WinFsp asks for a directory listing in fresh calls (Pattern/Marker);
    // open a short-lived directory descriptor per call so offset 0 is never a
    // rewind of an earlier listing.
    let dir_handle = match open_directory(inner(), h.serial) {
        Ok(handle) => handle,
        Err(e) => return e.status(),
    };
    let services = match inner().services() {
        Ok(s) => s,
        Err(e) => return e.status(),
    };
    let request = inner().next_request();
    let mut stream = match block_on(DirectoryStream::prepare(
        services,
        inner().bound.mount,
        request,
        h.serial,
        dir_handle,
        0,
        true,
    )) {
        Ok(s) => s,
        Err(f) => return FsError::directory_failure(f).status(),
    };
    let mut entries: Vec<(String, Option<ViewStat>)> = Vec::new();
    loop {
        match block_on(stream.next()) {
            Ok(DirectoryStep::End(_)) => break,
            Ok(DirectoryStep::Batch(mut batch)) => {
                let count = batch.entries().count();
                if batch.needs_attributes() {
                    if let Err(e) = block_on(batch.refresh_attributes(count)) {
                        return FsError::service(e).status();
                    }
                }
                let collected: Vec<(String, Option<ViewStat>)> = batch
                    .entries()
                    .map(|(entry, _)| {
                        let stat = entry.stat.clone();
                        (String::from_utf8_lossy(&entry.name).into_owned(), stat)
                    })
                    .collect();
                match block_on(batch.accept(count)) {
                    Ok(next) => stream = next,
                    Err(f) => return FsError::directory_failure(f).status(),
                }
                entries.extend(collected);
            }
            Err(f) => return FsError::directory_failure(f).status(),
        }
    }
    if let Ok(services) = inner().services() {
        let _ = block_on(services.close_directory(inner().bound.mount, h.serial, dir_handle));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let pattern = optional_path(pattern).unwrap_or_else(|| "*".to_string());
    let marker = optional_path(marker).unwrap_or_default();
    let total = entries.len();
    let mut added = 0usize;
    for (name, stat) in entries {
        if !wildcard_match(&pattern, &name) {
            continue;
        }
        if !marker.is_empty() && name.as_str() <= marker.as_str() {
            continue;
        }
        // Cache the name for later path resolution.
        let full = if h.path.is_empty() {
            name.clone()
        } else {
            format!("{}/{}", h.path, name)
        };
        let stat = match stat {
            Some(s) => s,
            None => match inner().resolve(&full).and_then(|serial| inner().stat(serial)) {
                Ok(s) => s,
                Err(_) => continue,
            },
        };
        let _ = &full;
        let wide: Vec<u16> = name.encode_utf16().collect();
        let size = std::mem::size_of::<FSP_FSCTL_DIR_INFO>() + wide.len() * 2;
        let mut buf = vec![0u8; size];
        let dir_info = buf.as_mut_ptr() as *mut FSP_FSCTL_DIR_INFO;
        (*dir_info).Size = size as u16;
        (*dir_info).FileInfo = file_info_of(&stat);
        let name_ptr = buf
            .as_mut_ptr()
            .add(std::mem::size_of::<FSP_FSCTL_DIR_INFO>()) as *mut u16;
        std::ptr::copy_nonoverlapping(wide.as_ptr(), name_ptr, wide.len());
        if (api.add_dir_info)(dir_info, buffer, length, transferred) == 0 {
            break;
        }
        added += 1;
    }
    if added == 0 {
        return STATUS_NO_MORE_FILES;
    }
    if added == total {
        (api.add_dir_info)(std::ptr::null_mut(), buffer, length, transferred);
    }
    STATUS_SUCCESS
}

static INTERFACE: FSP_FILE_SYSTEM_INTERFACE = FSP_FILE_SYSTEM_INTERFACE {
    GetVolumeInfo: Some(get_volume_info),
    SetVolumeLabel: None,
    GetSecurityByName: Some(get_security_by_name),
    Create: Some(create),
    Open: Some(open),
    Overwrite: Some(overwrite),
    Cleanup: Some(cleanup),
    Close: Some(close),
    Read: Some(read),
    Write: Some(write),
    Flush: Some(flush),
    GetFileInfo: Some(get_file_info),
    SetBasicInfo: Some(set_basic_info),
    SetFileSize: Some(set_file_size),
    CanDelete: Some(can_delete),
    Rename: Some(rename),
    GetSecurity: None,
    SetSecurity: None,
    ReadDirectory: Some(read_directory),
    ResolveReparsePoints: None,
    GetReparsePoint: None,
    SetReparsePoint: None,
    DeleteReparsePoint: None,
    GetStreamInfo: None,
    GetDirInfoByName: None,
    Control: None,
    SetDelete: None,
    CreateEx: None,
    OverwriteEx: None,
    GetEa: None,
    SetEa: None,
    Obsolete0: None,
    DispatcherStopped: None,
    Reserved: [None; 31],
};

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

/// A mounted WinFsp volume serving one LayerFS Workspace.
pub struct WorkspaceMount {
    fs: *mut FSP_FILE_SYSTEM,
    inner: Box<FsInner>,
    unmounted: bool,
}

unsafe impl Send for WorkspaceMount {}

impl WorkspaceMount {
    pub fn start(mount_point: &str, bound: Bound) -> Result<Self, String> {
        let api = crate::ffi::winfsp_api()?;
        let mut params = FSP_FSCTL_VOLUME_PARAMS {
            Version: std::mem::size_of::<FSP_FSCTL_VOLUME_PARAMS>() as u16,
            SectorSize: 4096,
            SectorsPerAllocationUnit: 1,
            MaxComponentLength: 255,
            VolumeCreationTime: 0,
            VolumeSerialNumber: 0x4C4653,
            // Keep attribute answers fresh: metadata is cheap in the overlay.
            FileInfoTimeout: 0,
            Flags: VOLUME_FLAG_CASE_SENSITIVE_SEARCH
                | VOLUME_FLAG_CASE_PRESERVED_NAMES
                | VOLUME_FLAG_UNICODE_ON_DISK
                | VOLUME_FLAG_SUPPORTS_POSIX_UNLINK_RENAME,
            ..Default::default()
        };
        for (i, c) in "LayerFS".encode_utf16().enumerate() {
            params.Prefix[i] = c;
        }
        let mut inner = Box::new(FsInner {
            bound,
            paths: Mutex::new(HashMap::new()),
            seq: AtomicU64::new(1),
        });
        inner
            .paths
            .lock()
            .unwrap()
            .insert(String::new(), inner.bound.mount.root_serial());
        let root = inner.bound.mount.root_serial();
        let _ = root;
        let ptr = &*inner as *const FsInner as usize;
        CURRENT
            .set(ptr)
            .map_err(|_| "a workspace file system is already mounted in this process".to_string())?;
        let device = wide("WinFsp.Disk");
        let mut fs: *mut FSP_FILE_SYSTEM = std::ptr::null_mut();
        let status = unsafe { (api.create)(device.as_ptr() as PWSTR, &params, &INTERFACE, &mut fs) };
        if status != STATUS_SUCCESS {
            return Err(format!(
                "FspFileSystemCreate failed: 0x{:08X}",
                status as u32
            ));
        }
        let mount = wide(mount_point);
        let status = unsafe { (api.set_mount_point)(fs, mount.as_ptr() as PWSTR) };
        if status != STATUS_SUCCESS {
            unsafe { (api.delete)(fs) };
            return Err(format!(
                "FspFileSystemSetMountPoint({mount_point}) failed: 0x{:08X}",
                status as u32
            ));
        }
        let status = unsafe { (api.start_dispatcher)(fs, 0) };
        if status != STATUS_SUCCESS {
            unsafe {
                (api.remove_mount_point)(fs);
                (api.delete)(fs);
            }
            return Err(format!(
                "FspFileSystemStartDispatcher failed: 0x{:08X}",
                status as u32
            ));
        }
        Ok(Self {
            fs,
            inner,
            unmounted: false,
        })
    }

    fn unmount(&mut self) {
        if self.unmounted {
            return;
        }
        self.unmounted = true;
        if let Ok(api) = crate::ffi::winfsp_api() {
            unsafe {
                (api.stop_dispatcher)(self.fs);
            }
            unsafe {
                (api.remove_mount_point)(self.fs);
            }
            unsafe {
                (api.delete)(self.fs);
            }
        }
    }

    /// Unmounts the volume, then commits the Workspace overlay and closes it.
    pub fn finish(mut self) -> Result<(), String> {
        self.unmount();
        let inner = &self.inner;
        let options = layerfs_store_service::store::CommitOptions {
            force: false,
            message: Some("winspike: WinFsp native mount".to_string()),
            caller: Some("cindy_winfsp_spike".to_string()),
            expected: None,
            writeback: false,
        };
        let result = inner.bound.workspace.commit_captured(&options);
        match result {
            Ok(success) => println!(
                "commit: {}",
                success
                    .history
                    .map(|h| format!("{:?}", h))
                    .unwrap_or_else(|| "up to date".to_string())
            ),
            Err(failure) => eprintln!("commit failed: {failure}"),
        }
        Ok(())
    }
}

impl Drop for WorkspaceMount {
    fn drop(&mut self) {
        self.unmount();
    }
}
