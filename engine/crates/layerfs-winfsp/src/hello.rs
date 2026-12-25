//! A minimal in-memory WinFsp file system: proves the FFI, driver and mount
//! before the LayerFS workspace ports are connected.
use crate::ffi::*;
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone)]
struct Node {
    dir: bool,
    data: Vec<u8>,
    attrs: u32,
    creation: u64,
    access: u64,
    write: u64,
    change: u64,
    index: u64,
}

struct State {
    nodes: BTreeMap<String, Node>,
    next_index: u64,
}

fn now_filetime() -> u64 {
    let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    116_444_736_000_000_000u64 + d.as_nanos() as u64 / 100
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(|| {
        let t = now_filetime();
        let mut nodes = BTreeMap::new();
        nodes.insert(
            String::new(),
            Node {
                dir: true,
                data: Vec::new(),
                attrs: FILE_ATTRIBUTE_DIRECTORY,
                creation: t,
                access: t,
                write: t,
                change: t,
                index: 1,
            },
        );
        for (name, body) in [("hello.txt", "Hello from LayerFS WinFsp spike\n")] {
            nodes.insert(
                name.to_string(),
                Node {
                    dir: false,
                    data: body.as_bytes().to_vec(),
                    attrs: FILE_ATTRIBUTE_ARCHIVE,
                    creation: t,
                    access: t,
                    write: t,
                    change: t,
                    index: 2,
                },
            );
        }
        Mutex::new(State { nodes, next_index: 3 })
    })
}

fn normalize(name: PWSTR) -> Result<String, NTSTATUS> {
    if name.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut len = 0;
    unsafe {
        while *name.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(name, len);
        let text = String::from_utf16(slice).map_err(|_| STATUS_INVALID_PARAMETER)?;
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

fn parent_of(path: &str) -> Option<String> {
    match path.rfind('/') {
        Some(i) => Some(path[..i].to_string()),
        None => Some(String::new()),
    }
}

fn info_of(node: &Node) -> FSP_FSCTL_FILE_INFO {
    FSP_FSCTL_FILE_INFO {
        FileAttributes: node.attrs | if node.dir { FILE_ATTRIBUTE_DIRECTORY } else { 0 },
        ReparseTag: 0,
        AllocationSize: ((node.data.len() as u64 + 4095) / 4096) * 4096,
        FileSize: if node.dir { 0 } else { node.data.len() as u64 },
        CreationTime: node.creation,
        LastAccessTime: node.access,
        LastWriteTime: node.write,
        ChangeTime: node.change,
        IndexNumber: node.index,
        HardLinks: 0,
        EaSize: 0,
    }
}

struct Handle {
    path: String,
}

fn handle(ctx: FileContext) -> Option<&'static mut Handle> {
    if ctx.is_null() {
        None
    } else {
        Some(unsafe { &mut *(ctx as *mut Handle) })
    }
}

fn stat(path: &str) -> Option<Node> {
    state().lock().unwrap().nodes.get(path).cloned()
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
        TotalSize: 1 << 30,
        FreeSize: 1 << 29,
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
    let path = match normalize(name) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let node = match stat(&path) {
        Some(n) => n,
        None => return STATUS_OBJECT_NAME_NOT_FOUND,
    };
    if !attrs.is_null() {
        *attrs = node.attrs | if node.dir { FILE_ATTRIBUTE_DIRECTORY } else { 0 };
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
    _granted_access: u32,
    file_attributes: u32,
    _sd: PSECURITY_DESCRIPTOR,
    _allocation_size: u64,
    out_ctx: *mut PVOID,
    out_info: *mut FSP_FSCTL_FILE_INFO,
) -> NTSTATUS {
    let path = match normalize(name) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let mut st = state().lock().unwrap();
    if st.nodes.contains_key(&path) {
        return STATUS_OBJECT_NAME_COLLISION;
    }
    let parent = parent_of(&path).unwrap_or_default();
    match st.nodes.get(&parent) {
        Some(p) if p.dir => {}
        _ => return STATUS_OBJECT_PATH_NOT_FOUND,
    }
    let dir = create_options & FILE_DIRECTORY_FILE != 0;
    let t = now_filetime();
    let index = st.next_index;
    st.next_index += 1;
    let attrs = if dir {
        FILE_ATTRIBUTE_DIRECTORY
    } else {
        (file_attributes & !FILE_ATTRIBUTE_DIRECTORY) | FILE_ATTRIBUTE_ARCHIVE
    };
    let node = Node {
        dir,
        data: Vec::new(),
        attrs,
        creation: t,
        access: t,
        write: t,
        change: t,
        index,
    };
    if !out_info.is_null() {
        *out_info = info_of(&node);
    }
    st.nodes.insert(path.clone(), node);
    let boxed = Box::new(Handle { path });
    *out_ctx = Box::into_raw(boxed) as PVOID;
    STATUS_SUCCESS
}

unsafe extern "system" fn open(
    _fs: *mut FSP_FILE_SYSTEM,
    name: PWSTR,
    create_options: u32,
    _granted_access: u32,
    out_ctx: *mut PVOID,
    out_info: *mut FSP_FSCTL_FILE_INFO,
) -> NTSTATUS {
    let path = match normalize(name) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let node = match stat(&path) {
        Some(n) => n,
        None => return STATUS_OBJECT_NAME_NOT_FOUND,
    };
    let wants_dir = create_options & FILE_DIRECTORY_FILE != 0;
    let wants_file = create_options & FILE_NON_DIRECTORY_FILE != 0;
    if node.dir && wants_file {
        return STATUS_FILE_IS_A_DIRECTORY;
    }
    if !node.dir && wants_dir {
        return STATUS_NOT_A_DIRECTORY;
    }
    if !out_info.is_null() {
        *out_info = info_of(&node);
    }
    let boxed = Box::new(Handle { path });
    *out_ctx = Box::into_raw(boxed) as PVOID;
    STATUS_SUCCESS
}

unsafe extern "system" fn overwrite(
    _fs: *mut FSP_FILE_SYSTEM,
    ctx: PVOID,
    _file_attributes: u32,
    _replace: BOOLEAN,
    _allocation_size: u64,
    out_info: *mut FSP_FSCTL_FILE_INFO,
) -> NTSTATUS {
    let h = match handle(ctx) {
        Some(h) => h,
        None => return STATUS_INVALID_PARAMETER,
    };
    let mut st = state().lock().unwrap();
    let node = match st.nodes.get_mut(&h.path) {
        Some(n) => n,
        None => return STATUS_OBJECT_NAME_NOT_FOUND,
    };
    node.data.clear();
    let t = now_filetime();
    node.write = t;
    node.change = t;
    if !out_info.is_null() {
        *out_info = info_of(node);
    }
    STATUS_SUCCESS
}

unsafe extern "system" fn cleanup(
    _fs: *mut FSP_FILE_SYSTEM,
    ctx: PVOID,
    _name: PWSTR,
    flags: u32,
) {
    if flags & FSP_CLEANUP_DELETE != 0 {
        if let Some(h) = handle(ctx) {
            let mut st = state().lock().unwrap();
            let path = h.path.clone();
            let is_dir = st.nodes.get(&path).is_some_and(|n| n.dir);
            if is_dir {
                let prefix = format!("{path}/");
                if st.nodes.keys().any(|k| k.starts_with(&prefix)) {
                    return;
                }
            }
            st.nodes.remove(&path);
        }
    }
}

unsafe extern "system" fn close(_fs: *mut FSP_FILE_SYSTEM, ctx: PVOID) {
    if !ctx.is_null() {
        drop(Box::from_raw(ctx as *mut Handle));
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
    let h = match handle(ctx) {
        Some(h) => h,
        None => return STATUS_INVALID_PARAMETER,
    };
    let st = state().lock().unwrap();
    let node = match st.nodes.get(&h.path) {
        Some(n) => n,
        None => return STATUS_OBJECT_NAME_NOT_FOUND,
    };
    if node.dir {
        return STATUS_INVALID_PARAMETER;
    }
    let start = offset as usize;
    if start >= node.data.len() {
        return STATUS_END_OF_FILE;
    }
    let end = (start + length as usize).min(node.data.len());
    let n = end - start;
    std::ptr::copy_nonoverlapping(node.data[start..end].as_ptr(), buffer as *mut u8, n);
    if !transferred.is_null() {
        *transferred = n as u32;
    }
    STATUS_SUCCESS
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
    let h = match handle(ctx) {
        Some(h) => h,
        None => return STATUS_INVALID_PARAMETER,
    };
    let mut st = state().lock().unwrap();
    let node = match st.nodes.get_mut(&h.path) {
        Some(n) => n,
        None => return STATUS_OBJECT_NAME_NOT_FOUND,
    };
    if node.dir {
        return STATUS_INVALID_PARAMETER;
    }
    let data = std::slice::from_raw_parts(buffer as *const u8, length as usize);
    let at = if write_to_eof != 0 { node.data.len() as u64 } else { offset } as usize;
    if at + data.len() > node.data.len() {
        node.data.resize(at + data.len(), 0);
    }
    node.data[at..at + data.len()].copy_from_slice(data);
    let t = now_filetime();
    node.write = t;
    node.change = t;
    if !transferred.is_null() {
        *transferred = length;
    }
    if !out_info.is_null() {
        *out_info = info_of(node);
    }
    STATUS_SUCCESS
}

unsafe extern "system" fn flush(
    _fs: *mut FSP_FILE_SYSTEM,
    ctx: PVOID,
    out_info: *mut FSP_FSCTL_FILE_INFO,
) -> NTSTATUS {
    if let Some(h) = handle(ctx) {
        if let Some(node) = stat(&h.path) {
            if !out_info.is_null() {
                *out_info = info_of(&node);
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
    let h = match handle(ctx) {
        Some(h) => h,
        None => return STATUS_INVALID_PARAMETER,
    };
    match stat(&h.path) {
        Some(node) => {
            if !out_info.is_null() {
                *out_info = info_of(&node);
            }
            STATUS_SUCCESS
        }
        None => STATUS_OBJECT_NAME_NOT_FOUND,
    }
}

unsafe extern "system" fn set_basic_info(
    _fs: *mut FSP_FILE_SYSTEM,
    ctx: PVOID,
    file_attributes: u32,
    creation_time: u64,
    last_access_time: u64,
    last_write_time: u64,
    change_time: u64,
    out_info: *mut FSP_FSCTL_FILE_INFO,
) -> NTSTATUS {
    let h = match handle(ctx) {
        Some(h) => h,
        None => return STATUS_INVALID_PARAMETER,
    };
    let mut st = state().lock().unwrap();
    let node = match st.nodes.get_mut(&h.path) {
        Some(n) => n,
        None => return STATUS_OBJECT_NAME_NOT_FOUND,
    };
    if file_attributes != 0xFFFF_FFFF {
        let dir = node.attrs & FILE_ATTRIBUTE_DIRECTORY;
        node.attrs = (file_attributes & !FILE_ATTRIBUTE_DIRECTORY) | dir;
    }
    if creation_time != u64::MAX {
        node.creation = creation_time;
    }
    if last_access_time != u64::MAX {
        node.access = last_access_time;
    }
    if last_write_time != u64::MAX {
        node.write = last_write_time;
    }
    if change_time != u64::MAX {
        node.change = change_time;
    }
    if !out_info.is_null() {
        *out_info = info_of(node);
    }
    STATUS_SUCCESS
}

unsafe extern "system" fn set_file_size(
    _fs: *mut FSP_FILE_SYSTEM,
    ctx: PVOID,
    new_size: u64,
    _set_allocation: BOOLEAN,
    out_info: *mut FSP_FSCTL_FILE_INFO,
) -> NTSTATUS {
    let h = match handle(ctx) {
        Some(h) => h,
        None => return STATUS_INVALID_PARAMETER,
    };
    let mut st = state().lock().unwrap();
    let node = match st.nodes.get_mut(&h.path) {
        Some(n) => n,
        None => return STATUS_OBJECT_NAME_NOT_FOUND,
    };
    if node.dir {
        return STATUS_INVALID_PARAMETER;
    }
    node.data.resize(new_size as usize, 0);
    let t = now_filetime();
    node.write = t;
    node.change = t;
    if !out_info.is_null() {
        *out_info = info_of(node);
    }
    STATUS_SUCCESS
}

unsafe extern "system" fn can_delete(
    _fs: *mut FSP_FILE_SYSTEM,
    ctx: PVOID,
    _name: PWSTR,
) -> NTSTATUS {
    let h = match handle(ctx) {
        Some(h) => h,
        None => return STATUS_INVALID_PARAMETER,
    };
    let st = state().lock().unwrap();
    match st.nodes.get(&h.path) {
        Some(node) if node.dir => {
            let prefix = format!("{}/", h.path);
            if st.nodes.keys().any(|k| k.starts_with(&prefix)) {
                STATUS_DIRECTORY_NOT_EMPTY
            } else {
                STATUS_SUCCESS
            }
        }
        Some(_) => STATUS_SUCCESS,
        None => STATUS_OBJECT_NAME_NOT_FOUND,
    }
}

unsafe extern "system" fn rename(
    _fs: *mut FSP_FILE_SYSTEM,
    ctx: PVOID,
    _name: PWSTR,
    new_name: PWSTR,
    replace_if_exists: BOOLEAN,
) -> NTSTATUS {
    let h = match handle(ctx) {
        Some(h) => h,
        None => return STATUS_INVALID_PARAMETER,
    };
    let new_path = match normalize(new_name) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let mut st = state().lock().unwrap();
    if !st.nodes.contains_key(&h.path) {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if st.nodes.contains_key(&new_path) && replace_if_exists == 0 {
        return STATUS_OBJECT_NAME_COLLISION;
    }
    let mut moved = Vec::new();
    let prefix = format!("{}/", h.path);
    for (k, v) in &st.nodes {
        if *k == h.path || k.starts_with(&prefix) {
            let suffix = &k[h.path.len()..];
            moved.push((k.clone(), format!("{new_path}{suffix}"), v.clone()));
        }
    }
    for (old, _, _) in &moved {
        st.nodes.remove(old);
    }
    for (_, new, node) in moved {
        st.nodes.insert(new, node);
    }
    STATUS_SUCCESS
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

unsafe extern "system" fn read_directory(
    _fs: *mut FSP_FILE_SYSTEM,
    ctx: PVOID,
    pattern: PWSTR,
    marker: PWSTR,
    buffer: PVOID,
    length: u32,
    transferred: *mut u32,
) -> NTSTATUS {
    let api = match api() {
        Ok(a) => a,
        Err(_) => return STATUS_NOT_IMPLEMENTED,
    };
    if !transferred.is_null() {
        *transferred = 0;
    }
    let h = match handle(ctx) {
        Some(h) => h,
        None => return STATUS_INVALID_PARAMETER,
    };
    let pattern = match normalize_nonempty(pattern) {
        Some(p) => p,
        None => "*".to_string(),
    };
    let marker = normalize_nonempty(marker).unwrap_or_default();
    let prefix = if h.path.is_empty() {
        String::new()
    } else {
        format!("{}/", h.path)
    };
    let entries: Vec<(String, Node)> = {
        let st = state().lock().unwrap();
        st.nodes
            .iter()
            .filter_map(|(k, v)| {
                if k.is_empty() || !k.starts_with(&prefix) {
                    return None;
                }
                let rest = &k[prefix.len()..];
                if rest.contains('/') {
                    return None;
                }
                if !wildcard_match(&pattern, rest) {
                    return None;
                }
                Some((rest.to_string(), v.clone()))
            })
            .collect()
    };
    let mut entries = entries;
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    if !marker.is_empty() {
        entries.retain(|(n, _)| n.as_str() > marker.as_str());
    }
    let mut added = 0usize;
    for (name, node) in entries {
        let wide: Vec<u16> = name.encode_utf16().collect();
        let size = std::mem::size_of::<FSP_FSCTL_DIR_INFO>() + wide.len() * 2;
        let mut buf = vec![0u8; size];
        let dir_info = buf.as_mut_ptr() as *mut FSP_FSCTL_DIR_INFO;
        (*dir_info).Size = size as u16;
        (*dir_info).FileInfo = info_of(&node);
        let name_ptr = buf.as_mut_ptr().add(std::mem::size_of::<FSP_FSCTL_DIR_INFO>()) as *mut u16;
        std::ptr::copy_nonoverlapping(wide.as_ptr(), name_ptr, wide.len());
        if (api.add_dir_info)(dir_info, buffer, length, transferred) == 0 {
            break;
        }
        added += 1;
    }
    if added == 0 {
        (api.add_dir_info)(std::ptr::null_mut(), buffer, length, transferred);
    }
    STATUS_SUCCESS
}

fn normalize_nonempty(name: PWSTR) -> Option<String> {
    if name.is_null() {
        return None;
    }
    let s = normalize(name).ok()?;
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

static API: OnceLock<Result<WinFsp, String>> = OnceLock::new();

fn api() -> Result<&'static WinFsp, String> {
    API.get_or_init(WinFsp::load).as_ref().map_err(|e| e.clone())
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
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

/// Mounts the in-memory hello volume at `mount_point` (a drive letter like
/// `Q:` or an empty NTFS folder) and blocks until `stop` is called.
pub struct HelloMount {
    fs: *mut FSP_FILE_SYSTEM,
    _api: &'static WinFsp,
}

unsafe impl Send for HelloMount {}

impl HelloMount {
    pub fn start(mount_point: &str) -> Result<Self, String> {
        let api = api()?;
        let mut params = FSP_FSCTL_VOLUME_PARAMS {
            Version: std::mem::size_of::<FSP_FSCTL_VOLUME_PARAMS>() as u16,
            SectorSize: 4096,
            SectorsPerAllocationUnit: 1,
            MaxComponentLength: 255,
            VolumeCreationTime: now_filetime(),
            VolumeSerialNumber: 0x4C4653,
            FileInfoTimeout: 1000,
            Flags: VOLUME_FLAG_CASE_PRESERVED_NAMES
                | VOLUME_FLAG_UNICODE_ON_DISK
                | VOLUME_FLAG_SUPPORTS_POSIX_UNLINK_RENAME,
            ..Default::default()
        };
        for (i, c) in "LayerFS".encode_utf16().enumerate() {
            params.Prefix[i] = c;
        }
        let device = wide("WinFsp.Disk");
        let mut fs: *mut FSP_FILE_SYSTEM = std::ptr::null_mut();
        let status = unsafe {
            (api.create)(
                device.as_ptr() as PWSTR,
                &params,
                &INTERFACE,
                &mut fs,
            )
        };
        if status != STATUS_SUCCESS {
            return Err(format!("FspFileSystemCreate failed: 0x{:08X}", status as u32));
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
        Ok(Self { fs, _api: api })
    }
}

impl Drop for HelloMount {
    fn drop(&mut self) {
        unsafe {
            (self._api.stop_dispatcher)(self.fs);
            (self._api.remove_mount_point)(self.fs);
            (self._api.delete)(self.fs);
        }
    }
}
