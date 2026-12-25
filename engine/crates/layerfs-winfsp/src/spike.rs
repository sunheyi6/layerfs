//! Windows native spike: open a PostgreSQL Store, bind one Branch and drive
//! the layerfs-vfs request ports without a Unix daemon.
#![cfg(windows)]
use layerfs_history::WorkspaceId;
use layerfs_overlay::KernelMount;
use layerfs_persistence::PostgresSelection;
use layerfs_store_service::store::BoundWorkspace;
use layerfs_store_service::StoreService;
use layerfs_telemetry::timer::Timing;
use layerfs_vfs::ports::mount::{Fence, MountServices};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::thread::{self, Thread};
use std::time::Duration;

struct ThreadWake(Thread);
impl std::task::Wake for ThreadWake {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

pub fn block_on<F: Future>(future: F) -> F::Output {
    let waker = std::task::Waker::from(Arc::new(ThreadWake(thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = Box::pin(future);
    loop {
        match Pin::as_mut(&mut future).poll(&mut context) {
            Poll::Ready(value) => return value,
            Poll::Pending => thread::park_timeout(Duration::from_millis(50)),
        }
    }
}

pub fn decode_hex32(text: &str) -> Result<[u8; 32], String> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return Err(format!("expected 64 hex characters, got {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    for (i, pair) in bytes.chunks(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16).ok_or("bad hex")?;
        let lo = (pair[1] as char).to_digit(16).ok_or("bad hex")?;
        out[i] = (hi * 16 + lo) as u8;
    }
    Ok(out)
}

pub fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16).ok_or("bad hex")?;
        let lo = (pair[1] as char).to_digit(16).ok_or("bad hex")?;
        out.push((hi * 16 + lo) as u8);
    }
    Ok(out)
}

/// One bound Workspace and the services that outlive it.
pub struct Bound {
    pub service: StoreService,
    pub workspace: Arc<BoundWorkspace>,
    pub mount: KernelMount,
    pub services: Arc<dyn MountServices>,
    pub fence: Fence,
    pub last_request: std::sync::atomic::AtomicU64,
}

impl Bound {
    pub fn open(
        url: &str,
        schema: &str,
        binding_hex: &str,
        cursor_hex: &str,
        project: &str,
        branch: &str,
        template: PathBuf,
    ) -> Result<Self, String> {
        let binding = decode_hex(binding_hex)?;
        let cursor = decode_hex32(cursor_hex)?;
        if let Some(parent) = template.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let selection = PostgresSelection::new(url, schema);
        let service = StoreService::open_postgres(&selection, &binding, cursor, &template)
            .map_err(|e| format!("open_postgres: {e:?}"))?;
        let mut seed = [0u8; 32];
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        seed[..8].copy_from_slice(&(nanos as u64).to_be_bytes());
        seed[8..12].copy_from_slice(&std::process::id().to_be_bytes());
        seed[12..16].copy_from_slice(&((nanos >> 64) as u32).to_be_bytes());
        let workspace_id = WorkspaceId::from_authority(seed).map_err(|e| e.to_string())?;
        let (bound, _) = Timing::disabled("bind", |timing| {
            service.bind_named(workspace_id, project, branch, timing)
        });
        let workspace = bound.map_err(|e| format!("bind_named: {e:?}"))?;
        let operation = workspace.operation().map_err(|e| format!("operation: {e:?}"))?;
        let root = operation
            .workspace()
            .base()
            .map_err(|e| format!("base: {e:?}"))?
            .root()
            .root_inode()
            .serial();
        operation
            .workspace()
            .prepare_serials(operation.ports())
            .map_err(|e| format!("prepare_serials: {e:?}"))?;
        let route = operation.workspace().route();
        let mount = operation
            .overlay()
            .kernel_mount(route, root)
            .map_err(|e| format!("kernel_mount: {e:?}"))?;
        drop(operation);
        let services: Arc<dyn MountServices> = Arc::new(crate::ports::Mounted(workspace.clone()));
        Ok(Self {
            service,
            workspace,
            mount,
            services,
            fence: Fence::default(),
            last_request: std::sync::atomic::AtomicU64::new(1),
        })
    }

    pub fn next_request(&self) -> u64 {
        self.last_request
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }
}

impl Drop for Bound {
    fn drop(&mut self) {
        let _ = self.workspace.close();
        let _ = self.fence;
    }
}
