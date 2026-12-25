//! Mounts the winspike Branch as a WinFsp volume on Windows.
#[cfg(windows)]
fn main() {
    use layerfs_winfsp::spike::Bound;
    use layerfs_winfsp::workspace_fs::WorkspaceMount;

    let args: Vec<String> = std::env::args().collect();
    let mut mount = "Q:".to_string();
    let mut seconds = 20u64;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--seconds" => {
                i += 1;
                seconds = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(20);
            }
            other => mount = other.to_string(),
        }
        i += 1;
    }
    let url = "postgresql://layerfs:layerfs@127.0.0.1:55432/layerfs";
    let schema = "layerfs";
    let binding = "43cc98f6676187bd73dbbab4faab85f2cc1c55406a83d624e55abbfa6cc72a46";
    let cursor = "2cc1e1606542ce5d617744177d07f87f5ea424b609d1449aa4ad5d1a7749746a";
    let template = std::env::temp_dir().join("layerfs-winspike-overlay").join("overlay.sqlite");
    let bound = match Bound::open(url, schema, binding, cursor, "winspike", "work", template) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("open failed: {e}");
            std::process::exit(1);
        }
    };
    let mounted = match WorkspaceMount::start(&mount, bound) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("mount failed: {e}");
            std::process::exit(1);
        }
    };
    println!("mounted {mount}; stopping in {seconds}s");
    std::thread::sleep(std::time::Duration::from_secs(seconds));
    if let Err(e) = mounted.finish() {
        eprintln!("finish: {e}");
    }
    println!("unmounted");
}

#[cfg(not(windows))]
fn main() {}
