//! Mounts the in-memory hello volume for `--seconds N` (default 20).
#[cfg(windows)]
fn main() {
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
    match layerfs_winfsp::hello::HelloMount::start(&mount) {
        Ok(m) => {
            println!("mounted {mount}; stopping in {seconds}s");
            std::thread::sleep(std::time::Duration::from_secs(seconds));
            drop(m);
            println!("unmounted");
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("winfsp-hello runs on Windows only");
}
