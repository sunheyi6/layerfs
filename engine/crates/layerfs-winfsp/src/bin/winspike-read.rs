//! Reads one file of the winspike Branch through the layerfs-vfs ports on Windows.
#[cfg(windows)]
fn main() {
    use layerfs_content::filesystem::PathName;
    use layerfs_vfs::ports::mount::RequestServices;
    use layerfs_vfs::requests::{KernelData, KernelRead, ReadDataInput};
    use layerfs_vfs::KernelReadOperation;
    use layerfs_winfsp::spike::{block_on, Bound};
    use std::sync::Arc;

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
    println!("bound: mount root serial = {}", bound.mount.root_serial());
    let root = bound.mount.root_serial();
    let services: Arc<dyn RequestServices> = match bound.services.request(&bound.fence) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("request: {e}");
            std::process::exit(1);
        }
    };
    let name = PathName::new("README.md").unwrap();
    let answer = block_on(KernelRead::prepare(
        services,
        bound.mount,
        bound.next_request(),
        root,
        None,
        KernelReadOperation::Lookup {
            parent: root,
            name,
        },
    ));
    let answer = match answer {
        Ok(a) => a,
        Err(e) => {
            eprintln!("lookup failed: {e}");
            std::process::exit(1);
        }
    };
    let value = match answer.value() {
        Ok(v) => v,
        Err(r) => {
            eprintln!("lookup refused: {r:?}");
            std::process::exit(1);
        }
    };
    let serial = value.stat.serial;
    println!(
        "lookup README.md -> serial {} kind {:?} size {}",
        serial, value.stat.kind, value.stat.logical_len
    );
    let _ = block_on(answer.dispose());

    let services = bound.services.request(&bound.fence).unwrap();
    let open = block_on(KernelRead::prepare(
        services,
        bound.mount,
        bound.next_request(),
        serial,
        None,
        KernelReadOperation::Open {
            serial,
            writable: false,
        },
    ))
    .unwrap();
    let file = open.value().unwrap().file.expect("open file");
    let handle = file.owner_id();
    println!("opened serial {serial} handle {handle}");
    drop(open);

    let services = bound.services.request(&bound.fence).unwrap();
    let data = block_on(KernelData::read(
        services,
        bound.mount,
        bound.next_request(),
        serial,
        Some(handle),
        ReadDataInput::File {
            offset: 0,
            length: 4096,
        },
    ));
    match data {
        Ok(Ok(bytes)) => {
            println!("read {} bytes:", bytes.bytes().len());
            print!("{}", String::from_utf8_lossy(bytes.bytes()));
        }
        Ok(Err(r)) => eprintln!("read refused: {r:?}"),
        Err(e) => eprintln!("read failed: {e}"),
    }
}

#[cfg(not(windows))]
fn main() {}
