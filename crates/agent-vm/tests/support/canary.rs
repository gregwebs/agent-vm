use std::path::Path;

/// Sparse ext4 image under `$AGENT_VM_STATE_DIR/msb-home/sandboxes/…` —
/// measured here: `upper.ext4`, apparent size 17 GiB, seconds to read, and it is
/// a hole in a fresh sandbox. agent-vm's credential path never writes to it: a
/// value is at most 4096 bytes and travels to the proxy through a pipe, not a
/// file. `rootfs.raw` and `disk.raw` are the SDK's flat-rootfs and
/// disk-image-rootfs names.
pub const RUNTIME_DISK_IMAGES: &[&str] = &["upper.ext4", "rootfs.raw", "disk.raw"];

/// No file under `path` holds `canary`.
///
/// Only [`RUNTIME_DISK_IMAGES`] is skipped, and only by name: a size cap would
/// silently skip exactly the file a bug would have to write, and the sweep is
/// called at ten sites including pre-#202 ones, so weakening it weakens evidence
/// this branch did not write.
pub fn assert_no_canary_files(path: &Path, canary: &str) {
    if !path.exists() {
        return;
    }
    for entry in std::fs::read_dir(path).unwrap() {
        let entry = entry.unwrap();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            assert_no_canary_files(&entry.path(), canary);
        } else if file_type.is_file() {
            if RUNTIME_DISK_IMAGES
                .iter()
                .any(|image| entry.file_name() == *image)
            {
                continue;
            }
            let bytes = match std::fs::read(entry.path()) {
                Ok(bytes) => bytes,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => panic!("read {}: {err}", entry.path().display()),
            };
            assert!(
                !bytes
                    .windows(canary.len())
                    .any(|bytes| bytes == canary.as_bytes()),
                "canary in durable file"
            );
        }
    }
}
