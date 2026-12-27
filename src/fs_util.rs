//! Shared atomic file-write and private directory helpers (`0o700` dirs / `0o600` files).
//!
//! Used across the durable queue (`queue.json`), Lean/runner payload sidecars,
//! signed receipt sidecars, and persistent quarantine state (`quarantined.json`).

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Create `dir` (and any missing parents) with mode `0o700` on Unix.
pub fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// Atomically write `bytes` to `path` via a sibling `0o600` temp file (`O_CREAT|O_EXCL`),
/// `sync_all()`, atomic `rename()`, and parent-directory `sync_all()`.
///
/// Missing parent directories are created with mode `0o700` on Unix. If `path` is an
/// existing symlink, `rename()` atomically replaces the symlink itself without modifying
/// its target. On any write/sync/rename failure, the temporary file is removed before
/// returning the error.
pub fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = parent {
        create_private_dir_all(dir)?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    let pid = std::process::id();
    let mut attempt = 0u32;
    let (temp_path, mut file) = loop {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = path.with_file_name(format!(".{file_name}.tmp-{pid}-{nanos}-{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => break (candidate, file),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists && attempt < 32 => {
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    };

    let write_res = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(err);
    }
    #[cfg(unix)]
    {
        if let Ok(dir) = fs::File::open(parent.unwrap_or_else(|| Path::new("."))) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn fresh_temp_dir(label: &str) -> PathBuf {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("pm-fs-util-{label}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[cfg(unix)]
    #[test]
    fn creates_0700_dirs_and_0600_files_and_replaces_symlinks_without_following() {
        use std::os::unix::fs::{symlink, MetadataExt};

        let root = fresh_temp_dir("perms");
        let nested = root.join("sub").join("state.json");
        atomic_write_bytes(&nested, b"{\"ok\":true}\n").unwrap();

        assert_eq!(fs::metadata(&root).unwrap().mode() & 0o777, 0o700);
        assert_eq!(
            fs::metadata(nested.parent().unwrap()).unwrap().mode() & 0o777,
            0o700
        );
        assert_eq!(fs::metadata(&nested).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&nested).unwrap(), b"{\"ok\":true}\n");

        // Replacing a symlink must replace the link itself and never overwrite its target.
        let target = root.join("untouched.txt");
        fs::write(&target, b"original-target").unwrap();
        let link = root.join("sub").join("link.json");
        symlink(&target, &link).unwrap();
        atomic_write_bytes(&link, b"replaced-directly").unwrap();
        assert!(!fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read(&link).unwrap(), b"replaced-directly");
        assert_eq!(fs::read(&target).unwrap(), b"original-target");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cleans_up_temp_file_on_rename_failure_and_rejects_non_dir_parent() {
        let root = fresh_temp_dir("err");
        create_private_dir_all(&root).unwrap();

        // Target is a directory -> rename fails and must leave no `.tmp-*` sibling.
        let dir_target = root.join("dir-target");
        fs::create_dir(&dir_target).unwrap();
        assert!(atomic_write_bytes(&dir_target, b"data").is_err());
        let leftover: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftover.is_empty(), "leaked temp files: {leftover:?}");

        // Parent path is a regular file -> fails cleanly.
        let file_parent = root.join("not-a-dir");
        fs::write(&file_parent, b"blocker").unwrap();
        assert!(atomic_write_bytes(&file_parent.join("child.json"), b"data").is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
