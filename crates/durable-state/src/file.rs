use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT_TEMPORARY_FILE: AtomicU64 = AtomicU64::new(0);

/// How a fully written file becomes visible at its destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublishMode {
    /// Atomically replace the destination, or create it when absent.
    Replace,
    /// Publish with a hard link, failing with `AlreadyExists` rather than overwriting.
    CreateNew,
}

/// Permissions used when creating the temporary file that becomes the destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FilePermissions {
    /// Request mode `0600` on Unix. Other platforms use their normal inherited ACLs.
    Private,
    /// Use OS defaults: mode `0666`, filtered by the process umask, on Unix.
    Default,
}

/// Write and sync a complete file, atomically publish it, and sync its directory.
///
/// The temporary file is created beside the destination with exclusive creation
/// and is removed on failure. `CreateNew` requires hard-link support and never
/// overwrites an existing entry. Files are closed before publication on every
/// platform. Directory syncing is available on Unix; other platforms sync the
/// file without providing the same directory-entry durability guarantee.
///
/// Callers must control the containing directory and enforce their own locking,
/// validation, and conflict policy. This function does not acquire a state lock.
/// An error after publication can leave the complete destination visible; it
/// does not imply that the destination is unchanged or durably committed.
pub fn publish_file(
    path: &Path,
    encoded: &[u8],
    mode: PublishMode,
    permissions: FilePermissions,
) -> io::Result<()> {
    publish_with_operations(path, encoded, mode, permissions, &Filesystem)
}

/// Replace one mutable state image using private file permissions.
///
/// Unix device owners keep the containing directory private and hold the
/// appropriate `StateLock` throughout state restoration and writes. This API
/// retains the existing device-writer contract; see [`publish_file`] for platform
/// guarantees and error handling after publication.
pub fn replace_file_atomically(path: &Path, encoded: &[u8]) -> io::Result<()> {
    publish_file(
        path,
        encoded,
        PublishMode::Replace,
        FilePermissions::Private,
    )
}

/// Sync a containing directory on Unix; return success without syncing elsewhere.
///
/// Non-Unix callers must not interpret success as a directory-entry durability
/// guarantee. This preserves the local provider's existing platform behavior.
pub fn sync_directory(directory: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(directory)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = directory;
    Ok(())
}

struct TemporaryFile {
    path: PathBuf,
    file: Option<File>,
}

impl TemporaryFile {
    fn create(directory: &Path, permissions: FilePermissions) -> io::Result<Self> {
        loop {
            let id = NEXT_TEMPORARY_FILE.fetch_add(1, Ordering::Relaxed);
            let path = directory.join(format!(".durable-state-{}-{id}.tmp", std::process::id(),));
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(match permissions {
                    FilePermissions::Private => 0o600,
                    FilePermissions::Default => 0o666,
                });
            }
            #[cfg(not(unix))]
            let _ = permissions;
            match options.open(&path) {
                Ok(file) => {
                    return Ok(Self {
                        path,
                        file: Some(file),
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
    }

    fn close(&mut self) {
        drop(self.file.take());
    }
}

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        self.close();
        let _ = fs::remove_file(&self.path);
    }
}

// Keep the filesystem boundary private so tests can inject partial writes and
// sync failures while exercising the real temporary-file and publication logic.
trait FileOperations {
    fn write(&self, file: &mut File, encoded: &[u8]) -> io::Result<()> {
        file.write_all(encoded)
    }

    fn sync_file(&self, file: &File) -> io::Result<()> {
        file.sync_all()
    }

    fn publish(&self, temporary: &Path, path: &Path, mode: PublishMode) -> io::Result<()> {
        match mode {
            PublishMode::Replace => fs::rename(temporary, path),
            PublishMode::CreateNew => fs::hard_link(temporary, path),
        }
    }

    fn sync_directory(&self, directory: &Path) -> io::Result<()> {
        sync_directory(directory)
    }
}

struct Filesystem;
impl FileOperations for Filesystem {}

fn publish_with_operations(
    path: &Path,
    encoded: &[u8],
    mode: PublishMode,
    permissions: FilePermissions,
    operations: &impl FileOperations,
) -> io::Result<()> {
    if path.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file destination has no filename",
        ));
    }
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temporary = TemporaryFile::create(directory, permissions)?;
    let file = temporary
        .file
        .as_mut()
        .expect("temporary file remains open until publication");
    operations.write(file, encoded)?;
    operations.sync_file(file)?;
    temporary.close();
    operations.publish(&temporary.path, path, mode)?;
    let cleanup = match mode {
        PublishMode::Replace => Ok(()),
        PublishMode::CreateNew => fs::remove_file(&temporary.path),
    };
    // Once published, sync the destination entry even if temporary-link cleanup
    // failed. Both failures remain errors rather than acknowledging durability.
    operations.sync_directory(directory)?;
    cleanup
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Operation {
        Write,
        FileSync,
        Publish,
        DirectorySync,
    }

    struct Faults {
        fail_at: Option<Operation>,
        observed: RefCell<Vec<Operation>>,
    }

    impl Faults {
        fn record(&self, operation: Operation) -> io::Result<()> {
            self.observed.borrow_mut().push(operation);
            if self.fail_at == Some(operation) {
                Err(io::Error::other("injected filesystem failure"))
            } else {
                Ok(())
            }
        }
    }

    impl FileOperations for Faults {
        fn write(&self, file: &mut File, encoded: &[u8]) -> io::Result<()> {
            // Leave a genuinely partial temporary image when the write fails.
            if self.fail_at == Some(Operation::Write) {
                file.write_all(&encoded[..encoded.len().min(2)])?;
            }
            self.record(Operation::Write)?;
            Filesystem.write(file, encoded)
        }
        fn sync_file(&self, file: &File) -> io::Result<()> {
            self.record(Operation::FileSync)?;
            Filesystem.sync_file(file)
        }
        fn publish(&self, temporary: &Path, path: &Path, mode: PublishMode) -> io::Result<()> {
            self.record(Operation::Publish)?;
            Filesystem.publish(temporary, path, mode)
        }
        fn sync_directory(&self, directory: &Path) -> io::Result<()> {
            self.record(Operation::DirectorySync)?;
            Filesystem.sync_directory(directory)
        }
    }

    struct TestDirectory(PathBuf);
    impl TestDirectory {
        fn new() -> Self {
            let id = NEXT_TEMPORARY_FILE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("durable-state-fault-{}-{id}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn syncs_file_before_publication_and_directory_afterwards() {
        for mode in [PublishMode::Replace, PublishMode::CreateNew] {
            let directory = TestDirectory::new();
            let path = directory.0.join("state");
            let operations = Faults {
                fail_at: None,
                observed: RefCell::default(),
            };
            publish_with_operations(
                &path,
                b"new image",
                mode,
                FilePermissions::Private,
                &operations,
            )
            .unwrap();
            assert_eq!(
                *operations.observed.borrow(),
                [
                    Operation::Write,
                    Operation::FileSync,
                    Operation::Publish,
                    Operation::DirectorySync
                ]
            );
            assert_eq!(fs::read(path).unwrap(), b"new image");
            assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
        }
    }

    #[test]
    fn failures_before_publication_preserve_existing_state_and_remove_partial_files() {
        for mode in [PublishMode::Replace, PublishMode::CreateNew] {
            for fail_at in [Operation::Write, Operation::FileSync, Operation::Publish] {
                let directory = TestDirectory::new();
                let path = directory.0.join("state");
                if mode == PublishMode::Replace {
                    fs::write(&path, b"old image").unwrap();
                }
                let operations = Faults {
                    fail_at: Some(fail_at),
                    observed: RefCell::default(),
                };
                let error = publish_with_operations(
                    &path,
                    b"new image",
                    mode,
                    FilePermissions::Private,
                    &operations,
                )
                .unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::Other);
                if mode == PublishMode::Replace {
                    assert_eq!(fs::read(path).unwrap(), b"old image");
                    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
                } else {
                    assert!(!path.exists());
                    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 0);
                }
                assert_eq!(operations.observed.borrow().last(), Some(&fail_at));
            }
        }
    }

    #[test]
    fn directory_sync_failure_is_reported_after_complete_publication() {
        for mode in [PublishMode::Replace, PublishMode::CreateNew] {
            let directory = TestDirectory::new();
            let path = directory.0.join("state");
            let operations = Faults {
                fail_at: Some(Operation::DirectorySync),
                observed: RefCell::default(),
            };
            let error = publish_with_operations(
                &path,
                b"new image",
                mode,
                FilePermissions::Private,
                &operations,
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Other);
            assert_eq!(fs::read(path).unwrap(), b"new image");
            assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
        }
    }
}
