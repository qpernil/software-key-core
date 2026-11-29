use durable_state::{FilePermissions, PublishMode, publish_file, replace_file_atomically};
use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "durable-state-publication-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(path)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn replacement_readers_only_observe_complete_images() {
    let directory = TestDirectory::new();
    let path = directory.0.join("state");
    let old = vec![0x55; 64 * 1024];
    let new = vec![0xaa; old.len()];
    replace_file_atomically(&path, &old).unwrap();
    let done = Arc::new(AtomicBool::new(false));
    let barrier = Arc::new(Barrier::new(2));
    let reader = {
        let path = path.clone();
        let done = done.clone();
        let barrier = barrier.clone();
        let old = old.clone();
        let new = new.clone();
        thread::spawn(move || {
            barrier.wait();
            let mut reads = 0;
            loop {
                let bytes = fs::read(&path).unwrap();
                assert!(bytes == old || bytes == new);
                reads += 1;
                if done.load(Ordering::Acquire) {
                    break;
                }
            }
            reads
        })
    };
    barrier.wait();
    for n in 0..32 {
        replace_file_atomically(&path, if n % 2 == 0 { &new } else { &old }).unwrap();
    }
    done.store(true, Ordering::Release);
    assert!(reader.join().unwrap() > 0);
    assert_eq!(fs::read(&path).unwrap(), old);
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
}

#[test]
fn failed_replacement_leaves_the_destination_and_cleans_temporary_files() {
    let directory = TestDirectory::new();
    let destination = directory.0.join("destination");
    fs::create_dir(&destination).unwrap();
    fs::write(destination.join("existing"), b"untouched").unwrap();
    assert!(replace_file_atomically(&destination, b"replacement").is_err());
    assert_eq!(
        fs::read(destination.join("existing")).unwrap(),
        b"untouched"
    );
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
}

#[cfg(unix)]
#[test]
fn replacement_retains_private_file_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let directory = TestDirectory::new();
    let path = directory.0.join("state");
    fs::write(&path, b"old").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    replace_file_atomically(&path, b"new").unwrap();
    assert_eq!(
        fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn competing_creators_publish_exactly_one_complete_image() {
    let directory = TestDirectory::new();
    let path = directory.0.join("immutable");
    let barrier = Arc::new(Barrier::new(2));
    let handles = [vec![0x55; 64 * 1024], vec![0xaa; 64 * 1024]].map(|encoded| {
        let path = path.clone();
        let barrier = barrier.clone();
        thread::spawn(move || {
            barrier.wait();
            let result = publish_file(
                &path,
                &encoded,
                PublishMode::CreateNew,
                FilePermissions::Private,
            );
            (result, encoded)
        })
    });
    let results = handles.map(|handle| handle.join().unwrap());
    assert_eq!(
        results.iter().filter(|(result, _)| result.is_ok()).count(),
        1
    );
    let loser = results.iter().find(|(result, _)| result.is_err()).unwrap();
    assert_eq!(
        loser.0.as_ref().unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    let winner = &results.iter().find(|(result, _)| result.is_ok()).unwrap().1;
    assert_eq!(fs::read(&path).unwrap(), *winner);
    assert_eq!(
        publish_file(
            &path,
            b"replacement",
            PublishMode::CreateNew,
            FilePermissions::Private
        )
        .unwrap_err()
        .kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(path).unwrap(), *winner);
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
}

#[cfg(unix)]
#[test]
fn default_permissions_match_normal_file_creation() {
    use std::os::unix::fs::PermissionsExt;
    let directory = TestDirectory::new();
    let reference = directory.0.join("reference");
    fs::write(&reference, b"reference").unwrap();
    let path = directory.0.join("trust-record");
    publish_file(
        &path,
        b"public key",
        PublishMode::Replace,
        FilePermissions::Default,
    )
    .unwrap();
    assert_eq!(
        fs::metadata(path).unwrap().permissions().mode() & 0o777,
        fs::metadata(reference).unwrap().permissions().mode() & 0o777
    );
}

#[cfg(unix)]
#[test]
fn create_new_does_not_replace_or_follow_an_existing_symlink() {
    use std::os::unix::fs::symlink;
    let directory = TestDirectory::new();
    let target = directory.0.join("target");
    fs::write(&target, b"untouched").unwrap();
    let destination = directory.0.join("immutable");
    symlink(&target, &destination).unwrap();
    assert_eq!(
        publish_file(
            &destination,
            b"replacement",
            PublishMode::CreateNew,
            FilePermissions::Private
        )
        .unwrap_err()
        .kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert!(
        fs::symlink_metadata(&destination)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(target).unwrap(), b"untouched");
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 2);
}
