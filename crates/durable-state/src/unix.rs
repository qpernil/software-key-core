use crate::replace_file_atomically;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

/// Durability policy for recorded mutations.
///
/// Immediate mode waits for the corresponding write before a mutation receipt
/// completes; batched mode schedules a write after the first pending mutation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PersistenceMode {
    Batched(Duration),
    Immediate,
}

/// An exclusive, process-lifetime lock protecting one persistent device.
///
/// The lock file is deliberately separate from atomically replaced state
/// files. Keep this value alive from before state restoration until after the
/// final persistence flush. Drop explicitly releases the kernel lock so a
/// descriptor inherited by a subprocess cannot extend the owner's lifetime.
#[must_use = "the state lock must be held for the entire persistence lifetime"]
#[derive(Debug)]
pub struct StateLock {
    _file: File,
    path: PathBuf,
}

impl StateLock {
    pub fn acquire(path: PathBuf) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|error| lock_error(&path, "open", error))?;
        file.try_lock()
            .map_err(|error| lock_error(&path, "acquire", error.into()))?;
        Ok(Self { _file: file, path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StateLock {
    fn drop(&mut self) {
        // Closing only this descriptor can leave flock held by a descriptor
        // inherited during another thread's fork/exec. End the guard's lock
        // ownership explicitly before File closes its descriptor.
        while let Err(error) = self._file.unlock() {
            if error.kind() != io::ErrorKind::Interrupted {
                break;
            }
        }
    }
}

fn lock_error(path: &Path, operation: &str, error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!(
            "{operation} persistent state lock {}: {error}",
            path.display()
        ),
    )
}

impl PersistenceMode {
    fn validate(self) -> io::Result<()> {
        match self {
            Self::Batched(delay) if delay.is_zero() => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "persistence batching delay must be nonzero",
            )),
            Self::Batched(_) | Self::Immediate => Ok(()),
        }
    }
}

/// Owns a state value and its background persistence thread.
///
/// The caller owns the state-file lock, encoding format, and restoration policy.
/// Mutations must be reported through a handle after updating the state.
pub struct StatePersistence<T> {
    handle: StatePersistenceHandle<T>,
    thread: Option<thread::JoinHandle<io::Result<()>>>,
}

/// Cloneable access to the state and its durable-mutation schedule.
pub struct StatePersistenceHandle<T> {
    state: Arc<Mutex<T>>,
    scheduling: Arc<Scheduling>,
}

impl<T> Clone for StatePersistenceHandle<T> {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
            scheduling: Arc::clone(&self.scheduling),
        }
    }
}

/// A recorded mutation's completion or persistence-failure result.
pub struct MutationReceipt {
    scheduling: Arc<Scheduling>,
    mutation_epoch: u64,
    wait_for_persistence: bool,
}

struct Scheduling {
    mode: PersistenceMode,
    state: Mutex<ScheduleState>,
    changed: Condvar,
}

#[derive(Default)]
struct ScheduleState {
    mutation_epoch: u64,
    persisted_epoch: u64,
    deadline: Option<Instant>,
    force: bool,
    stopping: bool,
    failure: Option<StoredError>,
}

#[derive(Clone)]
struct StoredError {
    kind: io::ErrorKind,
    message: String,
}

impl StoredError {
    fn capture(error: &io::Error) -> Self {
        Self {
            kind: error.kind(),
            message: error.to_string(),
        }
    }

    fn to_io_error(&self) -> io::Error {
        io::Error::new(self.kind, self.message.clone())
    }
}

impl<T: Send + 'static> StatePersistence<T> {
    /// The writer borrows the encoder's buffer, allowing callers to retain
    /// zeroizing ownership through publication and on write failure.
    pub fn start<E, B, F>(
        state: T,
        path: PathBuf,
        mode: PersistenceMode,
        encode: E,
        on_failure: F,
    ) -> io::Result<Self>
    where
        E: Fn(&T) -> io::Result<B> + Send + 'static,
        B: AsRef<[u8]>,
        F: Fn() + Send + 'static,
    {
        Self::start_with_writer(
            state,
            mode,
            encode,
            move |encoded| replace_file_atomically(&path, encoded),
            on_failure,
        )
    }

    /// Start one scheduler with a caller-supplied durable writer.
    ///
    /// The writer must complete all writes represented by the encoded snapshot
    /// before returning success. A failure stops scheduling and fails outstanding
    /// receipts, just as with the built-in atomic single-file writer.
    pub fn start_with_writer<E, B, W, F>(
        state: T,
        mode: PersistenceMode,
        encode: E,
        write: W,
        on_failure: F,
    ) -> io::Result<Self>
    where
        E: Fn(&T) -> io::Result<B> + Send + 'static,
        B: AsRef<[u8]>,
        W: Fn(&[u8]) -> io::Result<()> + Send + 'static,
        F: Fn() + Send + 'static,
    {
        mode.validate()?;
        let state = Arc::new(Mutex::new(state));
        let scheduling = Arc::new(Scheduling {
            mode,
            state: Mutex::new(ScheduleState::default()),
            changed: Condvar::new(),
        });
        let thread_state = Arc::clone(&state);
        let thread_scheduling = Arc::clone(&scheduling);
        let thread = thread::Builder::new()
            .name("state-persistence".to_owned())
            .spawn(move || {
                let result = run_persistence(thread_state, &thread_scheduling, &encode, &write);
                if let Err(error) = &result {
                    let mut schedule = lock(&thread_scheduling.state);
                    schedule.failure = Some(StoredError::capture(error));
                    thread_scheduling.changed.notify_all();
                    drop(schedule);
                    on_failure();
                }
                result
            })?;
        Ok(Self {
            handle: StatePersistenceHandle { state, scheduling },
            thread: Some(thread),
        })
    }
}

impl<T> StatePersistence<T> {
    pub fn handle(&self) -> StatePersistenceHandle<T> {
        self.handle.clone()
    }

    pub fn flush(&self) -> io::Result<()> {
        self.handle.flush()
    }

    /// Finish admitted mutations and join the writer. Release the state
    /// mutex before shutting down or dropping the owner.
    pub fn shutdown(mut self) -> io::Result<()> {
        self.request_stop();
        self.join()
    }

    fn request_stop(&self) {
        // Serialize shutdown with callers that check health and register
        // their mutation under the state mutex. Keep the writer's lock order.
        let _state = lock(&self.handle.state);
        let mut schedule = lock(&self.handle.scheduling.state);
        schedule.stopping = true;
        schedule.force = true;
        self.handle.scheduling.changed.notify_all();
    }

    fn join(&mut self) -> io::Result<()> {
        let Some(thread) = self.thread.take() else {
            return Ok(());
        };
        thread
            .join()
            .map_err(|_| io::Error::other("state persistence thread panicked"))?
    }
}

impl<T> Drop for StatePersistence<T> {
    fn drop(&mut self) {
        if self.thread.is_none() {
            return;
        }
        self.request_stop();
        let _ = self.join();
    }
}

impl<T> StatePersistenceHandle<T> {
    pub fn state(&self) -> &Arc<Mutex<T>> {
        &self.state
    }

    /// Records one durable transaction while the caller still holds the state
    /// mutex. Drop that state guard before waiting on the returned receipt.
    pub fn record_mutation(&self) -> io::Result<MutationReceipt> {
        let mut schedule = lock(&self.scheduling.state);
        check_running(&schedule)?;
        let mutation_epoch = schedule
            .mutation_epoch
            .checked_add(1)
            .ok_or_else(|| io::Error::other("persistence mutation epoch exhausted"))?;
        schedule.mutation_epoch = mutation_epoch;
        let wait_for_persistence = self.scheduling.mode == PersistenceMode::Immediate;
        match self.scheduling.mode {
            PersistenceMode::Batched(delay) => {
                if schedule.deadline.is_none() {
                    schedule.deadline = Some(Instant::now() + delay);
                }
            }
            PersistenceMode::Immediate => schedule.force = true,
        }
        self.scheduling.changed.notify_all();
        Ok(MutationReceipt {
            scheduling: Arc::clone(&self.scheduling),
            mutation_epoch,
            wait_for_persistence,
        })
    }

    pub fn flush(&self) -> io::Result<()> {
        let target = {
            let mut schedule = lock(&self.scheduling.state);
            check_running(&schedule)?;
            let target = schedule.mutation_epoch;
            if schedule.persisted_epoch >= target {
                return Ok(());
            }
            schedule.force = true;
            self.scheduling.changed.notify_all();
            target
        };
        wait_for_epoch(&self.scheduling, target)
    }

    /// Check while holding the state mutex before beginning a transaction.
    /// Already issued receipts remain valid while the writer drains.
    pub fn check_health(&self) -> io::Result<()> {
        check_running(&lock(&self.scheduling.state))
    }
}

impl MutationReceipt {
    pub fn wait(self) -> io::Result<()> {
        if self.wait_for_persistence {
            wait_for_epoch(&self.scheduling, self.mutation_epoch)
        } else {
            check_failure(&lock(&self.scheduling.state))
        }
    }

    pub fn mutation_epoch(&self) -> u64 {
        self.mutation_epoch
    }
}

fn run_persistence<T, E, B, W>(
    state: Arc<Mutex<T>>,
    scheduling: &Scheduling,
    encode: &E,
    write: &W,
) -> io::Result<()>
where
    E: Fn(&T) -> io::Result<B>,
    B: AsRef<[u8]>,
    W: Fn(&[u8]) -> io::Result<()>,
{
    loop {
        if !wait_until_due(scheduling)? {
            return Ok(());
        }
        let (encoded, snapshot_epoch) = {
            let state = lock(&state);
            let snapshot_epoch = lock(&scheduling.state).mutation_epoch;
            (encode(&state)?, snapshot_epoch)
        };
        write(encoded.as_ref())?;
        drop(encoded);

        let mut schedule = lock(&scheduling.state);
        schedule.persisted_epoch = snapshot_epoch;
        if schedule.mutation_epoch == snapshot_epoch {
            schedule.deadline = None;
        } else if schedule.deadline.is_none() {
            schedule.deadline = match scheduling.mode {
                PersistenceMode::Batched(delay) => Some(Instant::now() + delay),
                PersistenceMode::Immediate => None,
            };
            if scheduling.mode == PersistenceMode::Immediate {
                schedule.force = true;
            }
        }
        scheduling.changed.notify_all();
    }
}

fn wait_until_due(scheduling: &Scheduling) -> io::Result<bool> {
    let mut schedule = lock(&scheduling.state);
    loop {
        check_failure(&schedule)?;
        if schedule.mutation_epoch == schedule.persisted_epoch {
            if schedule.stopping {
                return Ok(false);
            }
            schedule.force = false;
            schedule.deadline = None;
        } else if schedule.force
            || schedule.stopping
            || schedule
                .deadline
                .is_some_and(|deadline| deadline <= Instant::now())
        {
            schedule.force = false;
            schedule.deadline = None;
            return Ok(true);
        }

        schedule = match schedule.deadline {
            Some(deadline) => {
                let timeout = deadline.saturating_duration_since(Instant::now());
                scheduling
                    .changed
                    .wait_timeout(schedule, timeout)
                    .unwrap_or_else(|error| error.into_inner())
                    .0
            }
            None => scheduling
                .changed
                .wait(schedule)
                .unwrap_or_else(|error| error.into_inner()),
        };
    }
}

fn wait_for_epoch(scheduling: &Scheduling, target: u64) -> io::Result<()> {
    let mut schedule = lock(&scheduling.state);
    while schedule.persisted_epoch < target {
        check_failure(&schedule)?;
        schedule = scheduling
            .changed
            .wait(schedule)
            .unwrap_or_else(|error| error.into_inner());
    }
    Ok(())
}

fn check_running(schedule: &ScheduleState) -> io::Result<()> {
    check_failure(schedule)?;
    if schedule.stopping {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "state persistence is shutting down",
        ));
    }
    Ok(())
}

fn check_failure(schedule: &ScheduleState) -> io::Result<()> {
    match &schedule.failure {
        Some(error) => Err(error.to_io_error()),
        None => Ok(()),
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc;

    #[test]
    fn state_lock_excludes_another_owner_and_survives_as_a_file() {
        let directory =
            std::env::temp_dir().join(format!("durable-state-lock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir(&directory).unwrap();
        let path = directory.join("device.lock");

        let first = StateLock::acquire(path.clone()).unwrap();
        assert_eq!(first.path(), path);
        let error = StateLock::acquire(path.clone()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);

        drop(first);
        let second = StateLock::acquire(path.clone()).unwrap();
        drop(second);
        assert!(path.exists());

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn state_lock_releases_while_an_inherited_descriptor_remains_open() {
        let directory = std::env::temp_dir().join(format!(
            "durable-state-lock-inherited-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir(&directory).unwrap();
        let path = directory.join("device.lock");
        let first = StateLock::acquire(path.clone()).unwrap();
        // A clone shares the open file description just like a descriptor
        // inherited between fork and exec.
        let inherited = first._file.try_clone().unwrap();

        drop(first);
        let reacquired = StateLock::acquire(path.clone());
        // Release the duplicate before asserting so failure also cleans up.
        drop(inherited);
        let second = reacquired.expect("owner shutdown must release the lock before child exec");
        assert_eq!(
            StateLock::acquire(path).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(second);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn state_lock_does_not_follow_symlinks() {
        let directory =
            std::env::temp_dir().join(format!("durable-state-lock-symlink-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir(&directory).unwrap();
        let target = directory.join("target");
        fs::write(&target, b"untouched").unwrap();
        let link = directory.join("device.lock");
        symlink(&target, &link).unwrap();

        assert!(StateLock::acquire(link).is_err());
        assert_eq!(fs::read(target).unwrap(), b"untouched");
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn batched_mutations_coalesce_without_extending_the_first_deadline() {
        let writes = Arc::new(AtomicUsize::new(0));
        let last = Arc::new(Mutex::new(Vec::new()));
        let writes_for_thread = Arc::clone(&writes);
        let last_for_thread = Arc::clone(&last);
        let persistence = StatePersistence::start_with_writer(
            0_u64,
            PersistenceMode::Batched(Duration::from_millis(80)),
            |value| Ok(value.to_be_bytes().to_vec()),
            move |encoded| {
                writes_for_thread.fetch_add(1, Ordering::Relaxed);
                *lock(&last_for_thread) = encoded.to_vec();
                Ok(())
            },
            || {},
        )
        .unwrap();
        let handle = persistence.handle();

        {
            let mut value = lock(handle.state());
            *value = 1;
            handle.record_mutation().unwrap();
        }
        thread::sleep(Duration::from_millis(60));
        {
            let mut value = lock(handle.state());
            *value = 2;
            handle.record_mutation().unwrap();
        }

        thread::sleep(Duration::from_millis(50));
        persistence.flush().unwrap();
        assert_eq!(writes.load(Ordering::Relaxed), 1);
        assert_eq!(*lock(&last), 2_u64.to_be_bytes());
        persistence.shutdown().unwrap();
    }

    #[test]
    fn mutation_during_a_write_schedules_the_latest_snapshot() {
        let writes = Arc::new(AtomicUsize::new(0));
        let last = Arc::new(Mutex::new(Vec::new()));
        let (started_tx, started_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let writes_for_thread = Arc::clone(&writes);
        let last_for_thread = Arc::clone(&last);
        let persistence = StatePersistence::start_with_writer(
            0_u64,
            PersistenceMode::Batched(Duration::from_millis(10)),
            |value| Ok(value.to_be_bytes().to_vec()),
            move |encoded| {
                if writes_for_thread.fetch_add(1, Ordering::Relaxed) == 0 {
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                }
                *lock(&last_for_thread) = encoded.to_vec();
                Ok(())
            },
            || {},
        )
        .unwrap();
        let handle = persistence.handle();
        {
            let mut value = lock(handle.state());
            *value = 1;
            handle.record_mutation().unwrap();
        }
        started_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        let second = {
            let mut value = lock(handle.state());
            *value = 2;
            handle.record_mutation().unwrap()
        };
        release_tx.send(()).unwrap();
        second.wait().unwrap();
        persistence.flush().unwrap();
        assert_eq!(writes.load(Ordering::Relaxed), 2);
        assert_eq!(*lock(&last), 2_u64.to_be_bytes());
        let _ = persistence.shutdown();
    }

    #[test]
    fn immediate_mode_waits_for_each_mutation() {
        let writes = Arc::new(AtomicUsize::new(0));
        let writes_for_thread = Arc::clone(&writes);
        let persistence = StatePersistence::start_with_writer(
            0_u64,
            PersistenceMode::Immediate,
            |value| Ok(value.to_be_bytes().to_vec()),
            move |_| {
                writes_for_thread.fetch_add(1, Ordering::Relaxed);
                Ok(())
            },
            || {},
        )
        .unwrap();
        let handle = persistence.handle();
        for expected_epoch in 1..=3 {
            let receipt = {
                let mut value = lock(handle.state());
                *value = expected_epoch;
                handle.record_mutation().unwrap()
            };
            assert_eq!(receipt.mutation_epoch(), expected_epoch);
            receipt.wait().unwrap();
            assert_eq!(writes.load(Ordering::Relaxed), expected_epoch as usize);
        }
        let _ = persistence.shutdown();
    }

    #[test]
    fn persistence_failure_is_sticky_and_signalled() {
        let failed = Arc::new(AtomicBool::new(false));
        let failed_for_thread = Arc::clone(&failed);
        let persistence = StatePersistence::start_with_writer(
            0_u64,
            PersistenceMode::Immediate,
            |value| Ok(value.to_be_bytes().to_vec()),
            |_| Err(io::Error::other("injected persistence failure")),
            move || failed_for_thread.store(true, Ordering::Relaxed),
        )
        .unwrap();
        let handle = persistence.handle();
        let receipt = {
            let mut value = lock(handle.state());
            *value = 1;
            handle.record_mutation().unwrap()
        };
        assert!(receipt.wait().is_err());
        assert!(handle.record_mutation().is_err());
        assert!(persistence.shutdown().is_err());
        assert!(failed.load(Ordering::Relaxed));
    }

    #[test]
    fn shutdown_rejects_new_work_while_draining_accepted_receipts() {
        for mode in [
            PersistenceMode::Immediate,
            PersistenceMode::Batched(Duration::from_secs(30)),
        ] {
            let (started_tx, started_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let persistence = StatePersistence::start_with_writer(
                42_u64,
                mode,
                |value| Ok(value.to_be_bytes()),
                move |bytes| {
                    assert_eq!(bytes, 42_u64.to_be_bytes());
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Ok(())
                },
                || {},
            )
            .unwrap();
            let handle = persistence.handle();
            let receipt = handle.record_mutation().unwrap();
            let shutdown = thread::spawn(move || persistence.shutdown());
            started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let (schedule, _) = handle
                .scheduling
                .changed
                .wait_timeout_while(
                    lock(&handle.scheduling.state),
                    Duration::from_secs(5),
                    |state| !state.stopping,
                )
                .unwrap();
            assert!(schedule.stopping);
            drop(schedule);
            assert_eq!(
                handle.check_health().unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
            assert!(handle.record_mutation().is_err());
            assert!(handle.flush().is_err());
            release_tx.send(()).unwrap();
            shutdown.join().unwrap().unwrap();
            receipt.wait().unwrap();
            assert!(handle.record_mutation().is_err());
        }
    }

    #[test]
    fn shutdown_forces_a_pending_batch() {
        let writes = Arc::new(AtomicUsize::new(0));
        let writes_for_thread = Arc::clone(&writes);
        let persistence = StatePersistence::start_with_writer(
            0_u64,
            PersistenceMode::Batched(Duration::from_secs(30)),
            |value| Ok(value.to_be_bytes().to_vec()),
            move |_| {
                writes_for_thread.fetch_add(1, Ordering::Relaxed);
                Ok(())
            },
            || {},
        )
        .unwrap();
        let handle = persistence.handle();
        {
            let mut value = lock(handle.state());
            *value = 1;
            handle.record_mutation().unwrap();
        }
        persistence.shutdown().unwrap();
        assert_eq!(writes.load(Ordering::Relaxed), 1);
    }
}
