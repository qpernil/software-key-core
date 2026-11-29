//! Atomic file publication, Unix state-file locking, and durable mutation scheduling.
//!
//! File publication is portable; directory syncing is supported on Unix. Unix
//! consumers can also use state locks and the background persistence scheduler.
//! Callers own serialization, restoration, mutation policy, and device lifecycle.

mod file;
pub use file::{
    FilePermissions, PublishMode, publish_file, replace_file_atomically, sync_directory,
};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::{
    MutationReceipt, PersistenceMode, StateLock, StatePersistence, StatePersistenceHandle,
};
