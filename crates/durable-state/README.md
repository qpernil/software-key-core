# durable-state

`durable-state` supplies atomic file publication, Unix state-file locking, and
background persistence scheduling. It is a separate crate in the
`software-key-core` workspace and has no dependency on the cryptographic crate.
Its only external dependency is `libc` on Unix. File publication is portable;
state locking and background scheduling are available on Unix-family targets.

## File publication

- `publish_file` exclusively creates a temporary file beside the destination,
  writes and syncs the complete bytes, closes the file, and publishes it. A
  `PublishMode::Replace` rename replaces a mutable file. `PublishMode::CreateNew`
  uses a hard link and returns `AlreadyExists` without overwriting an existing
  entry; it requires filesystem hard-link support. Temporary files use the
  `.durable-state-<pid>-<counter>.tmp` pattern and are cleaned up on failure.
- `FilePermissions::Private` requests mode `0600` on Unix.
  `FilePermissions::Default` uses ordinary OS file-creation permissions, including
  the process umask on Unix. Other platforms use inherited filesystem ACLs.
- Publication and `sync_directory` sync the containing directory on Unix.
  Non-Unix targets sync file contents without a directory-entry durability
  guarantee. Callers must control the containing directory and supply their own
  validation, conflict handling, and locking policy.
- A failure after publication can leave a complete destination visible without
  acknowledging durability. A failed no-overwrite write leaves conflict
  decisions to its caller. A caller accepting a competing file can call
  `sync_directory` before acknowledging that file's directory entry.
- `replace_file_atomically` retains the device-writer API: replacement with
  private permissions and the platform guarantees above. Unix device owners
  keep the directory private and hold the appropriate `StateLock`.

## State ownership and scheduling

- `StateLock` acquires a nonblocking exclusive lock on a separate mode-`0600`
  lock file. Hold it from before state restoration until after the final writer
  shutdown. Dropping the guard explicitly releases the kernel lock, including
  when a subprocess has inherited a descriptor. The lock file remains on disk.
- `StatePersistence` owns a state value and a background writer. Immediate mode
  waits for a recorded mutation to persist; batched mode schedules writes from
  the first pending mutation. Handles expose mutation receipts, health checks,
  and explicit flushing. Shutdown flushes pending state and joins the writer;
  writer failures fail outstanding receipts and notify the caller.

Callers supply the path and encoder, or use `StatePersistence::start_with_writer`
to supply a durable writer for a batch of independent records. A successful
writer completes every write represented by its snapshot before acknowledging
the corresponding mutation epochs. A batch does not make multiple files an
atomic transaction. Encoders may return any buffer implementing `AsRef<[u8]>`.
The writer borrows that buffer and drops it before acknowledging the snapshot,
including on error. Callers with sensitive data can return a zeroizing buffer.

Check handle health under the state mutex before changing state and register
the mutation before releasing the mutex. Release it before waiting for receipts,
flushing, shutting down, or dropping the owner. Shutdown takes the same mutex
to finish admitted transactions, then rejects new health checks, mutations and
flushes with `BrokenPipe`. Previously issued receipts retain their normal
durability semantics while the writer drains. Writer failures take precedence
over the shutdown error.

State formats, filenames, restoration and factory policy, mutation decisions,
encryption, authorization, and device lifecycle belong to consumers. The crate
provides filesystem durability mechanics rather than encrypted storage.

## Consumers

`virtual-yubikey-core::storage` uses one device lock and writer for its independent
applet records. `virtual-yubihsm-core` uses the same mechanics in its optional
`persistent-runtime`. Those APIs serve USB workers, the YubiHSM I2C frontend,
pkcs11rs's persistent embedded YubiKeys, and connector-hosted virtual YubiHSMs.
The provider also uses file publication directly for immutable local objects,
software-token header generations, and YubiHSM device-trust records.

Sibling repositories depend directly on this package:

```toml
durable-state = { path = "../software-key-core/crates/durable-state" }
```

Adjust the relative path for a nested workspace package. The crate is not
currently published.

## Verification

From the repository root:

```console
cargo test --locked -p durable-state
```

Tests cover concurrent no-overwrite publication, complete-image replacement,
file permissions, partial-write and sync failures, temporary-file cleanup, and
file/directory sync ordering. Unix tests also cover exclusive ownership,
inherited-descriptor release, symlink rejection, batching, mutations during
writes, immediate acknowledgements, failure propagation, shutdown flushing,
and rejection of work during and after shutdown.
These tests verify the publication protocol rather than every filesystem's
behavior during physical power loss.
