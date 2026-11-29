# durable-state

`durable-state` supplies Unix state-file locking, atomic file replacement, and
background persistence scheduling. It is a separate crate in the
`software-key-core` workspace and has no dependency on the cryptographic crate.
Its only external dependency is `libc` on Unix. The persistence API is available
on Unix-family targets.

## Ownership and durability

- `StateLock` acquires a nonblocking exclusive lock on a separate mode-`0600`
  lock file. Hold it from before state restoration until after the final writer
  shutdown. Dropping the guard explicitly releases the kernel lock, including
  when a subprocess has inherited a descriptor. The lock file remains on disk.
- `replace_file_atomically` writes a mode-`0600` temporary file, syncs it, renames
  it over one state file, and syncs the containing directory. The caller keeps
  that directory private and holds the appropriate `StateLock`.
- `StatePersistence` owns a state value and a background writer. Immediate mode
  waits for a recorded mutation to persist; batched mode schedules writes from
  the first pending mutation. Handles expose mutation receipts, health checks,
  and explicit flushing. Shutdown flushes pending state and joins the writer;
  writer failures fail outstanding receipts and notify the caller.

Callers supply the path and encoder, or use `StatePersistence::start_with_writer`
to supply a durable writer for a batch of independent records. A successful
writer completes every write represented by its snapshot before acknowledging
the corresponding mutation epochs. A batch does not make multiple files an
atomic transaction. Release runtime state locks before waiting for receipts or
flushing.

State formats, filenames, restoration and factory policy, mutation decisions,
encryption, authorization, and device lifecycle belong to consumers. The crate
provides filesystem durability mechanics rather than encrypted storage.

## Consumers

`virtual-yubikey-core::storage` uses one device lock and writer for its independent
applet records. `virtual-yubihsm-core` uses the same mechanics in its optional
`persistent-runtime`. Those APIs serve USB workers, the YubiHSM I2C frontend,
pkcs11rs's persistent embedded YubiKeys, and connector-hosted virtual YubiHSMs.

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

Tests cover exclusive ownership, inherited-descriptor release, symlink
rejection, batching, mutations during writes, immediate acknowledgements,
failure propagation, and final shutdown flushing.
