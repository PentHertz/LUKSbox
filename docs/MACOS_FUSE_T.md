# macOS FUSE-T support

**Status as of 2026-05-09**: LUKSbox supports both **FUSE-T** and
**macFUSE** on macOS for the `mount` subcommand. FUSE-T is the
recommended (kext-free) backend; macFUSE is kept as a fallback for
hosts that have it wired up already.

This document captures the architecture, why it works the way it
does, and the known Phase-1 limitations that need real-world
hardening.

## Quick install

```bash
brew tap macos-fuse-t/homebrew-cask
brew install --cask fuse-t
```

Then build LUKSbox normally - the build script and the release
workflow auto-detect FUSE-T's `fuse-t.pc` and enable the `fuse-t`
Cargo feature on `luksbox-mount`. From source, opt into FUSE-T
explicitly:

```bash
cargo build --release -p luksbox-cli \
    --no-default-features --features hardware,fuse-t,winfsp
```

## Architecture

The macOS mount path on LUKSbox is one of two backends, picked at
build time, mutually exclusive at link time:

```
                         ┌──────────────────────────────┐
                         │   luksbox-mount::mount(vfs)  │
                         └──────────────┬───────────────┘
                                        │
                  ┌─────────────────────┼─────────────────────┐
                  │                     │                     │
            ┌─────▼──────┐        ┌─────▼──────┐         ┌────▼─────┐
            │   fuse-t   │        │    fuse    │         │  winfsp  │
            │  (macOS)   │        │ (Linux+    │         │ (Win)    │
            │            │        │  macOS)    │         │          │
            └─────┬──────┘        └─────┬──────┘         └────┬─────┘
                  │                     │                     │
            ┌─────▼──────┐        ┌─────▼──────┐         ┌────▼─────┐
            │ luksbox-   │        │   fuser    │         │ winfsp_  │
            │  fuse-t    │        │  (libfuse2)│         │   wrs    │
            │ (in-tree)  │        │            │         │          │
            └─────┬──────┘        └─────┬──────┘         └────┬─────┘
                  │                     │                     │
            ┌─────▼──────┐        ┌─────▼──────┐         ┌────▼─────┐
            │ libfuse-t. │        │  libfuse.  │         │  WinFsp  │
            │   dylib    │        │   2.dylib  │         │   driver │
            │            │        │            │         │          │
            │ NFS-loop-  │        │ macFUSE    │         │ Win user │
            │   back     │        │   kext     │         │  mode FS │
            └────────────┘        └────────────┘         └──────────┘
```

The new component is `crates/luksbox-fuse-t/`, a thin in-tree binding
crate. It bindgens against FUSE-T's `<fuse_t/fuse.h>` (the libfuse 2.x
high-level header that FUSE-T ships) and exposes a safe Rust
`Filesystem` trait that `crates/luksbox-mount/src/fuse_t.rs`
implements against `luksbox_vfs::Vfs`.

### Subprocess isolation (GUI mount on macOS+FUSE-T)

When the LUKSbox GUI mounts a vault on a FUSE-T build, it does NOT
call `luksbox_mount::mount` directly on a worker thread. Instead it
spawns the bundled CLI binary as a child process:

```mermaid
sequenceDiagram
    actor User
    participant GUI as GUI process
    participant Child as Child process<br/>(mount-fuse-t-helper)
    participant Kernel

    User->>GUI: clicks "Mount as volume"
    Note over GUI: mvk = vfs.container().mvk_clone()<br/>drop vfs (release file lock)
    GUI->>+Child: spawn LUKSbox.app/Contents/MacOS/luksbox<br/>mount-fuse-t-helper [--header HDR] vault mp
    GUI->>Child: write 32 bytes of MVK to stdin
    Note over GUI: zeroize parent's MVK copy
    Note over Child: read 32 bytes from stdin<br/>mvk = MasterVolumeKey::from_bytes(bytes)<br/>zeroize stdin buffer
    Child->>Kernel: Container::open_with_mvk(...)<br/>Vfs::open(container)
    Child->>Kernel: luksbox_mount::mount(vfs, mp, false)<br/>(blocks in fuse_main_real)

    loop every frame
        GUI->>Child: try_wait() (non-blocking poll)
    end

    User->>GUI: clicks "Unmount"
    GUI->>Kernel: /sbin/umount mountpoint
    Kernel-->>Child: triggers unmount; fuse_main_real returns<br/>(or libfuse-t aborts the child -<br/>GUI doesn't care)
    Child-->>-Kernel: exit(N)
    Kernel-->>GUI: try_wait() returns Some(status)
    Note over GUI: view = Welcome,<br/>toast based on status
```

**A sync bundle** (`.lbxs`) is handed over as a bundle (hand-off
protocol v3, the same as the Windows background mount): the GUI saves
the vault and finishes its own sync session as locking does (what was
saved is uploaded, concurrent commits merged, the lease removed, this
device's state for the bundle released), then the helper opens the
bundle with the master key (each header is checked against it) and
takes its own session. While mounted it uploads every two minutes;
at unmount it writes `luksbox: unmounted, uploading the last changes`
on stderr, publishes everything (with merges), and reports what it
did on the following lines, which the GUI shows as a toast ("Sync
bundle: uploaded commit #N"). Changes saved but not uploaded (a failed
upload, the helper killed) stay staged on this device and go up the
next time the bundle opens.

**Why this is necessary**: libfuse-t.dylib's mount-teardown path
calls `_exit()` / `abort()` / sends an uncatchable signal to the
process during unmount. We diagnosed this with full trace logging
(panic hook + per-callback eprintlns) and confirmed no Rust panic
fires; the abort is C-side, deep inside FUSE-T or its closed-source
`go-nfsv4` helper. Running libfuse-t in the same process as the GUI
meant the GUI silently closed every time the user unmounted a
vault. Subprocess isolation contains the abort to a child whose
exit status the GUI observes calmly.

**MVK transport security**:
- The 32-byte MVK is piped over the child's stdin (anonymous
  inherited pipe; no other process can read it; macOS pipe pages
  are not swappable to disk).
- Both processes hold the MVK in `[u8; 32]` stack buffers only
  long enough to construct a `MasterVolumeKey` (~microseconds);
  buffers are `Zeroize`d immediately after.
- The `MasterVolumeKey`'s long-lived storage is the existing
  `SecretBox` wrapper (memfd_secret on Linux, mlock'd on macOS).
- Wrong MVK fails fast with `Error::Crypto(HeaderAuthFailed)` from
  `Container::open_with_mvk`'s HMAC verification - no garbled
  metadata reads downstream.

**No re-authentication**: the user does NOT re-enter their
passphrase / re-touch their FIDO2 device when mounting. The MVK
travels from parent to child via the pipe; user experience is
identical to the in-process mount path.

**This affects only macOS+FUSE-T builds.** macFUSE on macOS, libfuse3
on Linux, and WinFsp on Windows all use the legacy in-process
worker-thread path (none of them have the close-on-unmount bug
FUSE-T has). Backend dispatch lives in
`crates/luksbox-gui/src/app.rs::start_mount_picker`, gated on
`luksbox_mount::FUSE_BACKEND == "fuse-t"`.

### Optional sandbox-exec hardening (`LUKSBOX_SANDBOX_HELPER=1`)

The mount-helper subprocess can be wrapped with macOS
`sandbox-exec` for defense in depth against a future
`libfuse-t.dylib` vulnerability. The profile lives at
`Contents/Resources/fuse-t-helper.sb` inside the .app bundle and
is the same one shipped at `dist/macos/sandbox/fuse-t-helper.sb`
in the source tree.

Opt-in via env var, default off:

```bash
export LUKSBOX_SANDBOX_HELPER=1
open /Applications/LUKSbox.app
```

When enabled, the helper child process (and the FUSE-T NFS server and
mount tool it starts, which inherit the sandbox) can only:
- Read system libraries, FUSE-T's install, the folder of the `luksbox`
  binary, the folders of the vault, its detached header and its
  rollback anchor, for a sync bundle this device's sync state folder,
  and the mountpoint directory itself (plus the metadata of any path,
  for path resolution).
- Write in the folders of the vault (or of the bundle folder), its
  detached header and its anchor (each is rewritten with a temporary
  file next to it), a sync bundle's state on this device (its session
  lock, staged changes and identity), and in the temporary folders
  FUSE-T uses for its sockets.
- Use the network on localhost only (FUSE-T's NFS loopback). NO
  internet egress -- if libfuse-t tried to phone home, this blocks it.
- Exec the helper itself, FUSE-T's NFS server and `/sbin/mount`,
  `mount_nfs`, `umount`. NO shell.

The GUI passes the paths as `sandbox-exec -D` parameters (`VAULT_DIR`,
`HEADER_DIR`, `ANCHOR_DIR`, `SYNC_DIR`, `MOUNTPOINT`, `BUNDLE_DIR`,
`HELPER`, all canonical; `SYNC_DIR` is the vault folder again for a
vault file). The first version of the profile did not parse on macOS 26
(operations that no longer exist stop the whole profile, so every
sandboxed mount failed) and had no rule for an anchor outside the
vault folder; the current one was checked on macOS 26 with FUSE-T 1.2.9
(mount, writes and reads through the mount, unmount, an anchor in
another folder). To check it on another release, mount through it with
a sandbox log open:

```bash
log stream --style compact --predicate 'sender == "Sandbox"'
```

If a rule breaks mount in your environment, unset the env var to fall
back to unsandboxed invocation, and please file an issue with the
denials from that log so we can loosen it. The opt-in default ships
safe; we'll flip to default-on once the profile is validated across a
broader set of macOS versions.

The profile's full text is heavily commented at
`dist/macos/sandbox/fuse-t-helper.sb`; the syntax is the same
TinyScheme-like DSL Apple uses for its own `/System/Library/Sandbox/Profiles/`
profiles (no public reference docs, those are the only example
source).

### Saving: `fsync` at close, and `umount`

FUSE-T serves the vault to the macOS NFS client, and that client sends a
COMMIT, which reaches the adapter as an `fsync`, every time a file is
closed, not only when an application calls `fsync(2)`. Each save rewrites
the whole metadata region and its mirror (128 MiB with the default 64 MiB
region), so saving on every COMMIT made each close cost about 115 ms on
an SSD (a copy of 1 000 small files took two minutes and wrote about
125 GiB). Without `--sync`, an `fsync` arriving less than
`FSYNC_COALESCE` (one second) after the last save asks the flush timer
for a save within that second instead (`crates/luksbox-mount/src/fuse_t.rs`):
a burst of closes costs about one save per second, and an `fsync` on a
FUSE-T mount is durable within a second rather than on return. With
`--sync` (GUI: Eager flush) every operation is saved before it returns.
Applications cannot be told apart from the NFS client at this level,
hence the choice.

`umount` (`/sbin/umount`) returns as soon as the NFS client lets go; the
final save runs after that, in `destroy()`. Like the libfuse backend, the
mount process holds shared `flock`s until it has saved and exits
(`crates/luksbox-mount/src/busy.rs`): on a lock file in the per-user
temporary folder (`getconf DARWIN_USER_TEMP_DIR`, which only this user
can open) and on the mountpoint directory. `luksbox umount` waits on the
first (the second when there is none, as for a mount started by an older
version), so `luksbox umount mnt && luksbox ls vault.lbx /` works, the
Mac can be switched off once `umount` returns, and another user cannot
make `umount` wait by locking the mountpoint folder.

### The `mount-fuse-t-helper` CLI subcommand

The child process the GUI spawns is the same `luksbox` CLI binary
that ships in `LUKSbox.app/Contents/MacOS/`, invoked with the
hidden subcommand `mount-fuse-t-helper`. This subcommand exists
solely as the GUI's IPC counterparty; it is intentionally absent
from `luksbox --help` because there is no sensible workflow for
typing 32 raw MVK bytes into stdin by hand. Documented here so a
sophisticated user who reverse-engineers the binary and discovers
it understands the design intent (rather than thinking they found
something to exploit).

**Signature**:

```
luksbox mount-fuse-t-helper [--header HDR] [--anchor ANCHOR] [--sync] [--no-apple-double] [--report-ready] <vault.lbx | bundle.lbxs> <mountpoint>
```

Stdin: one protocol byte, then the 32-byte MVK: `0x01` a vault file,
`0x02` a deniable vault (the salt, slot and inner header follow), `0x03`
a sync bundle (the helper opens its own sync session; no `--header` or
`--anchor`). A bundle folder with any other byte, or `0x03` with a
vault file, is refused.

The GUI passes `--header`, `--anchor`, `--sync`, `--no-apple-double` and
`--shrink-on-close` as the vault was opened. The background `luksbox mount` /
`deniable-mount` on Windows starts the same helper (WinFsp ties a mount
to the process holding it) with `--anchor` and `--sync` as given to
`mount`, plus `--report-ready`: once the volume is live the helper
writes a ready line on stderr, which the parent waits for, then points
its stderr at NUL.

**Behaviour**:

1. Sets `SIGPIPE` to `SIG_IGN` (so libfuse-t's internal pipe
   teardown writes don't kill the helper - see
   `cmd_mount_fuse_t_helper`).
2. Reads exactly 32 bytes from stdin. Treats them as the
   Master Volume Key. Zeroizes the input buffer immediately
   after the `MasterVolumeKey` takes ownership.
3. Opens the vault via [`Container::open_with_mvk`](https://github.com/penthertz/LUKSbox/blob/main/crates/luksbox-format/src/container.rs)
   - which verifies the header HMAC against the supplied MVK
   before construction. A wrong MVK fails fast with
   `Error::Crypto(HeaderAuthFailed)`. A sync bundle (v3) is opened
   with the key instead (`bundle::fs::open_with_key`: every header
   object is checked against it), with this device's sync state.
4. Builds the Vfs and runs `luksbox_mount::mount(vfs, mp, false)`
   in foreground. Blocks until unmount.
5. Exits 0 on clean unmount, non-zero on any error (which the
   parent GUI translates into an error toast).

**What if a user runs it directly?**

`echo -n 'some 32 bytes' | luksbox mount-fuse-t-helper /path/to/vault /mountpoint`
will work if the bytes are the actual MVK. But getting the right
32 bytes requires already having unlocked the vault somewhere - so
this is equivalent to "the user has the MVK", which is "the user
has access to the vault". No new capability is exposed by the
hidden subcommand existing.

**What an attacker who finds this subcommand cannot do**:

- They cannot mount a vault without the MVK (the HMAC check
  inside `Container::open_with_mvk` rejects every other 32-byte
  input).
- They cannot use it to extract a key from a running GUI - the
  MVK pipe is the parent's stdin handle to a NEW child it just
  spawned, not a globally-readable resource.
- They cannot replace the helper invoked by the GUI - the GUI
  uses `current_exe().canonicalize()` to resolve to its sibling
  `luksbox` inside the same signed `.app` bundle, blocking
  symlink-redirect attacks (see `locate_helper_binary`).

## Why we don't just use the existing `fuser` crate

`fuser = "0.17"` (`workspace.dependencies` in `Cargo.toml`) hard-codes
a `pkg-config probe("fuse")` for libfuse2 in its `build.rs`'s macOS
branch:

```rust
// fuser-0.17.0/build.rs
} else if target_os == "macos" {
    if cfg!(feature = "macos-no-mount") {
        println!("cargo::rustc-cfg=fuser_mount_impl=\"macos-no-mount\"");
    } else {
        pkg_config::Config::new()
            .atleast_version("2.6.0")
            .probe("fuse")               // <-- libfuse2 .pc, macFUSE only
            .map_err(|e| eprintln!("{e}"))
            .unwrap();
        println!("cargo::rustc-cfg=fuser_mount_impl=\"libfuse2\"");
    }
}
```

FUSE-T installs `fuse-t.pc` (and `fuse3.pc`), not `fuse.pc`. The
naming difference is enough to break fuser's macOS link step before
any other consideration. Even if we forced the link past that, fuser
implements libfuse 2.x low-level on macOS, while FUSE-T's libfuse
2.x interface is high-level (path-based, `struct fuse_operations`).
Different ABIs, different shape.

That's why FUSE-T support couldn't be a config-only swap. The new
`luksbox-fuse-t` crate is what bridges the gap.

## What `luksbox-fuse-t` does

| Layer | File | What it does |
|---|---|---|
| Build | `build.rs` | Probes pkg-config for `fuse-t.pc`. Runs bindgen against `wrapper.h` (which `#include`s `<fuse_t/fuse.h>`). Emits `cargo:rustc-link-lib=fuse-t`. |
| FFI | `src/sys.rs` | `include!()` the bindgen-generated bindings; hand-declares `fuse_main_real` (which lives behind a libfuse macro bindgen can't see through). |
| Trampolines | `src/ops.rs` | `extern "C"` shims for every `struct fuse_operations` callback we implement. Each shim recovers the boxed `dyn Filesystem` from `fuse_get_context()->private_data`, marshalls C args -> safe Rust types, calls the trait method, maps `Result<T, Errno>` -> libfuse's negative-errno return convention. Catches panics so a buggy impl can't take down the FUSE thread mid-syscall. |
| Public API | `src/lib.rs` | `Filesystem` trait, `mount()`, `unmount()`, `Errno`, `FileAttr`, `MountOptions`. Mount blocks until the kernel unmounts; libfuse's high-level loop handles signals (SIGINT/SIGTERM unmount cleanly). |

The adapter at `crates/luksbox-mount/src/fuse_t.rs` is the small piece
that ties the trait to `luksbox_vfs::Vfs`. It mirrors the structure of
`fuse.rs` (the macFUSE/Linux adapter) but calls `Vfs::lookup_path` to
resolve the path-based libfuse 2.x callbacks to the inode-based Vfs
operations. Per-call lookup overhead is O(depth) hash lookups against
the in-memory tree - fine for personal vault depths.

## Threat model differences vs macFUSE (read this before picking)

FUSE-T and macFUSE are NOT security-equivalent. The kext-free
deployment story is a real win on a single-user machine; on a
**shared machine** (corporate laptop, lab Mac, anything with more
than one logged-in human or any unprivileged daemon you don't fully
trust) the picture flips. This section documents the difference so
you can pick deliberately.

### Channel between userspace FS and the kernel

| Concern | macFUSE | FUSE-T (default NFS backend) |
|---|---|---|
| Transport | `/dev/macfuse*` character device | NFSv4 over **TCP loopback (`127.0.0.1:<ephemeral>`)** |
| Access control on the channel | Kernel permissions on the device node (mounter UID only) | **None.** No PID filter, no peer-credential check, no shared secret, no handshake. The NFS port accepts AUTH_SYS UIDs from any local connector. |
| Authoritative source | macFUSE kext source (open) | The NFS server (`go-nfsv4`) ships **closed-source** as a Mach-O binary inside `/Library/Application Support/fuse-t/bin/go-nfsv4-1.2.x`. Only the libfuse glue is open. |

What this means concretely on a multi-user Mac:

- Any other local user (or any unprivileged process running as the
  mounter - **including a sandboxed app**) can connect to the
  ephemeral loopback port FUSE-T binds and speak NFSv4 directly to
  it, presenting whatever AUTH_SYS UIDs they want. The FUSE-T
  project's own wiki acknowledges this: *"currently there's no
  authentication implemented."*
- That bypasses LUKSbox's userspace permission model. The mount's
  `default_permissions` flag is enforced **by the macOS kernel
  against the NFS responses**, not by us - so the attacker simply
  sends NFS requests with the matching UID/GID and the kernel relays
  the unencrypted data back to them.
- macFUSE's `/dev/macfuse*` device-node permission gates this at the
  kernel boundary; only the mounting process's UID can talk to it.
  Same threat model as opening any other restricted device file.

The default port binding IS loopback-only (`127.0.0.1`, never
`0.0.0.0`), so this is **strictly a local-attacker concern** - the
NFS port is not reachable from off-box. But "any local process can
read the mount" is a much weaker model than "only the mounting user
can". For a personal laptop where you're the only user, the
distinction doesn't matter; for a shared machine, it does.

There's a `-l <addr>:<port>` mount option that lets a user
deliberately bind FUSE-T's NFS server to a non-loopback address.
LUKSbox does NOT pass this option. Don't add it without
re-evaluating the threat model from scratch.

### FSKit backend (macOS 26+)

FUSE-T's newer FSKit backend uses a **Unix domain socket** rather
than TCP loopback (symbols `startUnixRPCListener`, `socket_path`,
`group.org.fuset.fskit-srv`). Unix sockets in `/tmp/`-style
directories are filesystem-permission-gated, which closes the
"any local process" hole. If you're on macOS 26+ and FUSE-T elected
the FSKit backend at install time, this section's warnings about
the TCP path don't apply. Verify via FUSE-T's logs at mount time.

### Closed-source NFS server

`go-nfsv4` (Go import path `github.com/fuse-t-org/go-nfsv4`) is the
component that handles every NFS RPC from the kernel - i.e. it is
the actual filesystem server, NOT a thin shim. It ships only as a
binary; there is no public source repository. The strings extracted
from the shipped binary include the maintainer's local build path
(`/Users/alexf/work/new_fuse/go-nfsv4/...`), confirming it's a
private repo. This means:

- We cannot audit the NFS-RPC parsing, authentication-decision
  paths, error handling, or any other security-relevant logic in
  the FUSE-T data path.
- A vulnerability in `go-nfsv4` (parsing bug, AUTH_SYS escalation,
  RPC desync, ...) is in our trust boundary even though we have no
  way to inspect it.
- Our `luksbox-fuse-t` binding crate is fully auditable; the FUSE-T
  glue (`lib/mount_darwin.c` etc.) is open; but the actual RPC
  handler is not.

This is a meaningful step down from macFUSE, where the kext source
is open and reviewable.

### When to choose which

| Situation | Recommended backend |
|---|---|
| Personal laptop, only you log in | **FUSE-T** - the kext-free story wins, the local-attacker hole doesn't apply |
| Shared workstation, lab machine, family Mac | **macFUSE** - the kext approval friction is worth the better local-attacker model |
| Untrusted apps run on the same Mac (random downloaded GUI utilities) | **macFUSE** - those apps shouldn't be able to read your mount via the loopback NFS port |
| Compliance / certification environment that requires audited components in the trust boundary | **macFUSE** - `go-nfsv4` being closed source is a hard blocker; macFUSE kext is auditable |
| Enterprise deployment that forbids kexts | **FUSE-T**, but document the local-attacker model in your threat assessment |
| macOS 26+ with FSKit backend confirmed at mount time | **FUSE-T** - the Unix-socket path closes the hole |

LUKSbox's build script picks FUSE-T over macFUSE when both are
detected. That's a defensible default for the personal-laptop case
(which is most users) but is **not** a "FUSE-T is more secure"
recommendation. If you're in any of the macFUSE-rows above, build
explicitly with `--no-default-features --features
hardware,fuse,winfsp` (see `BUILDING.md`).

### What does NOT change between backends

For completeness - these are the same regardless of which backend
you pick:

- The `.lbx` on-disk format and crypto.
- Per-chunk AEAD, per-file derived keys, anchor-based rollback
  detection.
- The userspace `MountError::Unsupported` fallback when no backend
  is available.
- Authentication of the mount itself (passphrase, FIDO2, TPM,
  PQ-KEM); the backend only affects how the kernel reaches the
  decrypted data once you've already unlocked the vault.

### Source-of-truth note

The findings above come from:
- The FUSE-T project wiki (`github.com/macos-fuse-t/fuse-t/wiki`),
  authored by the maintainer, explicit on the no-authentication
  point and the `-l` option's external-exposure warning.
- The open libfuse glue: `lib/mount_darwin.c:208` (`listen_addr`
  registration), `lib/mount_darwin.c:469-481` (closed-binary
  locator), `lib/mount_darwin.c:316-336` (unmount path).
- `strings` / symbol analysis on the shipped `go-nfsv4-1.2.1`
  Mach-O binary: `127.0.0.1:%d` and `127.0.0.1:0` literals
  (loopback bind, ephemeral port), no `0.0.0.0` / `[::]` literals,
  no `LOCAL_PEERCRED` / `getpeereid` / `SO_PEERCRED` symbols, no
  shared-secret strings.

We cannot cite the actual `bind()` / `listen()` source line
because `go-nfsv4` is not open source. If you need provable
end-to-end auditability of the data path, only macFUSE meets that
bar today.

## Backend selection at build time

Three call sites pick a backend:

1. **`scripts/build_release.sh`** - `fuse_t_for_target()` returns 1 if
   `fuse-t.pc` is on the host. `build_target` then prefers FUSE-T over
   macFUSE when both are available, and exports
   `--features fuse-t` on the cargo invocation.

2. **`.github/workflows/release.yml`** - the macOS deps step taps
   `macos-fuse-t/homebrew-cask` and tries `brew install --cask
   fuse-t`. If that succeeds, sets `LUKSBOX_FEATURES=hardware,fuse-t`
   and `LUKSBOX_FUSE_BACKEND=fuse-t`. If it fails, falls back to
   `brew install --cask macfuse` and `LUKSBOX_FEATURES=hardware,fuse`.
   Build fails hard if neither provider could be installed.

3. **Hand cargo invocations** - `--no-default-features --features
   hardware,fuse-t,winfsp` on macOS. Documented in `BUILDING.md`.

The `fuse-t` and `fuse` features can in principle coexist in the
Cargo manifest, but they cannot coexist at link time (the two libfuse
versions clash on the same symbols). The feature gates in
`crates/luksbox-mount/src/lib.rs` are written so that if both happen
to be on (e.g. downstream picked the union of features), `fuse-t`
wins for `mount()`/`unmount()` dispatch on macOS.

## Phase 1 limitations (what still needs hardening)

This shipped as v0.1.2 with the goal of "kext-free mount works for
the common path". Items that need attention before Phase 2 / v0.2:

- **Single-threaded only.** `mount()` passes `-s` to libfuse so
  callbacks run on one worker thread. Our `Vfs` is `Mutex`-wrapped
  anyway, so removing `-s` would just trade thread-pool overhead for
  lock contention. Worth re-evaluating if we see slow large-file
  reads on FUSE-T's NFS-loopback transport.

- **No xattr support.** FUSE-T forwards `getxattr`/`setxattr` calls;
  our binding doesn't bind them yet, so they'll get the libfuse
  default of ENOSYS. This is fine for vault use today (the Vfs
  doesn't store xattrs), but Finder will probe for `com.apple.quarantine`,
  `com.apple.metadata`, etc. on every file. Visible as a slight
  startup pause on Finder browsing of large directories. Phase 2:
  bind getxattr/setxattr/listxattr/removexattr through to a no-op
  in the trait by default, so they short-circuit without a kernel
  round-trip.

  Because macOS falls back to `._*` AppleDouble files when a volume has
  no xattrs, `luksbox mount --no-apple-double` (a checkbox in the GUI)
  passes `noappledouble` (effective with FUSE-T 1.2.9 and later, ignored
  before) and `noapplexattr` (accepted, but not forwarded to the server
  as of 1.2.9). It is off by default because setting an xattr then fails
  with `EPERM`: `cp` of a file that has any, such as a download with
  `com.apple.quarantine`, exits 1 and leaves an empty file, and `ditto`
  copies nothing. `mv` and `rsync -a` still copy the data.

- **`statfs` reports zeros.** libfuse renders that as "unknown space"
  in `df` and Finder. Real FS-size reporting requires walking the
  Vfs's chunk index, doable but not implemented.

- **`destroy()` lifecycle reclamation.** If libfuse exits without
  calling our `op_destroy` trampoline (rare but possible on early
  mount failures), the boxed `FsHolder` leaks. Tracked via the
  comment at the bottom of `src/ops.rs::run_mount`. Fix is an
  Atomic-flag-tracked reclamation in the caller.

- **End-to-end mount in CI.** The `test-macos` CI job runs the
  cross-process mount test on GitHub's runners as non-blocking until a
  run shows FUSE-T can mount there. On a Mac, the mount lifecycle (CLI
  daemon, the GUI's helper with `--anchor` / `--sync`, the wizard's
  foreground mounts ended with Ctrl-C, deniable mounts, a sync bundle
  mounted and published at unmount) was exercised by hand and by
  `scripts/tui_scenarios.sh` on macOS 26 / FUSE-T 1.2.9 (2026-11-08).

## Where the code lives

| File | What it is |
|---|---|
| `crates/luksbox-fuse-t/` | New in-tree binding crate. |
| `crates/luksbox-fuse-t/Cargo.toml` | Crate manifest, libc + thiserror runtime deps, bindgen + pkg-config build deps (macOS only). |
| `crates/luksbox-fuse-t/build.rs` | pkg-config probe for `fuse-t.pc`, bindgen invocation, link-lib emit. |
| `crates/luksbox-fuse-t/wrapper.h` | bindgen entry point. `#include`s `<fuse_t/fuse.h>` (or `<fuse.h>` fallback). |
| `crates/luksbox-fuse-t/src/lib.rs` | Public `Filesystem` trait, `mount`, `unmount`, errors. |
| `crates/luksbox-fuse-t/src/sys.rs` | Raw FFI: bindgen include + hand-decl of `fuse_main_real`. |
| `crates/luksbox-fuse-t/src/ops.rs` | C trampolines and the mount loop. |
| `crates/luksbox-mount/Cargo.toml` | Adds the `fuse-t` Cargo feature and a macOS-only optional `luksbox-fuse-t` dep. |
| `crates/luksbox-mount/src/lib.rs` | `mount()`/`unmount()` dispatch with the `fuse-t` > `fuse` precedence on macOS. |
| `crates/luksbox-mount/src/fuse_t.rs` | The adapter, implements `luksbox_fuse_t::Filesystem` against `luksbox_vfs::Vfs`. |
| `crates/luksbox-format/src/container.rs::open_with_mvk` | Subprocess-isolation entry: opens a vault from a precomputed MVK (no passphrase derivation), with header HMAC verification against the supplied MVK. |
| `crates/luksbox-cli/src/main.rs::cmd_mount_fuse_t_helper` | Hidden CLI subcommand `mount-fuse-t-helper`: reads MVK from stdin, runs the FUSE event loop. Spawned by the GUI on macOS+FUSE-T builds. |
| `crates/luksbox-gui/src/app.rs::start_mount_subprocess + locate_helper_binary` | GUI's parent-side spawn of the helper subprocess + MVK pipe + zeroize discipline. |
| `scripts/build_release.sh` | `fuse_t_for_target()` probe and the FUSE-T-preferred backend selection. |
| `.github/workflows/release.yml` | macOS deps step: dual matrix (FUSE-T + macFUSE) builds two .dmgs per release. |
| `BUILDING.md` macOS section | User-facing install instructions for both providers. |

## When to reconsider

- **FUSE-T goes unmaintained or stops working on a new macOS.** The
  macFUSE fallback path is intentionally preserved so users can
  still mount; we'd document the workaround prominently in release
  notes.

- **macOS deprecates kexts entirely.** Then the macFUSE fallback
  becomes a no-op and we'd drop the `fuse` feature from the
  default-detected set on macOS. FUSE-T is unaffected by this
  scenario.

- **A community Rust crate ships a complete FUSE-T binding** with
  more features (xattr, async, multi-threaded) than ours. Then this
  crate becomes a maintenance burden we don't need; consider
  swapping in.

## Related history

The pre-implementation analysis lived at `MACOS_FUSE_T_FUTURE.md`.
That document is now obsolete (the support is implemented), see the
git log of this file for the original analysis if useful for
historical context.
