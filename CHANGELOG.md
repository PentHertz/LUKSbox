# Changelog

All notable changes to LUKSbox are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
once the v1.0 line is cut. Pre-1.0 releases follow `0.MAJOR.PATCH`
where on-disk format may evolve under audit guidance, but every
breaking format change ships with a migration tool and a clear
upgrade path.

The website at <https://luksbox.penthertz.com/changelog/> mirrors
the highlights for the latest few releases. This file is the
canonical record.

---

## [v0.7.3] - 2027-01-02

There is no v0.7.2 release: it was tagged, but one of its builds failed
and nothing was published.

Security update of bundled components. **Windows users who installed
LUKSbox with `setup.exe`, or who have any WinFsp older than 2.2, should
update**: WinFsp is a kernel driver, and the version bundled until now
lets a local user gain SYSTEM rights. No vault, header, keyslot or sync
bundle format changes, and no LUKSbox code changes.

### Security

- **Windows: WinFsp 2.2.26323 instead of 2.0.23075.** It fixes
  CVE-2026-3006 and CVE-2026-7162 (local privilege escalation),
  CVE-2026-138262 (kernel out-of-bounds write) and others listed in the
  [WinFsp changelog](https://github.com/winfsp/winfsp/blob/v2.2/Changelog.md),
  and is newer than the versions affected by CVE-2026-93689 (crash by a
  local user). Affected: every `setup.exe` up to v0.7.1. The portable
  `.zip` and the bare `.msi` do not install the driver; if you installed
  WinFsp yourself, update it from <https://winfsp.dev/rel/>.
- **Windows: `setup.exe` now upgrades an older WinFsp.** It used to skip
  WinFsp whenever any version was installed, so updating LUKSbox would
  have left the vulnerable driver in place. A newer WinFsp is left alone.
  Windows may ask for a restart if a volume is mounted during the update.
- **Windows: OpenSSL 3.5.10 LTS instead of 3.6.5** in the TPM keyslot
  backend (`libcrypto-3-x64.dll`). The 3.6 branch has been out of support
  since 2026-11-01. Release builds took whatever OpenSSL the build
  machine had; it is now built from the official source, pinned by
  SHA-256.
- **Linux: zbus 5.19.3 and zvariant 5.15.2** (RUSTSEC-2026-0740, -0752
  and -0741, denial of service by another local program over D-Bus).
  v0.7.1 shipped zbus 5.19.1 and zvariant 5.15.1. LUKSbox offers no D-Bus
  service, which is what RUSTSEC-2026-0752 needs.

### Changed

- **The weekly check of bundled libraries covers Windows and macOS.** It
  only looked at the static Linux build, and `cargo audit` does not see
  WinFsp or OpenSSL. The Windows `.zip` and the macOS portable tarballs
  now contain a `components.tsv` with the versions they ship, and
  `scripts/check_static_deps.py` also checks WinFsp and, for OpenSSL,
  the project's own advisories and end-of-support dates.
- **CI runs the Windows mount tests on the WinFsp version the release
  ships**, installed by one pinned and verified step for both.
- **Each release build has its own build cache.** Builds for different
  Linux distributions, and the two macOS variants, could reuse each
  other's compiled dependencies. That broke the v0.7.2 build for Ubuntu
  22.04 on ARM64.

## [v0.7.1] - 2026-12-29

First stable release of the v0.7 line. There is no stable v0.7.0: this
release is `v0.7.0-rc.1` and `v0.7.1-rc.1` (their entries below) plus the
changes listed here, made since the second release candidate. Sync
bundles are still experimental: keep a `.lbx` copy of anything that
matters (`luksbox sync export`).

Upgrading from v0.6.x: existing vaults, headers, anchors and keyslots
open unchanged and keep their format. A sync bundle needs v0.7.0-rc.1 or
later to open. From a v0.7 release candidate: nothing to do.

Highlights since v0.6.1, details here and in the release candidates'
entries:

- **Sync bundles (`.lbxs`), experimental.** A vault kept as a folder of
  small encrypted objects in a cloud folder: only changed parts upload,
  and several devices can use it, offline changes included. Created from
  the GUI, the command line or the wizard; mounted on every platform.
- **`luksbox merge`** joins two copies of a `.lbx`, and a `.lbx` in a
  cloud folder now gets an automatic rollback anchor on each device.
- **Resizable file list region** (`luksbox size --metadata-size`, the
  wizard, the GUI), for faster saves on slow drives.
- **macOS:** Chinese file names show in the GUI again (#42), and
  `--no-apple-double` keeps `._*` files out of a mounted vault (#43).
- **Security updates** of the bundled C libraries and of Rust
  dependencies.

### Added

- **macOS: `--no-apple-double` keeps `._*` files out of a mounted vault**
  (#43). On `luksbox mount` and `deniable-mount`, and a checkbox next to
  Eager flush in the GUI; FUSE-T mounts then pass `noappledouble` and
  `noapplexattr`. Needs FUSE-T 1.2.9 or later (`brew upgrade --cask
  fuse-t`); older versions ignore the options. Files already in a vault
  are not removed. Off by default: a mounted vault does not store
  extended attributes, so with the option on, `cp` and `ditto` of a file
  that has some (any download has `com.apple.quarantine`) fail, and `cp`
  leaves an empty file. Clear them first (`xattr -c <file>`) or copy with
  `rsync`.

### Fixed

- **GUI on macOS 15 and later: Chinese file names showed as boxes**
  (#42). The fallback font was PingFang, which macOS no longer keeps in
  `/System/Library/Fonts`; the GUI now also tries Hiragino Sans GB,
  Heiti SC and Arial Unicode. Names stored in vaults were never
  affected.
- **Bundled C libraries with security fixes: tpm2-tss 4.2.3 and libcbor
  0.15.2.** tpm2-tss 4.2.3 fixes GHSA-8fwv-r544-cjrh, in the FAPI layer.
  The Windows builds had stayed on 4.2.1 and the CI and release caches
  had kept their old names in `v0.7.1-rc.1`, whose entry says otherwise;
  both are corrected. libcbor (static FIDO2 + TPM CLI) goes from 0.14.0
  to 0.15.2: GHSA-frh9-3gqx-pqg2, GHSA-pj89-8hch-p7vp,
  GHSA-395p-m7q2-jqh7 and GHSA-jjp4-73pq-ppx9. A rebuild also picks up Alpine's fixed OpenSSL,
  zlib and musl packages.
- **Rust dependencies with security advisories**: serde_json 1.0.157
  (RUSTSEC-2026-0649, -0650, -0659), url 2.5.9 (RUSTSEC-2026-0592),
  and zbus 5.19.1 (RUSTSEC-2026-0724). rustix 1.1.7 fixes an unsoundness
  (RUSTSEC-2026-0486), and three yanked crates are replaced.
- **CI and release: the Windows TPM build failed to link** (LNK1181,
  `tss2-sys.lib`) when it restored a cache. The step that drops the
  cached tpm2-tss build did not know the directory layout newer cargo
  versions use.

## [v0.7.1-rc.1] - 2026-11-12

Second release candidate of the v0.7 line: `v0.7.0-rc.1` (its entry
below) plus the changes listed here. Sync bundles are still
experimental: keep a `.lbx` copy of anything that matters (`luksbox sync
export`).

Upgrading from v0.7.0-rc.1: nothing to do; vaults and sync bundles open
unchanged and keep their format. From v0.6.x: see the `v0.7.0-rc.1`
entry.

### Added

- **Mount a sync bundle from the GUI on macOS (FUSE-T).** It said
  "Mounting a sync bundle is not available with FUSE-T yet". The GUI
  now hands the bundle to its FUSE-T mount helper as the Windows
  background mount does (hand-off protocol v3): the vault is saved and
  the GUI's own sync session finished (what was saved is uploaded), then
  the helper opens the bundle with the master key and holds the session,
  uploading every two minutes while mounted and everything (with merges)
  at unmount, shown as a toast ("Sync bundle: uploaded commit #N", or
  the error; what did not go up stays staged on this device). The
  optional sandbox (`LUKSBOX_SANDBOX_HELPER=1`) lets the helper write
  this device's sync state folder too (`SYNC_DIR`). `luksbox mount`
  prints `luksbox: unmounted, uploading the last changes` and what it
  published when a bundle's mount ends. Test:
  `helper_command_tests::a_sync_bundle_mounts_through_the_helper_and_publishes_at_unmount`
  (real FUSE-T mount, unsandboxed and sandboxed; a second device reads
  what was written through the mount).
- **Create a sync bundle from the command line and the wizard.**
  `luksbox create <folder>.lbxs` makes one in one step, with any create
  option except those a bundle has no use for (`--header`, `--anchor`,
  `--max-size`, the v2 formats, refused up front). In the wizard, Create
  a new vault asks for the vault type first (file or sync bundle) and
  offers to mount a new bundle at once, and an open vault has Make a sync
  bundle from this vault. Like New vault > Sync bundle in the GUI, the
  vault is built in a private staging folder on this computer (removed
  afterwards) and converted, so nothing is asked twice, and a
  post-quantum vault's public sidecar goes inside the bundle.
  `docs/SYNC_BUNDLES.md` describes every way in.
- **Tests: sync bundles for every keyslot kind, end to end.** The CLI and
  TUI scenario scripts create and open bundles of every kind and on two
  devices: FIDO2 with debug builds' software authenticator
  (`LUKSBOX_TEST_FIDO2_MOCK=<seed>`, compiled out of release builds like
  `LUKSBOX_TEST_FAST_KDF`), TPM 2.0 against swtpm (CI and a container
  recipe in `TESTING.md`), the Secure Enclave on a Mac that has one
  (Touch ID on request). `luksbox-sync` tests every hardware kind at the
  bundle layer with mocks, and `luksbox mount` of a bundle is tested on
  Linux and macOS too.

### Fixed

- **Sync bundle in a Google Drive for desktop folder: opens failed at
  random and worked when retried**, with "rollback detected: this
  device saw commit N ..., the bundle now shows M" or "metadata blob
  deserialization failed". While Drive uploads a file it keeps a second
  name for it (a hard link in `.tmp.driveupload` next to the bundle),
  and the bundle store refused any object with more than one link, so
  the commit or page being uploaded at that moment looked withheld or
  damaged. The link count no longer decides anything (macOS, Linux and
  Windows): an object is used when it authenticates, which binds it to
  its name, and symbolic links, FIFOs, devices and wrong sizes are still
  refused before a byte is read; nothing is ever written through an
  existing name, and removing an object removes only the bundle's name
  for it. A hard link planted to a file outside the bundle is read into
  memory, fails authentication and counts as damaged, as any altered
  object does. Test: `provider_tampering::
  objects_a_sync_client_is_uploading_still_open` (every area linked as
  Drive does, opened read-only and writable, published meanwhile).
- **`LUKSBOX_SEED_PASSPHRASE` when a seed file is written**: creating or
  enrolling a hybrid FIDO2 / TPM / Secure Enclave kind wrote the new
  `.kyber` seed under `LUKSBOX_NEW_PASSPHRASE`, while unlocking those
  kinds reads `LUKSBOX_SEED_PASSPHRASE` first: a script that set it could
  not open what it had just made. A new seed now uses it too when set.
- Opening a sync bundle in the wizard no longer asks whether it uses a
  detached header (a bundle keeps its header in the folder), and `luksbox
  sync convert` removes the bundle folder it made when it fails halfway
  (a full disk), as the GUI does, so a retry does not find a half bundle.
- **tpm2-tss 4.2.1 -> 4.2.2 in every build that bundles it** (the static
  FIDO2 + TPM CLI, the Linux `bundled-tpm` lanes and Windows). 4.2.2,
  released 2026-11-12, fixes GHSA-89w7-5q38-fgm3 (CVE pending) and
  bounds and alignment bugs in the MU, ESYS, SAPI and FAPI layers and
  the swtpm TCTI (undersized responses). The bundled-library gate
  refused 4.2.1 once 4.2.2 was out. New SHA-256 pins for the three
  archives (the release tarball's signature checks against the same
  release key as 4.2.1); CI and release caches are renamed so no old
  vendored build is reused.
- **GUI build: 36 `float_literal_f32_fallback` warnings on newer Rust**
  (a future-incompatibility lint, set to become an error). Every
  `Stroke::new(1.0, ...)` now spells its width `1.0_f32`.

## [v0.7.0-rc.1] - 2026-11-10

First release candidate of the v0.7.0 line. The minor bump marks a new
storage format, sync
bundles (`.lbxs`): a vault kept as a folder of small encrypted objects
in a cloud folder, usable from several devices. Bundles are
experimental: keep a `.lbx` copy of anything that matters (`luksbox
sync export`).

Upgrading from v0.6.x: existing vaults, headers, anchors and keyslots
open unchanged and keep their format. A sync bundle needs v0.7.0+ to
open. Turning a vault into one (`luksbox sync convert`, or Make sync
bundle... in the GUI) leaves the `.lbx` untouched, and `luksbox sync
export` turns a bundle back into a `.lbx`.

### Added

- **GUI: the size of the file list region at create** (On-disk format,
  advanced), as `luksbox create --metadata-size`. Every save rewrites
  this region twice in full, so a smaller one (16, 4 or 1 MiB instead
  of 64) makes saves faster on a USB stick or SD card, at the cost of
  how many files the vault can hold (about 700 files of 1 MB per MiB,
  far more large or tiny files; the region cannot grow later). The
  default is unchanged.
- **How full the file list is** ("File list: 42% full (27 MB of
  64 MB)") in `luksbox size`, the wizard's Vault size and the GUI's
  Vault size dialog. It was only reported at 75 % and 90 % during a
  save.
- **Resizing the file list (metadata) region of an existing vault**:
  `luksbox size <vault> --metadata-size 32M` (64K to 64M, steps of
  64K), the wizard's Vault size > "Change the file list region", the
  GUI's Vault size > File list region > Resize, for every kind of
  vault (protocols in `docs/VAULT_SIZE.md`). A vault file is rewritten
  next to itself with the new layout (the encrypted chunks are copied
  unchanged, only the file list is re-encrypted) and renamed over the
  original, like the master key rotation: a crash before the rename
  leaves it as it was. A detached header is installed after the rename
  from a `<header>.resizing` intent that the next open finishes or
  undoes after a crash. A sync bundle changes in place, saves pages and
  header together, and publishes the result as a new commit that other
  devices merge with their changes. Deniable vaults:
  `luksbox deniable-resize --data-moves-visibly`, a wizard entry and
  the GUI, each with an acknowledgment (the data moves visibly). A
  smaller region is refused when the file list does not fit; an armed
  anchor is moved on only after the commit. The 75 % / 90 % "file list"
  warnings and the "metadata region is full" error now suggest
  enlarging the region when the vault is under 64 MiB.
- **Sync bundles, merges across a layout change**: every view of
  another commit (merge sides, base, snapshots, changes saved on an
  older commit) now opens under that commit's own header instead of the
  session head's, and a header taken from the other side of a merge is
  staged only over an image with its layout. When a fork's first head
  carries an older header than this device saw (a keyslot change or a
  resize published here while another device committed on the older
  header), the open now uses the complete head with the newest header
  instead of refusing the bundle as a rollback (a session's finish does
  the same); the device never works on, or publishes over, an older
  header than one it saw, and a header that is really gone is still a
  rollback. A save whose record is written no longer fails on the
  cleanup after it, and a merge base whose header object is gone merges
  two-way instead of failing the open.
- **Headless GUI scenarios** (`crates/luksbox-gui/src/app/gui_scenarios.rs`):
  the real app driven through its widgets without a display
  (egui_kittest, a test-only dependency): create a vault file, a sync
  bundle and a detached-header + anchor + hidden-sizes vault from the
  form, a deniable vault (master key rotation, a wrong passphrase
  refused), every browser action, keyslots, lock and unlock, mount,
  bundle conversion and versions, checking the vault and extracted
  files.

- **Sync bundles (`.lbxs`), experimental.** A vault kept as a folder in
  Dropbox, Google Drive, OneDrive, iCloud Drive, Nextcloud or
  Syncthing: only changed parts upload (a few MiB per small edit,
  Google Drive included, instead of the whole vault or about 128 MiB),
  several devices can use it (concurrent and offline changes are
  merged, conflicting edits keep both versions), and a half-synced
  folder never opens as a mixed state. Changes upload in the
  background; the vault (open or mounted) stays usable while they
  do. The provider sees no file names, sizes, count or structure.
  Every object is sealed under its own key with a key commitment;
  commits are hash-linked; each device detects rollback, withheld or
  duplicated commits and revoked credentials. Keyslot changes made on
  two devices at once are merged slot by slot (a removal always wins).
  `luksbox sync convert | export | status | push | verify | snapshots
  | gc | discard-local`; every other command, the wizard and the GUI
  accept a bundle folder. The GUI creates one from New vault (Sync
  bundle) or from an open vault (Make sync bundle...), browses its
  earlier versions and copies files back from them (Versions), and
  deletes one from the recent list. On Linux, bundle folders get a
  LUKSbox folder icon in GIO-based file managers (GNOME Files and
  others).
  New crates `luksbox-sync` and `luksbox-merge`; format in
  `docs/CRYPTO_SPEC.md` section 22, guide in `docs/SYNC_BUNDLES.md`,
  design in `docs/CLOUD_SYNC_DESIGN.md` and
  `docs/CLOUD_SYNC_IMPLEMENTATION.md`.
- **`luksbox merge`**: merge two copies of a `.lbx` (for example a sync
  service's "conflicted copy") into a new vault; files changed in both
  are kept twice, nothing is dropped. The result counts as newer than
  both copies, so it can be put in place of the vault.
- **A single `.lbx` in a cloud folder is safer** (Dropbox, Google
  Drive, OneDrive, iCloud Drive, Nextcloud, Syncthing, Box):
  - each device keeps an automatic rollback anchor for it in its app
    data (not for deniable vaults, not with `--anchor`). An older copy
    than this device has seen (a restored version, or another device's
    older copy kept after a sync conflict) is refused; a newer one from
    another device is accepted. `LUKSBOX_NO_AUTO_ANCHOR=1` turns it off;
  - copies the sync service made next to the vault ("conflicted copy",
    `name (1).lbx`, `.sync-conflict-...`) are listed at every open,
    with the `luksbox merge` command;
  - if the sync service replaces the vault file while it is open, what
    was saved after that goes to `name (unsaved changes <time>).lbx`
    instead of being lost;
  - the first open on each device says the folder is synced and points
    at sync bundles.

### Security

- **Windows review of 2026-11-08 (sync bundle store).** First run of the
  sync bundle code on Windows (Windows 11, NVMe, Defender on); the
  entries below each have a regression test in
  `crates/luksbox-sync/src/fs_store_win.rs`, and CI now runs
  `luksbox-sync` and the CLI sync tests on its Windows runner.
- **A locked object was taken for a damaged one (Windows).** Any error
  opening an object, a sharing violation from a sync client or virus
  scanner included, was reported as a refused object, which the bundle
  counts as damage: a false rollback alarm, and an object refused on
  this device only could leave another device's commit unreachable and
  planned for garbage collection. Only the store's own checks (link,
  junction, wrong kind) now refuse; OS errors are I/O errors, as on
  Unix, and sharing violations are retried with backoff first.
- **A folder could be swapped for a junction between its check and a
  write or deletion (Windows).** The bundle, area and shard folders are
  now pinned (held open without `FILE_SHARE_DELETE`) while the store
  works in them, so they cannot be renamed, deleted or replaced; the
  area folders `h`, `l`, `x` were not checked again at all after open.
  A folder that differs from ours only in case (`AB` for `ab`) is no
  longer taken for ours.
- **OneDrive Files On-Demand folders were refused (Windows).** Cloud
  placeholders are reparse points; when they show as such, the whole
  bundle was refused as "a link". Cloud Files reparse tags are now
  accepted (and the file re-opened normally so it can be downloaded,
  required to be the same file); every other reparse point stays
  refused. An online-only object whose provider is not running is an
  I/O error, not a damaged object. Tested on real placeholders made
  with the Cloud Files API under a local sync root.
- **Temporary files of interrupted writes stayed forever (Windows).**
  Objects are now written as `.tmp-<hex>` and installed with a
  write-through, no-replace rename; `sweep_tmp` removes leftovers (and
  the `<name>.tmp.<hex>` files of earlier builds).
- **macOS review of 2026-11-08 (sync bundles, merge, vault I/O, mounts).**
  The entries below up to the `cargo audit` one come from a security and
  functional review of this branch on macOS 26 (Apple M5 Max, FUSE-T
  1.2.9); each has a regression test unless said otherwise.
- **`luksbox merge` could bring back a revoked keyslot or an old master
  key.** The result is a copy of the second file (THEIRS) with the
  first one's changes, header included, and the hint printed next to a
  vault with conflict copies put the copy second. Following it after a
  revoke (or a rotation) gave the result the copy's older keyslots: the
  removed passphrase opened it. `merge` now refuses copies of different
  vaults or under different master keys (constant-time compare), and
  refuses when the second file has an older keyslot table (or, at the
  same generation, keyslots the first lacks, unless
  `--keep-theirs-keyslots`), printing the command the right way round.
  The hint (CLI and GUI) gives the copy first, as documented, and the
  rollback messages no longer suggest deleting the anchor after a
  rotation. `--header` is refused (one detached header cannot belong to
  every copy) and a failed merge removes its partial output.
- **`luksbox merge` and `luksbox sync convert` skipped rollback
  detection.** They now check this device's anchors (the automatic one
  of a vault in a cloud folder, and `--anchor`) without writing them: a
  merge whose two copies are both older than what this device saw, or
  whose kept keyslot table is older, is refused, as is converting a
  rolled-back vault, so a rollback can no longer be laundered through
  `mv merged.lbx vault.lbx`.
- **Sync bundles: a garbage-collected commit put back by the provider
  was merged into the vault.** A manifest below its device's checkpoint
  counted as a live head and was union-merged, bringing back files
  deleted long ago, and with one page of the real head withheld it
  opened as the writable head. Collected commits are never opened,
  merged or offered as snapshots now (still-present ones only serve as
  merge bases).
- **Sync bundles: a merge without its common ancestor became a two-way
  union.** With the base incomplete (a page or its header object
  deleted by the provider) deleted files came back and the keyslot table
  was chosen by generation, which could undo a revoke. Concurrent
  versions are merged only over their complete common ancestor; until
  it is in the bundle they stay separate with a warning ("N concurrent
  version(s) were not merged"), and local changes wait read-only.
  Garbage collection keeps the merge base of commits pinned by a lease.
- **Sync bundles: a device could open a version older than the newest
  it had seen.** The rollback check only tested that the commits it saw
  were present: deleting a manifest mid-history, or withholding one
  object of the head, opened an older state with notices that read as
  sync lag. A seen commit that is present but not usable is a rollback
  error; when nothing complete descends from what this device last
  opened or published, a writable open refuses ("the newest version
  this device has seen ... is not complete in the bundle"), and
  read-only commands show the older version with a warning.
- **GUI: revoking a keyslot of a sync bundle claimed the credential was
  locked out.** The master key does not change and the provider keeps
  the old keyslot table (R16-17): the GUI now says so, as the CLI does,
  with the export, rotate-mvk, convert procedure.
- **An interrupted detached-header resize was finished or undone before
  the unlock**, trusting the `.resizing` intent file: on any open
  attempt, even with a wrong passphrase, it could delete the header
  mirrors and write the intent's header over the live one. It now runs
  only after the vault is unlocked with a verified header (the intent's
  own header when it is installed); the intent is read without
  following links or blocking on a FIFO, bounded, and must match the
  vault's header salt, layout and generation, or it is ignored with a
  warning.
- **A resize or MVK rotation could leave an old-layout `.header-bak`**
  (crash after the rename, or a failed folder sync), which a later
  header failure would have opened with the wrong data offset. The
  mirrors are removed durably before the rename, and recovery refuses a
  header mirror whose layout does not fit the vault file.
- **Deniable vaults: a resize or MVK rotation wrote `<vault>.rotating`**,
  a predictable LUKSbox-shaped name that stayed after a crash. The
  temporary copy is now a hidden file named from the vault key, removed
  at the next unlock or rewrite (an older version's `.rotating` too).
- **The rest of the review** (low severity):
  - deleting a bundle no longer wipes another bundle's local state when
    the provider renames header objects (only the id this folder is
    registered with is cleaned up);
  - the GUI's Make sync bundle no longer deletes a bundle that appeared
    at the destination after its check;
  - GUI exports create files the way `luksbox get` does (parent folder
    bound, no link followed, system folders refused, 0600), commit them
    when complete and remove the partial file on error; a folder export
    stops instead of replacing a file when two vault names collide on a
    case-insensitive file system, and never reuses an existing folder;
  - names chosen by others (conflict copies, vault entries, device and
    lease labels) are shown without control characters in the CLI's
    merge, verify, get, status and conflict messages and in the GUI's
    Versions view, sync notices and toasts (R15-I4 regression);
  - the GUI says when `LUKSBOX_SYNC_STATE_DIR` or
    `LUKSBOX_NO_AUTO_ANCHOR` changes rollback detection, and neither
    front end keeps sync state under a relative `HOME` /
    `XDG_DATA_HOME`;
  - a GUI create refuses a leftover `.meta-bak`, `.header-bak` or
    `.hybrid` beside the new vault instead of deleting it on failure;
  - `luksbox sync gc --grace-days 0` needs `--yes` (two runs back to
    back removed the two-pass safety); `--dry-run` is unchanged;
  - the CLI moves unlock secrets given in the environment
    (`LUKSBOX_PASSPHRASE`, `LUKSBOX_NEW_PASSPHRASE`,
    `LUKSBOX_SEED_PASSPHRASE`, `LUKSBOX_SLOT_PASSPHRASE`,
    `LUKSBOX_TPM_PIN`, `LUKSBOX_FIDO2_PIN`) out of its environment at
    start-up, and the GUI strips them from its mount helper's, so a
    background mount and FUSE-T's NFS server and mount tool no longer
    inherit them; on Unix the value is also overwritten in the process's
    initial environment block, which Linux shows to every process of the
    user in `/proc/<pid>/environ`;
  - the lock `luksbox umount` waits on is opened with `O_NOFOLLOW` and
    checked against the inode the mountpoint hardening recorded, and
    `umount` now waits on a lock file only this user can open (the
    per-user temporary folder on macOS, `$XDG_RUNTIME_DIR` on Linux):
    another local user holding a lock on the mountpoint folder made it
    wait its full two minutes;
  - an MVK rotation or file list resize of a vault opened through a
    symbolic link renamed the new copy over the link, leaving the file it
    points to as it was (after a rotation, a whole copy under the old
    master key); the copy now replaces that file and the link is kept;
  - sync bundles: a shard or area folder moved away while the bundle was
    open received the next writes outside the bundle (the open folder
    handle was reused); a moved area is refused and a shard is opened
    again; on Windows an object with a second name (hard link) is now
    refused when read, as on Unix;
  - a GUI export killed mid-copy left its `.luksbox-export-*.part`
    (plaintext, owner-only) behind; the next export into that folder
    removes it (only ours: owned by this user, a regular file, from a
    process that no longer runs);
  - saves no longer leave plaintext copies of the file tree in freed
    memory, MVK rotation scrubs free slots past the end of the saved
    data area, and growing a bundle's file list region pads the newly
    covered part with fresh random bytes;
  - a folder listing that fails part way is an error, not a short
    listing (false rollback reports on network or iCloud folders).
- **macOS: the opt-in sandbox of the GUI's FUSE-T helper
  (`LUKSBOX_SANDBOX_HELPER=1`) could not work.** The profile did not
  parse on macOS 26 (operations that no longer exist stop the whole
  profile) and had no rule for a rollback anchor outside the vault
  folder. Rewritten with `(param ...)` rules and checked on macOS 26 /
  FUSE-T 1.2.9 (mount, I/O, unmount, anchor elsewhere): writes only in
  the folders of the vault, its header and its anchor, the mountpoint
  itself instead of its parent folder, exec of the helper, FUSE-T's NFS
  server and the NFS mount tools only.
- **`cargo audit`: RUSTSEC-2026-0387 (`crypto-bigint` 0.5.5) and
  RUSTSEC-2026-0385 (`ctutils` 0.4.2)**, timing variability in code
  meant to be constant-time. `ctutils` 0.4.8 (via `ml-kem`); `p256`
  0.14 (crypto-bigint 0.7.10) for the FIDO2 PIN-protocol key agreement
  in `luksbox-fido2::protocol` (the hardware path uses libfido2, which
  does its own); and `tss-esapi` without its default `abstraction`
  feature, which the TPM keyslot never used and which pulled
  `elliptic-curve` 0.13 / `ecdsa` / `x509-cert` (on the 0.13 line with
  crypto-bigint 0.5). The `fuzz/` lockfile follows.
- **tpm2-tss 4.2.0 -> 4.2.1 in every build that bundles it** (the static
  FIDO2 + TPM CLI, the Linux `bundled-tpm` lanes and Windows). 4.2.1
  fixes nine advisories (GHSA-h664-qxhh-gx3w and eight more whose CVEs
  are pending), mostly missing length checks on TPM responses in the
  TCTI, SYS and MU layers. The release's bundled-library gate refused
  4.2.0 once 4.2.1 was out. New SHA-256 pins for the three archives;
  CI and release caches are renamed so no old vendored build is reused.

- **Audit round 16** (sync bundles and a full-workspace sweep; report in
  `docs/SECURITY_AUDIT_ROUND_16.md`). Fixed in this revision:
  - a header recovered from its `.header-bak` mirror was written back
    as a new header state (generation + 1), so an attacker who corrupted
    the live header and planted a pre-revocation mirror got the old
    keyslot table past the rollback anchor on the second open (R16-01;
    the recovered header is now re-established byte for byte);
  - `shrink` (or shrink on close) after a write that failed on the size
    limit or a full disk left a free-list entry past the end of the
    file, and the vault refused to open afterwards (R16-02);
  - a FIFO planted at a mirror, hybrid sidecar or anchor path stalled
    the open (R16-14); `rescue_if_replaced` copied a vault opened
    through a symlink after every save (R16-16); `export_external_header`
    accepted a header with a gap between its metadata region and its
    data (R16-15); the all-zero hardware-factor check is constant time
    (R16-20).
  - Sync bundles: an incomplete commit (a device that died mid-upload,
    an object the service never delivered) no longer locks every device
    read-only for good, the first complete head is used and the pending
    one reported (R16-03); a session that cannot publish (read-only, or
    a commit is missing) shows the changes this device saved and never
    uploaded, reports them, and includes them in an export (R16-04);
    a publish that failed in a background mount is remembered and
    reported at the next open and in `sync status` (R16-08); header
    objects are capped (R16-05), lease listings are not silently cut
    (R16-06), more than 256 device identities no longer produce a
    commit every reader rejects (R16-07), every per-device state folder
    is private (R16-09), no state is ever written under the working
    folder when no data folder is known (R16-10), the rollback-detection
    opt-outs (`LUKSBOX_NO_AUTO_ANCHOR`, `LUKSBOX_SYNC_STATE_DIR`) are
    announced (R16-12), the FUSE-T background mount's parent no longer
    publishes or closes the lease under the running mount (R16-13), and
    the "cannot be rebuilt, discard" message no longer tells a user in
    the middle of a sync to discard changes (R16-18).
  - `luksbox merge` refuses a base that is newer than one of the copies
    (R16-11): with such a base the merge silently took the base's older
    content and dropped files, then raised the generation past the
    anchor.
  - `luksbox revoke` on a bundle says that the master key is unchanged
    and how to rotate it (R16-17).
- **`luksbox sync export --snapshot <id>`** writes an earlier version
  of a bundle to a `.lbx`: the way out when the newest version's objects
  arrived damaged (R16-22).
- New regression tests (`round16_findings.rs` in `luksbox-format`,
  `luksbox-vfs`, `luksbox-sync`; one in `luksbox-merge`), six fuzz
  targets for the sync layer with AFL++ mirrors, and
  `scripts/fuzz_sync.sh`.

### Performance

- **Sync bundles write and read their pages concurrently.** A save
  seals and writes a batch of pages eight at a time to the local outbox,
  and a publish reads them back and writes them to the bundle the same
  way (`LocalStore::put_many` / `get_many`, `ObjectStore::create_many`;
  Apple platforms keep their ordered outbox path). Every object is
  still flushed before the record or manifest that names it. On
  Windows 11 (NVMe, Defender on, MSVC release build), 512 MiB put /
  get: 4 MiB pages 101 / 183 -> 151-160 / 208-213 MB/s, 1 MiB pages
  65 / 146 -> 118-129 / 205-212 (`docs/PERFORMANCE.md`,
  `scripts/bench_transfer.ps1`).
- **Hardware AES on Apple Silicon and Linux arm64.** The `aes` and
  `polyval` crates under AES-256-GCM-SIV (the default) and AES-256-GCM
  ran their software implementation on 64-bit ARM: they need the
  `aes_armv8` / `polyval_armv8` cfgs, now set in `.cargo/config.toml`
  for `aarch64-apple-darwin` and `aarch64-unknown-linux-{gnu,musl}`. On
  an M5 Max, 512 MiB: `luksbox put` 148 -> 393 MB/s, `get` 167 -> 574
  MB/s; a FUSE-T mount writes 151 -> 423 MiB/s and reads 181 -> 822
  MiB/s; `--hide-sizes` writes 42 -> 184 MB/s. Same bytes on disk (the
  AEAD known-answer tests pass with both), constant-time either way. A
  `RUSTFLAGS` variable replaces these per-target flags: add the cfgs to
  it.
- **macOS (FUSE-T): closing a file no longer saves the whole vault.**
  The macOS NFS client behind FUSE-T sends a COMMIT, an `fsync`, at
  every close, and each one rewrote the metadata region and its mirror
  (128 MiB with the default region): 8 files/s, about 125 GiB written to
  copy 1 000 small files. Without `--sync`, an `fsync` that comes less
  than a second after the last save asks for a save within that second
  instead: 1 000 files of 1 KiB in 1.7 s (573 files/s). An `fsync` on a
  FUSE-T mount is therefore durable within a second rather than on
  return; `--sync` (GUI: Eager flush) keeps every operation durable on
  return.
- **Sync bundles on macOS: one drive-cache flush per save instead of
  per object.** `File::sync_all` is `F_FULLFSYNC` on Apple platforms
  (4.1 ms per 1 MiB object on an SSD, against 1.0 ms for
  `F_BARRIERFSYNC`): bundle objects now get `F_BARRIERFSYNC` and each
  folder sync one `F_FULLFSYNC`, local records likewise, with the same
  ordering and crash guarantees. 1 MiB pages: saves 46 -> 80 MB/s,
  publishes 200 -> about 950 MB/s.
- **Opening a long-lived bundle is linear in its history** (it was
  quadratic: a fixed-point pass per commit, a linear search per parent,
  a page listing per completeness check).
- **`luksbox put` and `get` take whole folders.** A folder goes in or
  out with one unlock and one save: 521 files in 0.8 s, where one `put`
  per file took 0.7 s each (345 s for 500 files), the unlock and the
  128 MiB save being paid for every file. Symbolic links and special
  files are skipped, never followed; names from the vault that could
  leave the destination folder are refused; `get` writes a new folder
  (0700, files 0600) and refuses an existing one.
- **Writing into a vault is about 1.5x faster.** A new 4 KiB chunk was
  first written encrypted as zeros, read back and decrypted, then
  encrypted and written again with its data: three encryptions and
  three disk operations per 4 KiB. A chunk a write covers is now
  written once. Vault I/O also uses positioned reads and writes (one
  system call per chunk instead of a seek plus a read or write).
  512 MiB through `luksbox put`: 169 MB/s before, 241 MB/s now
  (AES-256-GCM-SIV, unlock included); figures for every vault kind in
  `docs/PERFORMANCE.md`.
- **Writing no longer slows down as a vault fills up.** Every write that
  grew a file re-serialized the whole directory tree to check that the
  metadata would still fit, so its cost grew with the number of files:
  importing many files was quadratic. The exact check now runs only
  when a conservative upper bound of the growth since the last one
  could reach the limit. In a vault of 20 000 files, `put` of 64 MiB:
  5.0 s before, 0.96 s now; 20 000 small files through a mount: 45 s
  before, 7 s now.

### Fixed

- **Windows: `luksbox mount` of a sync bundle in the background.** It
  needed `--foreground`. The `mount` process unlocks the bundle, ends
  its own session (publishing what the open merged), and hands the key
  to the hidden mount process over the existing pipe (hand-off protocol
  v3: version byte, then the 32-byte key); that process opens its own
  sync session with the key, every header checked against it, and
  publishes while mounted and at unmount. Its environment keeps the two
  non-secret sync settings (`LUKSBOX_SYNC_STATE_DIR`,
  `LUKSBOX_DEVICE_LABEL`) so it acts as the same device; unlock secrets
  are still removed. Test:
  `background_mount_of_a_sync_bundle_publishes_at_umount`.
- **A vault with a small file list region could stop saving for good.**
  The list of free space is saved in the region, and deleting,
  truncating or overwriting a large file (whose chunk list is not in
  the region) moved all its slots there, with no check: from then on
  every save failed (`metadata blob is larger than the metadata
  region`; the file could not even be deleted with `luksbox rm`, and a
  mount lost every change at unmount). A save that cannot hold the whole
  list now leaves out the free slots at the end of the data area, then
  keeps the lowest-numbered slots that fit; the rest stay reusable and
  are found again at the next open. `luksbox size` shows the room the
  list may take apart ("plus up to N for the list of free space"),
  shrinking the region below it is refused up front, and a truncate that
  would move a large file's chunk list into a full region is refused.
- **A write that failed part way could make a chunk it already rewrote
  unreadable** (a full disk, the vault's maximum size, an unreadable
  chunk further on): the chunk was rewritten in place under a new
  generation the file never recorded. Each rewritten chunk is recorded
  as soon as it is written; the file keeps its size and its chunks read
  back with their old or new contents. Truncate likewise.
- **macOS (FUSE-T): `luksbox umount` returned before the vault was
  saved**, so `luksbox umount mnt && luksbox ls vault.lbx /` failed with
  "vault locked by another process" (about 0.4 s on an SSD, more on slow
  storage) and switching the Mac off right after `umount` could lose the
  last changes. The wait added for the libfuse backend (below) now
  covers FUSE-T: CLI mounts, the wizard and the GUI's mount helper.
- **Ctrl-C with two mounts in one process (libfuse backend)**: once the
  first mount ended, a later Ctrl-C exited at once although the other
  still had unsaved changes. Every mount the process serves is now
  unmounted and saved on Ctrl-C, SIGTERM or suspend.
- **Sync bundles could not be kept on exFAT** (the usual format of a USB
  stick or SD card shared with Windows): exFAT has neither an exclusive
  rename nor hard links, the two ways the store installs an object
  without ever replacing one, so `sync convert` failed with "Operation
  not supported" and nothing could be saved. It now reserves the name
  with an exclusive create and renames the finished file over its own
  placeholder (an empty placeholder left by a crash is reused). Checked
  on exFAT and FAT32 volumes: vaults (put, get, resize, a FUSE-T mount)
  and bundles shared by two devices.
- **Sync bundles**:
  - one damaged object makes its commit incomplete (skipped) instead of
    failing every open on every device;
  - a publish that failed after writing its commit is finished with the
    same commit number at the next publish, never re-numbered (which
    every device reported as two installations sharing an identity);
  - objects are installed with an exclusive rename (`renameatx_np` /
    `renameat2`), and temporary files left by an interrupted write,
    which could lock a device out of its own object, are removed at the
    next writable open;
  - with three or more heads, the later ones were merged two-way (the
    graph was read once); replaying local changes that changed nothing
    left a record naming deleted outbox objects, and every later open
    failed ("a staged page is missing from the outbox");
  - a newest commit whose merging commits were garbage-collected was
    seen as a separate head and merged without a base;
  - versions not merged because their common ancestor has not arrived,
    and a delete that kept another bundle's local state, are now
    reported by the CLI and the GUI; an upload that stopped with an
    internal error during a mount no longer makes the unmount skip its
    upload in silence (the changes, saved on this device, go up at the
    next open, and the message says so).
- **GUI: the Secure Enclave choices were offered when the Secure Enclave
  could not be used** (a build without `--features hardware`, or a Mac
  without one): the whole create or enroll form could be filled in
  before it was refused. They are greyed out, with the reason on hover.
- **macOS: a locally built FUSE-T binary aborted at launch** ("Library
  not loaded: @rpath/libfuse-t.dylib") unless `DYLD_FALLBACK_LIBRARY_PATH`
  was set: the CLI and GUI build scripts add FUSE-T's library folder to
  the rpath, as FUSE-T's own `fuse-t.pc` asks. Release bundles are
  unchanged (dylibbundler).
- **The test scripts ran on Linux only.** `scripts/cli_scenarios.sh`,
  `scripts/tui_scenarios.sh` and `scripts/bench_transfer.sh` also run
  with macOS's stock bash 3.2 and BSD tools, and the TUI script runs its
  mount steps through FUSE-T instead of skipping them. The GUI scenario
  no longer fails in optimized builds (its double-click landed while the
  import's background work still changed the browser).

- **macOS CI and release builds: FUSE-T install**. Recent Homebrew
  refuses casks from a third-party tap until they are trusted
  ("Refusing to load cask macos-fuse-t/cask/fuse-t from untrusted
  tap"); the workflows now run `brew trust --cask
  macos-fuse-t/cask/fuse-t` (this one cask, not the whole tap) before
  installing it. BUILDING.md, the release notes and the "mount support
  was not compiled in" message give the same step.
- **macOS release build: macFUSE install** ("Cask 'macfuse' is
  unavailable: No Cask with this name exists" on the macOS 15 runner).
  The step reads Homebrew metadata from local taps
  (`HOMEBREW_NO_INSTALL_FROM_API`) and that runner has no local
  homebrew/cask; macFUSE now installs from Homebrew's cask API and
  clones the tap only if that fails.
- **GUI: vault path fields** (Unlock vault, the create form's Vault
  path): the text was drawn against the top edge of the field, and the
  unlock screen's path was in a small monospace font. Both now use the
  body font, centered in the field with a margin.

- **`luksbox umount` returned before the vault was saved.** The mount
  saves and releases the vault after the kernel lets go of the
  mountpoint, so `luksbox umount mnt && luksbox ls vault.lbx /` failed
  with "vault locked by another process", and switching the computer
  off right after `umount` could lose the last changes. `umount` now
  waits (up to 2 minutes) until the mount has saved and released the
  vault.
- **A passphrase in `LUKSBOX_PASSPHRASE` could still hang the command.**
  With stdin an open pipe that sends nothing (an `ssh` session, a CI
  step, a `while read` loop), the CLI waited forever for a passphrase
  line on stdin. It now reads stdin only when data is waiting there;
  the "ambiguous passphrase source" error (both a pipe and the
  variable) says to use `< /dev/null` in loops.
- **`luksbox extract` on a `--hide-sizes` vault kept the padding.** The
  recovered file had the zeros of the size padding after its content,
  even when every chunk was intact; it is now cut to the real size
  whenever chunk 0 (which holds it) is readable.
- **Terminal prompts without a terminal** (deniable commands, which
  read secrets from the terminal only, run from a script) failed with
  "No such device or address (os error 6)"; they now say a terminal is
  needed.
- **Wizard (`luksbox wizard`):**
  - a background mount of a sync bundle no longer has the parent
    process publish and close the lease under the running mount
    (macOS FUSE-T);
  - "Rotate master volume key" and adding a post-quantum keyslot are
    refused for a sync bundle (rotation wrote pages under keys the
    bundle does not use; the post-quantum sidecar went outside the
    bundle and the slot could never unlock), and revoking on a bundle
    shows the same warning as `luksbox revoke`;
  - an aborted PANIC no longer reports "vault was destroyed";
  - a failed "Copy a local file in" (size limit, full disk) no longer
    leaves a truncated file that the next save keeps;
  - an error in "Manage keyslots" (for example declining the "I have
    stored the passphrase" question) returns to the keyslot menu
    instead of closing the vault;
  - path prompts accept `~/` and pasted quotes, and prompts with a
    default no longer pre-fill it (typing a path after the pre-filled
    `vault.lbx` produced `vault.lbx/home/...`);
  - "Copy a file out" asks before replacing an existing local file;
  - directory listings are sanitized like `luksbox ls` (terminal
    escape sequences in file names);
  - the anchor question is skipped for a sync bundle (the CLI refuses
    `--anchor` there);
  - creating a deniable TPM vault asks for the TPM PIN twice;
  - the maximum size chosen for a single-slot TPM vault is applied
    (it was ignored);
  - adding a post-quantum keyslot writes the `.kyber` seed first and
    the keyslot table last: a seed path that fails (a missing folder)
    no longer leaves a keyslot that can never unlock;
  - a second foreground mount in one run is ended by Ctrl-C (Ctrl-C
    unmounted the first mountpoint and the wizard hung on the second);
    a background mount after a foreground one says why it mounts in the
    foreground instead of failing after all the questions;
  - the "mounting in the foreground" line comes after the last
    question; Enter at the maximum-size question keeps the exact
    current limit (it stored a rounded value); a new passphrase keyslot
    defaults to the vault's strongest key-derivation preset, as
    `luksbox enroll` does; rotation refuses TPM, Secure Enclave and
    post-quantum slots before asking for any credential; an error after
    unlocking a sync bundle no longer leaves its session and lease open;
  - a rotation stopped before re-encrypting (a wrong anchor, a refused
    slot, an aborted question) and a mistyped mountpoint keep the vault
    open (both closed it, so the user had to unlock again); the mount
    questions are asked before the vault is handed to the mount;
  - in recovery mode, "Manage keyslots" and "Rotate" are refused with a
    reason (they reopened the vault without recovery mode, hit the same
    damage and closed it);
  - a background mount on Linux says that the wizard ends there (the
    mount lives on in its own process).
- **`luksbox get` of a folder on Windows** skips, and reports, vault
  entries whose names Windows cannot create (`12:30.log` from a Linux
  vault, `?`, `*`, reserved names such as `CON`) instead of stopping.
  The rules live in one function shared with the GUI
  (`luksbox_core::file_util::windows_name_problem`), unit-tested on
  every platform.
- **`luksbox enroll --kind tpm2-pin`** asks for the PIN as a PIN
  (twice, no passphrase strength check, `LUKSBOX_TPM_PIN` for scripts).
- **GUI:**
  - dropping a folder that contains the open vault onto the browser no
    longer imports the vault into itself (the copy never ended and
    filled the disk on Linux and macOS);
  - creating a vault asks for the passphrase twice (a typo made a
    vault nobody could open);
  - closing the window while an operation runs waits for it instead of
    killing it halfway (an in-place master-key rotation of a
    detached-header vault was left half re-encrypted), and closing with
    a vault open locks it first, so a sync bundle uploads its last
    changes and releases its lease;
  - Esc cancels only the authenticator-touch waits; for any other job
    it showed "cancelled" while the job went on with the vault;
  - Delete asks for confirmation and removes a folder with its content;
  - an export replaces an existing file only once the new copy is
    complete, and a failed export no longer leaves a partial file;
  - a sync bundle publishes on schedule while the window is idle;
  - master-key rotation is no longer offered for a sync bundle;
  - "Make sync bundle..." runs in the background (it froze the window
    for minutes on a large vault), and a conversion that fails removes
    its half-made bundle folder;
  - Lock uploads a sync bundle's last changes in the background (the
    window froze for the whole upload); quitting waits for that upload;
  - large folders scroll smoothly (only the rows in view are drawn,
    and the listing is no longer copied on every repaint); the vault
    size dialog and the recent list no longer recompute or stat on
    every repaint (an unreachable network share stalled the window);
  - an import skips, and reports, entries whose name already exists or
    is not accepted by the vault instead of stopping at the first one;
  - a folder entry that cannot be read is listed (size 0) and reported
    instead of hiding every entry after it;
  - the macOS FUSE-T mount helper is given the vault's anchor and the
    "Eager flush" choice (both were dropped, leaving a gap in rollback
    detection for writes made through that mount);
  - "Mount as volume..." is disabled in a build without mount support
    (the failed mount closed the vault);
  - a vault whose header-v3 switch or maximum size failed at create is
    opened and added to Recent, with a warning saying what to redo (it
    was reported as a failed create, and a sync bundle being created was
    deleted);
  - a folder export on Windows skips, and reports, entries Windows
    cannot name (and symbolic links) instead of stopping at the first;
  - "+ Add folder..." imports a folder with its content (until now only
    by drag and drop), "+ Add files..." takes several files selected
    together in the dialog (it took one per dialog), and names sort
    without regard to case;
  - toasts no longer take the clicks meant for the page: their area
    stretched to about 600 x 400 px in the lower right, and a stack of
    several toasts (long ones wrapped) climbed to the top of the window,
    so for five seconds Lock, Unlock and the rows under them did nothing
    (egui gives a click to the topmost widget under the pointer, even in
    a non-interactive area). The area now keeps the size of the toasts,
    at most the three newest and 400 px wide;
  - every page opens at its top: the pages shared one scroll position,
    so Keyslots opened scrolled to wherever the create form had been
    left, with the slot list and its buttons out of sight;
  - "New folder" takes the name at once and Enter creates it (it needed
    a click in the field and on Create), and the message names the full
    path in a subfolder;
  - "Make sync bundle..." asks for the folder as a typed path when no
    file dialog is available (it only showed an error);
  - the "file list is full" warnings no longer suggest a region larger
    than 64 MiB, the maximum;
  - a deniable vault's master key can be rotated (Keyslots > Rotate
    master key; in the CLI `luksbox deniable-rotate` and in the wizard,
    both new): the code existed but the button was never offered (the
    page said "No populated keyslots", or pointed at the CLI, which
    cannot rotate one either). The passphrase is typed twice and checked
    against the encrypted slot before anything changes, because the
    format re-wraps the slot with whatever is typed and a typo would
    lock the vault for good; the KDF strength stays the one the vault
    unlocks with. A refused rotation leaves the vault open. The modal
    says, and asks to confirm, that every other slot of the vault stops
    working (rotation keeps only the slots whose credentials it has, and
    a deniable vault cannot show whether others exist);
  - the create form's size note and minimum follow the chosen file list
    region (they always assumed 64 MiB).
- **Filling a vault's metadata region lost the last import.** New
  files were refused only when data was written, using a size estimate
  that left out what current vaults store for each entry (mode, link
  count, symlink target). Thousands of small files, or any number of
  empty files and folders, filled the region unnoticed, and the save
  at the end failed with "metadata blob is larger than the metadata
  region", dropping everything since the previous save. The estimate
  now matches what is saved, and new files, folders and links are
  refused ("no space left on device") while the region still holds
  them; deletes are never refused.
- **`luksbox put` into a folder.** A destination of `/` or ending with
  `/` receives the file or folder under its own name (`put vault.lbx
  photo.jpg /` failed with "empty inner path"). An existing folder
  named without the `/` is still refused, now with a hint to add it, so
  running the same folder `put` twice cannot nest a second copy.
- **GUI vault header on narrow windows.** The vault name, folder and
  cipher no longer run into the buttons: the name is shortened with an
  ellipsis next to Lock, and the buttons wrap onto a row of their own.
- **GUI file dialogs with newer Linux desktop portals.** Recent
  xdg-desktop-portal versions refused the GUI ("Unable to open
  /proc/<pid>/root"): the GUI makes itself non-dumpable so other
  processes cannot read its memory, which also hides that path. Only the
  `zenity` fallback, where installed, could show a dialog. Dialogs now
  open from a short-lived helper process of the same binary, which holds
  no keys, so the native file chooser works and the GUI keeps its
  protection.
- **Creating a vault did not force it to disk.** `create` wrote the
  header and metadata region without `fsync` on the file or its folder;
  a crash right after it could leave an incomplete vault. Both are
  synced now (inline and detached headers, deniable vaults included).

### Changed

- `Container` can be opened from caller-supplied storage
  (`open_external`, used by sync bundles; no sidecar mirrors, no
  path-based writes) and read-only (`set_read_only`,
  `Vfs::open_read_only`: every write path refused, nothing written on
  drop). New `Vfs::raise_generation_to` (used by `luksbox merge`);
  `hybrid_sidecar::read_sidecar_bytes` is public.
- `docs/CRYPTO_SPEC.md` sections 3.1, 3.2, 3.3 and 3.9 brought back in
  line with the code (all 28 slot kinds and AAD V4, every HKDF label
  with its salt, the SEP region in the header, current line
  references); a missing code fence that flipped every later code block
  is fixed. Stale comments in `keyslot.rs`, `deniable.rs` and
  `chunk.rs` corrected.
- **From the macOS review of 2026-11-08, what scripts and users notice**
  (details in the entries above):
  - `luksbox merge` refuses more: copies of different vaults or under
    different master keys, a second file with an older keyslot table
    (it prints the command the right way round), differing keyslot
    tables of one generation unless `--keep-theirs-keyslots` (new flag),
    a rollback against this device's anchors, and `--header`. It no
    longer creates or moves anchors, and removes its partial output when
    it fails. The conflict-copy hint now reads `luksbox merge "<copy>"
    "<vault>" -o merged.lbx`.
  - `luksbox sync convert` refuses a rolled-back vault.
  - `luksbox sync gc --grace-days 0` needs `--yes` (new flag);
    `--dry-run` does not.
  - `luksbox size` and the GUI's Vault size: "File list: N% full" counts
    what new entries are refused on; a second line ("plus up to ... for
    the list of free space") shows the room the free list may take, and
    a smaller region must leave room for it, so shrinking can be refused
    for vaults that held large files. Truncating a file over 1 MiB to
    1 MiB or less can fail with ENOSPC in a nearly full region.
  - FUSE-T mounts without `--sync`: an `fsync` is durable within a
    second instead of on return. `luksbox umount` (FUSE and FUSE-T)
    returns only once the mount has saved, and for a bundle published,
    into the folder (up to two minutes).
  - Sync bundles: a device refuses to open for writing when the newest
    version it saw is incomplete ("the newest version this device has
    seen ... is not complete in the bundle"); concurrent versions whose
    common ancestor has not arrived stay separate with a warning.
  - The CLI takes unlock secrets given in the environment out of its
    environment at start-up; a program that wrapped `luksbox` and read
    them back from its environment no longer can.
  - The opt-in sandbox for the GUI's FUSE-T helper takes new `-D`
    parameters (`ANCHOR_DIR`, `MOUNTPOINT`, `HELPER`; `MOUNTPOINT_DIR`
    is gone): a custom profile must be updated.
  - A deniable vault's resize or rotation copy is a hidden keyed
    `.<hex>.tmp`, no longer `<vault>.rotating`.
  - Builds for 64-bit ARM set `--cfg aes_armv8 --cfg polyval_armv8`
    (`.cargo/config.toml`); a `RUSTFLAGS` variable replaces them, so a
    build that sets one must add them (`scripts/static_fido2_tpm_alpine.sh`
    does).

## [v0.6.1] - 2026-10-13

First stable release of the v0.6 line. There is no stable v0.6.0: this
release is `v0.6.0-rc.1` (its entry below) plus the changes listed
here, made since the release candidate.

Upgrading from v0.5.x: existing vaults, headers, anchors and keyslots
open unchanged and keep their format until you upgrade them. New vaults
use header format v3, which needs LUKSbox 0.6.0+ to open (`--header-v2`
when an older version must still open the vault; `upgrade-header` for
existing ones); see the `v0.6.0-rc.1` entry. A vault given a maximum
size (new in this release) needs 0.6.1+ to open while the limit is set;
vaults without one stay readable by older versions.

Highlights since `v0.6.0-rc.1`, details below:

- **Maximum vault size, and giving back free space (GitHub #37).** Cap
  how large a vault file may grow (`create --max-size 6G`, `luksbox
  size`, the wizard, the GUI), and give the free space at the end of the
  vault file back to the disk, on request or when locking / unmounting.
- **Windows mounts.** `luksbox mount` runs in the background, as on
  Linux and macOS, and `luksbox umount Z:` works and waits until the
  vault is flushed and closed (GitHub #37). Master-key rotation works
  on Windows again, the FIDO2 PIN is no longer asked twice, and paths
  with 8.3 short names are no longer refused.
- **Crash safety.** Overwriting part of a file is copy-on-write, so a
  power loss or unplugged drive mid-overwrite keeps the last saved
  contents instead of leaving blocks unreadable (GitHub #37).
- **Speed.** Copies into a FUSE-T mount on macOS are 4-5x faster, and
  every metadata save is about 2.5x faster on every platform.
- **Static Linux CLI with FIDO2 + TPM 2.0 (GitHub #34)**, with a
  vulnerability gate on the libraries it bundles, and version-less
  download names for every release asset.
- **Security:** every build that bundles tpm2-tss now ships 4.2.0
  (4.1.3 has eleven advisories fixed upstream).
- The GUI's single-file "Download..." no longer freezes on Linux
  (GitHub #35).

### Added

- **Static Linux CLI with FIDO2 + TPM 2.0 (GitHub #34).** A second
  static musl build, `luksbox-<arch>-unknown-linux-musl-fido2-tpm.tar.gz`,
  has libfido2 and tpm2-tss compiled in (with OpenSSL, libcbor, zlib and
  libudev-zero, a daemonless libudev), so FIDO2 security keys and TPM 2.0
  keyslots work on any distribution with nothing installed; only access
  to `/dev/hidraw*` / `/dev/tpmrm0` is needed. tpm2-tss is built with
  `--enable-nodl` (its TCTIs linked in, since a static binary cannot
  dlopen them). Built in an Alpine container from SHA-256-pinned sources
  by `scripts/build_static_musl.sh --fido2-tpm`; CI checks FIDO2
  enumeration and a TPM round trip against swtpm. The passphrase-only
  static build is still published. The wizard now also warns at startup
  when a TPM-enabled build finds no TPM device.
- **Vulnerability gate for the bundled libraries.** The tarball lists every
  library linked in (`licenses/components.tsv`: libfido2 1.17.0,
  tpm2-tss 4.2.0, libcbor 0.14.0, libudev-zero 1.0.4, and Alpine's
  OpenSSL, zlib and musl). Before publishing it, `scripts/check_static_deps.py`
  checks them against OSV (Alpine packages) and NVD, and against newer
  upstream releases whose notes announce security fixes (which catches
  fixes whose advisories are not public yet, such as the ten tpm2-tss
  GHSAs fixed in 4.1.4). Any hit keeps the tarball out of the release.
  Unanalysed NVD entries reviewed by hand are listed in
  `scripts/static_deps_reviewed.txt`. A weekly workflow
  (`static-deps-audit`) re-runs the check against the latest release's
  tarball, for vulnerabilities disclosed after it shipped.
- **`luksbox mount` runs in the background on Windows too.** As on Linux
  and macOS, `mount` and `deniable-mount` now give the prompt back once
  the volume is live; `-f` keeps the previous foreground behaviour. A
  WinFsp mount lives only as long as the process holding it, so the vault
  is unlocked in the terminal as before (passphrase, FIDO2 and TPM
  prompts) and its key is handed over an anonymous pipe to a hidden
  `luksbox` process that holds the mount, the `mount-fuse-t-helper`
  hand-off the macOS GUI already uses. The passphrase never reaches that
  process. It has no console, so closing the terminal or pressing Ctrl-C
  in it cannot tear the mount down uncleanly. It inherits neither the
  terminal's output handles (a script capturing `luksbox mount` output
  gets it back at once), nor any `LUKSBOX_*` variable outside a short
  allowlist of mount settings (so no unlock secret such as
  `LUKSBOX_PASSPHRASE`), nor the working directory. It re-verifies the
  `--anchor` when it opens the vault and keeps it current, and honours
  `--sync`. Unmount with `luksbox umount Z:`.

- **Maximum vault size, and giving back free space (GitHub #37).** A
  vault can now have a maximum size: writes that would grow the vault
  file past it fail with "no space left", as on a full disk, while free
  space inside the vault is still reused. It is off by default (0 =
  unlimited), set with `create --max-size 6G`, and changeable while the
  vault is unlocked with `luksbox size vault.lbx --max 6G`, from the
  wizard's "Vault size" menu, or in the GUI's Vault size dialog
  (logarithmic slider plus an exact field). It is stored in the
  encrypted metadata (new magic `LBM\x06`); vaults without a limit
  stay LBM5 and keep opening in older versions. A vault still never
  shrinks on its own (a deleted file's space is reused by the next
  files), but the free space at the END of the vault file can now be
  given back: `luksbox size vault.lbx --shrink`, `luksbox mount
  --shrink-on-close`, the GUI (Give back, and an Ask / Always / Never
  choice when locking or unmounting, asking from 1 MB) and the wizard
  (offered when closing the vault).
  Deniable vaults are never shrunk on their own (next item). `luksbox
  size` also reports where the vault's size goes, and every size option
  reads `6G`, `500M`, `1.5G` the same way (1024-based units;
  `--metadata-size` now accepts them too). See `docs/VAULT_SIZE.md`.
- **Give back a deniable vault's free space, on request.** Deniable
  vaults are still never shrunk on their own, since a file that gets
  smaller tells anyone comparing it over time that data was deleted. The
  GUI's "Vault size" dialog now explains that more plainly and, once you
  tick that you understand it, offers "Give back ... anyway"
  (`Vfs::shrink_allow_deniable`).

### Fixed

- **Copying files into a FUSE-T mount on macOS was 4-5x slower than
  importing them from the browser.** FUSE-T serves the vault over NFS,
  and with its default 32 KiB read/write size the macOS NFS client sent
  a COMMIT about every 4 MB of a large copy. Each COMMIT reached the
  vault as an `fsync`, and each `fsync` rewrote the whole metadata
  region with full fsyncs (about 300 ms). A 190 MB copy took 17 s, 13 s
  of it in 43 such fsyncs. The FUSE-T mount now asks for a 1 MiB
  read/write size (`rwsize`), which cuts that to 2 fsyncs and the copy
  to under 4 s, the same as a browser import. Closing a file on a
  FUSE-T mount also no longer forces its own metadata flush (as on the
  libfuse backend, `close()` is deferred to the 30 s flush timer and
  unmount; `fsync`, or `luksbox mount --sync`, is still durable).
  Every metadata save is also about 2.5x faster, on every backend: the
  random padding of the metadata region is now a ChaCha20 keystream
  under a fresh OS-random key instead of OS RNG output, which on macOS
  meant about 262,000 256-byte `getentropy` calls per save. Copying 300
  small files into a FUSE-T mount went from 180 s to 37 s; what remains
  is the COMMIT the NFS client sends when it closes each file, which is
  still a durable save.
- **`luksbox umount` on Windows could return before the final flush.**
  WinFsp removes the drive letter before it tears the file system down,
  and `umount` returned as soon as the drive letter was gone, while the
  mount was still flushing and holding the vault. A `luksbox` command
  run right after it could fail with "vault locked by another process",
  and unplugging the drive at that point could lose the last writes. A
  mount now holds a named mutex until the vault is flushed and closed,
  and `umount` waits for it. Mounts started by an older LUKSbox are still
  waited for by drive letter only.
- **MVK rotation failed on Windows ("another process has locked a portion
  of the file", os error 33).** `rotate-mvk` and the wizard's rotation
  stopped before changing anything on every inline-header vault, standard
  and deniable. Starting a rotation copies the vault to `<vault>.rotating`;
  on Windows that copy used `std::fs::copy`, whose second handle hit the
  vault's own byte-range lock, which Windows enforces (R15-C2). The copy
  now goes through the locked handle, as on Linux and macOS. The temp file
  is now created without following a symlink or junction already at its
  path (the old copy followed it), and a copy that fails part-way removes
  the temp so a retry is not refused.
- **GUI file "Download..." froze on Linux (GitHub #35).** The save
  dialog for a single file passed an "All files" filter with no
  patterns, which xdg-desktop-portal rejects ("invalid filter: no
  filters"). Every file save therefore skipped the portal and fell back
  to `zenity`, and the GUI froze in that path on Fedora 44, while folder
  downloads (no filter) worked. The save dialog now has no filters on
  Linux, like every other dialog in the GUI; Windows and macOS keep their
  extension filter.
- **CLI `mount` / `umount` on Windows (GitHub #37).** A missing
  mountpoint now says what each platform expects (a free drive letter
  such as `Z:` on Windows) instead of only pointing at the macOS-only
  `--private-mount`. `luksbox umount Z:` now works on Windows too:
  WinFsp has no cross-process unmount, so a mount listens on a named
  event (current Windows session only, default security: the same user,
  SYSTEM and Administrators) that `umount` signals; the mount then stops
  exactly as on Ctrl-C, and `umount` waits until the drive letter is
  gone. `umount --help` says it takes only the mountpoint.
- **A power loss while a file was being overwritten could make parts of
  it unreadable (GitHub #37).** Overwriting part of a file rewrote each
  4 KiB block in place under a new generation number, while the metadata
  recording that number was only saved at the next flush (every 30
  seconds on a mount). If the drive lost power or was unplugged in
  between, after the OS had written the block back, the recovered
  metadata still expected the old generation: the block failed its
  integrity check, and neither the old nor the new contents could be
  read. Overwrites are now copy-on-write: the new contents go to a fresh
  slot, and the old one is reused only after the next flush, so a crash
  loses the unsaved change but keeps the last saved contents. Blocks
  written since the last flush are still rewritten in place, so appends
  and new files cost nothing extra; a write flushes first once 256 MiB of
  old slots are waiting, which bounds the extra space.
- **Hide-size vaults: a write past the end of a shrunk file failed.**
  When the write's gap started in block 0, block 0 was scrubbed (zeroing
  the bytes the shrink left behind) and then re-read through its
  pre-scrub reference to update the size header, which failed its
  integrity check. The size-header update now starts from the scrubbed
  block.
- **Windows: extracting to a path with 8.3 short names was refused.**
  `luksbox get`, GUI downloads, and writing Kyber seed files or hybrid
  sidecars refuse to write through a junction by comparing the path
  they were given with the path Windows reports for the opened file.
  8.3 short names (`C:\Users\FIRSTN~1\...`, how `%TEMP%` is often
  spelled) also differ in that comparison, so such paths failed with "a
  junction in the path redirected the write". Short names are now
  expanded before comparing; junctions are still refused.
- **FIDO2 PIN asked twice on Windows (GitHub #37).** On Windows FIDO2
  goes through webauthn.dll, which always asks for the PIN in its own
  Windows Hello / security-key prompt and accepts none from the
  application, so the PIN typed into LUKSbox was silently ignored. The
  CLI and the wizard no longer ask for it on Windows, and the GUI shows
  a note instead of the PIN field (and no longer requires one).
- **Wizard offered keyslots the build cannot use (GitHub #34).** The
  passphrase-only static musl CLI has no FIDO2, TPM 2.0 or Secure
  Enclave support, but
  the wizard's create, unlock, add-keyslot, update and deniable menus
  still listed those kinds and only failed after the prompts. They are
  now hidden when the backend is not compiled in (as the GUI already
  did), the wizard says so at startup, and a vault whose keyslots all
  need missing hardware gets an explicit error instead of "vault has no
  usable keyslots".
- **Outdated `--help` texts.** `rotate-mvk` (it rotates every keyslot,
  interactively, and is crash-safe with an inline header),
  `migrate-to-v3` (the new vault gets one passphrase keyslot),
  `mv` (moves across folders work), `deniable-init` (36 KiB header, a
  full vault), `create --cipher` (`aes-gcm` is accepted),
  `--tpm-pin-srk` and `--fido2-device` / `list-fido2-devices` (with
  several authenticators plugged in, LUKSbox asks you to pick one
  instead of using the first) now describe what the commands do.
  `deniable-info` on a header-v2 deniable vault now points to
  `deniable-upgrade-header`, and the note `upgrade-header` prints no
  longer suggests creating an anchor in the wizard, which only does so
  for a new vault. The release page's tarball install line now
  extracts into a folder of its own.

### Changed

- **Stable download names for every asset (GitHub #34).** Each release
  now also publishes version-less copies of the Linux `.deb` / `.rpm` /
  tarballs and the Windows and macOS installers (for example
  `luksbox_noble_amd64.deb`, `luksbox.x86_64.rpm`,
  `luksbox-x86_64-windows.zip`), alongside the existing musl and
  AppImage ones, so `releases/latest/download/<name>` links in the docs
  keep working across releases.
- **CI tests on macOS, and `umount` from a second process.** CI now runs
  the test suite on macOS (Apple Silicon; the FUSE-T build, with the
  Secure Enclave backend compiled in). A new CLI test runs `luksbox
  mount` in one process and `luksbox umount` in another, then checks
  that the mount process exits cleanly and that a file written through
  the mount is in the vault. It runs on Linux and Windows, and on macOS
  as a non-blocking step until FUSE-T mounts are known to work on
  GitHub's runners. The Linux FUSE mount tests now fail instead of
  silently skipping when CI cannot mount.

### Security

- **tpm2-tss 4.1.3 -> 4.2.0 in every build that bundles it.** 4.1.3 has
  eleven security advisories fixed upstream (ten in 4.1.4, one more in
  4.2.0; their details are not public yet). The Windows installers and
  zip, the jammy / noble Linux `.deb`s and tarballs, the `.rpm` (built
  on the jammy lane) and the AppImage compile tpm2-tss in (`bundled-tpm`) and now stage 4.2.0
  (`scripts/stage_tpm2_tss.sh`, `.github/actions/stage-tpm2-tss`). The
  Windows staging follows 4.1.4+'s new OpenSSL layout (import libs under
  `lib\VC\x64\MD`, `libssl.lib` linked too) and the release checks that
  `tss2-esys.dll` still imports libcrypto only. Release and CI build
  caches were reset so no cached 4.1.3 build is reused. The trixie and
  resolute builds link the distribution's own tpm2-tss and are
  unaffected.

## [v0.6.0-rc.1] - 2026-10-10

First release candidate of the v0.6.0 line. The minor bump marks two
new on-disk formats (header format v3, now the default for new vaults,
and opt-in TPM SRK pinning, below) that close the last open Round 15
items. Existing vaults, headers, anchors and keyslots open unchanged and
keep their format until you upgrade them; a vault on header v3, or a
keyslot sealed with SRK pinning, needs v0.6.0+ to open. It also carries the full Round 15 audit fix set
and the KDF / passphrase guardrail and Windows `--sync` follow-ups.

Security audit Round 15 (full-workspace white-box review): 48 findings,
43 fixed, 6 accepted and documented. Full report with per-finding
rationale, reproduction notes and the regression tests at
[docs/SECURITY_AUDIT_ROUND_15.md](docs/SECURITY_AUDIT_ROUND_15.md).
No on-disk format change for existing vaults; new deniable vaults set
one new inner-header flag (see below). Highlights:

- **Data loss.** An aborted `rotate-mvk` could write the never-committed
  rotated header over the original vault on exit and leave it
  unopenable (R15-C1); `mv` out of a directory followed by `rmdir` of
  that directory made every later flush fail silently (R15-E1); the GUI
  deleted a pre-existing `.kyber` seed / detached header / anchor of
  ANOTHER vault when a create failed because the path already existed
  (R15-I1); the vault was unlocked for the whole duration of a rotation
  (R15-C2); a crash during a chunk-list re-spill could leave the vault
  unopenable (R15-E3); truncated-away bytes resurfaced on extension
  (R15-E2).
- **Rollback anchor.** Every flush now persists a strictly larger
  generation, so a trusted `.anchor` detects a rollback across
  metadata-only changes (deleted files). Header-only rollbacks (a
  restored pre-revoke header) are still outside the anchor's reach; see
  `docs/ROLLBACK_PROTECTION.md`.
- **Secret hygiene.** The `memfd_secret` MVK pages are now
  close-on-exec (child processes could map them before); heap-backed
  secrets get a private locked page each; the KEK round keys inside the
  AEAD temporaries, the FIDO2 PIN copy handed to libfido2, the ML-KEM
  seed/shared-secret copies, the SEP shim's `Data` copy, the deniable
  unlock's MVK copies and the stdin buffer used for piped passphrases /
  the FUSE-T MVK handoff are all wiped now.
- **Deniability.** Deniable vaults no longer carry a plaintext metadata
  length at a fixed offset (a 2^-32 fingerprint); the GUI no longer
  records them in `recent.json`; `deniable-info` no longer prints the
  slot index.
- **Behaviour change:** `LUKSBOX_PASSPHRASE` is no longer reused as the
  NEW secret by `enroll`, `update`, `migrate-to-v3` and seed-file
  prompts; set `LUKSBOX_NEW_PASSPHRASE` for non-interactive use. With
  more than one FIDO2 authenticator plugged in, the CLI and GUI now
  refuse to guess and ask for an explicit device (the PIN hash was sent
  to whichever device enumerated first).
- **Release pipeline.** Apple signing key imported only right before
  codesign and deleted afterwards; least-privilege job permissions;
  every action pinned to a commit SHA; `github.ref_name` validated and
  passed to shells via the environment; tpm2-tss / WinFsp / choco
  packages hash- or version-pinned; the MSI's WinFsp copy action no
  longer runs through `cmd.exe` with a client-settable property. The
  pinned tpm2-tss archive of the Linux `bundled-tpm` lanes is staged by
  `scripts/stage_tpm2_tss.sh`, which also gives the tree the `VERSION`
  file tpm2-tss's `bootstrap` otherwise derives with `git describe`
  (the archive is not a git checkout, so the vendored build failed).
- Windows mount: memory-mapped writes no longer extend the file;
  allocation-size changes no longer grow EOF. FUSE-T: `nlink` no longer
  wraps. `luksbox umount` can detach a zombie mount on old glibc.
- `audit.toml` moved to `.cargo/audit.toml` (the only path cargo-audit
  reads); the pre-push script now really blocks on vulnerabilities.

Follow-up fixes for two items the Round 15 report had left tracked:

- **KDF cost no longer silently downgraded (R15-H3).** `update` keeps
  the slot's Argon2id cost. `enroll`, the wizard's enrolls and
  `rotate-mvk` take the strongest passphrase cost already in the vault
  instead of the fixed interactive preset (256 MiB), which re-wrapped
  `--kdf sensitive` vaults at a quarter of their cost. New
  `--kdf <preset>` flag on `enroll` and `update` to choose explicitly.
- **One strength bar for new secrets (R15-H3).** Argon2id parameters
  below 64 MiB / 3 passes (RFC 9106) now trigger a warning from
  `deniable-init` and `create --kdf-target-time`, and a confirmation in
  the wizard's custom KDF. The zxcvbn weak-passphrase check now also
  runs in the wizard and on deniable creates. The wizard's deniable
  hybrid-PQ enrolls now ask for their Argon2id parameters instead of
  silently using the interactive preset.
- **Windows `--sync` mounts (R15-G3).** File/directory creation,
  overwrite, resize and timestamp changes are now flushed immediately,
  and the background flush also runs under `--sync`, catching cached
  writes Windows delivers after a handle is closed.
- **GUI AppImage.** Every release now also ships the GUI as an AppImage
  for x86_64 and aarch64 (FIDO2, TPM 2.0 and `mount` included), for
  distributions the .deb / .rpm do not cover; any glibc 2.35+ system.
  Version-less copies (`LUKSbox-<arch>.AppImage`) back stable
  `releases/latest/download/...` links. Packaged by
  `scripts/build_appimage.sh`, with appimagetool and the AppImage
  runtime pinned by SHA-256.
- **Static Linux CLI (GitHub #34).** Every release now also ships a
  fully static musl build of the CLI for x86_64 and aarch64: one binary
  for any distribution, with the TUI and `luksbox mount` (pure-Rust FUSE,
  needs `fusermount3`) but without FIDO2 / TPM. Version-less copies
  (`luksbox-<arch>-unknown-linux-musl.tar.gz`) make
  `releases/latest/download/...` links work. Build it locally with
  `scripts/build_static_musl.sh` (`--docker` on any host).
- **GUI file dialogs on Linux (GitHub #35).** When the system file
  chooser could not be opened (the XDG desktop portal, on GNOME
  `xdg-desktop-portal-gnome` / Nautilus, failing, with no `zenity`
  fallback installed), every Browse, Mount, Add file and extract button
  silently did nothing, because the dialog library reports that the same
  way as a Cancel. The GUI now detects it, says what failed, and offers a
  "type the path" box for mounting, adding and extracting files.
  `LUKSBOX_GUI_TYPED_PATHS=1` skips the system dialog altogether, and
  the dialog library's errors now reach stderr. The `.deb` and `.rpm`
  now list `zenity` as a recommended package, so a standard install has
  the fallback dialog (installing it is what fixed the reporter's
  machine).
- **GUI vault browser.** Folder and file icons; folders listed first.
  Drag files or whole folders from the system file manager onto the
  browser to encrypt them into the current folder. Works on Windows,
  macOS, X11 and, from this release, native Wayland sessions (GNOME,
  KDE): the windowing library delivers no file drops there, so the GUI
  listens for them itself on the window's Wayland connection
  (`LUKSBOX_GUI_NO_WAYLAND_DND=1` turns that off).
  Folders are imported recursively, symlinks are skipped and reported
  rather than followed, and a name that already exists stops the import
  instead of being merged or overwritten. Drag a row onto a folder, or
  onto "parent dir", to move it. Rename happens in place (right-click >
  Rename, or F2 on the selected row; Enter applies, Esc cancels), with
  the extension left out of the initial selection. Right-click on a row
  also offers Move to parent folder; right-click on the empty area
  offers New folder, Add file and Refresh. Enter opens the selected
  folder.
- GUI: renaming an entry, or moving one into a folder, onto the name of
  an existing file silently replaced that file (POSIX `rename`
  semantics). Both are now refused with an "already exists" error.
- **Secure Enclave + FIDO2 (+ ML-KEM) vaults: the GUI pre-selected an
  unlock method that cannot open them.** The method was guessed from
  coarse "has FIDO2 / has hybrid" flags, so a vault whose slot is
  Secure Enclave + FIDO2 + ML-KEM landed on the FIDO2 method and failed
  with "FIDO2 unlock failed"; the method that opens it ("Hybrid Secure
  Enclave + ML-KEM", which also collects the FIDO2 PIN) never mentioned
  FIDO2. The unlock view now reads the keyslot kinds for whatever vault
  path is in the form (recent entry, Browse or typed), switches to a
  method that opens one of them, shows "unlock with: ..." under every
  slot, and warns when the selected method opens none. The two Secure
  Enclave methods now say they cover the + FIDO2 / + passphrase slots.
- **Every keyslot combination, in every front end.** An audit of the 27
  standard keyslot kinds and the 12 deniable credentials across the CLI,
  the TUI and the GUI fixed these:
  - **TPM + PIN slots cost a dictionary-attack strike per unlock.** The
    CLI and TUI tried a PIN-less unseal first; the GUI's "TPM 2.0" and
    "TPM 2.0 + PIN" methods presented the wrong authorization to the
    other kind's slots. Each mismatch counts toward the TPM's lockout.
    The PIN now goes to exactly the PIN-protected slots; with both kinds
    present it can be left empty to use the plain ones. The CLI reads it
    from `LUKSBOX_TPM_PIN` or the terminal, never from the passphrase
    pipe or `LUKSBOX_PASSPHRASE`.
  - **Deniable TPM vaults created with the optional TPM PIN** could not
    be opened from the CLI or the TUI; both now ask for it.
  - **Hybrid passphrase + ML-KEM slots whose `.kyber` seed has its own
    passphrase** (as the TUI's and GUI's "add" flows allow) could not be
    opened from the CLI or the TUI. Both now ask for the seed-file
    passphrase when the slot passphrase does not decrypt the seed (CLI:
    `LUKSBOX_SEED_PASSPHRASE`).
  - **Hybrid FIDO2 + ML-KEM slots enrolled from the TUI with its optional
    extra passphrase** could not be opened anywhere. The CLI and TUI ask
    for it when the slot does not open without one (no extra touch;
    CLI: `LUKSBOX_SLOT_PASSPHRASE`); the GUI has an "extra slot
    passphrase" field.
  - **A wrong FIDO2 PIN moved on to the next keyslot**, spending another
    of the authenticator's 8 PIN retries per slot (and the TUI sent it
    twice per Secure Enclave + FIDO2 slot). Unlock now stops at the
    first PIN rejection.
  - **Mixed Secure Enclave vaults** (a plain slot next to a + FIDO2 or
    + passphrase one) opened in the GUI only once every factor was
    typed; they now open through whichever slot the typed factors
    reach. In the CLI and TUI the slot passphrase can be left empty to
    use the other slots, and a failed attempt no longer repeats Touch ID
    prompts.
  - **Re-enrolling a hybrid kind in the slot of a revoked one** left an
    unopenable slot (the stale ML-KEM sidecar entry made the write
    fail) in the TUI's, the GUI's and the CLI's TPM / Secure Enclave
    hybrid enrolls. The stale entry is now replaced.
  - CLI: `enroll` of a hybrid TPM / Secure Enclave kind on a vault whose
    only slots are hybrid can unlock with the new
    `--unlock-pq-hybrid PATH` (there `--pq-hybrid` names the new seed).
  - Deniable Secure Enclave + ML-KEM create (CLI, TUI): a blank seed
    passphrase now means "reuse the envelope passphrase", which is how
    every unlock path reads a blank answer (a blank one was unusable);
    a distinct one is asked twice.
  - TPM and Secure Enclave options are offered only by builds that
    contain the real backend (TUI menu, GUI methods), and the messages
    on the wrong OS no longer suggest a rebuild ("macOS has no TPM
    2.0"). CLI unlock hints only name flags this OS can use.
  - GUI: the deniable Secure Enclave forms had the envelope and seed
    passphrase fields mislabelled.
  - **GUI: a vault created in deniable mode was added to the
    recent-vaults list** (the create path bypassed the R15-I2 filter),
    recording its path on disk. It no longer is. If you created deniable
    vaults with an earlier GUI, remove them from the list (right-click >
    Forget from history).
  - The GUI builds again without default features (no hardware).
  - **The reason a TPM or Secure Enclave unseal failed is no longer
    lost.** The format layer treats an unseal error as "try the next
    slot" and reported only "unlock failed"; the CLI, the TUI and the
    GUI now append the reasons (TPM lockout, SRK mismatch, cancelled
    Touch ID, wrong TPM PIN, PIN slot skipped).
  - **One prompt for every FIDO2 slot of the combined kinds** (TPM +
    FIDO2, hybrid FIDO2, hybrid TPM + FIDO2), as the plain FIDO2 unlock
    already did: all the slots' credentials go into one assertion, so on
    Windows the prompt accepts whichever enrolled key is presented
    (issue #28's "this security key doesn't look familiar" for a backup
    key, one prompt per slot). The sequential libfido2 path also stops
    at the first wrong PIN now.
  - **Deniable vaults in the GUI unlock view.** The keyslot panel used
    to show a red "could not inspect slots" for every deniable vault. It
    now explains that the slot table is encrypted and offers "Identify
    keyslot": with the envelope passphrase (and cipher / KDF strength)
    it lists the envelopes that passphrase opens and their credential
    type, and switches to the matching method. Nothing is unlocked or
    written. In all three front ends a credential-type mismatch now
    names the type the envelope actually has (CLI: the `--credential`
    value to rerun with) instead of "credential kind mismatch".
  - **Deniable vaults in the GUI Keyslots view.** It showed eight
    placeholder "empty" slots and could revoke none of the real ones.
    A deniable section now says which slot the session was unlocked
    with, finds the slot(s) a credential uses from its envelope
    passphrase and Argon2id strength (its FIDO2 key / TPM / Secure
    Enclave is not needed for that), and revokes a slot by number, with
    a confirmation; the session's own slot is refused. The slots
    themselves still cannot be listed: an unused slot is random bytes
    and each used one is sealed under its own passphrase, which is the
    point of a deniable vault. A credential whose slot is unknown is
    shut out by rotating the master key.
- CLI: `--pq-hybrid` / `--sep` no longer refuse a vault whose only
  matching Secure Enclave slots need FIDO2 when `--fido2` is missing;
  they collect the authenticator, as there is no other way in.
  `--fido2` on a vault without plain FIDO2 slots now names the flags
  that do open it.
- TUI: with a Secure Enclave + FIDO2 and a Secure Enclave + FIDO2 +
  passphrase slot side by side, the first could not be opened from the
  wizard (the slot passphrase was offered to every slot, and the
  format layer skips a slot whose factors don't match).
- GUI recent list: right-clicking a vault now offers "Delete vault..."
  next to "Forget from history...", opening the confirm dialog worded
  for deleting (the X button's dialog already had the delete option).
  The dialog no longer offers to delete the vault that is currently
  open, mounted or busy in LUKSbox; it asks you to lock it first.
- **macOS FUSE-T: `luksbox mount` now daemonizes**, as `--help` always
  said and as the libfuse backend does. It used to stay in the
  foreground and hold the caller's stdout open until unmount, hanging
  scripts. It now returns once the mount is live, and a background mount
  that fails is reported with a non-zero exit. `--foreground` keeps the
  old behaviour.

New formats closing the two format-level Round 15 items. Existing vaults
keep their format until upgraded. A vault or keyslot using them needs
LUKSbox 0.6.0+ to open:

- **Header format v3 (R15-D1, header half).** Every keyslot change
  bumps a header generation (new `LUKSBOX3` magic; for deniable vaults
  inside the sealed inner header) and the anchor records it (new 56-byte
  `LBXANCH2` anchor). Restoring an older header (for example a backup
  taken before a `revoke`, which would bring the revoked credential
  back) is refused at an anchored open. Deniable v3 headers also commit
  to their slot table, so an old slot envelope spliced back in is
  rejected even without an anchor.
  - **Default for new vaults** (CLI `create` and `deniable-init`, the
    wizard, the GUI). Opt out with `--header-v2` (or by answering no /
    unticking the box) when LUKSbox 0.2.1-0.5.x must still open the
    vault; the legacy `--format v2` keeps the v2 header automatically.
  - Existing vaults: the new `upgrade-header` / `deniable-upgrade-header`
    commands, a wizard vault-menu entry, and "Upgrade header to v3"
    under Manage keyslots in the GUI.
  - `info` shows the header format.
- **TPM SRK pinning (R15-F5).** New TPM keyslots can record the TPM's
  storage root key; unlock then refuses a substituted key before
  anything is unsealed, defeating an active TPM-bus interposer. Enable
  it with the global `--tpm-pin-srk` flag (or `LUKSBOX_TPM_PIN_SRK=1`),
  the wizard prompt or the GUI preference. `info` shows which TPM slots
  are pinned.
- **Behaviour change:** `--anchor` is now honoured by every command
  that unlocks a vault (`enroll`, `revoke`, `update`, `header-restore`,
  ...), not only by the file-access commands. A rolled-back vault is
  refused before the command runs, and header changes advance the
  anchor. `header-restore` of a verified backup on a header-v3 vault
  re-seals it as a new header generation.

## [v0.5.2] - 2026-08-12

Stable release of the v0.5.2 line. It promotes `v0.5.2-rc.1` to stable
with no source-code changes since the candidate; the only delta is the
transitive dependency patch bump noted below. There is no on-disk
format change: existing vaults, headers, and sidecars open unchanged,
so this is a drop-in upgrade from v0.5.1 (or any earlier v0.5 release).

Highlights, grouped by theme. Full detail lives in the `v0.5.2-rc.1`
entry below.

- Large-file I/O on a mounted vault no longer slows to a crawl. Every
  `Vfs::read` / `Vfs::write` used to clone the whole per-inode
  chunk-reference vector, making each operation cost grow with the file
  size and sequential growth cost grow with its square. FUSE on Linux
  and macOS batched I/O and mostly hid it, but WinFsp on Windows issues
  many small requests, so a 10 GB copy ran at roughly 30 MB/s and large
  VM images were unusable on a mounted vault. Both paths now touch only
  the chunk refs an operation actually needs, so per-operation cost is
  independent of file size. The encrypted bytes, the per-chunk AEAD
  binding, and the error-path rollback are unchanged. (GitHub #31)
- The desktop GUI no longer freezes and gets force-killed when you use
  the Ctrl/Cmd zoom shortcut (`+` / `-` / `0`). The handler read and
  wrote the zoom factor from inside egui's input closure, which already
  holds the context lock the zoom accessors re-acquire, so the UI thread
  deadlocked on the first press. Reported on Windows, but the deadlock
  was platform-independent and affected Linux and macOS too. (GitHub #32)
- A security-audit round found no critical, high, or memory-safety
  defect reachable from a crafted vault, and closed a set of
  low-severity hardening items: deniable trial decryption is now
  genuinely constant-time, the create-time `--metadata-size` override is
  clamped to the on-disk cap so it can no longer write an unreopenable
  header, and `Vfs::truncate` frees chunk ids commit-last so an I/O
  fault mid-truncate can no longer hand a live id back to the free-list.

### Dependencies

- Bumped `webbrowser` 1.2.1 to 1.2.2 (a transitive dependency pulled in
  only by the desktop GUI, through `eframe` / `egui-winit`, to open a
  link clicked in the UI). 1.2.2 fixes RUSTSEC-2026-0257, a Unix
  `$BROWSER` argument-injection issue that requires an attacker who can
  already set the `BROWSER` environment variable of the user running the
  GUI; it does not affect the CLI or Windows. The bump also drops a now
  unused `core-foundation` transitive. With it, `cargo audit` is clean
  again, carrying only the two documented, allow-listed unmaintained
  advisories (`paste`, `registry`).

## [v0.5.2-rc.1] - 2026-08-11

Release candidate on top of v0.5.1. It removes a large-file I/O
performance cliff that made mounted vaults crawl on Windows, fixes a
GUI freeze on the zoom shortcut, and lands a round of security-audit
hardening. There is no on-disk format change: existing vaults, headers,
and sidecars open unchanged.

### Performance

- Mounted-volume read/write no longer degrades on large files.
  `Vfs::read` and `Vfs::write` cloned the entire per-inode
  chunk-reference vector on every call (`read` once, `write` twice) --
  one 16-byte entry per 4 KiB of file, so a multi-gigabyte file's vector
  holds millions of entries. That made every I/O op cost O(file_size)
  and sequential growth O(file_size^2); a direct measurement puts the
  clone at ~0.4 us at 8 MiB but ~9.6 ms at 10 GiB, so a single pre-fix
  write spent ~19 ms just cloning. FUSE on Linux/macOS batches I/O into
  large requests and mostly hid it, but WinFsp on Windows dispatches
  many small requests, so a 10 GB copy fell to ~30 MB/s against
  ~400 MB/s on native NTFS and large VM images on a mounted vault were
  unusable. Both paths now copy only the chunk refs an operation
  actually touches (O(request length)), so per-op cost is independent of
  file size; the encrypted on-disk bytes, per-chunk AEAD binding, and
  error-path rollback are unchanged. Regression coverage:
  `crates/luksbox-vfs/tests/rmw_chunk_binding_after_refactor.rs` and
  `large_file_io_scaling.rs`. (GitHub #31;
  `crates/luksbox-vfs/src/vfs.rs`)

### Fixed

- The desktop GUI no longer freezes and crashes when you press Ctrl (or
  Cmd) with `+` / `-` / `0` to change zoom. The shortcut handler read
  and wrote the egui zoom factor from *inside* a `Context::input_mut`
  closure, which egui runs while holding the `Context`'s internal lock;
  both zoom accessors re-acquire that same lock, so the UI thread
  dead-locked the instant the shortcut was pressed and the window went
  "not responding" / was force-killed. Reported on Windows but the
  deadlock is platform-independent (it affects Linux and macOS too). The
  zoom change is now applied after the input closure releases the lock,
  and the logic is unit-tested headlessly. (GitHub #32;
  `crates/luksbox-gui/src/app.rs`)

### Security

An internal audit round reviewed the crypto core, container/sidecar
parsing, the VFS chunk path, the mount layer, and every `unsafe` / FFI
site in the workspace. It found **no critical, high, or memory-safety
defect** reachable from a crafted vault, and `cargo audit` is clean
(only the two documented, allow-listed unmaintained-crate advisories,
`paste` and `registry`, neither with a filed CVE). The audit also
positively confirmed that anchor rollback detection is enforced at every
open path (CLI, wizard, GUI) and that the read/write performance rewrite
above preserves the per-chunk AEAD binding, fresh generation per
rewrite, and fail-safe rollback. The following low-severity hardening
items were fixed:

- **Deniable trial-decryption is now genuinely constant-time.** The
  `trial_decrypt` / `trial_decrypt_with_idx` helpers constructed a
  `MasterVolumeKey` (a `memfd_secret` / `mmap` syscall on Linux) only on
  the matching slot, so the winning iteration ran measurably longer and
  leaked *which* slot matched via wall-clock / syscall timing -- a
  deniability-relevant side channel the module's constant-time invariant
  promises to close. The per-slot attempt no longer builds a key; the
  single winning key is constructed once, after the constant-time
  selection loop. A stack-resident plaintext-MVK copy in
  `try_unwrap_slot` is now scrubbed via a `Zeroizing` buffer. These
  helpers are not on the live container-open path (which was already
  branchless), so there is no behaviour change for users.
  (`crates/luksbox-core/src/deniable.rs`)
- **The create-time metadata-region-size override is clamped to the
  on-disk cap.** A `--metadata-size` above `MAX_METADATA_SIZE` (64 MiB)
  wrote a header that `Header::from_bytes` rejects at open -- an
  unreopenable vault -- and could overflow the
  `metadata_offset + region_size` arithmetic in `create_internal`. The
  size is now clamped at the single create-time choke point; the 64 MiB
  default and any in-range override pass through unchanged.
  (`crates/luksbox-format/src/metadata.rs`)
- **`Vfs::truncate` now frees chunk ids commit-last.** A truncate-down
  returned the dropped chunk ids to the free-list *before* the final,
  fallible hide-size chunk-0 rewrite committed; an I/O fault there left
  those ids on the free-list while the still-live inode referenced them,
  so a later allocation could reuse an id an existing file pointed at.
  It fails safe (an AEAD-failing read, or the next open's validator
  rejecting the free/live collision), but the window is now closed by
  deferring the frees until every write has succeeded -- the same
  commit-last discipline the read/write rewrite uses.
  (`crates/luksbox-vfs/src/vfs.rs`)
- Corrected a chunk-index-bound code comment in the VFS whose stated
  justification was inaccurate (the real bounds are the chunk-list-walk
  cap and the per-file size cap, not the metadata-budget check), and the
  `Fido2CredIdTooLong` error message, which named a stale 128-byte cap.

### Dependencies

- No dependency changes. `cargo audit` clean (2 allow-listed
  unmaintained advisories, documented in `audit.toml` / `SECURITY.md`).

---

## [v0.5.1] - 2026-08-03

Patch release on top of v0.5.0. It repairs TPM 2.0 keyslot sealing and
unsealing on real hardware, which regressed during the v0.5.0 cycle and
could fail before any command reached the chip. There is no on-disk
format change: existing vaults and TPM slots are untouched, and a vault
sealed under v0.5.0 (or earlier) opens unchanged. Anyone using the
`tpm2`, `tpm2-pin`, `tpm2-fido2`, or `hybrid-pq-tpm2*` keyslots on a
real TPM should upgrade.

### Fixed

- TPM 2.0 seal and unseal on the real-hardware path. The SRK
  `CreatePrimary` was being issued with no authorization session while
  the tss-esapi context sessions were `(None, None, None)`. ESAPI's
  `check_session_feasibility` rejected the call with
  `TSS2_ESYS_RC_BAD_VALUE` (0x0007000B) before it ever reached the TPM,
  so every `tpm2*` keyslot operation failed on hardware. This regressed
  in v0.5.0 when the interposer-hardening change (SRK-salted HMAC
  sessions) reordered SRK creation ahead of the session setup, so the
  SRK was left running session-free; the mock-backed test sealer did
  not exercise the ESAPI feasibility check, so CI stayed green. The call
  now authorizes the Owner hierarchy with the built-in empty-password
  session (the same approach systemd-cryptenroll uses for SRK creation)
  and clears it afterward, so the context returns to the session-free
  state the rest of the sealer expects. Affects the real TPM path on
  every platform; it was surfaced while validating the Windows TBS
  backend added in v0.5.0. (`crates/luksbox-tpm/src/real.rs`)

### Dependencies

- Bumped `cmov` 0.5.3 -> 0.5.4 in the `fuzz` workspace via Dependabot
  (#27). This crate is only pulled in by the fuzz harnesses and is not
  linked into any shipped release binary.

---

## [v0.5.0] - 2026-08-03

First stable release of the v0.5.0 line. It promotes `v0.5.0-rc.3` to
stable with no functional code changes since the candidate. This line
brings TPM 2.0 keyslots to Windows through TBS, so the full TPM matrix
now works identically on Linux, macOS, and Windows; it fixes the
Windows mount, multi-FIDO2, and timestamp behaviour reported after the
v0.4 release; and it closes out the late-July / early-August audit
passes. On-disk formats are unchanged from the v0.4 line: existing
vaults, sidecars, and headers open without migration, and a vault
sealed by one platform's TPM unseals through the same chip on another.

Highlights across the v0.5.0 candidates (rc.1 through rc.3), grouped by
theme. Full detail lives in the per-candidate entries below.

- Windows TPM 2.0 keyslots through TBS (TPM Base Services): the entire
  keyslot matrix (`tpm2`, `tpm2-pin`, fused `tpm2-fido2`, the
  `hybrid-pq-tpm2*` seed-file combos, and the 3-factor
  `hybrid-pq-tpm2-fido2*`) now works in the CLI, wizard, and GUI on
  Windows exactly as on Linux, with no driver, admin rights, or code
  signing needed to reach the chip. Slot bytes are byte-identical
  across platforms, so the same physical chip unseals a vault
  regardless of which OS sealed it.
- Reliable `bundled-tpm` builds: a vendored tpm2-tss compiled at build
  time (autotools on Linux, MSBuild on Windows), with the static-link
  closure and the SM4 / cross-distro portability defects fixed and
  validated end to end. This is what the Windows release binaries and
  the jammy / noble Linux lanes ship.
- Windows mount usability: files on a WinFsp mount can now be renamed
  and deleted from Explorer (#29, NTFS case-insensitive lookups), file
  timestamps are preserved instead of showing the Unix epoch so
  `rsync -a` stops re-transferring everything (#26), and closing the
  GUI window while a vault is mounted no longer strands the mount (#25).
- Multi-FIDO2 unlock: a vault with more than one FIDO2 keyslot unlocks
  with any enrolled key, not just the one enrolled first (#28), with
  the Windows webauthn.dll backend asserting every candidate credential
  in a single prompt.
- GUI internationalisation: non-ASCII (CJK) vault names, file names,
  and labels render through system-font fallbacks instead of empty
  boxes (#28).
- Audit hardening: the GIO unmount fallback and TPM sessions were
  hardened in rc.2 (PATH-hijack close, SRK-salted sessions), and rc.3
  closed the detached-header recovery reader `O_NOFOLLOW` gap (#491)
  and an hmac-secret zeroization regression on the Windows multi-FIDO2
  error path (#492). The whole-vault rollback tradeoff surfaced by the
  audit is documented in `docs/ROLLBACK_PROTECTION.md`.
- Distribution: a SignPath trusted-build-system flow for
  Authenticode-signing the Windows MSI and setup bundle is wired into
  CI, with provenance verification (see `docs/WINDOWS_SIGNING.md`), but
  stays disabled in v0.5.0 pending issuance of the production
  code-signing certificate. The CI steps engage automatically once the
  `SIGNPATH_API_TOKEN` secret is configured. v0.5.0 Windows binaries
  ship unsigned, so SmartScreen still prompts on first launch.

### Dependencies

- Bumped `event-listener` 5.4.1 -> 5.4.2 (transitive, via the `zbus`
  D-Bus stack that `luksbox-mount` and `luksbox-gui` pull in on Linux).
  5.4.2 fixes RUSTSEC-2026-0221, an unsoundness where `StackSlot`
  unconditionally implemented `Send`/`Sync` so a `!Send` tag set via
  `Event::with_tag` could cross a thread boundary. LUKSbox never calls
  `with_tag`, so it was not reachable here, but the patched line
  restores a clean `cargo audit` on the linked runtime tree.

## [v0.5.0-rc.3] - 2026-08-02

### Security: two hardening fixes from the v0.5.0-rc.3 ground-truth audit

A full adversarial re-audit of the codebase (crypto core, on-disk and
VFS integrity, the FUSE / FUSE-T / WinFsp mount backends, TPM / FIDO2 /
SEP auth, the container and privileged host-interaction surface, and
the dependency tree) found no critical or high-severity issue: no
plaintext-recovery, forgery, memory-safety, or authentication-bypass
path, and the recent Windows rename/delete (#29) and multi-FIDO2 (#28)
changes held up. Two low-severity hardening gaps were closed:

- The detached-header recovery reader (`<vault>.lbx.header-bak`) now
  opens the sidecar with `O_NOFOLLOW` (Unix) or reparse-point refusal
  (Windows), plus a regular-file and exact-length check, the same
  discipline the metadata mirror already applied. This closes a
  symlink-follow and a stat-then-open race on the recovery path, where
  a local attacker with write access to the vault directory could
  point the sidecar at another same-length file or swap in a FIFO to
  stall an already-degraded recovery. The recovered bytes were, and
  still are, AEAD-verified under the vault key, so this is
  defense-in-depth on top of that authentication.

- On the Windows multi-FIDO2 unlock path (new in this release), the
  32-byte hmac-secret is now wrapped in its zeroize-on-drop type at the
  moment it is copied out of the WebAuthn assertion, before the
  fallible credential-to-keyslot mapping runs. Previously a rare error
  branch (an asserted credential matching none of the enrolled
  keyslots) could drop the raw value without wiping it. This is not a
  disclosure primitive, but it restores the project's zeroization
  discipline on that path.

A known design tradeoff surfaced by the audit is documented separately
in `docs/ROLLBACK_PROTECTION.md`: whole-vault rollback is only detected
when the optional anchor sidecar is kept on separate trusted storage,
because the encrypted metadata region binds no monotonic generation
counter into its AEAD associated data. No code change ships for it in
rc.3; the note records the current guarantee and the candidate
mitigation.

### Fixed: unlock works with ANY enrolled FIDO2 key, not just slot 0's (#28)

A vault with two FIDO2 keyslots (a primary and a backup security key)
could only ever be unlocked with the key enrolled first: on Windows,
presenting the backup key got "This security key doesn't look
familiar", and the backup slot only became usable after revoking the
primary. Root cause: the unlock flow asserted the keyslots one at a
time, so each WebAuthn prompt carried an allow-list with a SINGLE
credential - the slot currently being tried - and Windows rightly
rejected any other key against it.

`Fido2Authenticator` grew a batched `hmac_secret_multi` that asserts
against every candidate keyslot at once and reports which credential
matched. The Windows webauthn.dll backend implements it natively: one
prompt whose allow-list holds every enrolled credential, each bound to
its own hmac-secret salt via the API's per-credential salt list, so
whichever enrolled key the user presents unlocks its keyslot (with a
graceful per-slot fallback if a webauthn.dll build ever returns no
hmac output for the batched form). On Linux/macOS the libfido2 path
keeps sequential per-credential asserts, which were already correct
there - a CTAP2 device refuses absent credentials without a touch -
and still cost a single touch. The pure-FIDO2 unlock paths in both
the GUI and the CLI now batch all their candidate slots this way.

Also gone on Windows: the vestigial "retry with the opposite salt
convention" second prompt after a failed FIDO2 keyslot unlock
attempt (all keyslot unlock paths, including the TPM2/SEP/hybrid-PQ
combos). webauthn.dll applies its salt transform unconditionally, so
the retry was a byte-identical call that could never succeed where
the first attempt failed - it only cost the user an extra dialog.

### Fixed: non-ASCII text no longer renders as empty boxes in the GUI (#28)

egui's bundled fonts have no CJK coverage, so Chinese / Japanese /
Korean vault names, file names, and labels rendered as boxes. The GUI
now appends system fonts as glyph fallbacks at startup (Microsoft
YaHei + Malgun Gothic on Windows, PingFang / Hiragino / Apple SD
Gothic Neo on macOS, Noto Sans CJK or WenQuanYi on Linux). Latin
rendering is unchanged; loading is best-effort and a missing or
unreadable system font never blocks startup.

### Fixed: files on a Windows (WinFsp) mount can be renamed and deleted (#29)

On a mounted vault, deleting a file from Explorer appeared to succeed
but the file came back on the next directory refresh, and renames
failed outright. Root cause: the volume (correctly) declares NTFS
semantics - case-insensitive, case-preserving - and for such volumes
the WinFsp kernel driver hands the file system the UPPERCASED
canonical name in the delete-on-close `Cleanup` and in the `Rename`
source (a file created as `report.txt` comes back as `\REPORT.TXT`).
The adapter resolved those names with the VFS's exact-match lookup,
so the in-vault unlink/rename failed with NotFound - silently, in
delete's case, because `Cleanup` is a void callback whose errors
Windows never sees.

The VFS now offers case-insensitive, case-preserving lookups
(`lookup_ci` / `lookup_path_ci`, exact match first, then a
deterministic case-folded scan that keeps expanding folds distinct
the way NTFS's simple `$UpCase` does), and the WinFsp adapter uses
them for every name Windows hands it, operating on the stored name
it resolves. This also makes open/read honor the case-insensitivity
the volume advertises (opening `README.TXT` finds `readme.txt`),
guards `create` against planting case-colliding siblings, and
handles the rename corner cases: case-only renames (`foo.txt` ->
`FOO.TXT`), rename-over-target with different casing (replaces the
target instead of leaving two case-variant entries, then applies
the requested casing), and the Win32 no-replace contract checked
case-insensitively. Deleting a non-empty directory is now refused
up front with the proper "directory is not empty" error instead of
ghost-succeeding in Explorer the same way. The Linux/macOS FUSE
backends are untouched and stay fully case-sensitive.

New regression coverage: `winfsp_mount.rs::delete_and_rename_via_win32`
exercises delete, rmdir, same-dir rename, cross-dir move,
rename-over-target, and different-casing open/delete against a real
kernel mount, verifying both the live view and the persisted state
after unmount + reopen. The `LUKSBOX_WINFSP_DEBUG=1` trace now also
covers `cleanup`, `can_delete`, and `rename`.

### Fixed: file timestamps are preserved instead of showing the Unix epoch (#26)

Every file on a mounted vault reported a modification time of
1970-01-01 (shown as "December 31, 1969" in some locales), because the
inode's `mtime_ns` was stored in the on-disk format but never
populated, and every backend's `setattr` ignored the incoming mtime.
This broke incremental `rsync -a`: with all destination timestamps at
the epoch, rsync's quick-check saw a mismatch on every file and
re-transferred the whole tree instead of just the changed files.

The VFS now stamps a real mtime on create / mkdir / symlink and bumps
it on every write / truncate (standard POSIX behavior), and a new
`Vfs::set_mtime` honors an explicit `utimensat(2)` so `rsync -a`,
`cp -p`, and `touch -d` round-trip and survive a flush plus reopen.
No on-disk format change was needed: `mtime_ns` predates the LBM4
mode/link_count fields, so this works on both v3 and v4 vaults, and
the metadata region is AEAD-encrypted, so stored timestamps leak
nothing to an offline attacker. Wired through the Linux (FUSE) and
Windows (WinFsp) mount backends, and through macFUSE on macOS.
atime/ctime are reported as mtime (not stored separately).

Known follow-up: the macOS FUSE-T backend (the kext-free default on
macOS) gives newly created and written files a real mtime, but does
not yet honor an explicit `utimensat` because that needs a new FFI
trampoline; until then `rsync -a` on a FUSE-T mount does not preserve
the source mtime (tracked internally). macFUSE on macOS is unaffected.

### Dependencies

- Bumped `cmov` 0.5.3 -> 0.5.4 (transitive, via the ML-KEM chain
  `ml-kem` -> `hybrid-array` -> `ctutils` -> `cmov`). 0.5.4 fixes
  GHSA-3rjw-m598-pq24, where `Cmov` / `CmovEq` could produce wrong
  results on aarch64 when the high bits of a register are set. This is
  on the constant-time path the post-quantum keyslots depend on and
  aarch64 is a shipped target, so the fix is worth taking.

---

## [v0.5.0-rc.2] - 2026-07-06

Supersedes rc.1 with two fixes from a full-application security review.
No functional or on-disk-format changes otherwise: everything in the
rc.1 entry below still applies, and vaults, sidecars, and headers open
without migration.

### Security: GIO unmount fallback resolves its helper by absolute path

The busy-mount GIO fallback added in rc.1 spawned the helper as a bare
`gio`, which resolves through `$PATH`. That reopened the PATH-hijack
class (CVE-2024-54187) that the rest of the codebase deliberately
closes: the direct unmount helper (`resolved_unmount_program`) and the
file-manager opener (`resolved_default_app_opener`) both resolve only
hard-coded absolute paths and refuse a `$PATH` lookup. Because the
fallback runs routinely (the busy-mount case) and is retried every
couple of seconds by the quit loop inside the process holding the
unlocked vault key, a writable directory earlier on `$PATH` could have
run an attacker's `gio` as the user. The fallback now resolves `gio` to
a vetted absolute path (`/usr/bin/gio`, `/bin/gio`,
`/usr/local/bin/gio`) and refuses the `$PATH` fallback, and it
canonicalizes the mountpoint before passing it so a target beginning
with `-` can never land in a flag position.

### Security: TPM 2.0 sessions are salted against the SRK

The TPM 2.0 HMAC session (Linux and the new Windows TBS path) was
started unsalted and unbound, so its parameter encryption gave no real
confidentiality: for an unsalted session the AES-CFB key derives from
the two session nonces alone, both of which cross the TPM bus in
cleartext, letting a passive LPC/SPI bus interposer on a discrete TPM
recompute it and read the 32-byte wrap key as it transits in
`Esys_Create` (seal) and `Esys_Unseal`. The session is now salted
against the SRK's public area (the same protection systemd-cryptenroll
uses), which ties the session key to the SRK private key that never
leaves the chip. Firmware TPMs (Intel PTT, AMD fTPM) were never exposed
to this because they have no external bus; the fix closes the gap for
discrete-TPM users.

### Security: `rotate-mvk` now honors `--anchor` (rollback detection)

`rotate-mvk` previously ignored `--anchor` with a warning. It now
threads the rollback-detection anchor through the rotation: before any
chunk is re-encrypted, the anchor is verified against the vault and a
vault that has been rolled back past the anchor is refused (rotating a
stale vault and then advancing the anchor onto it would launder the
rollback, so it fails closed). After the new MVK is installed, the
rotation rewrites the anchor under that new MVK at the current
generation, so the sidecar stays valid for the next open. Both the
standard and deniable rotation paths, and the interactive wizard's
rotate option, are covered.

### Security: hardening follow-ups from the audit

- `LUKSBOX_NO_LOCK` (which disables the advisory lock that guards
  against concurrent writers, for filesystems where `flock` does not
  work) now prints a loud once-per-process warning when it is active,
  so an accidentally-inherited value cannot silently drop the
  protection.
- The metadata mirror sidecar (`<vault>.meta-bak`), consulted only when
  the live metadata fails to verify, is now opened with `O_NOFOLLOW`
  (and the Windows reparse-point equivalent), a regular-file check, and
  an exact-size bound, matching the discipline the primary vault and
  hybrid-sidecar reads already use. The content was already
  AEAD-verified under the vault key; this refuses a symlink or device
  swapped in at the mirror path before the read, closing a TOCTOU gap.
- `cargo audit`: the `paste` unmaintained advisory (RUSTSEC-2024-0436,
  a compile-time proc-macro pulled in by the alpha `tss-esapi` TPM
  chain, no code shipped) is now documented and accepted alongside the
  existing `registry` advisory in `audit.toml`, `scripts/audit.sh`, and
  SECURITY.md.

---

## [v0.5.0-rc.1] - 2026-07-06

First release candidate for the v0.5.0 line. The headline is Windows
TPM 2.0 support through TBS, which brings the full TPM keyslot matrix
to all three desktop platforms; the rest of the entry is the build
and CI work needed to ship a vendored tpm2-tss reliably across
distros. On-disk formats are unchanged from the v0.4 line: existing
vaults, sidecars, and headers open without migration, and a vault
sealed by the Linux build unseals through the same chip on Windows.

### Added: Windows TPM 2.0 keyslots (full parity with Linux)

Every TPM keyslot kind now works on Windows, reaching the chip
through TBS (TPM Base Services), the broker built into every
supported Windows - no driver, no admin rights, no code signing.
The chip itself is guaranteed on Windows 11 hardware (part of the
launch floor). Slot bytes are TCG-standard `TPM2B_*` structures,
byte-identical to the Linux build's: the same physical chip unseals
a vault regardless of which OS sealed it.

- **Full keyslot matrix on Windows**, in the CLI, the interactive
  wizard, and the GUI: `tpm2`, `tpm2-pin` (chip-enforced
  dictionary-attack lockout), fused `tpm2-fido2` (TPM AND
  authenticator - Windows Hello or a physical key via
  webauthn.dll), `hybrid-pq-tpm2` / `hybrid-pq-tpm21024`
  (TPM + ML-KEM seed file), and the 3-factor
  `hybrid-pq-tpm2-fido2` / `hybrid-pq-tpm2-fido21024`. The wizard's
  create / unlock / add-keyslot menus and the GUI's create factor,
  unlock methods, and seven "Add keyslot" TPM buttons all appear on
  Windows exactly as on Linux, deniable-mode variants included.
- **Backend**: `tss-esapi` bumped 7.5 -> 8.0.0-alpha.2 (the first
  line with the Windows TBS TCTI), with `tss-esapi-sys` deliberately
  pinned to `=0.6.0-alpha.2` - a later stable 0.6.0 satisfies
  tss-esapi's semver range while lacking Windows support entirely
  (see `docs/TPM_FUTURE_IMPROVEMENTS.md` section 1 for the full
  design record). Bonus from 8.x: buffer types (`Auth`, `Private`,
  `SensitiveData`) now store `Zeroizing<Vec<u8>>`, so Rust-side
  PIN/secret copies are wiped on drop.
- **Cargo feature reorg** (build-facing, run `cargo build` as
  before): the DEFAULT build now enables `fido2-hardware` (FIDO2
  only - no tpm2-tss version floor, so plain builds keep working on
  Debian 12 / Ubuntu LTS / RHEL 9 and plain Windows).
  `--features hardware` keeps meaning FIDO2 + TPM + SEP exactly as
  before (Linux system link now needs tpm2-tss >= 4.1.3). New
  `--features bundled-tpm` = `hardware` with a vendored tpm2-tss
  compiled at build time (autotools on Linux, MSBuild on Windows) -
  what the Windows release binaries and the jammy/noble Linux
  release lanes ship with.
- **Windows packaging**: the portable .zip and the MSI bundle the
  TPM DLL closure (`tss2-esys`, `tss2-sys`, `tss2-mu`,
  `tss2-tctildr`, `tss2-tcti-tbs`, `libcrypto-3-x64`) next to the
  .exe, plus the tpm2-tss (BSD-2-Clause) and OpenSSL (Apache-2.0)
  license texts.
- **Platform-aware diagnostics**: TPM-unreachable and
  operation-failure hints now speak Windows on Windows (`Get-Tpm`,
  `tpm.msc`, vTPM setup for Hyper-V/VMware/VirtualBox, lockout
  reset via "Reset TPM lockout" - and an explicit warning that
  Clear-Tpm would destroy the vault's TPM slots) and keep the
  existing `/dev/tpmrm0` / `tss`-group guidance on Linux.
- **CI**: new `windows-tpm` job (real TBS backend build + mock/wire
  tests on `windows-latest`); the 22.04 hardware lanes moved to
  `bundled-tpm` (their system tpm2-tss is below the 8.x floor) while
  the 26.04 lane keeps exercising the system link.
- **New diagnostic**: `cargo run -p luksbox-tpm --features
  bundled-tpm --example tpm_smoke` - live seal/unseal round-trip
  against the local chip (transient objects only; verified on real
  Windows 11 hardware through TBS as part of this change).

### Fixed: bundled-tpm binaries link and run on every target distro

Two portability defects in the vendored tpm2-tss build surfaced on
the release lanes and are fixed in this candidate; both were
container-validated end to end (Ubuntu 22.04 build, GNU ld and
rust-lld link, Fedora runtime).

- **Static link closure**: the tss-esapi-sys pkg-config probes of
  the vendored (static-only) tpm2-tss now run in static mode
  (`TSS2_SYS/ESYS/MU/TCTILDR_STATIC=1`, set in `.cargo/config.toml`
  and mirrored in the CI and release workflow env). The dynamic-mode
  probe never read `Libs.private`, so `-lcrypto` went missing (the
  test binaries died with "undefined symbol: EVP_MD_fetch"), and it
  emitted each `-ltss2-*` alone in an order GNU ld cannot resolve
  ("undefined reference to `Tss2_Sys_*`" on every aarch64 Linux
  lane; x86_64 only passed because rust-lld resolves archives in
  any order). Static mode expands each probe's full
  `Requires`/`Libs.private` chain in topological order. System-link
  (`hardware`) builds are unaffected: no distro ships `libtss2-*.a`,
  so those probes keep falling back to dynamic linking.
- **Fedora/RHEL runtime**: the vendored tpm2-tss is compiled with
  `-DOPENSSL_NO_SM4`. Ubuntu's OpenSSL ships SM4 and Fedora's does
  not, so the jammy-built .rpm binary aborted at startup on Fedora
  with "undefined symbol: EVP_sm4_cfb128". tpm2-tss NULLs its SM4
  session callbacks under that macro and LUKSbox only negotiates
  AES-CFB TPM sessions, so the feature loss is nil; every remaining
  OpenSSL import of the jammy build was cross-checked against
  Fedora's libcrypto exports to rule out a second gap.
- **Release lanes wired per distro**: jammy and noble build
  `bundled-tpm` (their system tpm2-tss is below the 4.1.3 build
  floor of tss-esapi 8.x), trixie and resolute keep the system link,
  and Windows builds `bundled-tpm` with a shared composite action
  that stages the tpm2-tss source, OpenSSL, and libclang for both CI
  and release. BUILDING.md documents the added Linux build
  dependencies (autoconf, automake, libtool, libltdl-dev,
  autoconf-archive, libjson-c-dev, uuid-dev) and the cross-distro
  portability note.

### Fixed: closing the GUI window no longer strands a live mount (#25)

Closing the GUI window while a vault was mounted simply exited: the
in-process mount thread died with the process, programs browsing the
mount saw I/O errors, and the mountpoint was left behind in a
"Transport endpoint is not connected" state until a manual
`fusermount3 -u` (reported on Debian in issue #25). The window close
is now intercepted while a mount session is live and a confirmation
dialog offers "Unmount and quit" (the app closes as soon as the same
clean teardown the Unmount button uses has finished), "Quit without
unmounting" (the old behavior, now an explicit choice), and
"Cancel". Vault integrity was never at risk on default-format vaults
(the v0.2.1 crash-safety mirrors cover the force-quit-mid-write
class); the fix removes the data-in-flight loss window and the
stranded mountpoint. The intercept covers the window close button
and Ctrl+Q on all three platforms (FUSE, FUSE-T, WinFsp).

Busy mountpoints are handled too. On GNOME desktops (Ubuntu's
default) the file-manager window browsing the mount holds it open,
so the direct `fusermount3 -u` is refused with "Device or resource
busy"; the GUI used to discard that refusal and sit on
"Unmounting..." forever. A refused attempt is now reported in the
mounted panel and in the quit dialog with what to do about it, it
re-enables the Unmount button, and the quit path retries
automatically every couple of seconds, so closing the file-manager
window is enough for the app to finish unmounting and leave on its
own. When the direct unmounter is refused, LUKSbox also retries
through GIO (`gio mount -u`, the same path as the file manager's
Eject button, which asks applications to release the mount before
unmounting).

---

## [v0.4.0] - 2026-07-04

First stable release of the v0.4.0 line. It promotes `v0.4.0-rc.3` to
stable with no functional code changes since the candidate. This line
brings macOS Secure Enclave keyslots up to parity with the TPM and
FIDO2 backends, extends the mount-time symlink and inode guards to every
frontend, and closes out the late-June audit passes. On-disk formats are
unchanged from the v0.3 line: existing vaults, sidecars, and headers
open without migration.

Highlights across the v0.4.0 candidates (rc.1 through rc.3), grouped by
theme. Full detail lives in the per-candidate entries below.

- macOS Secure Enclave (SEP) keyslots on Apple Silicon and T2 Macs, with
  13 keyslot kinds (plain, Touch ID, FIDO2 and passphrase fusions, and
  ML-KEM-768 / ML-KEM-1024 hybrids), no external sidecar, and the SEP
  material carried in an HMAC-covered in-header region.
- macOS mount stability: FUSE-T and macFUSE fixes.
- Mountpoint hardening (the `O_DIRECTORY | O_NOFOLLOW` symlink probe and
  the pre-syscall inode re-probe) moved below every frontend, so TUI and
  GUI mounts get the same protection the CLI already had.
- Hybrid post-quantum sidecars are vault-bound on every non-deniable
  create, enroll, and unlock path.
- Every panic action now also destroys the crash-recovery sidecars, so
  destruction can no longer be reversed from a `header-bak` mirror.
- Hardened `.kyber` seed-file unlock: fallible KDF allocation and
  zeroized intermediates.
- Local-attacker TOCTOU fixes on the panic/destroy and deniable-mount
  paths, plus canonicalised mountpoints in the Unix unmount helpers.
- Dependency advisories cleared: the quick-xml pair (RUSTSEC-2026-0194 /
  RUSTSEC-2026-0195) resolved without an ignore, plus `anyhow` and
  `memmap2` updates.

## [v0.4.0-rc.3] - 2026-07-03

Third release candidate for the v0.4.0 line, focused on hardening.
Everything here comes out of the late-June audit passes: sidecar
binding drift, mountpoint safety in the non-CLI frontends, the GUI
panic action, the post-quantum seed-file unlock path, and two
dependency advisories.

### Security: hybrid PQ sidecars are vault-bound on every non-deniable path

The v3 sidecar format (a 32-byte `header_salt` binding, readable by
every LUKSbox release since v0.1.0) existed, but most production
writers still emitted unbound v2 sidecars and several readers ignored
the binding, so swapping a `.kyber` sidecar between vaults surfaced as
a confusing AEAD failure instead of a clear refusal. All non-deniable
create and enroll paths (CLI, TUI wizard, GUI) now write the binding,
enroll-time reads verify it before appending new entries (so an enroll
against a swapped-in foreign sidecar is refused rather than re-blessed
under a fresh valid binding), and the last five unlock readers that
ignored the binding now verify it. Deniable vaults deliberately keep
the unbound v2 format: the deniable envelope has no parseable
plaintext header to bind against, and a binding would hard-link the
sidecar to the vault for anyone holding both files.

### Security: mountpoint hardening now covers the TUI and GUI, not just the CLI

The `O_DIRECTORY | O_NOFOLLOW` symlink probe and the inode re-probe
immediately before the mount syscall (R12-08) used to live inside the
CLI's `mount` subcommand, so TUI-wizard mounts and the GUI's
in-process mounts ran without them. The guard moved into a shared
`luksbox-mount` module one layer below every frontend, so all Unix
mount entry points now inherit both protections, including inside the
forked child on the daemonized FUSE path. Found in an external audit
pass by Garry Jean-Baptiste (2026-06-19).

### Security: rc.3 follow-up hardening for metadata status and Unix unmount helpers

Two additional rc.3 audit follow-ups landed in the same release:

- VFS metadata budget reporting now projects the compact v3/v4/v5
  on-disk shape instead of serialising the fully materialised in-memory
  chunk list. Large spilled files keep millions of chunk refs in memory
  for normal reads/writes, but only a small `(head, count)` stub in the
  metadata blob. The old status path could allocate excessive memory
  during GUI polling and report a bogus "near budget" state for large
  vaults.
- Unix unmount paths now canonicalise the mountpoint before passing it
  to `/usr/bin/fusermount3`, `/bin/fusermount3`, or `/sbin/umount`.
  This keeps user-controlled relative paths that begin with `-` from
  being parsed as helper options in explicit unmounts, signal-triggered
  unmounts, and suspend-triggered unmounts.

### Security: every panic action now destroys the crash-recovery sidecars

`panic` overwrote the vault header but left the `header-bak` and
`meta-bak` crash-recovery mirrors intact, which made the whole
destruction reversible: `Container::open` detects the randomized live
header, recovers the keyslots from `header-bak`, and self-heals the
live header. The panic path now scrubs the recovery mirrors along with
the header. This is enforced through one shared
`luksbox_core::file_util::RecoveryMirrors` helper wired into all three
frontends (the `panic` CLI subcommand, the TUI wizard's panic and
destroy-by-path actions, and the GUI panic button), so the guarantee
can no longer drift between them. The metadata mirror is scrubbed only
under a full data wipe, matching the live metadata region. Removing a
vault from the GUI also cleans up its side files instead of leaving
them behind.

### Security: `.kyber` seed-file unlock hardened (fallible KDF memory, zeroized intermediates)

The seed-file KDF used Argon2's internally allocating API, so a
memory-starved host (small VM, tight cgroup, QubesOS AppVM) aborted
the whole process instead of reporting an error, and the unlock path
left secret intermediates uncleared. The path now mirrors the core
KDF: the Argon2 block buffer is reserved fallibly with a clean error
on OOM, the KEK is derived straight into zeroizing storage, working
memory is zeroized on both success and error paths, and the decrypted
seed is zeroized after use. Enrollment also refuses an empty seed
passphrase instead of silently encrypting under one.

### Security: quick-xml advisories eliminated from the dependency graph

`cargo audit` flagged quick-xml 0.39.3 (RUSTSEC-2026-0194,
RUSTSEC-2026-0195, both DoS-class, fixed in 0.41.0). Its only importer
is the `wayland-scanner` proc macro, whose latest release pins the
vulnerable line, so `[patch.crates-io]` redirects wayland-scanner to a
pinned commit on our fork at
`https://github.com/PentHertz/wayland-rs`. The fork carries the
wayland-scanner 0.31.10 release source with a two-line change: the
quick-xml requirement bump and upstream master's own API rename
(`xml_content()` to `xml10_content()`, identical semantics). The
scanner has to stay on release-series source, because a master-based
scanner generates bindings for unreleased wayland-backend APIs and
breaks the released wayland crates that call it at build time.
quick-xml runs at compile time only and is never linked into shipped
binaries, but the lockfile now carries 0.41.0 and the audit gate
passes with no quick-xml ignores. Also updated `anyhow`
(RUSTSEC-2026-0190) and `memmap2` (RUSTSEC-2026-0186), and moved the
audit ignore file to `.cargo/audit.toml`, where cargo-audit actually
reads it; the old root-level location was silently unused.

### Fixed: macOS SEP follow-through and GUI polish

Remaining gaps from the rc.1 Secure Enclave work: SEP support fixes
with updated design notes in `docs/SEP_KEYSLOT_DESIGN.md`, FUSE and
FUSE-T mount fixes, a clearer FIDO2 touch prompt in the GUI, continued
TUI/CLI/GUI option alignment, and expanded mount-safety and functional
test coverage. `SECURITY.md` and `TESTING.md` updated to match.

## [v0.4.0-rc.2] - 2026-06-19

Small alignment release: TUI and CLI option wiring brought in line
with the GUI, plus formatting. No on-disk format changes.

## [v0.4.0-rc.1] - 2026-06-18

Release candidate for the v0.4.0 line. Headline feature: macOS Secure
Enclave (SEP) keyslots on Apple Silicon and T2 Macs. See the design
notes in `docs/SEP_KEYSLOT_DESIGN.md` and the focused security review in
`docs/SECURITY_AUDIT_ROUND_14.md`.

### Added: macOS Secure Enclave (SEP) keyslots

Bind a keyslot to the machine's Secure Enclave via CryptoKit
`SecureEnclave.P256.KeyAgreement` (ECDH + HKDF, derive-mode). The
per-slot SEP material lives in a new in-header region (gated by
`FLAG_HAS_SEP_REGION`, covered by the header HMAC), so SEP vaults need
no external sidecar and the header geometry is unchanged. 13 keyslot
kinds: plain, biometric (Touch ID), fused with FIDO2 and/or a
passphrase, and ML-KEM-768 / ML-KEM-1024 hybrids. Recovery follows the
TPM model: keep a backup passphrase slot, since a wiped or replaced
enclave makes a SEP slot unopenable. Full mechanism in
`docs/CRYPTO_SPEC.md` section 21 and `docs/SECURITY_ARCHITECTURE.md`.

### Security: SEP+FIDO2 keyslots now bind the FIDO2 hmac_salt into AEAD coverage (audit R14-01)

The Round 14 SEP review found the six SEP+FIDO2 keyslot kinds wrote the
32-byte `fido2_hmac_salt` to the slot but omitted it from the AEAD AAD,
because the `salt_len` decision in `build_aead_aad` had drifted from the
one in `to_bytes` when the SEP kinds were added. The salt stayed covered
by the MVK-keyed header HMAC, so the realistic impact was a targeted
slot lockout that already required holding the MVK, not a key-recovery
or unlock bypass. Fixed by making `SlotKind::has_inline_hmac_salt()` the
single source of truth that `build_aead_aad`, `to_bytes`, and the
`from_bytes` parser all share, so the salt-bearing set can never drift
again on a future keyslot-kind addition. Pinned by a new parity test,
`aad_covers_hmac_salt_for_every_salt_bearing_kind`. See
`docs/SECURITY_AUDIT_ROUND_14.md`.

### Security: hardened the CLI panic/destroy and deniable-mount paths against local symlink races (audit R14-02, R14-03)

Two pre-existing local-attacker TOCTOU gaps in the CLI, found in the same
review cycle and fixed here:

- The TUI wizard's panic/destroy action (`panic_action`) opened its
  destructive targets with symlink-following `OpenOptions` AFTER the
  confirmation prompt, so a local attacker with write access to the
  parent directory could swap in a symlink during the prompt and
  redirect the random-bytes overwrite to another file (an arbitrary
  overwrite primitive if LUKSbox runs elevated). It now opens both
  targets up front with `secure_open_existing_no_follow` and holds the
  handles across the prompt, matching the already-hardened `cmd_panic`
  and `panic_by_path`.
- Deniable-mount (`cmd_deniable_mount`) promised a pre-mount mountpoint
  inode re-probe in its own comment but never performed one, unlike the
  normal `mount` command. It now captures the probed `(dev, ino)` and
  re-checks with `O_DIRECTORY | O_NOFOLLOW` immediately before the mount
  syscall, refusing if the mountpoint was swapped. The blast radius was
  already bounded by the mountpoint deny-list.

See `docs/SECURITY_AUDIT_ROUND_14.md`.

### Security: rotation-abort symlink hardening and Windows extract name-confusion (audit R14-04/05/06)

Three pre-existing local-attacker issues reported via coordinated
disclosure by **Garry Jean-Baptiste** (garry@reyse.ai), found with
LLM-assisted source review. None is SEP-related; all are fixed here.

- **R14-04 (completes R13-02):** `Container::abort_atomic_rotation`
  reopened the vault path with a bare `open()` (no `O_NOFOLLOW`, no
  inode recheck) on a failed key rotation; the subsequent `Drop` ->
  `persist_header` then wrote 8 KiB at offset 0. Because
  `begin_atomic_rotation` releases the original lock, a directory-level
  attacker could swap the path for a symlink during the rotation window
  and redirect that write. Reachability is narrow (it only fires on a
  failure in the final `persist_header` step), so it is
  defense-in-depth. Fixed by capturing the committed `(dev,ino)` at
  `begin_atomic_rotation` and routing the abort reopen through
  `reopen_committed_no_follow` (the same helper R13-02 used), so a
  swapped path fails closed with `PathSubstituted`. Covers both the
  standard and deniable rotation aborts (they share one function).
- **R14-05 (Windows, GUI):** the bulk-extract top-level join
  (`start_get_dir`) did not apply the `name_escapes_directory` guard to
  the vault-supplied name, so a forged entry like `C:evil` could escape
  the chosen folder on Windows. The guard is now applied to the
  top-level name too.
- **R14-06 (Windows, GUI):** a `:` in a vault entry name
  (`malware.exe:Zone.Identifier`) could target a Windows alternate data
  stream on extraction. Rather than reject `:` in `validate_name` (which
  runs at load time and would break existing POSIX vaults that
  legitimately contain `:`), the Windows-gated `name_escapes_directory`
  now rejects any `:`, leaving POSIX behaviour unchanged.

See `docs/SECURITY_AUDIT_ROUND_14.md`.

### Fixed: Secure Enclave in deniable mode is now refused clearly instead of a cryptic error

Selecting any Secure Enclave keyslot for a deniable vault previously
created the vault, failed at SEP enrollment with the opaque
`crypto: invalid field value`, and rolled the create back (and the GUI
showed no envelope-passphrase field, because SEP is passwordless). SEP
cannot back a deniable vault: deniable slots are fixed at creation time,
every deniable credential variant requires a passphrase, and the deniable
slot envelope carries no SEP material. Fixed across all three frontends:

- **Backend:** `guard_no_deniable_slot_mutation` now returns a
  descriptive `DeniableSlotMutationUnsupported` error (instead of the
  opaque `InvalidField`), covering every post-create hardware enroll
  (SEP / TPM / FIDO2) on a deniable vault.
- **GUI:** hides the Secure Enclave factor in deniable mode (with a
  short explanatory note), so the combination can't be selected.
- **CLI:** the SEP/TPM-create surface (`deniable-init`) never offered
  SEP (its credential set has no SEP variant), and `enroll --kind sep*`
  on a deniable vault now refuses *before* touching the Secure Enclave
  (no wasted Touch ID prompt) in `cmd_enroll_sep`,
  `cmd_enroll_sep_fused`, and `cmd_enroll_hybrid_pq_sep`.
- **TUI/wizard:** the deniable-create flow never offered SEP; the
  keyslot manager already refused SEP enroll on deniable vaults before
  sealing, and the message now states the real reason instead of
  "not exposed yet".

See `docs/SEP_KEYSLOT_DESIGN.md` section 10.

---

## [v0.3.1] - 2026-06-17

Hardening and usability fixes, with a focus on running unprivileged on
QubesOS AppVMs and closing several file-handling race conditions.

### Security: Windows extraction no longer redirectable through an intermediate junction

`luksbox_core::file_util::secure_create_or_truncate` (the helper behind
`luksbox get`, the wizard/GUI extract, and recovery extraction) had a
Windows-only gap left open after the Round 13 R13-01 Unix fix. The
Windows branch did `create(true).truncate(true)` on the caller-supplied
path and only checked `FILE_ATTRIBUTE_REPARSE_POINT` on the final path
component, after truncating. Two consequences:

- An attacker-controlled **intermediate** directory (for example a
  junction `C:\tmp\extract` pointing at `C:\Windows\System32`) silently
  redirected the plaintext write/truncate. Under an elevated run this is
  a privileged arbitrary-overwrite primitive.
- Even a final-component reparse point had its target truncated before
  the attribute check could refuse it.

The Windows path now refuses to extract through any reparse point
(junction, symlink, or mount point) anywhere in the path; this is a
stricter posture than the Unix branch, which deliberately follows
legitimate intermediate symlinks. It takes the lexically-absolute target
(`std::path::absolute`, which resolves no reparse points), opens it
without truncating, refuses a reparse-point or directory final
component, then uses `GetFinalPathNameByHandleW` to require the handle's
resolved path to equal the literal target. Because the OS always follows
intermediate junctions, any junction crossed on the way to the file
makes the resolved path differ from the literal one, so the write is
refused with no destructive truncation and any redirected pre-existing
target left untouched. A user who genuinely wants to extract beneath a
junction must resolve it manually first.

Regression coverage: `crates/luksbox-core/tests/windows_extract_junction.rs`
(fresh create, replace/truncate, intermediate junction refused without
redirect/truncation, final-component junction refused without destroying
its target).

### Security: failure-closed symlink handling and detached-header re-lock (TOCTOU)

Two narrow race conditions in the file-handling layer were closed:

- Strict `LUKSBOX_NO_FOLLOW_SYMLINKS=1` mode used a stat-then-open
  pattern (`symlink_metadata` followed by a plain open), so an attacker
  who swapped a symlink in between the two calls could still make the
  open follow it. Both gate sites (`open_existing_read_no_follow_policy`
  and the container's `open_rw_checked`) now apply the refusal
  atomically with the open itself: `O_NOFOLLOW` on Unix (an `ELOOP`
  becomes the policy refusal), `FILE_FLAG_OPEN_REPARSE_POINT` plus an
  attribute check on Windows.
- The detached-header sidecar was rewritten atomically (temp, fsync,
  rename) and then reopened by path with a plain open, so a racing
  directory swap could attach the advisory lock to the wrong inode.
  `atomic_secure_write` now returns the inode it committed, and the
  reopen uses `O_NOFOLLOW` plus an inode-equality check against that
  value, so a swapped symlink or a swapped regular file is refused with
  `PathSubstituted`.

### Security: stronger memory locking on constrained hosts, old kernels, and macOS

- The `SecretBox` heap fallback (used on Linux kernels older than 5.14
  that lack `memfd_secret`, and as the normal backing on macOS and the
  BSDs) now locks its page per allocation with `mlock`/`munlock`, rather
  than relying solely on the process-wide `mlockall`. This makes the
  per-secret locking that the macOS messaging already promised actually
  true, and closes the old-kernel gap on a finite memlock ceiling.
- `mlockall` now arms `MCL_FUTURE` only when `RLIMIT_MEMLOCK` is
  unlimited. On a finite ceiling it would otherwise force every later
  allocation to be locked, so any allocation past the ceiling failed
  with `ENOMEM` instead of swapping; on a QubesOS AppVM (128 MiB
  ceiling) that bricked both keyslot creation (the 256 MiB Argon2id
  buffer) and the GUI (Mesa framebuffers). Key material itself stays
  locked via `memfd_secret` or the per-allocation lock above.
- The Argon2id working matrix and the derived key buffer are now
  zeroized after use, including on the error and early-return paths.

### Fixed: QubesOS AppVMs now work unprivileged

- The GUI no longer fails with `NoGlutinConfigs` where there is no GPU
  (QubesOS AppVMs, headless or forwarded X11). It re-executes itself
  once with `LIBGL_ALWAYS_SOFTWARE=1` to use Mesa's software renderer,
  then falls back to an actionable hint if that is unavailable too.
- Adding a keyslot on a host that cannot allocate the Argon2id buffer
  now returns a clear `KdfOutOfMemory` error (with the size needed)
  instead of aborting the process with a bare allocation failure.
- Combined with the `MCL_FUTURE` change above, both the GUI and keyslot
  creation now work on a stock QubesOS AppVM with no `sudo` and no
  template changes.

### Changed: wizard and TUI keyslot flow

- Removed the post-creation "Enroll a FIDO2 keyslot now?" prompt. It
  fired even with no authenticator plugged in (a guaranteed failure) and
  duplicates the keyslot manager; you can add FIDO2 or any other keyslot
  later via "Open an existing vault" then "Manage keyslots".
- When two authenticators report the same "Manufacturer Product" label
  (for example two identical YubiKeys), the picker now appends each
  device's path so they can be told apart. This covers both the TUI and
  the GUI, which share the enumeration.
- The "memory not locked" warning is shown only for commands that handle
  key material; read-only and metadata commands (`umount`, `info`,
  `header-dump`, and similar) no longer print it.

### Fixed: GUI no longer carries a mounted vault into a new open/create

Switching to another vault in the GUI while one was mounted left the
previous vault's "Vault mounted" panel (with its "Unmount" button)
showing over the new vault, and an unclean unmount could leave that state
stuck until the application was restarted. The confirmation that gates a
vault switch was checking only for an open (unmounted) vault; a mounted
vault has its filesystem handed to the mount thread, so that check
missed it. The GUI now recognizes a live mount when you switch, shows a
confirmation popup ("Unmount current vault first?"), and on confirm
unmounts cleanly before continuing, so the new vault always opens with a
fresh view.

## [v0.3.0] - 2026-06-15

Cross-platform FIDO2 keyslots and an in-place migration path.

### Fixed: FIDO2 keyslots no longer platform-locked

A FIDO2 keyslot enrolled on Linux or macOS could not unlock the
vault on Windows, and a slot enrolled on Windows could not unlock on
Linux or macOS. Root cause: the two backends feed the
authenticator's CTAP2 hmac-secret extension DIFFERENT salt bytes.
libfido2 (Linux/macOS) forwards the 32-byte salt to the device
unchanged. `webauthn.dll` (Windows), even on the raw hmac-secret
path (`pHmacSecretSaltValues`, `bEnablePrf = 0`), is NOT a
passthrough: it applies the W3C WebAuthn-PRF derivation
`T(x) = SHA-256("WebAuthn PRF"\0 || x)` to the salt before the
device sees it. Same authenticator, same on-disk salt, the two
paths handed the device different bytes -> two different HMAC
outputs, two different KEKs, AEAD-unwrap failure on the other
platform.

This was confirmed empirically with the `xplatform_hmac_probe`
example (same physical key on both OSes): Windows' output for a raw
salt equals Linux's output for `T(salt)`, and equals neither the raw
salt nor a plain `SHA-256(salt)`.

**Fix:**
- On-disk slot version `AAD_VERSION_V4` defines the canonical device
  salt as `T(salt) = SHA-256("WebAuthn PRF"\0 || salt)` (V1/V2/V3
  used the raw salt).
- Both backends converge on the device computing
  `HMAC-SHA256(device_secret, T(salt))`:
  - `hid.rs` (libfido2) applies `T` LOCALLY via the shared
    `luksbox_fido2::webauthn_prf_salt` helper before handing the
    salt to the device.
  - `webauthn.rs` (Windows) forwards the RAW salt and lets
    `webauthn.dll` apply the identical `T` itself.

**History of this fix:** two earlier v0.3.0 attempts modelled
`webauthn.dll` wrongly -- first as a passthrough, then as a plain
`SHA-256(salt)` prehash. It is neither; it applies the PRF-prefixed
`T`. Both earlier models left V4 slots failing cross-platform with
`crypto: keyslot authentication failed`. `AAD_VERSION_V4` is now
*redefined* to the PRF-prefixed convention.

**Migration required for affected vaults.** Because `T` is one-way,
a FIDO2 slot whose device salt is the raw salt (V1/V2/V3) or a plain
`SHA-256(salt)` (the earlier mislabelled-V4 build) can NEVER be
reproduced through `webauthn.dll`. Such slots cannot be opened on
Windows by any code change; **recreate the FIDO2 slot** under this
build to get a working cross-platform V4 slot. New slots created by
`Keyslot::new_*` are V4 and cross-platform by construction.

**User verification (UV) caveat.** `webauthn.dll` ALWAYS performs
user verification, while libfido2 only does so when a PIN is
supplied -- the two select different per-credential secrets
(`CredRandomWithUV` vs `CredRandomWithoutUV`). Enroll the FIDO2 slot
**with a PIN** so both platforms derive from the same secret;
otherwise the slot still mismatches across platforms even with the
salt fix.

**Verification status:** the salt convention is pinned by the
`fido2_xplatform_wire.rs` regression tests (which now model `T`) and
by the `xplatform_hmac_probe` example on real hardware. The Windows
backend compiles for `x86_64-pc-windows-{gnu,msvc}`.

**Migration:** `luksbox migrate-fido2-slot <vault> --slot N` on
Linux or macOS bundles enroll+revoke: it registers a fresh credential on
the same authenticator under the V4 convention, writes the new
slot at the first free index, and revokes the old slot. The
migration is in-place (no vault rewrite), idempotent against
already-V4 slots, and atomic against the header mirror protocol
(no `header-bak` divergence on crash mid-migration). See the
[CLI page](https://luksbox.penthertz.com/docs/cli/migrate-fido2-slot/)
for the full flow.

**Scope of the migration command in v0.3.0:** only `Fido2HmacSecret`
slots. `Fido2DerivedMvk` (`--kind fido2-direct`) slots cannot be
migrated because their MVK is derived directly from the
authenticator output; recreating the vault is the only path.
Fused TPM+FIDO2 and hybrid-PQ-FIDO2 variants are also outside
the v0.3.0 migration scope -- the command rejects them with a
clear message. Workaround for those slot kinds: enroll a backup
passphrase or non-fused FIDO2 slot from Linux, use it from
Windows, plan a deeper migration for v0.3.1+.

**Surface changes:**
- `Fido2Authenticator::hmac_secret` gains a `prehash_salt: bool`
  parameter. Out-of-tree callers that implemented the trait need
  to add the parameter and route it to their CTAP2 layer.
- `Keyslot::fido2_salt_prehashed(&self) -> bool` returns whether
  this slot's wire convention requires the prehash (V4+) or
  passes the salt raw (V1/V2/V3).
- `Keyslot::touches_fido2(&self) -> bool` returns true for any
  slot kind whose unlock path drives the FIDO2 hmac-secret
  extension. Useful for the slot table + the cross-platform
  compat indicator.
- `luksbox info` prints `compat: V4 cross-platform` or
  `compat: V{1,2,3} Linux/macOS-only -- migrate with ...` per
  FIDO2-touching slot.
- The GUI's Keyslots view shows the same compat status under
  each FIDO2 slot row, with the migration command spelled out.
- The mock authenticator (`MockAuthenticator::hmac_secret`)
  prehashes when `prehash_salt=true` and passes the salt raw
  otherwise, mirroring libfido2 semantics for unit tests.

### Fixed: `luksbox mount` default mode refused to start

`luksbox mount <vault> <mountpoint>` (the default daemonizing
form) failed on Linux with `refusing to daemonize from a
multithreaded process` once the deferred-flush timer landed in
v0.2.x. `mount()` constructed the `LuksboxFs` (which spawns the
`luksbox-flush-timer` thread when `--sync` is off) BEFORE the
fork, then the pre-fork single-threaded check immediately saw
that timer thread and refused. `--foreground` worked because it
skipped the fork. Fix: move `LuksboxFs::new` into the child
branch of `run_daemonized`, after fork and after
`detach_from_terminal`. The parent never spawns the timer, the
check passes, and the child owns its timer like every other
helper thread. The assert now also names the offending threads
in its error message so the next regression of this shape will
be obvious from the user-visible diagnostic instead of a silent
count.

### Fixed: deniable FIDO2 envelopes from v0.2.1/v0.2.2 could not unlock

The keyslot fix above versioned the salt convention via
`aad_version`, but deniable v2 envelopes carry no equivalent
marker, and the v0.3.0 unlock paths initially hard-coded the new
prehashed convention. A FIDO2-bearing deniable vault created by
v0.2.1/v0.2.2 on Linux/macOS (raw-salt convention) would compute
the wrong `KEK_factors`, fail the inner AEAD, and surface the
intentionally generic unlock failure -- indistinguishable from a
wrong passphrase, recoverable only by downgrading the binary.

**Fix: convention probe at unlock.** All three front-ends (CLI,
wizard, GUI) now try the V4 prehashed convention first; if the
inner MVK unwrap fails, they drive the authenticator once more
with the raw-salt convention. New envelopes unlock on the first
touch; pre-v0.3.0 envelopes cost one extra touch (the PIN is
asked once). Supporting API:
`Container::complete_open_v2_deniable_reusable` hands the
envelope handle back on failure so the retry skips the Argon2id
discovery phase and keeps the vault file lock, and
`deniable_header::complete_open_v2` now borrows the opened
envelope instead of consuming it. A future envelope revision can
record the convention explicitly and retire the probe.

### Fixed: tolerant-recovery vaults were not actually read-only

The corrupted-vault recovery mode (wizard checkbox, GUI checkbox,
`LUKSBOX_TOLERATE_BAD_CHUNK_LISTS`) promises a read-only session:
broken inodes are installed as zero-byte placeholders so the rest
of the vault can be copied out, and the lossy in-memory tree must
never overwrite the on-disk metadata (that would permanently
destroy the broken files' chunk pointers and any chance of later
recovery). The enforcement was keyed on the transient thread-local
flag, which the GUI and wizard drop right after `Vfs::open`
returns -- so the recovered vault was in fact fully writable and
the first flush destroyed exactly what the mode exists to protect.
`write()` was worse: it rewrites chunks on disk at call time with
bumped generations, so writing to a healthy file during a recovery
session corrupted it for subsequent normal opens.

**Fix:** the gate is now the per-instance recovery report
(`tolerated_inodes`), checked by every mutating Vfs op (write,
truncate, create, mkdir, unlink, rmdir, rename, link, symlink,
chmod, MVK rotation) which now return `ReadOnlyMount` (EROFS over
FUSE), and by `flush` (clean flushes no-op so unmount still
works). Corollary fixes: a leftover
`LUKSBOX_TOLERATE_BAD_CHUNK_LISTS` no longer freezes flushes on
healthy vaults (the env var also now treats `0`/`false`/`no`/empty
as off), and the whole recovery mode gained its first regression
tests, including one that proves a recovery session leaves the
broken chain bytes on disk untouched.

### Fixed: rename over a hardlinked file orphaned the surviving links

`rename(2)` onto an existing target freed ALL of the displaced
inode's chunks and removed it outright -- correct before
hardlinks existed, data loss after: with `ln a b`, a rename onto
`b` left `a` pointing at a removed inode (panic on next access),
its freed chunk slots were recycled by the next write (silent
ciphertext overwrite of `a`'s content), and
`validate_metadata_tree` then failed every flush for the rest of
the session. The displace path now mirrors `unlink`: decrement
`link_count`, free chunks and chunk-list blocks only when the last
link is gone, and clear the Layer-2 dirty marker alongside.
Covered by new hardlink+rename regression tests, including the
rename-onto-the-same-inode no-op required by POSIX.

### Fixed: `--sync` mount reported success when the flush failed

In `--sync` mode every mutating FUSE op drives an immediate
`Vfs::flush`, but the Layer-1 refactor discarded its result, so a
vault-file write failure (ENOSPC, EIO) was reported to the
syscall as success -- the pre-Layer-1 handlers returned EIO here.
The flush result now propagates to every mutating handler and to
the `flush()` (close(2)) and `release()` callbacks. In deferred
mode, the timer-tick and unmount-time flushes now log failures to
stderr instead of dropping them silently (there is no syscall to
report to from a timer). The FUSE-T adapter propagates the same
way; WinFsp logs at its commit-style call sites.

### Fixed: `LUKSBOX_FORMAT_V2` was ignored where it mattered most

Two defects around the v2-format opt-out. First, released docs
disagreed on the value: the CLI help, GUI tooltip, and
CRYPTO_SPEC.md said `LUKSBOX_FORMAT_V2=1` keeps v2, while the
v0.2.0 changelog said `=0` -- and the implementation honored only
`=0`, so anyone following the binary's own `--help` silently got
a v3 vault. The variable now opts into v2 when set to ANY
non-empty value, which makes every released instruction correct.
Second, the documented suppression of the flush-time auto-upgrade
did not exist at all: the upgrade gate checked only the header
version, so one flush from a v0.2.1+ binary permanently upgraded
a deliberately-v2 vault out from under the pre-v0.2.1 readers it
was created for. The same toggle now vetoes the upgrade. Verified
live: with the variable set, create/put/cat keep the vault v2 and
`migrate-to-v3` accepts it; with the variable unset, the default
auto-upgrade still fires.

### Fixed: TPM handles and PIN copy leaked on failed unseal

`Tpm2Sealer::unseal_with_pin` flushed its transient handles (SRK,
loaded object, and now also the per-operation HMAC session, which
was never flushed anywhere) only on success. On the most common
failure -- wrong PIN at `Esys_Unseal` -- the early return stranded
two transient handles per attempt (TPMs commonly expose about 3
transient slots) and left the PIN bytes in the ESYS context's
C-side `TPM2B_AUTH` slot until the Context dropped. Seal had the
same pattern around `Esys_Create`. All flushes now run on every
path.

### Security hardening (review follow-up)

- **Detached-header lock survives a sidecar rewrite.** In
  detached-header mode, `persist_header` / `restore_header_bytes`
  replace the sidecar via `atomic_secure_write` (temp+fsync+rename)
  and reopen the handle, but the reopened fd pointed at the new inode
  *without* re-taking the advisory lock, so the old lock stayed on the
  now-unlinked pre-rename inode, so the sidecar lock invariant was
  silently lost after any header persist/restore. The new fd is now
  re-locked (honoring `LUKSBOX_NO_LOCK`) before the old handle is
  dropped. `crates/luksbox-format/src/container.rs`.
- **Keyslot serialization can't panic or truncate on an
  externally-built slot.** `Keyslot` fields are `pub`, so external
  crate code can bypass the `new_*` constructors' length validation.
  `to_bytes` / `build_aead_aad` now clamp the variable-length cred_id
  region to the slot's capacity (with a `debug_assert`), turning a
  would-be out-of-bounds slice panic and a silent `len as u16`
  truncation into a bounded copy. No behavior change for any slot
  built through the public constructors (cred_id is already capped at
  `FIDO2_CRED_ID_MAX`). `crates/luksbox-core/src/keyslot.rs`.

### Fixed: GUI create-vault picker hid extensionless vaults

The "New vault file" save dialog applied an `.lbx`-only filter, which
hid extensionless vaults (the old default name was `secret`) and made
it awkward to pick or overwrite them. The filter is gone, matching the
no-filter behavior already used by the open-existing picker (#12).
`crates/luksbox-gui/src/app.rs`. Thanks to Matt Van Horn
(@mvanhorn) for the fix (#15).

### Added

- `crates/luksbox-core/tests/fido2_xplatform_wire.rs`: three
  regression tests that simulate both wire paths through the
  mock authenticator and assert byte-identical HMAC outputs
  under the V4 convention. Round-trips a V4 keyslot through
  enroll-on-Linux-simulated-path + unlock-on-Windows-simulated-
  path to lock in the cross-platform property.
- `MockAuthenticator::prehash_salt_changes_output`: a sanity
  test that the V3 -> V4 wire-format divergence still produces
  different HMAC bytes under the mock, so any future regression
  that silently undoes the prehash on the libfido2 side would
  trip this test before it ships.
- Slot compat labels (CLI `info`, wizard, GUI) now print the
  correct 1-based version (a V1 slot displayed as "V0"), only
  point at `migrate-fido2-slot` for the wrap-style slots the
  command accepts, and spell out the required vault path
  argument.
- `ReadOnlyMount` maps to EROFS over FUSE so cp/rsync/editors
  see "read-only file system" on recovery mounts instead of a
  generic I/O error.
- **Ubuntu 26.04 (resolute) support in CI/CD.** Releases now ship a
  native `luksbox_*_resolute_{amd64,arm64}.deb` and matching tarball,
  built inside an `ubuntu:26.04` container so cargo-deb resolves the
  26.04 dependency sonames (which bump again past noble). CI gains a
  containerised 26.04 test lane (workspace + hardware profiles) that
  runs the suite against the 26.04 library/toolchain stack. Both run
  in a container because GitHub has no native `ubuntu-26.04` hosted
  runner yet; the workflows note where to switch to it once it lands.

### Notes

- No on-disk format change for non-FIDO2 slot kinds. The V3 ->
  V4 bump affects every new keyslot constructor for uniformity
  (so `aad_version >= V4` is a single test for "this vault was
  created post-FIDO2-cross-platform-fix"), but passphrase / TPM
  slots gain nothing functional from V4 vs V3.
- Workspace version stays at 0.2.2 until v0.3.0 is tagged.
  Bumping is a release-engineering step, not part of the patch.

## [v0.2.2] - 2026-06-02

Critical durability fix on top of v0.2.1. **Closes a real-user
data-loss class** where v0.2.1's mirror protocol could commit
"intended new state" pointers to disk before the chunk-list blocks
those pointers reference were durable, so a crash in a narrow
post-mirror-fsync, pre-live-fsync window left a vault whose
recovery target pointed at slots that still held pre-flush bytes.
The reader's AEAD verification then failed on every such block.

Existing v0.2.1 vaults open unchanged; the fix is entirely on the
write path. **No on-disk format change** -- same LBM5 + LUKSBOX2 +
sidecar mirror envelope. Vaults that already lost chunk-list
blocks to this bug are NOT recovered by upgrading; this release
only prevents future occurrences.

### Performance

- **Deferred metadata flush ("Layer 1") on all mount backends.**
  Pre-v0.2.2, every metadata-changing FUSE op (create, mkdir,
  unlink, rmdir, rename, setattr, symlink, link, FUSE flush/release)
  drove an immediate synchronous `Vfs::flush`, which on v0.2.1+
  vaults rewrote the entire 64 MiB metadata mirror and live region
  plus re-spilled every inode's chunk-list chain. On a 10k-file
  vault this could make a single `rm` of one small file take
  **3+ minutes** (real-user report on Linux Mint). v0.2.2 changes
  the default: those ops mark the in-memory tree dirty and return
  immediately, and a background `luksbox-flush-timer` thread (one
  per mount) drives a `Vfs::flush` every 30 seconds when dirty.
  Explicit `fsync(2)` / `fsyncdir(2)` syscalls remain eagerly
  synchronous (POSIX-required). Final flush on unmount via the
  FUSE `destroy()` callback (and WinFsp's `Drop`) also stays eager.
  The net effect on the user's bug-report scenario: `rm` returns
  in milliseconds, `cp -r 10k_files` completes in seconds instead
  of hours.

  **Platform coverage:** Linux libfuse3, macOS macFUSE, macOS
  FUSE-T, and Windows WinFsp all share the same lazy-flush
  pattern. Earlier v0.2.2 drafts shipped Layer 1 for libfuse3 only;
  the FUSE-T and WinFsp adapters now host their own
  `luksbox-flush-timer` thread with identical 30 s cadence,
  identical `--sync` opt-out, and identical final-flush guarantee.
  The shared interval lives in `luksbox_mount::LAZY_FLUSH_INTERVAL_SECS`.

  Durability model matches ext4 / btrfs / xfs commit intervals: a
  crash without an explicit `fsync` can lose up to 30 seconds of
  metadata changes. The on-disk encrypted bytes that ARE flushed
  retain the v0.2.2 mirror-protocol durability fence (chunk-list
  blocks are durable before the mirror commits), so the
  post-flush state is still crash-consistent. Anti-rollback /
  anchor sidecar semantics are unchanged: the anchor lags behind
  the in-memory generation counter by up to the timer interval,
  but catches up on every flush. Keyslot revocation is unaffected
  (`revoke()` calls `persist_header` independently of `vfs.flush`).

  **`luksbox mount --sync`** (also accepted on `deniable-mount`)
  restores the pre-v0.2.2 eager-flush semantics for users whose
  threat model requires every operation to be durable on return.
  Workload cost is proportional to total file count; recommended
  only for small vaults or specific durability-critical workflows.

  **Wizard (TUI):** the open-and-mount and post-create mount flows
  now prompt `"Eager flush? (every metadata op crash-durable on
  return; SLOW on vaults with thousands of files -- default is
  no)"`. Default is no (matches the CLI default).

  **GUI:** the Browser view shows an `Eager flush (--sync)`
  checkbox next to the `Mount as volume...` button, with a hover
  tooltip explaining the trade-off. Default off; per-mount, not
  persisted across vault sessions (the checkbox resets to off
  after each mount).

- **Per-inode dirty tracking in the spill code ("Layer 2").** Pre-
  v0.2.2, `Vfs::flush` (whether eager or timer-driven) re-spilled
  every inode that exceeded the inline-chunk threshold: free old
  external_list_blocks, allocate fresh ChunkIDs + generations,
  re-encrypt every chunk-list block, re-write the chain. For a
  vault with N spilled files this was O(N) chunk-list-block
  AEAD-writes per flush, regardless of how many inodes actually
  changed. With Layer 1 batching the flushes, Layer 2 makes each
  flush itself fast: a `chunks_dirty: BTreeSet<FileId>` is
  populated by `write`, `truncate`, and `create_with_mode`, and
  `spill_to_v3_on_disk` reuses the existing in-memory
  `external_list_blocks` (and therefore the on-disk chunk-list
  blocks) for any inode NOT in that set. Result: per-flush cost
  is now O(K) where K = inodes touched since last flush, not
  O(N) where N = total spilled files.

  Cleared at the end of every successful `Vfs::flush`, alongside
  the existing `dirty = false` flag. Re-populated with every
  inode (`tree.inodes.keys().copied()`) on:
   - format upgrades (V1->V5 and V2/V3->V4 triggered by the
     `tree_needs_v4_format` check)
   - MVK rotation (both standard and deniable variants)
  -- these paths rewrite the chain regardless and want the full
  spill semantics.

  `chmod`, `rename`, `link`, `mkdir`, `symlink` do NOT mark
  chunks_dirty: those touch the in-memory tree but leave the
  chunk-list chain byte-identical on disk and don't change the
  inline-vs-external decision.

  Regression test: `v3_clean_inode_reuses_chunk_list_blocks_across_flush`
  creates two spilled files, modifies only one, flushes, and
  asserts the untouched file's `external_list_blocks` (chunk_ids
  AND generations) are byte-identical to the pre-flush snapshot
  while the touched file's blocks got fresh IDs / gens. Plus a
  reopen sanity check that decrypts the first byte of each file
  through both reused and freshly-spilled chains.

  Scope: this change affects Linux libfuse3 mounts only for v0.2.2.
  macOS FUSE-T (`fuse_t.rs`) and Windows WinFsp (`winfsp.rs`) retain
  their pre-v0.2.2 flush behavior; their `mount()` entry points
  accept the new `sync_mode` parameter for forward compat but
  ignore it. macFUSE on macOS shares `fuse.rs` with Linux libfuse3
  and gets the deferred-flush behavior automatically.

### Fixed

- **Durability hole in the v0.2.1 mirror protocol** (CVE-class
  data-loss bug). `Vfs::flush`'s spill stage writes external
  chunk-list blocks via `Container::write_at` (page cache only,
  no fsync). It then called `Container::write_metadata`, which
  fsyncs `.lbx.meta-bak` BEFORE overwriting the live metadata
  region and fsyncing the `.lbx` file. A crash between the
  mirror's fsync and the `.lbx` sync_all (power loss, OOM kill,
  kernel panic, host hypervisor death) could leave:
  - `.lbx.meta-bak`: durably committed to the NEW state with
    fresh `chunks_external` head/generation tuples pointing at
    chunk-list-block slots in the data area.
  - `.lbx` chunk-list-block slots: still holding bytes from a
    previous flush (the new writes had not yet reached disk).
  On reopen, mirror recovery picks the NEW `chunks_external`
  pointers as authoritative. The reader's AEAD then verifies
  every targeted chunk-list block under the NEW generation in
  AAD, but the bytes on disk were written under the OLD
  generation. Result: `crypto: AEAD failure` for every
  chunk-list block that hadn't been fsync'd before the crash,
  cascading to `metadata blob deserialization failed` from the
  VFS layer at open time. Symptom in the wild: a v0.2.1 user
  lost 26 contiguous-in-generation chunk-list blocks in a single
  flush after a crash, while data chunks and the metadata blob
  itself were intact.

  Fix: new `Container::sync_data_area()` method (one
  `self.file.sync_all()`), called from `Vfs::flush` between the
  spill stage and `write_metadata`. The mirror's "reader can
  trust these pointers" invariant is now backed by durable bytes.
  Deniable vaults are unaffected (they explicitly opt out of the
  sidecar-mirror protocol). v0.2.0 and earlier vaults are
  unaffected (no mirror protocol there at all).

- **`luksbox check --fido2` rejected `fido2-direct` vaults** with
  `no FIDO2 keyslots in this container`. The flag-driven unlock
  path (`open_container_fido2` in `crates/luksbox-cli/src/main.rs`)
  iterated only `SlotKind::Fido2HmacSecret` slots and skipped
  `SlotKind::Fido2DerivedMvk`, even though the format layer's
  `UnlockMaterial::Fido2` arm has handled both kinds since v0.2.0.
  Fixed to accept both kinds.

- **CLI subcommands defaulted to a passphrase prompt on
  FIDO2-only vaults** with no helpful diagnostic. When `--fido2`
  / `--tpm2` / `--tpm2-fido2` / `--pq-hybrid` aren't passed and
  the vault carries zero passphrase keyslots, the subcommand
  now errors with `vault has no passphrase keyslot; rerun with
  --fido2` (or `--tpm2`, `--tpm2-fido2`, `--pq-hybrid` as the
  header dictates) instead of silently prompting for a passphrase
  that no slot will ever accept.

### Added

- **Recovery primitives for vaults already broken by the v0.2.1
  durability hole** (and other corruption classes that leave
  chunk-list-block AEAD failing). Both are opt-in via env var so
  no default behavior changes:
  - `LUKSBOX_DEBUG_OPEN=1` -- instruments `Vfs::open` to print to
    stderr the metadata plaintext head bytes, which LBM2/3/4/5
    magic matched, postcard error details, the per-inode result
    of `v4_on_disk_to_in_memory`, and the `validate_metadata_tree`
    outcome. Lets a user with a refusing vault pinpoint the
    exact parse step that trips without source modification.
  - `LUKSBOX_TOLERATE_BAD_CHUNK_LISTS=1` -- when a chunk-list
    chain fails AEAD during open, install the affected inode
    with empty `chunks` and `size = 0` instead of refusing the
    whole vault. The inode appears as a 0-byte file in the
    mount, so the user can mount read-only and copy out every
    healthy file. A new `Error::ReadOnlyMount` causes any
    subsequent `Vfs::flush` to refuse so the patched (lossy)
    tree is never persisted over the original on-disk metadata.

- **Recovery mode in wizard and GUI** (no more env-var-only UX).
  - **Wizard**: when the user opens a vault and `Vfs::open` fails
    with `MetadataDeserialize`, the wizard now prompts "Try opening
    in recovery mode?" (default yes). On confirm it re-authenticates,
    sets the thread-local toleration flag, retries, and prints the
    list of broken inode IDs / sizes / paths to stderr. Read-only
    mount; flushes refuse.
  - **GUI**: new "Recovery mode (read-only, skips broken files)"
    checkbox in the Open form. On a successful recovery-mode open
    with tolerated inodes, a modal lists every broken file's path
    + original size + AEAD-failure reason so the user knows what
    to re-source. Modal dismisses on click / backdrop / Esc; flush
    is refused while the recovery report is active.
  - The env-var path (`LUKSBOX_TOLERATE_BAD_CHUNK_LISTS=1`) still
    works for CLI/headless use and continues to wrap the same code
    path. The two are unified via the new `luksbox_vfs::set_tolerate_bad_chunk_lists`
    thread-local guard + `tolerate_bad_chunk_lists()` predicate
    (env var OR TLS). A new `Vfs::tolerated_inodes()` accessor
    returns the broken-inode report; UI / scripts can read it
    after a successful recovery-mode open.

- **Regression test infrastructure for the durability fence.** Three
  new tests in `crates/luksbox-vfs/src/vfs.rs`:
  - `flush_runs_sync_data_area_before_write_metadata` -- compliance
    test that snapshots a per-thread flush-op log and asserts
    `Container::sync_data_area` runs strictly before
    `Container::write_metadata` during `Vfs::flush`. Removing the
    fence call breaks this test even when all happy-path tests
    still pass. The log is exposed via three new `pub` helpers in
    `luksbox-format::container`: `FlushOp`, `reset_flush_op_log`,
    `flush_op_log_snapshot`.
  - `skip_fence_thread_local_reproduces_v0_2_1_ordering` --
    bug-reappearance check that uses the new thread-local
    `set_skip_fence_for_test(true)` escape hatch to bypass the
    fence on the calling thread, then verifies the op log shows
    only `WriteMetadata` (matching the v0.2.1 ordering). Thread-
    local instead of an env var so concurrent test threads don't
    race. Production code never touches `set_skip_fence_for_test`.
  - `v0_2_2_fence_prevents_chunk_list_loss_after_simulated_crash`
    -- true crash-impact test using a new `SimFile` backing for
    `Container` (models a kernel page cache vs durable bytes with
    a `crash()` method that reverts un-fsync'd writes), plus a new
    thread-local `set_crash_after_mirror_for_test` injection point
    inside `Container::write_metadata`. The test runs the spill +
    flush cycle twice -- once with the fence enabled (chunk-list
    blocks survive the simulated crash; vault reopens cleanly via
    mirror recovery) and once with the fence disabled via the
    thread-local skip hatch (chunk-list blocks are lost; mirror
    recovery points at slots holding pre-flush bytes; AEAD fails;
    `Vfs::open` surfaces `MetadataDeserialize` matching the
    real-world bug signature). Together with the compliance test
    above this gives both ordering verification and durability-
    semantics verification of the fence.

- **SimFile (`luksbox_format::SimFile` + `SharedSimFile`)** -- public
  test-injection helpers for any future flush-ordering invariant
  that wants a deterministic crash-impact regression. Tracks
  `backing` (page-cache view) vs `durable` (post-fsync view); a
  `crash()` method reverts `backing` to `durable`. Paired with the
  new `Container::swap_lbx_file_for_test` setter (file field now
  `Box<dyn LbxFile>` where `LbxFile: Read + Write + Seek + sync_all`,
  blanket-impl'd for `std::fs::File`) so tests can intercept all
  Container I/O without touching the disk.

### Security

- **`luksbox-vfs::Error::ReadOnlyMount`** -- added so a
  tolerant-recovery-opened vault refuses flushes / writes. Without
  this, mounting a tolerant-recovery vault and letting any FUSE
  write through (atime updates, accidental `touch`, anything that
  marks the tree dirty) would persist the size-zeroed broken
  inodes back to disk via the next flush, foreclosing any future
  brute-force recovery attempt against the original
  `chunks_external` pointers.

### Notes

- Anyone who hit this bug on v0.2.1: the lost chunk-list blocks
  are not recoverable from the live data area (the bytes never
  made it to disk). Deep recovery via an older `.meta-bak.tmp.*`
  snapshot is theoretically possible if such a file exists AND
  its older `chunks_external` pointers reference slots whose
  data chunks haven't since been reused. Not automated in this
  release.

### Known limitations

- **FIDO2 keyslots are platform-locked between Linux and Windows
  in this release.** A vault enrolled with `--kind fido2` (or any
  hybrid-PQ FIDO2 variant) on Linux fails to unlock on Windows
  with `keyslot authentication failed` (wrap variant) or
  `Header authentication failed` (direct-MVK variant); the
  reverse direction fails identically. Cause: the Linux backend
  (libfido2) feeds the raw 32 B hmac-secret salt to the
  authenticator, while the Windows backend (webauthn.dll, via
  `pHmacSecretSaltValues`) SHA-256s the salt internally before
  forwarding to the same authenticator, per W3C WebAuthn Level 3
  PRF behaviour. Same `device_secret`, two different HMAC
  outputs, two different KEKs. Neither side can be overridden
  from outside the platform library. **macOS / Linux interop is
  unaffected** (both use libfido2). Passphrase, TPM 2.0, and
  hybrid-PQ-passphrase keyslots are unaffected.

  *Workaround:* enroll a backup passphrase keyslot on either
  platform; passphrase unlock is byte-identical everywhere.

  *Fix queued for v0.3.0:* a versioned FIDO2 keyslot record
  (AAD_VERSION_V4) whose V4 form prehashes the salt on Linux as
  well, so both backends converge on
  `HMAC-SHA256(device_secret, SHA-256(salt))`. Pre-V4 slots keep
  opening on Linux for backwards compatibility; a
  `luksbox migrate-fido2-slot --slot N` helper bundles
  enroll+revoke for migrating in place. See the v0.3.0 entry
  above for details.

## [v0.2.1] - 2026-05-22

Slot-policy revisit for the multi-factor combos plus the v0.2.1
durability fix (LBM5 + LUKSBOX2 sidecar mirrors, raised metadata
cap, capacity notification, tested-boundary advisory). Existing
v0.1.1 vaults open unchanged; the behavior change is entirely at
create time for the slot-policy work, and auto-upgrades on first
flush for the durability envelope.

### Durability fix: crash-safe header + metadata writes (LBM5 / LUKSBOX2)

Fixes a real-user data-loss bug reported on v0.2.0: a vault that hit
ENOSPC mid-copy at ~13 GB with ~5000 small files became permanently
unopenable after force-quit (`blob deserialization failed` on unlock).
The two underlying causes were:

1. The metadata region cap was 16 MiB; serializing the directory
   tree for a multi-thousand-file vault overflowed it and surfaced
   as `MetadataBudgetExhausted` -> ENOSPC.
2. Both the 8 KiB header (with all keyslots) and the metadata blob
   were written in place with a plain seek+write. A crash mid-write
   destroyed the only copy. A separate failure mode produced
   "no keyslot accepted the provided unlock material" when the
   header was the corrupt region rather than the metadata.

The fix adds A/B durability for both critical regions plus a higher
metadata cap, all cross-platform (Linux, macOS, Windows):

- **`MAX_METADATA_SIZE` raised 16 MiB -> 64 MiB** with
  `DEFAULT_METADATA_REGION_SIZE` to match. New vaults reach ~40+ GiB
  of stored content before any metadata pressure.
- **LBM5 metadata format** lowers the inline chunk-ref spill
  threshold from 1024 to 256 chunks per inode, so encoded trees
  stay compact even for very large vaults. On-disk shape is
  byte-identical to LBM4; only the magic + write-side threshold
  differ.
- **LUKSBOX2 header magic** carries two new HMAC-authenticated
  flag bits (`FLAG_HAS_HEADER_MIRROR`, `FLAG_HAS_METADATA_MIRROR`)
  that signal the presence of sidecar mirrors. Pre-LBM5 binaries
  refuse the new magic via the version-major check, which is the
  correct posture (they would silently miss the recovery sidecars).
- **`<vault>.lbx.header-bak`** holds the previous-good 8 KiB header,
  rotated via temp+rename before every live header overwrite. On
  open, mirror recovery is gated **strictly** on the live header
  failing to PARSE (e.g. magic byte garbled, keyslot kind byte
  invalid, version-major / magic mismatch). Mirror recovery does
  NOT fire when the live header parses fine but unlock rejects
  the credential, because the mirror still carries previously-good
  keyslots that may have been revoked since. Without this gating,
  a user who revoked a passphrase A and persisted would find A
  still working via the mirror. The conservative gating means
  the narrow "live header parses, but keyslot AEAD bytes are
  corrupted" failure mode (a partial-write subclass) is recovered
  manually via `luksbox header-restore <vault> <vault>.lbx.header-bak
  --no-verify` rather than automatically. Manual is correct here:
  it makes the implicit "accept whatever credentials the mirror
  has" choice explicit and auditable. Detached-header vaults put
  the mirror next to the detached sidecar.
- **`<vault>.lbx.meta-bak`** holds the previous-good encrypted
  metadata region with the same rotate-then-overwrite protocol.
  `read_metadata` falls back to it on AEAD verification failure
  and marks `metadata_recovered_from_mirror` so the next `Vfs::flush`
  forces a rewrite.
- **Auto-upgrade on first flush**. A v0.2.0 vault (LUKSBOX1 + LBMx)
  is bumped to LUKSBOX2 + LBM5 the first time `Vfs::flush` runs
  against a dirty tree. The user does not need to run a migration
  command; the rollover is one-way (pre-v0.3 binaries can no
  longer open the vault afterwards).
- **Cross-platform crash safety.** All sidecar rotations go through
  `atomic_secure_write` (temp file + fsync + rename + parent dir
  fsync), which maps to POSIX `rename(2)` on Linux/macOS and
  `MoveFileExW(REPLACE_EXISTING)` on Windows. Directory fsync is
  strict on POSIX, best-effort on Windows (NTFS journals the
  rename via `MoveFileExW`, so the rename is durable on return).
- **Disk cost.** Each v0.2.1+ vault keeps one 8 KiB header-bak plus
  one `metadata_size`-bytes meta-bak alongside the .lbx file
  (16 MiB for upgraded v0.2.0 vaults, 64 MiB for new vaults). For
  the typical encrypted-backup-on-USB use case this is rounding
  error; for tiny demo vaults, `--metadata-size` shrinks the
  region (and therefore the mirror).
- **Security posture preserved.** Mirrors are AEAD/HMAC-bound to
  the same MVK as live, so a forged or attacker-substituted mirror
  fails verification and the open path surfaces the live error.
  The anchor sidecar's rollback check still runs against the
  recovered header. MVK rotation
  (`begin/commit_atomic_rotation`) explicitly **deletes** both
  sidecar mirrors at commit time so the post-rotation vault
  cannot fall back to OLD-MVK-encrypted keyslots; fresh mirrors
  are written on the next live overwrite. Mirror file reads are
  stat-then-bounded so an attacker-planted symlink to `/dev/zero`
  cannot OOM the recovery path.
- **Recovery is not unbounded forgiveness.** Two-level corruption
  (both live and mirror garbled) surfaces the live error as
  before; recovery only saves the user when at most ONE of the
  two regions was destroyed by the crash.

Migration policy: deliberately additive. Old vaults remain
read-supported indefinitely; the upgrade triggers only on first
flush. No `metadata_size` relocation in this release (that would
require moving the data region, which is the dangerous part of any
durability migration).

### Metadata-budget capacity notification

Vaults holding very large inode counts (hundreds of thousands of
files) can approach the 64 MiB metadata region cap before they
exhaust host disk space. Without a notification, the first sign
the user would see is a hard "no space left on device" error
mid-copy (the exact failure that motivated the durability fix).

v0.2.1 emits a soft notification BEFORE the hard ENOSPC, on two
thresholds:

- **>=75% used**: informational. CLI users see a one-line
  message on stderr; GUI users see a non-blocking toast.
- **>=90% used**: stronger warning recommending content
  archival or migration to a new vault with a larger
  `--metadata-size`.

Notifications fire at most once per level per session. The
metadata budget status is exposed as `Vfs::metadata_budget_status()`
returning a `MetadataBudgetStatus { used_bytes, budget_bytes }`
struct with `used_pct`, `near_capacity` (>=75%), and
`critical_capacity` (>=90%) accessors so external tooling can
build dashboards or pre-flight checks.

Deniable vaults DO NOT participate in this notification through
the sidecar-mirror mechanism: deniable vaults deliberately opt
out of every observable LUKSbox-shaped sidecar. They still get
the `MetadataBudgetExhausted` -> ENOSPC backstop and the
`Vfs::metadata_budget_status` API for in-app status display.

See `docs/CRYPTO_SPEC.md` -- "Metadata budget and capacity
notification (v0.2.1+)" for the full design and mitigation
options once a warning fires.

### Tested-boundary advisory (v0.2.1)

v0.2.1 has been ground-truth validated end-to-end (real FUSE
mount, write, force-quit, reopen, verify) up to roughly **30 GiB
of stored content** with several thousand files. The format is
engineered for larger vaults but usage beyond that boundary has
not yet been explicitly tested.

LUKSbox surfaces a one-shot heads-up at two moments:

- At create time: `luksbox create` prints an advisory noting the
  tested boundary so users planning very large vaults know
  upfront.
- At runtime: when `Vfs::flush` notices the on-disk vault size
  has crossed 30 GiB, a one-shot eprintln (CLI) or toast (GUI)
  asks the user to verify the vault still unlocks (the v0.2.0
  failure mode was specifically "can't reopen after force-quit",
  so periodic close+reopen catches that class early) and to
  report any anomalies.

The advisory is informational, not a hard limit. The boundary
will be raised in subsequent releases as validated usage data
accumulates. See `docs/PROJECT_OVERVIEW.md` section 5.4 for the
user-facing guidance.

Deferred:

- CLI `luksbox repair` / `luksbox health` subcommands (manual
  recovery / mirror staleness warning). Automatic recovery covers
  the load-bearing case; tooling is convenience.
- LUKSBOX1 -> LUKSBOX2 in-place header relocation. Not needed
  with the additive sidecar design.

### macFUSE Apple-build fix

Linux-only `renameat2(2)` flag constants (`RENAME_EXCHANGE`,
`RENAME_WHITEOUT`, `RENAME_NOREPLACE`) are exposed by the `fuser`
crate's `RenameFlags` only under `#[cfg(target_os = "linux")]`,
so the macFUSE build broke when the shared `fuse.rs` file
referenced them unconditionally. The Linux rename handler now
cfg-gates the entire flag check: on macOS / Windows the
`renameat2` flags don't exist in the FUSE protocol and the check
is moot. Linux behavior unchanged.

### Install note: Trixie deb + plain `su root`

`dpkg -i luksbox_*.deb` aborts on Debian 13 with
`dpkg: error: 2 expected programs not found in PATH or not
executable` (ldconfig, start-stop-daemon) when run from a shell
where root's `PATH` lacks `/sbin`. This happens when you switch
to root via `su root` rather than `su -` (the latter loads
root's login PATH which includes `/sbin`). Dpkg's pre-flight
check fails BEFORE any maintainer script runs, so we cannot fix
it inside the package. Workarounds:

- `sudo dpkg -i luksbox_*.deb` (sudo honors `secure_path` in
  `/etc/sudoers`, which contains `/sbin`)
- `su -` then `dpkg -i ...` (login shell loads root's PATH)
- `export PATH="$PATH:/sbin:/usr/sbin" && dpkg -i ...` before
  running install

The `dist/install.sh` driver uses `sudo` and is not affected.

### Security audit follow-up (filesystem-boundary hardening)

Round of fixes for findings on the path-handling / TOCTOU surfaces.
All vaults stay readable; the changes harden write paths and the
deniable open path against attacker-controlled parent directories
and symlink-swap scenarios. The reporter who flagged these can be
credited via `security@penthertz.com`.

- **Panic-destroy symlink TOCTOU** (`luksbox panic` CLI, wizard,
  GUI). The previous flow did `path.is_file()` (follows symlinks)
  then `OpenOptions::open(path)` (also follows symlinks) -- an
  attacker who could write to the vault's parent directory could
  swap in a symlink between the check and the open, redirecting the
  random-bytes overwrite to a file of their choice. With `--wipe-data`
  the blast radius was the entire file size; run as root, this was
  arbitrary-file-overwrite via a deliberate destructive command.
  Now all three callsites use a new
  `luksbox_core::file_util::secure_open_existing_no_follow` helper
  that opens with `O_NOFOLLOW` (Unix) / `FILE_FLAG_OPEN_REPARSE_POINT`
  (Windows) and refuses non-regular files. The handles are opened
  BEFORE the confirmation prompt so the prompt itself can no longer
  be raced.
- **Deniable open bypassed `LUKSBOX_NO_FOLLOW_SYMLINKS`.**
  `Container::try_open_envelope_v2_deniable` and
  `Container::open_with_mvk_deniable` used raw `OpenOptions` and
  skipped the hardened `open_rw_checked` + post-lock
  `verify_path_inode` path that the standard `Container::open`
  takes. Now both deniable entry points go through the same hardened
  path. Users who set `LUKSBOX_NO_FOLLOW_SYMLINKS=1` get the same
  policy on deniable vaults that they already got on standard
  vaults.
- **Deniable mount mountpoint check.** Standard `luksbox mount` uses
  `O_DIRECTORY | O_NOFOLLOW` + canonical-path deny-list +
  immediately-before-mount inode re-probe.
  `luksbox deniable-mount` was using only `is_dir() + canonicalize()`,
  which is TOCTOU-racy and skips the deny-list. Now deniable mount
  uses the same hardened mountpoint check, including the deny-list
  refusing system directories.
- **Header-backup no-clobber race.** `luksbox header-backup` did
  `out.exists()` then `secure_create_or_truncate(out)` -- racy. An
  attacker who created a file at the destination in the window
  between check and create had it truncated. Now uses
  `atomic_secure_create_new` (POSIX `link(2)` / Windows
  `MoveFileExW(0)`) which fails the rename if the target appeared
  in the meantime.
- **Mount canonicalize-before-open.** `cmd_mount` was calling
  `path.canonicalize()` BEFORE `open_vfs`, so when
  `LUKSBOX_NO_FOLLOW_SYMLINKS=1` was set the symlink had already
  been resolved by the time the no-follow check fired inside
  `open_rw_checked`. Same problem in the FUSE-T helper for both
  vault and `--header` paths. Added a `LUKSBOX_NO_FOLLOW_SYMLINKS`
  preflight (via `std::fs::symlink_metadata`) that runs BEFORE
  canonicalize.
- **Unlock prescan honors no-follow policy.** The kind-dispatch
  header peek (~14 callsites across CLI + GUI for hybrid / TPM /
  FIDO2 routing) used raw `File::open` which followed symlinks
  even with the policy gate set. Now routed through a new
  `luksbox_core::file_util::open_existing_read_no_follow_policy`
  helper. Default behaviour (env var unset) still follows symlinks
  so legit users aren't broken.

8 new tests across `luksbox-core`, `luksbox-format::tests::security_invariants`,
and `luksbox-cli::tests::functional` pin the regressions, including a
real end-to-end `panic -y --wipe-data` against a symlinked path that
verifies the sentinel file is byte-for-byte unchanged.

### v4 metadata format (NEW DEFAULT) - persistent chmod, hardlinks, symlinks

A new on-disk metadata format ("v4", magic `LBM\x04`) extends v3
with two per-inode fields, `mode: u32` (POSIX mode bits) and
`link_count: u32` (POSIX hardlink count), and a new
`InodeKind::Symlink` variant carrying an in-vault target string.
v4 is the default for newly-created vaults; existing v2/v3 vaults
stay in their original format on flush UNLESS an LBM4-only feature
is used (a chmod to a non-default mode, a link that produces
nlink>1, or any symlink). The auto-upgrade is one-way: once a
vault is written as LBM4, pre-v0.3 LUKSbox binaries can no longer
open it. The env-var opt-out (`LUKSBOX_FORMAT_V2=1`) still works
for users who need to keep new vaults openable by older binaries
-- they just lose the new features.

What the format change enables, end-user-visible:

- **Persistent `chmod`**. `chmod 0o755 script.sh` survives unmount
  and remount; mode bits are stored in the inode rather than
  synthesised on every stat. `git`'s `core.filemode` probe sees
  the change take effect, so executable bits on shell scripts /
  cmd.com binaries / etc. survive a vault checkout.
- **POSIX hardlinks**. `ln file linkname` creates a true hardlink
  (shared inode, both names report `nlink=2`, writing through one
  is visible through the other). The refcount-aware `unlink`
  decrements `link_count` instead of freeing chunks on the first
  removal -- a file with N hardlinks survives N-1 unlinks. Last
  unlink frees chunks the same way pre-LBM4 vaults always did.
- **Symlinks** (with strict target sanitization, see below).

### Symlink supply-chain defense

LUKSbox symlinks are validated by `is_safe_symlink_target` at three
layers (create time, vault-open / load time, and flush time). The
function rejects:

- Absolute targets (start with `/`, `\`, or a Windows drive-letter
  prefix like `C:foo`)
- Targets containing `..` or `.` components (anywhere, not just
  leading)
- NUL bytes (would silently truncate at the C-string boundary
  when crossing the FUSE callback)
- Targets exceeding `MAX_SYMLINK_TARGET_LEN` (PATH_MAX = 4096)
- Empty targets

This closes the `secret -> /etc/shadow` supply-chain attack class:
an attacker who distributes a vault with a passphrase they control
cannot embed a symlink that would, when traversed by a victim's
file manager or `cat`, exfiltrate host files under the victim's
UID. The kernel surfaces `EINVAL` (LUKSbox `Error::InvalidPath`)
to user-space, so `ln -s /etc/shadow evil` inside a mounted vault
fails the same way as creating an invalid filename. The same
defense fires at vault open time, so a vault forged outside
LUKSbox (e.g. via a metadata-blob edit) is refused before any
FUSE `readlink` callback can return the malicious bytes.

Ground-truth verified: `git clone https://github.com/PentHertz/LUKSbox.git`
+ `chmod +x` + `ln target alias` + `ln -s real link` all work
inside a mounted vault, survive unmount/remount, and the four
attack-string symlink-creation attempts (`/etc/shadow`,
`../../../etc/shadow`, `valid/../../etc/shadow`, `C:\Windows\...`)
all return `EINVAL` immediately.

### POSIX rename(2) semantics

`Vfs::rename` was missing two cases POSIX requires; both are now
fixed. Both affected git, sqlite WAL checkpointing, and every
editor that uses the standard "write temp + rename onto target"
atomic-write idiom -- the symptom that surfaced this was
`git clone` failing with "could not write config file ... File
exists".

- **Replace-on-conflict**. Rename onto an existing target now
  replaces (POSIX requirement). The displaced inode's data chunks
  AND v3 chunk-list blocks return to `free_chunks` (same path as
  `unlink`), so the replace never leaks ciphertext storage.
  Pre-fix code returned `AlreadyExists` and broke every atomic-
  write tool. Type compatibility is enforced first: file -> dir is
  rejected with `IsADirectory`, dir -> file with `NotADirectory`,
  dir -> non-empty dir with `NotEmpty`.
- **Cross-directory rename**. `Vfs::rename` now takes
  `(old_parent, old_name, new_parent, new_name)` and moves inodes
  between parents in a single atomic operation. A new
  `Vfs::is_descendant_of` cycle guard refuses moves that would
  put a directory inside its own subtree (POSIX `EINVAL`), using
  a visited-set so the traversal terminates even on a corrupt
  vault with pre-existing cycles. FUSE / FUSE-T / WinFsp callers
  all now honour cross-dir rename instead of returning
  `ENOSYS` / `STATUS_ACCESS_DENIED`.
- **`RENAME_NOREPLACE` flag honoured** on FUSE, **`MoveFileEx`
  `MOVEFILE_REPLACE_EXISTING=false`** honoured on WinFsp:
  applications that explicitly want EEXIST/COLLISION still get it.

### Cross-platform zip-slip defense on vault entry names

`validate_name` now rejects `\` (backslash) on every host, not just
`/`. A vault entry name like `..\..\Windows\System32\drivers\etc\hosts`
would pass the old `/`-only check on Linux but, when the GUI's
"extract directory" feature ran `local.join(&ent.name)` on a
Windows host, `Path::join` would treat `\` as a separator and
escape the destination -- the classic CVE-2018-1002200 ("zip slip")
class. The legitimate use-case cost is "Linux files containing
`\` in their names can't be added to a vault", which we accept as
a security/portability win. The GUI extract path also got a
`name_escapes_directory` defense-in-depth check that re-rejects
anything containing `/`, `\`, `..`, or `.` before joining.

`validate_name` also gained a `MAX_NAME_LEN_BYTES = 255` cap (NAME_MAX)
to prevent programmatic callers from bloating the metadata blob
with megabyte-sized filenames.

### Cycle-guard hardening against corrupted vaults

The rename cycle guard (`is_descendant_of`) now walks `children`
regardless of inode `kind`. The well-formed invariant says "only
Directory inodes have non-empty `children`", but if a corrupted or
attacker-influenced vault carries a File-kind inode with non-empty
children (an LBM4 forgery, or a future bug), skipping by kind
would let those children hide from the cycle check -- a rename
into one of them would then create a real directory cycle, and the
next readdir / flush / rotate_mvk traversal would loop forever.
Walking unconditionally is free on well-formed vaults.

### v3 metadata format (NEW DEFAULT) + bigger v2 default

A new on-disk metadata format ("v3", magic `LBM\x03`) moves per-file
chunk lists out of the fixed metadata region into encrypted
**chunk-list blocks** stored in the data area alongside the file's
data chunks. The previous format (v2, `LBM\x02`) capped per-vault
content at roughly 8-10 GiB because the inline `Vec<ChunkRef>` for
large files would overflow the 16 MiB metadata budget; v3 removes
that ceiling.

- **Default for new vaults.** v3 is now the default on `luksbox create`,
  in the wizard, and in the GUI. Pre-v0.2.0 LUKSbox binaries cannot
  open v3 vaults (LBM3 magic mismatch yields a clean
  `metadata blob deserialization failed`, not silent corruption).
  Pass `--format v2` (or pick v2 in the wizard / GUI) when you need
  to keep a new vault readable by an older LUKSbox install.
- **Opt-out via env var.** `LUKSBOX_FORMAT_V2=0` (or `false`/`no`/`off`)
  in the environment forces v2 for any fresh create on that process.
  The historic env var name is kept so scripts that opted IN to v3
  during the v0.2-dev cycle still work unchanged.
- **Performance.** Measured open at 1 GiB / 262K chunks ~ 19 ms;
  extrapolates to ~2 s at 100 GiB. Lazy loading not needed.
  See `crates/luksbox-vfs/src/vfs.rs::v3_open_perf_baseline` (run with
  `cargo test --release -- --ignored --nocapture v3_open_perf_baseline`).
- **Forward-compat break.** LUKSbox binaries older than this
  release refuse v3 vaults cleanly (`metadata blob deserialization
  failed` -- the magic byte mismatch is the safe failure mode, not
  silent corruption).
- **Migration.** `luksbox migrate-to-v3 <src> --dst <new>` reads a
  v2 vault and writes a fresh v3 vault with the same cipher and
  data; source vault is left untouched. The destination is created
  with a single passphrase keyslot; other keyslots can be
  re-enrolled afterward via `luksbox enroll`. Deniable vaults can
  now be created in v3 format directly (wizard prompts for it after
  the cipher/KDF choice); a `migrate-to-v3` path for deniable is
  not yet wired (deniable open is interactive -- re-create as v3
  using your existing cipher/KDF params and copy your files in).
- **MVK rotation** for v3 vaults now also re-keys the chunk-list
  blocks under the new MVK (regression-tested in
  `v3_rotate_mvk_reencrypts_chunk_list_blocks`).
- **AAD isolation** between data chunks and chunk-list blocks is
  guaranteed by deriving the list-block file_key from a synthetic
  file_id (real `file_id | (1 << 63)`); a data chunk's ciphertext
  cannot be reinterpreted as a chunk-list block or vice versa.
- **Default metadata-region size bumped from 1 MiB -> 16 MiB.** The
  previous 1 MiB default silently lost data around ~800 MiB of
  stored content because the metadata region overflowed at flush
  but the data chunks had already landed on disk. The new 16 MiB
  default + the mid-write `ENOSPC` pre-flight check together
  eliminate both the ceiling shrinkage and the silent-loss bug.
- **New CLI flag**: `luksbox create --metadata-size <BYTES>`
  (64 KiB - 16 MiB) lets advanced users tune the metadata region
  for v2 vaults.

See `docs/CRYPTO_SPEC.md` for the on-disk layout and AEAD
construction of chunk-list blocks.

### Security audit, Round 13 - closed cleanly

Internal Round-13 sweep across filesystem-boundary races, header
durability, sidecar DoS surfaces, and remaining secret-copy
hygiene. Full per-finding report at
[docs/SECURITY_AUDIT_ROUND_13.md](docs/SECURITY_AUDIT_ROUND_13.md).

**Total findings: 2 HIGH, 5 MEDIUM, 2 LOW, 1 INFO. No CRITICAL.
ALL shipped fixes this revision.**

**Fixed**

- **R13-01 (HIGH)** `secure_create_or_truncate` (the helper behind
  `luksbox get` and GUI extract) now opens the destination through
  `openat(parent_dir_fd, basename, ...)` against a canonical
  parent fd on Unix, closing the intermediate-directory symlink-swap
  window. Permission narrowed via `fchmod` on the open fd (no path
  traversal). Windows reparse-point rejection retained.
- **R13-02 (HIGH)** `luksbox header restore` no longer re-opens the
  vault path after the HMAC verify. New
  `Container::restore_header_bytes` reuses the container's
  already-verified, already-inode-bound `self.file` handle (inline)
  or routes through `atomic_secure_write` (detached). The
  `--no-verify` direct write adds `O_NOFOLLOW` (Unix) / reparse-point
  rejection (Windows).
- **R13-03 (MEDIUM)** `Vfs::real_size` now clamps the chunk-0
  authenticated u64 against the inode's chunk capacity. Hostile
  hide-size vaults can no longer panic stat / read / mount via an
  out-of-range `inode.chunks[idx]`.
- **R13-04 (MEDIUM)** `Container::persist_header` uses `sync_all()`
  on inline + deniable, and `atomic_secure_write` (temp + fsync +
  rename + sync_parent_dir) on detached, then re-opens the lock
  handle to the new inode. A power loss mid-persist no longer
  leaves a half-rewritten header / sidecar.
- **R13-05 (MEDIUM)** `.kyber` seed-file reads open with
  `O_NOFOLLOW` (Unix) / reparse-point rejection (Windows), require
  a regular file of exactly the fixed format length, then
  `read_exact`. Refuses FIFO / device / oversize swaps.
- **R13-06 (MEDIUM)** Hybrid sidecar reader preflights `metadata()`,
  requires a regular file under 32 KiB, then `read_exact`. Closes
  the unbounded `read_to_end` path on both Unix and Windows
  (Windows now also rejects reparse points).
- **R13-07 (MEDIUM)** New `luksbox_vfs::MAX_FILE_SIZE = 1 << 44`
  cap + `Error::FileSizeExceedsCap` variant. `write` and `truncate`
  refuse oversize targets BEFORE `padded_chunk_count` can feed
  `next_power_of_two` a panicking value or the chunk-allocation
  loop can exhaust RAM / disk.
- **R13-08 (LOW)** `luksbox-mount`'s FUSE `read` caps the
  requester-supplied `size` at 16 MiB internally before the vec
  allocation. Defence-in-depth against a buggy or hostile kernel
  module along the path.
- **R13-09 (LOW)** `SecretBox::clone` now allocates a fresh
  secret-memory backing and `copy_from_slice`s directly between
  the two allocator-owned regions. No by-value `[u8; KEY_LEN]`
  Copy temporary on the caller's stack.

**New tests + harnesses**

- `crates/luksbox-core/tests/round13_file_util.rs` (4 tests)
- `crates/luksbox-format/tests/round13_findings.rs` (4 tests)
- `crates/luksbox-vfs/tests/round13_findings.rs` (3 tests)
- `crates/luksbox-pq/tests/round13_seed_file.rs` (3 tests)

Run any of them locally with `cargo test --test round13_findings -p
<crate>`; the workspace-wide `cargo test --workspace
--exclude luksbox-gui` exercises them as part of CI's normal flow.

### Security audit, Round 12 - closed cleanly

Four-axis adversarial sweep across the FUSE-T subprocess path, the
deniable header v2 implementation, the filesystem TOCTOU surface,
and the memory-safety + secrets-hygiene posture. Full per-finding
report + Fix-status table at
[docs/SECURITY_AUDIT_ROUND_12.md](docs/SECURITY_AUDIT_ROUND_12.md).

**Total findings: 1 CRITICAL, 5 HIGH, 7 MEDIUM, 6 LOW. ALL shipped
fixes this revision.** R12-14 is formally superseded by R12-11's
canonical-path verify (inverting `open_rw_checked`'s default would
break legitimate `~/vault.lbx -> /mnt/usb/...` workflows for no
remaining security gain).

**Fixed**

- **R12-01 (CRITICAL)** Deniable envelope discovery loop is now
  constant-time. `try_open_envelope_v2` runs identical work per slot
  (always-allocate fixed scratch, always-memcpy via `Choice`-driven
  byte selection); `SlotPayload::decode` runs ONCE after a
  `subtle::Choice`-driven slot-index pick, so the variable-length
  heap allocations happen exactly once on a fixed-position buffer.
  Pinned by the new `dudect_deniable_envelope` bench (proves
  constant-time at the wall-clock level) and the multi-slot
  `deniable_envelope_multi_slot` libFuzzer + AFL++ target.
- **R12-02 (HIGH)** CLI `deniable-mount --credential pq-*` now
  accepts a blank seed-file passphrase as "reuse envelope",
  matching the GUI and wizard. The two CLI create helpers
  (`cli_create_pq_passphrase_deniable_v2` and
  `cli_create_pq_fido2_deniable_v2`) now also share the same
  blank-= reuse default. New helper `cli_pq_decap_with_fallback`.
- **R12-03 (HIGH)** Helper subprocess canonicalizes `--header`
  before opening; sandbox profile gains a `${HEADER_DIR}`
  parameter with matching `(subpath ...)` allow rules for read +
  write.
- **R12-04 (HIGH)** `MountBackend::Subprocess` now has `impl Drop`
  that kills + reaps the helper child on GUI panic / force-quit /
  unclean shutdown.
- **R12-05 (HIGH)** `cmd_mount_fuse_t_helper` uses the same
  `O_DIRECTORY|O_NOFOLLOW` probe + `validate_mountpoint_safety`
  deny-list as the parent `cmd_mount`. Both code paths now share
  the Round 11 TOCTOU hardening.
- **R12-06 (HIGH)** Hybrid sidecar reads (`read_bundle` and
  `peek_vault_header_salt`) route through a new `O_NOFOLLOW`-protected
  helper on Unix. Symlinked `.hybrid` files fail with `ELOOP` at
  the format layer.
- **R12-07 (MEDIUM)** GUI canonicalizes vault + mountpoint +
  header BEFORE deriving the sandbox `subpath` parameters.
- **R12-09 (MEDIUM, partial)** `secure_create_or_truncate`
  rejects extracts whose canonical parent lands under `/etc`,
  `/usr`, `/bin`, `/sbin`, `/boot`, `/sys`, `/proc`, `/dev`,
  `/System`, or `/Library/System`. Full `openat()`-based
  directory-fd traversal still tracked for Round 13.
- **R12-10 (MEDIUM)** MVK rotation `.rotating` tmp file is now
  created with `O_CREAT|O_EXCL|O_NOFOLLOW` at mode 0600 BEFORE
  the source bytes are copied in.
- **R12-12 (MEDIUM)** Helper MVK stdin buffer wrapped in
  `Zeroizing<[u8;32]>` so a `read_exact` error-path `?` can no
  longer leak partial bytes.
- **R12-13 (MEDIUM)** Deniable trial-decrypt `cand_bytes` wrapped
  in `Zeroizing` so the storage (not just a Copy decoy) is wiped
  on scope exit.
- **R12-16 (LOW)** `sanitize_vault_name_for_mount` rejects `:`
  and caps by BYTE length (200), preventing `ENAMETOOLONG` from
  complex-script grapheme expansion.
- **R12-18 (LOW)** TPM `SensitiveData::try_from(plaintext.to_vec())`
  wraps the intermediate `Vec<u8>` in `Zeroizing`.

**Empty-passphrase warnings (Round 12 follow-up)**

In response to a follow-up ask, the CLI's
`read_passphrase_confirmed` now mirrors the wizard's
`ask_new_passphrase` and the GUI's
`draw_empty_passphrase_confirm_modal`: an empty passphrase prompts
an explicit "Use empty passphrase anyway?" confirm (default `no`),
with `LUKSBOX_ACCEPT_EMPTY=1` as the scripted-automation escape
hatch. All three frontends now warn the user before silently
shipping a credential-less vault.

**Fixed (continued)**

- **R12-08 (MEDIUM)** `cmd_mount` re-probes the canonical mountpoint
  inode via `O_DIRECTORY\|O_NOFOLLOW` IMMEDIATELY before the mount
  syscall and refuses if it changed. Bounds the residual race from
  "open-to-mount" to "between two adjacent syscalls".
- **R12-11 (MEDIUM)** `open_rw_checked` captures the CANONICAL path
  at successful open; `verify_path_inode` opens that canonical path
  with `O_NOFOLLOW`. Catches the post-lock symlink-swap attack while
  preserving legitimate symlinked-vault workflows.
- **R12-14 (LOW)** Formally superseded by R12-11 (see audit doc).
- **R12-15 (LOW)** Anchor + extract opens now pass
  `FILE_FLAG_OPEN_REPARSE_POINT` on Windows and refuse the file if
  `FILE_ATTRIBUTE_REPARSE_POINT` is set, mirroring the Unix
  `O_NOFOLLOW` semantic for symlinks / junctions / mount points.
- **R12-17 (LOW, partial)** New `MasterVolumeKey::from_zeroizing` +
  `KeyEncryptionKey::from_zeroizing` constructors take a reference
  to a `Zeroizing<[u8;KEY_LEN]>` instead of a by-value `Copy` array,
  eliminating the stack-residence pattern at the type level. Helper
  subprocess MVK construction migrated; `from_bytes` retained for
  test code and back-compat.
- **R12-19 (LOW)** `HmacSecret` is now a `pub struct HmacSecret([u8;32])`
  newtype with `Zeroize + ZeroizeOnDrop`, `Deref`, redacted `Debug`,
  and constant-time `PartialEq`. All three backends (libfido2,
  webauthn, mock) construct the newtype on the way out.

**New test infrastructure**

- `crates/luksbox-format/tests/round12_findings.rs` - 7 tests
  (was 7 with 5 `#[ignore]`d; now 7 with 0 `#[ignore]`d after fixes
  landed). Each HIGH finding has a deterministic regression test
  that drives the relevant code path and asserts the post-fix
  behaviour. R12-05 and R12-03 use `CARGO_BIN_EXE_luksbox` to
  spawn the CLI; R12-06 calls `read_bundle` directly with a
  symlinked sidecar and asserts `ELOOP`. Run with:
  ```bash
  cargo test --test round12_findings -p luksbox-format
  ```
- `fuzz/fuzz_targets/deniable_envelope_multi_slot.rs` (libFuzzer)
  and `fuzz-afl/src/bin/deniable_envelope_multi_slot.rs` (AFL++).
  Shared seed corpus at
  `fuzz/corpus/deniable_envelope_multi_slot/seed_*` and
  `fuzz-afl/seeds/deniable_envelope_multi_slot/seed_*`. Wired into
  `.github/workflows/ci.yml` (5-min smoke), `.github/workflows/fuzz-nightly.yml`
  (30-min sweep), and `scripts/fuzz_server.sh::TARGETS`.
- `crates/luksbox-format/benches/dudect_deniable_envelope.rs` -
  statistical timing bench gated behind `cargo bench` (not part of
  the default CI run; reproducer for R12-01).

**Reproduction**

Every finding is reproducible from a clean checkout - see the
"Reproduction" section of
[docs/SECURITY_AUDIT_ROUND_12.md](docs/SECURITY_AUDIT_ROUND_12.md).
The dudect bench prints a `|t|` value > 3.0 today and < 3.0 after
the fix. Each `#[ignore]`d test in `round12_findings.rs` has a
one-line `cargo test ... -- --ignored <name>` invocation in the
audit doc.

**Verified-OK invariants (re-audit)**

Round 12 re-walked every property Round 11 left standing. AAD
binding, empty-slot indistinguishability, slot-pad randomness,
nonce freshness, Argon2-params-not-in-header, compile-time-blocked
pure-FIDO2/TPM v1 variants, error opacity at format and container
layers, sandbox hard-fail, mlockall attempt in helper, memfd_secret
wired with graceful fallback, no `transmute` / no pointer arithmetic
on attacker-controlled lengths - all confirmed unchanged.


### Deniable header v2

v2 design landed in [docs/DENIABLE_HEADER.md](docs/DENIABLE_HEADER.md).
Full implementation shipped this revision:

- **Format constants bumped.** `DENIABLE_SLOT_SIZE` 512 -> 4096,
  `DENIABLE_HEADER_SIZE` 8192 -> 36864. AAD prefix
  `luksbox-deniable-v1` -> `luksbox-deniable-v2`. v1 was never
  released publicly so this is a clean break.

- **Two-layer envelope encryption.** Each v2 slot is `AEAD(KEK_envelope,
  payload)` where the payload contains `kind`, embedded `cred_id` /
  `hmac_salt` / `tpm_blob` (per variant), and an inner `wrapped_mvk =
  AEAD(KEK_factors, MVK)`. `KEK_envelope = Argon2id(passphrase, salt)`
  is the discovery key; `KEK_factors = HKDF(per_vault_salt, envelope_kek
  || <secondaries>, info-label)` combines the envelope with the
  per-variant secondary factor outputs. Distinct AADs on the outer
  envelope and inner MVK prevent cross-slot ciphertext reuse.

- **Passphrase mandatory for every deniable credential.** Pure-FIDO2,
  pure-TPM, and non-passphrase multi-factor deniable variants from v1
  are removed from the user-facing flows (chicken-and-egg constraint:
  no slot envelope key exists without a discovery factor). New
  `*Passphrase` variants ship in `DeniableCredential`:
  `TpmFido2Passphrase`, `HybridPqFido2Passphrase`,
  `HybridPqTpmPassphrase`, `HybridPqTpmFido2Passphrase`. v1 variants
  (`Fido2`, `Tpm`, `TpmFido2`, `HybridPqFido2`, `HybridPqTpm`,
  `HybridPqTpmFido2`) are retained as v1-compat enum members so the
  enroll-slot administrative paths (which haven't migrated to v2 yet)
  continue to compile; they are no longer reachable through the
  deniable-create or deniable-open user paths.

- **`.tpm-blob` sidecar eliminated for deniable mode.** TPM sealed
  blobs (typically 1.5-3 KB) now live inside the slot envelope. The
  `.lbx.tpm` file is no longer written at create time. The
  `.kyber` / `.hybrid` sidecars for hybrid-PQ are retained (the
  ML-KEM seed + ciphertext have their own passphrase wrapper and
  don't benefit from in-envelope embedding).

- **External-material CLI flags removed.** `deniable-mount` and
  `deniable-info` no longer accept `--tpm-blob-path`,
  `--fido2-cred-id`, or `--fido2-hmac-salt` - those values are
  recovered from the slot envelope automatically once the
  passphrase opens it. `--kyber-path` is retained (PQ sidecar
  stays).

- **TUI wizard simplified.** `DeniableRecoveryInfo` collapses to an
  empty marker; the post-create "save this recovery info now" page
  no longer prints hex `cred_id` / `hmac_salt` / sidecar path. The
  open-deniable flow drops the "type your cred_id (hex)" /
  "type your hmac_salt (hex)" / ".tpm-blob path" prompts.

- **GUI create + open migrated to v2.** `Container::create_vault`
  routes deniable mode through `create_with_credential_v2_deniable`
  with `DeniableMaterial`; `Container::unlock_vault` uses the
  two-phase `try_open_envelope_v2_deniable` + `complete_open_v2_deniable`
  pattern. Recovery-card modal no longer surfaces FIDO2 hex values.

- **New format-crate API.** `Container::create_with_credential_v2_deniable`,
  `Container::try_open_envelope_v2_deniable`,
  `Container::complete_open_v2_deniable`, and
  `Container::enroll_credential_v2_deniable` are the canonical v2
  surface. `DeniableMaterial { cred_id, hmac_salt, tpm_blob }`
  encapsulates what gets embedded.

- **Slot-payload encoder/decoder.** New
  `luksbox_core::deniable::slot_payload` module: `SlotPayload::new` +
  `encode` + `decode`. Length-capped at `CRED_ID_MAX_LEN = 1024`,
  `HMAC_SALT_LEN = 32`, `TPM_BLOB_MAX_LEN = 3500`, joint budget
  4000 B. 9 round-trip / rejection tests cover encode-then-decode,
  per-kind shape, over-budget rejection, unknown-kind rejection,
  bad-length rejection.

- **v2 round-trip tests.** New tests in
  `crates/luksbox-format/src/deniable_header.rs`:
  `v2_create_then_open_round_trips_passphrase_only`,
  `v2_round_trip_with_fido2_material_embedded`,
  `v2_round_trip_with_tpm_blob_embedded`,
  `v2_wrong_passphrase_returns_opaque_error`,
  `v2_complete_open_rejects_variant_mismatch`.

- **Admin enroll-into-deniable migrated to v2.** All
  `enroll_*_deniable` functions in `crates/luksbox-gui/src/ops.rs`
  now take `passphrase: &str` + `argon2: Argon2idParams` and route
  through `Container::enroll_credential_v2_deniable` with embedded
  material. Affected: `enroll_fido2_deniable`,
  `enroll_tpm2_deniable`, `enroll_tpm2_fido2_deniable`,
  `enroll_hybrid_pq_tpm2_deniable`,
  `enroll_hybrid_pq_tpm2_fido2_deniable`. The dead
  `enroll_tpm2_pin_deniable` (which always errored with "not yet
  wired") is removed; the v2 envelope passphrase subsumes the
  TPM-side PIN. The bootstrap-deniable dispatch in
  `create_vault_with_tpm_bootstrap` reuses the create-time
  passphrase for the new TPM slot's envelope.

- **`AddFido2Form` (GUI) gains `deniable_passphrase` +
  `deniable_kdf`** fields. The "Add FIDO2 keyslot" modal surfaces
  them when the open vault is in deniable mode; ignored otherwise.

- **v1 dead-code cleanup.** Removed the now-unreachable v1
  standalone helpers `fido2_hmac_salt`, `fido2_kek`,
  `tpm_fido2_kek`, `pq_hybrid_kek` from
  `crates/luksbox-core/src/deniable.rs`; removed the HKDF labels
  `FIDO2_SALT`, `FIDO2_KEK`, `TPM_FIDO2_KEK`, `PQ_CLASSICAL`,
  `PQ_HYBRID_KEK` that only they used; removed
  `tpm_seal_for_deniable` + `tpm_blob_sidecar_path` from
  `crates/luksbox-gui/src/ops.rs` (no caller after the enroll
  migration above).

- **v1 surface fully stripped.** Container tests migrated to the
  v2 API (17 deniable container tests now exercise
  `create_with_credential_v2_deniable` +
  `try_open_envelope_v2_deniable` + `complete_open_v2_deniable`).
  After the test migration the following were removed:
  - v1 `DeniableCredential` variants `Fido2`, `Tpm`, `TpmFido2`,
    `HybridPqFido2`, `HybridPqTpm`, `HybridPqTpmFido2`
  - v1 single-step `DeniableCredential::derive_kek` wrapper
  - v1-compat HKDF labels (`KEK_FIDO2`, `KEK_TPM`,
    `KEK_TPM_FIDO2`, `KEK_PQ_FIDO2`, `KEK_PQ_TPM`,
    `KEK_PQ_TPM_FIDO2`)
  - v1 `deniable_header::{create_with_passphrase,
    open_with_passphrase, create_with_credential,
    open_with_credential, install_slot_with_credential,
    install_slot, rotate_mvk}`
  - v1 `Container::{create_with_credential_deniable,
    open_with_credential_deniable, enroll_credential_deniable}`
  - All v1 deniable_header tests (`create_then_open_round_trips`,
    `install_slot_*`, `clear_slot_makes_the_credential_unusable`,
    `invariant_4_rotation_rerandomises_every_slot_byte`,
    `rotate_mvk_*`) - equivalent coverage in v2 round-trip and
    container tests.
  - GUI workers `deniable_create_worker` /
    `deniable_verify_worker` rewritten to go through the v2
    Container API instead of poking the raw header functions.

  `Container::create_with_passphrase_deniable` /
  `open_with_passphrase_deniable` / `enroll_passphrase_deniable`
  are retained as thin convenience wrappers that delegate to the
  v2 two-layer API (same on-disk format).

- **v2 rotation API shipped.** `deniable_header::rotate_mvk_v2`
  generates a fresh `per_vault_salt` + MVK, re-installs each kept
  slot as a v2 envelope under the new salt (re-derived
  `KEK_envelope` + `KEK_factors`), re-randomises non-kept slots,
  and atomically commits the new 36864-byte header (failure leaves
  the input untouched). `Container::rotate_mvk_v2_deniable` wraps
  it at the container layer, swaps the cached MVK + salt + header
  bytes on success, marks `header_dirty`. 4 format-level tests +
  2 container-level tests cover round-trip / drop-slot /
  duplicate-idx / atomic-failure / persist-after-rotate.

- **Variant-aware envelope discovery.** When a deniable vault has
  multiple slots whose envelopes decrypt under the same passphrase
  (e.g. a passphrase slot at 0 + an enrolled FIDO2-passphrase slot
  at 4 with the same envelope passphrase), `try_open_envelope_v2`
  now picks the slot whose `kind` matches the credential variant
  the caller is requesting. Falls back to the first match if no
  kind-matching candidate exists, so the variant-mismatch error
  path in `complete_open_v2` still surfaces for genuine
  credential-type mistakes. Constant-time envelope discovery is
  preserved (always iterates all 8 slots regardless of which
  matches).

- **Optional separate `.kyber` seed-file passphrase.** All HybridPq
  deniable variants (HybridPq, HybridPqFido2, HybridPqTpm2,
  HybridPqTpm2Fido2 + 1024 variants) now accept either a single
  passphrase that doubles as envelope + seed-file (the default,
  matches the existing one-passphrase UX) OR distinct passphrases
  for each role. `CreateOpts.hybrid_seed_pw` /
  `UnlockOpts.hybrid_seed_pw` carry the optional second passphrase;
  empty falls back to the envelope passphrase. The GUI create +
  open forms surface both fields with strength meter + "Generate
  strong passphrase" button + clear hints explaining the
  reuse-vs-distinct choice. The TUI wizard mirrors this with
  `ask_optional_seed_pw` (offers the generator + asks for confirm
  on the distinct path) and `ask_pq_decap_for_deniable` taking the
  envelope passphrase as a fallback parameter.

- **Fuzz target retargeted to v2.** `fuzz/fuzz_targets/deniable_header_parse.rs`
  now exercises `try_open_envelope_v2` (phase 1 envelope discovery)
  and, on the rare phase-1 success, `complete_open_v2` (phase 2
  inner MVK unwrap + inner-header decrypt). Same invariants: no
  panic, no leaked failure-mode variant.

- **GUI add-keyslot modals deniable-aware.** The five TPM-family
  add buttons (TPM-only, TPM+PIN, TPM+FIDO2, hybrid TPM+ML-KEM,
  3-factor hybrid TPM+FIDO2+ML-KEM) and the FIDO2 add modal each
  branch on `Container::is_deniable()`. In deniable mode they
  open a modal with the shared `DeniableEnrollExtras` block
  (envelope passphrase + Argon2id strength + target slot index)
  and dispatch to the matching `enroll_*_deniable` op. The new
  TPM-only deniable modal (`AddTpm2DeniableForm`) covers the
  case where the standard TPM-only enroll has no modal at all.

- **User-facing strings cleaned.** Removed the `v2` version
  prefix from GUI / TUI / CLI labels and toasts (internal API
  names and code comments keep it). Replaced em-dashes and the
  warning emoji with plain ASCII in all user-visible strings.

### Changed (defaults at vault creation)

- **FIDO2-direct: backup passphrase is now opt-in.** The create
  form no longer always shows a "backup passphrase" field. A new
  checkbox "Enable backup passphrase" defaults OFF; ticking it
  reveals the field. Empty field with the checkbox off means no
  passphrase slot is enrolled, the vault is openable only with the
  FIDO2 authenticator, and the create flow no longer asks "are you
  sure" about an empty backup. Existing vaults are unaffected.

- **Tpm2 and Tpm2Pin: opt-in single-slot path.** New checkbox
  "Skip bootstrap passphrase (single TPM slot, no recovery if chip
  dies)" defaults OFF, preserving the current 2-slot
  passphrase + TPM behavior for users who want the recovery
  fallback. Ticking it routes the create through new
  `Container::create_with_tpm2` / `create_with_tpm2_pin`
  constructors that produce a vault with a single TPM keyslot at
  index 0 and no passphrase fallback. If the chip clears the vault
  is permanently unrecoverable.

- **3-factor TPM combos: single-slot by default.** `Tpm2Fido2`,
  `HybridPqTpm2`, `HybridPq1024Tpm2`, `HybridPqTpm2Fido2`, and
  `HybridPq1024Tpm2Fido2` no longer enrol a passphrase slot at
  slot 0 by default. The new default is one keyslot at index 0
  carrying the multi-factor credential, all factors required at
  every unlock. A new checkbox "Enable recovery passphrase (adds
  an OR-attack path; default OFF)" preserves the legacy 2-slot
  behavior for users who want the recovery fallback. Five new
  single-slot `Container::create_with_*` constructors back the new
  defaults
  ([crates/luksbox-format/src/container.rs](crates/luksbox-format/src/container.rs)).

- **Deniable mode: TPM combos always single-slot.** Tpm2,
  Tpm2Pin, Tpm2Fido2, HybridPqTpm2, HybridPq1024Tpm2,
  HybridPqTpm2Fido2, and HybridPq1024Tpm2Fido2 in deniable mode
  are forced to a single deniable slot regardless of UI checkboxes.
  Rationale: the alternative shape (passphrase slot + multi-factor
  slot) would create an invisible second slot the user could never
  enumerate or selectively revoke, see
  [docs/DENIABLE_HEADER.md](docs/DENIABLE_HEADER.md).

### Added

- **Slot-index warning in deniable Add-slot flows.** GUI and TUI
  show "Remember slot N. Deniable vaults cannot enumerate slots,
  so to revoke this credential later you must remember which index
  you used." Appears below the slot picker in Add-FIDO2 /
  Add-passphrase modals and after the TUI's slot-index prompt.

- **CLI parity for deniable create / mount / info.** The
  `deniable-init`, `deniable-mount`, and `deniable-info`
  subcommands gain a `--credential <type>` flag plus per-type
  material flags (`--kyber-path`, `--tpm-blob-path`,
  `--fido2-cred-id`, `--fido2-hmac-salt`). Credential types match
  the wizard's coverage: `passphrase`, `fido2`, `pq-passphrase`,
  `pq-fido2`, `tpm`, `tpm-fido2`, `pq-tpm`, `pq-tpm-fido2`. PINs
  and passphrases stay interactive via `rpassword` so secrets do
  not appear in shell history or `ps argv`. The init flow prints
  a recovery card listing the FIDO2 `cred_id` / `hmac_salt` (hex)
  and the `.tpm-blob` sidecar path as applicable.

- **GUI recovery-card modal for deniable create.** After a deniable
  vault is created the GUI shows a modal listing the
  non-secret-but-not-on-disk values the user must save externally
  (FIDO2 cred_id, hmac_salt, TPM sidecar path, KDF params) with
  Copy buttons for each field.

- **TUI wizard parity for the deniable flow.** Per-combo create
  helpers (`create_den_fido2`, `create_den_pq_passphrase`,
  `create_den_pq_fido2`, `create_den_tpm`, `create_den_tpm_fido2`,
  `create_den_pq_tpm`, `create_den_pq_tpm_fido2`), an
  `open_deniable_by_kind` dispatcher, and a printed recovery card
  at the end of the create flow.

### Fixed

- **FUSE-T: "not enough space" when copying files into a mounted
  vault on macOS.** The FUSE-T `statfs` callback returned zeros,
  which the macOS NFS client interpreted as a full filesystem and
  refused every WRITE3 request. Fixed by querying the host
  filesystem via `libc::statvfs` and surfacing the real values
  ([crates/luksbox-mount/src/fuse_t.rs](crates/luksbox-mount/src/fuse_t.rs)).

### Documentation

- **CRYPTO\_SPEC sec.19.10 Default slot policy for multi-factor combos**
  ([docs/CRYPTO\_SPEC.md](docs/CRYPTO_SPEC.md)). Documents the new
  single-slot create constructors, the per-combo defaults, and the
  threat-model implications of the AND-semantics-by-default
  choice. Cross-references from sec.7 ("Lost device with backup
  enrolled") clarifying that the backup-passphrase recovery
  argument no longer applies by default for FIDO2-direct and
  multi-factor combos.

- **DENIABLE\_HEADER.md** rewritten in places to reflect the new
  shape: the per-credential recovery table for the TPM row now
  records that deniable TPM is single-factor (no backup
  passphrase combined into the KEK); a new section "Deniable +
  TPM combos: always single-factor" spells out the rationale.

- **DISCLAIMER.md** notes that the create flow no longer enrols a
  backup passphrase by default for FIDO2-direct and 3-factor TPM
  combos. Users either tick "Enable backup / recovery
  passphrase" at create time or add a passphrase slot afterwards
  via "Add slot".

### Test coverage

- Round-trip + "passphrase does not work" tests for every new
  single-slot constructor, covering Tpm2, Tpm2Pin, Tpm2Fido2, and
  HybridPqTpm2 paths. Use the mocked-TPM closure so CI runs on
  every commit without real TPM hardware.
- **Cryptographic security audit (round 11)** swept the deniable
  v2 code paths for null-secret / zero-KEK fallbacks, nonce reuse,
  AAD coverage, and material-zeroization gaps. Three real findings
  shipped fixes (per-vault salt mixed into the inner-header AAD,
  envelope plaintext wrapped in `Zeroizing`, `Zeroizing<[u8; 32]>`
  propagated through `deniable_pq_decap` so the ML-KEM shared
  secret is wiped after the slot KEK derives). False-positive
  findings (variant enumeration via timing) documented in
  `docs/DENIABLE_HEADER.md` sec. "Findings that look like leaks but
  are not".
- **New workflow / regression test suite** at
  `crates/luksbox-format/tests/deniable_workflows.rs` (5 tests):
  multi-slot mixed-kind enrollment with shared envelope passphrase,
  cross-vault slot splicing rejection (regresses the per-vault salt
  AAD binding), HybridPq envelope-pass / ML-KEM-shared
  independence, mixed-kind rotation with partial keep set, and
  add-slot-of-different-kind after init. Each pins a specific bug
  that surfaced during the v1 -> v2 migration.
- **New fuzz targets** for the v2 slot-payload codec, in both
  fuzzing setups: `slot_payload_decode` (direct decoder, no
  Argon2id) and `slot_payload_roundtrip` (`new` -> `encode` ->
  `decode` field equality with attacker-controlled length triples).
  These cover the trust boundary the audit hardened that the
  existing `deniable_header_parse` fuzzer only reaches
  probabilistically. Each target now has both a libfuzzer harness
  (`fuzz/fuzz_targets/`) and an AFL++ harness
  (`fuzz-afl/src/bin/`) - different engines, different mutator
  personalities, different bugs found. The previously-missing
  `deniable_header_parse` AFL++ harness was added at the same time,
  closing a pre-existing gap on the deniable surface.
- **Shared fuzz seed corpus**:
  `crates/luksbox-format/examples/gen_fuzz_seeds.rs` now writes
  one curated seed per new target into both `fuzz/corpus/<target>/`
  and `fuzz-afl/seeds/<target>/` so the two engines bootstrap from
  the same regression inputs. Re-run with
  `cargo run --example gen_fuzz_seeds -p luksbox-format`.
- **AFL orchestration**: the three new targets are registered in
  `scripts/fuzz_server.sh`'s `TARGETS` array so the "run all" path
  and the per-target launcher pick them up automatically.
- **Cross-platform deniable enroll gating.** Five call sites in
  `crates/luksbox-gui/src/app.rs` that invoke the
  Linux-only-`#[cfg]`-gated deniable TPM enroll helpers now have
  matching cfg gates with clear "requires the Linux hardware
  build" errors on macOS / Windows, fixing CI failures on those
  platforms.

### Cleanup

- Removed v1 leftover GUI helpers (`parse_hex_32`,
  `deniable_fido2_hmac`, `deniable_tpm_unseal`, `clear_deniable_slot`)
  and their UnlockForm / UnlockOpts companion string fields
  (`deniable_fido2_cred_id_hex`, `deniable_fido2_hmac_salt_hex`,
  `deniable_tpm_blob_path`). v2 embeds all that material in the
  slot envelope, making the hex-input / sidecar-path GUI surface
  obsolete.
- Updated deprecated egui APIs (`Frame::none` -> `Frame::NONE`,
  `Frame::rounding` -> `Frame::corner_radius`) so the workspace
  builds without deprecation warnings.

---

## [v0.1.1] - 2026-05-08

First post-release iteration on top of v0.1.0. No breaking format
changes; every v0.1.0 vault opens unchanged under v0.1.1. The
release bundles security hardening, a Windows mount-flush fix that
was visible to end users, the new forensic / partial-recovery CLI
toolkit, the Apple Developer ID signing pipeline for macOS, a
static-CRT Windows build that drops every `VCRUNTIME*.dll` and
`api-ms-win-crt-*.dll` runtime dependency, and a sweep of CRYPTO\_SPEC
sections that document properties readers were previously expected
to derive from source.

### Fixed

- **WinFsp: Files copied via Explorer disappear after unmount /
  remount** ([crates/luksbox-mount/src/winfsp.rs](crates/luksbox-mount/src/winfsp.rs)).
  The WinFsp `Cleanup` callback only flushed the VFS metadata blob
  on the DELETE path. For the normal `CreateFile -> WriteFile ->
  CloseHandle` flow Explorer uses for copies, encrypted chunks
  landed on disk but the directory tree + chunk index never got
  persisted, so on the next mount the file appeared gone.
  Fixed by flushing in the non-DELETE branch as well, gated by
  WinFsp's existing `set_post_cleanup_when_modified_only(true)`
  setting. Belt-and-suspenders `Drop` impl on `LuksboxFs` flushes
  on `FileSystem::stop()` for the process-killed-mid-copy edge
  case. End-to-end regression test
  (`file_written_via_win32_survives_unmount`) added to the WinFsp
  CI integration suite - runs automatically on `windows-latest`
  with a real WinFsp 2.x kernel mount.

- **GUI: ML-KEM-1024 TPM keyslots could not be unlocked**
  ([crates/luksbox-gui/src/ops.rs](crates/luksbox-gui/src/ops.rs)).
  The hybrid PQ + TPM unlock dispatch only matched the ML-KEM-768
  `SlotKind` variants, silently bypassing every 1024-grade slot the
  user enrolled. Fixed to match both 768 and 1024 variants.

- **Test pollution: parallel symlink tests inherited each other's
  env vars** ([crates/luksbox-format/tests/security\_invariants.rs](crates/luksbox-format/tests/security_invariants.rs)).
  `nofollow_symlinks_env_var_refuses_symlinked_vault` set
  `LUKSBOX_NO_FOLLOW_SYMLINKS=1` without cleanup, and
  `symlink_to_real_vault_opens_cleanly` (running in parallel)
  inherited it and failed intermittently. Fixed with a static
  `OnceLock<Mutex<()>>` that serializes env-var-mutating tests
  in this file.

- **macOS Developer ID signing pipeline failed at PKCS12 import**.
  OpenSSL 3.x defaults to PBES2-encrypted .p12, but macOS
  `security import` only accepts PBES1. Release workflow now
  pre-verifies the .p12 with OpenSSL before handing it to
  `security import` and instructs operators to use
  `openssl pkcs12 -export -legacy ...` when generating their
  Developer ID bundle.

- **macOS entitlements rejected by AMFI's strict XML parser**.
  The XML comments inside the entitlements `<dict>` block were
  silently accepted by `plutil` but rejected by AMFI at codesign
  time with `AMFIUnserializeXML: syntax error near line 9`.
  Comments stripped from inside `<dict>`; rationale moved to
  [`dist/macos/README.md`](dist/macos/README.md).

- **Homebrew formula install regression**. `brew install` on the
  macOS smoke-test runner crashed with
  `undefined method 'to_sym' for nil` in newer Homebrew API
  shapes. Worked around with `HOMEBREW_NO_INSTALL_FROM_API=1` plus
  the explicit `--formula` flag in the CI step.

- **Linux + macOS `cargo audit` advisories surfacing on every CI
  run**. Replaced the audit-tracked dependencies pinned at
  vulnerable versions with non-vulnerable equivalents and added
  an [`audit.toml`](audit.toml) ignore entry only for advisories
  that don't reach the data path.

### Added

- **Forensic / partial-recovery CLI toolkit**
  ([website walkthrough](https://luksbox.penthertz.com/docs/operations/forensics/)):

  - [`luksbox header-backup`](https://luksbox.penthertz.com/docs/cli/header-backup/)  - 
    save the 8 KiB header bytes to a separate file. Equivalent
    to `cryptsetup luksHeaderBackup`. No unlock material
    required. Output mode 0600.

  - [`luksbox header-restore`](https://luksbox.penthertz.com/docs/cli/header-restore/)  - 
    restore the on-disk header from a previously saved backup.
    HMAC-verified against the live MVK by default, blocking the
    attacker-substituted-backup attack. `--no-verify` for the
    case the on-disk header is too damaged to unlock with;
    `--no-verify` is now enumerated as an operator-explicit
    safety bypass in [SECURITY.md sec.3](SECURITY.md).

  - [`luksbox header-dump`](https://luksbox.penthertz.com/docs/cli/header-dump/)  - 
    decrypt the metadata blob and emit a JSON tree of every
    inode, chunk reference, generation counter, and keyslot
    summary. Read-only.

  - [`luksbox check`](https://luksbox.penthertz.com/docs/cli/check/)  - 
    walk every used chunk, AEAD-decrypt it, and report per-chunk
    status with exact `(file_path, chunk_idx, slot_offset,
    generation)`. Exit non-zero on any failure so it composes
    cleanly with `&&` and cron jobs. `--json` for tooling
    consumption.

  - [`luksbox extract --tolerate-errors`](https://luksbox.penthertz.com/docs/cli/extract/)  - 
    forensic best-effort file extraction. Tolerates per-chunk
    AEAD failures by writing 4 KiB of zeros in place of each
    unrecoverable chunk and continuing. Mandatory
    `--tolerate-errors` flag so users don't silently capture
    lossy output.

  - 9 integration tests cover the new subcommands end-to-end,
    including the HMAC pre-check that refuses to install a
    header backup from a different vault.

- **Apple Developer ID signing for macOS releases**. The release
  workflow now codesigns the `.app` with a Developer ID
  Application certificate, runs Apple notarytool, staples the
  notarization ticket to the `.dmg`, and emits a verified bundle
  that opens with the standard "downloaded from internet" prompt
  rather than the Gatekeeper block. Documented in
  [`dist/macos/README.md`](dist/macos/README.md). Apple Silicon
  Macs still need the one-time Recovery Mode -> Reduced Security
  setup before macFUSE's kernel extension loads - the install
  guide walks through it.

- **Windows static-CRT linking** ([`.cargo/config.toml`](.cargo/config.toml)).
  `-C target-feature=+crt-static` on `x86_64-pc-windows-msvc`.
  The shipped `luksbox.exe` no longer imports `VCRUNTIME140.dll`,
  `MSVCP140.dll`, or any `api-ms-win-crt-*.dll`; verified with
  `objdump -p luksbox.exe | grep "DLL Name"`. End users no
  longer need a Visual C++ Redistributable. SmartScreen still
  warns on first launch (LUKSbox is not yet signed with an EV
  Authenticode certificate) - the
  [Windows install guide](https://luksbox.penthertz.com/docs/getting-started/install-windows/)
  has the SmartScreen explainer + the EV signing roadmap.

- **Per-Ubuntu-release `.deb` builds**. The release workflow now
  produces a separate `.deb` per supported Ubuntu line so the
  exact runtime dependency (`libfido2-1`, `libfuse3-3`,
  `libssl3` major) matches what apt resolves on each release.

- **GitHub Artifact Attestations (Sigstore-backed)**. Every
  release artifact carries a verifiable provenance attestation:

  ```bash
  gh attestation verify <downloaded-file> --owner penthertz
  ```

  The attestation proves the artifact came from the exact tagged
  workflow run on a GPG-signed commit; no human had a chance to
  swap it after the fact.

- **Top-level [`DISCLAIMER.md`](DISCLAIMER.md)** and matching
  [Disclaimer page](https://luksbox.penthertz.com/disclaimer/) on
  the website restating Apache 2.0 sec.7-sec.8 (no-warranty /
  no-liability), the data-loss reality of any encrypted
  container, and the export-control responsibility, in plain
  English.

- **"Use LUKSbox for shared or backup copies, not as your only
  copy"** notice on the docs landing page, the README, the
  Quickstart, and the homepage FAQ. The vault is the *travelling*
  copy; the user keeps the *master* copy somewhere they trust.

- **Minimal new `luksbox-vfs` accessors** (`file_chunks`,
  `inode_kind`, `inode_size_raw`, `tree_counters`) so the
  forensic CLI subcommands work on the public VFS surface
  without exposing internal mutability.

### Changed (security hardening)

These are non-breaking tightenings of the safe envelope. No vault
or workflow that was working under v0.1.0 is affected.

- **Tightened Argon2id memory cap on `.kyber` seed-file parsing**
  ([crates/luksbox-pq/src/seed_file.rs](crates/luksbox-pq/src/seed_file.rs)).
  `SAFE_M_COST_KIB_MAX` lowered from 4 GiB to 512 MiB. The
  previous bound let a hostile `.kyber` request a 16 TiB peak
  Argon2id allocation under
  `peak = m_cost x p_cost x 128 B`. The 5 existing seed-file
  DoS-guard regression tests still pass under the tighter cap
  (the hostile values they use - `u32::MAX` - are still
  rejected). All real-world `.kyber` seeds use parameters far
  below the new cap.

- **`libfido2` credential-ID pointer null-check**
  ([crates/luksbox-fido2/src/hid.rs](crates/luksbox-fido2/src/hid.rs)).
  Defends the `unsafe { from_raw_parts(id_ptr, id_len) }` block
  against a hostile or firmware-buggy authenticator returning
  `(id_len > 0, id_ptr = NULL)`. Belt-and-suspenders behind
  libfido2's documented contract - refuses to construct a slice
  from a null pointer and surfaces a clear error.

- **WebAuthn DLL trust-boundary documentation**
  ([crates/luksbox-fido2/src/webauthn.rs](crates/luksbox-fido2/src/webauthn.rs)).
  The Windows path (`webauthn.dll`) does not need the same
  pointer-validity defence as the libfido2 path because the DLL
  is part of Windows itself - trusting `pbFirst` is the same
  trust we already place in every other Win32 API call. Inline
  comment block makes the asymmetry explicit so future readers
  don't add a defensive check that's actually dead code.

- **Operator-explicit safety bypasses enumerated in
  [SECURITY.md sec.3](SECURITY.md)**. The three escape hatches  - 
  `LUKSBOX_NO_LOCK=1` (disables advisory `flock(LOCK_EX)`),
  `LUKSBOX_NO_FOLLOW_SYMLINKS=1` (refuses symlinked vaults), and
  `luksbox header restore --no-verify` (skips HMAC pre-check on
  a backup header) - are now spelled out in the threat model
  with their preconditions and consequences.

### Documentation

- **CRYPTO\_SPEC sec.3.9 Per-chunk encryption layering**
  ([docs/CRYPTO\_SPEC.md](docs/CRYPTO_SPEC.md)). New canonical
  reference for the three-layer chunk-protection property:
  per-chunk random nonce, binding AAD
  (`file_id ‖ chunk_idx ‖ generation`), and per-file derived key
  (`HKDF(MVK, info = "lbx:file/v1:" ‖ file_id)`). Includes a
  mermaid diagram, a per-layer table linking each layer to its
  source line range, an explicit "what removing each layer would
  break" walkthrough, and a "what this combination does NOT
  protect against" subsection (vault-wide rollback, chunk-count
  observability). sec.14 (read scenario) and sec.15 (write scenario)
  now back-reference sec.3.9 as the canonical writeup.

- **CRYPTO\_SPEC sec.sec.3.4 - 3.8: complete on-disk footprint**.
  Detached headers (sec.3.4), the `<file>.tmp.<16hex>` transient
  temp-file convention every atomic update uses (sec.3.5), the
  `<vault>.rotating` MVK-rotation temp file (sec.3.6), the GUI's
  `$XDG_DATA_HOME/luksbox/{recent,preferences}.json` state
  files (sec.3.7), and the crash-orphan classification policy that
  tells the operator what each leftover file means (sec.3.8) are
  now all documented in the spec rather than living only in the
  source comments.

- **PROJECT\_OVERVIEW.md cleanup**: mermaid 11 strict-parser
  fixes (`<br>` not `<br/>`, no square brackets in edge labels,
  no bare `<file>` tokens in sequence-diagram messages, quoted
  node labels for any label containing punctuation),
  consolidated formula notation, removed duplicated narrative.

- **Penthertz logo placement** on the website header, the
  download page, and `dist/macos/README.md`.

- **Website docs expansion** for the new forensic CLI
  subcommands (one page per subcommand with example invocation,
  output format, and exit-code semantics) plus the Forensics
  walkthrough page that ties them together for a real damaged-
  vault recovery scenario.

### Packaging / CI

- WinFsp mount integration tests now run on every push to
  `main` and every PR via the dedicated `windows-latest` job in
  [`.github/workflows/ci.yml`](.github/workflows/ci.yml). 30 s
  WinFsp install via choco (with MSI fallback), 5 s per
  integration test, `--test-threads=1` to serialize on the
  drive-letter pool.

- 26 security regression tests are pinned to their own CI job
  (`security-regressions`, must stay green) so any failure is
  unambiguously a serious regression rather than a noisy
  unrelated test.

- `lintian` and `rpmlint` runs are clean on every release; new
  signature-attestation step verifies the published artifacts
  against their Sigstore attestation before tagging.

### Known limitations

- **Windows SmartScreen still warns on first launch.** LUKSbox
  is not yet signed with an EV Authenticode certificate. EV
  signing is on the v0.2 roadmap; in the meantime, SmartScreen
  shows "Windows protected your PC" once and is silent on
  subsequent launches after *More info -> Run anyway*.

- **Apple Silicon + macFUSE.** macFUSE's kernel extension
  requires Recovery Mode -> Startup Security Utility -> Reduced
  Security on Apple Silicon Macs. This is a one-time setup; the
  install guide walks through it. The CLI / GUI / extract
  paths work without macFUSE; only `mount` needs it.

- **Format compatibility guarantee** is still pre-1.0. v0.1.x
  reads every v0.1.x vault, but the format may evolve under
  audit guidance before v1.0 is cut. Migration tools ship with
  any breaking format change.

---

## [v0.1.0] - 2026-05-06

Initial public release. The core feature set - encrypted vaults
with passphrase / FIDO2 / TPM 2.0 / Windows Hello / hybrid
post-quantum keyslots, chunked AEAD-protected file storage, FUSE +
WinFsp mount adapters, MVK rotation, anchor-based rollback
detection - was audit-tracked through 9 internal review rounds
before the cut. See the
[audit log](https://luksbox.penthertz.com/docs/security/audit/) for
the per-round summaries.

[v0.1.1]: https://github.com/penthertz/LUKSbox/releases/tag/v0.1.1
[v0.1.0]: https://github.com/penthertz/LUKSbox/releases/tag/v0.1.0
