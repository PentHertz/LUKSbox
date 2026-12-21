// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Penthertz <https://penthertz.com> (https://x.com/PentHertz)

//! Panic destruction of a vault: overwrite its header, and the header's
//! crash-recovery mirror, with random bytes; optionally the whole vault
//! file and the metadata mirror too. There is no undo.
//!
//! Used by `luksbox panic`, the GUI's PANIC page, and `Container::open`
//! when a duress passphrase is entered. The two steps are separate so an
//! interactive caller can show what will be destroyed and ask for
//! confirmation between them, while holding the handles opened in step 1.

use std::fs::File;
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use luksbox_core::HEADER_SIZE;
use luksbox_core::file_util::{RecoveryMirrors, secure_open_existing_no_follow};
use rand_core::{OsRng, RngCore};

/// The files a panic will overwrite, opened and held.
///
/// Every target is opened FIRST, no-follow, and held until `destroy`.
/// This closes the TOCTOU window where a symlink swapped into the parent
/// directory between a check, a confirmation prompt and the write would
/// redirect the random-bytes overwrite to another file (e.g. /etc/shadow
/// if luksbox runs as root). Even if a path is renamed meanwhile, the
/// writes land in the files originally opened.
pub struct PanicTargets {
    header_target: PathBuf,
    header_file: File,
    /// Detached-header vault under `wipe_data` only: the vault body,
    /// which is not the header file.
    body_file: Option<File>,
    mirrors: RecoveryMirrors,
    wipe_data: bool,
    /// Bytes the data wipe overwrites, sized from the pinned handle.
    wipe_len: u64,
}

impl PanicTargets {
    /// Open every target of a panic on `vault` (with its detached header
    /// at `header_path`, if any). Writes nothing.
    pub fn open(vault: &Path, header_path: Option<&Path>, wipe_data: bool) -> io::Result<Self> {
        let header_target = header_path.unwrap_or(vault);
        let header_file = secure_open_existing_no_follow(header_target).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "refusing to open {} for destructive overwrite: {e}",
                    header_target.display()
                ),
            )
        })?;
        let body_file = if wipe_data && header_target != vault {
            Some(secure_open_existing_no_follow(vault).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("refusing to open {} for data wipe: {e}", vault.display()),
                )
            })?)
        } else {
            None
        };
        // R15-H4: size the wipe from the PINNED handle, not from a path
        // `stat` (which follows symlinks and can be raced between the open
        // and here), and fail loudly instead of silently wiping 0 bytes.
        let wipe_len = body_file
            .as_ref()
            .unwrap_or(&header_file)
            .metadata()
            .map(|m| m.len())
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("cannot size {} for the data wipe: {e}", vault.display()),
                )
            })?;
        // v3 crash-recovery sidecars. The header mirror MUST be destroyed
        // too: left intact, `Container::open` recovers the keyslots from
        // `<header>.header-bak` and self-heals the live header, so the
        // vault would stay openable. The metadata mirror is
        // cryptographically dead once the keyslots are gone, so like the
        // metadata region it is only scrubbed under `wipe_data`. A missing
        // sidecar (v2 vault, or one that never got a mirror) is skipped.
        let mirrors =
            RecoveryMirrors::open_no_follow(vault, header_target, wipe_data).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "refusing to open a crash-recovery mirror for destructive overwrite: {e}"
                    ),
                )
            })?;
        Ok(Self {
            header_target: header_target.to_path_buf(),
            header_file,
            body_file,
            mirrors,
            wipe_data,
            wipe_len,
        })
    }

    /// The file whose first `HEADER_SIZE` bytes hold the header.
    pub fn header_target(&self) -> &Path {
        &self.header_target
    }

    /// The header mirror that will be destroyed, if the vault has one.
    pub fn header_mirror_path(&self) -> Option<&Path> {
        self.mirrors.header_mirror_path()
    }

    /// The metadata mirror that will be overwritten (`wipe_data` only).
    pub fn meta_mirror_path(&self) -> Option<&Path> {
        self.mirrors.meta_mirror_path()
    }

    /// Bytes of vault file a data wipe overwrites.
    pub fn wipe_len(&self) -> u64 {
        self.wipe_len
    }

    /// Overwrite every target with random bytes. Irreversible.
    pub fn destroy(mut self) -> io::Result<()> {
        let mut buf = [0u8; HEADER_SIZE];
        OsRng.fill_bytes(&mut buf);
        self.header_file.seek(SeekFrom::Start(0))?;
        self.header_file.write_all(&buf)?;
        self.header_file.flush()?;
        let _ = self.header_file.sync_all();
        // Load-bearing: leaving the header mirror intact makes the whole
        // panic reversible.
        self.mirrors.scrub().map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("failed to overwrite a crash-recovery mirror: {e}"),
            )
        })?;
        if self.wipe_data {
            // Inline header: the header file IS the vault, rewrite it whole.
            // Detached header: write through the body handle opened above.
            let writer = self.body_file.as_mut().unwrap_or(&mut self.header_file);
            writer.seek(SeekFrom::Start(0))?;
            let mut chunk = vec![0u8; 1 << 20];
            let mut written = 0u64;
            while written < self.wipe_len {
                OsRng.fill_bytes(&mut chunk);
                let n = ((self.wipe_len - written) as usize).min(chunk.len());
                writer.write_all(&chunk[..n])?;
                written += n as u64;
            }
            writer.flush()?;
            let _ = writer.sync_all();
        }
        Ok(())
    }
}
