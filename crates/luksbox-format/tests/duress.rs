// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Penthertz <https://penthertz.com> (https://x.com/PentHertz)

//! Duress passphrase: entering it where the vault passphrase is expected
//! destroys the vault and reports a wrong passphrase. Every test runs on a
//! throwaway vault in its own temporary directory.

use std::path::{Path, PathBuf};

use luksbox_core::{Argon2idParams, CipherSuite, HEADER_SIZE, SlotKind};
use luksbox_format::{Container, Error, UnlockMaterial};
use tempfile::TempDir;

const REAL: &[u8] = b"real passphrase";
const DURESS: &[u8] = b"duress passphrase";
const KDF: Argon2idParams = Argon2idParams {
    m_cost_kib: 8,
    t_cost: 1,
    p_cost: 1,
};

fn new_vault(dir: &TempDir) -> PathBuf {
    let path = dir.path().join("v.lbx");
    let _g = luksbox_format::metadata::set_create_metadata_region_size_override(Some(64 * 1024));
    let mut c =
        Container::create_with_passphrase(&path, None, CipherSuite::Aes256Gcm, KDF, REAL).unwrap();
    // Header format v3, as `luksbox create` makes by default: it keeps a
    // header mirror, which the panic must destroy too.
    // (The library creates LUKSBOX1; the CLI's create path moves it on.)
    c.header.version_major = luksbox_core::VERSION_MAJOR_V2;
    c.upgrade_header_to_v3().unwrap();
    c.persist_header().unwrap();
    drop(c);
    path
}

fn open(path: &Path, pw: &[u8]) -> Result<Container, Error> {
    Container::open(path, None, UnlockMaterial::Passphrase(pw))
}

fn header_mirror(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".header-bak");
    PathBuf::from(p)
}

fn first_header_bytes(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap()[..HEADER_SIZE].to_vec()
}

/// Enroll `DURESS` as a duress slot and persist; returns its slot index.
fn add_duress(path: &Path) -> usize {
    let mut c = open(path, REAL).unwrap();
    let idx = c.enroll_duress_passphrase(DURESS, KDF).unwrap();
    c.persist_header().unwrap();
    idx
}

#[test]
fn duress_passphrase_destroys_the_vault_and_looks_like_a_wrong_one() {
    let dir = TempDir::new().unwrap();
    let path = new_vault(&dir);
    add_duress(&path);
    let mirror = header_mirror(&path);
    assert!(
        mirror.exists(),
        "test premise: the vault has a header mirror"
    );
    let header_before = first_header_bytes(&path);
    let mirror_before = std::fs::read(&mirror).unwrap();

    // Same error as a wrong passphrase.
    assert!(matches!(open(&path, DURESS), Err(Error::UnlockFailed)));

    // Header and its mirror were overwritten...
    assert_ne!(first_header_bytes(&path), header_before);
    assert_ne!(std::fs::read(&mirror).unwrap(), mirror_before);
    // ...so the real passphrase no longer opens anything, through the live
    // header or through mirror recovery.
    assert!(open(&path, REAL).is_err());
}

#[test]
fn wrong_passphrase_with_a_duress_slot_destroys_nothing() {
    let dir = TempDir::new().unwrap();
    let path = new_vault(&dir);
    add_duress(&path);
    let before = first_header_bytes(&path);
    assert!(matches!(
        open(&path, b"something else"),
        Err(Error::UnlockFailed)
    ));
    assert_eq!(first_header_bytes(&path), before);
    assert!(open(&path, REAL).is_ok());
}

#[test]
fn duress_slot_shows_as_a_passphrase_slot() {
    let dir = TempDir::new().unwrap();
    let path = new_vault(&dir);
    let idx = add_duress(&path);
    let c = open(&path, REAL).unwrap();
    assert_eq!(c.header.keyslots[idx].kind, SlotKind::Passphrase);
}

/// As on GrapheneOS, one passphrase may be both real and duress; the real
/// one always takes precedence. Neither the order the slots were enrolled
/// in nor their order in the table matters: the vault opens and nothing is
/// destroyed.
#[test]
fn a_real_passphrase_wins_over_the_same_duress_passphrase_in_any_order() {
    for (duress_enrolled_first, swap) in
        [(true, false), (false, false), (true, true), (false, true)]
    {
        let dir = TempDir::new().unwrap();
        let path = new_vault(&dir);
        {
            let mut c = open(&path, REAL).unwrap();
            let (real_idx, duress_idx) = if duress_enrolled_first {
                let d = c.enroll_duress_passphrase(b"same", KDF).unwrap();
                (c.enroll_passphrase(b"same", KDF).unwrap(), d)
            } else {
                let r = c.enroll_passphrase(b"same", KDF).unwrap();
                (r, c.enroll_duress_passphrase(b"same", KDF).unwrap())
            };
            if swap {
                c.swap_slots(real_idx, duress_idx).unwrap();
            }
            c.persist_header().unwrap();
        }
        let case = format!("duress_enrolled_first={duress_enrolled_first} swap={swap}");
        let before = first_header_bytes(&path);
        assert!(open(&path, b"same").is_ok(), "{case}");
        assert_eq!(first_header_bytes(&path), before, "{case}");
        // A duress passphrase of its own still fires.
        {
            let mut c = open(&path, REAL).unwrap();
            c.enroll_duress_passphrase(DURESS, KDF).unwrap();
            c.persist_header().unwrap();
        }
        assert!(
            matches!(open(&path, DURESS), Err(Error::UnlockFailed)),
            "{case}"
        );
        assert!(open(&path, REAL).is_err(), "{case}");
    }
}

#[test]
fn duress_passphrase_fires_when_the_live_header_is_damaged() {
    let dir = TempDir::new().unwrap();
    let path = new_vault(&dir);
    add_duress(&path);
    // Break the live header so open falls back to the header mirror.
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[..8].copy_from_slice(b"XXXXXXXX");
    std::fs::write(&path, &bytes).unwrap();
    let mirror = header_mirror(&path);
    let mirror_before = std::fs::read(&mirror).unwrap();

    assert!(matches!(open(&path, DURESS), Err(Error::UnlockFailed)));
    assert_ne!(std::fs::read(&mirror).unwrap(), mirror_before);
    assert!(open(&path, REAL).is_err());
}
