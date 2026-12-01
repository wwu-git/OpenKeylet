//! Password-protected imports: KeePass .kdbx databases and Bitwarden encrypted JSON exports.
use super::{Entry, Preview, text};
use aes::Aes256;
use anyhow::{Context, Result, bail, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, engine::general_purpose::STANDARD};
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::num::NonZeroU32;
use zeroize::Zeroizing;

pub(super) const PASSWORD_REQUIRED: &str = "Import password required";
pub(super) const DECRYPT_FAILED: &str = "Unable to decrypt the import file. Check the password.";
const KDF_TOO_COSTLY: &str = "Import file key derivation settings exceed safe local limits";
const INVALID_KDBX: &str = "Invalid KeePass database";
const INVALID_BITWARDEN: &str = "Invalid Bitwarden encrypted export";
const KDBX_SIGNATURE: [u8; 4] = [0x03, 0xd9, 0xa2, 0x9a];
const MAX_PBKDF2_ITERATIONS: u64 = 2_500_000;
const MAX_ARGON2_MIB: u64 = 512;
const MAX_BITWARDEN_ARGON2_PASSES: u64 = 20;
const MAX_KDBX_ARGON2_PASSES: u64 = 256;
const MAX_ARGON2_PARALLELISM: u64 = 16;
const MAX_ARGON2_MIB_PASSES: u64 = 2_048;
const MAX_AES_ROUNDS: u64 = 20_000_000;

fn required(password: Option<&str>) -> Result<&str> {
    password
        .filter(|password| !password.is_empty())
        .context(PASSWORD_REQUIRED)
}

fn le(bytes: &[u8]) -> u64 {
    bytes.iter().rev().fold(0, |n, b| n << 8 | u64::from(*b))
}

pub(super) fn is_kdbx(bytes: &[u8]) -> bool {
    bytes.starts_with(&KDBX_SIGNATURE)
}

pub(super) fn kdbx(
    bytes: &[u8],
    password: Option<&str>,
    preview: &mut Preview,
) -> Result<Vec<Entry>> {
    check_kdbx_header(bytes)?;
    let key = ::keepass::DatabaseKey::new().with_password(required(password)?);
    let db =
        ::keepass::Database::parse(bytes, key).map_err(|_| anyhow::anyhow!(DECRYPT_FAILED))?;
    super::keepass::parse_database(&db, preview)
}

/// Rejects KDF bombs and the short numeric header fields the `keepass` crate would panic on.
fn check_kdbx_header(bytes: &[u8]) -> Result<()> {
    let header = bytes.get(..12).context(INVALID_KDBX)?;
    match (&header[4..8], le(&header[10..12])) {
        ([0x65, 0xfb, 0x4b, 0xb5], _) => {
            let rounds = bytes.get(120..124).context(INVALID_KDBX)?;
            ensure!(le(rounds) <= MAX_AES_ROUNDS, KDF_TOO_COSTLY);
        }
        ([0x67, 0xfb, 0x4b, 0xb5], major @ (3 | 4)) => {
            let width = if major == 3 { 2 } else { 4 };
            let mut pos = 12;
            loop {
                let kind = *bytes.get(pos).context(INVALID_KDBX)?;
                let start = pos + 1 + width;
                let length = le(bytes.get(pos + 1..start).context(INVALID_KDBX)?) as usize;
                pos = start.checked_add(length).context(INVALID_KDBX)?;
                let value = bytes.get(start..pos).context(INVALID_KDBX)?;
                match (major, kind) {
                    (_, 0) => break,
                    (_, 3) | (3, 10) => ensure!(value.len() >= 4, INVALID_KDBX),
                    (3, 6) => {
                        ensure!(value.len() >= 8, INVALID_KDBX);
                        ensure!(le(&value[..8]) <= MAX_AES_ROUNDS, KDF_TOO_COSTLY);
                    }
                    (4, 11) => check_dictionary(value, true)?,
                    (4, 12) => check_dictionary(value, false)?,
                    _ => {}
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn check_dictionary(data: &[u8], kdf: bool) -> Result<()> {
    ensure!(data.len() >= 2, INVALID_KDBX);
    let (mut memory, mut passes) = (0, 0);
    let mut pos = 2;
    while pos + 9 < data.len() {
        let kind = data[pos];
        let key_start = pos + 5;
        let key_end = key_start
            .checked_add(le(&data[pos + 1..key_start]) as usize)
            .context(INVALID_KDBX)?;
        let key = data.get(key_start..key_end).context(INVALID_KDBX)?;
        let length = le(data.get(key_end..key_end + 4).context(INVALID_KDBX)?) as usize;
        pos = (key_end + 4).checked_add(length).context(INVALID_KDBX)?;
        let value = data.get(key_end + 4..pos).context(INVALID_KDBX)?;
        let width = match kind {
            0x04 | 0x0c => 4,
            0x05 | 0x0d => 8,
            _ => continue,
        };
        ensure!(value.len() >= width, INVALID_KDBX);
        let number = le(&value[..width]);
        match key {
            _ if !kdf => {}
            b"M" => memory = number.max(memory),
            b"I" => passes = number.max(passes),
            b"P" => ensure!(number <= MAX_ARGON2_PARALLELISM, KDF_TOO_COSTLY),
            b"R" => ensure!(number <= MAX_AES_ROUNDS, KDF_TOO_COSTLY),
            _ => {}
        }
    }
    let mib = memory.div_ceil(1024 * 1024);
    ensure!(
        mib <= MAX_ARGON2_MIB
            && passes <= MAX_KDBX_ARGON2_PASSES
            && mib.max(1) * passes <= MAX_ARGON2_MIB_PASSES,
        KDF_TOO_COSTLY
    );
    Ok(())
}

pub(super) fn bitwarden(root: &Value, password: Option<&str>) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(
        root["passwordProtected"] == true,
        "Bitwarden account-restricted exports are not supported; choose a password-protected or unencrypted .json export"
    );
    let salt = text(root, "salt");
    ensure!(!salt.is_empty(), INVALID_BITWARDEN);
    let number = |key: &str| root[key].as_u64().context(INVALID_BITWARDEN);
    let passes = number("kdfIterations")?;
    let argon2 = match root["kdfType"].as_u64() {
        Some(0) => {
            ensure!(
                (1..=MAX_PBKDF2_ITERATIONS).contains(&passes),
                KDF_TOO_COSTLY
            );
            None
        }
        Some(1) => {
            let (memory, lanes) = (number("kdfMemory")?, number("kdfParallelism")?);
            ensure!(
                (1..=MAX_BITWARDEN_ARGON2_PASSES).contains(&passes)
                    && (1..=MAX_ARGON2_MIB).contains(&memory)
                    && (1..=MAX_ARGON2_PARALLELISM).contains(&lanes)
                    && memory * passes <= MAX_ARGON2_MIB_PASSES,
                KDF_TOO_COSTLY
            );
            Some(
                Params::new(memory as u32 * 1024, passes as u32, lanes as u32, Some(32))
                    .map_err(|_| anyhow::anyhow!(INVALID_BITWARDEN))?,
            )
        }
        _ => bail!("Unsupported Bitwarden key derivation"),
    };
    let password = required(password)?;
    let mut master = Zeroizing::new([0u8; 32]);
    match argon2 {
        None => ring::pbkdf2::derive(
            ring::pbkdf2::PBKDF2_HMAC_SHA256,
            NonZeroU32::new(passes as u32).context(INVALID_BITWARDEN)?,
            salt.as_bytes(),
            password.as_bytes(),
            &mut *master,
        ),
        Some(params) => Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(
                password.as_bytes(),
                &Sha256::digest(salt.as_bytes()),
                &mut *master,
            )
            .map_err(|_| anyhow::anyhow!(DECRYPT_FAILED))?,
    }
    let (key, mac) = (expand(&master, b"enc"), expand(&master, b"mac"));
    decrypt(text(root, "data"), &key, &mac)
}

fn expand(master: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hmac = Hmac::<Sha256>::new_from_slice(master).expect("HMAC accepts any key length");
    hmac.update(info);
    hmac.update(&[1]);
    Zeroizing::new(hmac.finalize().into_bytes().into())
}

fn decrypt(value: &str, key: &[u8; 32], mac: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
    let parts: Vec<_> = value
        .strip_prefix("2.")
        .context(INVALID_BITWARDEN)?
        .split('|')
        .collect();
    let [iv, data, tag] = parts[..] else {
        bail!(INVALID_BITWARDEN)
    };
    let decode = |part: &str| {
        STANDARD
            .decode(part)
            .map_err(|_| anyhow::anyhow!(INVALID_BITWARDEN))
    };
    let (iv, mut data, tag) = (decode(iv)?, Zeroizing::new(decode(data)?), decode(tag)?);
    ensure!(iv.len() == 16, INVALID_BITWARDEN);
    let mut check = Hmac::<Sha256>::new_from_slice(mac).expect("HMAC accepts any key length");
    check.update(&iv);
    check.update(&data);
    check
        .verify_slice(&tag)
        .map_err(|_| anyhow::anyhow!(DECRYPT_FAILED))?;
    let length = cbc::Decryptor::<Aes256>::new_from_slices(key, &iv)
        .map_err(|_| anyhow::anyhow!(INVALID_BITWARDEN))?
        .decrypt_padded_mut::<Pkcs7>(&mut data)
        .map_err(|_| anyhow::anyhow!(DECRYPT_FAILED))?
        .len();
    data.truncate(length);
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migration::{self, Parsed};
    use ::keepass::{
        Database, DatabaseKey,
        config::KdfConfig,
        db::{GroupMut, fields},
    };
    use cbc::cipher::BlockEncryptMut;
    use serde_json::json;
    use std::time::Instant;

    fn error(result: Result<Parsed>) -> String {
        result.err().expect("import must fail").to_string()
    }

    fn encrypted_bitwarden(password: &str, mut root: Value) -> Vec<u8> {
        let plain = serde_json::to_vec(&json!({"encrypted":false,"folders":[{"id":"f","name":"Work"}],"items":[
            {"type":1,"name":"Encrypted login","folderId":"f","login":{"username":"alice","password":"fixture-secret","totp":"JBSWY3DPEHPK3PXP","uris":[{"uri":"https://example.com","match":0}]}},
            {"type":2,"name":"Encrypted note","notes":"fixture note"}
        ]}))
        .unwrap();
        root["encrypted"] = true.into();
        root["passwordProtected"] = true.into();
        root["salt"] = "fixture-salt".into();
        let mut master = [0u8; 32];
        if root["kdfType"] == 0 {
            ring::pbkdf2::derive(
                ring::pbkdf2::PBKDF2_HMAC_SHA256,
                NonZeroU32::new(root["kdfIterations"].as_u64().unwrap() as u32).unwrap(),
                b"fixture-salt",
                password.as_bytes(),
                &mut master,
            );
        } else {
            let params = Params::new(
                root["kdfMemory"].as_u64().unwrap() as u32 * 1024,
                root["kdfIterations"].as_u64().unwrap() as u32,
                root["kdfParallelism"].as_u64().unwrap() as u32,
                Some(32),
            )
            .unwrap();
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into(
                    password.as_bytes(),
                    &Sha256::digest(b"fixture-salt"),
                    &mut master,
                )
                .unwrap();
        }
        let stretch = |info: &[u8]| {
            let mut hmac = Hmac::<Sha256>::new_from_slice(&master).unwrap();
            hmac.update(info);
            hmac.update(&[1]);
            hmac.finalize().into_bytes()
        };
        let iv = [9u8; 16];
        let mut data = plain.clone();
        data.resize(plain.len() + 16, 0);
        let length = cbc::Encryptor::<Aes256>::new_from_slices(&stretch(b"enc"), &iv)
            .unwrap()
            .encrypt_padded_mut::<Pkcs7>(&mut data, plain.len())
            .unwrap()
            .len();
        data.truncate(length);
        let mut hmac = Hmac::<Sha256>::new_from_slice(&stretch(b"mac")).unwrap();
        hmac.update(&iv);
        hmac.update(&data);
        let tag = hmac.finalize().into_bytes();
        root["data"] = format!(
            "2.{}|{}|{}",
            STANDARD.encode(iv),
            STANDARD.encode(&data),
            STANDARD.encode(tag)
        )
        .into();
        serde_json::to_vec(&root).unwrap()
    }

    #[test]
    fn bitwarden_encrypted_exports_need_the_right_password() {
        for kdf in [
            json!({"kdfType":0,"kdfIterations":1000}),
            json!({"kdfType":1,"kdfIterations":1,"kdfMemory":1,"kdfParallelism":1}),
        ] {
            let export = encrypted_bitwarden("correct horse", kdf);
            let parsed =
                migration::parse_with_password(&export, "bitwarden", Some("correct horse"))
                    .unwrap();
            assert_eq!(parsed.preview.total, 2);
            let (login, secrets) = &parsed.entries[0];
            assert_eq!(login.item_type, "login");
            assert_eq!(login.folder, "Work");
            assert_eq!(secrets.get("username"), Some("alice"));
            assert_eq!(secrets.get("password"), Some("fixture-secret"));
            assert_eq!(secrets.get("totp"), Some("JBSWY3DPEHPK3PXP"));
            assert_eq!(parsed.entries[1].1.get("secureNote"), Some("fixture note"));

            let wrong = migration::parse_with_password(&export, "bitwarden", Some("wrong"));
            assert_eq!(error(wrong), DECRYPT_FAILED);
            assert_eq!(error(migration::parse(&export, "bitwarden")), PASSWORD_REQUIRED);
            let empty = migration::parse_with_password(&export, "bitwarden", Some(""));
            assert_eq!(error(empty), PASSWORD_REQUIRED);

            let mut tampered: Value = serde_json::from_slice(&export).unwrap();
            let data = tampered["data"].as_str().unwrap().replacen("|", "|AAAA", 1);
            tampered["data"] = data.into();
            let tampered = serde_json::to_vec(&tampered).unwrap();
            let result =
                migration::parse_with_password(&tampered, "bitwarden", Some("correct horse"));
            assert_eq!(error(result), DECRYPT_FAILED);
        }
        let restricted = br#"{"encrypted":true,"encKeyValidation_DO_NOT_EDIT":"2.a|b|c","data":"2.a|b|c"}"#;
        let result = migration::parse_with_password(restricted, "bitwarden", Some("pw"));
        assert!(error(result).contains("account-restricted"));
    }

    #[test]
    fn crafted_kdf_costs_are_rejected_before_key_derivation() {
        let started = Instant::now();
        for kdf in [
            json!({"kdfType":0,"kdfIterations":4_000_000_000u64}),
            json!({"kdfType":1,"kdfIterations":3,"kdfMemory":1_048_576,"kdfParallelism":4}),
            json!({"kdfType":1,"kdfIterations":1_000,"kdfMemory":64,"kdfParallelism":4}),
            json!({"kdfType":1,"kdfIterations":3,"kdfMemory":64,"kdfParallelism":4096}),
        ] {
            let mut root = kdf;
            root["encrypted"] = true.into();
            root["passwordProtected"] = true.into();
            root["salt"] = "fixture-salt".into();
            root["data"] = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AA==".into();
            let bytes = serde_json::to_vec(&root).unwrap();
            let result = migration::parse_with_password(&bytes, "bitwarden", Some("pw"));
            assert_eq!(error(result), KDF_TOO_COSTLY);
        }

        let dictionary = |entries: &[(u8, &str, u64)]| {
            let mut data = vec![0, 1];
            for (kind, key, value) in entries {
                let width = if *kind == 0x04 { 4 } else { 8 };
                data.push(*kind);
                data.extend((key.len() as u32).to_le_bytes());
                data.extend(key.as_bytes());
                data.extend((width as u32).to_le_bytes());
                data.extend(&value.to_le_bytes()[..width]);
            }
            data.push(0);
            data
        };
        let kdbx4 = |parameters: Vec<u8>| {
            let mut file = vec![0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 1, 0, 4, 0];
            file.push(11);
            file.extend((parameters.len() as u32).to_le_bytes());
            file.extend(parameters);
            file.extend([0, 0, 0, 0, 0]);
            file
        };
        for parameters in [
            dictionary(&[(0x05, "M", 4 << 30), (0x05, "I", 2), (0x04, "P", 2)]),
            dictionary(&[(0x05, "M", 64 << 20), (0x05, "I", 100), (0x04, "P", 2)]),
            dictionary(&[(0x05, "M", 1 << 20), (0x05, "I", 1_000), (0x04, "P", 2)]),
            dictionary(&[(0x05, "M", 1 << 20), (0x05, "I", 2), (0x04, "P", 64)]),
            dictionary(&[(0x05, "R", 1 << 40)]),
        ] {
            let result = migration::parse_with_password(&kdbx4(parameters), "keepass", Some("pw"));
            assert_eq!(error(result), KDF_TOO_COSTLY);
        }
        let mut kdbx3 = vec![0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 1, 0, 3, 0];
        kdbx3.extend([6, 8, 0]);
        kdbx3.extend((1u64 << 40).to_le_bytes());
        kdbx3.extend([0, 0, 0]);
        let result = migration::parse_with_password(&kdbx3, "keepass", Some("pw"));
        assert_eq!(error(result), KDF_TOO_COSTLY);
        let short = [0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 1, 0, 3, 0, 6, 1, 0, 9];
        let result = migration::parse_with_password(&short, "keepass", Some("pw"));
        assert_eq!(error(result), INVALID_KDBX);
        assert!(started.elapsed().as_secs() < 2);
    }

    fn kdbx_fixture(password: &str) -> Vec<u8> {
        let mut db = Database::new();
        if let KdfConfig::Argon2 { iterations, .. } = &mut db.config.kdf_config {
            *iterations = 2;
        }
        db.root_mut().name = "Fixtures".into();
        db.root_mut().add_group().edit(|work: &mut GroupMut<'_>| {
            work.name = "Work".into();
            work.add_entry().edit(|entry| {
                entry.set_unprotected(fields::TITLE, "Mail");
                entry.set_unprotected(fields::USERNAME, "alice");
                entry.set_protected(fields::PASSWORD, "fixture-secret");
                entry.set_unprotected(fields::URL, "https://mail.example.test/login");
                entry.set_protected(fields::OTP, "otpauth://totp/Mail?secret=JBSWY3DPEHPK3PXP");
            });
        });
        db.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "Note");
            entry.set_protected(fields::NOTES, "fixture note");
        });
        let recycle = db
            .root_mut()
            .add_group()
            .edit(|bin: &mut GroupMut<'_>| {
                bin.name = "Recycle Bin".into();
                bin.add_entry()
                    .edit(|entry| entry.set_unprotected(fields::TITLE, "Deleted"));
            })
            .id();
        db.meta.recyclebin_enabled = Some(true);
        db.meta.recyclebin_uuid = Some(recycle.uuid());
        let mut file = Vec::new();
        db.save(&mut file, DatabaseKey::new().with_password(password))
            .unwrap();
        file
    }

    #[test]
    fn kdbx_imports_folders_secrets_and_totp_with_the_right_password() {
        let file = kdbx_fixture("correct horse");
        let parsed =
            migration::parse_with_password(&file, "keepass", Some("correct horse")).unwrap();
        assert_eq!(parsed.preview.total, 2);
        assert_eq!(parsed.preview.skipped_deleted, 1);
        let (login, secrets) = parsed
            .entries
            .iter()
            .find(|(item, _)| item.name == "Mail")
            .unwrap();
        assert_eq!(login.item_type, "login");
        assert_eq!(login.folder, "Fixtures / Work");
        let kinds: Vec<_> = login.modules.iter().map(|m| m.kind.as_str()).collect();
        for kind in ["username", "password", "totp", "url"] {
            assert!(kinds.contains(&kind), "missing {kind} module");
        }
        assert_eq!(secrets.get("username"), Some("alice"));
        assert_eq!(secrets.get("password"), Some("fixture-secret"));
        assert!(secrets.get("totp").unwrap().contains("JBSWY3DPEHPK3PXP"));
        let (note, secrets) = parsed
            .entries
            .iter()
            .find(|(item, _)| item.name == "Note")
            .unwrap();
        assert_eq!(note.item_type, "secureNote");
        assert_eq!(note.folder, "Fixtures");
        assert_eq!(secrets.get("secureNote"), Some("fixture note"));

        let wrong = migration::parse_with_password(&file, "keepass", Some("wrong"));
        assert_eq!(error(wrong), DECRYPT_FAILED);
        assert_eq!(error(migration::parse(&file, "keepass")), PASSWORD_REQUIRED);
    }
}
