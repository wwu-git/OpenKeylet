pub mod key_location;

use crate::model::{OwnerPinVerifier, SecretEnvelope};
use anyhow::{Context, Result, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use chacha20poly1305::{
    Key, XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use serde::{Serialize, de::DeserializeOwned};
use key_location::{KeyLocations, KeyPlace};
use std::{
    fs,
    path::{Path, PathBuf},
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const SECRET_AAD: &[u8] = b"mcp-vault/secret/v2";

pub fn create_owner_pin_verifier(pin: &str) -> Result<OwnerPinVerifier> {
    validate_owner_pin(pin)?;
    let mut salt = [0_u8; 16];
    getrandom::fill(&mut salt)
        .map_err(|error| anyhow::anyhow!("Unable to generate PIN salt:{error}"))?;
    let hash = derive_owner_pin_hash(pin, &salt)?;
    Ok(OwnerPinVerifier {
        version: 1,
        salt: STANDARD_NO_PAD.encode(salt),
        hash: STANDARD_NO_PAD.encode(hash),
    })
}

pub fn verify_owner_pin(pin: &str, verifier: &OwnerPinVerifier) -> Result<bool> {
    validate_owner_pin(pin)?;
    if verifier.version != 1 {
        bail!("Unsupported PIN version");
    }
    let salt = STANDARD_NO_PAD
        .decode(&verifier.salt)
        .context("Invalid PIN salt")?;
    let expected = STANDARD_NO_PAD
        .decode(&verifier.hash)
        .context("Invalid PIN hash")?;
    let actual = derive_owner_pin_hash(pin, &salt)?;
    Ok(expected.len() == actual.len() && expected.ct_eq(actual.as_slice()).into())
}

fn validate_owner_pin(pin: &str) -> Result<()> {
    if pin.len() != 6 || !pin.bytes().all(|byte| byte.is_ascii_digit()) {
        bail!("PIN must contain six digits");
    }
    Ok(())
}

fn derive_owner_pin_hash(pin: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let params = Params::new(19_456, 2, 1, Some(32))
        .map_err(|error| anyhow::anyhow!("Invalid Argon2 parameters:{error}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut hash = [0_u8; 32];
    argon2
        .hash_password_into(pin.as_bytes(), salt, &mut hash)
        .map_err(|error| anyhow::anyhow!("Unable to verify PIN:{error}"))?;
    Ok(hash)
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterKey {
    bytes: [u8; 32],
    #[zeroize(skip)]
    place: KeyPlace,
    #[zeroize(skip)]
    key_file: Option<PathBuf>,
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MasterKey")
            .field("bytes", &"[REDACTED]")
            .field("place", &self.place)
            .field("key_file", &self.key_file)
            .finish()
    }
}

impl MasterKey {
    /// Loads the vault key; `key_location` documents where it is looked for,
    /// how `probes` (envelopes from the existing `vault.json`) decide between
    /// candidates, and when a key is created or moved.
    pub fn load_or_create(
        locations: &KeyLocations,
        vault_exists: bool,
        probes: &[&SecretEnvelope],
    ) -> Result<Self> {
        key_location::load_or_create(locations, vault_exists, probes)
    }

    pub fn place(&self) -> KeyPlace {
        self.place
    }

    /// The key file in use, or `None` when the key came from an OS key store.
    pub fn key_file(&self) -> Option<&Path> {
        self.key_file.as_deref()
    }

    #[cfg(target_os = "macos")]
    pub fn migrate_legacy_macos_key(data_dir: &Path) -> Result<bool> {
        let explicit = crate::storage::uses_explicit_data_dir(data_dir);
        let locations = KeyLocations::for_data_dir(data_dir, explicit)?;
        key_location::import_legacy_key(&locations, || {
            let entry = keyring::Entry::new("mcp-vault", "master-key-v2")
                .context("Unable to access the legacy macOS Keychain item")?;
            let encoded = Zeroizing::new(
                entry
                    .get_password()
                    .context("Not authorized to read the legacy macOS Keychain master key")?,
            );
            decode_key(&encoded)
        })
    }

    pub fn encrypt<T: Serialize>(&self, value: &T) -> Result<SecretEnvelope> {
        let bytes =
            Zeroizing::new(serde_json::to_vec(value).context("Unable to serialize secret")?);
        encrypt_bytes(&self.bytes, &bytes, SECRET_AAD)
    }

    pub fn decrypt<T: DeserializeOwned>(&self, envelope: &SecretEnvelope) -> Result<T> {
        let plain = Zeroizing::new(decrypt_bytes(&self.bytes, envelope, SECRET_AAD)?);
        serde_json::from_slice(&plain).context("Invalid secret content format")
    }
}

fn decode_key(encoded: &str) -> Result<[u8; 32]> {
    let decoded = STANDARD_NO_PAD
        .decode(encoded)
        .context("Invalid master key format")?;
    decoded
        .try_into()
        .map_err(|_| anyhow::anyhow!("Invalid master key length"))
}

#[cfg(target_os = "macos")]
fn load_legacy_macos_key_without_ui() -> Option<[u8; 32]> {
    use security_framework::os::macos::keychain::SecKeychain;

    let _interaction_lock = SecKeychain::disable_user_interaction().ok()?;
    let entry = keyring::Entry::new("mcp-vault", "master-key-v2").ok()?;
    let encoded = entry.get_password().ok()?;
    decode_key(&encoded).ok()
}

pub fn encrypt_bytes(key: &[u8; 32], bytes: &[u8], aad: &[u8]) -> Result<SecretEnvelope> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let mut nonce = [0_u8; 24];
    getrandom::fill(&mut nonce)
        .map_err(|error| anyhow::anyhow!("Unable to generate encryption nonce:{error}"))?;
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: bytes, aad })
        .map_err(|_| anyhow::anyhow!("Secret encryption failed"))?;
    Ok(SecretEnvelope {
        version: 1,
        nonce: STANDARD_NO_PAD.encode(nonce),
        ciphertext: STANDARD_NO_PAD.encode(ciphertext),
    })
}

pub fn decrypt_bytes(key: &[u8; 32], envelope: &SecretEnvelope, aad: &[u8]) -> Result<Vec<u8>> {
    if envelope.version != 1 {
        bail!("Unsupported ciphertext version");
    }
    let nonce = STANDARD_NO_PAD
        .decode(&envelope.nonce)
        .context("Invalid ciphertext nonce")?;
    if nonce.len() != 24 {
        bail!("Invalid ciphertext nonce length");
    }
    let ciphertext = STANDARD_NO_PAD
        .decode(&envelope.ciphertext)
        .context("Invalid ciphertext content")?;
    XChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("Ciphertext verification failed or incorrect key"))
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        use std::{fs::OpenOptions, io::Write};
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .context("Unable to create local permissions key file")?;
        file.write_all(bytes)
            .context("Unable to write local permissions key file")?;
        file.sync_all()
            .context("Unable to sync local permissions key file")?;
    }
    // A key file that already exists may be the only copy of a key, so it is
    // never truncated or replaced.
    #[cfg(not(unix))]
    {
        use std::{fs::OpenOptions, io::Write};
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
            .context("Unable to create local permissions key file")?;
        harden_private_file(path)?;
        file.write_all(bytes)
            .context("Unable to write local permissions key file")?;
        file.sync_all()
            .context("Unable to sync local permissions key file")?;
    }
    Ok(())
}

fn prepare_private_directory(path: &Path) -> Result<()> {
    fs::create_dir_all(path).context("Unable to create vault directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .context("Unable to tighten vault directory permissions")?;
    }
    Ok(())
}

pub(crate) fn harden_private_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .context("Unable to tighten local permissions key file permissions")?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use key_location::SystemKeySlot;
    use tempfile::tempdir;

    struct LegacyKeychain(Option<[u8; 32]>);

    impl SystemKeySlot for LegacyKeychain {
        fn read(&self) -> Option<[u8; 32]> {
            self.0
        }

        fn store(&self, _key: &[u8; 32]) -> bool {
            false
        }
    }

    /// A self-contained data directory, with an optional legacy keychain key.
    fn load_or_create_file_key(
        data_dir: &Path,
        vault_exists: bool,
        legacy_key: Option<[u8; 32]>,
    ) -> Result<MasterKey> {
        let locations = KeyLocations::new(
            data_dir,
            data_dir.join("master.key"),
            KeyPlace::FileInsideDataDir,
        )
        .with_legacy_keychain(LegacyKeychain(legacy_key));
        MasterKey::load_or_create(&locations, vault_exists, &[])
    }

    #[test]
    fn secret_roundtrip_and_tamper_detection() {
        let key = [7_u8; 32];
        let envelope = encrypt_bytes(&key, b"hidden", SECRET_AAD).unwrap();
        assert_eq!(
            decrypt_bytes(&key, &envelope, SECRET_AAD).unwrap(),
            b"hidden"
        );
        let mut tampered = envelope;
        tampered.ciphertext.push('A');
        assert!(decrypt_bytes(&key, &tampered, SECRET_AAD).is_err());
    }

    #[test]
    fn owner_pin_verifier_accepts_only_the_configured_six_digits() {
        let verifier = create_owner_pin_verifier("123456").unwrap();
        assert!(verify_owner_pin("123456", &verifier).unwrap());
        assert!(!verify_owner_pin("654321", &verifier).unwrap());
        assert!(create_owner_pin_verifier("12345").is_err());
        assert!(!verifier.hash.contains("123456"));
    }

    #[test]
    fn existing_vault_without_master_key_is_rejected() {
        let directory = tempdir().unwrap();
        let result = load_or_create_file_key(directory.path(), true, None);
        assert!(result.is_err());
        assert!(!directory.path().join("master.key").exists());
    }

    #[test]
    fn file_key_is_created_and_reused() {
        let directory = tempdir().unwrap();
        let first = load_or_create_file_key(directory.path(), false, None).unwrap();
        let envelope = first.encrypt(&"kept secret").unwrap();
        drop(first);

        let second = load_or_create_file_key(directory.path(), true, None).unwrap();
        assert_eq!(second.place(), KeyPlace::FileInsideDataDir);
        assert_eq!(second.decrypt::<String>(&envelope).unwrap(), "kept secret");
    }

    #[test]
    fn legacy_key_is_migrated_to_private_file() {
        let directory = tempdir().unwrap();
        let legacy_key = [42_u8; 32];
        let migrated =
            load_or_create_file_key(directory.path(), true, Some(legacy_key)).unwrap();
        let envelope = migrated.encrypt(&"migrated secret").unwrap();
        drop(migrated);

        let reopened = load_or_create_file_key(directory.path(), true, None).unwrap();
        assert_eq!(
            reopened.decrypt::<String>(&envelope).unwrap(),
            "migrated secret"
        );
    }

    #[cfg(unix)]
    #[test]
    fn private_storage_permissions_are_restricted() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempdir().unwrap();
        load_or_create_file_key(directory.path(), false, None).unwrap();
        let directory_mode = fs::metadata(directory.path()).unwrap().permissions().mode() & 0o777;
        let key_mode = fs::metadata(directory.path().join("master.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(directory_mode, 0o700);
        assert_eq!(key_mode, 0o600);
    }
}
