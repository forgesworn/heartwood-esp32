// Encrypted keyfile read/write for Soft mode.
//
// Keys are stored on disk as an Argon2id-derived XChaCha20-Poly1305
// ciphertext envelope. The plaintext is a JSON-serialised `Keystore`.
// Atomic writes (write-to-tmp, fsync, rename) prevent partial-write
// corruption on power loss.

use std::fs;
use std::io::Write;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use heartwood_common::hex::parse_key_hex;
use heartwood_common::policy::{key_hex, slot_authorizes_key, ConnectSlot};
use serde_json::Value;

// ---------------------------------------------------------------------------
// KDF constants
// ---------------------------------------------------------------------------

pub const DEFAULT_M_COST: u32 = 65_536; // 64 MiB
pub const DEFAULT_T_COST: u32 = 3;
pub const DEFAULT_P_COST: u32 = 1;

const SALT_LEN: usize = 32;
const NONCE_LEN: usize = 24;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// Serialised to disk as JSON. Contains all parameters needed to re-derive
/// the encryption key and decrypt the keystore.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeystoreEnvelope {
    pub version: u32,
    pub kdf: String,
    pub argon2_m_cost: u32,
    pub argon2_t_cost: u32,
    pub argon2_p_cost: u32,
    /// 32-byte random salt, base64-encoded.
    pub salt: String,
    /// 24-byte random nonce, base64-encoded.
    pub nonce: String,
    /// Encrypted keystore JSON, base64-encoded.
    pub ciphertext: String,
}

/// In-memory keystore, held after unlock.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Keystore {
    pub masters: Vec<SoftMaster>,
}

/// A single master identity held in Soft mode.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "StoredSoftMaster")]
pub struct SoftMaster {
    pub slot: u8,
    pub label: String,
    /// 64 hex chars (32-byte secret key). Scrubbed on drop (see below) so
    /// locking the backend actually removes master secrets from the heap.
    pub secret_key: String,
    /// Always "soft" for this backend.
    pub mode: String,
    pub connection_slots: Vec<ConnectSlot>,
}

impl Drop for SoftMaster {
    fn drop(&mut self) {
        self.secret_key.zeroize();
    }
}

/// A master as the keyfile holds it, before its pairings are read one at a
/// time ([`read_connection_slots`]).
#[derive(Deserialize)]
struct StoredSoftMaster {
    slot: u8,
    label: String,
    secret_key: String,
    mode: String,
    connection_slots: Vec<Value>,
}

impl Drop for StoredSoftMaster {
    fn drop(&mut self) {
        self.secret_key.zeroize();
    }
}

impl TryFrom<StoredSoftMaster> for SoftMaster {
    type Error = String;

    fn try_from(mut stored: StoredSoftMaster) -> Result<Self, String> {
        let connection_slots = read_connection_slots(stored.slot, &stored.connection_slots)?;
        Ok(SoftMaster {
            slot: stored.slot,
            label: std::mem::take(&mut stored.label),
            secret_key: std::mem::take(&mut stored.secret_key),
            mode: std::mem::take(&mut stored.mode),
            connection_slots,
        })
    }
}

/// A master's pairings as the keyfile holds them, read one slot at a time.
///
/// A slot holds its secret and client keys as bytes, so a secret or key that
/// is not lowercase 64-hex no longer reads. Soft's backup import used to copy
/// a backup's slots in unchecked, so a keyfile can hold such a legacy-shape
/// slot; refusing the keyfile would lock every master out. That slot alone is
/// dropped, with a warning naming the master and slot index (never a secret
/// or key), and any client key it shared with another slot of this master is
/// removed from that slot as well, as the firmware treats a key two slots
/// claim (`remove_ambiguous_pubkeys`). Dropping therefore only ever removes
/// authority. A slot that fails to read for any other reason, or an extended
/// (`g4`) slot, whose keys were always checked, fails the unlock as before.
/// The drop reaches the keyfile at the next save.
pub(crate) fn read_connection_slots(master: u8, stored: &[Value]) -> Result<Vec<ConnectSlot>, String> {
    let mut slots = Vec::with_capacity(stored.len());
    let mut shared: Vec<[u8; 32]> = Vec::new();
    for value in stored {
        match ConnectSlot::deserialize(value) {
            Ok(slot) => slots.push(slot),
            Err(e) => match malformed_keys_only(value) {
                Some(keys) => {
                    let index = value.get("slot_index").and_then(Value::as_u64);
                    log::warn!(
                        "Soft unlock: master {master}: pairing slot {} dropped: its secret or a client key \
                         is not lowercase 64-hex",
                        index.map_or_else(|| "?".to_string(), |i| i.to_string()),
                    );
                    shared.extend(keys);
                }
                None => return Err(format!("connection slot: {e}")),
            },
        }
    }
    for key in &shared {
        for slot in slots.iter_mut().filter(|s| slot_authorizes_key(s, key)) {
            log::warn!(
                "Soft unlock: master {master}: a client key of a dropped slot is also removed from slot {}",
                slot.slot_index
            );
            if slot.current_pubkey.as_ref() == Some(key) {
                slot.current_pubkey = None;
            }
            slot.authorized_pubkeys.retain(|k| k != key);
            if let Some(grants) = &mut slot.client_grants {
                let _ = grants.remove_client(key);
            }
        }
    }
    Ok(slots)
}

/// For a legacy-shape slot that fails to read only because its secret or a
/// client key is not lowercase 64-hex: the keys it held that do parse.
/// `None` for any other failure, which the caller reports as before.
fn malformed_keys_only(value: &Value) -> Option<Vec<[u8; 32]>> {
    let object = value.as_object()?;
    if object.contains_key("g4") {
        return None;
    }
    // Any valid stand-in: it only shows the slot would read with sound keys.
    let stand_in = key_hex(&[0u8; 32]);
    let mut repaired = object.clone();
    let mut malformed = false;
    let mut keys = Vec::new();
    let mut check = |field: &mut Value, keep: bool| {
        if let Value::String(text) = field {
            match parse_key_hex(text) {
                Some(key) if keep => keys.push(key),
                Some(_) => {}
                None => {
                    *text = stand_in.clone();
                    malformed = true;
                }
            }
        }
    };
    if let Some(secret) = repaired.get_mut("secret") {
        check(secret, false);
    }
    if let Some(current) = repaired.get_mut("current_pubkey") {
        check(current, true);
    }
    if let Some(Value::Array(list)) = repaired.get_mut("authorized_pubkeys") {
        for key in list {
            check(key, true);
        }
    }
    if !malformed {
        return None;
    }
    ConnectSlot::deserialize(&Value::Object(repaired)).ok()?;
    Some(keys)
}

// ---------------------------------------------------------------------------
// Internal KDF
// ---------------------------------------------------------------------------

/// Derive a 32-byte key from `passphrase` and `salt` using Argon2id.
fn derive_key(
    passphrase: &[u8],
    salt: &[u8],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(32))
        .map_err(|e| format!("argon2 params error: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, key.as_mut())
        .map_err(|e| format!("argon2 kdf error: {e}"))?;
    Ok(key)
}

// ---------------------------------------------------------------------------
// Public crypto functions
// ---------------------------------------------------------------------------

/// Encrypt a `Keystore` with a new random salt and nonce.
///
/// Returns a `KeystoreEnvelope` ready to serialise and write to disk.
pub fn encrypt_keystore(
    keystore: &Keystore,
    passphrase: &str,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<KeystoreEnvelope, String> {
    // Generate random salt and nonce.
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut salt).map_err(|e| format!("getrandom salt: {e}"))?;
    getrandom::getrandom(&mut nonce).map_err(|e| format!("getrandom nonce: {e}"))?;

    // The plaintext holds every master secret -- scrub it after use.
    let plaintext = Zeroizing::new(
        serde_json::to_vec(keystore).map_err(|e| format!("serialise keystore: {e}"))?,
    );
    seal_keystore(&plaintext, passphrase, m_cost, t_cost, p_cost, salt, nonce)
}

/// Encrypt keystore plaintext as [`encrypt_keystore`] does, from a fresh
/// salt and nonce. For tests that need a keyfile no `Keystore` can hold.
#[cfg(test)]
pub(crate) fn encrypt_keystore_plaintext(
    plaintext: &[u8],
    passphrase: &str,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<KeystoreEnvelope, String> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut salt).map_err(|e| format!("getrandom salt: {e}"))?;
    getrandom::getrandom(&mut nonce).map_err(|e| format!("getrandom nonce: {e}"))?;
    seal_keystore(plaintext, passphrase, m_cost, t_cost, p_cost, salt, nonce)
}

fn seal_keystore(
    plaintext: &[u8],
    passphrase: &str,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
) -> Result<KeystoreEnvelope, String> {
    let key = derive_key(passphrase.as_bytes(), &salt, m_cost, t_cost, p_cost)?;

    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let ciphertext = cipher
        .encrypt(nonce.as_ref().into(), plaintext)
        .map_err(|_| "encryption failed".to_string())?;

    Ok(KeystoreEnvelope {
        version: 1,
        kdf: "argon2id".to_string(),
        argon2_m_cost: m_cost,
        argon2_t_cost: t_cost,
        argon2_p_cost: p_cost,
        salt: B64.encode(salt),
        nonce: B64.encode(nonce),
        ciphertext: B64.encode(ciphertext),
    })
}

/// Decrypt a `KeystoreEnvelope` using `passphrase`.
///
/// Returns the decrypted `Keystore` and the derived key. The key is returned
/// so the caller can cache it for re-encryption without prompting for the
/// passphrase again.
pub fn decrypt_keystore(
    envelope: &KeystoreEnvelope,
    passphrase: &str,
) -> Result<(Keystore, Zeroizing<[u8; 32]>), String> {
    let salt = B64
        .decode(&envelope.salt)
        .map_err(|e| format!("base64 salt: {e}"))?;
    let nonce_bytes = B64
        .decode(&envelope.nonce)
        .map_err(|e| format!("base64 nonce: {e}"))?;
    let ciphertext = B64
        .decode(&envelope.ciphertext)
        .map_err(|e| format!("base64 ciphertext: {e}"))?;

    let key = derive_key(
        passphrase.as_bytes(),
        &salt,
        envelope.argon2_m_cost,
        envelope.argon2_t_cost,
        envelope.argon2_p_cost,
    )?;

    // chacha20poly1305 needs a fixed-size [u8; 24] nonce reference.
    if nonce_bytes.len() != NONCE_LEN {
        return Err(format!(
            "invalid nonce length: expected {NONCE_LEN}, got {}",
            nonce_bytes.len()
        ));
    }
    let nonce_arr: [u8; NONCE_LEN] = nonce_bytes.try_into().unwrap();

    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    // The plaintext holds every master secret -- scrub it after use.
    let plaintext: Zeroizing<Vec<u8>> = Zeroizing::new(
        cipher
            .decrypt(nonce_arr.as_ref().into(), ciphertext.as_slice())
            .map_err(|_| "wrong passphrase or corrupted ciphertext".to_string())?,
    );

    let keystore: Keystore = serde_json::from_slice(&plaintext)
        .map_err(|e| format!("deserialise keystore: {e}"))?;

    Ok((keystore, key))
}

/// Re-encrypt a `Keystore` with the already-derived `key`.
///
/// A fresh nonce is generated each time. The original salt is preserved so
/// the caller does not need to re-derive the key from the passphrase.
pub fn reencrypt_keystore(
    keystore: &Keystore,
    key: &[u8; 32],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    salt: &str,
) -> Result<KeystoreEnvelope, String> {
    // Fresh nonce, same salt.
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce).map_err(|e| format!("getrandom nonce: {e}"))?;

    // The plaintext holds every master secret -- scrub it after use.
    let plaintext = Zeroizing::new(
        serde_json::to_vec(keystore).map_err(|e| format!("serialise keystore: {e}"))?,
    );

    let cipher = XChaCha20Poly1305::new(key.into());
    let ciphertext = cipher
        .encrypt(nonce.as_ref().into(), plaintext.as_slice())
        .map_err(|_| "encryption failed".to_string())?;

    Ok(KeystoreEnvelope {
        version: 1,
        kdf: "argon2id".to_string(),
        argon2_m_cost: m_cost,
        argon2_t_cost: t_cost,
        argon2_p_cost: p_cost,
        salt: salt.to_string(),
        nonce: B64.encode(nonce),
        ciphertext: B64.encode(ciphertext),
    })
}

// ---------------------------------------------------------------------------
// File I/O
// ---------------------------------------------------------------------------

/// Write a `KeystoreEnvelope` to `path` atomically.
///
/// Writes to `path.tmp`, fsyncs, then renames over `path`. This prevents
/// a partial write from leaving a corrupted keyfile after power loss. The
/// tmp file is created with mode 0600 (matching api-token/vault.key): the
/// contents are encrypted, but the ciphertext and KDF parameters are
/// offline-crackable material and should not be world-readable (HD-L6).
pub fn write_envelope(path: &Path, envelope: &KeystoreEnvelope) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;

    let json =
        serde_json::to_string_pretty(envelope).map_err(|e| format!("serialise envelope: {e}"))?;

    let tmp_path = path.with_extension("tmp");

    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| format!("create tmp file: {e}"))?;
        file.write_all(json.as_bytes())
            .map_err(|e| format!("write tmp file: {e}"))?;
        file.flush().map_err(|e| format!("flush tmp file: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("fsync tmp file: {e}"))?;
    }

    fs::rename(&tmp_path, path).map_err(|e| format!("rename tmp to keyfile: {e}"))?;

    Ok(())
}

/// Read and parse a `KeystoreEnvelope` from `path`.
pub fn read_envelope(path: &Path) -> Result<KeystoreEnvelope, String> {
    let data = fs::read_to_string(path).map_err(|e| format!("read keyfile: {e}"))?;
    serde_json::from_str(&data).map_err(|e| format!("parse keyfile: {e}"))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // Low-cost Argon2 params for fast tests -- never use in production.
    const M: u32 = 256;
    const T: u32 = 1;
    const P: u32 = 1;

    fn test_keystore() -> Keystore {
        Keystore {
            masters: vec![SoftMaster {
                slot: 0,
                label: "personal".to_string(),
                secret_key: "a".repeat(64),
                mode: "soft".to_string(),
                connection_slots: vec![],
            }],
        }
    }

    fn hex(byte: u8) -> String {
        key_hex(&[byte; 32])
    }

    fn sealed(plaintext: &Value) -> KeystoreEnvelope {
        encrypt_keystore_plaintext(&serde_json::to_vec(plaintext).unwrap(), "hunter2", M, T, P).unwrap()
    }

    #[test]
    fn a_slot_with_a_malformed_key_is_dropped_at_unlock_and_nothing_else() {
        // Soft's backup import copied slots in unchecked, so a keyfile can
        // hold a legacy-shape slot whose secret or client key is not
        // lowercase 64-hex. A slot holds bytes now: that slot goes, the
        // masters and every other slot load.
        let good = serde_json::json!({
            "slot_index": 0, "label": "good", "secret": hex(0x10),
            "current_pubkey": hex(0xa1), "allowed_methods": ["get_public_key"],
            "authorized_pubkeys": [hex(0xa1)], "auto_approve": true,
        });
        let plaintext = serde_json::json!({ "masters": [
            {
                "slot": 0, "label": "personal", "secret_key": "a".repeat(64), "mode": "soft",
                "connection_slots": [
                    good,
                    // Uppercase secret; its client key 0xc3 is also slot 2's.
                    { "slot_index": 1, "label": "bad secret", "secret": "AB".repeat(32),
                      "current_pubkey": hex(0xb2), "authorized_pubkeys": [hex(0xb2), hex(0xc3)] },
                    { "slot_index": 2, "label": "shares a key", "secret": hex(0x12),
                      "current_pubkey": hex(0xc3), "authorized_pubkeys": [hex(0xc3), hex(0xc4)] },
                    // Uppercase client key.
                    { "slot_index": 3, "label": "bad key", "secret": hex(0x13),
                      "current_pubkey": hex(0xd5).to_uppercase(), "authorized_pubkeys": ["d5"] },
                ],
            },
            {
                "slot": 1, "label": "work", "secret_key": "b".repeat(64), "mode": "soft",
                "connection_slots": [good],
            },
        ]});
        let envelope = sealed(&plaintext);
        let (ks, key) = decrypt_keystore(&envelope, "hunter2").unwrap();
        assert_eq!(ks.masters.len(), 2);
        let (personal, work) = (&ks.masters[0], &ks.masters[1]);
        assert_eq!((personal.slot, personal.label.as_str()), (0, "personal"));
        assert_eq!(personal.secret_key, "a".repeat(64), "the master secret loads");
        assert_eq!(work.secret_key, "b".repeat(64));
        let indices: Vec<u8> = personal.connection_slots.iter().map(|s| s.slot_index).collect();
        assert_eq!(indices, [0, 2], "only the two malformed slots go");
        let expected_good: ConnectSlot = serde_json::from_value(good.clone()).unwrap();
        assert!(heartwood_common::pairing_record::slots_identical(&personal.connection_slots[0], &expected_good));
        assert!(heartwood_common::pairing_record::slots_identical(&work.connection_slots[0], &expected_good));
        // The key slot 1 shared with slot 2 authorises nothing now; slot 2
        // keeps its own other key and everything else.
        let shared = &personal.connection_slots[1];
        assert_eq!(shared.current_pubkey, None);
        assert_eq!(shared.authorized_pubkeys, vec![[0xc4; 32]]);
        assert_eq!(shared.secret, [0x12; 32]);
        assert_eq!(shared.label, "shares a key");
        // Saved, the keyfile no longer holds the dropped slots.
        let env = reencrypt_keystore(&ks, &key, M, T, P, &envelope.salt).unwrap();
        let (again, _) = decrypt_keystore(&env, "hunter2").unwrap();
        let indices: Vec<u8> = again.masters[0].connection_slots.iter().map(|s| s.slot_index).collect();
        assert_eq!(indices, [0, 2]);
    }

    #[test]
    fn a_full_table_of_32_round_trips_and_no_index_past_the_cap_is_written() {
        // Phase C raised the cap from 16 to 32. A Soft keyfile stores every
        // migrated slot in the extended (`g4`) shape, and the extended reader
        // refuses an index at or past the cap (after its projection hash, so
        // a well-formed slot reaches the check); a refused `g4` slot is never
        // dropped like a malformed key, it fails the unlock whole
        // (`a_slot_that_fails_for_any_other_reason_still_refuses_the_unlock`).
        // So a heartwoodd built before phase C refuses a keyfile holding any
        // slot at index 16 or more, for every master, until it is upgraded
        // again. The writer refuses an index past the cap with the same
        // words, so this heartwoodd never writes what it cannot read.
        let slots: Vec<Value> = (0..32u8)
            .map(|i| serde_json::json!({ "slot_index": i, "label": format!("app {i}"), "secret": hex(0x40 + i) }))
            .collect();
        let mut table: Vec<ConnectSlot> = serde_json::from_value(Value::Array(slots)).unwrap();
        heartwood_common::policy::migrate_client_grants(&mut table).unwrap();
        let mut ks = test_keystore();
        ks.masters[0].connection_slots = table;
        let envelope = encrypt_keystore(&ks, "hunter2", M, T, P).unwrap();
        let (again, _) = decrypt_keystore(&envelope, "hunter2").unwrap();
        let indices: Vec<u8> = again.masters[0].connection_slots.iter().map(|s| s.slot_index).collect();
        assert_eq!(indices, (0..32).collect::<Vec<u8>>());
        let stored = serde_json::to_value(&again.masters[0].connection_slots[16]).unwrap();
        assert_eq!((stored["slot_index"].as_u64(), stored.get("g4").is_some()), (Some(16), true));

        let mut past = again.masters[0].connection_slots[16].clone();
        past.slot_index = 32;
        let err = serde_json::to_value(&past).unwrap_err().to_string();
        assert!(err.contains("slot_index out of range"), "{err}");
    }

    #[test]
    fn a_slot_that_fails_for_any_other_reason_still_refuses_the_unlock() {
        for bad in [
            // A malformed key beside another fault.
            serde_json::json!({ "slot_index": 0, "label": "x", "secret": "AB".repeat(32), "allowed_kinds": "all" }),
            // An extended slot, whose keys were always checked.
            serde_json::json!({ "slot_index": 0, "label": "x", "secret": "AB".repeat(32), "g4": { "v": 1 } }),
            // No key fault at all.
            serde_json::json!({ "slot_index": "zero", "label": "x", "secret": hex(1) }),
        ] {
            let plaintext = serde_json::json!({ "masters": [{
                "slot": 0, "label": "personal", "secret_key": "a".repeat(64), "mode": "soft",
                "connection_slots": [bad],
            }]});
            let err = decrypt_keystore(&sealed(&plaintext), "hunter2").unwrap_err();
            assert!(err.contains("deserialise keystore"), "{err}");
        }
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let ks = test_keystore();
        let env = encrypt_keystore(&ks, "hunter2", M, T, P).unwrap();
        let (decrypted, _key) = decrypt_keystore(&env, "hunter2").unwrap();
        assert_eq!(decrypted.masters.len(), 1);
        let m = &decrypted.masters[0];
        assert_eq!(m.slot, 0);
        assert_eq!(m.label, "personal");
        assert_eq!(m.secret_key, "a".repeat(64));
        assert_eq!(m.mode, "soft");
    }

    #[test]
    fn wrong_passphrase_fails() {
        let ks = test_keystore();
        let env = encrypt_keystore(&ks, "correct", M, T, P).unwrap();
        let err = decrypt_keystore(&env, "wrong").unwrap_err();
        assert!(
            err.contains("wrong passphrase"),
            "expected 'wrong passphrase' in error, got: {err}"
        );
    }

    #[test]
    fn reencrypt_produces_different_ciphertext() {
        let ks = test_keystore();
        let env1 = encrypt_keystore(&ks, "pass", M, T, P).unwrap();
        let (ks2, key) = decrypt_keystore(&env1, "pass").unwrap();

        let env2 = reencrypt_keystore(&ks2, &key, M, T, P, &env1.salt).unwrap();

        // Different ciphertext and nonce due to fresh random nonce.
        assert_ne!(env2.ciphertext, env1.ciphertext);
        assert_ne!(env2.nonce, env1.nonce);
        // Salt is preserved.
        assert_eq!(env2.salt, env1.salt);

        // Re-encrypted envelope must decrypt correctly.
        let (ks3, _) = decrypt_keystore(&env2, "pass").unwrap();
        assert_eq!(ks3.masters.len(), ks2.masters.len());
        assert_eq!(ks3.masters[0].label, ks2.masters[0].label);
    }

    #[test]
    fn envelope_serde_roundtrip() {
        let ks = test_keystore();
        let env = encrypt_keystore(&ks, "pass", M, T, P).unwrap();
        let json = serde_json::to_string(&env).unwrap();
        let env2: KeystoreEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(env2.version, env.version);
        assert_eq!(env2.kdf, env.kdf);
        assert_eq!(env2.salt, env.salt);
        assert_eq!(env2.nonce, env.nonce);
        assert_eq!(env2.ciphertext, env.ciphertext);
    }

    #[test]
    fn atomic_write_and_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keystore.json");

        let ks = test_keystore();
        let env = encrypt_keystore(&ks, "pass", M, T, P).unwrap();

        write_envelope(&path, &env).unwrap();

        // File must exist, .tmp must be gone.
        assert!(path.exists());
        let tmp = path.with_extension("tmp");
        assert!(!tmp.exists());

        // Read back and decrypt.
        let env2 = read_envelope(&path).unwrap();
        let (ks2, _) = decrypt_keystore(&env2, "pass").unwrap();
        assert_eq!(ks2.masters[0].label, "personal");
    }

    #[test]
    fn written_keyfile_is_mode_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keystore.json");

        let ks = test_keystore();
        let env = encrypt_keystore(&ks, "pass", M, T, P).unwrap();
        write_envelope(&path, &env).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn empty_keystore_roundtrip() {
        let ks = Keystore { masters: vec![] };
        let env = encrypt_keystore(&ks, "empty", M, T, P).unwrap();
        let (decrypted, _) = decrypt_keystore(&env, "empty").unwrap();
        assert!(decrypted.masters.is_empty());
    }

    #[test]
    fn multiple_masters_roundtrip() {
        let ks = Keystore {
            masters: vec![
                SoftMaster {
                    slot: 0,
                    label: "personal".to_string(),
                    secret_key: "0".repeat(64),
                    mode: "soft".to_string(),
                    connection_slots: vec![],
                },
                SoftMaster {
                    slot: 1,
                    label: "work".to_string(),
                    secret_key: "1".repeat(64),
                    mode: "soft".to_string(),
                    connection_slots: vec![],
                },
            ],
        };
        let env = encrypt_keystore(&ks, "multi", M, T, P).unwrap();
        let (decrypted, _) = decrypt_keystore(&env, "multi").unwrap();
        assert_eq!(decrypted.masters.len(), 2);
        assert_eq!(decrypted.masters[0].slot, 0);
        assert_eq!(decrypted.masters[0].label, "personal");
        assert_eq!(decrypted.masters[1].slot, 1);
        assert_eq!(decrypted.masters[1].label, "work");
    }
}
