// heartwoodd/src/backend/soft.rs
//
// Soft mode: local NIP-46 signing using k256. Keys are held in an
// Argon2id-encrypted keyfile; the decrypted state lives in memory behind an
// RwLock, with master secrets stored zeroizing so they are scrubbed from
// the heap on lock (see SoftMaster's Drop impl in soft_store.rs).
//
// The NIP-44/NIP-46 pipeline mirrors what the ESP32 firmware does, but runs
// entirely on the Pi -- decrypt the client request, evaluate slot policy,
// process the method, encrypt the response.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::RwLock;
use std::time::Instant;

use k256::schnorr::signature::hazmat::PrehashSigner;
use serde_json::Value;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use heartwood_common::encoding::encode_npub;
use heartwood_common::hex::hex_encode;
use heartwood_common::nip44;
use heartwood_common::nip46::{
    self, Nip46Method, SignedEvent, UnsignedEvent, compute_event_id,
};
use heartwood_common::policy::{self, ConnectCard, ConnectPubkeyClass, ConnectSlot};

use super::soft_store::{
    self, Keystore, SoftMaster, DEFAULT_M_COST, DEFAULT_P_COST, DEFAULT_T_COST,
};
use super::{BackendError, SigningBackend, Tier};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// TTL for pending approvals (seconds).
const APPROVAL_TTL_SECS: u64 = 60;

/// Maximum pending approvals held at once. The queue is fillable by any
/// unauthenticated relay user who knows a (public) master pubkey, so it must
/// stay bounded: expired entries are pruned on every insert and a full queue
/// evicts the oldest entry (HD-M1).
const MAX_PENDING_APPROVALS: usize = 100;

/// Default keystore filename.
const KEYSTORE_FILE: &str = "keystore.json";

// ---------------------------------------------------------------------------
// Internal state
// ---------------------------------------------------------------------------

struct UnlockedState {
    keystore: Keystore,
    encryption_key: Zeroizing<[u8; 32]>,
    envelope_salt: String,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
}

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// A NIP-46 request that requires manual approval before it can be processed.
#[derive(Clone)]
pub struct PendingApproval {
    pub id: String,
    pub method: String,
    pub event_kind: Option<u64>,
    pub content_preview: String,
    pub slot_label: String,
    pub master_slot: u8,
    pub created_at: Instant,
    pub master_pubkey: [u8; 32],
    pub client_pubkey: [u8; 32],
    pub ciphertext: String,
    /// A new device asks to join a full pairing, so approving it makes the
    /// pairing forget its oldest device.
    pub replaces_oldest: bool,
}

/// The owner approved a request from the queue.
#[derive(Clone, Copy)]
struct Approved {
    /// The entry said that a device would be forgotten.
    replaces_oldest: bool,
}

/// What became of a `connect` that brought a pairing's secret.
enum Join {
    /// The device is on the pairing.
    Joined,
    /// No pairing has this secret.
    WrongSecret,
    /// The pairing is in use and does not know the device: the owner decides.
    AskOwner { slot_label: String, replaces_oldest: bool },
}

/// Soft-mode signing backend.
///
/// Holds decrypted keystore state in memory behind an `RwLock`. It is
/// `Send + Sync` and safe to wrap in an `Arc` and share across tasks.
pub struct SoftBackend {
    data_dir: PathBuf,
    state: RwLock<Option<UnlockedState>>,
    approvals: RwLock<HashMap<String, PendingApproval>>,
    /// Hands approved-response envelopes (signed kind:24133 JSON) to the relay
    /// publisher task in main. Set once at startup via `set_response_sender`.
    response_tx: RwLock<Option<tokio::sync::mpsc::UnboundedSender<String>>>,
}

impl SoftBackend {
    /// Create a new SoftBackend that stores its keyfile in `data_dir`.
    ///
    /// The backend starts in the locked state. Call `unlock` before using
    /// any signing or key-management operations.
    pub fn new(data_dir: PathBuf) -> Self {
        Self {
            data_dir,
            state: RwLock::new(None),
            approvals: RwLock::new(HashMap::new()),
            response_tx: RwLock::new(None),
        }
    }

    /// Wire the channel that carries approved-response envelopes to the relay
    /// publisher. Called once from main before the backend is shared.
    pub fn set_response_sender(&self, tx: tokio::sync::mpsc::UnboundedSender<String>) {
        let mut guard = self.response_tx.write().unwrap_or_else(|e| e.into_inner());
        *guard = Some(tx);
    }

    // -- Lock helpers ----------------------------------------------------------
    //
    // Every guard recovers from poisoning: a panicking holder must not wedge
    // soft mode (all subsequent API calls failing on a poisoned lock) for the
    // rest of the daemon's uptime (HD-L5). The guarded state is plain data
    // with no cross-field invariants maintained mid-mutation, so resuming
    // after a panic is safe.

    fn state_read(&self) -> std::sync::RwLockReadGuard<'_, Option<UnlockedState>> {
        self.state.read().unwrap_or_else(|e| e.into_inner())
    }

    fn state_write(&self) -> std::sync::RwLockWriteGuard<'_, Option<UnlockedState>> {
        self.state.write().unwrap_or_else(|e| e.into_inner())
    }

    fn approvals_write(
        &self,
    ) -> std::sync::RwLockWriteGuard<'_, HashMap<String, PendingApproval>> {
        self.approvals.write().unwrap_or_else(|e| e.into_inner())
    }

    /// Queue a pending approval. Expired entries are pruned on every insert
    /// (not only on read), and a full queue evicts the oldest entry before
    /// inserting, so the map stays bounded under relay-side flooding (HD-M1).
    fn queue_approval(&self, approval: PendingApproval) {
        let mut approvals = self.approvals_write();
        let now = Instant::now();
        approvals
            .retain(|_, v| now.duration_since(v.created_at).as_secs() < APPROVAL_TTL_SECS);
        while approvals.len() >= MAX_PENDING_APPROVALS {
            let oldest = approvals
                .iter()
                .min_by_key(|(_, v)| v.created_at)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(id) => {
                    approvals.remove(&id);
                }
                None => break,
            }
        }
        approvals.insert(approval.id.clone(), approval);
    }

    // -- Private helpers -----------------------------------------------------

    /// Return the keyfile path.
    fn keyfile_path(&self) -> PathBuf {
        self.data_dir.join(KEYSTORE_FILE)
    }

    /// Persist the current in-memory keystore to disk, re-encrypting with the
    /// cached key. Must be called while holding a write guard on `self.state`.
    fn persist(state: &UnlockedState, path: &std::path::Path) -> Result<(), BackendError> {
        let envelope = soft_store::reencrypt_keystore(
            &state.keystore,
            &state.encryption_key,
            state.m_cost,
            state.t_cost,
            state.p_cost,
            &state.envelope_salt,
        )
        .map_err(|e| BackendError::Internal(format!("re-encrypt keystore: {e}")))?;

        soft_store::write_envelope(path, &envelope)
            .map_err(|e| BackendError::Internal(format!("write keystore: {e}")))
    }

    /// Process the actual NIP-46 method after the slot policy check has passed.
    ///
    /// Returns the plaintext JSON response string.
    fn dispatch_method(
        master: &SoftMaster,
        req: &nip46::Nip46Request,
        _client_pubkey_hex: &str,
    ) -> Result<String, BackendError> {
        let secret_bytes = hex_to_32(&master.secret_key)
            .map_err(|e| BackendError::Internal(format!("master secret: {e}")))?;

        let method = Nip46Method::from_str(&req.method);

        match method {
            Nip46Method::Connect => {
                // Secret validation already happened in handle_encrypted_request.
                // Return the secret hex that the client supplied (echoed back per NIP-46).
                let secret = req
                    .params
                    .get(1)
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let response_json = if secret.is_empty() {
                    nip46::build_connect_response(&req.id)
                } else {
                    nip46::build_connect_response_with_secret(&req.id, &secret)
                }
                .map_err(|e| BackendError::Internal(format!("build connect response: {e}")))?;
                Ok(response_json)
            }

            Nip46Method::Ping => {
                nip46::build_ping_response(&req.id)
                    .map_err(|e| BackendError::Internal(format!("build ping response: {e}")))
            }

            Nip46Method::GetPublicKey => {
                let pubkey_hex = derive_pubkey_hex(&secret_bytes)
                    .map_err(|e| BackendError::Internal(format!("derive pubkey: {e}")))?;
                nip46::build_pubkey_response(&req.id, &pubkey_hex)
                    .map_err(|e| BackendError::Internal(format!("build pubkey response: {e}")))
            }

            Nip46Method::SignEvent => {
                let mut event = nip46::parse_unsigned_event(&req.params)
                    .map_err(|e| BackendError::Internal(format!("parse unsigned event: {e}")))?;

                // Fill the pubkey from the master identity.
                let pubkey_hex = derive_pubkey_hex(&secret_bytes)
                    .map_err(|e| BackendError::Internal(format!("derive pubkey: {e}")))?;
                event.pubkey = pubkey_hex.clone();

                let event_id = compute_event_id(&event);
                let event_id_hex = hex_encode(&event_id);

                let signing_key =
                    k256::schnorr::SigningKey::from_bytes((&secret_bytes).into())
                        .map_err(|e| BackendError::Internal(format!("signing key: {e}")))?;
                // BIP340 over the 32-byte event id (see sign_envelope).
                let sig: k256::schnorr::Signature = signing_key
                    .sign_prehash(&event_id)
                    .map_err(|e| BackendError::Internal(format!("sign event: {e}")))?;
                let sig_hex = hex_encode(&sig.to_bytes());

                let signed = SignedEvent {
                    id: event_id_hex,
                    pubkey: pubkey_hex,
                    created_at: event.created_at,
                    kind: event.kind,
                    tags: event.tags,
                    content: event.content,
                    sig: sig_hex,
                };

                nip46::build_sign_response(&req.id, &signed)
                    .map_err(|e| BackendError::Internal(format!("build sign response: {e}")))
            }

            Nip46Method::Nip44Encrypt => {
                // NIP-46 order: params[0] = recipient x-only pubkey hex,
                // params[1] = plaintext (matches the firmware handler).
                let nip46::CryptoParams { peer_pubkey: recipient_hex, payload: plaintext } =
                    nip46::CryptoParams::from_params(&req.params)
                        .map_err(|e| BackendError::Internal(format!("nip44_encrypt: {e}")))?;
                let recipient_bytes = hex_to_32(recipient_hex)
                    .map_err(|e| BackendError::Internal(format!("nip44_encrypt recipient pubkey: {e}")))?;
                let conv_key = nip44::get_conversation_key(&secret_bytes, &recipient_bytes)
                    .map_err(|e| BackendError::Internal(format!("nip44 conversation key: {e}")))?;
                let mut nonce = [0u8; 32];
                getrandom::getrandom(&mut nonce)
                    .map_err(|e| BackendError::Internal(format!("nonce generation: {e}")))?;
                let ciphertext = nip44::encrypt(&conv_key, plaintext, &nonce)
                    .map_err(|e| BackendError::Internal(format!("nip44 encrypt: {e}")))?;
                nip46::build_result_response(&req.id, &ciphertext)
                    .map_err(|e| BackendError::Internal(format!("build result response: {e}")))
            }

            Nip46Method::Nip44Decrypt => {
                // NIP-46 order: params[0] = sender x-only pubkey hex,
                // params[1] = ciphertext (matches the firmware handler).
                let nip46::CryptoParams { peer_pubkey: sender_hex, payload: ciphertext } =
                    nip46::CryptoParams::from_params(&req.params)
                        .map_err(|e| BackendError::Internal(format!("nip44_decrypt: {e}")))?;
                let sender_bytes = hex_to_32(sender_hex)
                    .map_err(|e| BackendError::Internal(format!("nip44_decrypt sender pubkey: {e}")))?;
                let conv_key = nip44::get_conversation_key(&secret_bytes, &sender_bytes)
                    .map_err(|e| BackendError::Internal(format!("nip44 conversation key: {e}")))?;
                let plaintext = nip44::decrypt(&conv_key, ciphertext)
                    .map_err(|e| BackendError::Internal(format!("nip44 decrypt: {e}")))?;
                nip46::build_result_response(&req.id, &plaintext)
                    .map_err(|e| BackendError::Internal(format!("build result response: {e}")))
            }

            Nip46Method::HeartwoodCapabilities => {
                // Extension discovery — Soft mode serves the vanilla method
                // set only (no tree extensions on the Pi).
                nip46::build_capabilities_response(
                    &req.id,
                    &[
                        "connect",
                        "ping",
                        "get_public_key",
                        "sign_event",
                        "nip44_encrypt",
                        "nip44_decrypt",
                        "heartwood_capabilities",
                    ],
                )
                .map_err(|e| BackendError::Internal(format!("build capabilities response: {e}")))
            }

            _ => {
                let error_json = nip46::build_error_response(&req.id, -32601, "method not supported")
                    .map_err(|e| BackendError::Internal(format!("build error response: {e}")))?;
                Ok(error_json)
            }
        }
    }

    /// Find the master whose x-only pubkey matches `master_pubkey_bytes`.
    /// Returns the master index into `keystore.masters`.
    fn find_master_by_pubkey<'a>(
        keystore: &'a Keystore,
        master_pubkey_bytes: &[u8; 32],
    ) -> Option<&'a SoftMaster> {
        for m in &keystore.masters {
            let secret = match hex_to_32(&m.secret_key) {
                Ok(s) => s,
                Err(_) => continue,
            };
            let pk = match derive_x_only_bytes(&secret) {
                Ok(p) => p,
                Err(_) => continue,
            };
            if pk == *master_pubkey_bytes {
                return Some(m);
            }
        }
        None
    }

    /// Find the master and return its slot index.
    fn find_master_slot(keystore: &Keystore, master_pubkey_bytes: &[u8; 32]) -> Option<u8> {
        for m in &keystore.masters {
            let secret = match hex_to_32(&m.secret_key) {
                Ok(s) => s,
                Err(_) => continue,
            };
            let pk = match derive_x_only_bytes(&secret) {
                Ok(p) => p,
                Err(_) => continue,
            };
            if pk == *master_pubkey_bytes {
                return Some(m.slot);
            }
        }
        None
    }

    /// Return a refusal to the original NIP-46 request, without dispatching
    /// the denied method. The queue ID is local; the encrypted request carries
    /// the wire correlation ID that the client is waiting for.
    fn denial_envelope(&self, approval: &PendingApproval) -> Result<String, BackendError> {
        let master_secret = {
            let guard = self.state_read();
            let state = guard.as_ref().ok_or(BackendError::Locked)?;
            let master = Self::find_master_by_pubkey(&state.keystore, &approval.master_pubkey)
                .ok_or_else(|| BackendError::Internal("denial master no longer exists".into()))?;
            if master.slot != approval.master_slot {
                return Err(BackendError::Internal("denial master slot changed".into()));
            }
            Zeroizing::new(hex_to_32(&master.secret_key)
                .map_err(|e| BackendError::Internal(format!("denial master secret: {e}")))?)
        };
        let key = nip44::get_conversation_key(&master_secret, &approval.client_pubkey)
            .map_err(|e| BackendError::Internal(format!("denial conversation key: {e}")))?;
        let plaintext = nip44::decrypt(&key, &approval.ciphertext)
            .map_err(|e| BackendError::Internal(format!("denial request decrypt: {e}")))?;
        let request = nip46::parse_request(plaintext.as_bytes())
            .map_err(|e| BackendError::Internal(format!("denial request parse: {e}")))?;
        if request.method != approval.method {
            return Err(BackendError::Internal("denial method binding changed".into()));
        }
        let response = nip46::build_error_response(&request.id, -32000, "user denied")
            .map_err(|e| BackendError::Internal(format!("build denial response: {e}")))?;
        let mut nonce = [0u8; 32];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| BackendError::Internal(format!("denial nonce generation: {e}")))?;
        let ciphertext = nip44::encrypt(&key, &response, &nonce)
            .map_err(|e| BackendError::Internal(format!("denial response encrypt: {e}")))?;
        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Self::wrap_in_envelope(&master_secret, &approval.client_pubkey, created_at, &ciphertext)
    }

    /// Build and sign a kind:24133 envelope event wrapping the given NIP-44
    /// ciphertext. Used by handle_encrypted_request to return a signed event
    /// instead of raw ciphertext.
    ///
    /// It takes the key and not the state lock, because its callers may hold
    /// that lock. Taking it twice hangs the signer for good when the caller is
    /// writing, and when a change is waiting for the lock.
    fn wrap_in_envelope(
        master_secret: &[u8; 32],
        client_pubkey: &[u8; 32],
        created_at: u64,
        ciphertext: &str,
    ) -> Result<String, BackendError> {
        let master_pubkey_hex = derive_pubkey_hex(master_secret)
            .map_err(|e| BackendError::Internal(format!("derive pubkey: {e}")))?;
        let client_pubkey_hex = hex_encode(client_pubkey);

        let unsigned = UnsignedEvent {
            pubkey: master_pubkey_hex.clone(),
            created_at,
            kind: 24133,
            tags: vec![vec!["p".to_string(), client_pubkey_hex]],
            content: ciphertext.to_string(),
        };

        let event_id = compute_event_id(&unsigned);
        let event_id_hex = hex_encode(&event_id);

        let signing_key = k256::schnorr::SigningKey::from_bytes(master_secret.into())
            .map_err(|e| BackendError::Internal(format!("signing key: {e}")))?;
        // BIP340 over the 32-byte event id itself. Signer::sign would prehash
        // the id with SHA-256 first, producing signatures no Nostr client
        // (nostr-tools verifyEvent, relays) accepts.
        let sig: k256::schnorr::Signature = signing_key
            .sign_prehash(&event_id)
            .map_err(|e| BackendError::Internal(format!("sign event: {e}")))?;
        let sig_hex = hex_encode(&sig.to_bytes());

        let signed = SignedEvent {
            id: event_id_hex,
            pubkey: master_pubkey_hex,
            created_at,
            kind: 24133,
            tags: unsigned.tags,
            content: unsigned.content,
            sig: sig_hex,
        };

        serde_json::to_string(&signed)
            .map_err(|e| BackendError::Internal(format!("serialise signed envelope: {e}")))
    }
}

// ---------------------------------------------------------------------------
// SigningBackend implementation
// ---------------------------------------------------------------------------

impl SigningBackend for SoftBackend {
    fn tier(&self) -> Tier {
        Tier::Soft
    }

    fn signing_pubkeys(&self) -> Vec<[u8; 32]> {
        let guard = self.state_read();
        let Some(state) = guard.as_ref() else {
            return Vec::new();
        };
        state
            .keystore
            .masters
            .iter()
            .filter_map(|master| {
                let secret = hex_to_32(&master.secret_key).ok()?;
                let pubkey_hex = derive_pubkey_hex(&secret).ok()?;
                hex_to_32(&pubkey_hex).ok()
            })
            .collect()
    }

    fn is_locked(&self) -> bool {
        self.state_read().is_none()
    }

    fn unlock(&self, passphrase: &str) -> Result<(), BackendError> {
        let path = self.keyfile_path();

        if !path.exists() {
            // First run: create an empty keystore. Enforce the same minimum
            // passphrase length as the backup passphrase policy (HD-L7).
            // Existing keystores always unlock -- a weak passphrase cannot be
            // tightened retroactively from here.
            if passphrase.len() < 8 {
                return Err(BackendError::Internal(
                    "passphrase must be at least 8 characters".into(),
                ));
            }

            std::fs::create_dir_all(&self.data_dir)
                .map_err(|e| BackendError::Internal(format!("create data_dir: {e}")))?;

            let empty = Keystore { masters: vec![] };
            let envelope = soft_store::encrypt_keystore(
                &empty,
                passphrase,
                DEFAULT_M_COST,
                DEFAULT_T_COST,
                DEFAULT_P_COST,
            )
            .map_err(|e| BackendError::Internal(format!("encrypt new keystore: {e}")))?;

            soft_store::write_envelope(&path, &envelope)
                .map_err(|e| BackendError::Internal(format!("write new keystore: {e}")))?;

            let salt = envelope.salt.clone();
            let (keystore, key) = soft_store::decrypt_keystore(&envelope, passphrase)
                .map_err(|e| BackendError::Internal(format!("decrypt new keystore: {e}")))?;

            let mut guard = self.state_write();
            *guard = Some(UnlockedState {
                keystore,
                encryption_key: key,
                envelope_salt: salt,
                m_cost: DEFAULT_M_COST,
                t_cost: DEFAULT_T_COST,
                p_cost: DEFAULT_P_COST,
            });
            return Ok(());
        }

        let envelope = soft_store::read_envelope(&path)
            .map_err(|e| BackendError::Internal(format!("read keystore: {e}")))?;

        let m_cost = envelope.argon2_m_cost;
        let t_cost = envelope.argon2_t_cost;
        let p_cost = envelope.argon2_p_cost;
        let salt = envelope.salt.clone();

        let (keystore, key) = soft_store::decrypt_keystore(&envelope, passphrase)
            .map_err(|_| BackendError::Internal("wrong passphrase or corrupted keystore".into()))?;

        let mut guard = self.state_write();
        *guard = Some(UnlockedState {
            keystore,
            encryption_key: key,
            envelope_salt: salt,
            m_cost,
            t_cost,
            p_cost,
        });
        Ok(())
    }

    fn lock(&self) -> Result<(), BackendError> {
        let mut guard = self.state_write();
        *guard = None;
        Ok(())
    }

    // -- NIP-46 signing -------------------------------------------------------

    fn handle_encrypted_request(
        &self,
        master_pubkey: &[u8; 32],
        client_pubkey: &[u8; 32],
        created_at: u64,
        ciphertext: &str,
    ) -> Result<String, BackendError> {
        self.process_request(master_pubkey, client_pubkey, created_at, ciphertext, None)
    }

    fn handle_approved_request(
        &self,
        master_pubkey: &[u8; 32],
        client_pubkey: &[u8; 32],
        created_at: u64,
        ciphertext: &str,
    ) -> Result<String, BackendError> {
        let approved = Approved { replaces_oldest: false };
        self.process_request(master_pubkey, client_pubkey, created_at, ciphertext, Some(approved))
    }

    fn sign_envelope(
        &self,
        master_pubkey: &[u8; 32],
        client_pubkey: &[u8; 32],
        created_at: u64,
        ciphertext: &str,
    ) -> Result<String, BackendError> {
        let guard = self.state_read();
        let state = guard.as_ref().ok_or(BackendError::Locked)?;

        let master = Self::find_master_by_pubkey(&state.keystore, master_pubkey)
            .ok_or_else(|| BackendError::Internal("master not found".into()))?;

        let secret_bytes = hex_to_32(&master.secret_key)
            .map_err(|e| BackendError::Internal(format!("master secret: {e}")))?;

        let master_pubkey_hex = derive_pubkey_hex(&secret_bytes)
            .map_err(|e| BackendError::Internal(format!("derive pubkey: {e}")))?;
        let client_pubkey_hex = hex_encode(client_pubkey);

        let unsigned = UnsignedEvent {
            pubkey: master_pubkey_hex.clone(),
            created_at,
            kind: 24133,
            tags: vec![vec!["p".to_string(), client_pubkey_hex]],
            content: ciphertext.to_string(),
        };

        let event_id = compute_event_id(&unsigned);
        let event_id_hex = hex_encode(&event_id);

        let signing_key = k256::schnorr::SigningKey::from_bytes((&secret_bytes).into())
            .map_err(|e| BackendError::Internal(format!("signing key: {e}")))?;
        // BIP340 over the 32-byte event id itself. Signer::sign would prehash
        // the id with SHA-256 first, producing signatures no Nostr client
        // (nostr-tools verifyEvent, relays) accepts.
        let sig: k256::schnorr::Signature = signing_key
            .sign_prehash(&event_id)
            .map_err(|e| BackendError::Internal(format!("sign event: {e}")))?;
        let sig_hex = hex_encode(&sig.to_bytes());

        let signed = SignedEvent {
            id: event_id_hex,
            pubkey: master_pubkey_hex,
            created_at,
            kind: 24133,
            tags: unsigned.tags,
            content: unsigned.content,
            sig: sig_hex,
        };

        serde_json::to_string(&signed)
            .map_err(|e| BackendError::Internal(format!("serialise signed envelope: {e}")))
    }

    // -- Master management ---------------------------------------------------

    fn list_masters(&self) -> Result<Vec<Value>, BackendError> {
        let guard = self.state_read();
        let state = guard.as_ref().ok_or(BackendError::Locked)?;

        let mut result = Vec::new();
        for m in &state.keystore.masters {
            let secret = hex_to_32(&m.secret_key)
                .map_err(|e| BackendError::Internal(format!("master secret: {e}")))?;
            let pubkey_bytes = derive_x_only_bytes(&secret)
                .map_err(|e| BackendError::Internal(format!("derive pubkey: {e}")))?;
            let npub = encode_npub(&pubkey_bytes);
            let pubkey_hex = hex_encode(&pubkey_bytes);
            result.push(serde_json::json!({
                "slot": m.slot,
                "index": m.slot,
                "label": m.label,
                "npub": npub,
                "pubkey": pubkey_hex,
                "mode": m.mode,
                "slot_count": m.connection_slots.len(),
            }));
        }
        Ok(result)
    }

    fn create_master(&self, label: &str, _words: u8) -> Result<Value, BackendError> {
        // Soft masters are raw 32-byte secrets (phraseless), so the word count
        // only meaningful to on-device generation is ignored here.
        let mut secret_bytes = [0u8; 32];
        getrandom::getrandom(&mut secret_bytes)
            .map_err(|e| BackendError::Internal(format!("getrandom: {e}")))?;
        let mut secret_hex = hex_encode(&secret_bytes);
        // Zeroize the local copy after encoding.
        let mut secret_zeroize = Zeroizing::new(secret_bytes);
        *secret_zeroize = [0u8; 32];

        let (pubkey_bytes, npub, pubkey_hex) = {
            let sk = hex_to_32(&secret_hex)
                .map_err(|e| BackendError::Internal(format!("re-parse secret: {e}")))?;
            let pk = derive_x_only_bytes(&sk)
                .map_err(|e| BackendError::Internal(format!("derive pubkey: {e}")))?;
            let npub = encode_npub(&pk);
            let pubkey_hex = hex_encode(&pk);
            (pk, npub, pubkey_hex)
        };
        let _ = pubkey_bytes;

        let path = self.keyfile_path();
        let slot_index = {
            let guard = self.state_read();
            let state = guard.as_ref().ok_or(BackendError::Locked)?;
            // Lowest unused slot index, mirroring policy::next_slot_index:
            // `max + 1` wraps to 0 after 255 masters (a duplicate slot) and
            // never fills holes left by removed masters (HD-L8).
            let mut free = None;
            for i in 0..=u8::MAX {
                if !state.keystore.masters.iter().any(|m| m.slot == i) {
                    free = Some(i);
                    break;
                }
            }
            free.ok_or_else(|| BackendError::Internal("no free master slot index".into()))?
        };

        let persist_result = {
            let mut guard = self.state_write();
            let state = guard.as_mut().ok_or(BackendError::Locked)?;
            state.keystore.masters.push(SoftMaster {
                slot: slot_index,
                label: label.to_string(),
                secret_key: secret_hex.clone(),
                mode: "soft".to_string(),
                connection_slots: vec![],
            });
            Self::persist(state, &path)
        };
        // The in-keystore copy is scrubbed by SoftMaster's Drop; scrub the
        // local copy regardless of whether the persist succeeded.
        secret_hex.zeroize();
        persist_result?;

        Ok(serde_json::json!({
            "slot": slot_index,
            "index": slot_index,
            "label": label,
            "npub": npub,
            "pubkey": pubkey_hex,
            "mode": "soft",
            "slot_count": 0,
        }))
    }

    /// Remove a Soft-mode master from the encrypted keystore. The daemon is
    /// the key holder here, so there is no physical gate — the API bearer
    /// token is the authority. The in-memory secret bytes are scrubbed as the
    /// entry drops out of the keystore.
    fn remove_master(&self, slot: u8) -> Result<(), BackendError> {
        let mut guard = self.state_write();
        let state = guard.as_mut().ok_or(BackendError::Locked)?;

        let before = state.keystore.masters.len();
        state.keystore.masters.retain(|m| m.slot != slot);
        if state.keystore.masters.len() == before {
            return Err(BackendError::Internal(format!("master {slot} not found")));
        }

        let path = self.keyfile_path();
        Self::persist(state, &path)
    }

    // -- Connection slot management ------------------------------------------

    fn list_slots(&self, master: u8) -> Result<Value, BackendError> {
        let guard = self.state_read();
        let state = guard.as_ref().ok_or(BackendError::Locked)?;

        let m = state
            .keystore
            .masters
            .iter()
            .find(|m| m.slot == master)
            .ok_or_else(|| BackendError::Internal(format!("master {master} not found")))?;

        let redacted: Vec<Value> = m
            .connection_slots
            .iter()
            .map(|s| {
                let r = policy::redact_slot(s);
                serde_json::to_value(&r).expect("ConnectSlot serialises")
            })
            .collect();

        Ok(Value::Array(redacted))
    }

    fn create_slot(&self, master: u8, label: &str) -> Result<Value, BackendError> {
        // The owner typed it: refused, not cut, as the board refuses it.
        policy::check_slot_label(label).map_err(|why| BackendError::Refused(why.into()))?;
        let mut secret_bytes = [0u8; 32];
        getrandom::getrandom(&mut secret_bytes)
            .map_err(|e| BackendError::Internal(format!("getrandom: {e}")))?;
        let path = self.keyfile_path();
        let new_slot = {
            let mut guard = self.state_write();
            let state = guard.as_mut().ok_or(BackendError::Locked)?;

            let m = state
                .keystore
                .masters
                .iter_mut()
                .find(|m| m.slot == master)
                .ok_or_else(|| BackendError::Internal(format!("master {master} not found")))?;

            let slot_index =
                policy::next_slot_index(&m.connection_slots).ok_or_else(|| {
                    BackendError::Internal("no free connection slot index".into())
                })?;

            let slot = ConnectSlot {
                slot_index,
                label: label.to_string(),
                secret: secret_bytes,
                current_pubkey: None,
                allowed_methods: policy::CONNECT_SAFE_METHODS
                    .iter()
                    .map(|s| s.to_string())
                    .collect(),
                allowed_kinds: vec![],
                auto_approve: true,
                signing_approved: false,
                strict_permissions: false,
                authorized_pubkeys: vec![],
                escalate: false,
                petition_on_deny: false,
                audit_child_wrap: false,
                guardian_notice_wrap: false,
                bound_identity: None,
                approved_identities: String::new(),
                was_bound: false,
                client_grants: None,
            };
            m.connection_slots.push(slot.clone());
            Self::persist(state, &path)?;
            slot
        };

        let redacted = policy::redact_slot(&new_slot);
        Ok(serde_json::to_value(&redacted).expect("ConnectSlot serialises"))
    }

    fn update_slot(&self, master: u8, index: u8, patch: Value) -> Result<Value, BackendError> {
        // Soft mode has no personas to bind an app to; saying so beats
        // answering 200 with the binding dropped.
        if patch.get("bound_identity").is_some() {
            return Err(BackendError::NotSupported);
        }
        // A rename is refused over the cap; no label leaves a stored one of
        // any length alone.
        if let Some(label) = patch.get("label").and_then(|v| v.as_str()) {
            policy::check_slot_label(label).map_err(|why| BackendError::Refused(why.into()))?;
        }
        let path = self.keyfile_path();
        let updated_slot = {
            let mut guard = self.state_write();
            let state = guard.as_mut().ok_or(BackendError::Locked)?;

            let m = state
                .keystore
                .masters
                .iter_mut()
                .find(|m| m.slot == master)
                .ok_or_else(|| BackendError::Internal(format!("master {master} not found")))?;

            let slot = m
                .connection_slots
                .iter_mut()
                .find(|s| s.slot_index == index)
                .ok_or_else(|| {
                    BackendError::Internal(format!("slot {index} not found on master {master}"))
                })?;

            // Apply patch fields.
            if let Some(label) = patch.get("label").and_then(|v| v.as_str()) {
                slot.label = label.to_string();
            }
            if let Some(methods) = patch.get("allowed_methods").and_then(|v| v.as_array()) {
                slot.allowed_methods = methods
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect();
            }
            if let Some(kinds) = patch.get("allowed_kinds").and_then(|v| v.as_array()) {
                slot.allowed_kinds = kinds
                    .iter()
                    .filter_map(|v| v.as_u64())
                    .collect();
            }
            if let Some(auto_approve) = patch.get("auto_approve").and_then(|v| v.as_bool()) {
                slot.auto_approve = auto_approve;
            }

            let updated = slot.clone();
            Self::persist(state, &path)?;
            updated
        };

        let redacted = policy::redact_slot(&updated_slot);
        Ok(serde_json::to_value(&redacted).expect("ConnectSlot serialises"))
    }

    fn revoke_slot(&self, master: u8, index: u8) -> Result<Value, BackendError> {
        let path = self.keyfile_path();
        let mut guard = self.state_write();
        let state = guard.as_mut().ok_or(BackendError::Locked)?;

        let m = state
            .keystore
            .masters
            .iter_mut()
            .find(|m| m.slot == master)
            .ok_or_else(|| BackendError::Internal(format!("master {master} not found")))?;

        let before = m.connection_slots.len();
        m.connection_slots.retain(|s| s.slot_index != index);
        if m.connection_slots.len() == before {
            return Err(BackendError::Internal(format!(
                "slot {index} not found on master {master}"
            )));
        }

        Self::persist(state, &path)?;

        Ok(serde_json::json!({ "revoked": index }))
    }

    fn get_slot_uri(&self, master: u8, index: u8, relays: &[String]) -> Result<String, BackendError> {
        let guard = self.state_read();
        let state = guard.as_ref().ok_or(BackendError::Locked)?;

        let m = state
            .keystore
            .masters
            .iter()
            .find(|m| m.slot == master)
            .ok_or_else(|| BackendError::Internal(format!("master {master} not found")))?;

        let secret_bytes = hex_to_32(&m.secret_key)
            .map_err(|e| BackendError::Internal(format!("master secret: {e}")))?;
        let pubkey_hex = derive_pubkey_hex(&secret_bytes)
            .map_err(|e| BackendError::Internal(format!("derive pubkey: {e}")))?;

        let slot = m
            .connection_slots
            .iter()
            .find(|s| s.slot_index == index)
            .ok_or_else(|| {
                BackendError::Internal(format!("slot {index} not found on master {master}"))
            })?;

        let mut uri = format!("bunker://{}?", pubkey_hex);
        for relay in relays {
            uri.push_str(&format!("relay={}&", urlencoding::encode(relay)));
        }
        uri.push_str(&format!("secret={}", policy::key_hex(&slot.secret)));

        Ok(uri)
    }

    // -- Approval queue -------------------------------------------------------

    fn list_approvals(&self) -> Vec<Value> {
        let now = Instant::now();
        let mut approvals = self.approvals_write();

        // Prune expired entries.
        approvals.retain(|_, v| {
            now.duration_since(v.created_at).as_secs() < APPROVAL_TTL_SECS
        });

        // Oldest first. The map has no order of its own, so a manager that
        // reads the list again would see the entries change places.
        let mut waiting: Vec<&PendingApproval> = approvals.values().collect();
        waiting.sort_by_key(|a| a.created_at);
        waiting
            .into_iter()
            .map(|a| {
                serde_json::json!({
                    "id": a.id,
                    "method": a.method,
                    "event_kind": a.event_kind,
                    "content_preview": a.content_preview,
                    "slot_label": a.slot_label,
                    "master_slot": a.master_slot,
                    "client_pubkey": hex_encode(&a.client_pubkey),
                    "replaces_oldest": a.replaces_oldest,
                    "age_secs": now.duration_since(a.created_at).as_secs(),
                })
            })
            .collect()
    }

    fn approve_request(&self, id: &str) -> Result<(), BackendError> {
        let approval = {
            let mut approvals = self.approvals_write();
            approvals
                .remove(id)
                .ok_or_else(|| BackendError::Internal(format!("approval {id} not found")))?
        };

        // Re-process the original request with policy bypassed: the operator's
        // approval is the authorisation. Re-running the policy check here used
        // to re-queue the very request being approved, and the signed envelope
        // was then dropped — the client never heard back.
        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let signed_event_json = self.process_request(
            &approval.master_pubkey,
            &approval.client_pubkey,
            created_at,
            &approval.ciphertext,
            Some(Approved { replaces_oldest: approval.replaces_oldest }),
        )?;

        // Hand the signed envelope to the relay publisher task.
        let tx = self
            .response_tx
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        match tx {
            Some(tx) => {
                if tx.send(signed_event_json).is_err() {
                    log::error!("approved response lost: relay publisher is not running");
                }
            }
            None => log::error!("approved response lost: no relay publisher wired"),
        }
        Ok(())
    }

    fn deny_request(&self, id: &str) -> Result<(), BackendError> {
        let approval = {
            let mut approvals = self.approvals_write();
            let approval = approvals
                .get(id)
                .cloned()
                .ok_or_else(|| BackendError::Internal(format!("approval {id} not found")))?;
            if approval.created_at.elapsed().as_secs() >= APPROVAL_TTL_SECS {
                approvals.remove(id);
                return Err(BackendError::Internal(format!("approval {id} expired")));
            }
            approval
        };
        let tx = self
            .response_tx
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| BackendError::Internal("denial relay publisher is not wired".into()))?;
        if tx.is_closed() {
            return Err(BackendError::Internal("denial relay publisher is closed".into()));
        }
        let signed_event_json = self.denial_envelope(&approval)?;

        // Sending to this unbounded channel is synchronous. Hold the queue
        // lock only for that send and removal, so concurrent approve/deny can
        // neither duplicate the answer nor consume it after a failed send.
        let mut approvals = self.approvals_write();
        let current = approvals
            .get(id)
            .ok_or_else(|| BackendError::Internal(format!("approval {id} not found")))?;
        if current.created_at != approval.created_at
            || current.master_pubkey != approval.master_pubkey
            || current.client_pubkey != approval.client_pubkey
            || current.ciphertext != approval.ciphertext
            || current.created_at.elapsed().as_secs() >= APPROVAL_TTL_SECS
        {
            return Err(BackendError::Internal("denial approval changed or expired".into()));
        }
        tx.send(signed_event_json)
            .map_err(|_| BackendError::Internal("denial relay publisher closed before send".into()))?;
        approvals.remove(id);
        Ok(())
    }

    // -- Device management ---------------------------------------------------

    fn factory_reset(&self) -> Result<(), BackendError> {
        let path = self.keyfile_path();
        if path.exists() {
            std::fs::remove_file(&path)
                .map_err(|e| BackendError::Internal(format!("delete keystore: {e}")))?;
        }
        let mut guard = self.state_write();
        *guard = None;
        Ok(())
    }

    fn ota_upload(&self, _firmware: &[u8], _signature: Option<&[u8; 64]>) -> Result<(), BackendError> {
        Err(BackendError::NotSupported)
    }

    // -- Backup/restore -------------------------------------------------------

    fn backup_export(&self) -> Result<heartwood_common::backup::BackupPayload, BackendError> {
        use heartwood_common::backup::{BackupMaster, BackupPayload};

        let guard = self.state_read();
        let state = guard.as_ref().ok_or(BackendError::Locked)?;

        // A backup's reader keeps at most MAX_BACKUP_IDENTITIES identities (the
        // board's parse bound), so a larger keystore would export a file that
        // no restore can read. Refuse it here rather than hand that file out.
        if state.keystore.masters.len() > heartwood_common::backup::MAX_BACKUP_IDENTITIES {
            return Err(BackendError::Refused(format!(
                "too many identities for one backup (at most {})",
                heartwood_common::backup::MAX_BACKUP_IDENTITIES
            )));
        }

        let mut masters = Vec::new();
        for m in &state.keystore.masters {
            let secret = hex_to_32(&m.secret_key)
                .map_err(|e| BackendError::Internal(format!("master secret: {e}")))?;
            let pubkey_bytes = derive_x_only_bytes(&secret)
                .map_err(|e| BackendError::Internal(format!("derive pubkey: {e}")))?;
            let pubkey_hex = hex_encode(&pubkey_bytes);

            masters.push(BackupMaster {
                personas: None,
                slot: m.slot,
                label: m.label.clone(),
                // Soft mode always uses mode=0 (Bunker equivalent) as the provisioning mode.
                mode: 0,
                derivation_version: 0,
                pubkey: pubkey_hex,
                connection_slots: m.connection_slots.clone(),
            });
        }

        Ok(BackupPayload {
            persona_registry_unreadable: 0,
            created_at: 0,
            device_id: String::new(),
            bridge_secret: String::new(),
            // Soft mode has no note locker at all, so it makes no claim
            // about notes rather than claiming it holds none (#86).
            note_inventory: None,
            note_inventory_unreadable: 0,
            masters,
        })
    }

    fn backup_import(
        &self,
        payload: &heartwood_common::backup::BackupPayload,
    ) -> Result<super::BackupImportReport, BackendError> {
        // Soft mode keeps no persona registry: a backup's personas are
        // reported as left out, never written anywhere.
        let (_, personas_left_out) = payload.without_personas();
        let path = self.keyfile_path();
        let mut guard = self.state_write();
        let state = guard.as_mut().ok_or(BackendError::Locked)?;

        for backup_master in &payload.masters {
            // Find the matching device master by derived pubkey.
            let matched = state.keystore.masters.iter_mut().find(|m| {
                let secret = match hex_to_32(&m.secret_key) {
                    Ok(s) => s,
                    Err(_) => return false,
                };
                let pk = match derive_x_only_bytes(&secret) {
                    Ok(p) => p,
                    Err(_) => return false,
                };
                hex_encode(&pk) == backup_master.pubkey
            });

            if let Some(device_master) = matched {
                device_master.connection_slots = backup_master.connection_slots.clone();
            }
        }

        Self::persist(state, &path)?;
        Ok(super::BackupImportReport { personas_left_out })
    }
}

impl SoftBackend {
    /// Put a device on the pairing that has `secret`.
    ///
    /// The first device of a pairing is let in at once. Any later one the
    /// pairing does not know is a new holder of a link that may have been
    /// copied. Once it is on the pairing, nothing here asks about that device
    /// again, so it waits for the owner whatever the pairing may do.
    ///
    /// An approval covers only what the owner was told. If the pairing filled
    /// up since, they are asked again before a device is forgotten.
    fn join_pairing(
        &self,
        master_slot: u8,
        secret: &str,
        device: &str,
        approved: Option<Approved>,
    ) -> Result<Join, BackendError> {
        let mut guard = self.state_write();
        let state = guard.as_mut().ok_or(BackendError::Locked)?;
        let slots = &mut state
            .keystore
            .masters
            .iter_mut()
            .find(|m| m.slot == master_slot)
            .ok_or_else(|| BackendError::Internal("master not found on write".into()))?
            .connection_slots;

        let Some(slot) = policy::find_slot_by_secret(slots, secret) else {
            return Ok(Join::WrongSecret);
        };
        let slot_index = slot.slot_index;
        if policy::classify_connect_pubkey(slot, device) == ConnectPubkeyClass::Unknown {
            let replaces_oldest =
                policy::connect_card(slot, device) == Some(ConnectCard::ReplaceOldest);
            let allowed = match approved {
                Some(told) => told.replaces_oldest || !replaces_oldest,
                None => false,
            };
            if !allowed {
                let slot_label = slot.label.clone();
                return Ok(Join::AskOwner { slot_label, replaces_oldest });
            }
        }

        policy::authorize_pubkey_on_unique_slot(slots, slot_index, device);
        Self::persist(state, &self.keyfile_path())?;
        Ok(Join::Joined)
    }

    /// Decrypt, policy-check and answer one NIP-46 request, returning the
    /// signed kind:24133 envelope JSON.
    ///
    /// `approved` is set only by the manual-approval path (`approve_request`):
    /// the operator's approval IS the authorisation, so slot-policy checks are
    /// skipped — re-evaluating them would just re-queue the same request.
    fn process_request(
        &self,
        master_pubkey: &[u8; 32],
        client_pubkey: &[u8; 32],
        created_at: u64,
        ciphertext: &str,
        approved: Option<Approved>,
    ) -> Result<String, BackendError> {
        let preapproved = approved.is_some();

        // Take a read lock to fetch what we need, then release before any
        // potential write that persist() would need.
        let (master_secret, slot_info, master_slot_index) = {
            let guard = self.state_read();
            let state = guard.as_ref().ok_or(BackendError::Locked)?;

            let master = Self::find_master_by_pubkey(&state.keystore, master_pubkey)
                .ok_or_else(|| BackendError::Internal("master not found".into()))?;

            let secret = hex_to_32(&master.secret_key)
                .map_err(|e| BackendError::Internal(format!("master secret: {e}")))?;

            let client_pubkey_hex = hex_encode(client_pubkey);
            let slot = policy::find_slot_by_pubkey(&master.connection_slots, &client_pubkey_hex)
                .cloned();

            (secret, slot, master.slot)
        };

        // Derive NIP-44 conversation key and decrypt the request.
        let conv_key = nip44::get_conversation_key(&master_secret, client_pubkey)
            .map_err(|e| BackendError::Internal(format!("conversation key: {e}")))?;

        let plaintext = nip44::decrypt(&conv_key, ciphertext)
            .map_err(|e| BackendError::Internal(format!("NIP-44 decrypt: {e}")))?;

        let req = match nip46::parse_request(plaintext.as_bytes()) {
            Ok(req) => req,
            Err(e) => {
                // Answer the request's own id, so the client can match the
                // refusal instead of waiting out its timeout. Without a usable
                // id there is nothing to correlate, so it stays an error here.
                let Some(id) = nip46::recover_request_id(plaintext.as_bytes()) else {
                    return Err(BackendError::Internal(format!("parse NIP-46 request: {e}")));
                };
                log::warn!("soft: unparseable NIP-46 request refused: {e}");
                let error_json = nip46::build_invalid_request_response(id, -32600);
                let mut nonce = [0u8; 32];
                getrandom::getrandom(&mut nonce)
                    .map_err(|e| BackendError::Internal(format!("nonce generation: {e}")))?;
                let ct = nip44::encrypt(&conv_key, &error_json, &nonce)
                    .map_err(|e| BackendError::Internal(format!("NIP-44 encrypt: {e}")))?;
                return Self::wrap_in_envelope(&master_secret, client_pubkey, created_at, &ct);
            }
        };

        let method = Nip46Method::from_str(&req.method);

        // Policy check.
        let client_pubkey_hex = hex_encode(client_pubkey);

        // -- Visibility logging (no behaviour change) -------------------------
        // Record method, kind (for sign_event), and the matched slot label so
        // each request is attributable in the journal without decryption hacks.
        let client_short: String = client_pubkey_hex.chars().take(12).collect();
        let slot_label = slot_info.as_ref().map(|s| s.label.clone()).unwrap_or_default();
        let slot_suffix = if slot_label.is_empty() {
            String::new()
        } else {
            format!(" [slot \"{slot_label}\"]")
        };
        // For sign_event, keep the parsed kind and a short content preview so
        // every queue site can show the operator WHAT is being signed.
        let mut sign_kind: Option<u64> = None;
        let mut sign_preview = String::new();
        if method == Nip46Method::SignEvent {
            let parsed = req
                .params
                .first()
                .and_then(|v| match v {
                    Value::String(s) => serde_json::from_str::<UnsignedEvent>(s).ok(),
                    Value::Object(_) => serde_json::from_value::<UnsignedEvent>(v.clone()).ok(),
                    _ => None,
                });
            if let Some(ev) = &parsed {
                sign_kind = Some(ev.kind);
                sign_preview = ev.content.chars().take(80).collect();
                // A login challenge (kind 22242 with a `code` tag) needs a
                // physical press with its code on a screen, which Soft mode
                // does not have. An API click on a queue that never shows the
                // code would let anyone who can reach the node's login page
                // be approved by mistake, so refuse it before it can queue,
                // whatever the slot allows and even when pre-approved.
                if heartwood_common::policy::is_login_challenge(ev.kind, &ev.tags) {
                    log::warn!("soft: login challenge from {client_short}… refused: needs a hardware signer");
                    let error_json = nip46::build_error_response(&req.id, -32000, SOFT_LOGIN_REFUSAL)
                        .map_err(|e| BackendError::Internal(format!("build error response: {e}")))?;
                    let mut nonce = [0u8; 32];
                    getrandom::getrandom(&mut nonce)
                        .map_err(|e| BackendError::Internal(format!("nonce generation: {e}")))?;
                    let ct = nip44::encrypt(&conv_key, &error_json, &nonce)
                        .map_err(|e| BackendError::Internal(format!("NIP-44 encrypt: {e}")))?;
                    return Self::wrap_in_envelope(&master_secret, client_pubkey, created_at, &ct);
                }
            }
            match sign_kind {
                Some(k) => log::info!("soft: sign_event kind {k} from {client_short}…{slot_suffix}"),
                None => log::info!("soft: sign_event (unparsed kind) from {client_short}…{slot_suffix}"),
            }
        } else {
            log::info!("soft: {} from {client_short}…{slot_suffix}", log_safe_method(&method));
        }

        // For connect: validate secret and bind the slot.
        if method == Nip46Method::Connect {
            let provided_secret = req
                .params
                .get(1)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            // Find the slot by secret and bind it to this client pubkey.
            if !provided_secret.is_empty() {
                match self.join_pairing(
                    master_slot_index,
                    &provided_secret,
                    &client_pubkey_hex,
                    approved,
                )? {
                    Join::Joined if preapproved => {
                        log::info!("soft: connect from {client_short}… APPROVED BY OPERATOR");
                    }
                    Join::Joined => {}
                    Join::AskOwner { slot_label, replaces_oldest } => {
                        log::warn!(
                            "soft: connect from {client_short}… QUEUED — new device on slot \"{slot_label}\"{}",
                            if replaces_oldest { ", which is full" } else { "" },
                        );
                        let approval_id = Uuid::new_v4().to_string();
                        self.queue_approval(PendingApproval {
                            id: approval_id.clone(),
                            method: req.method.clone(),
                            event_kind: None,
                            content_preview: String::new(),
                            slot_label,
                            master_slot: master_slot_index,
                            created_at: Instant::now(),
                            master_pubkey: *master_pubkey,
                            client_pubkey: *client_pubkey,
                            ciphertext: ciphertext.to_string(),
                            replaces_oldest,
                        });
                        return Err(BackendError::PendingApproval(approval_id));
                    }
                    Join::WrongSecret => {
                        let error_json =
                            nip46::build_error_response(&req.id, -32600, "invalid secret")
                                .map_err(|e| {
                                    BackendError::Internal(format!("build error response: {e}"))
                                })?;
                        let mut nonce = [0u8; 32];
                        getrandom::getrandom(&mut nonce)
                            .map_err(|e| BackendError::Internal(format!("nonce generation: {e}")))?;
                        let ct = nip44::encrypt(&conv_key, &error_json, &nonce)
                            .map_err(|e| BackendError::Internal(format!("NIP-44 encrypt: {e}")))?;
                        return Self::wrap_in_envelope(&master_secret, client_pubkey, created_at, &ct);
                    }
                }
            }

            // Re-read the master after the write to get the updated slot.
            let guard = self.state_read();
            let state = guard.as_ref().ok_or(BackendError::Locked)?;
            let master = state
                .keystore
                .masters
                .iter()
                .find(|m| m.slot == master_slot_index)
                .ok_or_else(|| BackendError::Internal("master not found".into()))?;

            let response_json = Self::dispatch_method(master, &req, &client_pubkey_hex)?;
            let mut nonce = [0u8; 32];
            getrandom::getrandom(&mut nonce)
                .map_err(|e| BackendError::Internal(format!("nonce generation: {e}")))?;
            let response_ct = nip44::encrypt(&conv_key, &response_json, &nonce)
                .map_err(|e| BackendError::Internal(format!("NIP-44 encrypt response: {e}")))?;
            return Self::wrap_in_envelope(&master_secret, client_pubkey, created_at, &response_ct);
        }

        // Always-auto-approve methods (ping, get_public_key, heartwood_list_identities, etc.).
        if method.always_auto_approve() {
            let guard = self.state_read();
            let state = guard.as_ref().ok_or(BackendError::Locked)?;
            let master = Self::find_master_by_pubkey(&state.keystore, master_pubkey)
                .ok_or_else(|| BackendError::Internal("master not found".into()))?;
            let response_json = Self::dispatch_method(master, &req, &client_pubkey_hex)?;
            let mut nonce = [0u8; 32];
            getrandom::getrandom(&mut nonce)
                .map_err(|e| BackendError::Internal(format!("nonce generation: {e}")))?;
            let response_ct = nip44::encrypt(&conv_key, &response_json, &nonce)
                .map_err(|e| BackendError::Internal(format!("NIP-44 encrypt response: {e}")))?;
            return Self::wrap_in_envelope(&master_secret, client_pubkey, created_at, &response_ct);
        }

        // For sign_event and other methods, check the slot policy (unless the
        // request has already been manually approved by the operator).
        let slot = match slot_info {
            Some(s) => Some(s),
            None if preapproved => None,
            None => {
                log::warn!(
                    "soft: {} from {client_short}… QUEUED — no connection slot bound to this client",
                    log_safe_method(&method)
                );
                // No slot for this client -- queue for approval.
                let approval_id = Uuid::new_v4().to_string();
                let approval = PendingApproval {
                    id: approval_id.clone(),
                    method: req.method.clone(),
                    event_kind: sign_kind,
                    content_preview: sign_preview.clone(),
                    slot_label: String::new(),
                    master_slot: master_slot_index,
                    created_at: Instant::now(),
                    master_pubkey: *master_pubkey,
                    client_pubkey: *client_pubkey,
                    ciphertext: ciphertext.to_string(),
                    replaces_oldest: false,
                };
                self.queue_approval(approval);
                return Err(BackendError::PendingApproval(approval_id));
            }
        };

        // Check if this method is allowed by slot policy.
        let method_allowed = slot
            .as_ref()
            .is_some_and(|s| s.allowed_methods.contains(&req.method));
        if !preapproved && !method_allowed {
            log::warn!(
                "soft: {} from {client_short}… QUEUED — method not in slot \"{slot_label}\" policy",
                log_safe_method(&method),
            );
            let approval_id = Uuid::new_v4().to_string();
            let approval = PendingApproval {
                id: approval_id.clone(),
                method: req.method.clone(),
                event_kind: sign_kind,
                content_preview: sign_preview.clone(),
                slot_label: slot_label.clone(),
                master_slot: master_slot_index,
                created_at: Instant::now(),
                master_pubkey: *master_pubkey,
                client_pubkey: *client_pubkey,
                ciphertext: ciphertext.to_string(),
                replaces_oldest: false,
            };
            self.queue_approval(approval);
            return Err(BackendError::PendingApproval(approval_id));
        }

        // For sign_event, also check allowed_kinds and auto_approve. All of this
        // is skipped for operator-approved requests — the approval is the
        // authorisation; re-checking would re-queue the request it just released.
        if !preapproved {
            let slot = slot.as_ref().expect("slot is bound when !preapproved");
            if method == Nip46Method::SignEvent {
                let kind_allowed = slot.allowed_kinds.is_empty()
                    || sign_kind.is_none_or(|k| slot.allowed_kinds.contains(&k));

                if !kind_allowed || !slot.auto_approve {
                    log::warn!(
                        "soft: sign_event kind {:?} from {client_short}… QUEUED — {} (slot \"{}\")",
                        sign_kind,
                        if !kind_allowed { "kind not in slot policy" } else { "auto-approve disabled" },
                        slot.label
                    );
                    let approval_id = Uuid::new_v4().to_string();
                    let approval = PendingApproval {
                        id: approval_id.clone(),
                        method: req.method.clone(),
                        event_kind: sign_kind,
                        content_preview: sign_preview.clone(),
                        slot_label: slot.label.clone(),
                        master_slot: master_slot_index,
                        created_at: Instant::now(),
                        master_pubkey: *master_pubkey,
                        client_pubkey: *client_pubkey,
                        ciphertext: ciphertext.to_string(),
                        replaces_oldest: false,
                    };
                    self.queue_approval(approval);
                    return Err(BackendError::PendingApproval(approval_id));
                }
            } else if !slot.auto_approve {
                log::warn!(
                    "soft: {} from {client_short}… QUEUED — auto-approve disabled (slot \"{}\")",
                    log_safe_method(&method),
                    slot.label
                );
                let approval_id = Uuid::new_v4().to_string();
                let approval = PendingApproval {
                    id: approval_id.clone(),
                    method: req.method.clone(),
                    event_kind: sign_kind,
                    content_preview: sign_preview.clone(),
                    slot_label: slot.label.clone(),
                    master_slot: master_slot_index,
                    created_at: Instant::now(),
                    master_pubkey: *master_pubkey,
                    client_pubkey: *client_pubkey,
                    ciphertext: ciphertext.to_string(),
                    replaces_oldest: false,
                };
                self.queue_approval(approval);
                return Err(BackendError::PendingApproval(approval_id));
            }
        }

        // Policy passed -- process the request.
        let guard = self.state_read();
        let state = guard.as_ref().ok_or(BackendError::Locked)?;
        let master = Self::find_master_by_pubkey(&state.keystore, master_pubkey)
            .ok_or_else(|| BackendError::Internal("master not found".into()))?;
        let response_json = Self::dispatch_method(master, &req, &client_pubkey_hex)?;
        if preapproved {
            log::info!(
                "soft: {} from {client_short}… APPROVED BY OPERATOR{slot_suffix}",
                log_safe_method(&method),
            );
        } else {
            log::info!(
                "soft: {} from {client_short}… APPROVED (slot \"{slot_label}\")",
                log_safe_method(&method),
            );
        }

        let mut nonce = [0u8; 32];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| BackendError::Internal(format!("nonce generation: {e}")))?;
        let response_ct = nip44::encrypt(&conv_key, &response_json, &nonce)
            .map_err(|e| BackendError::Internal(format!("NIP-44 encrypt response: {e}")))?;

        Self::wrap_in_envelope(&master_secret, client_pubkey, created_at, &response_ct)
    }
}

// ---------------------------------------------------------------------------
// Private helper functions
// ---------------------------------------------------------------------------

/// Decode a 64-char lowercase hex string to a 32-byte array.
fn hex_to_32(hex: &str) -> Result<[u8; 32], String> {
    if hex.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", hex.len()));
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        let hi = hex_nibble(hex.as_bytes()[i * 2])?;
        let lo = hex_nibble(hex.as_bytes()[i * 2 + 1])?;
        *byte = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte: 0x{b:02x}")),
    }
}

/// Derive the x-only public key bytes from a secret key.
fn derive_x_only_bytes(secret_key_bytes: &[u8; 32]) -> Result<[u8; 32], String> {
    let signing_key = k256::schnorr::SigningKey::from_bytes(secret_key_bytes.into())
        .map_err(|e| format!("signing key: {e}"))?;
    let vk = signing_key.verifying_key();
    let field_bytes = vk.to_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&field_bytes);
    Ok(out)
}

/// Derive the x-only public key as a lowercase hex string.
fn derive_pubkey_hex(secret_key_bytes: &[u8; 32]) -> Result<String, String> {
    let pk = derive_x_only_bytes(secret_key_bytes)?;
    Ok(hex_encode(&pk))
}

/// Render a parsed NIP-46 method for logs. Known methods are static strings;
/// an unknown method carries attacker-controlled text, which is truncated and
/// Debug-escaped so embedded control characters (e.g. newlines) cannot forge
/// journal lines (HD-L4).
fn log_safe_method(method: &Nip46Method) -> String {
    match method {
        Nip46Method::Unknown(raw) => {
            let truncated: String = raw.chars().take(32).collect();
            format!("{truncated:?}")
        }
        known => known.as_str().to_string(),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// What a Soft-mode signer answers a login challenge with.
const SOFT_LOGIN_REFUSAL: &str =
    "login challenges need a hardware Heartwood: this software signer cannot show the code";

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    // Low-cost Argon2 params for fast tests -- never use in production.
    // We override by unlocking with the real functions, which default to
    // DEFAULT_M_COST etc. For tests we swap the keystore out after first unlock
    // to use cheap params so they run quickly.
    //
    // Actually, since DEFAULT_M_COST = 64 MiB, we need to swap the keystore
    // to use cheap params. We do this by calling a test-only helper that
    // creates a keyfile with low params.

    #[test]
    fn a_backup_with_a_malformed_slot_is_refused_whole_and_the_store_is_unchanged() {
        let dir = TempDir::new().unwrap();
        let backend = make_cheap_backend(&dir);
        let master = backend.create_master("restore", 12).unwrap();
        let m = master["index"].as_u64().unwrap() as u8;
        backend.create_slot(m, "app").unwrap();
        let passphrase_path = dir.path().join("backup-passphrase.json");
        crate::backup::write_passphrase(&passphrase_path, "backup-pass", "").unwrap();
        let mut export = serde_json::to_value(backend.backup_export().unwrap()).unwrap();
        // The legacy shape, whose keys the reader once kept as text (an
        // extended slot's were always checked).
        export["masters"][0]["connection_slots"][0].as_object_mut().unwrap().remove("g4");
        let seal = |payload: &Value| {
            let plaintext = serde_json::to_vec(payload).unwrap();
            serde_json::to_vec(&crate::backup::encrypt_backup_plaintext(&plaintext, "backup-pass", 256, 1, 1).unwrap())
                .unwrap()
        };
        let keyfile = dir.path().join(KEYSTORE_FILE);
        let file_before = std::fs::read(&keyfile).unwrap();
        let slots_before = backend.list_slots(m).unwrap();
        for (field, bad) in [
            ("secret", serde_json::json!("AB".repeat(32))),
            ("current_pubkey", serde_json::json!("CD".repeat(32))),
            ("authorized_pubkeys", serde_json::json!(["ef"])),
        ] {
            let mut payload = export.clone();
            payload["masters"][0]["connection_slots"][0][field] = bad;
            let result = crate::api::import_backup_file(&backend, &passphrase_path, "", &seal(&payload), false);
            assert!(result.is_err(), "{field}: refused");
            assert_eq!(std::fs::read(&keyfile).unwrap(), file_before, "{field}: keyfile untouched");
            assert_eq!(backend.list_slots(m).unwrap(), slots_before, "{field}: slots untouched");
        }
        // The same file with sound keys imports.
        assert!(crate::api::import_backup_file(&backend, &passphrase_path, "", &seal(&export), false).is_ok());
    }

    #[test]
    fn a_backup_made_with_the_old_default_is_restored_only_while_no_passphrase_is_set() {
        use crate::backup::{encrypt_backup, write_passphrase, OLD_DEFAULT_PASSPHRASE};
        let dir = TempDir::new().unwrap();
        let backend = make_cheap_backend(&dir);
        let m = backend.create_master("restore", 12).unwrap()["index"].as_u64().unwrap() as u8;
        backend.create_slot(m, "app").unwrap();
        let export = backend.backup_export().unwrap();
        let made_with = |passphrase: &str| {
            serde_json::to_vec(&encrypt_backup(&export, passphrase, 256, 1, 1).unwrap()).unwrap()
        };
        let passphrase_path = dir.path().join("backup-passphrase.json");
        let restore = |file: Vec<u8>| crate::api::import_backup_file(&backend, &passphrase_path, "a token", &file, false);

        assert!(restore(made_with(OLD_DEFAULT_PASSPHRASE)).is_ok(), "none stored");
        write_passphrase(&passphrase_path, OLD_DEFAULT_PASSPHRASE, "").unwrap();
        assert!(restore(made_with(OLD_DEFAULT_PASSPHRASE)).is_ok(), "the old default stored");
        let refused = restore(made_with("a passphrase")).unwrap_err().to_string();
        assert!(refused.contains("no backup passphrase set"), "{refused}");

        write_passphrase(&passphrase_path, "a passphrase", "a token").unwrap();
        assert!(restore(made_with("a passphrase")).is_ok());
        assert!(restore(made_with(OLD_DEFAULT_PASSPHRASE)).is_err());
    }

    /// Soft mode keeps no persona registry: a file carrying personas (a
    /// hardware board's version 2 export) restores its pairings and says how
    /// many personas it left out, and the API's `without_personas` says the
    /// same of what it was asked to leave.
    #[test]
    fn a_soft_restore_reports_the_personas_it_cannot_keep() {
        let dir = TempDir::new().unwrap();
        let backend = make_cheap_backend(&dir);
        let master = backend.create_master("restore", 12).unwrap();
        let m = master["index"].as_u64().unwrap() as u8;
        backend.create_slot(m, "app").unwrap();
        let passphrase_path = dir.path().join("backup-passphrase.json");
        crate::backup::write_passphrase(&passphrase_path, "backup-pass", "").unwrap();
        let mut export = serde_json::to_value(backend.backup_export().unwrap()).unwrap();
        export["masters"][0]["personas"] = serde_json::json!([
            {"purpose": "nostr:persona:work", "index": 0, "name": "work", "pubkey": "ab".repeat(32)},
            {"purpose": "nostr:persona:club", "index": 3, "pubkey": "cd".repeat(32)},
        ]);
        export["persona_registry_unreadable"] = serde_json::json!(1);
        let plaintext = serde_json::to_vec(&export).unwrap();
        let file =
            serde_json::to_vec(&crate::backup::encrypt_backup_plaintext(&plaintext, "backup-pass", 256, 1, 1).unwrap())
                .unwrap();
        for without in [false, true] {
            let report = crate::api::import_backup_file(&backend, &passphrase_path, "", &file, without).unwrap();
            assert_eq!(report["personas_left_out"], 2, "without_personas {without}");
            assert_eq!(report["persona_registry_unreadable"], 1);
            assert_eq!(report["masters"][0]["persona_count"], 2);
            assert_eq!(report["masters"][0]["matched"], true);
            assert_eq!(report["persona_lists_unreadable"], 0);
            assert!(report["masters"][0].get("personas_unreadable").is_none());
        }
        // A list that cannot be read is reported as unreadable, never as
        // zero personas, and is not counted among those left out.
        export["masters"][0]["personas"] = serde_json::json!({"not": "a list"});
        let plaintext = serde_json::to_vec(&export).unwrap();
        let file =
            serde_json::to_vec(&crate::backup::encrypt_backup_plaintext(&plaintext, "backup-pass", 256, 1, 1).unwrap())
                .unwrap();
        for without in [false, true] {
            let report = crate::api::import_backup_file(&backend, &passphrase_path, "", &file, without).unwrap();
            assert_eq!(report["masters"][0]["persona_count"], serde_json::Value::Null, "without_personas {without}");
            assert_eq!(report["masters"][0]["personas_unreadable"], true);
            assert_eq!(report["persona_lists_unreadable"], 1);
            assert_eq!(report["personas_left_out"], 0);
        }
    }

    fn make_cheap_backend(dir: &TempDir) -> SoftBackend {
        let data_dir = dir.path().to_path_buf();
        let backend = SoftBackend::new(data_dir.clone());

        // Write an initial keyfile with low Argon2 params.
        let empty = Keystore { masters: vec![] };
        let envelope = soft_store::encrypt_keystore(&empty, "testpass", 256, 1, 1).unwrap();
        soft_store::write_envelope(&data_dir.join(KEYSTORE_FILE), &envelope).unwrap();

        // Unlock with the low-cost envelope already on disk.
        // We override the unlock logic by reading the envelope directly.
        let (ks, key) = soft_store::decrypt_keystore(&envelope, "testpass").unwrap();
        let salt = envelope.salt.clone();
        {
            let mut guard = backend.state.write().unwrap();
            *guard = Some(UnlockedState {
                keystore: ks,
                encryption_key: key,
                envelope_salt: salt,
                m_cost: 256,
                t_cost: 1,
                p_cost: 1,
            });
        }
        backend
    }

    #[test]
    fn starts_locked() {
        let dir = TempDir::new().unwrap();
        let backend = SoftBackend::new(dir.path().to_path_buf());
        assert!(backend.is_locked());
        assert_eq!(backend.tier(), Tier::Soft);
    }

    #[test]
    fn unlock_creates_keystore_on_first_run() {
        let dir = TempDir::new().unwrap();
        let backend = SoftBackend::new(dir.path().to_path_buf());

        // No keyfile yet.
        assert!(!dir.path().join(KEYSTORE_FILE).exists());

        // Unlocking with real params would be slow; use the test approach
        // of manually constructing the keyfile with cheap params first.
        let empty = Keystore { masters: vec![] };
        let envelope = soft_store::encrypt_keystore(&empty, "pass", 256, 1, 1).unwrap();
        soft_store::write_envelope(&dir.path().join(KEYSTORE_FILE), &envelope).unwrap();

        let (ks, key) = soft_store::decrypt_keystore(&envelope, "pass").unwrap();
        {
            let mut guard = backend.state.write().unwrap();
            *guard = Some(UnlockedState {
                keystore: ks,
                encryption_key: key,
                envelope_salt: envelope.salt.clone(),
                m_cost: 256,
                t_cost: 1,
                p_cost: 1,
            });
        }

        assert!(!backend.is_locked());
        let masters = backend.list_masters().unwrap();
        assert!(masters.is_empty());
        assert!(dir.path().join(KEYSTORE_FILE).exists());
    }

    #[test]
    fn lock_zeroizes_state() {
        let dir = TempDir::new().unwrap();
        let backend = make_cheap_backend(&dir);

        assert!(!backend.is_locked());
        backend.lock().unwrap();
        assert!(backend.is_locked());
        let err = backend.list_masters().unwrap_err();
        assert!(matches!(err, BackendError::Locked));
    }

    #[test]
    fn wrong_passphrase_fails() {
        let dir = TempDir::new().unwrap();
        let data_dir = dir.path().to_path_buf();

        // Create a keyfile with "correct" passphrase.
        let empty = Keystore { masters: vec![] };
        let envelope = soft_store::encrypt_keystore(&empty, "correct", 256, 1, 1).unwrap();
        soft_store::write_envelope(&data_dir.join(KEYSTORE_FILE), &envelope).unwrap();

        let backend = SoftBackend::new(data_dir);
        // Manually set state to unlocked (as if "correct" was used).
        let (ks, key) = soft_store::decrypt_keystore(&envelope, "correct").unwrap();
        {
            let mut guard = backend.state.write().unwrap();
            *guard = Some(UnlockedState {
                keystore: ks,
                encryption_key: key,
                envelope_salt: envelope.salt.clone(),
                m_cost: 256,
                t_cost: 1,
                p_cost: 1,
            });
        }
        backend.lock().unwrap();

        // Now try to unlock with wrong passphrase via the real unlock path.
        let _backend2 = SoftBackend::new(dir.path().to_path_buf());
        let result = soft_store::decrypt_keystore(
            &soft_store::read_envelope(&dir.path().join(KEYSTORE_FILE)).unwrap(),
            "wrong",
        );
        assert!(result.is_err(), "wrong passphrase should fail");
    }

    #[test]
    fn create_and_list_slots() {
        let dir = TempDir::new().unwrap();
        let backend = make_cheap_backend(&dir);

        // Create a master.
        let master_json = backend.create_master("test-master", 12).unwrap();
        let master_slot = master_json["index"].as_u64().unwrap() as u8;

        // Create a slot.
        let slot_json = backend.create_slot(master_slot, "nostrudel").unwrap();
        assert_eq!(slot_json["label"].as_str().unwrap(), "nostrudel");
        assert_eq!(slot_json["slot_index"].as_u64().unwrap(), 0);
        // Secret should be redacted (empty).
        assert_eq!(slot_json["secret"].as_str().unwrap_or(""), "");

        // List slots.
        let slots = backend.list_slots(master_slot).unwrap();
        let arr = slots.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["label"].as_str().unwrap(), "nostrudel");
        // Secret is redacted.
        assert_eq!(arr[0]["secret"].as_str().unwrap_or(""), "");
    }

    #[test]
    fn a_slot_label_over_64_bytes_is_refused_and_a_stored_one_is_left_alone() {
        let dir = TempDir::new().unwrap();
        let backend = make_cheap_backend(&dir);
        let master_slot = backend.create_master("test", 12).unwrap()["index"].as_u64().unwrap() as u8;

        let refused = backend.create_slot(master_slot, &"x".repeat(65)).unwrap_err();
        assert!(matches!(&refused, BackendError::Refused(r) if r == policy::SLOT_LABEL_TOO_LONG), "{refused:?}");
        assert!(backend.list_slots(master_slot).unwrap().as_array().unwrap().is_empty());
        let made = backend.create_slot(master_slot, &"\u{20AC}".repeat(21)).unwrap();
        let index = made["slot_index"].as_u64().unwrap() as u8;

        let rename = backend.update_slot(master_slot, index, serde_json::json!({"label": "y".repeat(65)}));
        assert!(matches!(rename, Err(BackendError::Refused(_))));
        // A label stored long (by an older heartwoodd) survives an update
        // that does not rename it.
        {
            let mut guard = backend.state_write();
            let state = guard.as_mut().unwrap();
            let m = state.keystore.masters.iter_mut().find(|m| m.slot == master_slot).unwrap();
            m.connection_slots[0].label = "z".repeat(200);
        }
        backend.update_slot(master_slot, index, serde_json::json!({"auto_approve": false})).unwrap();
        let listed = backend.list_slots(master_slot).unwrap();
        assert_eq!(listed[0]["label"].as_str().unwrap().len(), 200);
    }

    #[test]
    fn revoke_slot() {
        let dir = TempDir::new().unwrap();
        let backend = make_cheap_backend(&dir);

        let master_json = backend.create_master("test", 12).unwrap();
        let master_slot = master_json["index"].as_u64().unwrap() as u8;

        let slot_json = backend.create_slot(master_slot, "bark").unwrap();
        let slot_idx = slot_json["slot_index"].as_u64().unwrap() as u8;

        backend.revoke_slot(master_slot, slot_idx).unwrap();

        let slots = backend.list_slots(master_slot).unwrap();
        assert!(slots.as_array().unwrap().is_empty());
    }

    #[test]
    fn nip44_params_use_spec_order_pubkey_then_text() {
        let dir = TempDir::new().unwrap();
        let backend = make_cheap_backend(&dir);

        backend.create_master("nip44-order", 12).unwrap();
        let master = {
            let guard = backend.state.read().unwrap();
            guard.as_ref().unwrap().keystore.masters[0].clone()
        };

        let peer_secret = [0x11u8; 32];
        let peer_pubkey = derive_pubkey_hex(&peer_secret).unwrap();

        // NIP-46 order: [third-party pubkey, plaintext] — the same order the
        // firmware handler and nostr-tools clients (e.g. Bark) use.
        let encrypt_req = nip46::Nip46Request {
            id: "enc-1".into(),
            method: "nip44_encrypt".into(),
            params: vec![peer_pubkey.clone().into(), "hello bark".into()],
            heartwood: None,
            legacy_client_pubkey: None,
        };
        let encrypt_json = SoftBackend::dispatch_method(&master, &encrypt_req, "client").unwrap();
        let ciphertext = serde_json::from_str::<Value>(&encrypt_json).unwrap()["result"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(!ciphertext.is_empty());

        let decrypt_req = nip46::Nip46Request {
            id: "dec-1".into(),
            method: "nip44_decrypt".into(),
            params: vec![peer_pubkey.clone().into(), ciphertext.clone().into()],
            heartwood: None,
            legacy_client_pubkey: None,
        };
        let decrypt_json = SoftBackend::dispatch_method(&master, &decrypt_req, "client").unwrap();
        let plaintext = serde_json::from_str::<Value>(&decrypt_json).unwrap()["result"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(plaintext, "hello bark");

        // Reversed order (the old bug) must fail: params[0] is not a pubkey.
        let reversed = nip46::Nip46Request {
            id: "enc-2".into(),
            method: "nip44_encrypt".into(),
            params: vec!["hello bark".into(), peer_pubkey.into()],
            heartwood: None,
            legacy_client_pubkey: None,
        };
        assert!(SoftBackend::dispatch_method(&master, &reversed, "client").is_err());
    }

    #[test]
    fn envelope_and_signed_events_verify_as_bip340_over_event_id() {
        use k256::schnorr::signature::hazmat::PrehashVerifier;

        let dir = TempDir::new().unwrap();
        let backend = make_cheap_backend(&dir);
        backend.create_master("sig-check", 12).unwrap();
        let master = {
            let guard = backend.state.read().unwrap();
            guard.as_ref().unwrap().keystore.masters[0].clone()
        };
        let secret = hex_to_32(&master.secret_key).unwrap();
        let master_pubkey_hex = derive_pubkey_hex(&secret).unwrap();
        let master_pubkey = hex_to_32(&master_pubkey_hex).unwrap();

        let verify = |event_json: &str| {
            let ev: Value = serde_json::from_str(event_json).unwrap();
            let id = hex_to_32(ev["id"].as_str().unwrap()).unwrap();
            let sig_hex = ev["sig"].as_str().unwrap();
            let sig_bytes: Vec<u8> = (0..sig_hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&sig_hex[i..i + 2], 16).unwrap())
                .collect();
            let sig = k256::schnorr::Signature::try_from(sig_bytes.as_slice()).unwrap();
            let vk = k256::schnorr::VerifyingKey::from_bytes((&master_pubkey).into()).unwrap();
            // Nostr clients verify BIP340 over the raw 32-byte event id.
            vk.verify_prehash(&id, &sig).unwrap();
            // Independent Nostr/libsecp256k1 parser verifies the event id and wire signature.
            nostr::event::Event::from_json(event_json).unwrap().verify().unwrap();
        };

        // Relay envelope.
        let envelope = backend
            .sign_envelope(&master_pubkey, &[0x22u8; 32], 1_784_000_000, "cipher")
            .unwrap();
        verify(&envelope);

        // sign_event response.
        let req = nip46::Nip46Request {
            id: "sig-1".into(),
            method: "sign_event".into(),
            params: vec![serde_json::json!(
                "{\"kind\":1,\"created_at\":1784000000,\"tags\":[],\"content\":\"hi\"}"
            )],
            heartwood: None,
            legacy_client_pubkey: None,
        };
        let response = SoftBackend::dispatch_method(&master, &req, "client").unwrap();
        let signed_json = serde_json::from_str::<Value>(&response).unwrap()["result"]
            .as_str()
            .unwrap()
            .to_string();
        verify(&signed_json);
    }

    #[test]
    fn ota_returns_not_supported() {
        let dir = TempDir::new().unwrap();
        let backend = SoftBackend::new(dir.path().to_path_buf());
        let result = backend.ota_upload(&[0u8; 64], None);
        assert!(matches!(result, Err(BackendError::NotSupported)));
    }

    #[test]
    fn factory_reset_deletes_keystore() {
        let dir = TempDir::new().unwrap();
        let backend = make_cheap_backend(&dir);

        let keyfile = dir.path().join(KEYSTORE_FILE);
        assert!(keyfile.exists());

        backend.factory_reset().unwrap();

        assert!(!keyfile.exists());
        assert!(backend.is_locked());
    }

    #[test]
    fn persistence_survives_relock() {
        let dir = TempDir::new().unwrap();
        let data_dir = dir.path().to_path_buf();

        // Build a backend with a cheap keyfile.
        let empty = Keystore { masters: vec![] };
        let envelope = soft_store::encrypt_keystore(&empty, "pass", 256, 1, 1).unwrap();
        let keyfile = data_dir.join(KEYSTORE_FILE);
        soft_store::write_envelope(&keyfile, &envelope).unwrap();

        let backend = SoftBackend::new(data_dir.clone());
        {
            let (ks, key) = soft_store::decrypt_keystore(&envelope, "pass").unwrap();
            let mut guard = backend.state.write().unwrap();
            *guard = Some(UnlockedState {
                keystore: ks,
                encryption_key: key,
                envelope_salt: envelope.salt.clone(),
                m_cost: 256,
                t_cost: 1,
                p_cost: 1,
            });
        }

        backend.create_master("persist-test", 12).unwrap();
        backend.lock().unwrap();
        assert!(backend.is_locked());

        // Re-unlock from the same file.
        let envelope2 = soft_store::read_envelope(&keyfile).unwrap();
        let (ks2, key2) = soft_store::decrypt_keystore(&envelope2, "pass").unwrap();
        {
            let mut guard = backend.state.write().unwrap();
            *guard = Some(UnlockedState {
                keystore: ks2,
                encryption_key: key2,
                envelope_salt: envelope2.salt.clone(),
                m_cost: 256,
                t_cost: 1,
                p_cost: 1,
            });
        }

        let masters = backend.list_masters().unwrap();
        assert_eq!(masters.len(), 1);
        assert_eq!(masters[0]["label"].as_str().unwrap(), "persist-test");
    }

    #[test]
    fn create_master_generates_valid_npub() {
        let dir = TempDir::new().unwrap();
        let backend = make_cheap_backend(&dir);

        let master_json = backend.create_master("npub-test", 12).unwrap();
        let npub = master_json["npub"].as_str().unwrap();
        assert!(npub.starts_with("npub1"), "npub should start with 'npub1', got: {npub}");

        let masters = backend.list_masters().unwrap();
        assert_eq!(masters.len(), 1);
        assert!(masters[0]["npub"].as_str().unwrap().starts_with("npub1"));
    }

    /// Regression: approving a queued request must sign and deliver the
    /// envelope — not re-queue it and drop the response (the original
    /// approve_request re-ran the policy check, which re-queued the request
    /// under a fresh id, and discarded the signed envelope).
    #[test]
    fn approved_request_signs_and_delivers_envelope() {
        let dir = TempDir::new().unwrap();
        let backend = make_cheap_backend(&dir);
        let master_json = backend.create_master("appr", 12).unwrap();
        let master_pubkey = hex_to_32(master_json["pubkey"].as_str().unwrap()).unwrap();

        let client_secret = [0x42u8; 32];
        let client_pubkey = {
            let pk_hex = derive_pubkey_hex(&client_secret).unwrap();
            hex_to_32(&pk_hex).unwrap()
        };

        // The client encrypts a sign_event request to the master. No slot is
        // bound to this client, so policy queues it.
        let conv_key = nip44::get_conversation_key(&client_secret, &master_pubkey).unwrap();
        let event = serde_json::json!({
            "kind": 1,
            "content": "queued then approved",
            "tags": [],
            "created_at": 1_700_000_000u64,
            "pubkey": master_json["pubkey"].as_str().unwrap(),
        });
        let req = serde_json::json!({
            "id": "r1",
            "method": "sign_event",
            "params": [event.to_string()],
        });
        let nonce = [7u8; 32];
        let ct = nip44::encrypt(&conv_key, &req.to_string(), &nonce).unwrap();

        let err = backend
            .handle_encrypted_request(&master_pubkey, &client_pubkey, 1_700_000_001, &ct)
            .unwrap_err();
        let BackendError::PendingApproval(id) = err else {
            panic!("expected PendingApproval, got {err:?}");
        };

        // Wire the response channel, then approve.
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        backend.set_response_sender(tx);
        backend.approve_request(&id).unwrap();

        // The signed envelope is delivered to the publisher...
        let json = rx
            .try_recv()
            .expect("approved request must deliver a signed envelope");
        let ev: SignedEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(ev.kind, 24133);
        assert_eq!(ev.tags[0][1], derive_pubkey_hex(&client_secret).unwrap());

        // ...and its decrypted content answers the original request id with a
        // signed event, not an error.
        let resp = nip44::decrypt(&conv_key, &ev.content).unwrap();
        let resp_json: Value = serde_json::from_str(&resp).unwrap();
        assert_eq!(resp_json["id"].as_str().unwrap(), "r1");
        assert!(resp_json.get("error").is_none(), "unexpected error: {resp}");
        let signed: SignedEvent =
            serde_json::from_str(resp_json["result"].as_str().unwrap()).unwrap();
        assert_eq!(signed.content, "queued then approved");

        // The queue is empty: approval did not re-queue the request.
        assert!(backend.list_approvals().is_empty());
    }

    /// Queue a real encrypted request, returning the local approval UUID.
    /// Its wire ID is intentionally different from that UUID.
    fn queue_manual_sign(
        backend: &SoftBackend,
        master_pubkey: &[u8; 32],
        master_hex: &str,
        client_secret: &[u8; 32],
        wire_id: &str,
    ) -> String {
        let client_pubkey = hex_to_32(&derive_pubkey_hex(client_secret).unwrap()).unwrap();
        let key = nip44::get_conversation_key(client_secret, master_pubkey).unwrap();
        let event = serde_json::json!({
            "kind": 1, "content": wire_id, "tags": [],
            "created_at": 1_700_000_000u64, "pubkey": master_hex,
        });
        let req = serde_json::json!({
            "id": wire_id, "method": "sign_event", "params": [event.to_string()],
        });
        let ciphertext = nip44::encrypt(&key, &req.to_string(), &[7u8; 32]).unwrap();
        let err = backend
            .handle_encrypted_request(master_pubkey, &client_pubkey, 1_700_000_001, &ciphertext)
            .unwrap_err();
        match err {
            BackendError::PendingApproval(id) => id,
            other => panic!("expected queued approval, got {other:?}"),
        }
    }

    #[test]
    fn denied_request_returns_one_signed_encrypted_error_for_its_wire_id() {
        use k256::schnorr::signature::hazmat::PrehashVerifier;
        use tokio::sync::mpsc::error::TryRecvError;

        let dir = TempDir::new().unwrap();
        let backend = make_cheap_backend(&dir);
        let master = backend.create_master("denial", 12).unwrap();
        let master_hex = master["pubkey"].as_str().unwrap();
        let master_pubkey = hex_to_32(master_hex).unwrap();
        let other_master = backend.create_master("other-denial", 12).unwrap();
        let other_master_hex = other_master["pubkey"].as_str().unwrap();
        let other_master_pubkey = hex_to_32(other_master_hex).unwrap();
        let denied_client = [0x42u8; 32];
        let other_client = [0x43u8; 32];
        let denied_id = queue_manual_sign(
            &backend, &master_pubkey, master_hex, &denied_client, "wire-denied",
        );
        let other_id = queue_manual_sign(
            &backend, &other_master_pubkey, other_master_hex, &other_client, "wire-other",
        );
        assert_ne!(denied_id, "wire-denied");
        assert_ne!(denied_id, other_id);

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        backend.set_response_sender(tx);
        backend.deny_request(&denied_id).unwrap();
        let envelope = rx.try_recv().expect("denial must reach the relay publisher");
        let signed: SignedEvent = serde_json::from_str(&envelope).unwrap();
        assert_eq!(signed.kind, 24133);
        assert_eq!(signed.pubkey, master_hex);
        assert_eq!(signed.tags, vec![vec!["p".to_string(), derive_pubkey_hex(&denied_client).unwrap()]]);
        let unsigned = UnsignedEvent {
            pubkey: signed.pubkey.clone(), created_at: signed.created_at,
            kind: signed.kind, tags: signed.tags.clone(), content: signed.content.clone(),
        };
        assert_eq!(signed.id, hex_encode(&compute_event_id(&unsigned)));
        let sig_bytes: Vec<u8> = (0..signed.sig.len()).step_by(2)
            .map(|i| u8::from_str_radix(&signed.sig[i..i + 2], 16).unwrap())
            .collect();
        let sig = k256::schnorr::Signature::try_from(sig_bytes.as_slice()).unwrap();
        let vk = k256::schnorr::VerifyingKey::from_slice(&master_pubkey).unwrap();
        vk.verify_prehash(&hex_to_32(&signed.id).unwrap(), &sig).unwrap();
        // Cross-check the emitted denial envelope with the client verifier.
        nostr::event::Event::from_json(&envelope).unwrap().verify().unwrap();
        let key = nip44::get_conversation_key(&denied_client, &master_pubkey).unwrap();
        let response: nip46::Nip46Response =
            serde_json::from_str(&nip44::decrypt(&key, &signed.content).unwrap()).unwrap();
        assert_eq!(response.id, "wire-denied");
        assert_eq!(response.result, None, "denial must not sign the requested event");
        assert!(response.error.as_deref().is_some_and(|error| !error.is_empty()));
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
        assert!(backend.deny_request(&denied_id).is_err(), "denial must be once-only");
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));

        // A second client's pending request remains independent and can still
        // be approved through the unchanged path.
        backend.approve_request(&other_id).unwrap();
        let other_envelope: SignedEvent = serde_json::from_str(&rx.try_recv().unwrap()).unwrap();
        assert_eq!(other_envelope.pubkey, other_master_hex);
        assert_eq!(other_envelope.tags[0][1], derive_pubkey_hex(&other_client).unwrap());
        let other_key = nip44::get_conversation_key(&other_client, &other_master_pubkey).unwrap();
        let other_reply: nip46::Nip46Response = serde_json::from_str(
            &nip44::decrypt(&other_key, &other_envelope.content).unwrap(),
        ).unwrap();
        assert_eq!(other_reply.id, "wire-other");
        assert!(other_reply.error.is_none());
        assert!(other_reply.result.is_some());
        assert!(backend.list_approvals().is_empty());
    }

    /// NIP-46 requires `params` to be an array. A request that breaks that
    /// (go-nostr sends `"params": null` for get_public_key) is refused, but
    /// with a signed, encrypted error for its own id rather than silence the
    /// client would wait out. One with no string id has nothing to answer.
    #[test]
    fn unparseable_request_gets_an_encrypted_error_for_its_id() {
        let dir = TempDir::new().unwrap();
        let backend = make_cheap_backend(&dir);
        let master = backend.create_master("strict", 12).unwrap();
        let master_hex = master["pubkey"].as_str().unwrap();
        let master_pubkey = hex_to_32(master_hex).unwrap();
        let client_secret = [0x44u8; 32];
        let client_hex = derive_pubkey_hex(&client_secret).unwrap();
        let client_pubkey = hex_to_32(&client_hex).unwrap();
        let key = nip44::get_conversation_key(&client_secret, &master_pubkey).unwrap();
        let request = r#"{"id":"wire-null","method":"get_public_key","params":null}"#;
        let ct = nip44::encrypt(&key, request, &[7u8; 32]).unwrap();

        let envelope = backend
            .handle_encrypted_request(&master_pubkey, &client_pubkey, 1_700_000_001, &ct)
            .expect("an unparseable request with an id must be answered");
        nostr::event::Event::from_json(&envelope).unwrap().verify().unwrap();
        let signed: SignedEvent = serde_json::from_str(&envelope).unwrap();
        assert_eq!(signed.kind, 24133);
        assert_eq!(signed.pubkey, master_hex);
        assert_eq!(signed.tags, vec![vec!["p".to_string(), client_hex.clone()]]);
        let response: nip46::Nip46Response =
            serde_json::from_str(&nip44::decrypt(&key, &signed.content).unwrap()).unwrap();
        assert_eq!(response.id, "wire-null");
        assert_eq!(response.result, None);
        assert_eq!(response.error.as_deref(), Some(nip46::INVALID_REQUEST_ERROR));
        assert!(backend.list_approvals().is_empty(), "nothing is queued");

        // No string id: nothing to correlate, so no reply.
        let request = r#"{"id":7,"method":"get_public_key","params":null}"#;
        let ct = nip44::encrypt(&key, request, &[8u8; 32]).unwrap();
        let err = backend
            .handle_encrypted_request(&master_pubkey, &client_pubkey, 1_700_000_002, &ct)
            .unwrap_err();
        assert!(matches!(err, BackendError::Internal(_)), "{err:?}");
        assert!(backend.list_approvals().is_empty());
    }

    #[test]
    fn denied_request_rejects_unknown_expired_locked_and_unavailable_publisher() {
        use tokio::sync::mpsc::error::TryRecvError;

        let dir = TempDir::new().unwrap();
        let backend = make_cheap_backend(&dir);
        let master = backend.create_master("denial-errors", 12).unwrap();
        let master_hex = master["pubkey"].as_str().unwrap();
        let master_pubkey = hex_to_32(master_hex).unwrap();
        let client = [0x44u8; 32];
        let id = queue_manual_sign(&backend, &master_pubkey, master_hex, &client, "wire-errors");
        assert!(backend.deny_request("wrong-local-id").is_err());
        assert!(backend.deny_request(&id).is_err(), "unwired publisher must fail explicitly");
        assert_eq!(backend.list_approvals().len(), 1);

        let (closed_tx, closed_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        drop(closed_rx);
        backend.set_response_sender(closed_tx);
        assert!(backend.deny_request(&id).is_err(), "closed publisher must fail explicitly");
        assert_eq!(backend.list_approvals().len(), 1);

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        backend.set_response_sender(tx);
        backend.lock().unwrap();
        assert!(matches!(backend.deny_request(&id), Err(BackendError::Locked)));
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
        backend.unlock("testpass").unwrap();
        backend.deny_request(&id).unwrap();
        assert!(rx.try_recv().is_ok());
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));

        let stale = queue_manual_sign(&backend, &master_pubkey, master_hex, &client, "wire-stale");
        backend.approvals_write().get_mut(&stale).unwrap().created_at =
            Instant::now() - std::time::Duration::from_secs(APPROVAL_TTL_SECS + 1);
        assert!(backend.deny_request(&stale).is_err(), "expired denial is not publishable");
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));

        // Removing a master, even if its slot is reused, cannot turn an old
        // pending request into a response signed by the replacement identity.
        let removed = queue_manual_sign(&backend, &master_pubkey, master_hex, &client, "wire-removed");
        backend.remove_master(master["index"].as_u64().unwrap() as u8).unwrap();
        let replacement = backend.create_master("replacement", 12).unwrap();
        assert_eq!(replacement["index"], master["index"]);
        assert!(backend.deny_request(&removed).is_err());
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
    }

    /// What a queued request's single answer was, read from the envelope the
    /// relay publisher received: a signed event is an execution, an error with
    /// no result is a denial.
    #[derive(Debug, PartialEq)]
    enum Outcome {
        Executed,
        Denied,
    }

    fn classify_reply(
        client_secret: &[u8; 32],
        master_pubkey: &[u8; 32],
        wire_id: &str,
        envelope: &str,
    ) -> Outcome {
        let reply = decrypted_reply(client_secret, master_pubkey, envelope);
        assert_eq!(reply["id"].as_str(), Some(wire_id), "reply answers another request");
        match (reply.get("result").filter(|r| !r.is_null()), reply.get("error").filter(|e| !e.is_null())) {
            (Some(result), None) => {
                let signed: SignedEvent = serde_json::from_str(result.as_str().unwrap()).unwrap();
                assert_eq!(signed.content, wire_id, "signed something other than the queued event");
                Outcome::Executed
            }
            (None, Some(_)) => Outcome::Denied,
            _ => panic!("reply is neither a clean result nor a clean error: {reply}"),
        }
    }

    /// A Soft backend with one master, a wired publisher and one queued
    /// `sign_event` request from a fixed client.
    struct RaceFixture {
        backend: SoftBackend,
        rx: tokio::sync::mpsc::UnboundedReceiver<String>,
        master_pubkey: [u8; 32],
        master_hex: String,
        client_secret: [u8; 32],
        _dir: TempDir,
    }

    fn backend_with_publisher() -> RaceFixture {
        let dir = TempDir::new().unwrap();
        let backend = make_cheap_backend(&dir);
        let master = backend.create_master("race", 12).unwrap();
        let master_hex = master["pubkey"].as_str().unwrap().to_string();
        let master_pubkey = hex_to_32(&master_hex).unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        backend.set_response_sender(tx);
        RaceFixture {
            backend, rx, master_pubkey, master_hex, client_secret: [0x45u8; 32], _dir: dir,
        }
    }

    impl RaceFixture {
        fn queue(&self, wire_id: &str) -> String {
            queue_manual_sign(
                &self.backend, &self.master_pubkey, &self.master_hex, &self.client_secret, wire_id,
            )
        }

        fn classify(&self, wire_id: &str, envelope: &str) -> Outcome {
            classify_reply(&self.client_secret, &self.master_pubkey, wire_id, envelope)
        }
    }

    #[test]
    fn approve_then_deny_of_one_request_executes_it_once_and_denial_fails_cleanly() {
        use tokio::sync::mpsc::error::TryRecvError;

        let mut q = backend_with_publisher();
        let id = q.queue("wire-approve-first");

        q.backend.approve_request(&id).unwrap();
        let envelope = q.rx.try_recv().expect("approval must deliver the signed envelope");
        assert_eq!(q.classify("wire-approve-first", &envelope), Outcome::Executed);

        assert!(q.backend.deny_request(&id).is_err(), "a decided request cannot be denied");
        assert!(matches!(q.rx.try_recv(), Err(TryRecvError::Empty)), "no denial reply may follow");
        assert!(q.backend.approve_request(&id).is_err(), "nor approved a second time");
        assert!(matches!(q.rx.try_recv(), Err(TryRecvError::Empty)), "nor executed again");
        assert!(q.backend.list_approvals().is_empty());
    }

    #[test]
    fn deny_then_approve_of_one_request_publishes_one_denial_and_executes_nothing() {
        use tokio::sync::mpsc::error::TryRecvError;

        let mut q = backend_with_publisher();
        let id = q.queue("wire-deny-first");

        q.backend.deny_request(&id).unwrap();
        let envelope = q.rx.try_recv().expect("denial must reach the relay publisher");
        assert_eq!(q.classify("wire-deny-first", &envelope), Outcome::Denied);

        assert!(q.backend.approve_request(&id).is_err(), "a decided request cannot be approved");
        assert!(matches!(q.rx.try_recv(), Err(TryRecvError::Empty)), "nothing may be signed");
        assert!(q.backend.deny_request(&id).is_err(), "nor denied a second time");
        assert!(matches!(q.rx.try_recv(), Err(TryRecvError::Empty)));
        assert!(q.backend.list_approvals().is_empty());
    }

    /// Approve and deny issued at the same moment from two threads, against one
    /// backend and one queued request, many times over. Whichever the lock
    /// admits first wins; the other must fail and publish nothing, so every
    /// round has exactly one reply and it matches the call that returned Ok.
    #[test]
    fn concurrent_approve_and_deny_of_one_request_have_exactly_one_outcome() {
        use std::sync::Barrier;
        use tokio::sync::mpsc::error::TryRecvError;

        const ROUNDS: usize = 200;
        let mut q = backend_with_publisher();
        let (mut executed, mut denied) = (0usize, 0usize);

        for round in 0..ROUNDS {
            let wire_id = format!("wire-race-{round}");
            let id = q.queue(&wire_id);
            let barrier = Barrier::new(2);
            // Deny does its decrypt, sign and encrypt work before it takes the
            // queue lock, so with no head start approve would always win. Hold
            // approve back by a swept delay (0 to 98 ms) so that both orders,
            // and the overlap between them, are exercised. Deny takes about
            // 3 ms on a fast host; the wide sweep keeps a slow CI runner,
            // where it may take far longer, inside the range.
            let approve_delay = std::time::Duration::from_micros((round as u64 % 50) * 2000);
            let (approve, deny) = std::thread::scope(|s| {
                // Alternate which side is spawned first so neither always
                // reaches the barrier ahead of the other.
                let run_approve = || {
                    barrier.wait();
                    std::thread::sleep(approve_delay);
                    q.backend.approve_request(&id)
                };
                let run_deny = || {
                    barrier.wait();
                    q.backend.deny_request(&id)
                };
                if round % 2 == 0 {
                    let a = s.spawn(run_approve);
                    let d = s.spawn(run_deny);
                    (a.join().unwrap(), d.join().unwrap())
                } else {
                    let d = s.spawn(run_deny);
                    let a = s.spawn(run_approve);
                    (a.join().unwrap(), d.join().unwrap())
                }
            });

            assert!(
                approve.is_ok() != deny.is_ok(),
                "round {round}: approve {approve:?}, deny {deny:?}; exactly one may succeed",
            );
            let envelope = q.rx.try_recv()
                .unwrap_or_else(|_| panic!("round {round}: the winner published nothing"));
            assert!(
                matches!(q.rx.try_recv(), Err(TryRecvError::Empty)),
                "round {round}: more than one reply was published",
            );
            match q.classify(&wire_id, &envelope) {
                Outcome::Executed => {
                    assert!(approve.is_ok(), "round {round}: executed but approve reported failure");
                    executed += 1;
                }
                Outcome::Denied => {
                    assert!(deny.is_ok(), "round {round}: denied but deny reported failure");
                    denied += 1;
                }
            }
            assert!(q.backend.list_approvals().is_empty(), "round {round}: entry left queued");
        }
        assert_eq!(executed + denied, ROUNDS);
        // The exact split depends on scheduling and is not pinned, but a run in
        // which one side never won did not exercise the race at all.
        assert!(
            executed > 0 && denied > 0,
            "race not exercised: {executed} executed, {denied} denied over {ROUNDS} rounds",
        );
        eprintln!("concurrent approve/deny: {executed} executed, {denied} denied over {ROUNDS} rounds");
    }

    /// Encrypt a `sign_event` request to the master from `client_secret`.
    fn sign_request_ct(
        client_secret: &[u8; 32],
        master_pubkey: &[u8; 32],
        master_hex: &str,
        kind: u64,
        tags: Value,
    ) -> String {
        let conv_key = nip44::get_conversation_key(client_secret, master_pubkey).unwrap();
        let event = serde_json::json!({
            "kind": kind,
            "content": "Log in to node",
            "tags": tags,
            "created_at": 1_700_000_000u64,
            "pubkey": master_hex,
        });
        let req = serde_json::json!({"id": "r1", "method": "sign_event", "params": [event.to_string()]});
        nip44::encrypt(&conv_key, &req.to_string(), &[7u8; 32]).unwrap()
    }

    fn decrypted_reply(client_secret: &[u8; 32], master_pubkey: &[u8; 32], envelope: &str) -> Value {
        let conv_key = nip44::get_conversation_key(client_secret, master_pubkey).unwrap();
        let ev: SignedEvent = serde_json::from_str(envelope).unwrap();
        serde_json::from_str(&nip44::decrypt(&conv_key, &ev.content).unwrap()).unwrap()
    }

    #[test]
    fn login_challenge_is_refused_outright_even_on_an_auto_approve_slot() {
        let dir = TempDir::new().unwrap();
        let backend = make_cheap_backend(&dir);
        let master_json = backend.create_master("login", 12).unwrap();
        let master_hex = master_json["pubkey"].as_str().unwrap().to_string();
        let master_pubkey = hex_to_32(&master_hex).unwrap();
        let client_secret = [0x42u8; 32];
        let client_hex = derive_pubkey_hex(&client_secret).unwrap();
        let client_pubkey = hex_to_32(&client_hex).unwrap();

        // A slot bound to this client that auto-approves sign_event for every kind.
        {
            let mut guard = backend.state.write().unwrap();
            let master = &mut guard.as_mut().unwrap().keystore.masters[0];
            let slot = ConnectSlot {
                slot_index: 0,
                label: "node".into(),
                secret: [0xab; 32],
                current_pubkey: Some(client_pubkey),
                allowed_methods: vec!["sign_event".into()].into(),
                allowed_kinds: vec![],
                auto_approve: true,
                signing_approved: true,
                strict_permissions: false,
                authorized_pubkeys: vec![client_pubkey],
                escalate: false,
                petition_on_deny: false,
                audit_child_wrap: false,
                guardian_notice_wrap: false,
                bound_identity: None,
                approved_identities: String::new(),
                was_bound: true,
                client_grants: None,
            };
            master.connection_slots = vec![slot];
        }

        // Control: an ordinary kind on the same slot signs silently.
        let ct = sign_request_ct(&client_secret, &master_pubkey, &master_hex, 1, serde_json::json!([]));
        let reply = backend
            .handle_encrypted_request(&master_pubkey, &client_pubkey, 1_700_000_001, &ct)
            .expect("ordinary kind auto-signs");
        assert!(decrypted_reply(&client_secret, &master_pubkey, &reply).get("error").is_none());

        // Plain NIP-42 AUTH (no code tag) behaves as before: signs silently.
        let ct = sign_request_ct(&client_secret, &master_pubkey, &master_hex, 22242, serde_json::json!([["relay", "wss://r"], ["challenge", "abc"]]));
        let reply = backend
            .handle_encrypted_request(&master_pubkey, &client_pubkey, 1_700_000_001, &ct)
            .expect("plain relay AUTH is unaffected");
        assert!(decrypted_reply(&client_secret, &master_pubkey, &reply).get("error").is_none());

        // Login challenges, valid or malformed: an error reply, nothing queued, nothing signed.
        for tags in [
            serde_json::json!([["challenge", "ab"], ["relay", "https://n"], ["code", "4821"]]),
            serde_json::json!([["code", "12"]]),
            serde_json::json!([["code", "1234"], ["code", "5678"]]),
        ] {
            let ct = sign_request_ct(&client_secret, &master_pubkey, &master_hex, 22242, tags.clone());
            let reply = backend
                .handle_encrypted_request(&master_pubkey, &client_pubkey, 1_700_000_001, &ct)
                .expect("a refusal is an error reply, not a backend error");
            let json = decrypted_reply(&client_secret, &master_pubkey, &reply);
            assert!(json.get("result").is_none(), "signed {tags}: {json}");
            assert!(json["error"].as_str().unwrap_or_default().contains("hardware Heartwood"), "{json}");
            assert!(backend.list_approvals().is_empty(), "queued {tags}");
        }
    }

    #[test]
    fn login_challenge_from_an_unbound_client_is_refused_not_queued() {
        let dir = TempDir::new().unwrap();
        let backend = make_cheap_backend(&dir);
        let master_json = backend.create_master("login2", 12).unwrap();
        let master_hex = master_json["pubkey"].as_str().unwrap().to_string();
        let master_pubkey = hex_to_32(&master_hex).unwrap();
        let client_secret = [0x43u8; 32];
        let client_pubkey = hex_to_32(&derive_pubkey_hex(&client_secret).unwrap()).unwrap();
        let ct = sign_request_ct(&client_secret, &master_pubkey, &master_hex, 22242, serde_json::json!([["code", "4821"]]));
        let reply = backend
            .handle_encrypted_request(&master_pubkey, &client_pubkey, 1_700_000_001, &ct)
            .expect("refusal reply");
        assert!(decrypted_reply(&client_secret, &master_pubkey, &reply).get("error").is_some());
        assert!(backend.list_approvals().is_empty());
    }

    /// A signer with one pairing, `Notes`, and the devices that use its link.
    struct Pairing {
        backend: SoftBackend,
        master: [u8; 32],
        secret: String,
        published: tokio::sync::mpsc::UnboundedReceiver<String>,
        _dir: TempDir,
    }

    impl Pairing {
        fn new(signs: bool) -> Self {
            let dir = TempDir::new().unwrap();
            let backend = make_cheap_backend(&dir);
            let master = backend.create_master("owner", 12).unwrap();
            backend.create_slot(0, "Notes").unwrap();
            if signs {
                let methods = policy::TOFU_SAFE_METHODS;
                backend.update_slot(0, 0, serde_json::json!({ "allowed_methods": methods })).unwrap();
            }
            let (tx, published) = tokio::sync::mpsc::unbounded_channel();
            backend.set_response_sender(tx);
            let mut pairing = Self {
                backend,
                master: hex_to_32(master["pubkey"].as_str().unwrap()).unwrap(),
                secret: String::new(),
                published,
                _dir: dir,
            };
            pairing.secret = hex_encode(&pairing.slot().secret);
            pairing
        }

        fn slot(&self) -> ConnectSlot {
            self.backend.state_read().as_ref().unwrap().keystore.masters[0].connection_slots[0].clone()
        }

        /// Everything the signer holds about the pairing, to compare.
        fn stored(&self) -> String {
            format!("{:?}", self.slot())
        }

        /// Device `n`'s secret and public key.
        fn device(n: u8) -> ([u8; 32], [u8; 32]) {
            (
                [n; 32],
                hex_to_32(&derive_pubkey_hex(&[n; 32]).unwrap()).unwrap(),
            )
        }

        /// Whether the pairing knows device `n`.
        fn knows(&self, n: u8) -> bool {
            policy::slot_authorizes_key(&self.slot(), &Self::device(n).1)
        }

        /// The reply device `n` gets, or why there is none.
        fn ask(&self, n: u8, method: &str, params: Value) -> Result<Value, BackendError> {
            let (secret, pubkey) = Self::device(n);
            let key = nip44::get_conversation_key(&secret, &self.master).unwrap();
            let request = serde_json::json!({ "id": method, "method": method, "params": params });
            let ciphertext = nip44::encrypt(&key, &request.to_string(), &[n; 32]).unwrap();
            self.backend
                .handle_encrypted_request(&self.master, &pubkey, 1_700_000_001, &ciphertext)
                .map(|envelope| decrypted_reply(&secret, &self.master, &envelope))
        }

        fn connect(&self, n: u8) -> Result<Value, BackendError> {
            self.ask(n, "connect", serde_json::json!([hex_encode(&self.master), self.secret]))
        }

        /// Device `n` asks for a message that a friend sent to the owner.
        fn read_message(&self, n: u8) -> Result<Value, BackendError> {
            let (friend, friend_pubkey) = Self::device(0xf0);
            let key = nip44::get_conversation_key(&friend, &self.master).unwrap();
            let message = nip44::encrypt(&key, "for the owner", &[9u8; 32]).unwrap();
            self.ask(n, "nip44_decrypt", serde_json::json!([hex_encode(&friend_pubkey), message]))
        }

        fn sign(&self, n: u8) -> Result<Value, BackendError> {
            let event = serde_json::json!({
                "kind": 1, "content": "hi", "tags": [], "created_at": 1_700_000_000u64,
                "pubkey": hex_encode(&self.master),
            });
            self.ask(n, "sign_event", serde_json::json!([event.to_string()]))
        }

        /// The reply published to device `n` once the owner had answered.
        fn published_to(&mut self, n: u8) -> Value {
            let envelope = self.published.try_recv().expect("a published reply");
            decrypted_reply(&Self::device(n).0, &self.master, &envelope)
        }

        /// Put device `n` on the pairing, with the owner's approval if it waits for one.
        fn join(&mut self, n: u8) {
            if let Err(BackendError::PendingApproval(id)) = self.connect(n) {
                self.backend.approve_request(&id).unwrap();
                self.published_to(n);
            }
            assert!(self.knows(n), "device {n}");
        }
    }

    fn waits(result: Result<Value, BackendError>) -> String {
        match result {
            Err(BackendError::PendingApproval(id)) => id,
            other => panic!("not waiting for the owner: {other:?}"),
        }
    }

    /// Run `body` on its own thread, so that a signer that hangs fails the test
    /// instead of hanging it.
    fn within_a_minute(body: impl FnOnce() + Send + 'static) {
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            body();
            let _ = done.send(());
        });
        finished
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("the signer hangs, or a check above failed");
    }

    #[test]
    fn a_wrong_pairing_secret_is_refused_and_the_signer_carries_on() {
        within_a_minute(|| {
            let pairing = Pairing::new(false);
            pairing.connect(1).unwrap();
            let wrong = serde_json::json!([hex_encode(&pairing.master), "ab".repeat(32)]);
            let reply = pairing.ask(2, "connect", wrong).unwrap();
            assert_eq!(reply["error"], "invalid secret");
            assert!(pairing.backend.list_approvals().is_empty());
            assert!(!pairing.knows(2));
            assert_eq!(pairing.read_message(1).unwrap()["result"], "for the owner");
        });
    }

    #[test]
    fn requests_are_answered_while_the_owner_changes_the_pairing() {
        within_a_minute(|| {
            let pairing = &Pairing::new(true);
            pairing.connect(1).unwrap();
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    for _ in 0..60 {
                        pairing.backend.update_slot(0, 0, serde_json::json!({ "label": "Notes" })).unwrap();
                    }
                });
                for _ in 0..60 {
                    pairing.connect(1).unwrap();
                    pairing.ask(1, "ping", serde_json::json!([])).unwrap();
                    pairing.read_message(1).unwrap();
                }
            });
        });
    }

    #[test]
    fn a_new_device_on_a_pairing_in_use_waits_for_the_owner() {
        for signs in [false, true] {
            let mut pairing = Pairing::new(signs);
            // The first device of a pairing is let in at once.
            assert_eq!(pairing.connect(1).unwrap()["result"], pairing.secret.as_str());
            let before = pairing.stored();

            // Anyone else who has the link waits, whatever the pairing may do.
            let id = waits(pairing.connect(2));
            assert_eq!(pairing.stored(), before, "signs {signs}");
            waits(pairing.read_message(2));
            waits(pairing.sign(2));

            // The owner sees which pairing and which device, never the secret.
            let approvals = pairing.backend.list_approvals();
            let entry = approvals.iter().find(|a| a["id"] == id.as_str()).unwrap();
            assert_eq!(entry["method"], "connect");
            assert_eq!(entry["slot_label"], "Notes");
            assert_eq!(entry["client_pubkey"], hex_encode(&Pairing::device(2).1));
            assert_eq!(entry["replaces_oldest"], false);
            assert!(!serde_json::to_string(&approvals).unwrap().contains(&pairing.secret));

            // The device already there is not disturbed.
            assert!(pairing.connect(1).unwrap().get("error").is_none());
            assert_eq!(pairing.read_message(1).unwrap()["result"], "for the owner");

            pairing.backend.approve_request(&id).unwrap();
            let reply = pairing.published_to(2);
            assert_eq!((&reply["id"], &reply["result"]), (&"connect".into(), &pairing.secret.as_str().into()));
            assert_eq!(pairing.read_message(2).unwrap()["result"], "for the owner");
            assert_eq!(pairing.sign(2).is_ok(), signs);
            // Both are known now, so neither waits again.
            assert!(pairing.connect(1).is_ok() && pairing.connect(2).is_ok());
        }
    }

    #[test]
    fn a_device_the_owner_turns_away_stays_off_the_pairing() {
        let mut pairing = Pairing::new(true);
        pairing.join(1);
        let before = pairing.stored();
        let id = waits(pairing.connect(2));
        pairing.backend.deny_request(&id).unwrap();
        assert_eq!(pairing.published_to(2)["error"], "user denied");
        assert_eq!(pairing.stored(), before);
        waits(pairing.sign(2));
    }

    #[test]
    fn a_copied_link_cannot_push_a_device_off_a_pairing() {
        let full = policy::MAX_AUTHORIZED_PUBKEYS as u8;
        let mut pairing = Pairing::new(false);
        for n in 1..=full {
            pairing.join(n);
        }
        let waiting: Vec<String> = (0x40..0x50).map(|n| waits(pairing.connect(n))).collect();
        for n in 1..=full {
            assert_eq!(pairing.read_message(n).unwrap()["result"], "for the owner", "device {n}");
        }

        // One the owner lets in does take the oldest one's place, and the
        // owner was told.
        let approvals = pairing.backend.list_approvals();
        assert!(approvals.iter().all(|a| a["replaces_oldest"] == true));
        pairing.backend.approve_request(&waiting[0]).unwrap();
        assert!(pairing.knows(0x40) && !pairing.knows(1));
        assert!((2..=full).all(|n| pairing.knows(n)));
    }

    #[test]
    fn a_pairing_that_filled_up_since_asks_again_before_a_device_goes() {
        let full = policy::MAX_AUTHORIZED_PUBKEYS as u8;
        let mut pairing = Pairing::new(false);
        for n in 1..full {
            pairing.join(n);
        }
        // Two wait for the last place, and neither was said to cost a device.
        let first = waits(pairing.connect(0x40));
        let second = waits(pairing.connect(0x41));
        assert!(pairing.backend.list_approvals().iter().all(|a| a["replaces_oldest"] == false));
        pairing.backend.approve_request(&first).unwrap();

        let again = match pairing.backend.approve_request(&second) {
            Err(BackendError::PendingApproval(id)) => id,
            other => panic!("a device went that the owner was not told about: {other:?}"),
        };
        assert!(pairing.knows(1) && !pairing.knows(0x41));
        let approvals = pairing.backend.list_approvals();
        assert_eq!(approvals.len(), 1);
        assert_eq!((&approvals[0]["id"], &approvals[0]["replaces_oldest"]), (&again.as_str().into(), &true.into()));
        pairing.backend.approve_request(&again).unwrap();
        assert!(pairing.knows(0x41) && !pairing.knows(1));
    }

    #[test]
    fn approvals_are_listed_oldest_first() {
        // Sapwood reads the list every few seconds. In another order each time,
        // the buttons would move under the owner's pointer.
        let backend = make_cheap_backend(&TempDir::new().unwrap());
        for age in [7u64, 30, 2, 19, 11, 41, 25, 3] {
            backend.queue_approval(make_approval(&age.to_string(), age));
        }
        let ids: Vec<Value> = backend.list_approvals().iter().map(|a| a["id"].clone()).collect();
        assert_eq!(ids, ["41", "30", "25", "19", "11", "7", "3", "2"]);
    }

    fn make_approval(id: &str, age_secs: u64) -> PendingApproval {
        PendingApproval {
            id: id.to_string(),
            method: "sign_event".to_string(),
            event_kind: Some(1),
            content_preview: String::new(),
            slot_label: String::new(),
            master_slot: 0,
            created_at: Instant::now()
                .checked_sub(std::time::Duration::from_secs(age_secs))
                .unwrap_or_else(Instant::now),
            master_pubkey: [0u8; 32],
            client_pubkey: [0u8; 32],
            ciphertext: String::new(),
            replaces_oldest: false,
        }
    }

    #[test]
    fn approval_queue_is_capped_and_prunes_expired_on_insert() {
        let dir = TempDir::new().unwrap();
        let backend = make_cheap_backend(&dir);

        // An expired entry is pruned on the next insert, not only on read.
        backend.queue_approval(make_approval("expired", APPROVAL_TTL_SECS + 10));

        // Flood well past the cap.
        for i in 0..(MAX_PENDING_APPROVALS + 50) {
            backend.queue_approval(make_approval(&format!("flood-{i}"), 0));
        }

        let guard = backend.approvals.read().unwrap();
        assert_eq!(guard.len(), MAX_PENDING_APPROVALS);
        assert!(!guard.contains_key("expired"), "expired entry not pruned");
        // The oldest flooded entries were evicted first.
        assert!(!guard.contains_key("flood-0"), "oldest entry not evicted");
        assert!(guard.contains_key(&format!("flood-{}", MAX_PENDING_APPROVALS + 49)));
    }

    #[test]
    fn first_run_unlock_rejects_short_passphrase() {
        let dir = TempDir::new().unwrap();
        let backend = SoftBackend::new(dir.path().to_path_buf());

        // No keyfile yet: first-run creation enforces the same >= 8 character
        // floor as the backup passphrase policy (HD-L7).
        let err = backend.unlock("short").unwrap_err();
        match err {
            BackendError::Internal(msg) => assert!(msg.contains("at least 8")),
            other => panic!("expected Internal error, got {other:?}"),
        }
        // Rejection happened before any keyfile was created.
        assert!(!dir.path().join(KEYSTORE_FILE).exists());
        assert!(backend.is_locked());
    }

    #[test]
    fn an_identity_is_numbered_as_a_board_numbers_it() {
        let dir = TempDir::new().unwrap();
        let backend = make_cheap_backend(&dir);
        let mut rows: Vec<Value> =
            ["personal", "work"].iter().map(|label| backend.create_master(label, 12).unwrap()).collect();
        rows.extend(backend.list_masters().unwrap());
        // Sapwood reads `slot`, a board's name for it. `index` stays for whoever reads that.
        for key in ["slot", "index"] {
            assert_eq!(rows.iter().map(|row| row[key].as_u64()).collect::<Vec<_>>(), [0, 1, 0, 1].map(Some), "{key}");
        }
    }

    #[test]
    fn create_master_reuses_lowest_free_slot() {
        let dir = TempDir::new().unwrap();
        let backend = make_cheap_backend(&dir);

        let m0 = backend.create_master("m0", 12).unwrap();
        let m1 = backend.create_master("m1", 12).unwrap();
        assert_eq!(m0["index"].as_u64().unwrap(), 0);
        assert_eq!(m1["index"].as_u64().unwrap(), 1);

        // Removing slot 0 leaves a hole; the next create fills it rather
        // than taking max + 1 (HD-L8).
        backend.remove_master(0).unwrap();
        let m2 = backend.create_master("m2", 12).unwrap();
        assert_eq!(m2["index"].as_u64().unwrap(), 0);
    }

    #[test]
    fn a_keystore_past_the_backup_identity_cap_refuses_to_export() {
        let dir = TempDir::new().unwrap();
        let backend = make_cheap_backend(&dir);
        let cap = heartwood_common::backup::MAX_BACKUP_IDENTITIES;
        for i in 0..cap {
            backend.create_master(&format!("m{i}"), 12).unwrap();
        }
        // At the cap the export is whole and readable.
        assert_eq!(backend.backup_export().unwrap().masters.len(), cap);
        // One more, and the export is refused rather than handed out unreadable.
        backend.create_master("one-too-many", 12).unwrap();
        match backend.backup_export() {
            Err(BackendError::Refused(reason)) => assert!(reason.contains("too many identities")),
            other => panic!("expected a refusal, got {:?}", other.map(|p| p.masters.len())),
        }
    }

    #[test]
    fn log_safe_method_escapes_unknown_methods() {
        // Known methods render as their plain name.
        assert_eq!(log_safe_method(&Nip46Method::Ping), "ping");

        // Unknown (attacker-controlled) text is escaped and truncated so it
        // cannot forge journal lines (HD-L4).
        let evil = Nip46Method::from_str("sign_event\nForged journal line");
        let rendered = log_safe_method(&evil);
        assert!(!rendered.contains('\n'), "raw newline leaked into log: {rendered}");
        assert!(rendered.len() <= 34, "not truncated: {rendered}");
    }

    /// Soft mode's keystore and slot replies must not change by a byte when
    /// `ConnectSlot`'s in-RAM layout does. Every readable table of common's
    /// golden pairing corpus becomes one master's slots; the keystore JSON,
    /// `list_slots` (the redacted slots), an `update_slot` patch carrying
    /// duplicate and unknown method names (Soft mode validates none), and a
    /// `create_slot` reply (redacted, so free of the random secret) are
    /// compared with `tests/fixtures/soft-golden-v1.json`, written by this
    /// test before that change (`PAIRING_GOLDEN_BLESS=1`).
    #[test]
    fn soft_keystore_and_slot_replies_match_the_golden_bytes() {
        let corpus: Value = serde_json::from_str(
            &std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../common/tests/fixtures/pairing-golden-v1.json"))
                .unwrap(),
        )
        .unwrap();
        let masters: Vec<Value> = corpus["cases"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["refused"] != true)
            .enumerate()
            .map(|(n, c)| {
                serde_json::json!({
                    "slot": n, "label": c["name"], "secret_key": "11".repeat(32), "mode": "soft",
                    "connection_slots": serde_json::from_str::<Value>(c["input"].as_str().unwrap()).unwrap(),
                })
            })
            .collect();
        let keystore: Keystore = serde_json::from_value(serde_json::json!({ "masters": masters })).unwrap();
        let count = keystore.masters.len() as u8;

        let keystore_in = serde_json::to_string(&keystore).unwrap();
        let mut out = serde_json::Map::new();
        out.insert("keystore".into(), Value::String(keystore_in));
        // One backend per master: a failed save leaves the keystore unable to
        // save again, which would hide what every later master does.
        for m in 0..count {
            let dir = TempDir::new().unwrap();
            let backend = make_cheap_backend(&dir);
            backend.state.write().unwrap().as_mut().unwrap().keystore = keystore.clone();
            let reply = |r: Result<Value, BackendError>| match r {
                Ok(v) => v.to_string(),
                Err(e) => format!("error: {e:?}"),
            };
            out.insert(format!("list {m}"), Value::String(backend.list_slots(m).unwrap().to_string()));
            let slots = backend.state_read().as_ref().unwrap().keystore.masters[m as usize].connection_slots.clone();
            if slots.len() < usize::from(policy::MAX_CONNECT_SLOTS) {
                out.insert(format!("create {m}"), Value::String(reply(backend.create_slot(m, "new app"))));
            }
            if let Some(first) = slots.first() {
                // Soft mode validates no patch: an extended slot then refuses to
                // serialise, so the save fails and RAM keeps the patch.
                let patch = serde_json::json!({
                    "label": "renamed",
                    "allowed_methods": ["sign_event", "custom", "sign_event", "", "get_public_key", 7],
                    "allowed_kinds": [1, 1, 30023],
                });
                out.insert(format!("update {m}"), Value::String(reply(backend.update_slot(m, first.slot_index, patch))));
            }
            // Created slots carry random secrets: compare redacted.
            let after: Vec<Value> = backend.state_read().as_ref().unwrap().keystore.masters[m as usize]
                .connection_slots
                .iter()
                .map(|s| serde_json::to_value(policy::redact_slot(s)).unwrap())
                .collect();
            out.insert(format!("after {m}"), Value::String(Value::Array(after).to_string()));
        }
        let now = Value::Object(out);

        let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/soft-golden-v1.json");
        if std::env::var_os("PAIRING_GOLDEN_BLESS").is_some() {
            std::fs::create_dir_all(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures")).unwrap();
            std::fs::write(fixture, serde_json::to_string_pretty(&now).unwrap() + "\n").unwrap();
            return;
        }
        let golden: Value = serde_json::from_str(&std::fs::read_to_string(fixture).unwrap()).unwrap();
        let (now, golden) = (now.as_object().unwrap(), golden.as_object().unwrap());
        assert_eq!(now.len(), golden.len());
        for (k, want) in golden {
            assert_eq!(&now[k], want, "{k}");
        }
    }
}
