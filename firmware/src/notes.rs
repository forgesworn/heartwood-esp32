//! Bearer-note locker: NVS persistence and the USB frame handler.
//!
//! The lifecycle model and wire protocol live host-tested in
//! `heartwood_common::{note_store, note_cmd}`; this module wires them to the
//! board — an NVS namespace of its own for the blobs, `fill_random` for
//! secrets, and the shared approval loop for every gated command. See
//! docs/plans/2026-08-18-note-locker-goal.md.
//!
//! No note SECRET is ever part of a backup export: a bearer note restored
//! onto two boards is a double-spend waiting to happen, so notes are
//! unrecoverable by design. What a backup does carry (#86) is
//! [`backup_inventory`]: one non-spendable line per readable note, holding
//! the public commitment the mint already files it under, plus amount, mint,
//! state and timestamps. It makes a dead board a legible, provable loss; it
//! restores nothing, and the import side has no path from it to this
//! module. The rule is recorded here, where the data lives.
//!
//! At-rest sealing: note blobs ride the same unlock as the seeds. A random
//! 32-byte **note key** is sealed under the board's data key
//! (`heartwood_common::data_key`) into this namespace's `nk` blob, opened
//! once at unlock at no KDF cost, and retained in RAM for the boot. Earlier
//! firmware wrapped it with `seed_cipher::encrypt_seed` under the PIN/vault
//! secret; such an `nk` still opens, and is moved onto the data key the first
//! time it does; each record blob is sealed under it via
//! `note_seal` at the `NoteStorage` boundary, verify-after-seal before every
//! write. `sync_sealed` makes the sealed state converge with the seeds'
//! at-rest state from any torn intermediate (enable, disable, PIN change,
//! or pre-locker firmware), and NOTHING here ever deletes a blob it cannot
//! read. At-rest changes are refused in WiFi-standalone mode while notes
//! are held (`any_held`), because this sync machinery only runs on the USB
//! path.

use esp_idf_svc::nvs::{EspNvs, EspNvsPartition, NvsDefault};
// Every key in the locker's namespace holds value or guards it (a note
// record is bearer money, `idx` finds them, `nk` opens them, `cash` keeps
// derivation indices unique), so none of them is ever erased to make room:
// a write that does not fit fails as a locker storage error instead.
use crate::nvs::ReplaceBlob;

use heartwood_common::note_cmd::{
    self, Approval, Earned, GatedCmd, GrantClient, NoteCmdContext, SpendGrant, WrapFn,
};
use heartwood_common::device_identity::{
    self, DeviceIdentityProof, IDENTITY_SEED_LEN,
};
use heartwood_common::note_fmt::{amount_and_host, amount_and_host_line, CARD_LINE_CHARS};
use heartwood_common::data_key;
use heartwood_common::note_seal;
use heartwood_common::note_store::{
    NoteError, NoteMeta, NoteStorage, NoteStore, StorageError, ID_LEN, MAX_NOTES, SECRET_LEN,
};
use heartwood_common::seed_cipher;
use heartwood_common::trust::TrustList;
use heartwood_common::types::{FRAME_TYPE_NACK, FRAME_TYPE_NOTE_RESP};
use zeroize::Zeroize;

use crate::protocol;
use crate::serial::SerialPort;

/// Own namespace on the shared NVS partition — the locker's churn (a few
/// writes per human-paced spend) stays legible in nvs_stats and is trivially
/// excludable from anything that walks the `heartwood` namespace.
const NAMESPACE: &str = "hw_notes";
/// The board-pinning key has its own namespace, deliberately separate from
/// master identities and note state. A complete factory/PIN wipe erases the
/// NVS partition and therefore makes a wiped board a new board to TOFU hosts.
const IDENTITY_NAMESPACE: &str = "hw_device";
const IDENTITY_KEY: &str = "ed25519";
const INDEX_KEY: &str = "idx";
/// The wrapped note key: `data_key::seal_note_key(dk, note_key)`, or
/// `seed_cipher::encrypt_seed(secret, note_key)` as earlier firmware wrote it.
const NK_KEY: &str = "nk";
/// The gift-wrap ledger (`wrap_ledger::WrapLedger::encode`): which wraps the
/// owner has decided on, so a catch-up REQ does not re-offer them.
const WRAPS_KEY: &str = "wraps";
/// Trusted senders (`trust::TrustList::encode`): wraps sealed by these are
/// stored without a hold.
const TRUST_KEY: &str = "trust";
/// The cash registry blob (`cash_store::CashRegistry::encode`): which mints
/// this device can derive LUD-25 note secrets for, and how far up each
/// ladder it has walked. Short like every other key here — ESP-IDF caps an
/// NVS key at 15 characters.
const CASH_KEY: &str = "cash";
const TRUST_BUF: usize = 1 + heartwood_common::trust::MAX_TRUSTED * 32;
/// Version byte, then per mint: a length-prefixed host (<= MAX_HOST_LEN), a
/// 64-byte node and a u32 index. Sized for the worst case so a full registry
/// still reads back — a short buffer here would present as "unreadable",
/// which this treats as empty, which would silently restart every ladder.
const CASH_BUF: usize = 1
    + heartwood_common::cash_store::MAX_CASH_MINTS
        * (1 + heartwood_common::note_store::MAX_HOST_LEN + 64 + 4);
const WRAPS_BUF: usize = 16 + heartwood_common::wrap_ledger::RING_LEN * heartwood_common::wrap_ledger::ID_PREFIX_LEN;

/// A note blob is ~120 B for typical hosts/labels; the encoded ceiling with
/// every field maxed is under 600. One page of index is 16 ids × 8 bytes.
const NOTE_BUF: usize = 640;
const INDEX_BUF: usize = MAX_NOTES * ID_LEN;

/// NVS-backed [`NoteStorage`]. The index is the concatenation of 8-byte ids —
/// fixed-width, so a torn length is detectable as "not a multiple of 8", the
/// same integrity trick lnurl-vault's index uses.
pub struct NoteNvs {
    nvs: EspNvs<NvsDefault>,
    /// Set on any failed write/delete so `get_info` can stop reporting a
    /// storage that is refusing writes as "ok" — the per-command error is
    /// storage_full either way, and this field is what lets the wallet tell
    /// "at cap, delete something" from "storage is failing, deleting cannot
    /// help".
    failed: bool,
    /// The unwrapped note key, retained in RAM for the boot. `Some` exactly
    /// when at-rest is on and this boot has unlocked (or enabled it): saves
    /// seal, loads open. `None`: records pass through plaintext, and sealed
    /// blobs are held aside in `sealed_pending` rather than decoded.
    key: Option<[u8; note_seal::KEY_LEN]>,
    /// Ids whose blobs are sealed and unreadable this boot (no key yet).
    /// The notes behind them are intact; they are counted, never deleted,
    /// and re-loaded after `sync_sealed` supplies the key.
    sealed_pending: alloc_vec::Vec<String>,
}

impl NoteStorage for NoteNvs {
    fn load_index(&mut self) -> Result<Option<alloc_vec::Vec<String>>, StorageError> {
        let mut buf = [0u8; INDEX_BUF];
        match self.nvs.get_blob(INDEX_KEY, &mut buf) {
            Ok(None) => Ok(None),
            Ok(Some(bytes)) => {
                if bytes.len() % ID_LEN != 0 {
                    log::error!(
                        "[notes] index blob is {} bytes, not a multiple of {ID_LEN}; treating as unreadable",
                        bytes.len()
                    );
                    return Err(StorageError);
                }
                let mut ids = alloc_vec::Vec::new();
                for chunk in bytes.chunks(ID_LEN) {
                    match core::str::from_utf8(chunk) {
                        Ok(s) => ids.push(s.to_string()),
                        Err(_) => return Err(StorageError),
                    }
                }
                Ok(Some(ids))
            }
            Err(e) => {
                log::error!("[notes] index read failed: {e}");
                Err(StorageError)
            }
        }
    }

    fn save_index(&mut self, ids: &[String]) -> Result<(), StorageError> {
        let mut blob = alloc_vec::Vec::with_capacity(ids.len() * ID_LEN);
        for id in ids {
            blob.extend_from_slice(id.as_bytes());
        }
        self.nvs.replace_blob_in_place(INDEX_KEY, &blob).map_err(|e| {
            log::error!("[notes] index write failed: {e}");
            self.failed = true;
            StorageError
        })
    }

    fn load_note(&mut self, id: &str) -> Result<Option<alloc_vec::Vec<u8>>, StorageError> {
        // A sealed blob can be larger than the plaintext record by the seal
        // overhead; size the stack buffer for both.
        let mut buf = [0u8; NOTE_BUF + note_seal::OVERHEAD];
        let result = match self.nvs.get_blob(id, &mut buf) {
            Ok(None) => Ok(None),
            Ok(Some(bytes)) if note_seal::is_sealed(bytes) => match &self.key {
                Some(key) => match note_seal::open(key, bytes) {
                    Ok(plain) => Ok(Some(plain)),
                    Err(_) => {
                        // Wrong key or tampered — refuse the record; the
                        // bytes stay on flash untouched.
                        log::error!("[notes] {id}: sealed blob did not open under this boot's key");
                        Err(StorageError)
                    }
                },
                None => {
                    // Intact but unreadable until unlock. Held aside, not
                    // reported as damage.
                    if !self.sealed_pending.iter().any(|s| s == id) {
                        self.sealed_pending.push(id.to_string());
                    }
                    Err(StorageError)
                }
            },
            Ok(Some(bytes)) => Ok(Some(bytes.to_vec())),
            Err(e) => {
                log::error!("[notes] read {id} failed: {e}");
                Err(StorageError)
            }
        };
        // The raw blob embeds the secret; scrub the stack copy.
        buf.zeroize();
        result
    }

    fn save_note(&mut self, id: &str, blob: &[u8]) -> Result<(), StorageError> {
        let stored: alloc_vec::Vec<u8>;
        let to_write: &[u8] = match &self.key {
            Some(key) => {
                let mut nonce = [0u8; note_seal::NONCE_LEN];
                crate::fill_random(&mut nonce);
                stored = note_seal::seal(key, blob, &nonce);
                // VERIFY-AFTER-SEAL before anything touches flash: a blob
                // that cannot decrypt back to the record must never replace
                // one that could (the seed path's rule, applied to money).
                match note_seal::open(key, &stored) {
                    Ok(mut back) if back == blob => back.zeroize(),
                    _ => {
                        log::error!("[notes] {id}: seal verification failed — refusing to write");
                        self.failed = true;
                        return Err(StorageError);
                    }
                }
                &stored
            }
            None => blob,
        };
        self.nvs.replace_blob_in_place(id, to_write).map_err(|e| {
            log::error!("[notes] write {id} failed: {e}");
            self.failed = true;
            StorageError
        })
    }

    fn delete_note(&mut self, id: &str) -> Result<(), StorageError> {
        self.nvs.remove(id).map(|_| ()).map_err(|e| {
            log::error!("[notes] delete {id} failed: {e}");
            self.failed = true;
            StorageError
        })
    }

    fn save_trust(&mut self, blob: &[u8]) -> Result<(), StorageError> {
        self.nvs.replace_blob_in_place(TRUST_KEY, blob).map_err(|e| {
            log::error!("[notes] trust list write failed: {e}");
            self.failed = true;
            StorageError
        })
    }

    /// The cash registry, read back rather than cached, because the counter
    /// inside it is the thing that must never come back low.
    fn load_cash(&mut self) -> Result<Option<alloc_vec::Vec<u8>>, StorageError> {
        let mut buf = [0u8; CASH_BUF];
        match self.nvs.get_blob(CASH_KEY, &mut buf) {
            Ok(Some(bytes)) => Ok(Some(bytes.to_vec())),
            Ok(None) => Ok(None),
            Err(e) => {
                log::warn!("[notes] cash registry read failed: {e}");
                Err(StorageError)
            }
        }
    }

    /// A failure here is what stops a derived secret existing at all: the
    /// caller takes an index, writes the counter, and only then derives. See
    /// `note_store::take_derived`.
    fn save_cash(&mut self, blob: &[u8]) -> Result<(), StorageError> {
        self.nvs.replace_blob_in_place(CASH_KEY, blob).map_err(|e| {
            log::error!("[notes] cash registry write failed: {e}");
            self.failed = true;
            StorageError
        })
    }
}

// The common crate is no_std/alloc; keep the type paths uniform here.
mod alloc_vec {
    pub use std::vec::Vec;
}
use std::string::{String, ToString};

/// Storage stand-in for a boot where the namespace itself would not open:
/// reads say "nothing here", writes fail. Paired with
/// `NoteStore::storage_unavailable`, it keeps the fail-closed semantics
/// without a special store mode — and without making a broken locker take
/// the signer down with it.
struct NullStorage;

impl NoteStorage for NullStorage {
    fn load_index(&mut self) -> Result<Option<alloc_vec::Vec<String>>, StorageError> {
        Err(StorageError)
    }
    fn save_index(&mut self, _ids: &[String]) -> Result<(), StorageError> {
        Err(StorageError)
    }
    fn load_note(&mut self, _id: &str) -> Result<Option<alloc_vec::Vec<u8>>, StorageError> {
        Err(StorageError)
    }
    fn save_note(&mut self, _id: &str, _blob: &[u8]) -> Result<(), StorageError> {
        Err(StorageError)
    }
    fn delete_note(&mut self, _id: &str) -> Result<(), StorageError> {
        Err(StorageError)
    }
    // Spelled out rather than left to the trait defaults. They happen to say
    // nearly the same thing, but "this storage cannot keep a counter" is the
    // whole reason a derived secret must not be minted here, and a reader
    // should not have to go and check the trait to learn it.
    fn load_cash(&mut self) -> Result<Option<alloc_vec::Vec<u8>>, StorageError> {
        Err(StorageError)
    }
    fn save_cash(&mut self, _blob: &[u8]) -> Result<(), StorageError> {
        Err(StorageError)
    }
}

/// Concrete storage so `storage_state()` can inspect the runtime failure
/// flag — a `Box<dyn NoteStorage>` would hide it.
enum Storage {
    Nvs(NoteNvs),
    Null(NullStorage),
}

impl NoteStorage for Storage {
    fn load_index(&mut self) -> Result<Option<alloc_vec::Vec<String>>, StorageError> {
        match self {
            Storage::Nvs(s) => s.load_index(),
            Storage::Null(s) => s.load_index(),
        }
    }
    fn save_index(&mut self, ids: &[String]) -> Result<(), StorageError> {
        match self {
            Storage::Nvs(s) => s.save_index(ids),
            Storage::Null(s) => s.save_index(ids),
        }
    }
    fn load_note(&mut self, id: &str) -> Result<Option<alloc_vec::Vec<u8>>, StorageError> {
        match self {
            Storage::Nvs(s) => s.load_note(id),
            Storage::Null(s) => s.load_note(id),
        }
    }
    fn save_note(&mut self, id: &str, blob: &[u8]) -> Result<(), StorageError> {
        match self {
            Storage::Nvs(s) => s.save_note(id, blob),
            Storage::Null(s) => s.save_note(id, blob),
        }
    }
    fn delete_note(&mut self, id: &str) -> Result<(), StorageError> {
        match self {
            Storage::Nvs(s) => s.delete_note(id),
            Storage::Null(s) => s.delete_note(id),
        }
    }
    fn save_trust(&mut self, blob: &[u8]) -> Result<(), StorageError> {
        match self {
            Storage::Nvs(s) => s.save_trust(blob),
            Storage::Null(s) => s.save_trust(blob),
        }
    }
    // EVERY NoteStorage method has to be delegated here. These two were not,
    // and the trait's defaults answered instead: save_cash returned
    // Err(StorageError) for every write, load_cash returned Ok(None) for
    // every read. On the bench that surfaced as provision_cash_node failing
    // with `storage_full` on a board with 156 free NVS entries -- the write
    // never reached NVS at all -- and it would also have meant an empty
    // registry at every boot even if it had. Native tests cannot catch it:
    // they drive the store through MemStorage, which implements the methods
    // directly and never passes through this enum.
    fn load_cash(&mut self) -> Result<Option<alloc_vec::Vec<u8>>, StorageError> {
        match self {
            Storage::Nvs(s) => s.load_cash(),
            Storage::Null(s) => s.load_cash(),
        }
    }
    fn save_cash(&mut self, blob: &[u8]) -> Result<(), StorageError> {
        match self {
            Storage::Nvs(s) => s.save_cash(blob),
            Storage::Null(s) => s.save_cash(blob),
        }
    }
}

/// The one shared locker instance. Two surfaces reach it — the USB frame
/// handler on the main loop and the `heartwood_note_*` NIP-46 arms on the
/// relay loop — the exact two-consumers problem lnurl-vault solves with
/// `vault_lock.c`; here the Mutex is the arbitration. Only one surface is
/// ever live per boot (USB mode has no relay loop; WiFi mode NACKs the USB
/// note frames), so contention is structural belt-and-braces, not a hot
/// path.
static LOCKER: std::sync::Mutex<Option<Notes>> = std::sync::Mutex::new(None);

/// Run `f` with the locker. Panics if `init` has not run — it is called
/// unconditionally at boot, before either serving surface exists.
pub fn with_locker<R>(f: impl FnOnce(&mut Notes) -> R) -> R {
    let mut guard = LOCKER.lock().expect("note locker poisoned");
    f(guard.as_mut().expect("note locker used before init"))
}

/// The locker: store + storage + the boot-time diagnosis `storage_state()`
/// folds runtime failures into.
pub struct Notes {
    pub store: NoteStore,
    storage: Storage,
    device_identity: DeviceIdentityNvs,
    boot_state: &'static str,
    /// Senders whose wraps skip the RECEIVE card. Loaded at boot; a blob
    /// that does not decode is an empty list, never a guess.
    pub trust: TrustList,
    /// Which mints this device can derive note secrets for. Same rule as the
    /// trust list: a blob that does not decode is an empty registry, never a
    /// guess. Empty costs a provisioning round trip; a guessed counter costs
    /// somebody's note.
    pub cash: heartwood_common::cash_store::CashRegistry,
    /// Single-use permission for a `mark_spent` to ride the `export_secret`
    /// hold that just released the same note to the same client (#129).
    ///
    /// RAM ONLY, deliberately: there is no NVS key for this and there must
    /// not be one. The hold proves a human was present a moment ago, and a
    /// board that has rebooted since cannot know that. A grant surviving a
    /// power cycle would be a card the owner never saw.
    pub grants: SpendGrant,
}

/// The private seed used only to prove a physical board over the cable.
///
/// It is deliberately read, used and wiped per challenge rather than retained
/// in the long-lived locker state. A missing key is created exactly once at
/// boot; malformed, blank or unreadable existing state is never overwritten
/// because silently changing a pinned board identity trains a host to ignore
/// the warning this mechanism exists to provide.
struct DeviceIdentityNvs {
    nvs: Option<EspNvs<NvsDefault>>,
}

impl DeviceIdentityNvs {
    fn open(partition: EspNvsPartition<NvsDefault>) -> Self {
        let Ok(nvs) = EspNvs::new(partition, IDENTITY_NAMESPACE, true) else {
            log::error!("[identity] namespace unavailable; cable identity disabled");
            return Self { nvs: None };
        };
        let mut identity = Self { nvs: Some(nvs) };
        identity.ensure_at_boot();
        identity
    }

    fn read_seed(&self) -> Result<Option<[u8; IDENTITY_SEED_LEN]>, &'static str> {
        let Some(nvs) = &self.nvs else {
            return Err("identity storage unavailable");
        };
        let mut seed = [0u8; IDENTITY_SEED_LEN];
        match nvs.get_blob(IDENTITY_KEY, &mut seed) {
            Ok(None) => Ok(None),
            Ok(Some(bytes)) if bytes.len() == IDENTITY_SEED_LEN => {
                if device_identity::seed_is_blank(&seed) {
                    seed.zeroize();
                    Err("identity seed is blank")
                } else {
                    Ok(Some(seed))
                }
            }
            Ok(Some(_)) => {
                seed.zeroize();
                Err("identity seed has invalid length")
            }
            Err(_) => {
                seed.zeroize();
                Err("identity seed could not be read")
            }
        }
    }

    fn ensure_at_boot(&mut self) {
        match self.read_seed() {
            Ok(Some(mut seed)) => {
                seed.zeroize();
            }
            Err(error) => {
                log::error!("[identity] {error}; cable identity disabled");
            }
            Ok(None) => {
                let Some(nvs) = self.nvs.as_mut() else {
                    return;
                };
                let mut seed = [0u8; IDENTITY_SEED_LEN];
                crate::fill_random(&mut seed);
                if device_identity::seed_is_blank(&seed) {
                    log::error!("[identity] RNG produced a blank seed; cable identity disabled");
                    seed.zeroize();
                    return;
                }
                if nvs.replace_blob_in_place(IDENTITY_KEY, &seed).is_err() {
                    log::error!("[identity] could not persist generated seed; cable identity disabled");
                    seed.zeroize();
                    return;
                }
                let verified = self
                    .read_seed()
                    .ok()
                    .flatten()
                    .is_some_and(|mut stored| {
                        let matches = stored == seed;
                        stored.zeroize();
                        matches
                    });
                seed.zeroize();
                if verified {
                    log::info!("[identity] generated and persisted cable identity");
                } else {
                    log::error!("[identity] generated seed did not read back; cable identity disabled");
                }
            }
        }
    }

    fn prove(&mut self, nonce: &[u8]) -> Result<DeviceIdentityProof, &'static str> {
        let mut seed = self
            .read_seed()?
            .ok_or("identity seed is absent")?;
        let proof = device_identity::sign_challenge(&seed, nonce).ok_or("identity signing refused");
        seed.zeroize();
        proof
    }
}

impl Notes {
    fn load_trust(storage: &mut Storage) -> TrustList {
        let Storage::Nvs(nvs) = storage else {
            return TrustList::new();
        };
        let mut buf = [0u8; TRUST_BUF];
        match nvs.nvs.get_blob(TRUST_KEY, &mut buf) {
            Ok(Some(bytes)) => TrustList::decode(bytes).unwrap_or_else(|| {
                log::warn!("[notes] trust list unreadable; treating as empty");
                TrustList::new()
            }),
            Ok(None) => TrustList::new(),
            Err(e) => {
                log::warn!("[notes] trust list read failed: {e}");
                TrustList::new()
            }
        }
    }

    fn load_cash(storage: &mut Storage) -> heartwood_common::cash_store::CashRegistry {
        use heartwood_common::cash_store::CashRegistry;
        let Storage::Nvs(nvs) = storage else {
            return CashRegistry::new();
        };
        let mut buf = [0u8; CASH_BUF];
        match nvs.nvs.get_blob(CASH_KEY, &mut buf) {
            Ok(Some(bytes)) => CashRegistry::decode(bytes).unwrap_or_else(|| {
                // Not a guess. A salvaged counter can come back low, and a low
                // counter re-issues a secret the mint already has a note
                // against. Empty means the next `new_secret` with a host says
                // so, and the owner provisions again.
                log::warn!("[notes] cash registry unreadable; treating as empty");
                CashRegistry::new()
            }),
            Ok(None) => CashRegistry::new(),
            Err(e) => {
                log::warn!("[notes] cash registry read failed: {e}");
                CashRegistry::new()
            }
        }
    }
}

/// Is this seal signer a trusted sender? Read on the relay loop for every
/// opened wrap.
pub fn is_trusted_sender(pubkey: &[u8; 32]) -> bool {
    with_locker(|notes| notes.trust.contains(pubkey))
}

/// Would the locker take one more note from this sender? The letterbox
/// cap for a stranger, the locker's own cap for a trusted one.
pub fn has_room_for_wrap_from(pubkey: &[u8; 32]) -> bool {
    with_locker(|notes| notes.store.has_room_for_received(notes.trust.contains(pubkey)))
}

impl Notes {
    /// The `storage` string `get_info` reports, computed per call so a write
    /// that failed after boot shows up: boot diagnosis first, then the
    /// vault-protocol "full" (out of free pages is the realistic runtime
    /// failure on a shared NVS partition, and "delete notes" genuinely is
    /// the wrong advice the state exists to prevent).
    fn storage_state(&self) -> &'static str {
        match &self.storage {
            Storage::Null(_) => "unavailable",
            Storage::Nvs(nvs) => {
                if self.boot_state != "ok" {
                    self.boot_state
                } else if nvs.failed {
                    "full"
                } else {
                    "ok"
                }
            }
        }
    }
}

/// Bring the locker up and install it as THE locker. Never erases anything
/// on any failure — a boot that cannot read its notes reports that and
/// refuses creation (the model fails closed), and recovery is a reboot,
/// never a wipe.
pub fn init(partition: EspNvsPartition<NvsDefault>) {
    let notes = build(partition);
    NOTES_HELD.store(notes.any_held(), core::sync::atomic::Ordering::Relaxed);
    *LOCKER.lock().expect("note locker poisoned") = Some(notes);
}

fn build(partition: EspNvsPartition<NvsDefault>) -> Notes {
    // This opens its own namespace. It remains available on a PIN-locked boot
    // so a host can reject a swapped cable device before attempting unlock.
    let device_identity = DeviceIdentityNvs::open(partition.clone());
    let nvs = match EspNvs::new(partition, NAMESPACE, true) {
        Ok(nvs) => nvs,
        Err(e) => {
            // The signer must not die for its sidecar: run with a locker
            // that reports "unavailable" and refuses everything mutating.
            log::error!("[notes] namespace init failed: {e}");
            return Notes {
                store: NoteStore::storage_unavailable(MAX_NOTES),
                storage: Storage::Null(NullStorage),
                device_identity,
                boot_state: "unavailable",
                trust: TrustList::new(),
                // Empty, and it stays empty: with no namespace there is
                // nowhere to persist a counter, so `new_secret` with a host
                // refuses rather than deriving against one that cannot
                // survive a reboot. Exactly the storage-unavailable posture
                // the rest of this branch takes.
                cash: heartwood_common::cash_store::CashRegistry::new(),
                grants: SpendGrant::new(),
            };
        }
    };
    let mut storage = NoteNvs {
        nvs,
        failed: false,
        key: None,
        sealed_pending: alloc_vec::Vec::new(),
    };
    let outcome = NoteStore::load(&mut storage, MAX_NOTES);
    let boot_state = if !outcome.store.index_known() {
        log::error!("[notes] index unreadable this boot — refusing note creation");
        "index_unreadable"
    } else {
        let sealed = storage.sealed_pending.len();
        if sealed > 0 {
            log::info!("[notes] {sealed} sealed note(s) awaiting unlock");
        }
        // `skipped` includes the sealed-pending ids (they refused to load);
        // anything beyond those is genuine damage. The blobs stay on flash
        // either way; counts are not statements about how many notes exist.
        // Loud, because this is someone's money.
        let damaged = outcome
            .skipped
            .iter()
            .filter(|id| !storage.sealed_pending.contains(id))
            .count();
        if damaged > 0 {
            log::error!("[notes] {damaged} note blob(s) unreadable (not merely sealed) — left on flash");
        }
        let (count, pending) = outcome.store.counts();
        log::info!("[notes] loaded {count} note(s), {pending} pending");
        "ok"
    };
    let mut storage = Storage::Nvs(storage);
    let trust = Notes::load_trust(&mut storage);
    if !trust.is_empty() {
        log::info!("[notes] {} trusted sender(s)", trust.len());
    }
    let cash = Notes::load_cash(&mut storage);
    if !cash.is_empty() {
        // The hosts and their next index, never the nodes: a node in the log
        // is every note secret at that mint.
        for (host, next_index) in cash.hosts() {
            log::info!("[notes] cash mint {host}, next index {next_index}");
        }
    }
    Notes {
        store: outcome.store,
        storage,
        device_identity,
        boot_state,
        trust,
        cash,
        grants: SpendGrant::new(),
    }
}

/// Whether the device holds any notes (loaded, sealed or unreadable), for
/// code with no locker in scope — the WiFi-standalone tier consults this
/// before allowing an at-rest change it could not sync notes through. Set at
/// init and re-stored after every note command (USB frame or relay method),
/// so it stays fresh in both modes.
static NOTES_HELD: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn any_notes_held() -> bool {
    NOTES_HELD.load(core::sync::atomic::Ordering::Relaxed)
}

/// Counts that are safe to show on the idle panel. They intentionally disclose
/// neither value, secret, mint nor sender: a locker is a till, not a balance
/// display. Sealed records are still held notes, so they are included even
/// before the at-rest key has been supplied this boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IdleSummary {
    pub held: usize,
    pub received: usize,
    pub pending: usize,
    /// Notes this boot could not read beyond the sealed ones in `held` (see
    /// [`Notes::unreadable_count`]): each holds a slot. Not drawn yet; the
    /// panel's lines are unchanged.
    #[allow(dead_code)]
    pub unreadable: usize,
}

/// Take a momentary, read-only locker summary for the local idle display.
/// Holding the mutex is bounded to three in-memory counters; it performs no
/// flash I/O and cannot change a note or an approval decision.
pub fn idle_summary() -> IdleSummary {
    with_locker(|notes| {
        let (_, pending) = notes.store.counts();
        IdleSummary {
            // Spent records are receipts, not money; a sealed record's state
            // cannot be read yet, so it still counts.
            held: notes.store.live_count() + notes.sealed_count(),
            received: notes.store.received_count(),
            pending,
            unreadable: notes.unreadable_count(),
        }
    })
}

/// What a backup export carries about the locker (#86): a non-spendable
/// inventory line per readable note, and the count of notes it could NOT
/// read so the caller can say so out loud.
///
/// Sealed records awaiting an unlock key, records this boot could not read
/// for any other reason (a newer record format, a sealed blob that would not
/// open, a failed read), and a boot whose index would not read, all mean the
/// locker knows less than the board holds. None is guessed at: the inventory
/// lists what is readable, and `unreadable` is how many notes are known to be
/// missing from it. An operator exporting on a locked board should unlock
/// first.
pub fn backup_inventory() -> (
    alloc_vec::Vec<heartwood_common::backup::NoteInventoryEntry>,
    usize,
) {
    with_locker(|notes| {
        // The sealed records are among the store's unreadable ids (their
        // load failed too), so the larger of the two, never the sum.
        let missing = notes.sealed_count().max(notes.store.unreadable_count());
        let unreadable = if notes.store.index_known() {
            missing
        } else {
            // An unreadable index means the store came up empty and refuses
            // creation; there is no honest count, only "not none".
            missing.max(1)
        };
        (
            heartwood_common::backup::build_note_inventory(&notes.store),
            unreadable,
        )
    })
}

/// The persisted gift-wrap ledger blob, or `None` when there is none (first
/// boot, or a locker with no storage).
pub fn load_wrap_ledger() -> Option<alloc_vec::Vec<u8>> {
    with_locker(|notes| {
        let Storage::Nvs(nvs) = &mut notes.storage else {
            return None;
        };
        let mut buf = [0u8; WRAPS_BUF];
        match nvs.nvs.get_blob(WRAPS_KEY, &mut buf) {
            Ok(Some(bytes)) => Some(bytes.to_vec()),
            Ok(None) => None,
            Err(e) => {
                log::warn!("[notes] wrap ledger unreadable: {e}");
                None
            }
        }
    })
}

/// Persist the gift-wrap ledger. Human-paced: one write per owner decision
/// on a RECEIVE card, never per wrap seen.
pub fn store_wrap_ledger(blob: &[u8]) {
    with_locker(|notes| {
        let Storage::Nvs(nvs) = &mut notes.storage else {
            return;
        };
        if let Err(e) = nvs.nvs.replace_blob_in_place(WRAPS_KEY, blob) {
            log::warn!("[notes] wrap ledger write failed: {e}");
        }
    })
}

impl Notes {
    fn any_held(&self) -> bool {
        let (count, _) = self.store.counts();
        count > 0 || self.sealed_count() > 0 || self.store.unreadable_count() > 0
    }

    /// Indexed notes this boot could not read beyond the sealed ones
    /// awaiting a key ([`Self::sealed_count`], which are among the store's
    /// unreadable ids too): a newer record format, a sealed blob that would
    /// not open under the key, a failed read. They hold slots, so a count of
    /// notes that includes the sealed ones plus this is what the cap is
    /// measured against.
    pub fn unreadable_count(&self) -> usize {
        self.store.unreadable_count().saturating_sub(self.sealed_count())
    }

    /// Whether at-rest must stay on: a note this boot could not read may be
    /// sealed under the note key, and turning at-rest off drops that key's
    /// wrap (and the data key under it) for good. Sealed records with no key
    /// are the long-standing case; an unreadable record is refused the same
    /// way, because this boot cannot tell whether it is sealed.
    fn at_rest_must_stay(&self) -> bool {
        self.sealed_count() > 0 || self.store.unreadable_count() > 0
    }

    /// Sealed records awaiting a key this boot. Included in `get_info`'s
    /// counts — they are held value, not damage.
    pub fn sealed_count(&self) -> usize {
        match &self.storage {
            Storage::Nvs(nvs) => nvs.sealed_pending.len(),
            Storage::Null(_) => 0,
        }
    }
}

/// Make the locker's sealed state converge with the seeds' at-rest state,
/// given the freshly proven unlock secret (PIN digits or 32-byte vault key
/// — the same bytes the seed path used). Called after a successful unlock
/// on a locked boot, and after an at-rest enable or PIN/vault-key change on
/// an unlocked one. Converges from every torn intermediate:
///
///  - `nk` present, key not yet in RAM: unwrap it (one PBKDF2 run), reload
///    the store so sealed records decode, then re-seal any plaintext
///    stragglers a torn enable left behind.
///  - `nk` present, key already in RAM (PIN/vault-key change): re-wrap the
///    SAME note key under the new secret — the sealed records stay valid.
///  - `nk` absent: first enable, self-heal after a torn one, or an at-rest
///    state inherited from pre-locker firmware: mint a note key, wrap it,
///    verify the wrap decrypts, then seal every plaintext record.
///
/// An `nk` that will not decrypt under this secret is reported loudly and
/// left alone — the sealed notes behind it stay on flash for the secret
/// that can open them. Never deletes anything it cannot read.
pub fn sync_sealed(secret: &[u8]) {
    with_locker(|notes| sync_sealed_inner(notes, Some(secret)));
    // Sealing replaces plaintext records (bearer secrets) and rewraps `nk`;
    // zero what that left behind. Reads only, when nothing changed.
    crate::nvs_scrub::run("note sealing");
}

/// [`sync_sealed`] after an unlock that proved no secret (a phone delivered
/// the data key). A note key still wrapped under the PIN or vault key stays
/// sealed until that secret is next used; nothing is lost.
pub fn sync_sealed_with_data_key() {
    with_locker(|notes| sync_sealed_inner(notes, None));
    crate::nvs_scrub::run("note sealing");
}

/// Wrap the note key for `nk`. Under the data key when this boot holds one
/// (fast, and the form every unlocker can open); otherwise under the secret,
/// as earlier firmware did. Either way the wrap is proven to reopen before it
/// is returned: the data-key form directly, the secret form through the
/// reference KDF (see seed_cipher::decrypt_seed_reference).
fn wrap_note_key(
    secret: Option<&[u8]>,
    key: &[u8; note_seal::KEY_LEN],
) -> Option<alloc_vec::Vec<u8>> {
    if let Some(mut dk) = crate::data_key_store::current() {
        let mut nonce = [0u8; data_key::NONCE_LEN];
        crate::fill_random(&mut nonce);
        let blob = data_key::seal_note_key(&dk, key, &nonce);
        let ok = data_key::open_note_key(&dk, &blob).as_ref() == Ok(key);
        dk.zeroize();
        return ok.then(|| blob.to_vec());
    }
    let secret = secret?;
    let mut salt = [0u8; seed_cipher::SALT_LEN];
    let mut nonce = [0u8; seed_cipher::NONCE_LEN];
    crate::fill_random(&mut salt);
    crate::fill_random(&mut nonce);
    esp_idf_hal::delay::FreeRtos::delay_ms(20); // yield for IDLE0
    crate::wdt::feed(); // PBKDF2: nk wrap
    let blob = seed_cipher::encrypt_seed(secret, key, &salt, &nonce);
    esp_idf_hal::delay::FreeRtos::delay_ms(20); // yield for IDLE0
    crate::wdt::feed(); // PBKDF2: wrap verification
    (seed_cipher::decrypt_seed_reference(secret, &blob).as_ref() == Ok(key)).then_some(blob)
}

fn sync_sealed_inner(notes: &mut Notes, secret: Option<&[u8]>) {
    {
        let Storage::Nvs(nvs) = &mut notes.storage else {
            return; // unavailable locker: nothing to seal, nothing to lose
        };

        // 1. Establish the note key in RAM, and decide whether `nk` needs
        // writing. A secret-wrapped `nk` costs a 100k-round PBKDF2 (~26 s on
        // the S3 at opt-z): feed the task watchdog before each one, exactly as
        // pin.rs does, or the 60 s watchdog fires mid-derivation (bench-caught
        // 2026-08-18: two task-wdt reboots inside the verify decrypt). A
        // data-key-wrapped `nk` costs nothing.
        let rewrap = if nvs.key.is_none() {
            // Three stored forms: the data-key seal (82 bytes), and the two
            // secret wraps earlier firmware wrote (92 and 101 bytes).
            let mut buf = [0u8; seed_cipher::MAX_BLOB_LEN];
            let nk = nvs.nvs.get_blob(NK_KEY, &mut buf);
            match nk {
                Ok(Some(blob)) if data_key::is_sealed(blob) => {
                    let Some(mut dk) = crate::data_key_store::current() else {
                        log::error!(
                            "[notes] nk is sealed under the data key, which this boot does not hold — {} sealed note(s) stay sealed",
                            nvs.sealed_pending.len()
                        );
                        return;
                    };
                    let opened = data_key::open_note_key(&dk, blob);
                    dk.zeroize();
                    match opened {
                        Ok(key) => nvs.key = Some(key),
                        Err(_) => {
                            log::error!(
                                "[notes] nk does not open under the data key — {} sealed note(s) stay sealed",
                                nvs.sealed_pending.len()
                            );
                            return;
                        }
                    }
                    false
                }
                Ok(Some(_)) if secret.is_none() => {
                    log::warn!(
                        "[notes] nk is still wrapped under the PIN/vault key — {} sealed note(s) stay sealed until it is next used",
                        nvs.sealed_pending.len()
                    );
                    return;
                }
                Ok(Some(blob)) => match {
                    // Yield so IDLE0 runs between KDF stretches (its
                    // watchdog aborts after 60 s of unbroken compute —
                    // bench-caught 2026-08-18), then feed our own.
                    esp_idf_hal::delay::FreeRtos::delay_ms(20);
                    crate::wdt::feed(); // PBKDF2: nk unwrap
                    seed_cipher::decrypt_seed(secret.expect("checked above"), blob)
                } {
                    Ok(key) => {
                        nvs.key = Some(key);
                        // Move it onto the data key, so no later unlock pays
                        // this stretch.
                        crate::data_key_store::current().is_some()
                    }
                    Err(_) => {
                        log::error!(
                            "[notes] nk does not decrypt under this secret — {} sealed note(s) stay sealed",
                            nvs.sealed_pending.len()
                        );
                        return;
                    }
                },
                Ok(None) => {
                    // First enable or self-heal: mint a fresh key. It is not
                    // kept until its wrap is on flash.
                    let mut key = [0u8; note_seal::KEY_LEN];
                    crate::fill_random(&mut key);
                    let Some(blob) = wrap_note_key(secret, &key) else {
                        log::error!("[notes] nk wrap failed verification — notes stay plaintext");
                        key.zeroize();
                        return;
                    };
                    if let Err(e) = nvs.nvs.replace_blob_in_place(NK_KEY, &blob) {
                        log::error!("[notes] nk write failed: {e} — notes stay plaintext");
                        key.zeroize();
                        return;
                    }
                    nvs.key = Some(key);
                    false
                }
                Err(e) => {
                    log::error!("[notes] nk read failed: {e} — leaving sealed state untouched");
                    return;
                }
            }
        } else {
            // Key already in RAM: the secret changed. Re-wrap the same key so
            // every sealed record stays valid under the new secret. Under the
            // data key this is a fast reseal.
            true
        };
        if rewrap {
            let key = nvs.key.expect("established above");
            match wrap_note_key(secret, &key) {
                Some(blob) => {
                    if let Err(e) = nvs.nvs.replace_blob_in_place(NK_KEY, &blob) {
                        log::error!("[notes] nk re-wrap write failed: {e} — old wrap kept");
                    }
                }
                None => log::error!("[notes] nk re-wrap failed verification — old wrap kept"),
            }
        }
    }

    // 2. Reload so previously sealed records decode under the key.
    let had_sealed = notes.sealed_count() > 0;
    if had_sealed {
        if let Storage::Nvs(nvs) = &mut notes.storage {
            nvs.sealed_pending.clear();
        }
        let outcome = NoteStore::load(&mut notes.storage, MAX_NOTES);
        if !outcome.skipped.is_empty() {
            log::error!(
                "[notes] {} note blob(s) still unreadable after unlock",
                outcome.skipped.len()
            );
        }
        notes.store = outcome.store;
    }

    // 3. Seal any plaintext stragglers (first enable, or a torn earlier one).
    if let Err(e) = notes.store.rewrite_all(&mut notes.storage) {
        log::error!("[notes] sealing pass incomplete ({e:?}) — will converge next sync");
    }
    let (count, _) = notes.store.counts();
    NOTES_HELD.store(notes.any_held(), core::sync::atomic::Ordering::Relaxed);
    log::info!("[notes] sealed state in sync ({count} note(s) under the note key)");
}

/// The NACK reason for a `SET_PIN` or `VAULT_SET` that would turn at-rest off
/// while [`at_rest_must_stay`] holds.
pub const AT_REST_MUST_STAY: &[u8] = b"at-rest stays on while notes cannot be read";

/// Whether turning at-rest off must be refused before the seeds change:
/// some note this boot could not read may be sealed under the note key, and
/// removing the PIN or vault key forgets the data key that key is wrapped
/// under. The USB loop asks this before the "Remove PIN?" or "Disable vault?"
/// card, so nothing changes and the host is told why.
pub fn at_rest_must_stay() -> bool {
    with_locker(|notes| notes.at_rest_must_stay())
}

/// Turn at-rest off for the locker: rewrite every record plaintext, then
/// drop `nk` and the in-RAM key. Refusal, not destruction, when sealed
/// records exist with no key or records exist this boot could not read
/// ([`at_rest_must_stay`]; the USB loop checks it before the seeds change,
/// so this is the backstop). Order matters: records go plaintext BEFORE
/// `nk` is removed, so a reset between the two leaves an orphan `nk`
/// (harmless — overwritten by the next enable) rather than sealed records
/// with no wrap.
pub fn disable_sealing() {
    with_locker(disable_sealing_inner);
    crate::nvs_scrub::run("note sealing off");
}

fn disable_sealing_inner(notes: &mut Notes) {
    if notes.at_rest_must_stay() {
        log::error!(
            "[notes] at-rest disabled while {} note(s) cannot be read; they stay sealed on flash",
            notes.store.unreadable_count().max(notes.sealed_count())
        );
        return;
    }
    {
        let Storage::Nvs(nvs) = &mut notes.storage else { return };
        if nvs.key.is_none() {
            return; // never sealed — nothing to do
        }
        if let Some(mut k) = nvs.key.take() {
            k.zeroize();
        }
    }
    if let Err(e) = notes.store.rewrite_all(&mut notes.storage) {
        log::error!("[notes] plaintext rewrite incomplete ({e:?}) — rerun by toggling at-rest");
        return;
    }
    if let Storage::Nvs(nvs) = &mut notes.storage {
        if let Err(e) = nvs.nvs.remove(NK_KEY) {
            log::error!("[notes] nk remove failed: {e} (orphan wrap, harmless)");
        }
    }
    log::info!("[notes] notes now plaintext at rest");
}

/// Seconds since boot — informational timestamps only, never authoritative
/// (the mint's state is). The USB tier has no wall clock to lie with.
fn now_secs() -> u32 {
    (unsafe { esp_idf_svc::sys::esp_timer_get_time() } / 1_000_000) as u32
}

/// One line of card text for the approval loop: what is being decided, in
/// units the owner thinks in.
/// The cable-path card for trusting a sender: the key, elided from the
/// middle so both ends stay checkable against the mint's published npub.
/// The header a gated note card is drawn under. Shared with the relay path
/// (`relay_card`) so the same command names itself the same way whether the
/// wallet reached the device over the cable or over a relay.
fn card_header(kind: GatedCmd) -> &'static str {
    match kind {
        GatedCmd::ExportSecret => "RELEASE NOTE",
        GatedCmd::MarkSpent => "SPEND NOTE",
        GatedCmd::Discard => "DISCARD NOTE",
        GatedCmd::Rename => "RENAME NOTE",
        GatedCmd::Delete => "DELETE NOTE",
        GatedCmd::Send => "SEND NOTE",
        GatedCmd::Trust => "TRUST SENDER",
    }
}

fn trust_card_title(pk: &[u8; 32]) -> (&'static str, String) {
    let npub = heartwood_common::encoding::encode_npub(pk);
    // Two lines, not three: show_titled_approval draws the first two and
    // drops the rest, which used to silently eat "notes skip the hold" --
    // the line that says what trusting actually does.
    (
        card_header(GatedCmd::Trust),
        format!("{}..{}\nnotes skip the hold", &npub[..12], &npub[npub.len() - 8..]),
    )
}

/// The card for provisioning a mint's LUD-25 subtree.
///
/// Two lines: which mint, and what saying yes does. The node itself is 64
/// bytes of hex and nobody checks that off a panel, so the host is the one
/// thing the owner can actually recognise — and recognising it is the whole
/// decision, because whoever supplied the node can derive every note secret
/// this device will ever hold at that mint.
///
/// Middle-elided like the trust card's npub, and for the same reason: the tail
/// of a host carries the port and the TLD, which is exactly where a lookalike
/// differs. Nothing downstream truncates for us — `show_titled_approval` drops
/// to a smaller font and then overflows — and the host is ASCII by the time it
/// gets here (`cash_store::valid_host`, checked before the card), so slicing
/// by byte is safe.
fn cash_card_title(host: &str) -> (&'static str, String) {
    let shown = if host.len() <= 22 {
        host.to_string()
    } else {
        format!("{}..{}", &host[..12], &host[host.len() - 8..])
    };
    ("SET UP MINT", format!("{shown}\nseed can find its notes"))
}

/// Header and title for a gated note card on the cable. The action moved
/// into the header so both title lines are the money: an amount that has to
/// share a line with "Release note?" is an amount that gets clipped.
fn card_title(kind: GatedCmd, meta: &NoteMeta) -> (&'static str, String) {
    // A PENDING note has no confirmed value yet, so it is named by its id;
    // anything with a value shows it, including a sub-sat one, which a
    // divide-by-1000 used to draw as "0 sats" (common/src/note_fmt.rs).
    let body = if meta.amount_msat > 0 {
        amount_and_host(meta.amount_msat, &meta.host, CARD_LINE_CHARS)
    } else {
        meta.id.clone()
    };
    (card_header(kind), body)
}

/// Header and two-line title for a relay approval card, from the wire
/// command a `heartwood_note_*` request mapped onto. `None` for anything
/// that is not a gated note command, or names a note the locker does not
/// hold -- the dispatcher answers those without a card anyway.
pub fn relay_card(cmd: &serde_json::Value, identity: Option<&[u8; 32]>) -> Option<(&'static str, String)> {
    let name = cmd.get("cmd")?.as_str()?;
    if name == "cash_address_proof" {
        // The same card the cable would draw, from the same checked request:
        // a request that would be refused has no card to show (and the
        // precheck has already answered it).
        let ask = note_cmd::address_proof_ask(cmd, identity?).ok()?;
        return Some(note_cmd::address_proof_card(&ask));
    }
    if name == "trust" {
        let pk = cmd.get("pubkey")?.as_str()?;
        let bytes: [u8; 32] = heartwood_common::hex::hex_decode(pk).ok()?.try_into().ok()?;
        let npub = heartwood_common::encoding::encode_npub(&bytes);
        return Some(("TRUST SENDER", format!("{}..{}\nnotes skip the hold", &npub[..12], &npub[npub.len() - 8..])));
    }
    let id = cmd.get("id")?.as_str()?;
    let header = match name {
        "export_secret" => "RELEASE NOTE",
        "mark_spent" => "SPEND NOTE",
        "discard" => "DISCARD NOTE",
        "send" => "SEND NOTE",
        // The new label is deliberately NOT on the card. The cable card for
        // the same command shows the money and nothing else, a label is
        // never drawn on this device anyway (only a wallet's list shows
        // one), and the decision the owner is being asked for is "this
        // note's label changes", which the header says.
        "rename" => "RENAME NOTE",
        _ => return None,
    };
    let meta = with_locker(|notes| notes.store.get_meta(id))?;
    let second = match (name, cmd.get("to").and_then(|v| v.as_str())) {
        ("send", Some(to)) if to.len() == 64 => format!("to {}..{}", &to[..8], &to[56..]),
        ("send", _) => "to ?".to_string(),
        _ => String::new(),
    };
    // A send spends the second line on the recipient, so its money has to
    // fit on one; everything else may take two rather than lose the mint.
    let first = if meta.amount_msat == 0 {
        meta.id.clone()
    } else if second.is_empty() {
        amount_and_host(meta.amount_msat, &meta.host, CARD_LINE_CHARS)
    } else {
        amount_and_host_line(meta.amount_msat, &meta.host, CARD_LINE_CHARS)
    };
    Some((header, if second.is_empty() { first } else { format!("{first}\n{second}") }))
}

/// The state check a gated note command would fail, BEFORE the relay card
/// goes up -- the cable path's rule (a card for a command that cannot run
/// teaches the owner to press without reading), applied to the relay path.
/// `None` means ask.
pub fn relay_precheck(cmd: &serde_json::Value, identity: &[u8; 32]) -> Option<&'static str> {
    let name = cmd.get("cmd")?.as_str()?;
    if name == "cash_address_proof" {
        // Everything the dispatcher would refuse (the mint, the name, the
        // action, a field the action does not take, a bound cx1 that is not
        // the named share, a key on file that is not this identity's),
        // refused before the card by the same pure check.
        return note_cmd::address_proof_ask(cmd, identity).err().map(|_| "bad_request");
    }
    if name == "trust" {
        let pk = cmd.get("pubkey")?.as_str()?;
        let bytes: [u8; 32] = match heartwood_common::hex::hex_decode(pk).ok().and_then(|v| v.try_into().ok()) {
            Some(b) => b,
            None => return Some("bad_request"),
        };
        return with_locker(|notes| {
            if notes.trust.contains(&bytes) {
                // Already trusted: the command answers unchanged, no card.
                return Some("already_trusted");
            }
            (notes.trust.len() >= heartwood_common::trust::MAX_TRUSTED).then_some("bad_request")
        });
    }
    if name == "rename" {
        // The label rules, checked BEFORE the card and in the same order the
        // cable checks them (note_cmd.rs's `rename` arm validates the label
        // ahead of the note lookup): a label the device would refuse must
        // never cost a hold, on either surface.
        let Some(label) = cmd.get("label").and_then(|v| v.as_str()) else {
            return Some("bad_request");
        };
        if label.len() > heartwood_common::note_store::MAX_LABEL_LEN {
            return Some("bad_request");
        }
    }
    let id = cmd.get("id")?.as_str()?;
    with_locker(|notes| {
        let store = &notes.store;
        let meta = match store.get_meta(id) {
            Some(m) => m,
            None => return Some("not_found"),
        };
        use heartwood_common::note_store::NoteState;
        let ok = match name {
            "export_secret" | "mark_spent" => meta.state == NoteState::Confirmed,
            "discard" => meta.state == NoteState::Pending,
            "send" => store.can_send(id).is_ok(),
            _ => true,
        };
        if ok {
            None
        } else {
            Some("invalid_state")
        }
    })
}

/// Store a note that arrived by gift wrap, once the owner has held the
/// button for it, or straight away from a trusted sender. Idempotent on
/// the secret, so a relay replaying the wrap is harmless. Trust is read
/// here, under the same lock, so it cannot change between the check and
/// the store.
pub fn receive_note(
    note: &heartwood_common::note_wrap::IncomingNote,
    from: &[u8; 32],
) -> Result<(String, bool), NoteError> {
    with_locker(|notes| {
        let mut rng = |buf: &mut [u8]| crate::fill_random(buf);
        let trusted = notes.trust.contains(from);
        let out = notes.store.receive(
            &mut notes.storage,
            &mut rng,
            &note.secret,
            note.key,
            &note.host,
            note.amount_msat,
            &note.sig,
            from,
            now_secs(),
            trusted,
        );
        NOTES_HELD.store(notes.any_held(), core::sync::atomic::Ordering::Relaxed);
        out
    })
}

/// Handle one `FRAME_TYPE_NOTE_CMD` (0x70) frame: JSON command in the
/// payload, JSON response in a 0x71 frame. Every gated command runs the
/// shared 30 s hold-to-approve loop with the note's own amount and host on
/// screen — approval never overrides the lifecycle rules, and a state error
/// answers before the owner is ever prompted.
pub fn handle_note_cmd_frame(
    usb: &mut SerialPort<'_>,
    payload: &[u8],
    display: &mut crate::oled::Display<'_>,
    buttons: &crate::button::Buttons<'_>,
) {
    with_locker(|notes| handle_note_cmd_frame_inner(usb, payload, notes, display, buttons))
}

/// Count confirmed plain bearer notes eligible for physical offline handover.
/// Key notes deliberately do not appear: their secret is a signing key, not a
/// `k1`, and presenting it as a URL would be both unusable and unsafe.
#[cfg(not(feature = "heltec-v3"))]
pub fn offline_revealable_count() -> usize {
    with_locker(|notes| notes.store.offline_revealable_count())
}

/// Copy one confirmed plain bearer note for the physical QR surface. The
/// returned value zeroises its `k1` on drop; it must never be serialised or
/// passed to a non-physical transport.
#[cfg(not(feature = "heltec-v3"))]
pub fn offline_revealable_at(
    ordinal: usize,
) -> Option<heartwood_common::note_store::OfflineReveal> {
    with_locker(|notes| notes.store.offline_revealable_at(ordinal))
}

/// Secret-free metadata for the offline handover picker.
#[cfg(not(feature = "heltec-v3"))]
pub fn offline_revealable_meta_at(
    ordinal: usize,
) -> Option<heartwood_common::note_store::NoteMeta> {
    with_locker(|notes| notes.store.offline_revealable_meta_at(ordinal))
}

fn handle_note_cmd_frame_inner(
    usb: &mut SerialPort<'_>,
    payload: &[u8],
    notes: &mut Notes,
    display: &mut crate::oled::Display<'_>,
    buttons: &crate::button::Buttons<'_>,
) {
    let Ok(msg) = core::str::from_utf8(payload) else {
        protocol::write_frame(usb, FRAME_TYPE_NACK, b"payload not utf-8");
        return;
    };

    let mut rng = |buf: &mut [u8]| crate::fill_random(buf);
    // Two askers, one panel. The dispatcher calls at most one at a time,
    // so sharing the display through a RefCell is sound; the borrow checker
    // just cannot see the sequencing.
    let display = core::cell::RefCell::new(display);
    let ask = |(header, title): (&'static str, String)| -> Approval {
        let mut d = display.borrow_mut();
        let result = crate::approval::run_approval_loop(&mut d, buttons, 30, |d, remaining| {
            crate::oled::show_titled_approval(d, header, &title, remaining, 30);
        });
        match result {
            crate::approval::ApprovalResult::Approved => Approval::Approved,
            crate::approval::ApprovalResult::Denied => Approval::Declined,
            crate::approval::ApprovalResult::TimedOut => Approval::TimedOut,
        }
    };
    let mut approve = |kind: GatedCmd, meta: &NoteMeta| -> Approval { ask(card_title(kind, meta)) };
    let mut approve_trust = |pk: &[u8; 32]| -> Approval { ask(trust_card_title(pk)) };
    let mut approve_cash = |host: &str| -> Approval { ask(cash_card_title(host)) };
    // Unreachable today (the cable has no identity, so the command refuses
    // before asking), but drawn properly rather than left to fail closed: if
    // the cable ever gains an identity, its card is the relay's card.
    let mut approve_address_proof =
        |proof: &note_cmd::AddressProofAsk<'_>| -> Approval { ask(note_cmd::address_proof_card(proof)) };

    // Read the state before ctx takes its mutable borrows of `notes`. A
    // write failing inside THIS dispatch shows in the next get_info, which
    // is when the wallet re-reads it anyway.
    let storage_state = notes.storage_state();
    let mut device_identity = |nonce: &[u8]| notes.device_identity.prove(nonce);
    let mut ctx = NoteCmdContext {
        store: &mut notes.store,
        storage: &mut notes.storage,
        rng: &mut rng,
        approve: &mut approve,
        grant: &mut notes.grants,
        // Physical possession is the cable's whole pairing, so every cable
        // session is one client here - and never the same one as a relay
        // client, so a grant can never cross between the two surfaces.
        client: GrantClient::Cable,
        // No Nostr identity to seal as on the cable: send answers bad_request.
        wrap: None,
        device_identity: Some(&mut device_identity),
        trust: &mut notes.trust,
        approve_trust: &mut approve_trust,
        cash: &mut notes.cash,
        approve_cash: &mut approve_cash,
        approve_address_proof: &mut approve_address_proof,
        now: now_secs(),
        fw_version: env!("CARGO_PKG_VERSION"),
        board: crate::board::BOARD,
        storage_state,
        // Nor any identity to derive a share from: cash_address and
        // claim_key_note are relay methods, like send.
        identity: None,
    };
    let response = note_cmd::handle_note_cmd(&mut ctx, msg);
    let mut bytes = serde_json::to_vec(&response)
        .unwrap_or_else(|_| b"{\"ok\":false,\"error\":\"bad_request\"}".to_vec());
    protocol::write_frame(usb, FRAME_TYPE_NOTE_RESP, &bytes);
    // An export response carries a plaintext k1; scrub the buffer we own.
    // (The serde Value's own strings are beyond reach — noted, not hidden.)
    bytes.zeroize();
    // #137: the frame is out, so what the export earned is a grant now. On
    // the cable this is the same instant it always was (the write is
    // synchronous and the next command cannot arrive until it returns), so
    // nothing observable changed here. What changed is that a response which
    // never left no longer grants anything, which is the relay tier's case.
    if let Some(earned) = notes.grants.take_earned() {
        let now = now_secs();
        notes.grants.arm(earned, now);
    }
    NOTES_HELD.store(notes.any_held(), core::sync::atomic::Ordering::Relaxed);
}

/// The locked-boot subset: `get_info` answers truthfully (counts and storage
/// state expose no secret and let the wallet say "locked device" instead of
/// "broken device"); `identify` can prove the same physical board before an
/// unlock attempt. Every other command NACKs with a reason. This is the
/// exception the frame-type comment in types.rs documents.
pub fn handle_note_cmd_frame_locked(usb: &mut SerialPort<'_>, payload: &[u8]) {
    with_locker(|notes| handle_note_cmd_frame_locked_inner(usb, payload, notes))
}

fn handle_note_cmd_frame_locked_inner(
    usb: &mut SerialPort<'_>,
    payload: &[u8],
    notes: &mut Notes,
) {
    let command = core::str::from_utf8(payload)
        .ok()
        .and_then(|msg| serde_json::from_str::<serde_json::Value>(msg).ok());
    let command_name = command
        .as_ref()
        .and_then(|cmd| cmd.get("cmd"))
        .and_then(serde_json::Value::as_str);
    if command_name == Some("identify") {
        let nonce = command
            .as_ref()
            .and_then(|cmd| cmd.get("nonce"))
            .and_then(serde_json::Value::as_str);
        let response = note_cmd::identify_response(nonce, &mut |nonce| {
            notes.device_identity.prove(nonce)
        });
        let bytes = serde_json::to_vec(&response)
            .unwrap_or_else(|_| b"{\"ok\":false,\"error\":\"bad_request\"}".to_vec());
        protocol::write_frame(usb, FRAME_TYPE_NOTE_RESP, &bytes);
        return;
    }
    if command_name != Some("get_info") {
        protocol::write_frame(usb, FRAME_TYPE_NACK, b"locked");
        return;
    }
    // Sealed records are held value awaiting the key, not damage: counted.
    // (pending_count only covers decodable records — a sealed note's state
    // is inside the ciphertext, and a locked boot cannot know it.)
    let (note_count, pending_count) = notes.store.counts();
    let mut response = serde_json::json!({
        "ok": true,
        "fw_version": env!("CARGO_PKG_VERSION"),
        "board": crate::board::BOARD,
        "storage": notes.storage_state(),
        "note_count": note_count + notes.sealed_count(),
        "pending_count": pending_count,
    });
    // Notes unreadable for a reason other than the missing key hold slots
    // too; note_count plus this is what the cap is measured against, as on
    // an unlocked board. Omitted when zero.
    let unreadable = notes.unreadable_count();
    if unreadable > 0 {
        response["unreadable_count"] = serde_json::json!(unreadable);
    }
    let bytes = serde_json::to_vec(&response)
        .unwrap_or_else(|_| b"{\"ok\":false,\"error\":\"bad_request\"}".to_vec());
    protocol::write_frame(usb, FRAME_TYPE_NOTE_RESP, &bytes);
}

/// Run one already-approved note command for the NIP-46 relay path and
/// return the raw response object. The physical approval for gated methods
/// happens in nip46_handler's pre-dispatch gate (pinned ButtonRequired, so
/// no slot policy can silence it) BEFORE this runs — by the time we are
/// here, either the method needs no button or the hold has completed. The
/// lifecycle rules still apply: approval never overrides them.
pub fn run_note_cmd_approved(
    msg: &str,
    mut wrap: Option<&mut dyn FnMut(&[u8; SECRET_LEN], &NoteMeta, &[u8; 32]) -> Result<serde_json::Value, &'static str>>,
    // The identity the request is served as: the root of its LUD-26 shares
    // (and legacy branches), for `cash_address` and `claim_key_note`.
    identity: Option<&[u8; 32]>,
    // Which bound client is asking. An approved export leaves ITS client a
    // single-use grant for the matching spend mark (#129), so the two halves
    // of one collect cost one hold; another client's spend mark does not
    // find it.
    client: &[u8; 32],
) -> serde_json::Value {
    with_locker(|notes| {
        let mut rng = |buf: &mut [u8]| crate::fill_random(buf);
        let mut approve = |_kind: GatedCmd, _meta: &NoteMeta| Approval::Approved;
        let mut approve_trust = |_pk: &[u8; 32]| Approval::Approved;
        // Declined, not Approved, and deliberately unlike its neighbours.
        // Provisioning a mint's subtree is not in NOTE_METHODS, so nothing
        // over the relay can reach it and this should never be called. If a
        // future method ever does reach it, the pre-dispatch gate above would
        // not know to demand a hold for it, and 64 bytes of bearer material
        // would land with no button pressed. Fail closed and say why.
        let mut approve_cash = |_host: &str| Approval::Declined;
        // Approved, like trust: heartwood_note_address_proof IS in
        // NOTE_METHODS and pinned ButtonRequired, so the pre-dispatch gate
        // has already held its ADDRESS PROOF card by the time this runs.
        let mut approve_address_proof = |_ask: &note_cmd::AddressProofAsk<'_>| Approval::Approved;
        let storage_state = notes.storage_state();
        // Reborrow so the hook's lifetime is this scope's, not the caller's:
        // the context ties every borrow to one lifetime.
        let wrap: Option<WrapFn<'_>> = wrap.as_mut().map(|w| &mut **w as WrapFn<'_>);
        let mut ctx = NoteCmdContext {
            store: &mut notes.store,
            storage: &mut notes.storage,
            rng: &mut rng,
            approve: &mut approve,
            grant: &mut notes.grants,
            client: GrantClient::Relay(*client),
            wrap,
            device_identity: None,
            trust: &mut notes.trust,
            approve_trust: &mut approve_trust,
            cash: &mut notes.cash,
            approve_cash: &mut approve_cash,
            approve_address_proof: &mut approve_address_proof,
            now: now_secs(),
            fw_version: env!("CARGO_PKG_VERSION"),
            board: crate::board::BOARD,
            storage_state,
            identity,
        };
        let response = note_cmd::handle_note_cmd(&mut ctx, msg);
        NOTES_HELD.store(notes.any_held(), core::sync::atomic::Ordering::Relaxed);
        response
    })
}

/// Spend the grant an approved `heartwood_note_export` left behind, if this
/// client has a live one for this note (#129).
///
/// The relay path decides whether to raise a card BEFORE the command runs
/// (nip46_handler's pre-dispatch gate), so the grant has to be consulted
/// there rather than inside the dispatcher the way the cable path does it.
/// `true` means the hold that released this note a moment ago answers for
/// writing its record off too, and no card goes up.
///
/// Consuming here is the point: whatever the command then answers, this
/// client has had its one free write-off for this note.
pub fn take_spend_grant(id: &str, client: &[u8; 32]) -> bool {
    with_locker(|notes| notes.grants.take(id, GrantClient::Relay(*client), now_secs()))
}

/// Claim whatever the note command just dispatched earned (#137).
///
/// An approved `export_secret` no longer mints a grant where the secret is
/// generated: it records what a DELIVERED reply would be worth, and the
/// surface that publishes decides. Call this straight after a dispatch, so
/// nothing stale can be claimed later, and hold the result until the reply's
/// fate is known. Dropping it is always safe and always means no grant,
/// which costs the owner a card and never a silent write-off.
pub fn take_earned_grant() -> Option<Earned> {
    with_locker(|notes| notes.grants.take_earned())
}

/// Arm what a dispatch earned, now the reply has gone out (#137). The 120 s
/// window runs from here, not from the dispatch, so a reply held across a
/// reconnect (#82) does not spend most of its window waiting in RAM.
pub fn arm_earned_grant(earned: Earned) {
    with_locker(|notes| {
        let now = now_secs();
        notes.grants.arm(earned, now);
    });
}

/// Arm a grant for a held reply that has just been delivered (#82, #137).
///
/// The client comes from the reply that was actually delivered rather than
/// from what the dispatch recorded, so a grant can only ever land on the
/// pubkey the secret reached.
pub fn arm_delivered_grant(note_id: &str, client: &[u8; 32]) {
    with_locker(|notes| {
        let now = now_secs();
        notes.grants.grant(note_id, GrantClient::Relay(*client), now);
    });
}
