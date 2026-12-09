// firmware/src/masters.rs
//
// Multi-master NVS storage. Each master occupies a numbered slot (0-7)
// with a secret, label, mode, and cached pubkey.

use esp_idf_svc::nvs::{EspNvs, NvsDefault};
use crate::nvs::ReplaceBlob;
use heartwood_common::persistent_state::{
    remap_master_slot, RemovalJournal, RemovalPhase, NO_PERSONA_IN_FLIGHT,
    REMOVAL_JOURNAL_LEN,
};
use heartwood_common::types::MasterMode;

/// Maximum number of masters the device can hold.
pub const MAX_MASTERS: u8 = 8;

/// Power-loss journal for the multi-key master-removal transaction.
const REMOVAL_JOURNAL_KEY: &str = "rm_journal";
const REMOVAL_PINNED_SHADOW_KEY: &str = "rm_pinned";
const MAX_MIGRATION_BLOB: usize = 12 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
struct PinnedRelayRecord {
    url: String,
    ms: u8,
    si: u8,
}

pub use crate::master_identity::LoadedMaster;

/// Compact encrypted-seed key. ESP-IDF limits NVS keys to 15 characters; the
/// older `master_<slot>_secret_enc` spelling exceeded that limit and could
/// never be stored by NVS. Shared with `heartwood_common::data_key`, which
/// writes these blobs.
fn secret_enc_key(slot: u8) -> String {
    heartwood_common::data_key::seed_enc_key(slot)
}

/// Read a slot's encrypted seed blob, if present and well-formed.
pub fn read_secret_enc(nvs: &EspNvs<NvsDefault>, slot: u8) -> Option<Vec<u8>> {
    let key = secret_enc_key(slot);
    let mut buf = [0u8; SEED_ENC_MAX_LEN];
    match nvs.get_blob(&key, &mut buf) {
        Ok(Some(b)) if heartwood_common::data_key::is_seed_blob_len(b.len()) => Some(b.to_vec()),
        _ => None,
    }
}

/// Whether a reboot would stop in the local USB PIN-unlock loop before WiFi
/// and relay management start. Runtime `LoadedMaster::locked` is false after a
/// successful unlock, so the durable encrypted-seed blobs are the source of
/// truth for deciding whether a remote reboot is safe unattended. Storage
/// errors and malformed blobs stay distinct from definite absence so callers
/// can fail closed rather than accidentally authorise a remote reboot.
pub fn pin_unlock_required_after_reboot(
    nvs: &EspNvs<NvsDefault>,
    masters: &[LoadedMaster],
) -> Result<bool, &'static str> {
    for master in masters {
        let key = secret_enc_key(master.slot);
        let mut buf = [0u8; SEED_ENC_MAX_LEN];
        match nvs.get_blob(&key, &mut buf) {
            Ok(Some(blob)) if heartwood_common::data_key::is_seed_blob_len(blob.len()) => {
                return Ok(true)
            }
            Ok(Some(_)) => return Err("malformed encrypted seed state"),
            Ok(None) => {}
            Err(_) => return Err("could not read encrypted seed state"),
        }
    }
    Ok(false)
}

/// Largest encrypted seed blob understood by this release: the data-key
/// format (82 bytes) and both PIN/vault formats (92 and 101) that earlier
/// firmware wrote, which still unlock and are then migrated.
pub const SEED_ENC_MAX_LEN: usize = heartwood_common::data_key::MAX_SEED_BLOB_LEN;

/// Read the master count from NVS.
pub fn read_master_count(nvs: &EspNvs<NvsDefault>) -> u8 {
    let mut buf = [0u8; 1];
    match nvs.get_blob("master_count", &mut buf) {
        Ok(Some(b)) if b.len() == 1 => buf[0],
        _ => 0,
    }
}

/// Whether at-rest seed encryption is active for ANY provisioned slot (the
/// durable `m<slot>_seed_enc` blob is the source of truth — runtime `locked`
/// flags clear at unlock while the ciphertext stays). While this holds, every
/// seed on flash must be ciphertext; see `provision::store_master` (FW-M5).
pub fn encryption_at_rest_active(nvs: &EspNvs<NvsDefault>) -> bool {
    let count = read_master_count(nvs);
    (0..count).any(|slot| read_secret_enc(nvs, slot).is_some())
}

/// Write the master count to NVS.
fn write_master_count(nvs: &mut EspNvs<NvsDefault>, count: u8) -> Result<(), &'static str> {
    nvs.replace_blob("master_count", &[count])
        .map_err(|_| "failed to write master_count")
}

/// Load all masters from NVS into memory.
pub fn load_all(nvs: &EspNvs<NvsDefault>) -> Vec<LoadedMaster> {
    let count = read_master_count(nvs);
    let mut masters = Vec::with_capacity(count as usize);

    for slot in 0..count {
        match load_one(nvs, slot) {
            Some(m) => masters.push(m),
            None => log::warn!("Failed to load master slot {slot}"),
        }
    }

    masters
}

/// Load a single master from NVS.
fn load_one(nvs: &EspNvs<NvsDefault>, slot: u8) -> Option<LoadedMaster> {
    let prefix = format!("master_{slot}");

    // An encrypted slot loads its metadata but leaves the seed locked (zeroed)
    // until the PIN decrypts it. A plaintext slot loads its seed directly.
    let mut secret = [0u8; 32];
    let locked = if read_secret_enc(nvs, slot).is_some() {
        true
    } else {
        let secret_key = format!("{prefix}_secret");
        match nvs.get_blob(&secret_key, &mut secret) {
            Ok(Some(b)) if b.len() == 32 => false,
            _ => return None,
        }
    };

    let mut label_buf = [0u8; 32];
    let label_key = format!("{prefix}_label");
    let label = match nvs.get_blob(&label_key, &mut label_buf) {
        Ok(Some(b)) => String::from_utf8_lossy(b).to_string(),
        _ => "default".to_string(),
    };

    let mut mode_buf = [0u8; 1];
    let mode_key = format!("{prefix}_mode");
    let mode = match nvs.get_blob(&mode_key, &mut mode_buf) {
        Ok(Some(b)) if b.len() == 1 => {
            MasterMode::from_u8(b[0]).unwrap_or(MasterMode::TreeMnemonic)
        }
        _ => MasterMode::TreeMnemonic,
    };

    let mut derivation_buf = [0u8; 1];
    let derivation_version = match nvs.get_blob(&format!("{prefix}_deriv"), &mut derivation_buf) {
        Ok(Some(b)) if b.len() == 1 => b[0],
        // Existing slots predate the metadata but their mode still identifies
        // the exact derivation that created their stored key.
        _ => mode.derivation_version(),
    };

    let mut pubkey = [0u8; 32];
    let pubkey_key = format!("{prefix}_pubkey");
    match nvs.get_blob(&pubkey_key, &mut pubkey) {
        Ok(Some(b)) if b.len() == 32 => {}
        _ => return None,
    }

    // Optional per-identity operator (absent on identities that were never
    // delegated — they fall back to the device operator).
    let mut op_buf = [0u8; 32];
    let operator = match nvs.get_blob(&format!("{prefix}_op"), &mut op_buf) {
        Ok(Some(b)) if b.len() == 32 => Some(op_buf),
        _ => None,
    };

    Some(LoadedMaster {
        slot,
        secret,
        label,
        mode,
        derivation_version,
        pubkey,
        locked,
        operator,
    })
}

/// Set (or replace) the per-identity management operator for a master slot.
/// Delegates management of exactly this identity to `operator` without
/// widening its reach over any other identity on the device.
pub fn set_master_operator(
    nvs: &mut EspNvs<NvsDefault>,
    slot: u8,
    operator: &[u8; 32],
) -> Result<(), String> {
    nvs.replace_blob(&format!("master_{slot}_op"), operator)
        .map_err(|e| format!("persist identity operator: {e}"))
}

/// Remove any per-identity operator, returning the identity to device-operator
/// management only.
pub fn clear_master_operator(nvs: &mut EspNvs<NvsDefault>, slot: u8) -> Result<(), String> {
    let _ = nvs.remove(&format!("master_{slot}_op"));
    Ok(())
}

/// Add a new master to NVS. Returns the assigned slot number.
pub fn add_master(
    nvs: &mut EspNvs<NvsDefault>,
    secret: &[u8; 32],
    label: &str,
    mode: MasterMode,
    pubkey: &[u8; 32],
) -> Result<u8, &'static str> {
    let count = read_master_count(nvs);
    if count >= MAX_MASTERS {
        return Err("maximum masters reached");
    }

    let slot = count;
    let prefix = format!("master_{slot}");

    // Defensive: a fresh identity must never inherit a stale per-identity
    // operator left in this slot index (belt-and-braces with slot_keys()).
    let _ = nvs.remove(&format!("{prefix}_op"));

    nvs.replace_blob(&format!("{prefix}_secret"), secret)
        .map_err(|_| "failed to write secret")?;
    nvs.replace_blob(&format!("{prefix}_label"), label.as_bytes())
        .map_err(|_| "failed to write label")?;
    nvs.replace_blob(&format!("{prefix}_mode"), &[mode as u8])
        .map_err(|_| "failed to write mode")?;
    nvs.replace_blob(&format!("{prefix}_deriv"), &[mode.derivation_version()])
        .map_err(|_| "failed to write derivation version")?;
    nvs.replace_blob(&format!("{prefix}_pubkey"), pubkey)
        .map_err(|_| "failed to write pubkey")?;

    write_master_count(nvs, count + 1)?;

    log::info!("Added master slot {slot}: label={label}");
    Ok(slot)
}

/// Publication errors require a reboot before any further operation can use
/// the in-memory master set: the final write may have committed despite error.
#[derive(Debug)]
pub enum WrappedRestoreError {
    Refused(&'static str),
    ReloadRequired(&'static str),
}

impl WrappedRestoreError {
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Refused(reason) | Self::ReloadRequired(reason) => reason,
        }
    }

    pub fn requires_reload(&self) -> bool {
        matches!(self, Self::ReloadRequired(_))
    }
}

impl From<&'static str> for WrappedRestoreError {
    fn from(reason: &'static str) -> Self {
        Self::Refused(reason)
    }
}

/// Restore only into the exact next empty slot. The count is the publication
/// boundary: clear stale authority, write and verify the whole raw identity,
/// then commit the count atomically. A cut before it leaves the old slot set.
pub fn add_wrapped_master(
    nvs: &mut EspNvs<NvsDefault>,
    destination: u8,
    secret: &[u8; 32],
    label: &str,
    pubkey: &[u8; 32],
) -> Result<(), WrappedRestoreError> {
    let count = read_master_count_strict(nvs)?;
    if destination != count || count >= MAX_MASTERS {
        return Err("destination is not the next empty slot".into());
    }
    // No session-held encryption key exists for installing a newly sealed
    // seed. Like normal provisioning, refuse rather than write plaintext next
    // to encrypted seeds. Malformed blobs and read errors fail closed too.
    for slot in 0..count {
        if nvs
            .blob_len(&secret_enc_key(slot))
            .map_err(|_| "could not inspect at-rest state")?
            .is_some()
        {
            return Err(
                "at-rest encryption active: clear the PIN/vault key before adding an identity"
                    .into(),
            );
        }
    }
    clear_slot_bundle(nvs, destination)?;
    let prefix = format!("master_{destination}");
    for (suffix, value) in [
        ("secret", secret.as_slice()),
        ("label", label.as_bytes()),
        ("mode", &[0u8][..]),
        ("deriv", &[0u8][..]),
        ("pubkey", pubkey.as_slice()),
    ] {
        let key = format!("{prefix}_{suffix}");
        nvs.replace_blob(&key, value)
            .map_err(|_| "failed to store wrapped identity")?;
        let mut check = zeroize::Zeroizing::new([0u8; 32]);
        match nvs.get_blob(&key, check.as_mut()) {
            Ok(Some(stored)) if stored == value => {}
            _ => return Err("wrapped identity read-back failed".into()),
        }
    }
    write_master_count(nvs, count + 1).map_err(WrappedRestoreError::ReloadRequired)?;
    if read_master_count_strict(nvs).map_err(WrappedRestoreError::ReloadRequired)? != count + 1 {
        return Err(WrappedRestoreError::ReloadRequired(
            "wrapped slot commit failed",
        ));
    }
    Ok(())
}

/// Remove a master and shift every associated slot-indexed record down with it.
/// A durable cursor is written before the first mutation and after every
/// idempotent step. Boot calls `resume_pending_removal` before loading any
/// signer state, so a power cut can never expose a half-shifted authority map.
pub fn remove_master(nvs: &mut EspNvs<NvsDefault>, slot: u8) -> Result<(), &'static str> {
    crate::personas::require_mutable_registry()?;
    resume_pending_removal(nvs)?;
    let count = read_master_count_strict(nvs)?;
    let persona_count = crate::personas::read_count_strict(nvs)?;
    let journal = RemovalJournal::new(slot, count, persona_count).ok_or("slot out of range")?;
    persist_removal_journal(nvs, &journal)?;
    resume_pending_removal(nvs)
}

/// Whether a removal journal exists. Callers use this to reboot rather than
/// continue serving if a storage error interrupted a destructive transaction.
pub fn removal_pending(nvs: &EspNvs<NvsDefault>) -> bool {
    match nvs.blob_len(REMOVAL_JOURNAL_KEY) {
        Ok(None) => false,
        Ok(Some(_)) | Err(_) => true,
    }
}

/// Resume (or complete) an interrupted master removal. This must run before
/// `load_all`, persona loading, policy loading, or any signing path.
pub fn resume_pending_removal(nvs: &mut EspNvs<NvsDefault>) -> Result<(), &'static str> {
    let Some(mut journal) = read_removal_journal(nvs)? else {
        return Ok(());
    };
    // Preserve the original master-slot mapping before any slot mutation. The
    // shadow makes the later JSON rewrite idempotent across a cut.
    ensure_pinned_shadow(nvs)?;

    loop {
        match journal.phase {
            RemovalPhase::ShiftSlots => {
                if journal.next_master_destination + 1 < journal.original_master_count {
                    let dst = journal.next_master_destination;
                    copy_slot_bundle(nvs, dst + 1, dst)?;
                    journal.next_master_destination += 1;
                    persist_removal_journal(nvs, &journal)?;
                } else {
                    journal.phase = RemovalPhase::RewritePersonas;
                    persist_removal_journal(nvs, &journal)?;
                }
            }
            RemovalPhase::RewritePersonas => {
                if journal.persona_read < journal.original_persona_count {
                    if journal.persona_inflight_master_slot == NO_PERSONA_IN_FLIGHT {
                        let owner = crate::personas::entry_owner(nvs, journal.persona_read)?;
                        if owner >= journal.original_master_count {
                            return Err("persona references invalid master slot");
                        }
                        // Persist the original owner before any in-place rewrite.
                        // A retry then remaps from this byte, never from already
                        // decremented NVS data.
                        journal.persona_inflight_master_slot = owner;
                        persist_removal_journal(nvs, &journal)?;
                        continue;
                    }

                    if let Some(mapped_owner) = remap_master_slot(
                        journal.persona_inflight_master_slot,
                        journal.target,
                    ) {
                        crate::personas::copy_entry_with_owner(
                            nvs,
                            journal.persona_read,
                            journal.persona_write,
                            mapped_owner,
                        )?;
                        journal.persona_write += 1;
                    }
                    journal.persona_read += 1;
                    journal.persona_inflight_master_slot = NO_PERSONA_IN_FLIGHT;
                    persist_removal_journal(nvs, &journal)?;
                } else {
                    journal.persona_clear = journal.persona_write;
                    journal.phase = RemovalPhase::ClearPersonaTail;
                    persist_removal_journal(nvs, &journal)?;
                }
            }
            RemovalPhase::ClearPersonaTail => {
                if journal.persona_clear < journal.original_persona_count {
                    crate::personas::clear_entry_tail(nvs, journal.persona_clear)?;
                    journal.persona_clear += 1;
                    persist_removal_journal(nvs, &journal)?;
                } else {
                    crate::personas::write_registry_count(nvs, journal.persona_write)?;
                    journal.phase = RemovalPhase::ClearLastSlot;
                    persist_removal_journal(nvs, &journal)?;
                }
            }
            RemovalPhase::ClearLastSlot => {
                clear_slot_bundle(nvs, journal.original_master_count - 1)?;
                journal.phase = RemovalPhase::ClearGlobalSlotState;
                persist_removal_journal(nvs, &journal)?;
            }
            RemovalPhase::ClearGlobalSlotState => {
                // Pinned relay entries carry (master slot, client slot): drop
                // target-owned entries and shift higher owners, while keeping
                // reachability for every surviving master. Rebuild from the
                // pre-mutation shadow on every retry to avoid double-shifting.
                rewrite_pinned_relays_from_shadow(
                    nvs,
                    journal.target,
                    journal.original_master_count,
                )?;
                // Legacy single-master firmware used this global seed key.
                clear_blob(nvs, "root_secret")?;
                journal.phase = RemovalPhase::CommitMasterCount;
                persist_removal_journal(nvs, &journal)?;
            }
            RemovalPhase::CommitMasterCount => {
                write_master_count(nvs, journal.original_master_count - 1)?;
                if read_master_count_strict(nvs)? != journal.original_master_count - 1 {
                    return Err("master_count verification failed");
                }
                journal.phase = RemovalPhase::Complete;
                persist_removal_journal(nvs, &journal)?;
            }
            RemovalPhase::Complete => {
                clear_blob(nvs, REMOVAL_PINNED_SHADOW_KEY)?;
                clear_blob(nvs, REMOVAL_JOURNAL_KEY)?;
                log::info!("Removed master slot {} with associated state", journal.target);
                return Ok(());
            }
        }
    }
}

fn read_master_count_strict(nvs: &EspNvs<NvsDefault>) -> Result<u8, &'static str> {
    let mut buf = [0u8; 1];
    match nvs.get_blob("master_count", &mut buf) {
        Ok(Some(bytes)) if bytes.len() == 1 && bytes[0] <= MAX_MASTERS => Ok(bytes[0]),
        Ok(Some(_)) => Err("invalid master_count"),
        Ok(None) => Ok(0),
        Err(_) => Err("failed to read master_count"),
    }
}

fn read_removal_journal(
    nvs: &EspNvs<NvsDefault>,
) -> Result<Option<RemovalJournal>, &'static str> {
    let mut buf = [0u8; REMOVAL_JOURNAL_LEN];
    match nvs.get_blob(REMOVAL_JOURNAL_KEY, &mut buf) {
        Ok(Some(bytes)) => RemovalJournal::decode(bytes)
            .map(Some)
            .ok_or("invalid master-removal journal"),
        Ok(None) => Ok(None),
        Err(_) => Err("failed to read master-removal journal"),
    }
}

fn persist_removal_journal(
    nvs: &mut EspNvs<NvsDefault>,
    journal: &RemovalJournal,
) -> Result<(), &'static str> {
    let encoded = journal.encode();
    nvs.replace_blob(REMOVAL_JOURNAL_KEY, &encoded)
        .map_err(|_| "failed to write master-removal journal")?;
    match read_removal_journal(nvs)? {
        Some(stored) if stored == *journal => Ok(()),
        _ => Err("master-removal journal verification failed"),
    }
}

fn ensure_pinned_shadow(nvs: &mut EspNvs<NvsDefault>) -> Result<(), &'static str> {
    if read_blob(nvs, REMOVAL_PINNED_SHADOW_KEY)?.is_some() {
        return Ok(());
    }
    let mut shadow = vec![0u8];
    let current = match nvs.blob_len("pinned_rly") {
        Ok(Some(len)) if len <= MAX_MIGRATION_BLOB => read_blob(nvs, "pinned_rly")?,
        Ok(Some(_)) => {
            log::warn!("Discarding oversized pinned-relay cache during master removal");
            clear_blob(nvs, "pinned_rly")?;
            None
        }
        Ok(None) => None,
        Err(_) => return Err("failed to inspect pinned relay state"),
    };
    if let Some(current) = current {
        shadow[0] = 1;
        shadow.extend_from_slice(&current);
    }
    nvs.replace_blob(REMOVAL_PINNED_SHADOW_KEY, &shadow)
        .map_err(|_| "failed to shadow pinned relay state")?;
    if read_blob(nvs, REMOVAL_PINNED_SHADOW_KEY)?.as_deref() == Some(shadow.as_slice()) {
        Ok(())
    } else {
        Err("pinned relay shadow verification failed")
    }
}

fn rewrite_pinned_relays_from_shadow(
    nvs: &mut EspNvs<NvsDefault>,
    target: u8,
    original_master_count: u8,
) -> Result<(), &'static str> {
    let shadow = read_blob(nvs, REMOVAL_PINNED_SHADOW_KEY)?
        .ok_or("pinned relay shadow missing")?;
    if shadow.first() == Some(&0) && shadow.len() == 1 {
        return clear_blob(nvs, "pinned_rly");
    }
    if shadow.first() != Some(&1) {
        log::warn!("Discarding malformed pinned-relay shadow during master removal");
        return clear_blob(nvs, "pinned_rly");
    }
    let original: Vec<PinnedRelayRecord> = match serde_json::from_slice(&shadow[1..]) {
        Ok(records) => records,
        Err(_) => {
            // Reachability cache only: malformed data carries no signing
            // authority and must not brick an authoritative key removal.
            log::warn!("Discarding malformed pinned-relay cache during master removal");
            return clear_blob(nvs, "pinned_rly");
        }
    };
    let shifted: Vec<PinnedRelayRecord> = original
        .into_iter()
        .filter_map(|mut relay| {
            if relay.ms >= original_master_count {
                return None;
            }
            relay.ms = remap_master_slot(relay.ms, target)?;
            Some(relay)
        })
        .collect();
    if shifted.is_empty() {
        return clear_blob(nvs, "pinned_rly");
    }
    let encoded = serde_json::to_vec(&shifted).map_err(|_| "failed to encode pinned relays")?;
    nvs.replace_blob("pinned_rly", &encoded)
        .map_err(|_| "failed to shift pinned relays")?;
    let stored = read_blob(nvs, "pinned_rly")?.ok_or("shifted pinned relays missing")?;
    let verified: Vec<PinnedRelayRecord> =
        serde_json::from_slice(&stored).map_err(|_| "shifted pinned relays invalid")?;
    if verified == shifted {
        Ok(())
    } else {
        Err("shifted pinned relay verification failed")
    }
}

fn slot_keys(slot: u8) -> [String; 13] {
    let master = format!("master_{slot}");
    [
        format!("{master}_secret"),
        secret_enc_key(slot),
        format!("{master}_label"),
        format!("{master}_mode"),
        format!("{master}_deriv"),
        format!("{master}_pubkey"),
        format!("{master}_conn"),
        format!("connslots_{slot}"),
        format!("policy_{slot}"),
        format!("iman{slot}"),
        format!("imav{slot}"),
        // Scalar-free rendezvous-provision receipts are still identity state:
        // move/clear them with their root so a reused slot cannot inherit a
        // prior person's replay ceiling.
        heartwood_common::rendezvous_receipts::nvs_key(slot),
        // Per-identity operator MUST travel/clear with the bundle: otherwise a
        // slot shift or reuse leaves a stale delegate bound to whichever
        // identity later occupies the slot — a cross-identity escape.
        format!("{master}_op"),
    ]
}

fn copy_slot_bundle(
    nvs: &mut EspNvs<NvsDefault>,
    source: u8,
    destination: u8,
) -> Result<(), &'static str> {
    let source_keys = slot_keys(source);
    let destination_keys = slot_keys(destination);
    for (src, dst) in source_keys.iter().zip(destination_keys.iter()) {
        copy_optional_blob(nvs, src, dst)?;
    }
    Ok(())
}

fn clear_slot_bundle(nvs: &mut EspNvs<NvsDefault>, slot: u8) -> Result<(), &'static str> {
    for key in slot_keys(slot) {
        clear_blob(nvs, &key)?;
    }
    Ok(())
}

fn copy_optional_blob(
    nvs: &mut EspNvs<NvsDefault>,
    source: &str,
    destination: &str,
) -> Result<(), &'static str> {
    match read_blob(nvs, source)? {
        Some(value) => {
            // The destination's old value is either the identity being
            // removed or one already copied down a slot, and the source
            // stays intact until the journal moves on, so a copy that has
            // no room beside the old value may erase it first: a cut then
            // repeats the copy, and a seed can never be refused here and
            // wedge the removal at boot.
            nvs.overwrite_blob(destination, &value)
                .map_err(|_| "failed to shift slot state")?;
            if read_blob(nvs, destination)?.as_deref() != Some(value.as_slice()) {
                return Err("shifted slot state verification failed");
            }
            Ok(())
        }
        None => clear_blob(nvs, destination),
    }
}

fn read_blob(nvs: &EspNvs<NvsDefault>, key: &str) -> Result<Option<Vec<u8>>, &'static str> {
    let len = match nvs.blob_len(key) {
        Ok(Some(len)) if len <= MAX_MIGRATION_BLOB => len,
        Ok(Some(_)) => return Err("slot state exceeds migration bound"),
        Ok(None) => return Ok(None),
        Err(_) => return Err("failed to inspect slot state"),
    };
    // Give the C API a real destination even for a deliberately empty blob.
    let mut value = vec![0u8; core::cmp::max(len, 1)];
    match nvs.get_blob(key, &mut value) {
        Ok(Some(bytes)) if bytes.len() == len => Ok(Some(bytes.to_vec())),
        _ => Err("failed to read slot state"),
    }
}

fn clear_blob(nvs: &mut EspNvs<NvsDefault>, key: &str) -> Result<(), &'static str> {
    nvs.remove(key)
        .map_err(|_| "failed to clear slot state")?;
    match nvs.blob_len(key) {
        Ok(None) => Ok(()),
        Ok(Some(_)) => Err("cleared slot state still present"),
        Err(_) => Err("failed to verify cleared slot state"),
    }
}

/// Find a master by x-only public key (32 bytes).
pub fn find_by_pubkey(masters: &[LoadedMaster], pubkey: &[u8; 32]) -> Option<usize> {
    masters.iter().position(|m| &m.pubkey == pubkey)
}
