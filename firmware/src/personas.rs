// firmware/src/personas.rs
//
// Persisted persona registry, packed layout.
//
// Personas live in chunked NVS blobs (`pc{c}`, 16 entries each) with a single
// `pcnt` count key — heartwood_common::persona_pack defines the byte format
// and the migration/removal journals, and host tests there cover the exact
// models replayed here after a power cut. The legacy five-keys-per-entry
// layout (`p{n}_ms|ix|pk|pp|nm` + `persona_count`) is migrated once at boot
// (`migrate_if_needed`); the legacy entry ops remain because a master-removal
// journal written by pre-packed firmware may still need resuming against the
// old layout after an OTA, before the migration has run.
//
// Authority rule: the presence of `pcnt` means the packed layout is
// authoritative; until then the legacy keys are. Every multi-key transaction
// persists a durable cursor before and after each idempotent step, in the
// same style as masters.rs.

use esp_idf_svc::nvs::{EspNvs, NvsDefault};
use crate::nvs::ReplaceBlob;
pub use heartwood_common::backup::{RegistryCount, RegistryEnd};
use heartwood_common::persona_pack::{
    chunk_index, chunk_offset, decode_chunk, encode_chunk, MigrationJournal, MigrationPhase,
    PackedPersona, PersonaRemovalJournal, PersonaRemovalPhase, CHUNK_CAPACITY, MAX_ENTRY_LEN,
    MAX_NAME_LEN, MIGRATION_JOURNAL_LEN, PERSONA_REMOVAL_JOURNAL_LEN,
};

/// Labels are cosmetic; clamp to the stored 64-byte bound at a character
/// boundary. (The legacy layout read names into a 64-byte buffer and silently
/// dropped anything longer — clamping is kinder than erroring, and the
/// derivation purpose is never clamped.)
fn clamp_label(name: &str) -> &str {
    if name.len() <= MAX_NAME_LEN {
        return name;
    }
    let mut end = MAX_NAME_LEN;
    while end > 0 && !name.is_char_boundary(end) {
        end -= 1;
    }
    &name[..end]
}

/// Maximum number of personas the device can hold. The bound is NVS bytes,
/// not entry indices: the T-Display's 24 KB partition takes 64 packed
/// personas with policy headroom to spare; the Heltec's 16 KB stays at 32.
#[cfg(feature = "tdisplay")]
pub const MAX_PERSONAS: u8 = 64;
#[cfg(not(feature = "tdisplay"))]
pub const MAX_PERSONAS: u8 = 32;

const COUNT_KEY: &str = "pcnt";
const LEGACY_COUNT_KEY: &str = "persona_count";
const MIGRATION_JOURNAL_KEY: &str = "pmig_jnl";
const REMOVAL_JOURNAL_KEY: &str = "prm_jnl";

/// Worst-case encoded chunk: 6-byte header, 16 maximum-length entries, CRC.
const MAX_CHUNK_LEN: usize = 6 + CHUNK_CAPACITY * MAX_ENTRY_LEN + 4;

/// A persisted persona (no secret — re-derived from the owning master on use).
pub struct LoadedPersona {
    pub master_slot: u8,
    pub purpose: String,
    pub index: u32,
    pub name: Option<String>,
    pub pubkey: [u8; 32],
}

fn to_loaded(p: PackedPersona) -> LoadedPersona {
    LoadedPersona {
        master_slot: p.master_slot,
        purpose: p.purpose,
        index: p.index,
        name: p.name,
        pubkey: p.pubkey,
    }
}

// ---------------------------------------------------------------------------
// Small storage helpers (same read-back-verify style as masters.rs).
// ---------------------------------------------------------------------------

fn blob_present(nvs: &EspNvs<NvsDefault>, key: &str) -> Result<bool, &'static str> {
    match nvs.blob_len(key) {
        Ok(Some(_)) => Ok(true),
        Ok(None) => Ok(false),
        Err(_) => Err("failed to inspect persona state"),
    }
}

fn read_blob_bounded(
    nvs: &EspNvs<NvsDefault>,
    key: &str,
    bound: usize,
) -> Result<Option<Vec<u8>>, &'static str> {
    let len = match nvs.blob_len(key) {
        Ok(Some(len)) if len <= bound => len,
        Ok(Some(_)) => return Err("persona state exceeds size bound"),
        Ok(None) => return Ok(None),
        Err(_) => return Err("failed to inspect persona state"),
    };
    let mut value = vec![0u8; core::cmp::max(len, 1)];
    match nvs.get_blob(key, &mut value) {
        Ok(Some(bytes)) if bytes.len() == len => Ok(Some(bytes.to_vec())),
        _ => Err("failed to read persona state"),
    }
}

fn clear_blob(nvs: &mut EspNvs<NvsDefault>, key: &str) -> Result<(), &'static str> {
    nvs.remove(key)
        .map_err(|_| "failed to clear persona state")?;
    match nvs.blob_len(key) {
        Ok(None) => Ok(()),
        Ok(Some(_)) => Err("cleared persona state still present"),
        Err(_) => Err("failed to verify cleared persona state"),
    }
}

// ---------------------------------------------------------------------------
// Format detection and counts.
// ---------------------------------------------------------------------------

/// Whether the packed layout is authoritative (`pcnt` present).
pub fn packed_format(nvs: &EspNvs<NvsDefault>) -> Result<bool, &'static str> {
    blob_present(nvs, COUNT_KEY)
}

fn read_count_key(nvs: &EspNvs<NvsDefault>, key: &str) -> u8 {
    let mut buf = [0u8; 1];
    match nvs.get_blob(key, &mut buf) {
        Ok(Some(b)) if b.len() == 1 => buf[0],
        _ => 0,
    }
}

/// Read the persona count from whichever layout is authoritative.
pub fn read_count(nvs: &EspNvs<NvsDefault>) -> u8 {
    match packed_format(nvs) {
        Ok(true) => read_count_key(nvs, COUNT_KEY),
        _ => read_count_key(nvs, LEGACY_COUNT_KEY),
    }
}

/// Strict count read for every path that sizes or places a write (master
/// removal, persona removal, `add`, the restore): storage errors and
/// out-of-range values are errors, and a fresh registry reads 0. [`read_count`] stays loose
/// for the reads that only load or report.
pub fn read_count_strict(nvs: &EspNvs<NvsDefault>) -> Result<u8, &'static str> {
    let key = if packed_format(nvs)? {
        COUNT_KEY
    } else {
        LEGACY_COUNT_KEY
    };
    read_count_key_strict(nvs, key)
}

/// A packed count must exist after choosing the packed layout or writing
/// the key. An absent legacy count on a fresh board is zero.
fn read_count_key_strict(nvs: &EspNvs<NvsDefault>, key: &str) -> Result<u8, &'static str> {
    let mut buf = [0u8; 1];
    match nvs.get_blob(key, &mut buf) {
        Ok(Some(bytes)) if bytes.len() == 1 && bytes[0] <= MAX_PERSONAS => Ok(bytes[0]),
        Ok(Some(_)) => Err("invalid persona count"),
        Ok(None) if key == LEGACY_COUNT_KEY => Ok(0),
        Ok(None) => Err("packed persona count missing"),
        Err(_) => Err("failed to read persona count"),
    }
}

/// Write the registry count to whichever layout is authoritative, with
/// read-back verification. Used by the master-removal transaction.
pub(crate) fn write_registry_count(
    nvs: &mut EspNvs<NvsDefault>,
    count: u8,
) -> Result<(), &'static str> {
    let key = if packed_format(nvs)? {
        COUNT_KEY
    } else {
        LEGACY_COUNT_KEY
    };
    nvs.replace_blob(key, &[count])
        .map_err(|_| "failed to write persona count")?;
    if read_count_strict(nvs)? == count {
        Ok(())
    } else {
        Err("persona count verification failed")
    }
}

fn write_packed_count(nvs: &mut EspNvs<NvsDefault>, count: u8) -> Result<(), &'static str> {
    nvs.replace_blob(COUNT_KEY, &[count])
        .map_err(|_| "failed to write persona count")?;
    if read_count_key_strict(nvs, COUNT_KEY)? == count {
        Ok(())
    } else {
        Err("persona count verification failed")
    }
}

// ---------------------------------------------------------------------------
// Packed chunk I/O.
// ---------------------------------------------------------------------------

fn chunk_key(chunk: u8) -> String {
    format!("pc{chunk}")
}

/// Read one chunk; an absent key is an empty chunk, a corrupt one an error.
fn read_chunk(nvs: &EspNvs<NvsDefault>, chunk: u8) -> Result<Vec<PackedPersona>, &'static str> {
    match read_blob_bounded(nvs, &chunk_key(chunk), MAX_CHUNK_LEN)? {
        Some(bytes) => decode_chunk(&bytes).ok_or("corrupt persona chunk"),
        None => Ok(Vec::new()),
    }
}

/// Encode and write one chunk, verifying the stored bytes decode back to the
/// same entries. An NVS blob write is copy-on-write, so a power cut mid-write
/// leaves the previous value — never a torn one.
fn write_chunk(
    nvs: &mut EspNvs<NvsDefault>,
    chunk: u8,
    entries: &[PackedPersona],
) -> Result<(), &'static str> {
    let encoded = encode_chunk(entries)?;
    nvs.replace_blob(&chunk_key(chunk), &encoded)
        .map_err(|_| "failed to write persona chunk")?;
    let stored = read_blob_bounded(nvs, &chunk_key(chunk), MAX_CHUNK_LEN)?
        .ok_or("persona chunk missing after write")?;
    if stored == encoded {
        Ok(())
    } else {
        Err("persona chunk verification failed")
    }
}

/// Read one entry (strict — for transactional paths).
fn read_entry(nvs: &EspNvs<NvsDefault>, entry: u8) -> Result<PackedPersona, &'static str> {
    let entries = read_chunk(nvs, chunk_index(entry))?;
    entries
        .get(chunk_offset(entry))
        .cloned()
        .ok_or("persona entry missing")
}

/// Shrink the stored count to the entries that actually persisted, returning
/// the reconciled value.
///
/// #74: when NVS fills, `pcnt` can end up claiming more entries than the
/// chunks hold. Every scan then dies on the first index the chunks cannot
/// satisfy — including `remove_by_pubkey`, which is precisely the call an
/// operator would use to free the space that caused it, so the registry
/// deadlocks against the condition removal exists to relieve. On 2026-08-19
/// that chain reached the boot-time hold-to-wipe escape and cost a bench board
/// every master and connection slot it had.
///
/// The chunks are the authority, not the count: `write_chunk` and
/// `write_packed_count` both verify by read-back and the chunk is written
/// first, so a claimed entry that is not there never reached flash and
/// dropping it loses nothing that was ever durable.
///
/// "Not there" is decided from what was read, never from a failed read: a
/// chunk that is absent (NVS answers not found) or decodes to fewer entries
/// than claimed lowers the count; a read that fails is returned as an
/// error, and the count is left alone, since a count lowered on a one-off
/// error let the next `add` cut the chunk back over the personas it held
/// (review of #333: ten became one). Boot holds registry changes on the error.
/// A chunk that reads but does not decode is damage, not a
/// transient, once a second read agrees: the count is lowered to the start
/// of that chunk as #74 intended, so removal and rename of the personas
/// before it work and boot stops failing, and the chunk's bytes stay on
/// flash for a raw-dump recovery: the boot trim never cuts a chunk the
/// count ends at the start of, `add` reads that chunk and refuses, and a
/// restore refuses one past its count (`past_count_check`). Derives then
/// fail until the chunk is repaired or erased, and readable chunks after it
/// are out of service, as before this change.
///
/// Callers must have confirmed the packed layout (and resumed any pending
/// removal) first — reconciling underneath a live journal would invalidate the
/// `original_count` it shifts against.
pub(crate) fn reconcile_count(nvs: &mut EspNvs<NvsDefault>) -> Result<u8, &'static str> {
    if !packed_format(nvs)? {
        // Legacy layout: entries are per-key, not chunked, so there is no
        // chunk/count divergence to repair and `read_entry` would not apply.
        return read_count_strict(nvs);
    }
    let claimed = read_count_key_strict(nvs, COUNT_KEY)?;
    let mut actual = 0u8;
    while actual < claimed {
        let chunk = chunk_index(actual);
        let span = usize::from(claimed - actual).min(CHUNK_CAPACITY);
        let held = match chunk_as_stored(nvs, chunk)? {
            StoredChunk::Absent => 0,
            StoredChunk::Entries(entries) => entries.len().min(span),
            StoredChunk::Damaged => match chunk_as_stored(nvs, chunk)? {
                // A second read decodes: the first was a one-off.
                StoredChunk::Entries(entries) => entries.len().min(span),
                StoredChunk::Damaged => 0,
                StoredChunk::Absent => return Err("persona chunk disappeared during reconciliation"),
            },
        };
        actual += u8::try_from(held).unwrap_or(0);
        if held < span {
            break;
        }
    }
    if actual != claimed {
        log::warn!(
            "persona registry: count {claimed} exceeds {actual} readable entries — \
             reconciling to {actual} so the registry stays mutable"
        );
        write_packed_count(nvs, actual)?;
    }
    Ok(actual)
}

/// Reconcile after all journals have completed. A registry read failure on
/// its own does not make the master-slot mapping unsafe. Keep USB and
/// readable identities available, skip the trim and hold registry changes
/// until the next boot can check the count against its chunks again.
pub(crate) fn prepare_after_journal_recovery(nvs: &mut EspNvs<NvsDefault>) {
    if let Err(e) = reconcile_count(nvs) {
        log::error!("Persona registry could not be reconciled: {e}; changes wait for a restart");
        hold_registry_until_restart();
    } else if let Err(e) = trim_past_count(nvs) {
        log::warn!("Persona registry: leftovers past the count stay for now: {e}");
    }
}

/// A chunk as [`reconcile_count`] judges it.
enum StoredChunk {
    /// NVS has no such key.
    Absent,
    Entries(Vec<PackedPersona>),
    /// Read whole, but larger than any chunk or not a chunk.
    Damaged,
}

/// Read one chunk, telling absence and damage from a read that failed
/// (`Err`).
fn chunk_as_stored(nvs: &EspNvs<NvsDefault>, chunk: u8) -> Result<StoredChunk, &'static str> {
    let key = chunk_key(chunk);
    let len = match nvs.blob_len(&key) {
        Ok(None) => return Ok(StoredChunk::Absent),
        Ok(Some(len)) if len > MAX_CHUNK_LEN => return Ok(StoredChunk::Damaged),
        Ok(Some(len)) => len,
        Err(_) => return Err("failed to inspect persona state"),
    };
    let mut value = vec![0u8; core::cmp::max(len, 1)];
    match nvs.get_blob(&key, &mut value) {
        Ok(Some(bytes)) if bytes.len() == len => Ok(decode_chunk(bytes).map_or(StoredChunk::Damaged, StoredChunk::Entries)),
        _ => Err("failed to read persona state"),
    }
}

/// Whether `pubkey` is stored under the count, read from flash.
fn stored_under_count(nvs: &EspNvs<NvsDefault>, pubkey: &[u8; 32]) -> Result<bool, &'static str> {
    let count = usize::from(read_count_key_strict(nvs, COUNT_KEY)?);
    let mut chunk = 0u8;
    while usize::from(chunk) * CHUNK_CAPACITY < count {
        let span = (count - usize::from(chunk) * CHUNK_CAPACITY).min(CHUNK_CAPACITY);
        let entries = read_chunk(nvs, chunk)?;
        if entries.len() < span {
            return Err("persona chunk shorter than count");
        }
        if entries[..span].iter().any(|p| &p.pubkey == pubkey) {
            return Ok(true);
        }
        chunk += 1;
    }
    Ok(false)
}

/// Write one entry in place via a chunk read-modify-write.
fn write_entry(
    nvs: &mut EspNvs<NvsDefault>,
    entry: u8,
    value: PackedPersona,
) -> Result<(), &'static str> {
    let chunk = chunk_index(entry);
    let mut entries = read_chunk(nvs, chunk)?;
    let offset = chunk_offset(entry);
    if offset >= entries.len() {
        return Err("persona entry missing");
    }
    entries[offset] = value;
    write_chunk(nvs, chunk, &entries)
}

// ---------------------------------------------------------------------------
// Public registry API.
// ---------------------------------------------------------------------------

/// Load all personas from NVS into memory. A corrupt chunk is skipped with an
/// error log (its personas stop being served until re-derived); this mirrors
/// the per-entry skip the legacy loader did.
pub fn load_all(nvs: &EspNvs<NvsDefault>) -> Vec<LoadedPersona> {
    // Any read that fails from here leaves RAM without personas flash
    // holds, and a derive of one would store it twice: hold derives and
    // persona restores until a restart loads the registry again.
    match packed_format(nvs) {
        Ok(true) => {}
        Ok(false) => return legacy_load_all(nvs),
        Err(e) => {
            log::error!("Persona registry unreadable: {e}; derives wait for a restart");
            hold_registry_until_restart();
            return Vec::new();
        }
    }
    // Strict: a count that cannot be read loads nothing, and then RAM lacks
    // personas flash holds, so a derive of one would store it twice. Hold
    // derives and persona restores until a restart reads it again.
    let count = match read_count_key_strict(nvs, COUNT_KEY) {
        Ok(count) => usize::from(count),
        Err(e) => {
            log::error!("Persona registry count unreadable ({e}); derives wait for a restart");
            hold_registry_until_restart();
            return Vec::new();
        }
    };
    let mut out = Vec::with_capacity(count);
    let mut chunk = 0u8;
    while (chunk as usize) * CHUNK_CAPACITY < count {
        let span = core::cmp::min(count - (chunk as usize) * CHUNK_CAPACITY, CHUNK_CAPACITY);
        match read_chunk(nvs, chunk) {
            Ok(entries) if entries.len() >= span => {
                out.extend(entries.into_iter().take(span).map(to_loaded));
            }
            Ok(entries) => {
                log::error!(
                    "Persona chunk {chunk} short ({} of {span} entries) — skipping remainder",
                    entries.len()
                );
                out.extend(entries.into_iter().take(span).map(to_loaded));
                hold_registry_until_restart();
            }
            Err(e) => {
                log::error!("Failed to load persona chunk {chunk}: {e}; derives wait for a restart");
                hold_registry_until_restart();
            }
        }
        chunk += 1;
    }
    out
}

/// Whether a pubkey is already in the in-memory registry.
pub fn contains_pubkey(personas: &[LoadedPersona], pubkey: &[u8; 32]) -> bool {
    personas.iter().any(|p| &p.pubkey == pubkey)
}

/// Find a persona by x-only public key (32 bytes).
pub fn find_by_pubkey(personas: &[LoadedPersona], pubkey: &[u8; 32]) -> Option<usize> {
    personas.iter().position(|p| &p.pubkey == pubkey)
}

/// The registry as the next [`add`] finds it, for the setup hold's
/// save-room check: the count, whether the count blob exists, and the stored
/// length of the chunk that add rewrites. Read-only. `None` when any of it
/// cannot be read (the count blob's presence or value, or the chunk's
/// length): no guess at that state is safe, since a wrong one can only
/// understate the rewrite, and `add` reads the same state anyway. The check
/// then refuses a press that would register a name.
pub fn registry_tail(nvs: &EspNvs<NvsDefault>) -> Option<heartwood_common::owner_pairing::RegistryTail> {
    let count_stored = packed_format(nvs).ok()?;
    let count = if count_stored { read_count_strict(nvs).ok()? } else { 0 };
    let chunk_len = nvs.blob_len(&chunk_key(chunk_index(count))).ok()?;
    Some(heartwood_common::owner_pairing::RegistryTail { count, count_stored, chunk_len })
}

/// Whether a registration may drop the cached pictures to make its room.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AvatarRoom {
    /// The registration is the press's one growth: the pictures count as
    /// room and go if that is what lets it through (`nvs::make_room_to_grow`).
    Drop,
    /// The press also saves a pairing table that its pre-card check judged
    /// with the pictures counted (the bundle), and they can go only once: a
    /// registration fits without them or is refused, as the pre-check
    /// (`registrations_that_fit`) judged it.
    Keep,
}

/// Whether the registry (and the NVS partition behind it) can take another
/// persona. `Err` carries the actionable refusal — the "storage full" NACK
/// text the design doc requires — so callers can pre-check before deriving.
pub fn capacity_check(nvs: &EspNvs<NvsDefault>, room: AvatarRoom) -> Result<(), &'static str> {
    // While a restore's count could not be read back, flash may hold
    // personas RAM does not serve: a derive would add a second copy.
    if registry_waits_for_restart() {
        return Err(REGISTRY_NEEDS_RESTART);
    }
    // Strict: a count read as 0 on an error would place the next persona at
    // the start of pc0 (`add` cuts the chunk back to the count).
    let count = read_count_strict(nvs).map_err(|_| REGISTRY_NEEDS_RESTART)?;
    if count >= MAX_PERSONAS {
        return Err("identity storage full: this device holds its maximum number of personas — remove an unused one first");
    }
    // The chunk the next persona lands in grows by at most one entry.
    let key = chunk_key(chunk_index(count));
    let grown = nvs.blob_len(&key).ok().flatten().unwrap_or(0) + MAX_ENTRY_LEN;
    // With `AvatarRoom::Drop` cached avatars count as room: `add` drops
    // them if that is what lets the persona through (`nvs::make_room_to_grow`).
    let fits = match room {
        AvatarRoom::Drop => crate::nvs::growth_possible(nvs, &key, grown),
        AvatarRoom::Keep => crate::nvs::growth_allowed(nvs, &key, grown),
    };
    if !fits {
        return Err(STORAGE_FULL);
    }
    Ok(())
}

/// How many more personas, up to `wanted`, `add` would register one after
/// another: the count cap, then the growth gate on each name's chunk with a
/// full-size entry, as [`capacity_check`] judges one (`nvs::growth_run`).
/// The pre-card check for a press that registers several names, so the
/// second cannot pass the card on the first's room and fail after the hold.
/// Stops at a chunk whose length cannot be read. It does not count the
/// cached avatars as room: the bundle press that asks it also saves a
/// pairing table, judged with the avatars counted, and they can be dropped
/// only once, so the press registers with [`AvatarRoom::Keep`].
pub fn registrations_that_fit(nvs: &EspNvs<NvsDefault>, wanted: usize) -> usize {
    if registry_waits_for_restart() {
        return 0;
    }
    let Ok(count) = read_count_strict(nvs) else {
        return 0;
    };
    let room = usize::from(MAX_PERSONAS.saturating_sub(count)).min(wanted);
    let mut steps = Vec::with_capacity(room);
    // The chunk the previous name grew, and the length it left it at.
    let mut previous: Option<(u8, usize)> = None;
    for entry in (count..MAX_PERSONAS).take(room) {
        let chunk = chunk_index(entry);
        let old = match previous {
            Some((grown, len)) if grown == chunk => Some(len),
            _ => match nvs.blob_len(&chunk_key(chunk)) {
                Ok(len) => len,
                Err(_) => break,
            },
        };
        let new = old.unwrap_or(0) + MAX_ENTRY_LEN;
        steps.push((old, new));
        previous = Some((chunk, new));
    }
    crate::nvs::growth_run(nvs, &steps)
}

/// Refusal when a persona would leave too little NVS room to rewrite the
/// pairing tables, phone records and persona chunks in place.
const STORAGE_FULL: &str =
    "identity storage full: not enough flash headroom left — remove an unused persona or app pairing first";

/// Persist a new persona. The caller is responsible for checking the
/// in-memory registry first (`contains_pubkey`) so the same identity isn't
/// stored twice. Refuses cleanly (never mid-write) when the registry or the
/// partition is full. `room` says whether the cached pictures may go.
pub fn add(
    nvs: &mut EspNvs<NvsDefault>,
    master_slot: u8,
    purpose: &str,
    index: u32,
    name: Option<&str>,
    pubkey: &[u8; 32],
    room: AvatarRoom,
) -> Result<(), &'static str> {
    require_mutable_registry()?;
    resume_pending_removal(nvs)?;
    // RAM is not the only authority: a count write that landed but reported
    // an error, or a load that missed entries, leaves a key on flash that
    // RAM lacks. Storing it again would serve one key twice and make the
    // board's export refuse to import; it is already registered, so answer
    // as for one RAM knows, and the caller puts it in RAM.
    let on_flash = match packed_format(nvs) {
        Ok(true) => stored_under_count(nvs, pubkey).map_err(|_| REGISTRY_NEEDS_RESTART)?,
        Ok(false) => false,
        Err(_) => return Err(REGISTRY_NEEDS_RESTART),
    };
    if on_flash {
        log::warn!("persona already stored on flash, not in RAM: not stored again");
        return Ok(());
    }
    capacity_check(nvs, room)?;

    if !packed_format(nvs)? {
        // First persona on a fresh (or freshly-wiped) device adopts the packed
        // layout directly; a legacy registry has already been migrated at boot.
        // Strict: a legacy count read as 0 on an error would put `pcnt` over
        // a legacy registry and hide it.
        if read_count_key_strict(nvs, LEGACY_COUNT_KEY)? != 0 {
            return Err("persona registry migration has not run");
        }
        write_packed_count(nvs, 0)?;
    }

    // Strict, as in `capacity_check`: the count places the write.
    let count = read_count_key_strict(nvs, COUNT_KEY)?;
    let chunk = chunk_index(count);
    let mut entries = read_chunk(nvs, chunk)?;
    // Entries at or beyond the count are stale leftovers from an interrupted
    // add (chunk written, count not yet); drop them before appending.
    entries.truncate(chunk_offset(count));
    entries.push(PackedPersona {
        master_slot,
        index,
        pubkey: *pubkey,
        purpose: purpose.to_string(),
        name: name.map(|n| clamp_label(n).to_string()),
    });
    let grown = encode_chunk(&entries)?.len();
    // A persona outranks the avatar cache, as a pairing does: the avatars go
    // if, and only if, that makes the room, unless the press needs them for
    // its pairing table (`AvatarRoom::Keep`).
    let fits = match room {
        AvatarRoom::Drop => crate::nvs::make_room_to_grow(nvs, &chunk_key(chunk), grown),
        AvatarRoom::Keep => crate::nvs::growth_allowed(nvs, &chunk_key(chunk), grown),
    };
    if !fits {
        return Err(STORAGE_FULL);
    }
    write_chunk(nvs, chunk, &entries)?;
    write_packed_count(nvs, count + 1)?;
    log::info!("Stored persona entry {count}: purpose={purpose} index={index}");
    Ok(())
}

// ---------------------------------------------------------------------------
// Restoring personas from a backup (docs/2026-12-04-persona-registry-backup-design.md).
// ---------------------------------------------------------------------------

/// Refusal when a restore's personas would take the registry past its cap.
const RESTORE_TOO_MANY: &str = "the persona registry cannot hold the personas this backup adds";

/// The registry count a restore appends after, and whether `pcnt` exists:
/// the packed count, or 0 on a board with no persona yet (no `pcnt`, no
/// legacy count). A legacy registry that has not migrated is refused, as
/// [`add`] refuses it.
fn restore_base(nvs: &EspNvs<NvsDefault>) -> Result<(u8, bool), &'static str> {
    if packed_format(nvs)? {
        return Ok((read_count_key_strict(nvs, COUNT_KEY)?, true));
    }
    if read_count_key_strict(nvs, LEGACY_COUNT_KEY)? != 0 {
        return Err("persona registry migration has not run");
    }
    Ok((0, false))
}

/// Refusal when the registry holds data a restore would start afresh.
pub const RESTORE_NEEDS_REPAIR: &str = "the persona registry holds entries past its count and needs repair first";

/// The entries each chunk wholly past the count held when a restore began
/// (0 for one absent or empty), by chunk. RAM only, for that restore's
/// rollback and its report: no NVS key records it.
type PriorPast = [u8; heartwood_common::persona_pack::MAX_CHUNKS as usize];

/// The first chunk wholly past `base` entries.
fn first_past(base: u8) -> u8 {
    chunk_index(base) + u8::from(chunk_offset(base) > 0)
}

/// The check on the chunks wholly past the count (`base`, or 0 with no
/// `pcnt`) that a restore of `additions` runs before the card and again at
/// the hold, reading only those chunks and deriving nothing. The batch
/// starts such a chunk afresh without reading it, so one that holds entries
/// is refused ([`RESTORE_NEEDS_REPAIR`]) unless its entries are exactly a
/// prefix of what this batch writes there
/// (`persona_pack::retry_rewrites_identically` over
/// `persona_pack::fresh_batch_chunk`, the layout the writer follows, and
/// [`packed`], the entries it writes): then the write rewrites them
/// identically and adds to them, and nothing is lost. That is what a retry
/// of the same backup finds after a power cut part-way through its first
/// try, or after a rollback whose clear failed; a lost count over chunks
/// that hold exactly what the backup writes passes too, and is repaired.
/// Anything else is refused: entries that differ or go beyond the batch (a
/// different backup, personas newer than it, a cut `add` at a chunk
/// boundary, count 16 with one entry in pc1, unless the batch writes that
/// very entry there), entries in a chunk the batch does not start afresh
/// (past its last), and a chunk that cannot be read or decoded. They may be
/// personas made the ordinary way under a count that an erase-first rewrite
/// lost or `reconcile_count` lowered, kept for a raw-dump recovery. An
/// empty chunk, which a removal to a chunk boundary leaves, is not data.
/// `Ok` carries what each chunk held ([`PriorPast`]).
fn past_count_check(
    nvs: &EspNvs<NvsDefault>,
    base: u8,
    additions: &[(u8, heartwood_common::backup::StagedPersona)],
) -> Result<PriorPast, &'static str> {
    let mut prior = [0u8; heartwood_common::persona_pack::MAX_CHUNKS as usize];
    for chunk in first_past(base)..heartwood_common::persona_pack::MAX_CHUNKS {
        let stored = match read_blob_bounded(nvs, &chunk_key(chunk), MAX_CHUNK_LEN) {
            Ok(None) => continue,
            Ok(Some(bytes)) => decode_chunk(&bytes).ok_or(RESTORE_NEEDS_REPAIR)?,
            Err(_) => return Err(RESTORE_NEEDS_REPAIR),
        };
        if stored.is_empty() {
            continue;
        }
        let fresh = heartwood_common::persona_pack::fresh_batch_chunk(base, additions.len(), chunk)
            .ok_or(RESTORE_NEEDS_REPAIR)?;
        let planned: Vec<PackedPersona> = additions[fresh.additions].iter().map(|(slot, p)| packed(*slot, p)).collect();
        if !heartwood_common::persona_pack::retry_rewrites_identically(&stored, &planned) {
            return Err(RESTORE_NEEDS_REPAIR);
        }
        prior[usize::from(chunk)] = u8::try_from(stored.len()).unwrap_or(u8::MAX);
    }
    Ok(prior)
}

/// Whether a chunk wholly past `base` holds more entries than it did before
/// the restore (`prior`), or cannot be read or decoded: what a rollback
/// failed to clear. With `prior` all zero, any entry past the count.
fn entries_beyond(nvs: &EspNvs<NvsDefault>, base: u8, prior: &PriorPast) -> bool {
    (first_past(base)..heartwood_common::persona_pack::MAX_CHUNKS).any(|chunk| {
        match read_blob_bounded(nvs, &chunk_key(chunk), MAX_CHUNK_LEN) {
            Ok(None) => false,
            Ok(Some(bytes)) => decode_chunk(&bytes).is_none_or(|entries| entries.len() > usize::from(prior[usize::from(chunk)])),
            Err(_) => true,
        }
    })
}

fn packed(master_slot: u8, p: &heartwood_common::backup::StagedPersona) -> PackedPersona {
    PackedPersona {
        master_slot,
        index: p.index,
        pubkey: p.pubkey,
        purpose: p.purpose.clone(),
        name: p.name.as_deref().map(|n| clamp_label(n).to_string()),
    }
}

/// The chunks a restore's batch writes, one at a time, in the layout of
/// `persona_pack::batch_layout` (the one [`past_count_check`] follows): each
/// with the entries it will hold, those stored below the base kept, then
/// the additions. A chunk the batch starts afresh is not read; the check
/// before it has made sure that loses nothing.
struct BatchCursor {
    layout: heartwood_common::persona_pack::BatchLayout,
}

impl BatchCursor {
    fn new(base: u8, additions: &[(u8, heartwood_common::backup::StagedPersona)]) -> Self {
        BatchCursor { layout: heartwood_common::persona_pack::batch_layout(base, additions.len()) }
    }

    fn next_chunk(
        &mut self,
        nvs: &EspNvs<NvsDefault>,
        additions: &[(u8, heartwood_common::backup::StagedPersona)],
    ) -> Result<Option<(u8, Vec<PackedPersona>)>, &'static str> {
        let Some(batch) = self.layout.next() else {
            return Ok(None);
        };
        let mut entries = if batch.kept == 0 { Vec::new() } else { read_chunk(nvs, batch.chunk)? };
        // Entries past the count are leftovers of a cut (`trim_past_count`);
        // fewer than the count is a registry `reconcile_count` would shrink.
        if entries.len() < batch.kept {
            return Err("persona chunk shorter than its count");
        }
        entries.truncate(batch.kept);
        entries.extend(additions[batch.additions].iter().map(|(slot, p)| packed(*slot, p)));
        Ok(Some((batch.chunk, entries)))
    }
}

/// Whether the registry and the flash can take a restore's `additions`,
/// judged before the card: no more than [`MAX_PERSONAS`] in all, and every
/// write the hold makes (each touched chunk at its exact new length, then
/// `pcnt`) passes the growth gate in turn with the hot-blob floor raised to
/// `table_floor`, the largest pairing record the restore writes next, so the
/// personas cannot take the room its tables need (`nvs::growth_run_over`).
/// Avatars are not counted as room. A registry holding entries past its
/// count that this batch would not rewrite identically
/// ([`past_count_check`]) is refused too ([`RESTORE_NEEDS_REPAIR`]). Read-only.
/// `Err` is a refusal before the card (code 13).
pub fn restore_room(
    nvs: &EspNvs<NvsDefault>,
    additions: &[(u8, heartwood_common::backup::StagedPersona)],
    table_floor: usize,
) -> Result<(), &'static str> {
    if additions.is_empty() {
        return Ok(());
    }
    if registry_waits_for_restart() {
        return Err(RESTORE_RESTART_FIRST);
    }
    let (base, had_count) = restore_base(nvs)?;
    past_count_check(nvs, base, additions)?;
    if usize::from(base) + additions.len() > usize::from(MAX_PERSONAS) {
        return Err(RESTORE_TOO_MANY);
    }
    let mut steps = Vec::new();
    let count_len = nvs.blob_len(COUNT_KEY).map_err(|_| "failed to inspect persona state")?;
    // With no count, `restore_with` writes `pcnt` = 0 first, then the
    // chunks, then the count over it in place.
    if !had_count {
        steps.push((count_len, 1));
    }
    let mut cursor = BatchCursor::new(base, additions);
    while let Some((chunk, entries)) = cursor.next_chunk(nvs, additions)? {
        let new_len = encode_chunk(&entries)?.len();
        let old_len = nvs.blob_len(&chunk_key(chunk)).map_err(|_| "failed to inspect persona state")?;
        steps.push((old_len, new_len));
    }
    steps.push((if had_count { count_len } else { Some(1) }, 1));
    if crate::nvs::growth_run_over(nvs, table_floor, &steps) < steps.len() {
        return Err(STORAGE_FULL);
    }
    Ok(())
}

/// How a restore's registry write and the slot apply after it ended. A
/// failure after the restore's first write carries what the registry holds
/// afterwards, read back from flash (`registry_end`), never what the
/// rollback meant to do; one refused before any write (the registry not
/// ready, over the cap, data past the count, a restart awaited) carries
/// [`RegistryEnd::UNCHANGED`], which it is.
#[derive(Debug, PartialEq, Eq)]
pub enum RegistryRestore<T, E> {
    /// The additions are committed (or there were none) and `then` succeeded.
    Applied(T),
    /// A registry write failed before its commit; `then` never ran.
    RegistryFailed { end: RegistryEnd },
    /// `then` failed after the commit. The count was put back unless the
    /// tables' own rollback failed ([`TableRollback`]), when the registry is
    /// kept new on purpose; `end` says where it is.
    ThenFailed { value: E, end: RegistryEnd },
}

/// Whether a failed table apply put every table back. When it did not (a
/// double fault: the save failed and so did its rollback), a restored table
/// may be the one on flash, bound to the personas this restore added, so the
/// registry is kept: an extra registered persona grants nothing (design 3.6),
/// a pairing bound to a missing one is deaf.
pub trait TableRollback {
    fn rolled_back(&self) -> bool;
}

impl TableRollback for () {
    fn rolled_back(&self) -> bool {
        true
    }
}

// `BackupApply`'s impl is beside it, in policy.rs.

/// Register a restore's `additions` with one commit point, then run `then`
/// (the slot apply). With no count yet, `pcnt` = 0 is written in place
/// first, as [`add`] does, so the chunks below are never under a registry
/// with no count (which the boot trim leaves alone). The chunks are written
/// next, each in place with read-back (an addition lands past the count,
/// so a cut leaves every committed entry as it was); then `pcnt` once, in
/// place: the commit. If `then` fails and its tables were put back, the
/// count is put back and, once it is verified, the chunks this restore
/// wrote cleared, the wholly-past ones first ([`clear_restored`]); if they
/// were not ([`TableRollback`]), the registry stays new. Either way a
/// failure reports what flash then holds ([`RegistryEnd`]), which the
/// caller turns into its answer (`backup::restore_answer`). A cut anywhere
/// leaves the registry wholly old or wholly new, with no journal: what lies
/// past the count is never loaded. The caller adds the additions to
/// `loaded_personas` exactly when the count on flash is the new total
/// ([`RegistryCount::Total`], in every ending: `Applied`, a `ThenFailed`
/// whose tables could not be put back, or a count that could not be put
/// back), and a count that cannot be read holds persona restores until a
/// restart ([`RESTORE_RESTART_FIRST`]).
pub fn restore_with<T, E: TableRollback>(
    nvs: &mut EspNvs<NvsDefault>,
    additions: &[(u8, heartwood_common::backup::StagedPersona)],
    then: impl FnOnce(&mut EspNvs<NvsDefault>) -> Result<T, E>,
) -> RegistryRestore<T, E> {
    if additions.is_empty() {
        return match then(nvs) {
            Ok(value) => RegistryRestore::Applied(value),
            Err(value) => RegistryRestore::ThenFailed { value, end: RegistryEnd::UNCHANGED },
        };
    }
    let (base, had_count) = match resume_pending_removal(nvs).and_then(|()| restore_base(nvs)) {
        Ok(base) => base,
        Err(e) => {
            log::error!("persona restore: registry not ready: {e}");
            return RegistryRestore::RegistryFailed { end: RegistryEnd::UNCHANGED };
        }
    };
    let Some(total) = u8::try_from(usize::from(base) + additions.len()).ok().filter(|t| *t <= MAX_PERSONAS) else {
        return RegistryRestore::RegistryFailed { end: RegistryEnd::UNCHANGED };
    };
    if registry_waits_for_restart() {
        log::error!("persona restore: {RESTORE_RESTART_FIRST}; nothing written");
        return RegistryRestore::RegistryFailed { end: RegistryEnd::UNCHANGED };
    }
    // Every chunk the cursor starts afresh holds nothing, or exactly a
    // prefix of what it writes there (refused before the card otherwise,
    // `restore_room`); `prior` records how much, so a rollback puts each
    // back as it was rather than removing it.
    let prior = match past_count_check(nvs, base, additions) {
        Ok(prior) => prior,
        Err(e) => {
            log::error!("persona restore: {e}; nothing written");
            return RegistryRestore::RegistryFailed { end: RegistryEnd::UNCHANGED };
        }
    };
    if !had_count {
        // A count of 0 reads as no count everywhere, so this changes nothing
        // the board serves, and a cut on either side of it is clean.
        if let Err(e) = write_count_in_place(nvs, 0) {
            log::error!("persona restore: count write failed: {e}");
            put_count_back(nvs, base, None, had_count, &prior);
            return RegistryRestore::RegistryFailed { end: registry_end(nvs, base, total, &prior) };
        }
    }
    // The last chunk known to hold what this restore wrote: a rollback
    // clears up to it and never further, so a chunk it did not reach keeps
    // what it held.
    let mut wrote = None;
    let mut cursor = BatchCursor::new(base, additions);
    loop {
        let written = match cursor.next_chunk(nvs, additions) {
            Ok(Some((chunk, entries))) => {
                let result = write_chunk_in_place(nvs, chunk, &entries);
                if result.is_ok() || chunk_holds(nvs, chunk, &entries) {
                    wrote = Some(chunk);
                }
                result
            }
            Ok(None) => break,
            Err(e) => Err(e),
        };
        if let Err(e) = written {
            log::error!("persona restore: chunk write failed: {e}");
            put_count_back(nvs, base, wrote, had_count, &prior);
            return RegistryRestore::RegistryFailed { end: registry_end(nvs, base, total, &prior) };
        }
    }
    if let Err(e) = write_count_in_place(nvs, total) {
        log::error!("persona restore: count write failed: {e}");
        put_count_back(nvs, base, wrote, had_count, &prior);
        return RegistryRestore::RegistryFailed { end: registry_end(nvs, base, total, &prior) };
    }
    log::info!("persona restore: registered {} persona(s) after entry {base}", additions.len());
    match then(nvs) {
        Ok(value) => RegistryRestore::Applied(value),
        Err(value) => {
            if value.rolled_back() {
                put_count_back(nvs, base, wrote, had_count, &prior);
            } else {
                log::error!("persona restore: the tables could not be put back; the restored personas stay registered");
            }
            RegistryRestore::ThenFailed { value, end: registry_end(nvs, base, total, &prior) }
        }
    }
}

/// Undo a restore's registry write: the count back to `base` (absent stays
/// absent when it was and still is; 0 reads the same), verified, and only
/// then a best-effort clear of the chunks this restore wrote
/// ([`clear_restored`]). With the count not back, nothing is cleared: those
/// chunks may be what the count serves. What it achieved is read back from
/// flash afterwards ([`registry_end`]), not reported from here.
fn put_count_back(nvs: &mut EspNvs<NvsDefault>, base: u8, wrote: Option<u8>, had_count: bool, prior: &PriorPast) {
    let restored = match (had_count, blob_present(nvs, COUNT_KEY)) {
        (false, Ok(false)) => true,
        // A write that reported failure, or whose read-back failed, may
        // still have landed: what decides is what flash holds, read again
        // (`pcnt` is one byte, one entry, so a read that answers is what
        // the next boot reads, as `chunk_holds` judges a chunk).
        (_, Ok(_)) => write_count_in_place(nvs, base).is_ok() || count_reads_back(nvs, base, had_count),
        (_, Err(_)) => count_reads_back(nvs, base, had_count),
    };
    if !restored {
        log::error!("persona restore: the registry count could not be put back to {base}");
        return;
    }
    clear_restored(nvs, base, wrote, prior);
}

/// Whether flash holds the count `base` once more: `pcnt` reads `base`, or,
/// on a board that had no count, `pcnt` is absent or reads 0 (the same).
fn count_reads_back(nvs: &EspNvs<NvsDefault>, base: u8, had_count: bool) -> bool {
    match read_count_strict(nvs) {
        Ok(count) => count == base,
        Err(_) => !had_count && blob_present(nvs, COUNT_KEY) == Ok(false),
    }
}

/// Clear what a rolled-back restore wrote, chunks `chunk_index(base)` to
/// `wrote`, after the count is verified at `base`, so none of it is loaded.
/// The chunks wholly past the count go first, highest first, each tried
/// whatever became of the one before (a failure is logged and the walk goes
/// on); the count's own chunk is cut back to `base` last, since the boot
/// trim cuts that one back anyway. A wholly-past chunk that held entries
/// before the restore began (`prior`: a prefix of what it wrote, the only
/// kind [`past_count_check`] lets through) is cut back to them in place,
/// the same entries in the same encoding; one that held none is removed.
/// So no data that was on the board is ever removed.
fn clear_restored(nvs: &mut EspNvs<NvsDefault>, base: u8, wrote: Option<u8>, prior: &PriorPast) {
    let Some(last) = wrote else {
        return;
    };
    let first = chunk_index(base);
    let kept = chunk_offset(base);
    let lowest_whole = if kept == 0 { first } else { first + 1 };
    for chunk in (lowest_whole..=last).rev() {
        let key = chunk_key(chunk);
        let had = usize::from(prior.get(usize::from(chunk)).copied().unwrap_or(0));
        // `clear_blob` removes and then checks the key is gone, so an absent
        // chunk passes and no separate presence read can strand one.
        let cleared = if had == 0 {
            clear_blob(nvs, &key)
        } else {
            read_chunk(nvs, chunk).and_then(|mut entries| {
                if entries.len() > had {
                    entries.truncate(had);
                    write_chunk_in_place(nvs, chunk, &entries)
                } else {
                    Ok(())
                }
            })
        };
        if let Err(e) = cleared {
            log::warn!("persona restore: {key} keeps entries past the count: {e}");
        }
    }
    if kept > 0 && first <= last {
        let cut = read_chunk(nvs, first).and_then(|mut entries| {
            if entries.len() > kept {
                entries.truncate(kept);
                write_chunk_in_place(nvs, first, &entries)
            } else {
                Ok(())
            }
        });
        if let Err(e) = cut {
            log::warn!("persona restore: {} keeps entries past the count until boot: {e}", chunk_key(first));
        }
    }
}

/// Where a restore left the registry, read from flash: the count (no `pcnt`
/// reads as 0) against `base` and `total`, and, with the count at `base`,
/// whether a chunk wholly past it holds more than it did before the
/// restore ([`entries_beyond`] against `prior`; the count's own chunk is the
/// boot trim's).
fn registry_end(nvs: &EspNvs<NvsDefault>, base: u8, total: u8, prior: &PriorPast) -> RegistryEnd {
    let count = match packed_format(nvs) {
        Ok(false) => Some(0),
        Ok(true) => read_count_key_strict(nvs, COUNT_KEY).ok(),
        Err(_) => None,
    };
    let count = match count {
        Some(n) if n == base => RegistryCount::Base,
        Some(n) if n == total => RegistryCount::Total,
        _ => RegistryCount::Unknown,
    };
    let left_behind = count == RegistryCount::Base && entries_beyond(nvs, base, prior);
    if left_behind {
        log::error!("persona restore: entries this restore wrote stay past the count");
    }
    let end = RegistryEnd { count, left_behind };
    if end.wait_for_restart() {
        log::error!("persona restore: the count cannot be read; persona restores and derives wait for a restart");
        hold_registry_until_restart();
    }
    end
}

/// Refusal while RAM may lack personas already on flash. Restarting reads
/// the registry afresh before permitting another restore.
pub const RESTORE_RESTART_FIRST: &str = REGISTRY_NEEDS_RESTART;

/// Whether a retry of these `additions` must wait for a restart: the
/// registry is held ([`REGISTRY_NEEDS_RESTART`]), its base cannot be read,
/// or a key that retry writes (each chunk of its batch, from
/// `persona_pack::batch_layout`, and `pcnt`) is blocked this boot because a
/// write of it over one NVS chunk failed (`nvs::write_blocked`; every write
/// refuses such a key until a restart). Read-only.
pub fn retry_needs_restart(nvs: &EspNvs<NvsDefault>, additions: &[(u8, heartwood_common::backup::StagedPersona)]) -> bool {
    // A restore adding no persona never touches the registry
    // (`restore_with`), so nothing there can make its retry wait.
    if additions.is_empty() {
        return false;
    }
    if registry_waits_for_restart() {
        return true;
    }
    let Ok((base, _)) = restore_base(nvs) else {
        return true;
    };
    crate::nvs::write_blocked(COUNT_KEY)
        || heartwood_common::persona_pack::batch_layout(base, additions.len())
            .any(|batch| crate::nvs::write_blocked(&chunk_key(batch.chunk)))
}

/// A reload is needed before a write can use the registry again.
pub const REGISTRY_NEEDS_RESTART: &str = heartwood_common::persona_pack::REGISTRY_NEEDS_RESTART;

pub(crate) fn require_mutable_registry() -> Result<(), &'static str> {
    if registry_waits_for_restart() {
        Err(REGISTRY_NEEDS_RESTART)
    } else {
        Ok(())
    }
}

/// Whether persona registrations wait for a restart: the hold is set, or
/// the count cannot be read. A bundle's pre-card check uses it to answer
/// with [`REGISTRY_NEEDS_RESTART`] rather than storage full.
pub fn registry_held(nvs: &EspNvs<NvsDefault>) -> bool {
    registry_waits_for_restart() || read_count_strict(nvs).is_err()
}

#[cfg(not(test))]
static REGISTRY_WAITS_FOR_RESTART: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
// The host harness runs its tests on parallel threads, one simulated board
// each, and models a restart by clearing this.
#[cfg(test)]
thread_local! {
    static REGISTRY_WAITS_FOR_RESTART: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

fn hold_registry_until_restart() {
    #[cfg(not(test))]
    REGISTRY_WAITS_FOR_RESTART.store(true, core::sync::atomic::Ordering::Relaxed);
    #[cfg(test)]
    REGISTRY_WAITS_FOR_RESTART.with(|w| w.set(true));
}

fn registry_waits_for_restart() -> bool {
    #[cfg(not(test))]
    return REGISTRY_WAITS_FOR_RESTART.load(core::sync::atomic::Ordering::Relaxed);
    #[cfg(test)]
    return REGISTRY_WAITS_FOR_RESTART.with(|w| w.get());
}

/// The harness's restart: RAM starts afresh.
#[cfg(test)]
pub fn forget_restart_wait() {
    REGISTRY_WAITS_FOR_RESTART.with(|w| w.set(false));
}

/// `pcnt`, written in place or not at all, then read back: the commit point
/// of a restore (an erase-first rewrite would, cut, leave no count, which
/// hands authority back to the legacy layout and hides every persona).
fn write_count_in_place(nvs: &mut EspNvs<NvsDefault>, count: u8) -> Result<(), &'static str> {
    nvs.replace_blob_in_place(COUNT_KEY, &[count])
        .map_err(|_| "failed to write persona count")?;
    if read_count_strict(nvs)? == count {
        Ok(())
    } else {
        Err("persona count verification failed")
    }
}

/// [`write_chunk`] in place or not at all: a chunk holding committed
/// entries is never erased before its rewrite.
/// Whether `chunk` holds exactly `entries` (a write that reported failure
/// may still have landed).
fn chunk_holds(nvs: &EspNvs<NvsDefault>, chunk: u8, entries: &[PackedPersona]) -> bool {
    match (encode_chunk(entries), read_blob_bounded(nvs, &chunk_key(chunk), MAX_CHUNK_LEN)) {
        (Ok(encoded), Ok(Some(stored))) => stored == encoded,
        _ => false,
    }
}

fn write_chunk_in_place(nvs: &mut EspNvs<NvsDefault>, chunk: u8, entries: &[PackedPersona]) -> Result<(), &'static str> {
    let encoded = encode_chunk(entries)?;
    nvs.replace_blob_in_place(&chunk_key(chunk), &encoded)
        .map_err(|_| "failed to write persona chunk")?;
    let stored = read_blob_bounded(nvs, &chunk_key(chunk), MAX_CHUNK_LEN)?
        .ok_or("persona chunk missing after write")?;
    if stored == encoded {
        Ok(())
    } else {
        Err("persona chunk verification failed")
    }
}

/// Boot's tidy of what a cut restore or add left past the count: the one
/// chunk the count ends inside, rewritten in place without its entries
/// past the count (or left as it is). Nothing else: a chunk wholly past the
/// count is never removed here, since a count that is missing, or that
/// `reconcile_count` lowered over a damaged chunk, can sit below entries
/// made the ordinary way, which then stay on flash where a raw NVS dump can
/// still recover them. Such a chunk costs flash, and while it holds an
/// entry a persona restore is refused before the card unless it would
/// rewrite that chunk identically ([`past_count_check`]: a retry of the
/// backup whose cut try left it), until [`add`] grows the count into it,
/// truncating it then. Nothing is done with no `pcnt`, under a migration or removal
/// journal, or over a legacy registry. Idempotent and best-effort.
pub fn trim_past_count(nvs: &mut EspNvs<NvsDefault>) -> Result<(), &'static str> {
    if !packed_format(nvs)? {
        return Ok(());
    }
    if read_migration_journal(nvs)?.is_some() || read_removal_journal(nvs)?.is_some() {
        return Ok(());
    }
    let count = read_count_key_strict(nvs, COUNT_KEY)?;
    let kept = chunk_offset(count);
    if kept == 0 {
        // The count ends on a chunk boundary: every chunk at or past it is
        // wholly past the count.
        return Ok(());
    }
    let chunk = chunk_index(count);
    let mut entries = read_chunk(nvs, chunk)?;
    if entries.len() > kept {
        entries.truncate(kept);
        write_chunk_in_place(nvs, chunk, &entries)?;
        log::info!("persona registry: trimmed {} to the count", chunk_key(chunk));
    }
    Ok(())
}

/// Rename (or clear the name of) a persona. Single-chunk read-modify-write;
/// the chunk write is atomic, so no journal is needed.
pub fn rename_by_pubkey(
    nvs: &mut EspNvs<NvsDefault>,
    pubkey: &[u8; 32],
    name: Option<&str>,
) -> Result<bool, &'static str> {
    require_mutable_registry()?;
    resume_pending_removal(nvs)?;
    if !packed_format(nvs)? {
        return Err("persona registry migration has not run");
    }
    let count = reconcile_count(nvs)?;
    for entry in 0..count {
        // Same tolerance as removal (#74): a short registry must not make
        // every rename fail on the first unreadable index.
        let current = match read_entry(nvs, entry) {
            Ok(current) => current,
            Err(e) => {
                log::warn!(
                    "persona registry: entry {entry} of {count} unreadable ({e}); skipping"
                );
                continue;
            }
        };
        if &current.pubkey == pubkey {
            let mut updated = current;
            updated.name = name.map(|n| clamp_label(n).to_string());
            write_entry(nvs, entry, updated)?;
            return Ok(true);
        }
    }
    Ok(false)
}

// ---------------------------------------------------------------------------
// Single-persona removal (journal-protected).
// ---------------------------------------------------------------------------

/// Remove a persona by pubkey. Returns Ok(false) if no such persona exists.
/// The multi-chunk shift is journal-protected: a power cut resumes at boot
/// (`resume_pending_removal`) before anything loads.
pub fn remove_by_pubkey(
    nvs: &mut EspNvs<NvsDefault>,
    pubkey: &[u8; 32],
) -> Result<bool, &'static str> {
    require_mutable_registry()?;
    resume_pending_removal(nvs)?;
    if !packed_format(nvs)? {
        return Err("persona registry migration has not run");
    }
    let count = reconcile_count(nvs)?;
    let mut target = None;
    for entry in 0..count {
        // Defence in depth behind the reconcile: an entry that still will not
        // read cannot be the one being removed, so skip it rather than abort
        // the scan. Aborting is what made a short registry unfixable (#74).
        match read_entry(nvs, entry) {
            Ok(found) if &found.pubkey == pubkey => {
                target = Some(entry);
                break;
            }
            Ok(_) => {}
            Err(e) => log::warn!(
                "persona registry: entry {entry} of {count} unreadable ({e}); skipping"
            ),
        }
    }
    let Some(target) = target else {
        return Ok(false);
    };
    let journal = PersonaRemovalJournal::new(target, count).ok_or("persona index out of range")?;
    persist_removal_journal(nvs, &journal)?;
    resume_pending_removal(nvs)?;
    Ok(true)
}

/// Resume (or complete) an interrupted persona removal. Runs at boot after
/// the master-removal resume and the layout migration, and defensively at the
/// top of every mutating registry call.
pub fn resume_pending_removal(nvs: &mut EspNvs<NvsDefault>) -> Result<(), &'static str> {
    let Some(mut journal) = read_removal_journal(nvs)? else {
        return Ok(());
    };
    loop {
        match journal.phase {
            PersonaRemovalPhase::ShiftEntries => {
                if journal.cursor + 1 < journal.original_count {
                    let source = read_entry(nvs, journal.cursor + 1)?;
                    write_entry(nvs, journal.cursor, source)?;
                    journal.cursor += 1;
                    persist_removal_journal(nvs, &journal)?;
                } else {
                    journal.phase = PersonaRemovalPhase::Truncate;
                    persist_removal_journal(nvs, &journal)?;
                }
            }
            PersonaRemovalPhase::Truncate => {
                let last = journal.original_count - 1;
                let chunk = chunk_index(last);
                let mut entries = read_chunk(nvs, chunk)?;
                if entries.len() > chunk_offset(last) {
                    entries.truncate(chunk_offset(last));
                    write_chunk(nvs, chunk, &entries)?;
                }
                journal.phase = PersonaRemovalPhase::CommitCount;
                persist_removal_journal(nvs, &journal)?;
            }
            PersonaRemovalPhase::CommitCount => {
                write_packed_count(nvs, journal.original_count - 1)?;
                journal.phase = PersonaRemovalPhase::Complete;
                persist_removal_journal(nvs, &journal)?;
            }
            PersonaRemovalPhase::Complete => {
                clear_blob(nvs, REMOVAL_JOURNAL_KEY)?;
                log::info!("Removed persona entry {}", journal.target);
                return Ok(());
            }
        }
    }
}

fn read_removal_journal(
    nvs: &EspNvs<NvsDefault>,
) -> Result<Option<PersonaRemovalJournal>, &'static str> {
    let mut buf = [0u8; PERSONA_REMOVAL_JOURNAL_LEN];
    match nvs.get_blob(REMOVAL_JOURNAL_KEY, &mut buf) {
        Ok(Some(bytes)) => PersonaRemovalJournal::decode(bytes)
            .map(Some)
            .ok_or("invalid persona-removal journal"),
        Ok(None) => Ok(None),
        Err(_) => Err("failed to read persona-removal journal"),
    }
}

fn persist_removal_journal(
    nvs: &mut EspNvs<NvsDefault>,
    journal: &PersonaRemovalJournal,
) -> Result<(), &'static str> {
    let encoded = journal.encode();
    nvs.replace_blob(REMOVAL_JOURNAL_KEY, &encoded)
        .map_err(|_| "failed to write persona-removal journal")?;
    match read_removal_journal(nvs)? {
        Some(stored) if stored == *journal => Ok(()),
        _ => Err("persona-removal journal verification failed"),
    }
}

// ---------------------------------------------------------------------------
// One-time layout migration (legacy five-key entries → packed chunks).
// ---------------------------------------------------------------------------

/// Migrate the legacy registry to the packed layout if needed. Runs at boot
/// after the master-removal resume (which may still operate on the legacy
/// layout) and before anything loads personas. Journal-protected; the legacy
/// keys stay authoritative until the packed count key commits.
pub fn migrate_if_needed(nvs: &mut EspNvs<NvsDefault>) -> Result<(), &'static str> {
    if let Some(journal) = read_migration_journal(nvs)? {
        return resume_migration(nvs, journal);
    }
    if packed_format(nvs)? {
        // Defensive: a legacy count key alongside the packed layout should be
        // impossible (the journal covers every cut), but sweep it if seen.
        if blob_present(nvs, LEGACY_COUNT_KEY)? {
            log::warn!("Legacy persona count found beside packed registry — sweeping");
            let journal = MigrationJournal {
                phase: MigrationPhase::DeleteOldEntries,
                delete_cursor: 0,
                original_count: legacy_max_entries(),
            };
            persist_migration_journal(nvs, &journal)?;
            return resume_migration(nvs, journal);
        }
        return Ok(());
    }
    let legacy_count = read_count_key(nvs, LEGACY_COUNT_KEY);
    if legacy_count == 0 {
        // Fresh device (or an empty legacy registry): nothing to migrate; the
        // first `add` adopts the packed layout.
        return Ok(());
    }
    log::info!("Migrating {legacy_count} persona(s) to the packed registry layout");
    let journal = MigrationJournal::new(legacy_count);
    persist_migration_journal(nvs, &journal)?;
    resume_migration(nvs, journal)
}

/// The most legacy entries any earlier firmware could have written.
fn legacy_max_entries() -> u8 {
    32
}

fn resume_migration(
    nvs: &mut EspNvs<NvsDefault>,
    mut journal: MigrationJournal,
) -> Result<(), &'static str> {
    loop {
        match journal.phase {
            MigrationPhase::WriteChunks => {
                // Recomputed wholesale from the (untouched) legacy keys, so a
                // repeat after a power cut writes the same bytes again. An
                // unreadable legacy entry is skipped with a log, exactly as
                // the legacy loader served it.
                let entries = read_legacy_entries(nvs, journal.original_count);
                let mut chunk = 0u8;
                while (chunk as usize) * CHUNK_CAPACITY < entries.len() || chunk == 0 {
                    let start = (chunk as usize) * CHUNK_CAPACITY;
                    let end = core::cmp::min(entries.len(), start + CHUNK_CAPACITY);
                    write_chunk(nvs, chunk, &entries[start..end])?;
                    chunk += 1;
                }
                journal.phase = MigrationPhase::CommitFormat;
                persist_migration_journal(nvs, &journal)?;
            }
            MigrationPhase::CommitFormat => {
                // The commit point: `pcnt` existing flips authority to the
                // packed layout. The count is recomputed from the legacy keys,
                // which are still intact, so this too repeats identically.
                let migrated = read_legacy_entries(nvs, journal.original_count).len() as u8;
                write_packed_count(nvs, migrated)?;
                journal.phase = MigrationPhase::DeleteOldEntries;
                persist_migration_journal(nvs, &journal)?;
            }
            MigrationPhase::DeleteOldEntries => {
                if journal.delete_cursor < journal.original_count {
                    let n = journal.delete_cursor;
                    for suffix in ["ms", "ix", "pk", "pp", "nm"] {
                        clear_blob(nvs, &legacy_key(n, suffix))?;
                    }
                    journal.delete_cursor += 1;
                    persist_migration_journal(nvs, &journal)?;
                } else {
                    journal.phase = MigrationPhase::DeleteOldCount;
                    persist_migration_journal(nvs, &journal)?;
                }
            }
            MigrationPhase::DeleteOldCount => {
                clear_blob(nvs, LEGACY_COUNT_KEY)?;
                journal.phase = MigrationPhase::Complete;
                persist_migration_journal(nvs, &journal)?;
            }
            MigrationPhase::Complete => {
                clear_blob(nvs, MIGRATION_JOURNAL_KEY)?;
                log::info!("Persona registry migration complete");
                return Ok(());
            }
        }
    }
}

fn read_migration_journal(
    nvs: &EspNvs<NvsDefault>,
) -> Result<Option<MigrationJournal>, &'static str> {
    let mut buf = [0u8; MIGRATION_JOURNAL_LEN];
    match nvs.get_blob(MIGRATION_JOURNAL_KEY, &mut buf) {
        Ok(Some(bytes)) => MigrationJournal::decode(bytes)
            .map(Some)
            .ok_or("invalid persona-migration journal"),
        Ok(None) => Ok(None),
        Err(_) => Err("failed to read persona-migration journal"),
    }
}

fn persist_migration_journal(
    nvs: &mut EspNvs<NvsDefault>,
    journal: &MigrationJournal,
) -> Result<(), &'static str> {
    let encoded = journal.encode();
    nvs.replace_blob(MIGRATION_JOURNAL_KEY, &encoded)
        .map_err(|_| "failed to write persona-migration journal")?;
    match read_migration_journal(nvs)? {
        Some(stored) if stored == *journal => Ok(()),
        _ => Err("persona-migration journal verification failed"),
    }
}

// ---------------------------------------------------------------------------
// Entry-level ops for the master-removal transaction (layout-dispatching).
// masters.rs calls these; the journal semantics there are unchanged.
// ---------------------------------------------------------------------------

/// Read entry `n`'s owning master slot.
pub(crate) fn entry_owner(nvs: &EspNvs<NvsDefault>, entry: u8) -> Result<u8, &'static str> {
    if packed_format(nvs)? {
        Ok(read_entry(nvs, entry)?.master_slot)
    } else {
        let mut buf = [0u8; 1];
        match nvs.get_blob(&legacy_key(entry, "ms"), &mut buf) {
            Ok(Some(bytes)) if bytes.len() == 1 => Ok(bytes[0]),
            _ => Err("failed to read persona master slot"),
        }
    }
}

/// Copy entry `source` over entry `destination` with a remapped owner. When
/// `source == destination` only the owner byte changes; the journal's
/// in-flight owner field makes the repeat idempotent (see masters.rs).
pub(crate) fn copy_entry_with_owner(
    nvs: &mut EspNvs<NvsDefault>,
    source: u8,
    destination: u8,
    mapped_owner: u8,
) -> Result<(), &'static str> {
    if packed_format(nvs)? {
        let mut value = read_entry(nvs, source)?;
        value.master_slot = mapped_owner;
        write_entry(nvs, destination, value)?;
        if read_entry(nvs, destination)?.master_slot != mapped_owner {
            return Err("remapped persona owner verification failed");
        }
        Ok(())
    } else {
        legacy_copy_entry(nvs, source, destination, mapped_owner)
    }
}

/// Clear entry `n` as part of the ascending tail sweep. Packed layout: the
/// chunk is truncated at the entry's offset (everything after it in the chunk
/// is also tail, so over-truncating is harmless and idempotent).
pub(crate) fn clear_entry_tail(nvs: &mut EspNvs<NvsDefault>, entry: u8) -> Result<(), &'static str> {
    if packed_format(nvs)? {
        let chunk = chunk_index(entry);
        let mut entries = read_chunk(nvs, chunk)?;
        if entries.len() > chunk_offset(entry) {
            entries.truncate(chunk_offset(entry));
            write_chunk(nvs, chunk, &entries)?;
        }
        Ok(())
    } else {
        for suffix in ["ms", "ix", "pk", "pp", "nm"] {
            clear_blob(nvs, &legacy_key(entry, suffix))?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Legacy layout internals.
// ---------------------------------------------------------------------------

fn legacy_key(entry: u8, suffix: &str) -> String {
    format!("p{entry}_{suffix}")
}

fn legacy_load_all(nvs: &EspNvs<NvsDefault>) -> Vec<LoadedPersona> {
    let count = read_count_key(nvs, LEGACY_COUNT_KEY);
    let mut out = Vec::with_capacity(count as usize);
    for n in 0..count {
        match legacy_load_one(nvs, n) {
            Some(p) => out.push(to_loaded(p)),
            None => log::warn!("Failed to load persona entry {n}"),
        }
    }
    out
}

fn read_legacy_entries(nvs: &EspNvs<NvsDefault>, count: u8) -> Vec<PackedPersona> {
    let mut out = Vec::with_capacity(count as usize);
    for n in 0..count {
        match legacy_load_one(nvs, n) {
            Some(p) => out.push(p),
            None => log::warn!("Skipping unreadable persona entry {n} during migration"),
        }
    }
    out
}

fn legacy_load_one(nvs: &EspNvs<NvsDefault>, n: u8) -> Option<PackedPersona> {
    let mut ms = [0u8; 1];
    match nvs.get_blob(&legacy_key(n, "ms"), &mut ms) {
        Ok(Some(b)) if b.len() == 1 => {}
        _ => return None,
    }

    let mut ix = [0u8; 4];
    match nvs.get_blob(&legacy_key(n, "ix"), &mut ix) {
        Ok(Some(b)) if b.len() == 4 => {}
        _ => return None,
    }

    let mut pubkey = [0u8; 32];
    match nvs.get_blob(&legacy_key(n, "pk"), &mut pubkey) {
        Ok(Some(b)) if b.len() == 32 => {}
        _ => return None,
    }

    let mut purpose_buf = [0u8; 128];
    let purpose = match nvs.get_blob(&legacy_key(n, "pp"), &mut purpose_buf) {
        Ok(Some(b)) if !b.is_empty() => String::from_utf8_lossy(b).to_string(),
        _ => return None,
    };

    let mut name_buf = [0u8; 64];
    let name = match nvs.get_blob(&legacy_key(n, "nm"), &mut name_buf) {
        Ok(Some(b)) if !b.is_empty() => Some(String::from_utf8_lossy(b).to_string()),
        _ => None,
    };

    Some(PackedPersona {
        master_slot: ms[0],
        index: u32::from_be_bytes(ix),
        pubkey,
        purpose,
        name,
    })
}

fn legacy_copy_entry(
    nvs: &mut EspNvs<NvsDefault>,
    source: u8,
    destination: u8,
    mapped_owner: u8,
) -> Result<(), &'static str> {
    for suffix in ["ix", "pk", "pp"] {
        let value = read_blob_bounded(nvs, &legacy_key(source, suffix), 256)?
            .ok_or("required persona state missing")?;
        nvs.replace_blob(&legacy_key(destination, suffix), &value)
            .map_err(|_| "failed to shift persona state")?;
        if read_blob_bounded(nvs, &legacy_key(destination, suffix), 256)?.as_deref()
            != Some(value.as_slice())
        {
            return Err("shifted persona state verification failed");
        }
    }
    match read_blob_bounded(nvs, &legacy_key(source, "nm"), 256)? {
        Some(value) => {
            nvs.replace_blob(&legacy_key(destination, "nm"), &value)
                .map_err(|_| "failed to shift persona state")?;
            if read_blob_bounded(nvs, &legacy_key(destination, "nm"), 256)?.as_deref()
                != Some(value.as_slice())
            {
                return Err("shifted persona state verification failed");
            }
        }
        None => clear_blob(nvs, &legacy_key(destination, "nm"))?,
    }
    nvs.replace_blob(&legacy_key(destination, "ms"), &[mapped_owner])
        .map_err(|_| "failed to write remapped persona owner")?;
    if entry_owner(nvs, destination)? != mapped_owner {
        return Err("remapped persona owner verification failed");
    }
    Ok(())
}
