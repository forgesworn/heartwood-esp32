// firmware/src/nvs.rs
//
// NVS storage for root secret. Plaintext NVS, encryption deferred. Also the
// one blob write every module uses ([`ReplaceBlob`]), the gate on writes
// that grow the store ([`growth_allowed`]) and the rules for dropping the
// cached avatars to make room ([`make_room_to_grow`], [`make_room_to_replace`]).

use std::ffi::CString;
use std::sync::Mutex;

use esp_idf_svc::handle::RawHandle;
use esp_idf_svc::nvs::{EspDefaultNvsPartition, EspNvs, NvsDefault};
use esp_idf_svc::sys::{self, esp, EspError};
use heartwood_common::nvs_budget::{self, Fallback, FailedWrites, Plan};

/// Write a blob so a power cut leaves either the old value or the new one.
///
/// esp-idf-svc 0.52.1's `EspNvs::set_blob` calls `nvs_erase_key` before
/// `nvs_set_blob`, so a cut between the two leaves the key with no value at
/// all. `nvs_set_blob` on its own does not need that: ESP-IDF v5.3.2 writes
/// the new data chunks under the other version offset, then the new blob
/// index (components/nvs_flash/src/nvs_storage.cpp:269-372, index at :350),
/// and only then erases the old version (:408-452). Until the new index
/// lands, boot drops the new chunks as orphans (:153-180); once it has, boot
/// drops the older index as a duplicate (nvs_pagemanager.cpp:57-90,
/// nvs_page.cpp:662-705) and then its chunks. A half-written entry is skipped
/// at load (nvs_page.cpp:573-600).
///
/// Every key this firmware writes has only ever been a blob, which this
/// relies on: over a key of another type, `nvs_set_blob` would leave the old
/// item in place beside the new blob. `set_blob`'s pre-erase is what copes
/// with a type change, so do not use it here, and do not name these methods
/// `set_blob` either: the inherent method would win the call.
///
/// The new copy is written while the old one still holds its entries, so a
/// replace needs room for both. Whether there is room is decided here, from
/// `available_entries`, before ESP-IDF is asked (`nvs_budget::plan_replace`):
/// a v5.3.2 blob write that runs out of room part-way, over an existing key,
/// cleans up the wrong chunks and can damage the old copy (see `nvs_budget`).
/// When there is no room, secrets and the small critical keys are refused
/// with ESP_ERR_NVS_NOT_ENOUGH_SPACE and keep their old value; everything
/// else is erased first and then written, as every write was before this
/// firmware. Rewriting a value that is already stored is a no-op.
pub trait ReplaceBlob {
    /// Replace under the key's policy (`nvs_budget::fallback_for`).
    fn replace_blob(&self, key: &str, value: &[u8]) -> Result<(), EspError>;

    /// Replace in place or refuse, whatever the key. For a namespace whose
    /// keys all hold value (the note locker).
    fn replace_blob_in_place(&self, key: &str, value: &[u8]) -> Result<(), EspError>;

    /// Replace, erasing first if there is no room, whatever the key. Only for
    /// a caller whose old value is recoverable elsewhere: a journalled copy
    /// whose source stays intact until the copy has landed.
    fn overwrite_blob(&self, key: &str, value: &[u8]) -> Result<(), EspError>;
}

impl ReplaceBlob for EspNvs<NvsDefault> {
    fn replace_blob(&self, key: &str, value: &[u8]) -> Result<(), EspError> {
        write_blob(self, key, value, nvs_budget::fallback_for(key))
    }

    fn replace_blob_in_place(&self, key: &str, value: &[u8]) -> Result<(), EspError> {
        write_blob(self, key, value, Fallback::Never)
    }

    fn overwrite_blob(&self, key: &str, value: &[u8]) -> Result<(), EspError> {
        write_blob(self, key, value, Fallback::EraseFirst)
    }
}

fn not_enough_space() -> EspError {
    EspError::from_infallible::<{ sys::ESP_ERR_NVS_NOT_ENOUGH_SPACE }>()
}

/// Whether a write failed for lack of room: ESP_ERR_NVS_NOT_ENOUGH_SPACE,
/// whether ESP-IDF returned it or [`ReplaceBlob`] refused a replace it had no
/// room to write in place. Either way the old value is kept, unless the key
/// was erased first or is now blocked (`write_blocked`).
pub fn is_no_room(e: &EspError) -> bool {
    e.code() == not_enough_space().code()
}

/// Keys whose multi-chunk write failed this boot (`nvs_budget::FailedWrites`):
/// not written again until a restart has run ESP-IDF's orphan cleanup.
static FAILED_WRITES: Mutex<FailedWrites> = Mutex::new(FailedWrites::new());

/// Whether `key` is blocked for the rest of this boot after a failed
/// multi-chunk write. Its stored value is then uncertain until the restart.
pub fn write_blocked(key: &str) -> bool {
    FAILED_WRITES.lock().unwrap_or_else(|e| e.into_inner()).blocks(key)
}

/// Note a failed write; true if retrying at once is safe.
fn record_failure(key: &str, len: usize) -> bool {
    let retry = FAILED_WRITES.lock().unwrap_or_else(|e| e.into_inner()).record(key, len);
    if !retry {
        log::error!("nvs: {key} failed part-way; not written again until a restart");
    }
    retry
}

fn write_blob(nvs: &EspNvs<NvsDefault>, key: &str, value: &[u8], fallback: Fallback) -> Result<(), EspError> {
    if write_blocked(key) {
        return Err(EspError::from_infallible::<{ sys::ESP_ERR_INVALID_STATE }>());
    }
    let c_key = CString::new(key)
        .map_err(|_| EspError::from_infallible::<{ sys::ESP_ERR_INVALID_ARG }>())?;
    let available = crate::nvs_stats::read()
        .map(|s| s.available_entries)
        .ok_or_else(EspError::from_infallible::<{ sys::ESP_FAIL }>)?;
    let old_len = nvs.blob_len(key)?;
    let plan = nvs_budget::plan_replace(fallback, available, old_len, value.len());
    if plan != Plan::Direct && old_len == Some(value.len()) && stored_equals(nvs, key, value)? {
        return Ok(());
    }
    // SAFETY (every call below): the handle is open for as long as `nvs`
    // lives, the key is a NUL-terminated string that outlives the call, and
    // ESP-IDF copies exactly `value.len()` bytes from `value`.
    let set = || {
        esp!(unsafe {
            sys::nvs_set_blob(nvs.handle(), c_key.as_ptr(), value.as_ptr().cast(), value.len())
        })
    };
    match plan {
        Plan::Direct => {
            if let Err(e) = set() {
                record_failure(key, value.len());
                return Err(e);
            }
        }
        Plan::Refuse => {
            log::warn!("nvs: {key} not written: {} bytes need more room than is free", value.len());
            return Err(not_enough_space());
        }
        Plan::EraseFirst => {
            log::warn!("nvs: {key} erased before its rewrite: no room for a second copy");
            esp!(unsafe { sys::nvs_erase_key(nvs.handle(), c_key.as_ptr()) })?;
            // The key is now absent, so the old value is gone whatever
            // happens next. A single-chunk value is tried once more; a
            // larger one is not, since a failed multi-chunk write can leave
            // strays that the same chunk indices would collide with.
            if let Err(e) = set() {
                if !record_failure(key, value.len()) {
                    return Err(e);
                }
                log::warn!("nvs: {key} rewrite after erase failed ({e}), retrying");
                set()?;
            }
        }
    }
    // A no-op in ESP-IDF v5.3.2 (the write above is already on flash);
    // called as esp-idf-svc does, in case a later version caches.
    esp!(unsafe { sys::nvs_commit(nvs.handle()) })
}

fn stored_equals(nvs: &EspNvs<NvsDefault>, key: &str, value: &[u8]) -> Result<bool, EspError> {
    let mut buf = vec![0u8; value.len().max(1)];
    Ok(matches!(nvs.get_blob(key, &mut buf)?, Some(stored) if stored == value))
}

/// Whether a new copy of `len` bytes fits in the free entries, beside any old
/// one. False when the numbers cannot be read. The stats are the default
/// partition's, which every handle here shares; the handle is taken so the
/// host harness can answer for its own store.
pub fn fits(_nvs: &EspNvs<NvsDefault>, len: usize) -> bool {
    crate::nvs_stats::read().is_some_and(|s| nvs_budget::blob_entries(len) <= s.available_entries)
}

/// Whether a write that grows `key` to `new_len` bytes (a new pairing, a
/// persona, an unlock phone; a picture is [`avatar_allowed`]'s) may go
/// ahead: after it, a rewrite of the largest blob that is replaced in place
/// must still fit in place (`nvs_budget::growth_allowed`). Refuses when the numbers cannot be read.
pub fn growth_allowed(nvs: &EspNvs<NvsDefault>, key: &str, new_len: usize) -> bool {
    let Some(stats) = crate::nvs_stats::read() else {
        return false;
    };
    let Ok(old_len) = nvs.blob_len(key) else {
        return false;
    };
    nvs_budget::growth_allowed(stats.available_entries, old_len, new_len, largest_hot(nvs))
}

/// Stored lengths of the largest hot blob and each cached picture, for
/// FIRMWARE_INFO and `get_status` (`nvs_budget::BlobSizes`). Lengths only.
pub fn blob_sizes(nvs: &EspNvs<NvsDefault>) -> nvs_budget::BlobSizes {
    nvs_budget::BlobSizes::read(|key| nvs.blob_len(key).ok().flatten())
}

/// The length of the largest hot blob stored (`nvs_budget::hot_keys`), 0 if
/// none is. One copy for both gates.
#[inline(never)]
fn largest_hot(nvs: &EspNvs<NvsDefault>) -> usize {
    nvs_budget::hot_keys().fold(0, |largest, k| largest.max(nvs.blob_len(&k).ok().flatten().unwrap_or(0)))
}

/// How many of `steps` growths written one after another (each a hot blob's
/// current length and new length, in write order) [`growth_allowed`] would
/// let through in turn (`nvs_budget::growth_run`): the gate a press that
/// grows several blobs meets at each write, judged before the card. 0 when
/// the numbers cannot be read.
pub fn growth_run(nvs: &EspNvs<NvsDefault>, steps: &[(Option<usize>, usize)]) -> usize {
    let Some(stats) = crate::nvs_stats::read() else {
        return 0;
    };
    nvs_budget::growth_run(stats.available_entries, largest_hot(nvs), steps.iter().copied())
}

/// [`growth_run`] with the hot-blob floor raised to at least `floor`: for a
/// press whose later write (a restore's pairing table) must still fit in
/// place after these growths, though it is not stored at that size yet.
pub fn growth_run_over(nvs: &EspNvs<NvsDefault>, floor: usize, steps: &[(Option<usize>, usize)]) -> usize {
    let Some(stats) = crate::nvs_stats::read() else {
        return 0;
    };
    nvs_budget::growth_run(stats.available_entries, largest_hot(nvs).max(floor), steps.iter().copied())
}

/// Entries dropping every cached avatar (`imav<slot>`) can be counted on to
/// free (`nvs_budget::avatar_reclaim`). What a pre-card check counts as room,
/// since the write after the press drops them when that is what lets it
/// through.
pub fn avatar_reclaim(nvs: &EspNvs<NvsDefault>) -> usize {
    nvs_budget::avatar_reclaim(|key| nvs.blob_len(key).ok().flatten())
}

/// Drop every cached avatar, keeping the names. How many went.
fn evict_avatars(nvs: &mut EspNvs<NvsDefault>) -> usize {
    nvs_budget::evict_avatars(|key| matches!(nvs.remove(key), Ok(true)))
}

/// [`growth_allowed`] with the cached avatars counted as room: the check a
/// card is put up on, for a write that goes through [`make_room_to_grow`].
/// Drops nothing.
pub fn growth_possible(nvs: &EspNvs<NvsDefault>, key: &str, new_len: usize) -> bool {
    let Some(stats) = crate::nvs_stats::read() else {
        return false;
    };
    let Ok(old_len) = nvs.blob_len(key) else {
        return false;
    };
    nvs_budget::growth_allowed_with_reclaim(
        stats.available_entries,
        avatar_reclaim(nvs),
        old_len,
        new_len,
        largest_hot(nvs),
    )
}

/// The growth gate a pressed write meets: [`growth_allowed`], and when that
/// refuses, the cached avatars are dropped if, and only if, their room lets
/// it through (`nvs_budget::evict_for_growth`). A growth that would be
/// refused either way is refused with the avatars kept.
pub fn make_room_to_grow(nvs: &mut EspNvs<NvsDefault>, key: &str, new_len: usize) -> bool {
    if growth_allowed(nvs, key, new_len) {
        return true;
    }
    let (Some(stats), Ok(old_len)) = (crate::nvs_stats::read(), nvs.blob_len(key)) else {
        return false;
    };
    let reclaim = avatar_reclaim(nvs);
    if !nvs_budget::evict_for_growth(stats.available_entries, reclaim, old_len, new_len, largest_hot(nvs)) {
        return false;
    }
    let dropped = evict_avatars(nvs);
    log::warn!("nvs: {key} short of room to grow: dropped {dropped} cached avatar(s)");
    growth_allowed(nvs, key, new_len)
}

/// Before `value` replaces `key` under `fallback`: drop the cached avatars
/// when that changes how the write ends by the bound (a refused or lost
/// write then lands, an erase-first rewrite goes in place), or when a write
/// ESP-IDF is asked to make (a first write, an erase-first rewrite) is
/// predicted to be refused or to lose the key: the prediction counts their
/// room at its fewest entries, so it is tried with them gone rather than
/// given up (`nvs_budget::evict_for_replace`). An in-place-only rewrite the
/// bound refuses either way keeps them: `write_blob` refuses it before
/// ESP-IDF is asked. A write predicted to land either way keeps them, so a
/// pairing table that erases before every rewrite on a full board does not
/// cost the owner the picture each time. How many went.
pub fn make_room_to_replace(nvs: &mut EspNvs<NvsDefault>, key: &str, value: &[u8], fallback: Fallback) -> usize {
    if write_blocked(key) {
        return 0;
    }
    let (Some(stats), Ok(old_len)) = (crate::nvs_stats::read(), nvs.blob_len(key)) else {
        return 0;
    };
    let reclaim = avatar_reclaim(nvs);
    if !nvs_budget::evict_for_replace(fallback, stats.available_entries, reclaim, old_len, value.len()) {
        return 0;
    }
    // A write of what is stored already is skipped (`write_blob`).
    if old_len == Some(value.len()) && stored_equals(nvs, key, value).unwrap_or(false) {
        return 0;
    }
    evict_avatars(nvs)
}

/// Whether a stored avatar blob of `new_len` bytes may replace `key`'s
/// (`nvs_budget::avatar_after_name_allowed`), once `name` (its key and new
/// length, `None` if it is not being written) has been written first: it
/// fits with `nvs_budget::avatar_reserve` to spare, and no later rewrite of
/// a hot blob would find the picture is what it has to drop. Refuses when
/// the numbers cannot be read.
pub fn avatar_allowed(nvs: &EspNvs<NvsDefault>, key: &str, new_len: usize, name: Option<(&str, usize)>) -> bool {
    let (Some(stats), Ok(old_len)) = (crate::nvs_stats::read(), nvs.blob_len(key)) else {
        return false;
    };
    let name = match name {
        Some((name_key, len)) => match nvs.blob_len(name_key) {
            Ok(old) => Some((old, len)),
            Err(_) => return false,
        },
        None => None,
    };
    let hot: Vec<usize> = nvs_budget::hot_keys().filter_map(|k| nvs.blob_len(&k).ok().flatten()).collect();
    nvs_budget::avatar_after_name_allowed(stats.available_entries, avatar_reclaim(nvs), name, old_len, new_len, &hot)
}

const NVS_NAMESPACE: &str = "heartwood";
const NVS_KEY: &str = "root_secret";

/// Read the root secret from NVS. Returns None if not provisioned.
pub fn read_root_secret(
    nvs_partition: EspDefaultNvsPartition,
) -> Result<(EspNvs<NvsDefault>, Option<[u8; 32]>), &'static str> {
    let nvs = EspNvs::new(nvs_partition, NVS_NAMESPACE, true)
        .map_err(|_| "failed to open NVS namespace")?;

    let mut buf = [0u8; 32];
    match nvs.get_blob(NVS_KEY, &mut buf) {
        Ok(Some(bytes)) => {
            if bytes.len() == 32 {
                Ok((nvs, Some(buf)))
            } else {
                Ok((nvs, None))
            }
        }
        Ok(None) => Ok((nvs, None)),
        Err(_) => Ok((nvs, None)),
    }
}

/// Write the root secret to NVS.
pub fn write_root_secret(
    nvs: &mut EspNvs<NvsDefault>,
    secret: &[u8; 32],
) -> Result<(), &'static str> {
    nvs.replace_blob(NVS_KEY, secret)
        .map_err(|_| "failed to write root secret to NVS")
}
