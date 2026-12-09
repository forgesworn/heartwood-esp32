//! Host-only fault-injection harness for the *actual* firmware `policy.rs`.
//!
//! The crate root (host unit-test build) provides:
//!   `extern crate self as esp_idf_svc;`
//!   `pub use firmware_policy_host_tests::nvs;`
//!   `#[path = "../../firmware/src/policy.rs"] pub mod engine;`
//!
//! Thus the firmware module's `use esp_idf_svc::nvs::{EspNvs, NvsDefault};`
//! resolves to the mock below, and its `use heartwood_common::...` resolves to
//! the real library. Only NVS I/O is faked; authority logic is the real code.
//!
//! No real credentials or secrets: every key here is a byte-repeat, and the
//! legacy fixture uses a canonical fabricated 64-hex secret.

#![cfg(all(test, feature = "nip46", feature = "nip44"))]

use std::cell::RefCell;
use std::collections::BTreeMap;

use heartwood_common::policy::CONNECT_SAFE_METHODS;

// ---------------------------------------------------------------------------
// Mock NVS
// ---------------------------------------------------------------------------

/// Fault-injection mock NVS backend, keyed by `String -> Vec<u8>`.
///
/// Mutable state sits behind `RefCell` so read paths taking `&self` can still
/// consume a scripted fault queue and record access, matching the real
/// `EspNvs` read-only API surface as used by `policy.rs`.
#[derive(Default)]
pub struct MockNvsState {
    store: BTreeMap<String, Vec<u8>>,
    /// Ordered scripted faults. Each entry fires when its (optional) key match
    /// and op match hold, decrementing `remaining_calls` until exhausted.
    faults: Vec<Fault>,
    /// Keys touched since the last `take_log`.
    log: Vec<(String, NvsOp)>,
    /// A partition of this many entries: replaces then follow
    /// `nvs_budget::plan_replace` as the firmware's `ReplaceBlob` does, and
    /// `growth_allowed` its gate. `None` is unlimited.
    capacity: Option<usize>,
    /// A power cut after this many more writes or erases: every one after it
    /// changes nothing and fails, so the store is left as it was at the cut.
    /// `None` is no cut.
    writes_left: Option<usize>,
    /// Damage the read of this key after skipping this many reads of it.
    corrupt_read: Option<(String, usize)>,
}

impl MockNvsState {
    fn used(&self) -> usize {
        self.store.values().map(|v| heartwood_common::nvs_budget::stored_entries_min(v.len())).sum()
    }

    fn available(&self) -> usize {
        self.capacity.map_or(usize::MAX / 4, |c| c.saturating_sub(self.used()))
    }

    /// Whether a write or an erase may happen, counting it against a cut.
    fn powered(&mut self) -> bool {
        match self.writes_left.as_mut() {
            None => true,
            Some(0) => false,
            Some(n) => {
                *n -= 1;
                true
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NvsOp {
    BlobLen,
    GetBlob,
    SetBlob,
    Remove,
}

#[derive(Debug, Clone)]
pub struct Fault {
    pub op: NvsOp,
    /// `None` matches any key.
    pub key: Option<String>,
    /// Number of matching calls still to poison.
    pub remaining_calls: usize,
    pub kind: FaultKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultKind {
    /// `blob_len` reports an oversized/absurd length.
    OversizeLen(usize),
    /// `blob_len` (or `get_blob`) returns `Err`.
    ReadError,
    /// `set_blob` fails *and* the write is not committed.
    WriteFailBeforeCommit,
    /// `set_blob` returns an error but the bytes *are* committed.
    WriteCommitsWithError,
    /// The next `get_blob` returns corrupt (flipped) bytes once.
    CorruptReadBackOnce,
    /// `remove` returns `Err`, store unchanged.
    RemoveFail,
    /// `remove` returns `Err`, but the key *is* removed.
    RemoveLandsWithError,
}

#[derive(Default)]
pub struct NvsDefault {
    inner: RefCell<MockNvsState>,
}

impl NvsDefault {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pre-populate a key with raw bytes (no fault consumed).
    pub fn seed(&self, key: &str, bytes: &[u8]) {
        self.inner
            .borrow_mut()
            .store
            .insert(key.to_string(), bytes.to_vec());
    }

    /// Queue a fault. `usize::MAX` fires indefinitely; zero is inactive.
    pub fn push_fault(&self, fault: Fault) {
        self.inner.borrow_mut().faults.push(fault);
    }

    /// Convenience: one-shot fault on an exact key/op.
    pub fn fail_once(&self, op: NvsOp, key: &str, kind: FaultKind) {
        self.push_fault(Fault {
            op,
            key: Some(key.to_string()),
            remaining_calls: 1,
            kind,
        });
    }

    /// Drop every queued fault that has not fired.
    pub fn clear_faults(&self) {
        self.inner.borrow_mut().faults.clear();
    }

    /// Drain the ordered `(key, op)` access log (no values).
    pub fn take_log(&self) -> Vec<(String, NvsOp)> {
        std::mem::take(&mut self.inner.borrow_mut().log)
    }

    pub fn contains(&self, key: &str) -> bool {
        self.inner.borrow().store.contains_key(key)
    }

    /// Limit the partition to what is stored now plus `headroom` entries.
    pub fn limit_headroom(&self, headroom: usize) {
        let mut state = self.inner.borrow_mut();
        state.capacity = Some(state.used() + headroom);
    }

    pub fn get(&self, key: &str) -> Option<Vec<u8>> {
        self.inner.borrow().store.get(key).cloned()
    }

    /// Cut the power after `writes` more writes or erases (each one whole,
    /// as `ReplaceBlob` and NVS make them): nothing after that lands.
    pub fn cut_after_writes(&self, writes: usize) {
        self.inner.borrow_mut().writes_left = Some(writes);
    }

    /// Power back: writes land again.
    pub fn restore_power(&self) {
        self.inner.borrow_mut().writes_left = None;
    }

    /// Return damaged bytes for one read of `key`, after `skip` good ones.
    pub fn corrupt_read_after(&self, key: &str, skip: usize) {
        self.inner.borrow_mut().corrupt_read = Some((key.to_string(), skip));
    }
}

impl MockNvsState {
    fn record(&mut self, key: &str, op: NvsOp) {
        self.log.push((key.to_string(), op));
    }

    /// Pop a matching fault, decrementing its remaining count; return the kind.
    fn take_fault(&mut self, key: &str, op: NvsOp) -> Option<FaultKind> {
        let idx = self.faults.iter().position(|f| {
            f.op == op && (f.key.as_deref().map(|k| k == key).unwrap_or(true)) && f.remaining_calls != 0
        })?;
        let kind = self.faults[idx].kind;
        if self.faults[idx].remaining_calls == usize::MAX {
            // forever
            return Some(kind);
        }
        self.faults[idx].remaining_calls -= 1;
        if self.faults[idx].remaining_calls == 0 {
            self.faults.remove(idx);
        } else {
            // leave queued for further calls
        }
        Some(kind)
    }
}

/// The generic `EspNvs<T>` the firmware imports. `T` is `NvsDefault` at every
/// use site; the type parameter exists so the imported symbol matches exactly.
pub struct EspNvs<T = NvsDefault> {
    pub backend: T,
}

impl EspNvs<NvsDefault> {
    pub fn new() -> Self {
        Self { backend: NvsDefault::new() }
    }

    pub fn blob_len(&self, key: &str) -> Result<Option<usize>, &'static str> {
        let mut state = self.backend.inner.borrow_mut();
        state.record(key, NvsOp::BlobLen);
        if let Some(kind) = state.take_fault(key, NvsOp::BlobLen) {
            return match kind {
                FaultKind::OversizeLen(n) => Ok(Some(n)),
                FaultKind::ReadError => Err("injected blob_len error"),
                other => panic!("blob_len fault kind not supported: {other:?}"),
            };
        }
        Ok(state.store.get(key).map(|v| v.len()))
    }

    pub fn get_blob<'a>(
        &self,
        key: &str,
        out: &'a mut [u8],
    ) -> Result<Option<&'a [u8]>, &'static str> {
        let mut state = self.backend.inner.borrow_mut();
        state.record(key, NvsOp::GetBlob);
        let damaged = match state.corrupt_read.as_mut() {
            Some((k, 0)) if k == key => true,
            Some((k, n)) if k == key => {
                *n -= 1;
                false
            }
            _ => false,
        };
        if damaged {
            state.corrupt_read = None;
            if let Some(bytes) = state.store.get(key).cloned() {
                let n = bytes.len().min(out.len());
                out[..n].copy_from_slice(&bytes[..n]);
                out[n / 2] ^= 0x01;
                return Ok(Some(&out[..n]));
            }
        }
        if let Some(kind) = state.take_fault(key, NvsOp::GetBlob) {
            match kind {
                FaultKind::ReadError => return Err("injected get_blob error"),
                FaultKind::CorruptReadBackOnce => {
                    if let Some(bytes) = state.store.get(key).cloned() {
                        let n = bytes.len().min(out.len());
                        out[..n].copy_from_slice(&bytes[..n]);
                        if n > 0 {
                            out[0] ^= 0xFF; // flip bits: mismatch
                        }
                        return Ok(Some(&out[..n]));
                    }
                    return Ok(None);
                }
                other => panic!("get_blob fault kind not supported: {other:?}"),
            }
        }
        match state.store.get(key).cloned() {
            None => Ok(None),
            Some(bytes) => {
                if bytes.len() > out.len() {
                    // The real API would not fit; report as error.
                    return Err("read buffer too small");
                }
                let n = bytes.len();
                out[..n].copy_from_slice(&bytes);
                Ok(Some(&out[..n]))
            }
        }
    }

    pub fn set_blob(&mut self, key: &str, data: &[u8]) -> Result<(), &'static str> {
        let mut state = self.backend.inner.borrow_mut();
        state.record(key, NvsOp::SetBlob);
        if !state.powered() {
            return Err("power cut");
        }
        if let Some(kind) = state.take_fault(key, NvsOp::SetBlob) {
            match kind {
                FaultKind::WriteFailBeforeCommit => return Err("injected write failure"),
                FaultKind::WriteCommitsWithError => {
                    state.store.insert(key.to_string(), data.to_vec());
                    return Err("injected write error (committed)");
                }
                other => panic!("set_blob fault kind not supported: {other:?}"),
            }
        }
        state.store.insert(key.to_string(), data.to_vec());
        Ok(())
    }

    pub fn remove(&mut self, key: &str) -> Result<bool, &'static str> {
        let mut state = self.backend.inner.borrow_mut();
        state.record(key, NvsOp::Remove);
        if !state.powered() {
            return Err("power cut");
        }
        if let Some(kind) = state.take_fault(key, NvsOp::Remove) {
            match kind {
                FaultKind::RemoveFail => return Err("injected remove failure"),
                FaultKind::RemoveLandsWithError => {
                    state.store.remove(key);
                    return Err("injected remove failure after it landed");
                }
                other => panic!("remove fault kind not supported: {other:?}"),
            }
        }
        Ok(state.store.remove(key).is_some())
    }
}

// ---------------------------------------------------------------------------
// Real firmware engine + helpers
// ---------------------------------------------------------------------------

/// Stands in for the firmware's `crate::nvs::ReplaceBlob`, which `policy.rs`,
/// `personas.rs` and `masters.rs` import: on the board a replace that leaves
/// the old or the new value after a cut, planned against the entry budget
/// first. The mock's `set_blob` is the in-place write; with a capacity set,
/// the plan is the firmware's (`nvs_budget::plan_replace`), including the
/// retry of the new value after an erase.
pub trait ReplaceBlob {
    fn replace_blob(&mut self, key: &str, data: &[u8]) -> Result<(), &'static str>;
    fn replace_blob_in_place(&mut self, key: &str, data: &[u8]) -> Result<(), &'static str>;
    fn overwrite_blob(&mut self, key: &str, data: &[u8]) -> Result<(), &'static str>;
}

thread_local! {
    /// The firmware's `nvs::FAILED_WRITES`, per test thread.
    static FAILED_WRITES: RefCell<heartwood_common::nvs_budget::FailedWrites> =
        RefCell::new(heartwood_common::nvs_budget::FailedWrites::new());
}

/// Stands in for the firmware's `crate::nvs::fits`.
pub fn fits(nvs: &EspNvs<NvsDefault>, len: usize) -> bool {
    heartwood_common::nvs_budget::blob_entries(len) <= nvs.backend.inner.borrow().available()
}

/// Stands in for the firmware's `crate::nvs::write_blocked`.
pub fn write_blocked(key: &str) -> bool {
    FAILED_WRITES.with(|f| f.borrow().blocks(key))
}

/// A restart, as far as the write blocks go: they last one boot.
fn restart() {
    FAILED_WRITES.with(|f| *f.borrow_mut() = heartwood_common::nvs_budget::FailedWrites::new());
    personas::forget_restart_wait();
}

fn record_failure(key: &str, len: usize) -> bool {
    FAILED_WRITES.with(|f| f.borrow_mut().record(key, len))
}

impl EspNvs<NvsDefault> {
    fn planned_write(
        &mut self,
        key: &str,
        data: &[u8],
        fallback: heartwood_common::nvs_budget::Fallback,
    ) -> Result<(), &'static str> {
        use heartwood_common::nvs_budget::{plan_replace, Plan};
        if write_blocked(key) {
            return Err("blocked until a restart");
        }
        let plan = {
            let state = self.backend.inner.borrow();
            let old = state.store.get(key);
            if state.capacity.is_some() && old.map(Vec::as_slice) == Some(data) {
                return Ok(());
            }
            plan_replace(fallback, state.available(), old.map(Vec::len), data.len())
        };
        // A write that does not fit at all fails as ESP-IDF's would.
        let room = |nvs: &Self| {
            let state = nvs.backend.inner.borrow();
            state.capacity.is_none()
                || heartwood_common::nvs_budget::stored_entries_min(data.len()) <= state.available()
        };
        match plan {
            Plan::Direct if room(self) => self.set_blob(key, data).inspect_err(|_| {
                record_failure(key, data.len());
            }),
            Plan::Direct => Err("not enough space"),
            Plan::EraseFirst => {
                {
                    let mut state = self.backend.inner.borrow_mut();
                    if !state.powered() {
                        return Err("power cut");
                    }
                    state.store.remove(key);
                }
                if !room(self) {
                    return Err("not enough space");
                }
                match self.set_blob(key, data) {
                    Ok(()) => Ok(()),
                    Err(_) if record_failure(key, data.len()) => self.set_blob(key, data),
                    Err(e) => Err(e),
                }
            }
            Plan::Refuse => Err("not enough space"),
        }
    }
}

impl ReplaceBlob for EspNvs<NvsDefault> {
    fn replace_blob(&mut self, key: &str, data: &[u8]) -> Result<(), &'static str> {
        self.planned_write(key, data, heartwood_common::nvs_budget::fallback_for(key))
    }

    fn replace_blob_in_place(&mut self, key: &str, data: &[u8]) -> Result<(), &'static str> {
        self.planned_write(key, data, heartwood_common::nvs_budget::Fallback::Never)
    }

    fn overwrite_blob(&mut self, key: &str, data: &[u8]) -> Result<(), &'static str> {
        self.planned_write(key, data, heartwood_common::nvs_budget::Fallback::EraseFirst)
    }
}

/// Stands in for the firmware's `crate::nvs::growth_allowed`.
pub fn growth_allowed(nvs: &EspNvs<NvsDefault>, key: &str, new_len: usize) -> bool {
    let state = nvs.backend.inner.borrow();
    let largest = heartwood_common::nvs_budget::hot_keys()
        .filter_map(|k| state.store.get(&k).map(Vec::len))
        .max()
        .unwrap_or(0);
    heartwood_common::nvs_budget::growth_allowed(
        state.available(),
        state.store.get(key).map(Vec::len),
        new_len,
        largest,
    )
}

/// Stands in for the firmware's `crate::nvs::growth_run`.
pub fn growth_run(nvs: &EspNvs<NvsDefault>, steps: &[(Option<usize>, usize)]) -> usize {
    let state = nvs.backend.inner.borrow();
    let largest = heartwood_common::nvs_budget::hot_keys()
        .filter_map(|k| state.store.get(&k).map(Vec::len))
        .max()
        .unwrap_or(0);
    heartwood_common::nvs_budget::growth_run(state.available(), largest, steps.iter().copied())
}

/// Stands in for the firmware's `crate::nvs::growth_run_over`.
pub fn growth_run_over(nvs: &EspNvs<NvsDefault>, floor: usize, steps: &[(Option<usize>, usize)]) -> usize {
    let largest = mock_largest_hot(nvs).max(floor);
    let state = nvs.backend.inner.borrow();
    heartwood_common::nvs_budget::growth_run(state.available(), largest, steps.iter().copied())
}

fn mock_largest_hot(nvs: &EspNvs<NvsDefault>) -> usize {
    let state = nvs.backend.inner.borrow();
    heartwood_common::nvs_budget::hot_keys()
        .filter_map(|k| state.store.get(&k).map(Vec::len))
        .max()
        .unwrap_or(0)
}

/// Stands in for the firmware's `crate::nvs::avatar_reclaim`.
pub fn avatar_reclaim(nvs: &EspNvs<NvsDefault>) -> usize {
    let state = nvs.backend.inner.borrow();
    heartwood_common::nvs_budget::avatar_reclaim(|key| state.store.get(key).map(Vec::len))
}

fn evict_avatars(nvs: &mut EspNvs<NvsDefault>) -> usize {
    heartwood_common::nvs_budget::evict_avatars(|key| matches!(nvs.remove(key), Ok(true)))
}

/// Stands in for the firmware's `crate::nvs::growth_possible`.
pub fn growth_possible(nvs: &EspNvs<NvsDefault>, key: &str, new_len: usize) -> bool {
    let reclaim = avatar_reclaim(nvs);
    let largest = mock_largest_hot(nvs);
    let state = nvs.backend.inner.borrow();
    heartwood_common::nvs_budget::growth_allowed_with_reclaim(
        state.available(),
        reclaim,
        state.store.get(key).map(Vec::len),
        new_len,
        largest,
    )
}

/// Stands in for the firmware's `crate::nvs::make_room_to_grow`.
pub fn make_room_to_grow(nvs: &mut EspNvs<NvsDefault>, key: &str, new_len: usize) -> bool {
    if growth_allowed(nvs, key, new_len) {
        return true;
    }
    let reclaim = avatar_reclaim(nvs);
    let largest = mock_largest_hot(nvs);
    let evict = {
        let state = nvs.backend.inner.borrow();
        heartwood_common::nvs_budget::evict_for_growth(
            state.available(),
            reclaim,
            state.store.get(key).map(Vec::len),
            new_len,
            largest,
        )
    };
    if !evict {
        return false;
    }
    evict_avatars(nvs);
    growth_allowed(nvs, key, new_len)
}

/// Stands in for the firmware's `crate::nvs::make_room_to_replace`.
pub fn make_room_to_replace(
    nvs: &mut EspNvs<NvsDefault>,
    key: &str,
    value: &[u8],
    fallback: heartwood_common::nvs_budget::Fallback,
) -> usize {
    if write_blocked(key) {
        return 0;
    }
    let reclaim = avatar_reclaim(nvs);
    let evict = {
        let state = nvs.backend.inner.borrow();
        let old = state.store.get(key);
        state.capacity.is_some()
            && old.map(Vec::as_slice) != Some(value)
            && heartwood_common::nvs_budget::evict_for_replace(
                fallback,
                state.available(),
                reclaim,
                old.map(Vec::len),
                value.len(),
            )
    };
    if evict { evict_avatars(nvs) } else { 0 }
}

/// Stands in for the firmware's `crate::nvs::avatar_allowed`.
pub fn avatar_allowed(nvs: &EspNvs<NvsDefault>, key: &str, new_len: usize, name: Option<(&str, usize)>) -> bool {
    let reclaim = avatar_reclaim(nvs);
    let state = nvs.backend.inner.borrow();
    let hot: Vec<usize> = heartwood_common::nvs_budget::hot_keys()
        .filter_map(|k| state.store.get(&k).map(Vec::len))
        .collect();
    let name = name.map(|(k, len)| (state.store.get(k).map(Vec::len), len));
    heartwood_common::nvs_budget::avatar_after_name_allowed(
        state.available(),
        reclaim,
        name,
        state.store.get(key).map(Vec::len),
        new_len,
        &hot,
    )
}

/// Stands in for the firmware's `crate::nvs::is_no_room`: the mock's
/// refusal for lack of room, from a planned write or one that does not fit.
pub fn is_no_room(e: &&'static str) -> bool {
    *e == "not enough space"
}

pub mod nvs {
    pub use super::{
        avatar_allowed, avatar_reclaim, fits, growth_allowed, growth_possible, growth_run, growth_run_over, is_no_room,
        make_room_to_grow, make_room_to_replace, write_blocked, EspNvs, NvsDefault, ReplaceBlob,
    };
}

#[path = "../../firmware/src/policy.rs"]
pub mod engine;

/// The real persona registry and identity removal, over the same mock NVS.
#[path = "../../firmware/src/personas.rs"]
pub mod personas;
#[path = "../../firmware/src/masters.rs"]
pub mod masters;

#[test]
fn wrapped_restore_publishes_only_complete_unapproved_raw_slot() {
    use heartwood_common::types::MasterMode;
    let mut nvs = EspNvs {
        backend: NvsDefault::new(),
    };
    nvs.backend.seed("master_count", &[1]);
    nvs.backend.seed("master_0_secret", &[0x11; 32]);
    for key in ["master_1_op", "connslots_1", "policy_1", "m1_seed_enc"] {
        nvs.backend.seed(key, b"stale authority");
    }
    masters::add_wrapped_master(&mut nvs, 1, &[0x22; 32], "imported", &[0x33; 32]).unwrap();
    assert_eq!(nvs.backend.get("master_count"), Some(vec![2]));
    assert_eq!(nvs.backend.get("master_1_secret"), Some(vec![0x22; 32]));
    assert_eq!(
        nvs.backend.get("master_1_mode"),
        Some(vec![MasterMode::Bunker as u8])
    );
    for key in ["master_1_op", "connslots_1", "policy_1", "m1_seed_enc"] {
        assert!(!nvs.backend.contains(key));
    }
    assert!(
        masters::add_wrapped_master(&mut nvs, 1, &[0x44; 32], "overwrite", &[0x55; 32]).is_err()
    );
    assert_eq!(nvs.backend.get("master_1_secret"), Some(vec![0x22; 32]));
}

#[test]
fn wrapped_restore_faults_never_publish_a_partial_slot() {
    for key in [
        "master_1_secret",
        "master_1_label",
        "master_1_mode",
        "master_1_deriv",
        "master_1_pubkey",
        "master_count",
    ] {
        for kind in [
            FaultKind::WriteFailBeforeCommit,
            FaultKind::WriteCommitsWithError,
        ] {
            let mut nvs = EspNvs {
                backend: NvsDefault::new(),
            };
            nvs.backend.seed("master_count", &[1]);
            nvs.backend.seed("master_0_secret", &[0x11; 32]);
            nvs.backend.fail_once(NvsOp::SetBlob, key, kind);
            let _ = masters::add_wrapped_master(&mut nvs, 1, &[0x22; 32], "imported", &[0x33; 32]);
            assert_eq!(nvs.backend.get("master_0_secret"), Some(vec![0x11; 32]));
            if nvs.backend.get("master_count") == Some(vec![2]) {
                assert_eq!(nvs.backend.get("master_1_secret"), Some(vec![0x22; 32]));
                assert_eq!(
                    nvs.backend.get("master_1_label"),
                    Some(b"imported".to_vec())
                );
                assert_eq!(nvs.backend.get("master_1_mode"), Some(vec![0]));
                assert_eq!(nvs.backend.get("master_1_deriv"), Some(vec![0]));
                assert_eq!(nvs.backend.get("master_1_pubkey"), Some(vec![0x33; 32]));
            } else {
                assert_eq!(nvs.backend.get("master_count"), Some(vec![1]));
            }
        }
    }
}

#[test]
fn wrapped_restore_requires_reload_after_an_uncertain_publication() {
    for kind in [
        FaultKind::WriteFailBeforeCommit,
        FaultKind::WriteCommitsWithError,
    ] {
        let mut nvs = EspNvs {
            backend: NvsDefault::new(),
        };
        nvs.backend.seed("master_count", &[1]);
        nvs.backend.fail_once(NvsOp::SetBlob, "master_count", kind);
        let error = masters::add_wrapped_master(&mut nvs, 1, &[0x22; 32], "imported", &[0x33; 32])
            .unwrap_err();
        // A failed acknowledgement cannot establish which master set is live.
        // The cable handler must reload from durable state before serving again.
        assert!(error.requires_reload());
        let expected_count = if kind == FaultKind::WriteCommitsWithError {
            2
        } else {
            1
        };
        assert_eq!(nvs.backend.get("master_count"), Some(vec![expected_count]));
    }
    let mut nvs = EspNvs {
        backend: NvsDefault::new(),
    };
    nvs.backend.seed("master_count", &[1]);
    nvs.backend.fail_once(
        NvsOp::SetBlob,
        "master_1_secret",
        FaultKind::WriteCommitsWithError,
    );
    let error =
        masters::add_wrapped_master(&mut nvs, 1, &[0x22; 32], "imported", &[0x33; 32]).unwrap_err();
    assert!(!error.requires_reload());
    assert_eq!(nvs.backend.get("master_count"), Some(vec![1]));
}

#[test]
fn wrapped_restore_refuses_unreadable_protection_stale_authority_and_bad_readback() {
    for (op, key, fault) in [
        (NvsOp::BlobLen, "m0_seed_enc", FaultKind::ReadError),
        (NvsOp::Remove, "master_1_op", FaultKind::RemoveFail),
        (
            NvsOp::GetBlob,
            "master_1_secret",
            FaultKind::CorruptReadBackOnce,
        ),
    ] {
        let mut nvs = EspNvs {
            backend: NvsDefault::new(),
        };
        nvs.backend.seed("master_count", &[1]);
        nvs.backend.seed("master_0_secret", &[0x11; 32]);
        nvs.backend.seed("master_1_op", b"stale authority");
        nvs.backend.fail_once(op, key, fault);
        assert!(
            masters::add_wrapped_master(&mut nvs, 1, &[0x22; 32], "imported", &[0x33; 32]).is_err()
        );
        assert_eq!(nvs.backend.get("master_count"), Some(vec![1]));
        assert_eq!(nvs.backend.get("master_0_secret"), Some(vec![0x11; 32]));
    }
    let mut nvs = EspNvs {
        backend: NvsDefault::new(),
    };
    nvs.backend.seed("master_count", &[1]);
    nvs.backend.seed("m0_seed_enc", b"sealed seed");
    assert!(
        masters::add_wrapped_master(&mut nvs, 1, &[0x22; 32], "imported", &[0x33; 32]).is_err()
    );
    assert_eq!(nvs.backend.get("master_count"), Some(vec![1]));
    assert!(!nvs.backend.contains("master_1_secret"));
}

use engine::{PolicyEngine, RevocationSave};
use personas::AvatarRoom::{Drop, Keep};

// ---------------------------------------------------------------------------
// Fixtures / helpers
// ---------------------------------------------------------------------------

/// 64-hex fabricated secret (byte-repeat canonical form).
fn secret_hex(byte: u8) -> String {
    heartwood_common::hex::hex_encode(&[byte; 32])
}

/// 64-hex fabricated client pubkey (byte-repeat canonical form).
fn pubkey_hex(byte: u8) -> String {
    heartwood_common::hex::hex_encode(&[byte; 32])
}

fn client_id(s: &str) -> String {
    s.to_string()
}

const CONNSLOTS_0: &str = "connslots_0";
const MASTER_0_CONN: &str = "master_0_conn";
const POLICY_0: &str = "policy_0";

/// Build a *valid* legacy-format `Vec<ConnectSlot>` JSON for slot 0 with a
/// 64-hex secret and no bound identity, suitable for the migration test.
fn legacy_slot_json(secret_byte: u8) -> String {
    let secret = secret_hex(secret_byte);
    let methods = CONNECT_SAFE_METHODS
        .iter()
        .map(|m| format!("\"{m}\""))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "[{{\
          \"slot_index\":0,\
          \"label\":\"default\",\
          \"secret\":\"{secret}\",\
          \"current_pubkey\":null,\
          \"allowed_methods\":[{methods}],\
          \"allowed_kinds\":[],\
          \"auto_approve\":true,\
          \"signing_approved\":false,\
          \"strict_permissions\":false,\
          \"authorized_pubkeys\":[],\
          \"escalate\":false,\
          \"petition_on_deny\":false,\
          \"audit_child_wrap\":false,\
          \"guardian_notice_wrap\":false,\
          \"bound_identity\":null,\
          \"approved_identities\":\"\",\
          \"was_bound\":false\
        }}]"
    )
}

/// Raw legacy secret bytes (32 bytes, byte-repeat).
fn legacy_secret_bytes(byte: u8) -> Vec<u8> {
    vec![byte; 32]
}

/// Bytes a table takes on flash as a compact record.
fn record_len(slots: &[heartwood_common::policy::ConnectSlot]) -> usize {
    heartwood_common::pairing_record::encode(slots, usize::MAX).unwrap().len()
}

/// A label long enough that a table of a pairing or two is several NVS
/// chunks (over `nvs_budget::FIRST_CHUNK_MIN`, 400 bytes), as every table
/// was before the compact record: a failed write of it blocks the key.
fn long_label(name: &str) -> String {
    format!("{name} {}", "x".repeat(300))
}

/// A pairing whose label is stored long, past the 64-byte cap a new pairing
/// now gets: as older firmware or a restore leaves one, and these storage
/// tests need a table of several chunks.
fn create_long_slot(engine: &mut PolicyEngine, m: u8, name: &str, secret: String) -> Option<u8> {
    let index = engine.create_slot(m, name.to_string(), secret)?;
    let slot = engine.slots_mut(m).iter_mut().find(|s| s.slot_index == index)?;
    slot.label = long_label(name);
    Some(index)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn healthy_roundtrip_retains_grants_for_a_but_not_c() {
    let mut nvs = EspNvs::new();
    let mut engine = PolicyEngine::new();

    let slot = engine.create_slot(0, "shared".into(), secret_hex(0xA1)).expect("slot created");
    let client_a = pubkey_hex(0x11);
    let client_b = pubkey_hex(0x22);
    assert!(engine.assign_pubkey_to_slot(0, slot, client_a.clone()));
    assert!(engine.assign_pubkey_to_slot(0, slot, client_b.clone()));

    let ident_a = [0xAAu8; 32];
    let ident_b = [0xBBu8; 32];
    assert!(engine.record_identity(0, Ok(&client_a), &ident_a), "record A persona");
    assert!(engine.record_identity(0, Ok(&client_b), &ident_b), "record B persona");

    assert!(engine.persist_slots(&mut nvs, 0));
    let mut engine2 = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(engine2.storage_ready(0));

    let slot_ref = engine2.list_slots(0).into_iter().find(|s| s.slot_index == slot).expect("slot survived");
    use heartwood_common::policy::client_identity_approved;
    assert!(client_identity_approved(&slot_ref, Some(&client_a), &ident_a));
    assert!(client_identity_approved(&slot_ref, Some(&client_b), &ident_b));

    let client_c = pubkey_hex(0x33);
    assert!(engine2.assign_pubkey_to_slot(0, slot, client_c.clone()));
    let ident_c = [0xCCu8; 32];
    let shared = &engine2.list_slots(0)[0];
    for id in [&ident_a, &ident_b, &ident_c] {
        assert!(!client_identity_approved(shared, Some(&client_c), id));
    }
    assert!(client_identity_approved(shared, Some(&client_a), &ident_a));
    assert!(client_identity_approved(shared, Some(&client_b), &ident_b));
    assert!(engine2.record_identity(0, Ok(&client_c), &ident_c), "record C persona");
    assert!(engine2.persist_slots(&mut nvs, 0));

    let engine3 = PolicyEngine::load_from_nvs(&mut nvs, 1);
    let slot_ref = engine3.list_slots(0).into_iter().find(|s| s.slot_index == slot).expect("slot survived reboot");
    assert!(client_identity_approved(&slot_ref, Some(&client_a), &ident_a), "A grant persists");
    assert!(client_identity_approved(&slot_ref, Some(&client_b), &ident_b), "B grant persists");
    assert!(client_identity_approved(&slot_ref, Some(&client_c), &ident_c), "C grant persists");
    assert!(!client_identity_approved(&slot_ref, Some(&client_a), &ident_c), "A not approved for C persona");
    assert!(!client_identity_approved(&slot_ref, Some(&client_b), &ident_c), "B not approved for C persona");
}

#[test]
fn current_switch_a_to_b_preserves_both_grants() {
    let mut nvs = EspNvs::new();
    let mut engine = PolicyEngine::new();

    let slot = engine.create_slot(0, "shared".into(), secret_hex(0xA1)).expect("slot created");
    let client_a = pubkey_hex(0x11);
    let client_b = pubkey_hex(0x22);
    assert!(engine.assign_pubkey_to_slot(0, slot, client_a.clone()));
    assert!(engine.assign_pubkey_to_slot(0, slot, client_b.clone()));

    let ident_a = [0xAAu8; 32];
    let ident_b = [0xBBu8; 32];
    assert!(engine.record_identity(0, Ok(&client_a), &ident_a));
    assert!(engine.record_identity(0, Ok(&client_b), &ident_b));

    assert!(engine.persist_slots(&mut nvs, 0));
    let mut engine2 = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(engine2.storage_ready(0));

    let before = engine2.list_slots(0)[0].client_grants.clone();
    for client in [&client_a, &client_b, &client_a] {
        assert!(engine2.assign_pubkey_to_slot(0, slot, client.clone()));
        assert_eq!(engine2.list_slots(0)[0].current_pubkey, Some(crate::policy::key_of(client)));
        assert_eq!(engine2.list_slots(0)[0].client_grants, before);
    }
    assert!(engine2.persist_slots(&mut nvs, 0));

    let engine3 = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(engine3.storage_ready(0));
    let slot_ref = engine3.list_slots(0).into_iter().find(|s| s.slot_index == slot).expect("slot survived");
    use heartwood_common::policy::client_identity_approved;
    assert!(client_identity_approved(&slot_ref, Some(&client_a), &ident_a), "A grant preserved across switch");
    assert!(client_identity_approved(&slot_ref, Some(&client_b), &ident_b), "B grant preserved across switch");
    assert!(!client_identity_approved(&slot_ref, Some(&client_a), &ident_b), "A not approved for B persona");
    assert!(!client_identity_approved(&slot_ref, Some(&client_b), &ident_a), "B not approved for A persona");
}

#[test]
fn full_eight_clients_admits_ninth_by_forgetting_the_oldest() {
    let mut nvs = EspNvs::new();
    let mut engine = PolicyEngine::new();
    let slot = engine.create_slot(0, "many".into(), secret_hex(0x99)).unwrap();

    for i in 0u8..8 {
        engine.assign_pubkey_to_slot(0, slot, pubkey_hex(0x40 + i));
    }
    assert!(engine.persist_slots(&mut nvs, 0));

    let mut engine2 = PolicyEngine::load_from_nvs(&mut nvs, 1);
    let authorized_count = engine2
        .list_slots(0)
        .iter()
        .find(|s| s.slot_index == slot)
        .map(|s| s.authorized_pubkeys.len())
        .unwrap_or(0);
    assert_eq!(authorized_count, 8, "exactly 8 authorized clients");

    // 9th client: admitted, the cap holds, and the oldest goes (FIFO, as
    // MAX_AUTHORIZED_PUBKEYS documents). Until 2026-10-09 the consent path
    // refused it instead, which locked a full pairing's owner out.
    let ninth = pubkey_hex(0xFF);
    assert!(engine2.assign_pubkey_to_slot(0, slot, ninth.clone()));
    let after = engine2
        .list_slots(0)
        .iter()
        .find(|s| s.slot_index == slot)
        .map(|s| s.authorized_pubkeys.clone())
        .unwrap_or_default();
    assert_eq!(after.len(), 8, "the cap still holds");
    assert!(after.contains(&crate::policy::key_of(&ninth)));
    assert!(!after.contains(&crate::policy::key_of(&pubkey_hex(0x40))), "the oldest client is forgotten");
    assert!(after.contains(&crate::policy::key_of(&pubkey_hex(0x41))));
}

#[test]
fn malformed_present_table_does_not_fall_back_to_legacy_master_key() {
    // A present `connslots_0` that is malformed must *not* fall back to the
    // legacy `master_0_conn` key: the master is quarantined, list_slots is empty,
    // and the legacy secret was never read.
    let mut nvs = EspNvs::new();
    nvs.backend.seed(CONNSLOTS_0, b"this is not json");
    nvs.backend.seed(MASTER_0_CONN, &legacy_secret_bytes(0x77));

    let engine = PolicyEngine::load_from_nvs(&mut nvs, 1);

    assert!(
        !engine.storage_ready(0),
        "malformed present table must quarantine master 0"
    );
    assert!(
        engine.list_slots(0).is_empty(),
        "quarantined master exposes no slots"
    );

    let log = nvs.backend.take_log();
    let legacy_reads = log
        .iter()
        .filter(|(k, op)| k == MASTER_0_CONN && *op == NvsOp::GetBlob)
        .count();
    assert_eq!(
        legacy_reads, 0,
        "no fallback read of legacy {MASTER_0_CONN} when present table is malformed"
    );
}

#[test]
fn oversized_reported_length_quarantines_and_skips_legacy_fallback() {
    // `blob_len` reports an oversize length: load must quarantine and must not
    // attempt the legacy read.
    let mut nvs = EspNvs::new();
    let engine = PolicyEngine::new();
    let _ = engine; // engine not used; load is what matters

    nvs.backend.push_fault(Fault {
        op: NvsOp::BlobLen,
        key: Some(CONNSLOTS_0.to_string()),
        remaining_calls: 1,
        kind: FaultKind::OversizeLen(usize::MAX),
    });
    nvs.backend.seed(MASTER_0_CONN, &legacy_secret_bytes(0x88));

    let loaded = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(
        !loaded.storage_ready(0),
        "oversize blob_len must quarantine master 0"
    );
    assert!(loaded.list_slots(0).is_empty());

    let log = nvs.backend.take_log();
    let legacy_reads = log
        .iter()
        .filter(|(k, op)| k == MASTER_0_CONN && *op == NvsOp::GetBlob)
        .count();
    assert_eq!(
        legacy_reads, 0,
        "oversize length is not proof of absence — no legacy read"
    );
}

#[test]
fn blob_len_error_quarantines_master() {
    // `blob_len` returns Err: quarantine, no legacy fallback.
    let mut nvs = EspNvs::new();
    nvs.backend.push_fault(Fault {
        op: NvsOp::BlobLen,
        key: Some(CONNSLOTS_0.to_string()),
        remaining_calls: 1,
        kind: FaultKind::ReadError,
    });
    nvs.backend.seed(MASTER_0_CONN, &legacy_secret_bytes(0x99));

    let loaded = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(
        !loaded.storage_ready(0),
        "blob_len error must quarantine master 0"
    );
    assert!(loaded.list_slots(0).is_empty());
}

#[test]
fn missing_new_table_allows_genuine_legacy_migration() {
    // Genuine absent new key with legacy key present: migrate. The synthesized
    // slot has a 64-hex secret and empty consent grants.
    let mut nvs = EspNvs::new();
    nvs.backend.seed(MASTER_0_CONN, &legacy_secret_bytes(0x5A));

    let mut engine = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(
        engine.storage_ready(0),
        "genuine legacy migration must not quarantine"
    );
    let slots = engine.list_slots(0);
    assert_eq!(slots.len(), 1, "exactly one migrated slot");
    let migrated = &slots[0];
    assert_eq!(migrated.slot_index, 0);
    assert_eq!(migrated.secret, [0x5A; 32], "migrated secret must be the legacy raw bytes");
    assert_eq!(
        heartwood_common::policy::key_hex(&migrated.secret),
        secret_hex(0x5A),
        "and its wire form the hex encoding of them"
    );
    // Empty consent: no bound identity and no approved identities yet.
    assert!(
        migrated.bound_identity.is_none(),
        "freshly migrated slot must not claim a bound identity"
    );
    assert!(
        migrated.approved_identities.is_empty(),
        "freshly migrated slot must start with empty approved identities"
    );

    // Persisted form must be durable.
    assert!(engine.persist_slots(&mut nvs, 0));
    assert!(nvs.backend.contains(CONNSLOTS_0));
    // Legacy secret key is retained (Task 5 cleanup), old policy key removed.
    assert!(!nvs.backend.contains(POLICY_0), "old policy key removed");
}

#[test]
fn initial_migration_write_failure_quarantines_master() {
    // Migration discovered, but the durable write to the new key fails:
    // the master is quarantined, subsequent persist refuses, and the old
    // master blob is not removed.
    let mut nvs = EspNvs::new();
    nvs.backend.seed(MASTER_0_CONN, &legacy_secret_bytes(0x5B));
    nvs.backend.seed(POLICY_0, b"stale-policy-blob");
    nvs.backend.push_fault(Fault {
        op: NvsOp::SetBlob,
        key: Some(CONNSLOTS_0.to_string()),
        remaining_calls: 1,
        kind: FaultKind::WriteFailBeforeCommit,
    });

    let mut engine = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(
        !engine.storage_ready(0),
        "failed migration persist must quarantine master 0"
    );
    assert!(!engine.persist_slots(&mut nvs, 0), "persist must refuse");
    assert!(
        nvs.backend.contains(MASTER_0_CONN),
        "old master blob must not be removed after failed migration"
    );
    assert!(
        nvs.backend.contains(POLICY_0),
        "old policy blob must not be removed after failed migration"
    );
}

#[test]
fn readback_mismatch_returns_false_and_leaves_dirty() {
    // set_blob succeeds, but the read-back bytes differ: persist_slots must
    // return false (readback is the authority boundary), even though the write
    // technically "succeeded".
    let mut nvs = EspNvs::new();
    let mut engine = PolicyEngine::new();
    engine.create_slot(0, "x".into(), secret_hex(0x01)).unwrap();

    nvs.backend.fail_once(
        NvsOp::GetBlob,
        CONNSLOTS_0,
        FaultKind::CorruptReadBackOnce,
    );

    assert!(
        !engine.persist_slots(&mut nvs, 0),
        "readback mismatch must not be reported durable"
    );
}

#[test]
fn committed_but_write_error_with_matching_readback_is_durable() {
    // set_blob returns Err but the bytes *are* committed, and the readback
    // matches: the current contract treats this as durable.
    let mut nvs = EspNvs::new();
    let mut engine = PolicyEngine::new();
    engine.create_slot(0, "y".into(), secret_hex(0x02)).unwrap();

    nvs.backend.fail_once(
        NvsOp::SetBlob,
        CONNSLOTS_0,
        FaultKind::WriteCommitsWithError,
    );

    assert!(
        engine.persist_slots(&mut nvs, 0),
        "committed-with-error plus matching readback counts durable"
    );
    // Reload must see the slot.
    let engine2 = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert_eq!(engine2.list_slots(0).len(), 1);
    assert!(engine2.storage_ready(0));
}

#[test]
fn durable_rollback_restores_prior_authority_after_failed_write() {
    // After a failed persist, `restore_slot_state_durably` must restore the
    // prior authority (RAM) and make that compensation durable.
    let mut nvs = EspNvs::new();
    let mut engine = PolicyEngine::new();

    let slot = engine.create_slot(0, "z".into(), secret_hex(0x03)).unwrap();
    engine.assign_pubkey_to_slot(0, slot, pubkey_hex(0x55));
    assert!(engine.persist_slots(&mut nvs, 0));

    let snapshot = engine.snapshot_slot_state(0);

    // Mutate: add another client, then fail the persist.
    engine.assign_pubkey_to_slot(0, slot, pubkey_hex(0x66));
    nvs.backend.fail_once(
        NvsOp::SetBlob,
        CONNSLOTS_0,
        FaultKind::WriteFailBeforeCommit,
    );
    assert!(!engine.persist_slots(&mut nvs, 0));

    // Rollback restores prior authority durably.
    assert!(
        engine.restore_slot_state_durably(&mut nvs, snapshot),
        "rollback must succeed when NVS allows the compensation write"
    );

    // Prior grant state is back: only 0x55 is authorized again.
    let after = engine
        .list_slots(0)
        .iter()
        .find(|s| s.slot_index == slot)
        .map(|s| s.authorized_pubkeys.clone())
        .unwrap_or_default();
    assert!(
        after.contains(&crate::policy::key_of(&pubkey_hex(0x55))),
        "prior authority 0x55 must be restored"
    );
    assert!(
        !after.contains(&crate::policy::key_of(&pubkey_hex(0x66))),
        "new authority 0x66 must not survive rollback"
    );

    // And a fresh reload sees the restored state.
    let engine2 = PolicyEngine::load_from_nvs(&mut nvs, 1);
    let restored = engine2
        .list_slots(0)
        .iter()
        .find(|s| s.slot_index == slot)
        .map(|s| s.authorized_pubkeys.clone())
        .unwrap_or_default();
    assert!(restored.contains(&crate::policy::key_of(&pubkey_hex(0x55))));
    assert!(!restored.contains(&crate::policy::key_of(&pubkey_hex(0x66))));
}

#[test]
fn full_storage_drops_the_avatar_cache_before_refusing_pairings() {
    // A pairing write with no room drops the cached avatars first when that
    // is what lets it land: they can be sent again, the pairings cannot.
    // Names stay.
    let mut nvs = EspNvs::new();
    nvs.backend.seed("imav0", &[1, 1, 0, 0]);
    nvs.backend.seed("imav2", &[1, 1, 0, 0]);
    nvs.backend.seed("iman0", b"TheCryptoDonkey");
    nvs.backend.seed("imav3", &vec![0u8; 8194]);
    let mut engine = PolicyEngine::new();
    create_long_slot(&mut engine, 0, "app", secret_hex(0x06)).unwrap();
    // No room for the table until the avatars go: they are dropped before
    // the write, and the write lands.
    nvs.backend.limit_headroom(20);
    assert!(engine.persist_slots(&mut nvs, 0), "the write after eviction lands");
    assert!(!nvs.backend.contains("imav0") && !nvs.backend.contains("imav2") && !nvs.backend.contains("imav3"));
    assert!(nvs.backend.contains("iman0"), "the name is not a cache");

    // A write that fails is not retried: a table is several chunks, and a
    // failed multi-chunk write is not repeated in the same boot.
    create_long_slot(&mut engine, 0, "second", secret_hex(0x07)).unwrap();
    nvs.backend.limit_headroom(10_000);
    nvs.backend.fail_once(NvsOp::SetBlob, CONNSLOTS_0, FaultKind::WriteFailBeforeCommit);
    assert!(!engine.persist_slots(&mut nvs, 0));
    assert!(write_blocked(CONNSLOTS_0));
}

#[test]
fn the_avatar_cache_counts_as_room_for_a_slot_write() {
    // The setup hold's save-room check counts what `persist_slots` would
    // drop before its second try: every cached avatar, by the fewest
    // entries its blob can hold.
    // 40 bytes: 2 data + 1 chunk header + 1 index. 5000 bytes: 157 data +
    // 2 chunk headers + 1 index. No phantom header for the first chunk.
    let nvs = EspNvs::new();
    assert_eq!(avatar_reclaim(&nvs), 0);
    nvs.backend.seed("imav0", &[1u8; 40]);
    nvs.backend.seed("imav7", &[1u8; 5000]);
    nvs.backend.seed("iman0", b"TheCryptoDonkey");
    assert_eq!(avatar_reclaim(&nvs), (2 + 1 + 1) + (157 + 2 + 1));
}

#[test]
fn rollback_failure_quarantines_master_and_denies_lookup() {
    // Compensation write also fails: master is quarantined, list_slots empty,
    // and find_slot_by_pubkey denies lookups.
    let mut nvs = EspNvs::new();
    let mut engine = PolicyEngine::new();
    let slot = engine.create_slot(0, "q".into(), secret_hex(0x04)).unwrap();
    engine.assign_pubkey_to_slot(0, slot, pubkey_hex(0x77));
    assert!(engine.persist_slots(&mut nvs, 0));
    let snapshot = engine.snapshot_slot_state(0);

    // The new value lands but cannot be verified. Compensation must overwrite
    // those bytes; a failed overwrite cannot pass by reading the old value.
    engine.assign_pubkey_to_slot(0, slot, pubkey_hex(0x88));
    nvs.backend.fail_once(NvsOp::GetBlob, CONNSLOTS_0, FaultKind::ReadError);
    assert!(!engine.persist_slots(&mut nvs, 0));
    nvs.backend.fail_once(NvsOp::SetBlob, CONNSLOTS_0, FaultKind::WriteFailBeforeCommit);

    assert!(
        !engine.restore_slot_state_durably(&mut nvs, snapshot),
        "rollback must fail when compensation write fails"
    );
    assert!(
        !engine.storage_ready(0),
        "failed rollback must quarantine master 0"
    );
    assert!(
        engine.find_slot_by_pubkey(0, &pubkey_hex(0x77)).is_none(),
        "quarantined master denies pubkey lookup"
    );
}

#[test]
fn signing_upgrade_invalidates_pending_approval_only_when_authority_changes() {
    let mut engine = PolicyEngine::new();
    let slot = engine.create_slot(0, "epoch".into(), secret_hex(0x05)).unwrap();
    let before = engine.approval_epoch();
    assert!(!engine.upgrade_to_signing(0, 255));
    assert!(engine.approval_is_current(before));

    assert!(engine.upgrade_to_signing(0, slot));
    assert!(!engine.approval_is_current(before));
    let granted = engine.approval_epoch();
    assert!(engine.upgrade_to_signing(0, slot));
    assert!(engine.approval_is_current(granted));

    engine.slots_mut(0)[0].strict_permissions = true;
    let strict = engine.approval_epoch();
    assert!(!engine.upgrade_to_signing(0, slot));
    assert!(engine.approval_is_current(strict));
}

#[test]
fn a_retained_client_reconnecting_keeps_pending_approvals() {
    // Two apps sharing one pairing take turns to connect. The rebind moves
    // only which key is current, so the other app's waiting card must stand.
    let mut engine = PolicyEngine::new();
    let slot = engine.create_slot(0, "default".into(), secret_hex(0x05)).unwrap();
    assert!(engine.assign_pubkey_to_slot(0, slot, pubkey_hex(0x0a)));
    assert!(engine.assign_pubkey_to_slot(0, slot, pubkey_hex(0x0b)));

    let pending = engine.approval_epoch();
    assert!(engine.assign_pubkey_to_slot(0, slot, pubkey_hex(0x0a)));
    assert!(engine.approval_is_current(pending), "a known key's rebind withdrew the card");
    engine.with_slots_keeping_approvals(0, |slots| slots[0].label = "Signet".into());
    assert!(engine.approval_is_current(pending), "naming the pairing withdrew the card");

    // A key the pairing has never held is still a change of authority.
    assert!(engine.assign_pubkey_to_slot(0, slot, pubkey_hex(0x0c)));
    assert!(!engine.approval_is_current(pending));
}

#[test]
fn approval_epoch_invalidated_by_revoke_and_readd() {
    let mut engine = PolicyEngine::new();
    let slot = engine.create_slot(0, "e".into(), secret_hex(0x05)).unwrap();
    engine.assign_pubkey_to_slot(0, slot, pubkey_hex(0xAA));

    let stamp_before = engine.approval_epoch();
    assert!(
        engine.approval_is_current(stamp_before),
        "engine's own epoch must be current"
    );

    // Revoke invalidates the stamp.
    assert!(engine.revoke_slot(0, slot));
    let after_revoke = engine.approval_epoch();
    assert!(
        !engine.approval_is_current(stamp_before),
        "revoke must invalidate prior approval stamp"
    );

    // Re-add a client: still a *different* stamp than the pre-revoke one.
    let slot2 = engine.create_slot(0, "e2".into(), secret_hex(0x06)).unwrap();
    engine.assign_pubkey_to_slot(0, slot2, pubkey_hex(0xBB));
    let after_readd = engine.approval_epoch();
    assert!(
        !engine.approval_is_current(stamp_before),
        "readd must not restore the pre-revoke stamp"
    );
    assert!(
        engine.approval_is_current(after_readd),
        "current engine epoch must be current"
    );
    assert_ne!(
        after_revoke, after_readd,
        "each authority move yields a fresh stamp"
    );
}

#[test]
fn rollback_does_not_restore_approval_epoch() {
    let mut nvs = EspNvs::new();
    let mut engine = PolicyEngine::new();
    let slot = engine.create_slot(0, "r".into(), secret_hex(0x07)).unwrap();
    engine.assign_pubkey_to_slot(0, slot, pubkey_hex(0xCC));
    assert!(engine.persist_slots(&mut nvs, 0));

    let snapshot = engine.snapshot_slot_state(0);
    let stamp_before = engine.approval_epoch();
    assert!(engine.approval_is_current(stamp_before));

    // Mutate + fail write + roll back.
    engine.assign_pubkey_to_slot(0, slot, pubkey_hex(0xDD));
    nvs.backend.fail_once(
        NvsOp::SetBlob,
        CONNSLOTS_0,
        FaultKind::WriteFailBeforeCommit,
    );
    assert!(!engine.persist_slots(&mut nvs, 0));
    assert!(engine.restore_slot_state_durably(&mut nvs, snapshot));

    assert!(
        !engine.approval_is_current(stamp_before),
        "rollback must not restore a prior approval stamp (revoked requests stay revoked)"
    );
}

#[test]
fn distinct_engines_have_distinct_epochs() {
    let e1 = PolicyEngine::new();
    let e2 = PolicyEngine::new();
    let s1 = e1.approval_epoch();
    let s2 = e2.approval_epoch();
    assert!(s1.is_some() && s2.is_some());
    assert_ne!(
        s1, s2,
        "distinct PolicyEngine instances must yield distinct approval epochs"
    );
    assert!(
        !e1.approval_is_current(s2),
        "an engine must not accept another engine's stamp"
    );
    assert!(
        !e2.approval_is_current(s1),
        "an engine must not accept another engine's stamp"
    );
}

#[test]
fn remove_failure_keeps_old_blob_and_reports_not_durable() {
    // When the slot table is empty, persist_slots must remove the key; if the
    // removal fails the operation must not be reported durable, and the old
    // bytes must remain.
    let mut nvs = EspNvs::new();
    let mut engine = PolicyEngine::new();
    let empty_snapshot = engine.snapshot_slot_state(0);
    engine.create_slot(0, "m".into(), secret_hex(0x08)).unwrap();
    assert!(engine.persist_slots(&mut nvs, 0));
    assert!(nvs.backend.contains(CONNSLOTS_0));

    // Restore the state from before this master had any table. Revoking the
    // last slot alone writes [] and intentionally suppresses legacy fallback.
    nvs.backend.fail_once(NvsOp::Remove, CONNSLOTS_0, FaultKind::RemoveFail);

    assert!(
        !engine.restore_slot_state_durably(&mut nvs, empty_snapshot),
        "remove failure must not be reported durable"
    );
    assert!(
        nvs.backend.contains(CONNSLOTS_0),
        "old blob must remain when remove fails"
    );
}

// Compile-time assertions: the mock exposes exactly the API shape used by
// `firmware/src/policy.rs`.
#[allow(dead_code)]
fn _api_shape_check(engine: &mut EspNvs<NvsDefault>) {
    let _: Result<Option<usize>, &'static str> = engine.blob_len("k");
    let mut buf = [0u8; 8];
    let _: Result<Option<&[u8]>, &'static str> = engine.get_blob("k", &mut buf);
    let _: Result<(), &'static str> = engine.set_blob("k", b"v");
    let _: Result<bool, &'static str> = engine.remove("k");
}

#[test]
fn shared_client_revocation_invalidates_pending_but_keeps_other_clients() {
    use crate::policy::{CardKind, Gate};
    use crate::nip46::Nip46Method;
    let mut nvs = EspNvs::new();
    let mut engine = PolicyEngine::new();
    let slot = engine.create_slot(0, "shared".into(), secret_hex(1)).unwrap();
    engine.set_exact_slot_policy(0, slot, vec!["sign_event".into()], vec![30078], true).unwrap();
    let clients: Vec<String> = [1, 2, 3].iter().map(|b| pubkey_hex(*b)).collect();
    let identity = [9; 32];
    for client in &clients {
        assert!(engine.assign_pubkey_to_slot(0, slot, client.clone()));
        assert!(engine.record_identity(0, Ok(client), &identity));
    }
    assert!(engine.persist_slots(&mut nvs, 0));
    let pending_stamp = engine.approval_epoch();
    let gate = |engine: &PolicyEngine, client: &str| engine.gate(0, client, true,
        &Nip46Method::SignEvent, "sign_event", Some(30078),
        engine.check(0, client, &Nip46Method::SignEvent, Some(30078)), false, false, Some(&identity));
    for client in &clients { assert_eq!(gate(&engine, client), Gate::Allow); }
    assert!(engine.revoke_identity(0, slot, &pubkey_hex(9), Some(&clients[2])).unwrap().unwrap().1);
    assert!(!engine.approval_is_current(pending_stamp));
    assert!(engine.persist_slots(&mut nvs, 0));
    let mut engine = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert_eq!(gate(&engine, &clients[0]), Gate::Allow);
    assert_eq!(gate(&engine, &clients[1]), Gate::Allow);
    assert_eq!(gate(&engine, &clients[2]), Gate::Card(CardKind::AllowAs { record: true }));
    assert_eq!(gate(&engine, &pubkey_hex(4)), Gate::Deny);
    assert!(engine.clear_identities(0, slot, None).unwrap());
    for client in &clients {
        assert_eq!(gate(&engine, client), Gate::Card(CardKind::AllowAs { record: true }));
    }
}

#[test]
fn full_consent_capacity_offers_once_without_evicting_existing_grants() {
    use crate::policy::{CardKind, Gate};
    use crate::nip46::Nip46Method;
    let mut nvs = EspNvs::new();
    let mut engine = PolicyEngine::new();
    let slot = engine.create_slot(0, "capacity".into(), secret_hex(1)).unwrap();
    let client = pubkey_hex(1);
    assert!(engine.assign_pubkey_to_slot(0, slot, client.clone()));
    for i in 1..=16 { assert!(engine.record_identity(0, Ok(&client), &[i; 32])); }
    let before = engine.list_slots(0)[0].client_grants.clone();
    assert!(!engine.record_identity(0, Ok(&client), &[17; 32]));
    assert_eq!(engine.list_slots(0)[0].client_grants, before);
    assert_eq!(engine.gate(0, &client, true, &Nip46Method::SignEvent, "sign_event",
        Some(30078), crate::policy::ApprovalTier::AutoApprove, false, false, Some(&[17; 32])),
        Gate::Card(CardKind::AllowAs { record: false }));
    assert!(crate::policy::client_identity_approved(&engine.list_slots(0)[0], Some(&client), &[1; 32]));

    assert!(engine.persist_slots(&mut nvs, 0));
    let reloaded = PolicyEngine::load_from_nvs(&mut nvs, 1);
    let retained = &reloaded.list_slots(0)[0];
    assert!(!crate::policy::client_identity_approved(retained, Some(&client), &[17; 32]));
    assert!(crate::policy::client_identity_approved(retained, Some(&client), &[1; 32]));
    assert_eq!(reloaded.gate(0, &client, true, &Nip46Method::SignEvent, "sign_event",
        Some(30078), crate::policy::ApprovalTier::AutoApprove, false, false, Some(&[17; 32])),
        Gate::Card(CardKind::AllowAs { record: false }));
}

#[test]
fn full_pairing_forgets_its_oldest_key_and_keeps_the_rest() {
    use heartwood_common::policy::client_identity_approved;

    let mut nvs = EspNvs::new();
    let mut engine = PolicyEngine::new();
    let slot = engine.create_slot(0, "full".into(), secret_hex(2)).unwrap();
    let identity = [0x42; 32];
    let clients: Vec<String> = (1..=8).map(pubkey_hex).collect();
    for client in &clients {
        assert!(engine.assign_pubkey_to_slot(0, slot, client.clone()));
        assert!(engine.record_identity(0, Ok(client), &identity));
    }
    assert!(engine.persist_slots(&mut nvs, 0));

    // A ninth device: admitted, and the oldest (client 1) is forgotten.
    let ninth = pubkey_hex(9);
    assert!(engine.assign_pubkey_to_slot(0, slot, ninth.clone()));
    assert!(engine.persist_slots(&mut nvs, 0));
    let reloaded = PolicyEngine::load_from_nvs(&mut nvs, 1);
    let retained = &reloaded.list_slots(0)[0];
    assert_eq!(retained.current_pubkey, Some(crate::policy::key_of(&ninth)));
    assert!(!heartwood_common::policy::slot_authorizes(retained, &clients[0]));
    assert!(!retained.authorized_pubkeys.contains(&crate::policy::key_of(&clients[0])));
    assert!(!client_identity_approved(retained, Some(&clients[0]), &identity));
    for client in &clients[1..] {
        assert!(heartwood_common::policy::slot_authorizes(retained, client));
        assert!(client_identity_approved(retained, Some(client), &identity));
    }
    // The newcomer has no consent until it is given.
    assert!(!client_identity_approved(retained, Some(&ninth), &identity));
    assert_eq!(retained.client_grants.as_ref().unwrap().member_count(), 8);
}

#[test]
fn full_pairing_never_forgets_the_current_key() {
    let mut engine = PolicyEngine::new();
    let slot = engine.create_slot(0, "full".into(), secret_hex(2)).unwrap();
    let clients: Vec<String> = (1..=8).map(pubkey_hex).collect();
    for client in &clients {
        assert!(engine.assign_pubkey_to_slot(0, slot, client.clone()));
    }
    // The oldest key reconnects and becomes current again.
    assert!(engine.assign_pubkey_to_slot(0, slot, clients[0].clone()));
    assert!(engine.assign_pubkey_to_slot(0, slot, pubkey_hex(9)));
    let after = &engine.list_slots(0)[0];
    // Client 1 was current at the moment of the eviction, so client 2 went.
    assert!(heartwood_common::policy::slot_authorizes(after, &clients[0]));
    assert!(!heartwood_common::policy::slot_authorizes(after, &clients[1]));
}

#[test]
fn physically_approved_backup_recovery_requires_verified_empty_baseline() {
    let mut nvs = EspNvs::new();
    nvs.backend.seed(CONNSLOTS_0, b"corrupt");
    nvs.backend.seed(MASTER_0_CONN, &legacy_secret_bytes(9));
    let mut engine = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(!engine.storage_ready(0));
    nvs.backend.fail_once(NvsOp::SetBlob, CONNSLOTS_0, FaultKind::WriteFailBeforeCommit);
    assert!(!engine.recover_pairings_for_backup_restore(&mut nvs, 0));
    assert!(!engine.storage_ready(0));
    nvs.backend.fail_once(NvsOp::GetBlob, CONNSLOTS_0, FaultKind::ReadError);
    assert!(!engine.recover_pairings_for_backup_restore(&mut nvs, 0));
    assert!(!engine.storage_ready(0));
    assert!(engine.recover_pairings_for_backup_restore(&mut nvs, 0));
    assert!(engine.storage_ready(0));
    assert!(engine.list_slots(0).is_empty());
    let baseline = engine.snapshot_slot_state(0);
    engine.create_slot(0, "restore candidate".into(), secret_hex(4)).unwrap();
    assert!(engine.persist_slots(&mut nvs, 0));
    assert!(engine.restore_slot_state_durably(&mut nvs, baseline));
    let reloaded = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(reloaded.storage_ready(0));
    assert!(reloaded.list_slots(0).is_empty(), "empty table must suppress old-secret migration");
}

// ---------------------------------------------------------------------------
// A full partition
// ---------------------------------------------------------------------------
//
// The bench V4 had about 17 entries free: far short of a second copy of a
// pairing table or persona chunk. These run the real policy, persona and
// identity-removal code against that, through the firmware's write plan.

/// The bench V4's measured headroom.
const BENCH_HEADROOM: usize = 17;

/// A persisted table for master 0 with `n` pairings, on a board that still
/// holds its pre-migration `master_0_conn` credential.
fn full_table(n: u8) -> (EspNvs<NvsDefault>, PolicyEngine) {
    let mut nvs = EspNvs::new();
    let mut engine = PolicyEngine::new();
    for i in 0..n {
        let slot = engine.create_slot(0, format!("app {i}"), secret_hex(0x10 + i)).unwrap();
        assert!(engine.assign_pubkey_to_slot(0, slot, pubkey_hex(0x60 + i)));
    }
    assert!(engine.persist_slots(&mut nvs, 0));
    nvs.backend.seed(MASTER_0_CONN, &legacy_secret_bytes(0x5E));
    (nvs, engine)
}

fn slot_indices(nvs: &mut EspNvs<NvsDefault>) -> Vec<u8> {
    PolicyEngine::load_from_nvs(nvs, 1).list_slots(0).iter().map(|s| s.slot_index).collect()
}

#[test]
fn a_revocation_on_a_full_partition_is_saved() {
    let (mut nvs, mut engine) = full_table(8);
    let before = slot_indices(&mut nvs);
    nvs.backend.limit_headroom(BENCH_HEADROOM);
    assert!(engine.revoke_slot(0, 3));
    assert_eq!(engine.persist_revocation(&mut nvs, 0), RevocationSave::Saved);
    let after = slot_indices(&mut nvs);
    assert!(!after.contains(&3));
    assert_eq!(after.len(), before.len() - 1);
    assert!(!nvs.backend.contains(MASTER_0_CONN), "the legacy credential went first");
}

#[test]
fn an_ordinary_change_on_a_full_partition_is_saved_too() {
    let (mut nvs, mut engine) = full_table(8);
    nvs.backend.limit_headroom(BENCH_HEADROOM);
    assert!(engine.update_slot(0, 2, Some("renamed".into()), None, None, None));
    assert!(engine.persist_slots(&mut nvs, 0));
    let reloaded = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert_eq!(reloaded.list_slots(0).iter().find(|s| s.slot_index == 2).unwrap().label, "renamed");
}

/// One pairing holding eight client keys, on a board with the bench V4's
/// headroom. A ninth key forgets the oldest, so the table is rewritten whole.
fn full_pairing_at_bench_headroom() -> (EspNvs<NvsDefault>, PolicyEngine, u8, Vec<String>) {
    let mut nvs = EspNvs::new();
    let mut engine = PolicyEngine::new();
    // A label that keeps the table several chunks (`long_label`).
    let slot = engine.create_slot(0, format!("full {}", "x".repeat(100)), secret_hex(2)).unwrap();
    let clients: Vec<String> = (1..=8).map(pubkey_hex).collect();
    for client in &clients {
        assert!(engine.assign_pubkey_to_slot(0, slot, client.clone()));
    }
    assert!(engine.persist_slots(&mut nvs, 0));
    nvs.backend.limit_headroom(BENCH_HEADROOM);
    (nvs, engine, slot, clients)
}

#[test]
fn a_ninth_key_on_a_full_pairing_lands_on_a_full_partition() {
    let (mut nvs, mut engine, slot, clients) = full_pairing_at_bench_headroom();
    let ninth = pubkey_hex(9);
    assert!(engine.assign_pubkey_to_slot(0, slot, ninth.clone()));
    assert!(engine.persist_slots(&mut nvs, 0));
    let reloaded = PolicyEngine::load_from_nvs(&mut nvs, 1);
    let retained = &reloaded.list_slots(0)[0];
    assert_eq!(retained.current_pubkey, Some(crate::policy::key_of(&ninth)));
    assert!(!retained.authorized_pubkeys.contains(&crate::policy::key_of(&clients[0])), "the oldest is forgotten");
    for client in &clients[1..] {
        assert!(heartwood_common::policy::slot_authorizes(retained, client));
    }
}

/// Pins the documented residual, so a change to it is a decision and not an
/// accident: with no room for a second copy the pairing table is rewritten
/// erase-first, so a failed write loses every pairing of that identity until
/// a restart, not only the newcomer. A full pairing meets this on each new key.
#[test]
fn a_ninth_key_whose_write_fails_loses_the_table_and_blocks_it_until_restart() {
    let (mut nvs, mut engine, slot, _) = full_pairing_at_bench_headroom();
    assert!(engine.assign_pubkey_to_slot(0, slot, pubkey_hex(9)));
    nvs.backend.fail_once(NvsOp::SetBlob, CONNSLOTS_0, FaultKind::WriteFailBeforeCommit);
    assert!(!engine.persist_slots(&mut nvs, 0), "the write failed, so it is not saved");
    assert!(nvs::write_blocked(CONNSLOTS_0), "nothing rewrites that table this boot");
    assert!(engine.restart_needed(0));
    let reloaded = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(reloaded.list_slots(0).is_empty(), "fails closed: no pairing gains access");
}

#[test]
fn a_small_value_is_retried_after_the_erase_and_a_large_one_is_not() {
    // One chunk (at most 400 bytes): a failed write after the erase is tried
    // again at once.
    let (mut nvs, _) = full_table(8);
    nvs.backend.seed("pinned_rly", &[1u8; 300]);
    nvs.backend.limit_headroom(BENCH_HEADROOM);
    nvs.backend.fail_once(NvsOp::SetBlob, "pinned_rly", FaultKind::WriteFailBeforeCommit);
    assert!(nvs.replace_blob("pinned_rly", &[2u8; 290]).is_ok());
    assert_eq!(nvs.backend.get("pinned_rly").unwrap(), vec![2u8; 290]);

    // Several chunks: no retry, and no further write of that key this boot,
    // the next change included.
    let (mut nvs, mut engine) = full_table(8);
    nvs.backend.limit_headroom(BENCH_HEADROOM);
    assert!(engine.revoke_slot(0, 3));
    nvs.backend.take_log();
    nvs.backend.fail_once(NvsOp::SetBlob, CONNSLOTS_0, FaultKind::WriteFailBeforeCommit);
    let outcome = engine.persist_revocation(&mut nvs, 0);
    assert_eq!(outcome, RevocationSave::TableGone, "missing AND blocked: nothing can save it this boot");
    assert!(nvs::write_blocked(CONNSLOTS_0));
    assert!(engine.restart_needed(0));
    let reply = outcome.describe("pairing revocation").unwrap_err();
    assert!(reply.starts_with("storage_full: "), "{reply}");
    assert!(reply.contains("every pairing of this identity is gone after a restart"), "{reply}");
    assert!(!reply.contains("unless a later change"), "{reply}");
    assert!(reply.contains(engine::RESTART_ADVICE), "{reply}");
    let writes = nvs.backend.take_log().iter().filter(|(k, op)| k == CONNSLOTS_0 && *op == NvsOp::SetBlob).count();
    assert_eq!(writes, 1, "one attempt only");
    assert!(engine.revoke_slot(0, 4));
    assert!(!engine.persist_slots(&mut nvs, 0));
    assert!(!nvs.backend.contains(CONNSLOTS_0));
    assert!(!engine.list_slots(0).iter().any(|s| s.slot_index == 3 || s.slot_index == 4));
}

#[test]
fn a_part_written_table_with_the_old_copy_present_is_reported_uncertain() {
    // With room, a direct write that fails part-way may have damaged the
    // stored copy: neither "saved" nor "until restart" is true.
    let (mut nvs, mut engine) = full_table(8);
    assert!(engine.revoke_slot(0, 3));
    nvs.backend.fail_once(NvsOp::SetBlob, CONNSLOTS_0, FaultKind::WriteFailBeforeCommit);
    let outcome = engine.persist_revocation(&mut nvs, 0);
    assert_eq!(outcome, RevocationSave::Uncertain);
    assert!(!engine.list_slots(0).iter().any(|s| s.slot_index == 3), "RAM keeps the revocation");
    let reply = outcome.describe("pairing revocation").unwrap_err();
    assert!(reply.starts_with("storage_failed: ") && reply.contains(engine::RESTART_ADVICE), "{reply}");
}

#[test]
fn a_revocation_that_cannot_be_rewritten_is_never_rolled_back() {
    // The write after the erase fails: the table is gone, and so is the
    // revoked pairing. Nothing brings the old, wider table back, and live
    // approvals are withdrawn as the old rollback did.
    let (mut nvs, mut engine) = full_table(8);
    nvs.backend.limit_headroom(BENCH_HEADROOM);
    engine.install_transient_allow(0, pubkey_hex(0x61), "sign_event:1".into(), None, 60);
    let epoch = engine.approval_epoch();
    assert!(engine.revoke_slot(0, 3));
    nvs.backend.fail_once(NvsOp::SetBlob, CONNSLOTS_0, FaultKind::WriteFailBeforeCommit);
    assert_eq!(engine.persist_revocation(&mut nvs, 0), RevocationSave::TableGone);
    assert!(!engine.list_slots(0).iter().any(|s| s.slot_index == 3), "RAM keeps the revocation");
    assert!(!engine.approval_is_current(epoch), "pending approvals and windows withdrawn");
    assert!(slot_indices(&mut nvs).is_empty(), "no pairings, not the legacy one");
}

#[test]
fn a_lost_single_chunk_table_can_still_be_saved_by_a_later_change() {
    // Revoking the only pairing leaves the empty table, one chunk. With no room it is
    // erased first; both writes after the erase fail, but the key is not
    // blocked, so the reply may promise a later save, and one lands.
    let (mut nvs, mut engine) = full_table(1);
    nvs.backend.limit_headroom(0);
    assert!(engine.revoke_slot(0, 0));
    nvs.backend.push_fault(Fault {
        op: NvsOp::SetBlob,
        key: Some(CONNSLOTS_0.into()),
        remaining_calls: 2,
        kind: FaultKind::WriteFailBeforeCommit,
    });
    let outcome = engine.persist_revocation(&mut nvs, 0);
    assert_eq!(outcome, RevocationSave::TableLost);
    assert!(!engine.restart_needed(0));
    let reply = outcome.describe("pairing revocation").unwrap_err();
    assert!(reply.starts_with("storage_full: ") && reply.contains("unless a later change"), "{reply}");
    assert!(engine.persist_slots(&mut nvs, 0));
    assert_eq!(nvs.backend.get(CONNSLOTS_0).unwrap(), heartwood_common::pairing_record::empty_table());
}

#[test]
fn a_revocation_that_fails_with_the_old_table_intact_holds_until_restart() {
    // Revoking the only pairing leaves the empty table, one chunk, written in place;
    // that write fails cleanly, so the old table is still on flash and the
    // revocation holds until the restart only.
    let (mut nvs, mut engine) = full_table(1);
    assert!(engine.revoke_slot(0, 0));
    nvs.backend.fail_once(NvsOp::SetBlob, CONNSLOTS_0, FaultKind::WriteFailBeforeCommit);
    let outcome = engine.persist_revocation(&mut nvs, 0);
    assert_eq!(outcome, RevocationSave::OnlyUntilRestart);
    assert!(!outcome.describe("pairing revocation").unwrap_err().contains(engine::RESTART_ADVICE), "not blocked");
    assert!(engine.list_slots(0).is_empty());
    assert_eq!(slot_indices(&mut nvs), vec![0]);
    assert!(!nvs::write_blocked(CONNSLOTS_0), "one chunk: not blocked");
}

#[test]
fn each_revocation_outcome_is_described_word_for_word() {
    // The replies are wire text: pin every one of them exactly.
    let what = "pairing revocation";
    assert_eq!(RevocationSave::Saved.describe(what), Ok(()));
    let cases = [
        (RevocationSave::OnlyUntilRestart, "storage_unavailable: pairing revocation holds until the next restart only; it could not be saved; repeat the request to try the save again"),
        (RevocationSave::RestartFirst, "storage_unavailable: pairing revocation holds until the next restart only; it could not be saved, and this identity's pairing table cannot be read or written again before a restart; restart the device, then repeat the request if the pairing is still listed"),
        (RevocationSave::NoRoom, "storage_full: pairing revocation holds until the next restart only; there was no room to save it; free some room (remove an unused pairing, persona or avatar), then repeat the request"),
        (RevocationSave::TableLost, "storage_full: pairing revocation is saved, but this identity's other pairings could not be rewritten and are lost at the next restart unless a later change saves them"),
        (RevocationSave::TableGone, "storage_full: pairing revocation is saved, but every pairing of this identity is gone after a restart; restart the device before making any other change, then re-pair or restore a backup"),
        (RevocationSave::Uncertain, "storage_failed: pairing revocation holds until the next restart; the pairing table could not be written and after a restart it is either as it was or gone; restart the device before making any other change, then check and revoke again"),
    ];
    for (outcome, reply) in cases {
        assert_eq!(outcome.describe(what).unwrap_err(), reply, "{outcome:?}");
    }
}

#[test]
fn a_cut_inside_an_erase_first_rewrite_leaves_no_pairings_not_a_legacy_one() {
    // Why the legacy credential is removed first: an absent table with it
    // still present brings back a default pairing on the next boot.
    let mut bare = EspNvs::new();
    bare.backend.seed(MASTER_0_CONN, &legacy_secret_bytes(0x5E));
    assert_eq!(slot_indices(&mut bare), vec![0], "absence resurrects the legacy slot");

    let (mut nvs, mut engine) = full_table(8);
    nvs.backend.limit_headroom(BENCH_HEADROOM);
    assert!(engine.update_slot(0, 2, Some("renamed".into()), None, None, None));
    // The erase lands and the write after it does not: the cut's window.
    nvs.backend.fail_once(NvsOp::SetBlob, CONNSLOTS_0, FaultKind::WriteFailBeforeCommit);
    assert!(!engine.persist_slots(&mut nvs, 0));
    assert!(!nvs.backend.contains(CONNSLOTS_0));
    assert!(!nvs.backend.contains(MASTER_0_CONN));
    assert!(slot_indices(&mut nvs).is_empty());
}

#[test]
fn a_growing_table_keeps_room_to_rewrite_in_place() {
    let (mut nvs, mut engine) = full_table(4);
    let stored = nvs.backend.get(CONNSLOTS_0).unwrap();

    // A fifth pairing would fit, but leave too little room to rewrite the
    // table in place afterwards: refused, nothing written. The room is just
    // the new copy's.
    let snapshot = engine.snapshot_slot_state(0);
    engine.create_slot(0, "app 5".into(), secret_hex(0x77)).unwrap();
    let grown = record_len(engine.list_slots(0));
    let room = heartwood_common::nvs_budget::blob_entries(grown);
    nvs.backend.limit_headroom(room);
    assert!(!engine.persist_slots(&mut nvs, 0));
    assert!(engine.restore_slot_state_durably(&mut nvs, snapshot));
    assert_eq!(nvs.backend.get(CONNSLOTS_0).unwrap(), stored);

    // Pairings outrank cached avatars: with one to drop, the same pairing
    // goes through, and a revocation afterwards still fits in place.
    nvs.backend.seed("imav0", &vec![0u8; 8194]);
    nvs.backend.limit_headroom(room);
    let fifth = engine.create_slot(0, "app 5".into(), secret_hex(0x77)).unwrap();
    assert!(engine.persist_slots(&mut nvs, 0));
    assert!(!nvs.backend.contains("imav0"));
    assert!(engine.revoke_slot(0, fifth));
    let old_table = nvs.backend.get(CONNSLOTS_0).unwrap();
    let available = nvs.backend.inner.borrow().available();
    assert!(heartwood_common::nvs_budget::blob_entries(old_table.len()) <= available, "in place, no erase");
    assert_eq!(engine.persist_revocation(&mut nvs, 0), RevocationSave::Saved);
}

#[test]
fn repeating_a_revocation_that_did_not_save_saves_it() {
    // Review finding A. The legacy credential cannot be removed, so the
    // table may only be rewritten in place, and at the bench headroom it has
    // no room for that: the revocation holds until the next restart only,
    // and the reply says room is what is missing, not that a write failed.
    let (mut nvs, mut engine) = full_table(8);
    let other = engine.create_slot(1, "other identity".into(), secret_hex(0x31)).unwrap();
    assert!(engine.persist_slots(&mut nvs, 1));
    nvs.backend.limit_headroom(BENCH_HEADROOM);
    nvs.backend.fail_once(NvsOp::Remove, MASTER_0_CONN, FaultKind::RemoveFail);
    assert!(engine.revoke_slot(0, 3));
    let outcome = engine.persist_revocation(&mut nvs, 0);
    assert_eq!(outcome, RevocationSave::NoRoom);
    let reply = outcome.describe("pairing revocation").unwrap_err();
    assert!(reply.starts_with("storage_full: "), "{reply}");
    assert!(reply.contains("free some room") && reply.contains("then repeat the request"), "{reply}");
    assert!(!reply.contains(engine::RESTART_ADVICE), "not blocked: {reply}");
    assert!(slot_indices(&mut nvs).contains(&3), "flash still has it");
    assert!(engine.table_unsaved(&nvs, 0));

    // A save of another identity clears the shared dirty flag meanwhile.
    assert!(engine.update_slot(1, other, Some("renamed".into()), None, None, None));
    assert!(engine.persist_slots(&mut nvs, 1));
    assert!(!engine.slots_dirty);

    // The retry finds no pairing 3 in RAM; flash still has it, so it is an
    // unsaved revocation, not "not found", and saving it now lands.
    assert!(!engine.revoke_slot(0, 3));
    let stored = engine.unsaved_slot_revocation(&nvs, 0, 3).expect("the stored copy of pairing 3");
    assert_eq!(stored.slot_index, 3);
    assert!(engine.unsaved_slot_revocation(&nvs, 0, 9).is_none(), "never existed: still not found");
    assert!(engine.unsaved_slot_revocation(&nvs, 0, 2).is_none(), "still live: an ordinary revocation");
    assert_eq!(engine.persist_revocation(&mut nvs, 0), RevocationSave::Saved);
    assert!(!slot_indices(&mut nvs).contains(&3), "the narrower table is on flash");
    assert!(!engine.table_unsaved(&nvs, 0));
    assert!(engine.unsaved_slot_revocation(&nvs, 0, 3).is_none(), "a third try is a real not found");

    // In sync, a revocation that changes nothing writes nothing.
    nvs.backend.take_log();
    assert_eq!(engine.persist_revocation(&mut nvs, 0), RevocationSave::Saved);
    assert!(!nvs.backend.take_log().iter().any(|(_, op)| *op == NvsOp::SetBlob));
}

#[test]
fn a_change_refused_in_place_for_room_is_still_reported_as_a_failed_write() {
    // Only a revocation's reply tells the in-place refusal apart: a pairing
    // change under the same conditions answers as it did before.
    use engine::SlotSaveError;
    let (mut nvs, mut engine) = full_table(8);
    nvs.backend.limit_headroom(BENCH_HEADROOM);
    nvs.backend.fail_once(NvsOp::Remove, MASTER_0_CONN, FaultKind::RemoveFail);
    assert!(engine.update_slot(0, 2, Some("renamed".into()), None, None, None));
    assert_eq!(engine.try_persist_slots(&mut nvs, 0), Err(SlotSaveError::Failed));
}

#[test]
fn a_revocation_on_a_quarantined_identity_asks_for_a_restart_not_a_repeat() {
    // Review finding: a master quarantined because its legacy migration could
    // not persist has the migrated pairing in RAM, no table on flash and the
    // legacy credential still there. A revocation edits RAM, the save writes
    // nothing, and a repeat answers "not found" (`ram_table` is `None` while
    // quarantined). The migrated table is several chunks, so its failed write
    // also blocked the key, and reading the absent table the old reply
    // claimed the revocation saved (`TableGone`), though the next boot turns
    // the credential back into that pairing.
    let mut nvs = EspNvs::new();
    nvs.backend.seed(MASTER_0_CONN, &legacy_secret_bytes(0x5E));
    nvs.backend.fail_once(NvsOp::SetBlob, CONNSLOTS_0, FaultKind::WriteFailBeforeCommit);
    let mut engine = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(!engine.storage_ready(0), "the migration did not persist");
    assert!(engine.revoke_slot(0, 0), "RAM still holds the migrated pairing");
    nvs.backend.take_log();
    let outcome = engine.persist_revocation(&mut nvs, 0);
    assert_eq!(outcome, RevocationSave::RestartFirst);
    assert!(!nvs.backend.take_log().iter().any(|(_, op)| *op == NvsOp::SetBlob), "nothing written");
    let reply = outcome.describe("pairing revocation").unwrap_err();
    assert!(reply.starts_with("storage_unavailable: ") && reply.contains("restart the device, then repeat"), "{reply}");
    assert!(!reply.contains("repeat the request to try the save again"), "{reply}");
    assert!(!reply.contains("is saved"), "{reply}");
    // What the repeat would meet, and why the reply cannot say "saved": no
    // table and the legacy credential, which a boot turns back into the
    // pairing (`a_cut_inside_an_erase_first_rewrite_...` pins that).
    assert!(!engine.revoke_slot(0, 0));
    assert!(engine.unsaved_slot_revocation(&nvs, 0, 0).is_none(), "a repeat answers not found");
    assert!(!nvs.backend.contains(CONNSLOTS_0) && nvs.backend.contains(MASTER_0_CONN));
}

#[test]
fn a_revocation_whose_table_cannot_be_read_asks_for_a_restart_not_a_repeat() {
    // Review finding: the stored table stops reading mid-boot. The save
    // fails, and a repeat finds no stored copy to compare (`stored_slots` is
    // `None`), so it answers "no such slot". One pairing, so its empty table is one
    // chunk and a failed write does not block the key.
    let (mut nvs, mut engine) = full_table(1);
    assert!(engine.revoke_slot(0, 0));
    nvs.backend.fail_once(NvsOp::SetBlob, CONNSLOTS_0, FaultKind::WriteFailBeforeCommit);
    nvs.backend.push_fault(Fault {
        op: NvsOp::BlobLen,
        key: Some(CONNSLOTS_0.into()),
        remaining_calls: 64,
        kind: FaultKind::ReadError,
    });
    let outcome = engine.persist_revocation(&mut nvs, 0);
    assert_eq!(outcome, RevocationSave::RestartFirst);
    assert!(!nvs::write_blocked(CONNSLOTS_0));
    let reply = outcome.describe("pairing revocation").unwrap_err();
    assert!(reply.starts_with("storage_unavailable: ") && reply.contains("restart the device, then repeat"), "{reply}");
    assert!(!engine.revoke_slot(0, 0));
    assert!(engine.unsaved_slot_revocation(&nvs, 0, 0).is_none(), "a repeat answers no such slot");
}

#[test]
fn an_unreadable_or_absent_table_is_never_taken_for_an_unsaved_one() {
    // No table in RAM for the master: nothing to save on a guess.
    let (nvs, engine) = full_table(2);
    assert!(!engine.table_unsaved(&nvs, 4));
    assert!(engine.unsaved_slot_revocation(&nvs, 4, 0).is_none());
    // A stored table that cannot be read is not compared.
    let (nvs, mut engine) = full_table(2);
    assert!(engine.revoke_slot(0, 1));
    nvs.backend.fail_once(NvsOp::BlobLen, CONNSLOTS_0, FaultKind::ReadError);
    assert!(!engine.table_unsaved(&nvs, 0));
    nvs.backend.fail_once(NvsOp::BlobLen, CONNSLOTS_0, FaultKind::ReadError);
    assert!(engine.unsaved_slot_revocation(&nvs, 0, 1).is_none());
    assert!(engine.table_unsaved(&nvs, 0), "once it reads, the revocation is unsaved");
}

#[test]
fn a_pairing_the_growth_gate_refuses_says_storage_full_and_a_fault_does_not() {
    use engine::{SlotSaveError, PAIRING_STORAGE_FULL};
    assert!(PAIRING_STORAGE_FULL.starts_with("storage_full: "));

    // Short of room: the gate refuses before anything is written.
    let (mut nvs, mut engine) = full_table(4);
    let stored = nvs.backend.get(CONNSLOTS_0).unwrap();
    let snapshot = engine.snapshot_slot_state(0);
    engine.create_slot(0, "app 5".into(), secret_hex(0x77)).unwrap();
    nvs.backend.limit_headroom(heartwood_common::nvs_budget::blob_entries(record_len(engine.list_slots(0))));
    nvs.backend.take_log();
    assert_eq!(engine.try_persist_slots(&mut nvs, 0), Err(SlotSaveError::NoRoom));
    assert!(
        !nvs.backend.take_log().iter().any(|(_, op)| *op == NvsOp::SetBlob),
        "nothing written"
    );
    assert!(engine.restore_slot_state_durably(&mut nvs, snapshot));
    assert_eq!(nvs.backend.get(CONNSLOTS_0).unwrap(), stored);

    // With room it saves.
    let (mut nvs, mut engine) = full_table(4);
    engine.create_slot(0, "app 5".into(), secret_hex(0x77)).unwrap();
    assert_eq!(engine.try_persist_slots(&mut nvs, 0), Ok(()));

    // With room, a failed write is a fault, not a full board. (Last: the
    // failure blocks the key for the rest of this test thread's "boot".)
    let (mut nvs, mut engine) = full_table(4);
    create_long_slot(&mut engine, 0, "app 6", secret_hex(0x78)).unwrap();
    nvs.backend.fail_once(NvsOp::SetBlob, CONNSLOTS_0, FaultKind::WriteFailBeforeCommit);
    assert_eq!(engine.try_persist_slots(&mut nvs, 0), Err(SlotSaveError::Failed));
}

fn persona_key(n: u8) -> [u8; 32] {
    [n; 32]
}

/// `n` personas under master 0, with a full pairing table beside them.
fn board_with_personas(n: u8) -> EspNvs<NvsDefault> {
    let (mut nvs, _) = full_table(8);
    for i in 0..n {
        personas::add(&mut nvs, 0, "purpose-of-some-length", i as u32, Some("a persona name"), &persona_key(i + 1), Drop).unwrap();
    }
    nvs
}

#[test]
fn a_bundle_pre_check_gates_every_name_as_add_will() {
    // Review finding D. Across a range of headroom, the pre-check never
    // promises more registrations than `add` then makes, and somewhere near
    // the limit it is what tells one name from two.
    let mut two_refused = false;
    for headroom in 0..400 {
        let mut nvs = board_with_personas(3);
        nvs.backend.limit_headroom(headroom);
        let one = personas::registrations_that_fit(&nvs, 1);
        assert_eq!(one == 1, personas::capacity_check(&nvs, Keep).is_ok(), "one name is capacity_check ({headroom})");
        let promised = personas::registrations_that_fit(&nvs, 2);
        let mut added = 0;
        for i in 0..2u8 {
            match personas::add(&mut nvs, 0, "purpose-of-some-length", 10 + u32::from(i), Some("a persona name"), &persona_key(0x40 + i), Keep) {
                Ok(()) => added += 1,
                Err(_) => break,
            }
        }
        assert!(added >= promised, "promised {promised}, added {added} ({headroom})");
        if one == 1 && promised == 1 {
            two_refused = true;
        }
    }
    assert!(two_refused, "some headroom lets one name through the card and not two");
    // The count cap is part of it.
    let nvs = board_with_personas(personas::MAX_PERSONAS - 1);
    assert_eq!(personas::registrations_that_fit(&nvs, 2), 1);
}

#[test]
fn removing_a_persona_on_a_full_partition_completes() {
    let mut nvs = board_with_personas(20);
    nvs.backend.limit_headroom(BENCH_HEADROOM);
    assert!(personas::remove_by_pubkey(&mut nvs, &persona_key(3)).unwrap());
    // The journal is gone, so boot has nothing to resume, and the registry
    // is the other nineteen.
    assert!(!nvs.backend.contains("prm_jnl"));
    assert!(personas::resume_pending_removal(&mut nvs).is_ok());
    let left = personas::load_all(&nvs);
    assert_eq!(left.len(), 19);
    assert!(!left.iter().any(|p| p.pubkey == persona_key(3)));
    assert!(left.iter().any(|p| p.pubkey == persona_key(20)));
}

#[test]
fn removing_an_identity_on_a_full_partition_completes() {
    let mut nvs = EspNvs::new();
    let mut engine = PolicyEngine::new();
    for m in 0..3u8 {
        masters::add_master(&mut nvs, &[0x40 + m; 32], &format!("id {m}"), heartwood_common::types::MasterMode::TreeNsec, &[0x70 + m; 32]).unwrap();
        for i in 0..8u8 {
            let slot = engine.create_slot(m, format!("app {i}"), secret_hex(0x10 + i)).unwrap();
            assert!(engine.assign_pubkey_to_slot(m, slot, pubkey_hex(0x60 + i + m * 8)));
        }
        assert!(engine.persist_slots(&mut nvs, m));
        personas::add(&mut nvs, m, "purpose", 0, None, &persona_key(m + 1), Drop).unwrap();
    }
    let table_1 = nvs.backend.get("connslots_1").unwrap();
    nvs.backend.limit_headroom(BENCH_HEADROOM);

    masters::remove_master(&mut nvs, 0).unwrap();
    assert!(!masters::removal_pending(&nvs), "no journal left for boot to loop on");
    let left = masters::load_all(&nvs);
    assert_eq!(left.len(), 2);
    assert_eq!(left[0].secret, [0x41; 32], "identity 1 moved down to slot 0");
    assert_eq!(left[1].secret, [0x42; 32]);
    assert_eq!(nvs.backend.get("connslots_0").unwrap(), table_1);
    assert!(!nvs.backend.contains("connslots_2"));
    let owners: Vec<u8> = personas::load_all(&nvs).iter().map(|p| p.master_slot).collect();
    assert_eq!(owners, vec![0, 1]);
}

#[test]
fn on_a_full_partition_the_network_config_and_secrets_are_refused_and_kept() {
    // net_config_store.rs is not host-compiled; this runs its writes through
    // the same helper. A lost config would bring a WiFi board up in USB mode,
    // so a network change that does not fit is refused instead.
    let (mut nvs, _) = full_table(8);
    for (key, len) in [("net_config", 1500), ("net_trial", 1700), ("bridge_secret", 32), ("rzrec_0", 2000), ("dk_sec", 101)] {
        nvs.backend.seed(key, &vec![1u8; len]);
    }
    nvs.backend.limit_headroom(3);
    for (key, len) in [("net_config", 1600), ("net_trial", 1700), ("rzrec_0", 2100), ("dk_sec", 101)] {
        assert!(nvs.replace_blob(key, &vec![2u8; len]).is_err(), "{key}");
        assert_eq!(nvs.backend.get(key).unwrap()[0], 1, "{key} kept");
    }
    // Everything else erases first and is written: the management challenge,
    // whose absence would only mint a fresh one, and the outcome record.
    for key in ["mgmt_nonce", "net_last"] {
        nvs.backend.seed(key, &[1u8; 32]);
        nvs.backend.limit_headroom(3);
        assert!(nvs.replace_blob(key, &[2u8; 32]).is_ok(), "{key}");
        assert_eq!(nvs.backend.get(key).unwrap(), vec![2u8; 32]);
    }
}

#[test]
fn login_challenge_is_never_auto_approved_by_the_engine() {
    use crate::nip46::Nip46Method;
    use crate::policy::{ApprovalTier, LOGIN_EVENT_KIND};
    let mut engine = PolicyEngine::new();
    let slot = engine.create_slot(0, "node".into(), secret_hex(1)).unwrap();
    // Auto-approve with an empty kind list, then with the kind listed.
    engine.set_exact_slot_policy(0, slot, vec!["sign_event".into()], vec![], true).unwrap();
    let client = pubkey_hex(1);
    assert!(engine.assign_pubkey_to_slot(0, slot, client.clone()));
    let check = |engine: &PolicyEngine, kind| engine.check_for_event(0, &client, &Nip46Method::SignEvent, Some(kind), kind == LOGIN_EVENT_KIND);
    assert_eq!(check(&engine, 1), ApprovalTier::AutoApprove);
    assert_eq!(check(&engine, LOGIN_EVENT_KIND), ApprovalTier::ButtonRequired);
    // Plain NIP-42 relay AUTH (22242 without a code tag) is not a login.
    assert_eq!(
        engine.check_for_event(0, &client, &Nip46Method::SignEvent, Some(LOGIN_EVENT_KIND), false),
        ApprovalTier::AutoApprove,
    );
    engine.set_exact_slot_policy(0, slot, vec!["sign_event".into()], vec![1, LOGIN_EVENT_KIND], true).unwrap();
    assert_eq!(check(&engine, LOGIN_EVENT_KIND), ApprovalTier::ButtonRequired);
    // A guardian's approve-once window cannot lift it either.
    let key = crate::nip59::method_or_kind_key("sign_event", Some(LOGIN_EVENT_KIND));
    engine.install_transient_allow(0, client.clone(), key, None, 60);
    assert_eq!(check(&engine, LOGIN_EVENT_KIND), ApprovalTier::ButtonRequired);
    // ...while the same window still lifts an ordinary kind it covers.
    let key = crate::nip59::method_or_kind_key("sign_event", Some(1));
    engine.install_transient_allow(0, client.clone(), key, None, 60);
    assert_eq!(check(&engine, 1), ApprovalTier::AutoApprove);
}

#[test]
fn a_login_press_records_no_identity_grant() {
    use crate::nip46::Nip46Method;
    use crate::policy::{press_records_identity, ApprovalTier, CardKind, Gate, LOGIN_EVENT_KIND};
    let mut engine = PolicyEngine::new();
    let slot = engine.create_slot(0, "node".into(), secret_hex(1)).unwrap();
    engine.set_exact_slot_policy(0, slot, vec!["sign_event".into()], vec![1, LOGIN_EVENT_KIND], true).unwrap();
    let client = pubkey_hex(1);
    assert!(engine.assign_pubkey_to_slot(0, slot, client.clone()));
    let persona = [0x77u8; 32];
    let gate = |engine: &PolicyEngine, kind: u64, login: bool| {
        let tier = engine.check_for_event(0, &client, &Nip46Method::SignEvent, Some(kind), login);
        assert!(!matches!(tier, ApprovalTier::Denied));
        engine.gate(0, &client, true, &Nip46Method::SignEvent, "sign_event", Some(kind), tier, false, false, Some(&persona))
    };
    // First login as a persona the pairing has no grant for: the grant card.
    let card = match gate(&engine, LOGIN_EVENT_KIND, true) {
        Gate::Card(card) => card,
        other => panic!("expected a grant card, got {other:?}"),
    };
    assert!(matches!(card, CardKind::AllowAs { record: true }));
    // The press on a login records nothing; the same press on any other
    // sign card still does.
    assert!(!press_records_identity(Some(card), true));
    assert!(press_records_identity(Some(card), false));
    assert!(!press_records_identity(Some(CardKind::AllowAs { record: false }), false));
    assert!(!press_records_identity(None, false));
    // A later ordinary request as that persona raises its own grant card.
    assert_eq!(gate(&engine, 1, false), Gate::Card(CardKind::AllowAs { record: true }));
    // Control: had a normal press recorded it, the next request would pass.
    assert!(engine.record_identity(0, Ok(&client), &persona));
    assert_eq!(gate(&engine, 1, false), Gate::Allow);
}

// ---------------------------------------------------------------------------
// The owner's T-Display on beta.38: 176 entries available with no picture
// stored, one master, six pairings. Its table is modelled here (bound,
// signing slots, each with an identity grant), not read from the board.
//
// As JSON those six pairings took 5,280 bytes; as a compact record they take
// 816, so on the board itself the gates below no longer bite
// (`the_migrated_board`). `the_board` keeps their figures, 176 entries free
// beside a table of about 5.3 KB, by making each of its six pairings the
// largest the record holds (eight client keys, sixteen identity grants), so
// these tests still pin the gates' behaviour with a table large enough to
// meet them.
// ---------------------------------------------------------------------------

const BOARD_AVAILABLE: usize = 176;
const BOARD_LABELS: [&str; 7] =
    ["Sapwood", "nostrudel desktop", "Amethyst phone", "Coracle", "Primal web", "signet-app", "seventh app"];

/// A pairing as the owner's board holds one: a bound, signing slot with an
/// identity grant.
fn add_typical_pairing(engine: &mut PolicyEngine, i: usize) {
    let b = 0x10 + i as u8;
    let label = BOARD_LABELS.get(i).map_or_else(|| format!("app {i}"), |l| l.to_string());
    let slot = engine.create_slot(0, label, secret_hex(b)).unwrap();
    assert!(engine.assign_pubkey_to_slot(0, slot, pubkey_hex(b + 0x40)));
    assert!(engine.upgrade_to_signing(0, slot));
    engine.record_identity(0, Ok(&pubkey_hex(b + 0x40)), &[0x99; 32]);
}

/// The largest pairing the record holds: eight client keys, sixteen
/// identity grants.
fn add_board_pairing(engine: &mut PolicyEngine, i: usize) {
    let b = 0x10 + i as u8;
    let slot = engine.create_slot(0, BOARD_LABELS[i].to_string(), secret_hex(b)).unwrap();
    let keys: Vec<String> = (0..8).map(|k| pubkey_hex(0x40 + 8 * i as u8 + k)).collect();
    for key in &keys {
        assert!(engine.assign_pubkey_to_slot(0, slot, key.clone()));
    }
    assert!(engine.upgrade_to_signing(0, slot));
    for g in 0..16 {
        assert!(engine.record_identity(0, Ok(&keys[7]), &[0x80 + g; 32]));
    }
}

/// The board's figures: six of the largest pairings saved, then 176
/// entries left.
fn the_board() -> (EspNvs<NvsDefault>, PolicyEngine) {
    let mut nvs = EspNvs::new();
    let mut engine = PolicyEngine::new();
    for i in 0..6 {
        add_board_pairing(&mut engine, i);
    }
    assert!(engine.persist_slots(&mut nvs, 0));
    nvs.backend.limit_headroom(BOARD_AVAILABLE);
    (nvs, engine)
}

/// The owner's board as beta.38 left it: its six typical pairings as the
/// JSON that firmware wrote, and 176 entries free. Returns the JSON too.
fn the_board_on_json() -> (EspNvs<NvsDefault>, Vec<u8>) {
    let mut engine = PolicyEngine::new();
    for i in 0..6 {
        add_typical_pairing(&mut engine, i);
    }
    let json = serde_json::to_vec(engine.list_slots(0)).unwrap();
    let nvs = EspNvs::new();
    nvs.backend.seed(CONNSLOTS_0, &json);
    nvs.backend.limit_headroom(BOARD_AVAILABLE);
    (nvs, json)
}

/// The owner's board after its first boot on this firmware: the table
/// migrated to a record by the real loader.
fn the_migrated_board() -> (EspNvs<NvsDefault>, PolicyEngine) {
    let (mut nvs, _) = the_board_on_json();
    let engine = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(engine.storage_ready(0));
    assert!(heartwood_common::pairing_record::is_record(&nvs.backend.get(CONNSLOTS_0).unwrap()));
    (nvs, engine)
}

fn available(nvs: &EspNvs<NvsDefault>) -> usize {
    nvs.backend.inner.borrow().available()
}

/// A `side` x `side` picture as the signer now stores it.
fn picture(side: u8) -> Vec<u8> {
    let wire = vec![0x5Au8; usize::from(side) * usize::from(side) * 2];
    heartwood_common::identity_avatar::encode_stored(side, side, &wire).unwrap()
}

#[test]
fn the_board_takes_a_48px_picture_and_not_a_64px_one() {
    use heartwood_common::nvs_budget::{avatar_reserve, blob_entries, stored_entries_min};
    let (nvs, _) = the_board();
    let table = nvs.backend.get(CONNSLOTS_0).unwrap().len();
    // The modelled table is in the board's size class: too large to rewrite
    // beside itself in 176 entries.
    assert!(blob_entries(table) > BOARD_AVAILABLE, "{table} bytes");
    assert!((4500..6000).contains(&table), "{table} bytes");
    let (p48, p64) = (picture(48), picture(64));
    assert_eq!((p48.len(), p64.len()), (2308, 4100));
    assert!(nvs::avatar_allowed(&nvs, "imav0", p48.len(), None));
    // 64px: the table's rewrite after its erase would no longer fit with
    // the reserve (room for a network config rewrite) to spare.
    let after_64 = BOARD_AVAILABLE - blob_entries(p64.len());
    assert!(after_64 + stored_entries_min(table) < blob_entries(table) + avatar_reserve());
    assert!(!nvs::avatar_allowed(&nvs, "imav0", p64.len(), None));
    // As beta.38 stored a 48px one (Rgb565, 4,610 bytes): refused too.
    assert!(!nvs::avatar_allowed(&nvs, "imav0", 2 + 48 * 48 * 2, None));
    // Once stored, the 48px picture keeps 75 entries in use (the gate
    // charged it 91 before the write): checklist section 46, step 2.
    nvs.backend.seed("imav0", &p48);
    assert_eq!(stored_entries_min(p48.len()), 75);
    assert_eq!(available(&nvs), BOARD_AVAILABLE - 75);
}

#[test]
fn a_six_pairing_save_keeps_the_picture() {
    let (mut nvs, mut engine) = the_board();
    let p48 = picture(48);
    nvs.backend.seed("imav0", &p48);
    nvs.backend.seed("iman0", b"TheCryptoDonkey");
    // A change to a pairing that adds none (another key on it): the table
    // erases first with the picture or without it, so the picture stays.
    assert!(engine.assign_pubkey_to_slot(0, 0, pubkey_hex(0x7E)));
    assert_eq!(engine.try_persist_slots(&mut nvs, 0), Ok(()));
    assert_eq!(nvs.backend.get("imav0").unwrap(), p48);
    assert!(nvs.backend.contains("iman0"));
}

#[test]
fn a_revocation_drops_the_picture_only_to_go_in_place() {
    use heartwood_common::nvs_budget::{blob_entries, replace_outcome, small_write_reserve, Fallback, Outcome};
    let (mut nvs, mut engine) = the_board();
    let p48 = picture(48);
    nvs.backend.seed("imav0", &p48);
    // Five pairings fit beside the six-pairing table once the picture's
    // room is back, and not before: so the picture goes, and the revocation
    // is written beside the old table rather than after erasing it.
    assert!(engine.revoke_slot(0, 5));
    let five = record_len(engine.list_slots(0));
    let with = available(&nvs);
    assert!(blob_entries(five) > with && blob_entries(five) <= with + 75, "{five} bytes, {with} available");
    let six = nvs.backend.get(CONNSLOTS_0).unwrap().len();
    assert_eq!(replace_outcome(Fallback::EraseFirst, with, Some(six), five), Outcome::AfterErase);
    assert_eq!(replace_outcome(Fallback::EraseFirst, with + 75, Some(six), five), Outcome::InPlace);
    assert_eq!(engine.persist_revocation(&mut nvs, 0), RevocationSave::Saved);
    assert!(!nvs.backend.contains("imav0"));
    // Sent again, the picture is refused while it would stop that: the
    // five-pairing table now goes in place with room to spare, and would not
    // with the picture stored. On this board it is the picture or in-place
    // pairing saves, from five pairings down.
    let after = available(&nvs);
    let table = blob_entries(nvs.backend.get(CONNSLOTS_0).unwrap().len());
    assert!(table + small_write_reserve() <= after);
    assert!(after - blob_entries(p48.len()) < table + small_write_reserve());
    assert!(!nvs::avatar_allowed(&nvs, "imav0", p48.len(), None));
}

#[test]
fn the_seventh_pairing_is_refused_with_or_without_a_picture() {
    use engine::SlotSaveError;
    use heartwood_common::nvs_budget::{blob_entries, growth_allowed, stored_entries_min};
    let (mut nvs, mut engine) = the_board();
    let table = nvs.backend.get(CONNSLOTS_0).unwrap();
    nvs.backend.seed("imav0", &picture(48));
    let snapshot = engine.snapshot_slot_state(0);
    add_board_pairing(&mut engine, 6);
    let grown = record_len(engine.list_slots(0));
    // Even with the picture's room back (176 entries), the seventh is
    // refused: the picture stays, nothing is written.
    assert!(!growth_allowed(BOARD_AVAILABLE, Some(table.len()), grown, table.len()));
    assert_eq!(engine.try_persist_slots(&mut nvs, 0), Err(SlotSaveError::NoRoom));
    assert!(nvs.backend.contains("imav0"));
    assert!(engine.restore_slot_state_durably(&mut nvs, snapshot.clone()));
    assert_eq!(nvs.backend.get(CONNSLOTS_0).unwrap(), table);
    // Without a picture, the same.
    nvs.remove("imav0").unwrap();
    add_board_pairing(&mut engine, 6);
    assert_eq!(engine.try_persist_slots(&mut nvs, 0), Err(SlotSaveError::NoRoom));
    assert!(engine.restore_slot_state_durably(&mut nvs, snapshot.clone()));
    // The least room that takes it: the grown copy beside the old, then room
    // to rewrite the grown table in place.
    let least = blob_entries(grown) * 2 + 13 - stored_entries_min(table.len());
    assert!(growth_allowed(least, Some(table.len()), grown, table.len()));
    assert!(!growth_allowed(least - 1, Some(table.len()), grown, table.len()));
    nvs.backend.limit_headroom(least - 1);
    add_board_pairing(&mut engine, 6);
    assert_eq!(engine.try_persist_slots(&mut nvs, 0), Err(SlotSaveError::NoRoom));
    assert!(engine.restore_slot_state_durably(&mut nvs, snapshot.clone()));
    // With a picture whose room makes the difference, it goes, and the
    // pairing lands.
    nvs.backend.seed("imav0", &picture(48));
    nvs.backend.limit_headroom(least - 1);
    add_board_pairing(&mut engine, 6);
    assert_eq!(engine.try_persist_slots(&mut nvs, 0), Ok(()));
    assert!(!nvs.backend.contains("imav0"), "dropped for the pairing");
}

#[test]
fn a_persona_drops_the_picture_only_when_that_makes_the_room() {
    // At the board's figures no persona fits, picture or not: refused, and
    // the picture stays.
    let (mut nvs, _) = the_board();
    let p48 = picture(48);
    nvs.backend.seed("imav0", &p48);
    assert!(personas::capacity_check(&nvs, Drop).is_err());
    assert!(personas::add(&mut nvs, 0, "purpose", 0, Some("a persona"), &persona_key(1), Drop).is_err());
    assert_eq!(nvs.backend.get("imav0").unwrap(), p48);
    // Across a sweep of room, the same persona added beside a picture and
    // without one: the picture goes only when it is what the add lacked,
    // and with it there the add lands wherever its room would let it.
    let mut evicted = 0;
    for headroom in 0..600 {
        let add = |nvs: &mut EspNvs<NvsDefault>| {
            personas::add(nvs, 0, "purpose", 0, Some("a persona"), &persona_key(1), Drop).is_ok()
        };
        let (mut bare, _) = the_board();
        bare.backend.limit_headroom(headroom);
        let lands_bare = add(&mut bare);
        let (mut nvs, _) = the_board();
        nvs.backend.seed("imav0", &p48);
        nvs.backend.limit_headroom(headroom);
        let lands = add(&mut nvs);
        let kept = nvs.backend.contains("imav0");
        // With the picture's room back (75 entries) it lands wherever it
        // would have with that room free.
        let (mut roomy, _) = the_board();
        roomy.backend.limit_headroom(headroom + 75);
        let lands_roomy = add(&mut roomy);
        assert_eq!(lands, lands_roomy, "{headroom}");
        if !lands || lands_bare {
            assert!(kept, "{headroom}: dropped only when that made the room");
        }
        evicted += usize::from(!kept);
    }
    assert!(evicted > 0, "some headroom needs the picture's room");
}

#[test]
fn a_bundle_registration_never_drops_the_picture() {
    // Review item 7: the bundle press registers its names with the pictures
    // kept, since its pairing table was judged with them counted. Wherever a
    // name would land only by dropping the picture, `Keep` refuses it and the
    // picture stays; wherever it fits beside the picture, it lands.
    let p48 = picture(48);
    let mut kept_refusals = 0;
    for headroom in 0..600 {
        let (mut nvs, _) = the_board();
        nvs.backend.seed("imav0", &p48);
        nvs.backend.limit_headroom(headroom);
        let allowed = personas::capacity_check(&nvs, Keep).is_ok();
        let lands = personas::add(&mut nvs, 0, "purpose", 0, Some("a persona"), &persona_key(1), Keep).is_ok();
        assert_eq!(nvs.backend.get("imav0").unwrap(), p48, "{headroom}: the picture stays");
        assert_eq!(allowed, lands, "{headroom}: the pre-check is the add's own");
        let (mut dropping, _) = the_board();
        dropping.backend.seed("imav0", &p48);
        dropping.backend.limit_headroom(headroom);
        let lands_dropping =
            personas::add(&mut dropping, 0, "purpose", 0, Some("a persona"), &persona_key(1), Drop).is_ok();
        assert!(!lands || lands_dropping, "{headroom}");
        kept_refusals += usize::from(lands_dropping && !lands);
    }
    assert!(kept_refusals > 0, "some headroom lands only by dropping the picture");
}

/// As `net_config_store::write_net_config` writes (firmware only): drop the
/// pictures if the rewrite would otherwise be refused, then write.
fn write_net_config_like(nvs: &mut EspNvs<NvsDefault>, json: &[u8]) -> Result<usize, &'static str> {
    use heartwood_common::nvs_budget::fallback_for;
    let dropped = nvs::make_room_to_replace(nvs, "net_config", json, fallback_for("net_config"));
    nvs.replace_blob("net_config", json).map(|()| dropped)
}

#[test]
fn a_full_size_network_config_still_writes_beside_an_accepted_picture() {
    // Review item 2. On the board with a stored config, wherever the gate
    // takes a 48px picture, a rewrite of the config at its largest still goes
    // in place and keeps the picture.
    use heartwood_common::nvs_budget::NET_CONFIG_MAX_LEN;
    let p48 = picture(48);
    let mut accepted = 0;
    for headroom in 0..600 {
        let (mut nvs, _) = the_board();
        nvs.backend.seed("net_config", &vec![b'a'; NET_CONFIG_MAX_LEN]);
        nvs.backend.limit_headroom(headroom);
        if !nvs::avatar_allowed(&nvs, "imav0", p48.len(), None) {
            continue;
        }
        accepted += 1;
        nvs.replace_blob("imav0", &p48).unwrap();
        assert_eq!(write_net_config_like(&mut nvs, &vec![b'b'; NET_CONFIG_MAX_LEN]), Ok(0), "{headroom}");
        assert_eq!(nvs.backend.get("imav0").unwrap(), p48, "{headroom}");
    }
    assert!(accepted > 0);
}

#[test]
fn a_network_config_rewrite_drops_a_picture_in_its_way() {
    // A picture stored before this gate (or by older firmware) on a board
    // with too little room for the config's in-place rewrite: it goes, and
    // the config is written rather than refused.
    use heartwood_common::nvs_budget::NET_CONFIG_MAX_LEN;
    let (mut nvs, _) = the_board();
    nvs.backend.seed("net_config", &vec![b'a'; NET_CONFIG_MAX_LEN]);
    nvs.backend.seed("imav0", &picture(48));
    nvs.backend.limit_headroom(20);
    assert_eq!(write_net_config_like(&mut nvs, &vec![b'b'; NET_CONFIG_MAX_LEN]), Ok(1));
    assert!(!nvs.backend.contains("imav0"));
    assert_eq!(nvs.backend.get("net_config").unwrap(), vec![b'b'; NET_CONFIG_MAX_LEN]);
    // Without a picture to drop it is refused, and the old config stays.
    let (mut nvs, _) = the_board();
    nvs.backend.seed("net_config", &vec![b'a'; NET_CONFIG_MAX_LEN]);
    nvs.backend.limit_headroom(20);
    assert!(write_net_config_like(&mut nvs, &vec![b'b'; NET_CONFIG_MAX_LEN]).is_err());
    assert_eq!(nvs.backend.get("net_config").unwrap(), vec![b'a'; NET_CONFIG_MAX_LEN]);
}

#[test]
fn a_network_config_rewrite_refused_either_way_keeps_the_picture() {
    // A config at its largest (50 entries) with 20 free and a 24px picture
    // (21): short with the picture and without it. The rewrite is in place
    // only, so `write_blob` refuses it before ESP-IDF is asked, and dropping
    // the picture would lose it for nothing.
    use heartwood_common::nvs_budget::NET_CONFIG_MAX_LEN;
    let p24 = picture(24);
    assert_eq!(heartwood_common::nvs_room::min_blob_entries(p24.len()), 21);
    let (mut nvs, _) = the_board();
    nvs.backend.seed("net_config", &vec![b'a'; NET_CONFIG_MAX_LEN]);
    nvs.backend.seed("imav0", &p24);
    nvs.backend.limit_headroom(20);
    assert!(write_net_config_like(&mut nvs, &vec![b'b'; NET_CONFIG_MAX_LEN]).is_err());
    assert_eq!(nvs.backend.get("imav0").unwrap(), p24, "the picture stays");
    assert_eq!(nvs.backend.get("net_config").unwrap(), vec![b'a'; NET_CONFIG_MAX_LEN]);
}

#[test]
fn a_phone_drops_the_picture_only_when_that_makes_the_room() {
    // The phone records' save meets the same gate (phone_unlock_cmd.rs,
    // firmware only): a record of about 140 bytes on a board with none.
    let grown = 140;
    let (mut nvs, _) = the_board();
    nvs.backend.seed("imav0", &picture(48));
    assert!(!nvs::growth_possible(&nvs, "dk_ph", grown));
    assert!(!nvs::make_room_to_grow(&mut nvs, "dk_ph", grown));
    assert!(nvs.backend.contains("imav0"), "refused either way, so kept");
    let mut evicted = false;
    for headroom in 0..600 {
        let (mut nvs, _) = the_board();
        nvs.backend.limit_headroom(headroom);
        if nvs::growth_possible(&nvs, "dk_ph", grown) {
            break;
        }
        nvs.backend.seed("imav0", &picture(48));
        nvs.backend.limit_headroom(headroom);
        if nvs::growth_possible(&nvs, "dk_ph", grown) {
            assert!(nvs.backend.contains("imav0"), "the check drops nothing");
            assert!(nvs::make_room_to_grow(&mut nvs, "dk_ph", grown));
            assert!(!nvs.backend.contains("imav0"));
            evicted = true;
        }
    }
    assert!(evicted);
}

#[test]
fn an_accepted_picture_survives_the_next_save_of_the_same_pairings() {
    // Across a sweep of room: whenever the picture is accepted, a later
    // save of the same six pairings (one more key on one) neither drops it
    // nor fails.
    for headroom in 90..500 {
        let (mut nvs, mut engine) = the_board();
        nvs.backend.limit_headroom(headroom);
        let p48 = picture(48);
        if !nvs::avatar_allowed(&nvs, "imav0", p48.len(), None) {
            continue;
        }
        nvs.backend.seed("imav0", &p48);
        assert!(engine.assign_pubkey_to_slot(0, 1, pubkey_hex(0x7D)));
        assert_eq!(engine.try_persist_slots(&mut nvs, 0), Ok(()), "{headroom}");
        assert!(nvs.backend.contains("imav0"), "{headroom}");
    }
}

// ---------------------------------------------------------------------------
// The compact pairing record (`pairing_record`) on the board: the boot
// migration from JSON, what older firmware makes of a record, power cuts
// across the migration, and what fits now.
// ---------------------------------------------------------------------------

use heartwood_common::pairing_record::{self, tables_identical};
use heartwood_common::policy::ConnectSlot;

fn stored_table(nvs: &EspNvs<NvsDefault>) -> Vec<u8> {
    nvs.backend.get(CONNSLOTS_0).unwrap()
}

fn json_slots(json: &[u8]) -> Vec<ConnectSlot> {
    let (slots, format) = pairing_record::decode_stored(json).unwrap();
    assert_eq!(format, pairing_record::StoredFormat::Json);
    slots
}

fn writes_in(log: &[(String, NvsOp)]) -> usize {
    log.iter().filter(|(_, op)| matches!(op, NvsOp::SetBlob | NvsOp::Remove)).count()
}

#[test]
fn the_owners_board_migrates_in_place_and_gains_room() {
    use heartwood_common::nvs_budget::stored_entries_min;
    let (mut nvs, json) = the_board_on_json();
    let want = json_slots(&json);
    assert_eq!(json.len(), 5280, "the modelled board's JSON");
    let engine = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(engine.storage_ready(0));
    assert!(tables_identical(engine.list_slots(0), &want), "served as the JSON held it");
    let record = stored_table(&nvs);
    assert!(pairing_record::is_record(&record));
    assert_eq!(record.len(), 816);
    assert!(tables_identical(&pairing_record::decode(&record).unwrap(), &want));
    // The JSON's entries come back, less the record's: 176 + 167 - 28.
    assert_eq!(available(&nvs), BOARD_AVAILABLE + stored_entries_min(json.len()) - stored_entries_min(record.len()));
    assert_eq!(available(&nvs), 315);
    // The next boot reads the record and writes nothing.
    nvs.backend.take_log();
    let again = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(again.storage_ready(0));
    assert!(tables_identical(again.list_slots(0), &want));
    assert_eq!(writes_in(&nvs.backend.take_log()), 0);
}

#[test]
fn on_the_migrated_board_pairings_fill_to_the_cap() {
    // The plan's goal for the board: the cap, not storage, limits one
    // identity, now at 32 (phase C). Beta.38's seventh pairing was refused
    // by the growth gate.
    let (mut nvs, mut engine) = the_migrated_board();
    // The most pairings beside which a 48px and a 64px picture still fit.
    let (mut last_48, mut last_64) = (0, 0);
    for i in 6..32 {
        add_typical_pairing(&mut engine, i);
        assert_eq!(engine.try_persist_slots(&mut nvs, 0), Ok(()), "pairing {}", i + 1);
        if nvs::avatar_allowed(&nvs, "imav0", picture(48).len(), None) {
            last_48 = i + 1;
        }
        if nvs::avatar_allowed(&nvs, "imav0", picture(64).len(), None) {
            last_64 = i + 1;
        }
        if i == 15 {
            // Beside sixteen pairings, as before the cap moved: a 64px
            // picture, a persona and a phone.
            assert!(nvs::avatar_allowed(&nvs, "imav0", picture(64).len(), None));
            assert!(personas::capacity_check(&nvs, Keep).is_ok());
            assert!(nvs::growth_allowed(&nvs, "dk_ph", 140));
        }
    }
    println!("a 48px picture fits beside up to {last_48} pairings, a 64px one up to {last_64}");
    assert_eq!(engine.list_slots(0).len(), 32);
    assert!(engine.create_slot(0, "app 32".into(), secret_hex(0x7F)).is_none(), "the cap refuses the 33rd");
    let full = stored_table(&nvs);
    println!("32 typical pairings: {} bytes, {} entries left", full.len(), available(&nvs));
    assert!(full.len() < 4800, "{} bytes", full.len());
    let reloaded = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(tables_identical(reloaded.list_slots(0), engine.list_slots(0)));
    // Beside 32: what still fits on the modelled board (one master).
    let p48 = nvs::avatar_allowed(&nvs, "imav0", picture(48).len(), None);
    let p64 = nvs::avatar_allowed(&nvs, "imav0", picture(64).len(), None);
    let persona = personas::capacity_check(&nvs, Keep).is_ok();
    let phone = nvs::growth_allowed(&nvs, "dk_ph", 140);
    println!("beside 32: 48px picture {p48}, 64px picture {p64}, persona {persona}, phone {phone}");
    // A persona and a phone still fit; a cached picture no longer does (a
    // picture is a cache the board drops to let a pairing grow,
    // `nvs::make_room_to_grow`, so the pairings win).
    assert!(persona && phone, "persona {persona}, phone {phone}");
    assert!(!p48 && !p64, "48px {p48}, 64px {p64}");
    assert!(last_64 >= 16 && last_48 >= last_64 && last_48 < 32, "{last_48} / {last_64}");
}

/// A typical pairing on master `m` (bound, signing, one identity grant),
/// the `i`th on that master. Distinct secrets and keys for up to three
/// masters of 32. `None` once the cap refuses it.
fn add_typical_pairing_to(engine: &mut PolicyEngine, m: u8, i: usize) -> Option<u8> {
    let b = m * 32 + i as u8;
    let label = format!("{} {i}", BOARD_LABELS[i % 6]);
    let slot = engine.create_slot(m, label, secret_hex(b))?;
    let client = pubkey_hex(0x80 + b);
    assert!(engine.assign_pubkey_to_slot(m, slot, client.clone()));
    assert!(engine.upgrade_to_signing(m, slot));
    engine.record_identity(m, Ok(&client), &[0x99; 32]);
    Some(slot)
}

/// Typical pairings saved through the real engine and growth gate, round
/// robin over `masters`, from empty, in `room` NVS entries: how many land
/// before the first refusal, and that refusal (`None` when every master
/// reached the cap first).
fn engine_fill(room: usize, masters: u8) -> (Vec<usize>, Option<engine::SlotSaveError>) {
    restart();
    let mut nvs = EspNvs::new();
    nvs.backend.limit_headroom(room);
    let mut engine = PolicyEngine::new();
    let mut counts = vec![0usize; usize::from(masters)];
    loop {
        let mut progressed = false;
        for m in 0..masters {
            let i = counts[usize::from(m)];
            if add_typical_pairing_to(&mut engine, m, i).is_none() {
                continue;
            }
            if let Err(e) = engine.try_persist_slots(&mut nvs, m) {
                return (counts, Some(e));
            }
            counts[usize::from(m)] += 1;
            progressed = true;
        }
        if !progressed {
            return (counts, None);
        }
    }
}

/// The backup export's JSON (frame 0x51) for typical pairings, `per_master`
/// on each master, built from `exported_slots` as the firmware builds it.
fn backup_export_len(per_master: &[usize]) -> usize {
    backup_export_json(per_master).len()
}

fn backup_export_json(per_master: &[usize]) -> Vec<u8> {
    serde_json::to_vec(&backup_export_payload(per_master).0).unwrap()
}

fn backup_export_payload(per_master: &[usize]) -> (heartwood_common::backup::BackupPayload, PolicyEngine) {
    use heartwood_common::backup::{BackupMaster, BackupPayload, NoteInventory};
    let mut engine = PolicyEngine::new();
    for (m, &n) in per_master.iter().enumerate() {
        for i in 0..n {
            add_typical_pairing_to(&mut engine, m as u8, i).unwrap();
        }
    }
    let masters = (0..per_master.len() as u8)
        .map(|m| BackupMaster {
            personas: None,
            slot: m,
            label: format!("Identity {m}"),
            mode: 1,
            derivation_version: 1,
            pubkey: "ab".repeat(32),
            connection_slots: engine.exported_slots(m),
        })
        .collect();
    let payload = BackupPayload {
        persona_registry_unreadable: 0,
        created_at: 0,
        device_id: "cd".repeat(32),
        masters,
        bridge_secret: "ef".repeat(32),
        note_inventory: Some(NoteInventory::Entries(Vec::new())),
        note_inventory_unreadable: 0,
    };
    (payload, engine)
}

/// The export view the firmware writes (`firmware/src/backup.rs`), over
/// the same engine and payload.
#[cfg(feature = "std")]
fn export_view_bytes(payload: &heartwood_common::backup::BackupPayload, engine: &PolicyEngine, redacted: bool) -> Vec<u8> {
    use heartwood_common::backup::{ExportMaster, ExportView};
    let masters: Vec<ExportMaster<'_>> = payload
        .masters
        .iter()
        .map(|m| ExportMaster {
            personas: &[],
            slot: m.slot,
            label: &m.label,
            mode: m.mode,
            derivation_version: m.derivation_version,
            pubkey: &m.pubkey,
            table: engine.list_slots(m.slot),
        })
        .collect();
    let view = ExportView {
        stream_version: heartwood_common::backup_stream::STREAM_VERSION,
        personas_unreadable: 0,
        device_id: &payload.device_id,
        masters: &masters,
        bridge_secret: &payload.bridge_secret,
        note_inventory: payload.note_inventory.as_ref().map_or(&[][..], |i| i.entries()),
        note_inventory_unreadable: payload.note_inventory_unreadable,
        redacted,
    };
    serde_json::to_vec(&view).unwrap()
}

#[cfg(feature = "std")]
fn export_len_of(payload: &heartwood_common::backup::BackupPayload, engine: &PolicyEngine, redacted: bool) -> usize {
    use heartwood_common::backup::{export_len, ExportMaster, ExportView};
    let masters: Vec<ExportMaster<'_>> = payload
        .masters
        .iter()
        .map(|m| ExportMaster {
            personas: &[],
            slot: m.slot,
            label: &m.label,
            mode: m.mode,
            derivation_version: m.derivation_version,
            pubkey: &m.pubkey,
            table: engine.list_slots(m.slot),
        })
        .collect();
    export_len(&ExportView {
        stream_version: heartwood_common::backup_stream::STREAM_VERSION,
        personas_unreadable: 0,
        device_id: &payload.device_id,
        masters: &masters,
        bridge_secret: &payload.bridge_secret,
        note_inventory: payload.note_inventory.as_ref().map_or(&[][..], |i| i.entries()),
        note_inventory_unreadable: payload.note_inventory_unreadable,
        redacted,
    })
    .unwrap()
}

#[cfg(feature = "std")]
#[test]
fn the_export_view_writes_the_payload_byte_for_byte() {
    use heartwood_common::backup::{encode_export, export_len, NoteInventory, NoteInventoryEntry};
    for per_master in [&[][..], &[0], &[1], &[32], &[5, 0, 7], &[11, 11, 11]] {
        let (mut payload, mut engine) = backup_export_payload(per_master);
        // An owner pairing's names are stripped on the way out, an
        // inventory and an unreadable count ride along.
        if let Some(slot) = per_master.first().filter(|&&n| n > 0).and_then(|_| engine.slots_mut(0).first_mut()) {
            slot.allowed_methods.push(heartwood_common::owner_pairing::OWNER_MARK.to_string());
            payload.masters[0].connection_slots = engine.exported_slots(0);
        }
        payload.note_inventory = Some(NoteInventory::Entries(vec![NoteInventoryEntry {
            id: "a1b2c3".into(),
            commitment: "11".repeat(32),
            state: "confirmed".into(),
            amount_msat: 21_000,
            host: "mint.example".into(),
            key_index: None,
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
        }]));
        payload.note_inventory_unreadable = 2;
        let whole = serde_json::to_vec(&payload).unwrap();
        assert_eq!(export_view_bytes(&payload, &engine, false), whole, "{per_master:?}");
        // Redacted: every slot secret zeroed, the length unchanged.
        let redacted = export_view_bytes(&payload, &engine, true);
        assert_eq!(redacted.len(), whole.len());
        if per_master.iter().sum::<usize>() > 1 {
            assert_ne!(redacted, whole);
            // The last pairing's: the fixture's first secret is all zeros.
            let last = per_master.iter().rposition(|&n| n > 0).unwrap() as u8;
            let secret = heartwood_common::hex::hex_encode(&engine.list_slots(last).last().unwrap().secret);
            assert!(core::str::from_utf8(&whole).unwrap().contains(&secret));
            assert!(!core::str::from_utf8(&redacted).unwrap().contains(&secret));
        }
        // The count before the card, slot by slot, is the length to the
        // byte while it fits, and past the frame once it cannot.
        let counted = export_len_of(&payload, &engine, true);
        if heartwood_common::backup::export_fits_one_frame(whole.len()) {
            assert_eq!(counted, whole.len(), "{per_master:?}");
        } else {
            assert!(counted <= whole.len() && !heartwood_common::backup::export_fits_one_frame(counted), "{per_master:?}");
        }
        // The encoder writes the same bytes into a buffer with room for the frame.
        if heartwood_common::backup::export_fits_one_frame(whole.len()) {
            let masters: Vec<_> = payload
                .masters
                .iter()
                .map(|m| heartwood_common::backup::ExportMaster {
                    personas: &[],
                    slot: m.slot,
                    label: &m.label,
                    mode: m.mode,
                    derivation_version: m.derivation_version,
                    pubkey: &m.pubkey,
                    table: engine.list_slots(m.slot),
                })
                .collect();
            let view = heartwood_common::backup::ExportView {
                stream_version: heartwood_common::backup_stream::STREAM_VERSION,
                personas_unreadable: 0,
                device_id: &payload.device_id,
                masters: &masters,
                bridge_secret: &payload.bridge_secret,
                note_inventory: payload.note_inventory.as_ref().unwrap().entries(),
                note_inventory_unreadable: 2,
                redacted: false,
            };
            let encoded = encode_export(&view, whole.len()).unwrap();
            assert_eq!(encoded.as_bytes(), &whole[..]);
            assert!(encoded.capacity() >= whole.len() + heartwood_common::types::FRAME_OVERHEAD);
        }
    }
}

#[test]
fn an_export_that_fits_still_fits_once_heartwoodd_stamps_it() {
    // The largest export the board sends, padded to the last byte the
    // margin allows, then read and written again as heartwoodd's import does
    // with a real `created_at` (the largest a u64 can be).
    use heartwood_common::backup::{export_fits_one_frame, BackupPayload, EXPORT_IMPORT_MARGIN};
    use heartwood_common::types::MAX_PAYLOAD_SIZE;
    let (mut payload, _) = backup_export_payload(&[11, 11, 11]);
    let len = serde_json::to_vec(&payload).unwrap().len();
    assert!(len < MAX_PAYLOAD_SIZE - EXPORT_IMPORT_MARGIN, "{len}");
    payload.masters[0].label.push_str(&"x".repeat(MAX_PAYLOAD_SIZE - EXPORT_IMPORT_MARGIN - len));
    let sent = serde_json::to_vec(&payload).unwrap();
    assert_eq!(sent.len(), MAX_PAYLOAD_SIZE - EXPORT_IMPORT_MARGIN);
    assert!(export_fits_one_frame(sent.len()));
    assert!(!export_fits_one_frame(sent.len() + 1));
    let mut imported: BackupPayload = serde_json::from_slice(&sent).unwrap();
    imported.created_at = u64::MAX;
    let back = serde_json::to_vec(&imported).unwrap();
    assert_eq!(back.len(), sent.len() + 19, "only the timestamp grew");
    assert!(back.len() <= MAX_PAYLOAD_SIZE);
}

#[test]
fn a_backup_past_sixteen_is_unreadable_to_the_cap_16_firmware() {
    // Every exported slot carries its grant snapshot, so it is written in
    // the extended (`g4`) shape, whose reader refuses an index at or past
    // the cap while it parses. Firmware with the cap of 16 therefore fails
    // to parse a backup holding any pairing at index 16 or more and answers
    // refusal code 1 (`Malformed`), before its count check (code 3) is
    // reached; this firmware reads it.
    let json = backup_export_json(&[17]);
    let v: serde_json::Value = serde_json::from_slice(&json).unwrap();
    let slots = v["masters"][0]["connection_slots"].as_array().unwrap();
    assert_eq!(slots.len(), 17);
    assert!(slots.iter().all(|s| s.get("g4").is_some()), "every exported slot is extended");
    let read: heartwood_common::backup::BackupPayload = serde_json::from_slice(&json).unwrap();
    assert!(!cap_16_reads(&read.masters[0].connection_slots));
    assert!(read.masters[0].connection_slots.iter().any(|s| s.slot_index == 16));
}

#[test]
fn a_backup_export_is_one_frame_which_holds_fewer_pairings_than_the_board() {
    // The export (and the import that sends it back) is one USB frame, at
    // most `MAX_PAYLOAD_SIZE` bytes, for every master's pairings in the JSON
    // codec. The firmware now refuses an export that does not fit with a
    // NACK naming it rather than sending nothing; this pins where that
    // starts, for typical pairings. A chunked backup is a wire change for
    // the owner to decide.
    use heartwood_common::types::MAX_PAYLOAD_SIZE;
    let one_32 = backup_export_len(&[32]);
    let three_50 = backup_export_len(&[17, 17, 16]);
    use heartwood_common::backup::export_fits_one_frame;
    let most = |masters: usize| {
        (0..=32).take_while(|&n| export_fits_one_frame(backup_export_len(&vec![n; masters]))).last().unwrap() * masters
    };
    let (one, three) = (most(1), most(3));
    println!(
        "backup export: 32 typical pairings on one master {one_32} B, 50 on three {three_50} B \
         (frame limit {MAX_PAYLOAD_SIZE}); fits: {one} on one master, {three} over three"
    );
    assert!(one_32 <= MAX_PAYLOAD_SIZE, "a full table on one master exports: {one_32}");
    assert!(three_50 > MAX_PAYLOAD_SIZE, "the family target does not: {three_50}");
    assert!((30..50).contains(&three), "{three}");
    assert!(export_fits_one_frame(one_32));
    assert!(!export_fits_one_frame(three_50));
}

#[test]
fn what_the_real_gate_admits_at_the_cap_of_32() {
    // The modelled T-Display (the plan's "room": 344 entries free for
    // pairing tables) and a tighter and a looser board, from empty, through
    // `try_persist_slots` and so the real growth gate. `--nocapture` prints it.
    let mut rows = Vec::new();
    for room in [150usize, 250, 344, 500] {
        let one = engine_fill(room, 1);
        let three = engine_fill(room, 3);
        println!(
            "room {room:>3}: 1 master {:?} ({:?}); 3 masters {:?} = {} ({:?})",
            one.0, one.1, three.0, three.0.iter().sum::<usize>(), three.1
        );
        rows.push((one, three));
    }
    // Every row ends in the cap or in `storage_full` (`NoRoom`), never in a
    // failed write.
    for (one, three) in &rows {
        assert!(matches!(one.1, None | Some(engine::SlotSaveError::NoRoom)), "{one:?}");
        assert_eq!(three.1, Some(engine::SlotSaveError::NoRoom), "{three:?}");
    }
    // One master on the modelled board (344) and above: the cap, 32.
    for (one, _) in &rows[2..] {
        assert_eq!((one.0[0], one.1), (32, None));
    }
    // Below it, storage: 11 at 150, about 23 at 250.
    assert!((9..=13).contains(&rows[0].0 .0[0]) && (20..=26).contains(&rows[1].0 .0[0]), "{rows:?}");
    // Three masters on the modelled board: about 50, split evenly, ended by
    // storage with every table well under the cap.
    let three = &rows[2].1 .0;
    let total: usize = three.iter().sum();
    assert!((45..=55).contains(&total), "three masters at 344: {three:?}");
    assert!(three.iter().all(|&n| n < 32));
}

#[test]
fn a_migration_with_no_room_beside_the_json_writes_nothing_and_retries_next_boot() {
    // In place only: never erased first, so never neither table.
    let (mut nvs, json) = the_board_on_json();
    nvs.backend.limit_headroom(10);
    let engine = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(engine.storage_ready(0), "a format migration never quarantines");
    assert!(tables_identical(engine.list_slots(0), &json_slots(&json)));
    assert_eq!(stored_table(&nvs), json);
    assert!(!nvs::write_blocked(CONNSLOTS_0));
    nvs.backend.limit_headroom(BOARD_AVAILABLE);
    let engine = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(engine.storage_ready(0));
    assert!(pairing_record::is_record(&stored_table(&nvs)));
}

#[test]
fn a_migration_whose_write_fails_keeps_the_json_and_is_not_repeated_this_boot() {
    let (mut nvs, json) = the_board_on_json();
    nvs.backend.fail_once(NvsOp::SetBlob, CONNSLOTS_0, FaultKind::WriteFailBeforeCommit);
    let mut engine = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(engine.storage_ready(0));
    assert!(tables_identical(engine.list_slots(0), &json_slots(&json)));
    assert_eq!(stored_table(&nvs), json);
    assert!(nvs::write_blocked(CONNSLOTS_0), "several chunks: not written again this boot");
    assert!(engine.restart_needed(0));
    // Nothing writes the key again in this boot, a change included.
    assert!(engine.update_slot(0, 1, Some("renamed".into()), None, None, None));
    assert!(!engine.persist_slots(&mut nvs, 0));
    assert_eq!(stored_table(&nvs), json);
    restart();
    let engine = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(engine.storage_ready(0));
    assert!(pairing_record::is_record(&stored_table(&nvs)));
    assert!(tables_identical(engine.list_slots(0), &json_slots(&json)));
}

#[test]
fn a_record_that_does_not_read_back_is_replaced_by_the_json_again() {
    let (mut nvs, json) = the_board_on_json();
    // The loader's read, then the migration's read-back, damaged.
    nvs.backend.corrupt_read_after(CONNSLOTS_0, 1);
    let engine = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(engine.storage_ready(0));
    assert!(tables_identical(engine.list_slots(0), &json_slots(&json)));
    assert_eq!(stored_table(&nvs), json, "the JSON is put back");
    let engine = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(engine.storage_ready(0));
    assert!(pairing_record::is_record(&stored_table(&nvs)));
}

#[test]
fn a_legacy_credential_that_cannot_be_removed_holds_the_migration_back() {
    let (mut nvs, json) = the_board_on_json();
    nvs.backend.seed(MASTER_0_CONN, &legacy_secret_bytes(0x5E));
    nvs.backend.fail_once(NvsOp::Remove, MASTER_0_CONN, FaultKind::RemoveFail);
    let engine = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(engine.storage_ready(0));
    assert!(tables_identical(engine.list_slots(0), &json_slots(&json)));
    assert_eq!(stored_table(&nvs), json);
    assert!(nvs.backend.contains(MASTER_0_CONN));
    let engine = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(engine.storage_ready(0));
    assert!(pairing_record::is_record(&stored_table(&nvs)));
    assert!(!nvs.backend.contains(MASTER_0_CONN), "removed first");
}

#[test]
fn a_table_the_grants_migration_changes_still_quarantines_when_it_cannot_be_saved() {
    // RAM differs from flash here (a legacy slot gains its snapshot), so a
    // failed save is not a format retry: the identity is quarantined, as the
    // client-grants migration always required.
    let mut nvs = EspNvs::new();
    nvs.backend.seed(CONNSLOTS_0, legacy_slot_json(0x5C).as_bytes());
    nvs.backend.fail_once(NvsOp::SetBlob, CONNSLOTS_0, FaultKind::WriteFailBeforeCommit);
    let engine = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(!engine.storage_ready(0));
    // Saved, it is a record.
    restart();
    let mut nvs = EspNvs::new();
    nvs.backend.seed(CONNSLOTS_0, legacy_slot_json(0x5C).as_bytes());
    let engine = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(engine.storage_ready(0));
    let record = pairing_record::decode(&stored_table(&nvs)).unwrap();
    assert!(tables_identical(&record, engine.list_slots(0)));
    assert!(record[0].client_grants.is_some());
}

#[test]
fn an_unreadable_record_quarantines_and_never_resurrects_the_legacy_pairing() {
    let (nvs, _) = the_migrated_board();
    let mut damaged = stored_table(&nvs);
    let mid = damaged.len() / 2;
    damaged[mid] ^= 0x20;
    let mut nvs = EspNvs::new();
    nvs.backend.seed(CONNSLOTS_0, &damaged);
    nvs.backend.seed(MASTER_0_CONN, &legacy_secret_bytes(0x5E));
    let engine = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(!engine.storage_ready(0));
    assert!(engine.list_slots(0).is_empty());
    let legacy_reads = nvs.backend.take_log().iter().filter(|(k, op)| k == MASTER_0_CONN && *op == NvsOp::GetBlob).count();
    assert_eq!(legacy_reads, 0);
    assert_eq!(stored_table(&nvs), damaged, "nothing rewritten");
}

#[test]
fn a_table_the_record_cannot_hold_is_still_saved_as_json() {
    // A client key listed twice is valid (the union dedups) but has no
    // record encoding: the save writes JSON, as before, and it loads.
    let mut nvs = EspNvs::new();
    let mut engine = PolicyEngine::new();
    let slot = engine.create_slot(0, "twice".into(), secret_hex(0x21)).unwrap();
    assert!(engine.assign_pubkey_to_slot(0, slot, pubkey_hex(0x61)));
    engine.slots_mut(0)[0].authorized_pubkeys.push(crate::policy::key_of(&pubkey_hex(0x61)));
    assert!(engine.persist_slots(&mut nvs, 0));
    let stored = stored_table(&nvs);
    assert!(!pairing_record::is_record(&stored));
    let reloaded = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(reloaded.storage_ready(0));
    assert!(tables_identical(reloaded.list_slots(0), engine.list_slots(0)));
    assert_eq!(stored_table(&nvs), stored, "and is not migrated");
}

/// Firmware from 0.18.0-beta.13 (`ce6bf30`) up to the compact record loads
/// `connslots_N` this way: its branch on the table and on `master_N_conn`,
/// copied here by hand from `load_from_nvs` at `fd790af` (a frozen copy, not
/// the shipped binary), with the same JSON reader (`slot_codec`,
/// unchanged). `None` is a quarantined identity; `Some` the slots it serves.
fn pre_record_loader(nvs: &EspNvs<NvsDefault>) -> Option<Vec<ConnectSlot>> {
    match nvs.blob_len(CONNSLOTS_0) {
        Ok(Some(len)) if len <= 64 * 1024 => {
            let mut buf = vec![0u8; len];
            match nvs.get_blob(CONNSLOTS_0, &mut buf) {
                Ok(Some(data)) => serde_json::from_slice::<Vec<ConnectSlot>>(data).ok(),
                _ => None,
            }
        }
        Ok(Some(_)) | Err(_) => None,
        Ok(None) => {
            let mut secret = [0u8; 32];
            match nvs.get_blob(MASTER_0_CONN, &mut secret) {
                Ok(Some(bytes)) if bytes.len() == 32 => {
                    Some(vec![ConnectSlot {
                        slot_index: 0,
                        label: "default".into(),
                        secret: bytes.try_into().expect("read as 32 bytes"),
                        current_pubkey: None,
                        allowed_methods: CONNECT_SAFE_METHODS.iter().map(|s| s.to_string()).collect(),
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
                    }])
                }
                Ok(None) => Some(Vec::new()),
                _ => None,
            }
        }
    }
}

#[test]
fn older_firmware_quarantines_a_record_and_the_pairings_return_on_upgrade() {
    // A downgrade to beta.13 or later: the identity serves no pairing (fail
    // closed), the legacy credential is not even read, and nothing is
    // rewritten, since a quarantined identity's table is never written. The
    // empty record is quarantined too, where `[]` loaded as no pairings.
    // Back on this firmware every pairing is there. (Beta.12 and older read
    // a record as no table: see `pre_quarantine_loader` and
    // `a_record_is_never_written_beside_the_legacy_credential`.)
    let (nvs, engine) = the_migrated_board();
    let want = engine.list_slots(0).to_vec();
    let record = stored_table(&nvs);
    for table in [record, pairing_record::empty_table().to_vec()] {
        let mut nvs = EspNvs::new();
        nvs.backend.seed(CONNSLOTS_0, &table);
        nvs.backend.seed(MASTER_0_CONN, &legacy_secret_bytes(0x5E));
        assert!(pre_record_loader(&nvs).is_none(), "quarantined, not a default pairing");
        let reads = nvs.backend.take_log();
        assert!(!reads.iter().any(|(k, _)| k == MASTER_0_CONN), "the legacy credential is not read");
        let upgraded = PolicyEngine::load_from_nvs(&mut nvs, 1);
        assert!(upgraded.storage_ready(0));
        if table.len() > 7 {
            assert!(tables_identical(upgraded.list_slots(0), &want));
        } else {
            assert!(upgraded.list_slots(0).is_empty());
        }
    }
    // The frozen loader is the real one: it reads beta.38's JSON, and
    // absence still brings the legacy pairing back.
    let (nvs, json) = the_board_on_json();
    assert!(tables_identical(&pre_record_loader(&nvs).unwrap(), &json_slots(&json)));
    let bare = EspNvs::new();
    bare.backend.seed(MASTER_0_CONN, &legacy_secret_bytes(0x5E));
    assert_eq!(pre_record_loader(&bare).unwrap()[0].label, "default");
    // Beta.12 and older: a record is no table, so the pairings are not
    // served, and with no credential beside it (this firmware never writes
    // one there) nothing is rebuilt either.
    let (nvs, _) = the_migrated_board();
    assert!(!nvs.backend.contains(MASTER_0_CONN));
    assert!(pre_quarantine_loader(&nvs).is_empty());
    assert_eq!(pre_quarantine_loader(&bare)[0].label, "default", "the frozen loader is the real one");
}

/// Firmware up to 0.18.0-beta.12, before the quarantine (`ce6bf30^`),
/// copied by hand from its `load_from_nvs`: a table that does not parse
/// falls through to the legacy path, which rebuilds an auto-approving
/// default pairing from any `master_N_conn` (its read buffer is 128 bytes,
/// so any length is accepted); with no credential it serves no pairings.
/// Returns the slots it serves for master 0.
fn pre_quarantine_loader(nvs: &EspNvs<NvsDefault>) -> Vec<ConnectSlot> {
    let len = nvs.blob_len(CONNSLOTS_0).ok().flatten().map_or(8192, |len| len.min(64 * 1024));
    let mut buf = vec![0u8; len];
    if let Ok(Some(data)) = nvs.get_blob(CONNSLOTS_0, &mut buf) {
        if let Ok(slots) = serde_json::from_slice::<Vec<ConnectSlot>>(data) {
            return slots;
        }
    }
    let mut secret = [0u8; 128];
    match nvs.get_blob(MASTER_0_CONN, &mut secret) {
        Ok(Some(bytes)) => vec![ConnectSlot {
            slot_index: 0,
            label: "default".into(),
            // It took a credential of any length; a slot now holds 32
            // bytes, and every test here seeds 32.
            secret: bytes.try_into().expect("a 32-byte credential"),
            current_pubkey: None,
            allowed_methods: CONNECT_SAFE_METHODS.iter().map(|s| s.to_string()).collect(),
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
        }],
        _ => Vec::new(),
    }
}

/// What flash may hold once this firmware has written: a record only with
/// `master_0_conn` proven gone, so even beta.12's loader, which reads a
/// record as no table, can rebuild no pairing from the credential.
fn assert_no_record_beside_the_credential(nvs: &EspNvs<NvsDefault>, when: &str) {
    let record = nvs.backend.get(CONNSLOTS_0).is_some_and(|t| pairing_record::is_record(&t));
    assert!(!(record && nvs.backend.contains(MASTER_0_CONN)), "{when}: a record beside master_0_conn");
    if record {
        assert!(pre_quarantine_loader(nvs).is_empty(), "{when}: beta.12 serves nothing from a record");
    }
}

/// The cap of 16 as every firmware before phase C applied it, copied by
/// hand from `5a2d03b`: the record decoder refuses a count over 16
/// (`TooManySlots`) and a slot index of 16 or more (`SlotIndex`), the JSON
/// reader an extended slot's index of 16 or more, and `validate_slot_table`,
/// which every load runs, more than 16 slots and (through `validate_slot`)
/// any index of 16 or more. Nothing else either reader checks moved with the
/// cap, so the current decoder stands in for the rest of the old one.
fn cap_16_reads(slots: &[ConnectSlot]) -> bool {
    slots.len() <= 16 && slots.iter().all(|s| s.slot_index < 16)
}

/// 0.18.0-beta.42 (`e87f56b`: the compact record, the cap of 16) and
/// `5a2d03b` loading `connslots_0`, copied by hand from `load_from_nvs`: a
/// present table that does not read is quarantined and the legacy credential
/// is never read; an absent one takes the legacy path, which is unchanged
/// from `pre_record_loader`. `None` is a quarantined identity.
fn cap_16_loader(nvs: &EspNvs<NvsDefault>) -> Option<Vec<ConnectSlot>> {
    match nvs.blob_len(CONNSLOTS_0) {
        Ok(Some(len)) if len <= 64 * 1024 => {
            let mut buf = vec![0u8; len];
            match nvs.get_blob(CONNSLOTS_0, &mut buf) {
                Ok(Some(data)) => pairing_record::decode_stored(data)
                    .ok()
                    .map(|(slots, _)| slots)
                    .filter(|slots| cap_16_reads(slots)),
                _ => None,
            }
        }
        Ok(Some(_)) | Err(_) => None,
        Ok(None) => pre_record_loader(nvs),
    }
}

#[test]
fn the_cap_16_firmware_quarantines_a_table_past_sixteen_and_the_pairings_return_on_upgrade() {
    restart();
    let mut nvs = EspNvs::new();
    let mut engine = PolicyEngine::new();
    for i in 0..16 {
        add_typical_pairing(&mut engine, i);
    }
    assert!(engine.persist_slots(&mut nvs, 0));
    // Sixteen at indices 0 to 15: the same version 1 record beta.42 writes,
    // so a downgrade serves every pairing.
    let sixteen = stored_table(&nvs);
    assert_eq!(&sixteen[..3], &[pairing_record::MAGIC, 1, 16]);
    assert_eq!(pairing_record::VERSION, 1, "the cap moved without a version bump");
    assert!(tables_identical(&cap_16_loader(&nvs).unwrap(), engine.list_slots(0)));

    // The seventeenth: quarantined on the old firmware, the legacy
    // credential beside it not even read, and back on re-upgrade.
    add_typical_pairing(&mut engine, 16);
    assert_eq!(engine.try_persist_slots(&mut nvs, 0), Ok(()));
    let seventeen = stored_table(&nvs);
    let downgraded = |table: &[u8]| {
        let nvs = EspNvs::new();
        nvs.backend.seed(CONNSLOTS_0, table);
        nvs.backend.seed(MASTER_0_CONN, &legacy_secret_bytes(0x5E));
        let read = cap_16_loader(&nvs);
        let log = nvs.backend.take_log();
        assert!(!log.iter().any(|(k, _)| k == MASTER_0_CONN), "the legacy credential is not read");
        read
    };
    assert!(downgraded(&seventeen).is_none(), "seventeen pairings: quarantined");
    let mut upgraded_nvs = EspNvs::new();
    upgraded_nvs.backend.seed(CONNSLOTS_0, &seventeen);
    let upgraded = PolicyEngine::load_from_nvs(&mut upgraded_nvs, 1);
    assert!(upgraded.storage_ready(0));
    assert!(tables_identical(upgraded.list_slots(0), engine.list_slots(0)));
    assert_eq!(stored_table(&upgraded_nvs), seventeen, "nothing rewritten");

    // Revoking down to sixteen is not enough: a pairing still holds index
    // 16. A new pairing would fill the hole (lowest free index first) and
    // take the count back to seventeen.
    assert!(engine.revoke_slot(0, 3));
    assert_eq!(engine.try_persist_slots(&mut nvs, 0), Ok(()));
    assert_eq!(engine.list_slots(0).len(), 16);
    assert!(downgraded(&stored_table(&nvs)).is_none(), "sixteen, one at index 16: quarantined");
    // Only once every index is under 16 does the old firmware read it.
    assert!(engine.revoke_slot(0, 16));
    assert_eq!(engine.try_persist_slots(&mut nvs, 0), Ok(()));
    assert!(tables_identical(&downgraded(&stored_table(&nvs)).unwrap(), engine.list_slots(0)));

    // A table still stored as JSON (beside the legacy credential, or one the
    // record cannot hold) is refused by the same rule.
    add_typical_pairing(&mut engine, 3);
    add_typical_pairing(&mut engine, 16);
    let json = serde_json::to_vec(engine.list_slots(0)).unwrap();
    assert!(!pairing_record::is_record(&json));
    assert!(downgraded(&json).is_none(), "seventeen as JSON: quarantined");
}

#[test]
fn a_record_is_never_written_beside_the_legacy_credential() {
    // A board that has `master_0_conn` and no table yet: the first boot
    // rebuilds its default pairing and saves it as JSON, keeping the
    // credential (removing it first would lose both on a failed write). The
    // next save, beside a present table, removes the credential and writes a
    // record; while removal fails, it stays JSON.
    for remove_fails in [false, true] {
        let mut nvs = EspNvs::new();
        nvs.backend.seed(MASTER_0_CONN, &legacy_secret_bytes(0x5E));
        let mut engine = PolicyEngine::load_from_nvs(&mut nvs, 1);
        assert!(engine.storage_ready(0));
        assert_eq!(engine.list_slots(0)[0].label, "default");
        assert!(!pairing_record::is_record(&stored_table(&nvs)), "first save: JSON beside the credential");
        assert!(nvs.backend.contains(MASTER_0_CONN));
        assert_no_record_beside_the_credential(&nvs, "first boot");
        // Beta.12 reads that JSON: the same pairing, nothing more.
        assert_eq!(pre_quarantine_loader(&nvs).len(), 1);

        if remove_fails {
            nvs.backend.fail_once(NvsOp::Remove, MASTER_0_CONN, FaultKind::RemoveFail);
        }
        engine.create_slot(0, "second app".into(), secret_hex(0x21)).unwrap();
        assert!(engine.persist_slots(&mut nvs, 0));
        assert_no_record_beside_the_credential(&nvs, "a save");
        assert_eq!(pairing_record::is_record(&stored_table(&nvs)), !remove_fails);
        assert_eq!(nvs.backend.contains(MASTER_0_CONN), remove_fails);

        // The next boot: a JSON table is migrated once the credential goes.
        restart();
        let reloaded = PolicyEngine::load_from_nvs(&mut nvs, 1);
        assert!(reloaded.storage_ready(0));
        assert!(tables_identical(reloaded.list_slots(0), engine.list_slots(0)));
        assert!(pairing_record::is_record(&stored_table(&nvs)));
        assert!(!nvs.backend.contains(MASTER_0_CONN));
        assert_no_record_beside_the_credential(&nvs, "second boot");
    }
}

#[test]
fn backup_recovery_writes_a_record_only_once_the_credential_is_gone() {
    for remove_fails in [false, true] {
        let mut nvs = EspNvs::new();
        nvs.backend.seed(CONNSLOTS_0, b"corrupt");
        nvs.backend.seed(MASTER_0_CONN, &legacy_secret_bytes(9));
        let mut engine = PolicyEngine::load_from_nvs(&mut nvs, 1);
        assert!(!engine.storage_ready(0));
        if remove_fails {
            nvs.backend.fail_once(NvsOp::Remove, MASTER_0_CONN, FaultKind::RemoveFail);
        }
        assert!(engine.recover_pairings_for_backup_restore(&mut nvs, 0));
        let stored = stored_table(&nvs);
        if remove_fails {
            assert_eq!(stored, b"[]");
        } else {
            assert_eq!(stored, pairing_record::empty_table());
        }
        assert_no_record_beside_the_credential(&nvs, "backup recovery");
    }
}

/// A boot of master 0 must never rebuild the pre-migration credential's
/// default pairing (label `default`, built from `master_0_conn`, auto-approving)
/// for a table that was being emptied or rewritten.
fn assert_no_default_pairing(engine: &PolicyEngine, when: &str) {
    let legacy = crate::policy::key_of(&secret_hex(0x5E));
    for slot in engine.list_slots(0) {
        assert!(slot.label != "default", "{when}: a default pairing was synthesised");
        assert!(!(slot.secret == legacy && slot.auto_approve), "{when}: the credential's pairing came back");
    }
}

/// A table that does not decode, as large as a few pairings are, so erasing it
/// frees room for the credential's default pairing to be saved again.
fn damaged_table() -> Vec<u8> {
    vec![0xAB; 3000]
}

/// A quarantined table beside the pre-migration credential, as backup
/// recovery finds it, on a partition with `headroom` entries free (`None`:
/// unlimited). `remove_fails` makes the credential's removal fail, the one
/// way it is still on flash when the empty table is written.
fn quarantined_beside_the_credential(headroom: Option<usize>, remove_fails: bool) -> (EspNvs<NvsDefault>, PolicyEngine) {
    let mut nvs = EspNvs::new();
    nvs.backend.seed(CONNSLOTS_0, &damaged_table());
    nvs.backend.seed(MASTER_0_CONN, &legacy_secret_bytes(0x5E));
    let engine = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(!engine.storage_ready(0));
    if let Some(headroom) = headroom {
        nvs.backend.limit_headroom(headroom);
    }
    if remove_fails {
        nvs.backend.fail_once(NvsOp::Remove, MASTER_0_CONN, FaultKind::RemoveFail);
    }
    (nvs, engine)
}

#[test]
fn a_cut_anywhere_in_backup_recovery_never_brings_back_the_legacy_pairing() {
    use heartwood_common::nvs_budget::blob_entries;
    // Room for the empty table beside the old one, one entry short of it, and
    // none at all (where an erase-first rewrite was the only way in).
    let need = blob_entries(pairing_record::empty_table().len().max(2));
    for headroom in [None, Some(0), Some(need - 1), Some(need), Some(need + 20)] {
        for remove_fails in [true, false] {
            for cut in 0..=6 {
                let when = format!("headroom {headroom:?}, remove fails {remove_fails}, cut {cut}");
                let (mut nvs, mut engine) = quarantined_beside_the_credential(headroom, remove_fails);
                nvs.backend.cut_after_writes(cut);
                let recovered = engine.recover_pairings_for_backup_restore(&mut nvs, 0);
                nvs.backend.restore_power();
                restart();
                for boot in 0..2 {
                    let reloaded = PolicyEngine::load_from_nvs(&mut nvs, 1);
                    assert_no_default_pairing(&reloaded, &format!("{when}, boot {boot}"));
                    if recovered && boot == 0 {
                        assert!(reloaded.storage_ready(0), "{when}: recovered, so the empty table reads");
                        assert!(reloaded.list_slots(0).is_empty(), "{when}");
                    }
                }
                if !recovered {
                    // A refused recovery leaves the table it found.
                    assert!(nvs.backend.contains(CONNSLOTS_0), "{when}: the table was erased");
                }
                assert!(!engine.storage_ready(0) || recovered, "{when}");
            }
        }
    }
}

#[test]
fn backup_recovery_with_no_room_beside_the_old_table_fails_and_changes_nothing() {
    for remove_fails in [false, true] {
        let (mut nvs, mut engine) = quarantined_beside_the_credential(Some(0), remove_fails);
        assert!(!engine.recover_pairings_for_backup_restore(&mut nvs, 0));
        assert!(!engine.storage_ready(0), "still quarantined, so the restore refuses");
        assert_eq!(stored_table(&nvs), damaged_table(), "remove fails {remove_fails}: the old table is untouched");
        // Every retry in the same boot, and the next boot, find the same.
        assert!(!engine.recover_pairings_for_backup_restore(&mut nvs, 0));
        assert_eq!(stored_table(&nvs), damaged_table());
        restart();
        let reloaded = PolicyEngine::load_from_nvs(&mut nvs, 1);
        assert!(!reloaded.storage_ready(0));
        assert_no_default_pairing(&reloaded, "after the refusal");
    }
}

#[test]
fn a_save_beside_the_credential_on_a_full_partition_never_erases_the_table() {
    // The other connslots rewrite that can meet the credential: when its
    // removal fails the save goes in place only, so a cut or a refusal leaves
    // the old table, never an absent one with the credential beside it.
    for headroom in [0, BENCH_HEADROOM] {
        for cut in 0..=6 {
            let (mut nvs, mut engine) = full_table(8);
            nvs.backend.limit_headroom(headroom);
            nvs.backend.fail_once(NvsOp::Remove, MASTER_0_CONN, FaultKind::RemoveFail);
            assert!(engine.revoke_slot(0, 3));
            nvs.backend.cut_after_writes(cut);
            let _ = engine.persist_revocation(&mut nvs, 0);
            nvs.backend.restore_power();
            restart();
            assert!(nvs.backend.contains(CONNSLOTS_0), "headroom {headroom}, cut {cut}: the table was erased");
            let reloaded = PolicyEngine::load_from_nvs(&mut nvs, 1);
            assert!(reloaded.storage_ready(0), "headroom {headroom}, cut {cut}");
            assert!(reloaded.list_slots(0).iter().all(|s| s.label != "default"), "headroom {headroom}, cut {cut}");
        }
    }
}

/// Run one boot cut after `cut` writes, then a clean boot; check that both
/// serve `want` (or the first quarantined, where `first_may_quarantine`),
/// that flash holds one readable table, never a resurrected legacy pairing,
/// and that the clean boot finishes on a record. True once `cut` is past the
/// last write the migration makes.
fn cut_boot(seed: &dyn Fn(&EspNvs<NvsDefault>), want: &[ConnectSlot], cut: usize, first_may_quarantine: bool) -> bool {
    let mut nvs = EspNvs::new();
    seed(&nvs);
    restart();
    nvs.backend.cut_after_writes(cut);
    let first = PolicyEngine::load_from_nvs(&mut nvs, 1);
    let made = writes_in(&nvs.backend.take_log());
    if first.storage_ready(0) {
        assert!(tables_identical(first.list_slots(0), want), "cut {cut}: first boot");
    } else {
        assert!(first_may_quarantine, "cut {cut}: a format migration never quarantines");
        assert!(first.list_slots(0).is_empty());
    }
    nvs.backend.restore_power();
    restart();
    let stored = stored_table(&nvs);
    let (on_flash, _) = pairing_record::decode_stored(&stored).unwrap_or_else(|e| panic!("cut {cut}: {e:?}"));
    let mut on_flash = on_flash;
    heartwood_common::policy::migrate_client_grants(&mut on_flash).unwrap();
    assert!(tables_identical(&on_flash, want), "cut {cut}: flash holds the old table or the new one");
    let second = PolicyEngine::load_from_nvs(&mut nvs, 1);
    assert!(second.storage_ready(0), "cut {cut}");
    assert!(tables_identical(second.list_slots(0), want), "cut {cut}: second boot");
    let legacy = crate::policy::key_of(&secret_hex(0x5E));
    assert!(!second.list_slots(0).iter().any(|s| s.secret == legacy), "cut {cut}: no legacy pairing");
    assert!(pairing_record::is_record(&stored_table(&nvs)), "cut {cut}: migrated by the clean boot");
    cut > made
}

#[test]
fn a_cut_anywhere_in_the_format_migration_leaves_one_valid_table() {
    let (_, json) = the_board_on_json();
    let want = json_slots(&json);
    for legacy in [false, true] {
        let seed = |nvs: &EspNvs<NvsDefault>| {
            nvs.backend.seed(CONNSLOTS_0, &json);
            if legacy {
                nvs.backend.seed(MASTER_0_CONN, &legacy_secret_bytes(0x5E));
            }
            nvs.backend.limit_headroom(BOARD_AVAILABLE);
        };
        let mut cut = 0;
        while !cut_boot(&seed, &want, cut, false) {
            cut += 1;
        }
        assert_eq!(cut, if legacy { 3 } else { 2 }, "every write was cut once");
    }
}

#[test]
fn a_cut_anywhere_in_the_grants_migration_leaves_one_valid_table() {
    // A legacy JSON table (no snapshots) with its pre-migration credential
    // and policy key: the repair path, written in place while there is
    // room. A cut before the record lands quarantines that boot (as the
    // grants migration always has); the next boot finds the JSON again.
    let json = legacy_slot_json(0x5D);
    let mut want = json_slots(json.as_bytes());
    heartwood_common::policy::migrate_client_grants(&mut want).unwrap();
    let seed = |nvs: &EspNvs<NvsDefault>| {
        nvs.backend.seed(CONNSLOTS_0, json.as_bytes());
        nvs.backend.seed(MASTER_0_CONN, &legacy_secret_bytes(0x5E));
        nvs.backend.seed(POLICY_0, b"stale-policy-blob");
        nvs.backend.limit_headroom(BOARD_AVAILABLE);
    };
    let mut cut = 0;
    while !cut_boot(&seed, &want, cut, true) {
        cut += 1;
    }
    assert!(cut >= 3);
}

// --- sizes -----------------------------------------------------------------------

const SIZE_LABELS: [&str; 6] = ["nostrudel desktop", "Amethyst phone", "Coracle", "Primal web", "signet-app", "Wordle clone"];

/// A pairing as the measurement in the plan made one: bound key(s), signing
/// approved after the first press, `grants` identity grants.
fn add_app(engine: &mut PolicyEngine, i: usize, keys: usize, grants: u8, next_key: &mut u32) {
    let slot = engine.create_slot(0, SIZE_LABELS[i % SIZE_LABELS.len()].to_string(), secret_hex(0xA0 + i as u8)).unwrap();
    let mut last = String::new();
    for _ in 0..keys {
        *next_key += 1;
        let mut b = [0x5au8; 32];
        b[..4].copy_from_slice(&next_key.to_be_bytes());
        last = heartwood_common::hex::hex_encode(&b);
        assert!(engine.assign_pubkey_to_slot(0, slot, last.clone()));
    }
    assert!(engine.upgrade_to_signing(0, slot));
    for g in 0..grants {
        engine.record_identity(0, Ok(last.as_str()), &[0x80 + g; 32]);
    }
}

/// Pairings that land, round robin over `masters`, before the first refusal
/// by the real growth gate, in `room` entries shared by the tables, each
/// table `table(n)` bytes for `n` pairings.
fn fill(room: usize, masters: usize, cap: usize, table: &dyn Fn(usize) -> usize) -> usize {
    use heartwood_common::nvs_budget::{growth_allowed, stored_entries_min};
    let mut n = vec![0usize; masters];
    loop {
        let mut progressed = false;
        for m in 0..masters {
            if n[m] >= cap {
                continue;
            }
            let stored: usize = n.iter().filter(|&&c| c > 0).map(|&c| stored_entries_min(table(c))).sum();
            let Some(avail) = room.checked_sub(stored) else { return n.iter().sum() };
            let old = (n[m] > 0).then(|| table(n[m]));
            let new = table(n[m] + 1);
            let largest = n
                .iter()
                .enumerate()
                .map(|(j, &c)| if j == m { new } else if c > 0 { table(c) } else { 0 })
                .max()
                .unwrap();
            if !growth_allowed(avail, old, new, largest) {
                return n.iter().sum();
            }
            n[m] += 1;
            progressed = true;
        }
        if !progressed {
            return n.iter().sum();
        }
    }
}

#[test]
fn record_sizes_and_capacity_with_the_real_codec() {
    // Bytes per pairing as stored, for the shapes the plan measured, and how
    // many typical pairings the real growth gate admits from empty. Bounds
    // are loose on purpose: they catch a codec that grows, not a byte.
    // `--nocapture` prints the table.
    let shape = |keys: usize, grants: u8| {
        let mut e = PolicyEngine::new();
        add_app(&mut e, 0, keys, grants, &mut 0);
        e.list_slots(0).to_vec()
    };
    let mut strict = PolicyEngine::new();
    let policy = heartwood_common::policy::ExactSlotPolicy {
        allowed_methods: ["get_public_key", "sign_event", "nip44_encrypt", "nip44_decrypt"].iter().map(|s| s.to_string()).collect(),
        allowed_kinds: vec![0, 1, 3, 6, 7, 9734, 10002, 30023],
        auto_approve: true,
        signing_approved: true,
        escalate: false,
        petition_on_deny: false,
        audit_child_wrap: false,
        guardian_notice_wrap: false,
        bound_identity: Some(pubkey_hex(0x33)),
    };
    let s = strict.create_slot_with_exact_policy(0, "site link 00".into(), secret_hex(0xA0), policy).unwrap();
    assert!(strict.assign_pubkey_to_slot(0, s, pubkey_hex(0x34)));
    let shapes: [(&str, Vec<ConnectSlot>, core::ops::RangeInclusive<usize>); 5] = [
        ("typical app: 1 key, signing, 1 identity grant", shape(1, 1), 120..=170),
        ("re-paired app: 4 keys, 1 grant", shape(4, 1), 210..=270),
        ("app signing as 3 identities: 1 key, 3 grants", shape(1, 3), 180..=240),
        ("strict v2 / site link: 8 kinds, bound", strict.list_slots(0).to_vec(), 130..=190),
        ("worst: 8 keys, 16 grants", shape(8, 16), 840..=920),
    ];
    println!("\n{:<48} {:>6} {:>7} {:>6}", "shape", "JSON", "record", "ratio");
    for (name, slots, bounds) in &shapes {
        let json = serde_json::to_vec(slots).unwrap().len() - 2;
        let record = record_len(slots) - 7;
        println!("{name:<48} {json:>6} {record:>7} {:>5.1}x", json as f64 / record as f64);
        assert!(bounds.contains(&record), "{name}: {record} bytes");
        assert!(json >= 3 * record, "{name}: {json} against {record}");
    }

    // Tables of n typical pairings, measured up to the cap of 32;
    // extrapolated past it for "what storage alone allows".
    let cap = usize::from(heartwood_common::policy::MAX_CONNECT_SLOTS);
    assert_eq!(cap, 32);
    let mut e = PolicyEngine::new();
    let mut key = 0;
    let mut sizes = vec![pairing_record::empty_table().len()];
    for i in 0..cap {
        add_app(&mut e, i, 1, 1, &mut key);
        sizes.push(record_len(e.list_slots(0)));
    }
    let per = (sizes[cap] - sizes[0]) as f64 / cap as f64;
    let table = |n: usize| if n <= cap { sizes[n] } else { sizes[0] + (per * n as f64).ceil() as usize };
    println!(
        "six typical apps: {} bytes; sixteen: {} bytes; 32: {} bytes ({per:.0} per pairing)",
        sizes[6], sizes[16], sizes[32]
    );
    println!("{:>6} | {:>8} {:>8} | {:>8} {:>8} | {:>9} {:>9}", "room", "1 id/16", "3 ids/16", "1 id/32", "3 ids/32", "uncapped", "uncapped");
    let mut rows = Vec::new();
    for room in [150usize, 250, 344, 500, 1000] {
        let row = (
            fill(room, 1, 16, &table),
            fill(room, 3, 16, &table),
            fill(room, 1, cap, &table),
            fill(room, 3, cap, &table),
            fill(room, 1, 255, &table),
            fill(room, 3, 255, &table),
        );
        println!(
            "{room:>6} | {:>8} {:>8} | {:>8} {:>8} | {:>9} {:>9}",
            row.0, row.1, row.2, row.3, row.4, row.5
        );
        rows.push(row);
    }
    // The plan's sizing under the old cap: 11/16 at 150, the cap of 16 for
    // one identity from 250, 33 for three at 250, 48 (the cap) at 344 and 500.
    assert!((9..=13).contains(&rows[0].0) && (13..=19).contains(&rows[0].1), "{:?}", rows[0]);
    assert!(rows[1].0 == 16 && (28..=38).contains(&rows[1].1), "{:?}", rows[1]);
    assert!(rows[2].0 == 16 && rows[2].1 >= 44, "{:?}", rows[2]);
    assert!(rows[3].0 == 16 && rows[3].1 == 48, "{:?}", rows[3]);
    // Under the cap of 32 storage binds first wherever it bound before the
    // cap did; the cap only ever lifts a count, never lowers one.
    for row in &rows {
        assert!(row.2 >= row.0 && row.3 >= row.1, "{row:?}");
        assert!(row.2 <= row.4 && row.3 <= row.5, "{row:?}");
    }
    assert!((28..=40).contains(&rows[2].4) && (42..=58).contains(&rows[2].5), "uncapped at 344: {:?}", rows[2]);
}

// ---------------------------------------------------------------------------
// The restore apply (`PolicyEngine::apply_backup_restore`), shared by the
// one-frame import (0x52) and the record stream (0x6B to 0x6E)
// ---------------------------------------------------------------------------

use engine::BackupApply;

fn master_key(m: u8) -> [u8; 32] {
    [0xA0 + m; 32]
}

/// A restore plan as the import paths make it: `per_master` typical
/// pairings exported from a donor board, through the real staging and
/// checks (`stage_one_frame_import`, `plan_restore`), matched in `order`
/// onto this board's identities 0, 1, 2.
fn restore_plan(per_master: &[usize], order: &[u8]) -> Vec<(u8, Vec<ConnectSlot>)> {
    use heartwood_common::backup::{plan_restore, stage_one_frame_import, BackupMaster, BackupPayload};
    let mut donor = PolicyEngine::new();
    for (m, &n) in per_master.iter().enumerate() {
        for i in 0..n {
            add_typical_pairing_to(&mut donor, m as u8, i).unwrap();
        }
    }
    let masters = order
        .iter()
        .map(|&m| BackupMaster {
            personas: None,
            slot: m,
            label: format!("Identity {m}"),
            mode: 1,
            derivation_version: 1,
            pubkey: heartwood_common::hex::hex_encode(&master_key(m)),
            connection_slots: donor.exported_slots(m),
        })
        .collect();
    let payload = BackupPayload {
        persona_registry_unreadable: 0,
        created_at: 0,
        device_id: String::new(),
        masters,
        bridge_secret: String::new(),
        note_inventory: None,
        note_inventory_unreadable: 0,
    };
    let device: Vec<(u8, [u8; 32])> = (0..3).map(|m| (m, master_key(m))).collect();
    let staged = stage_one_frame_import(&serde_json::to_vec(&payload).unwrap()).unwrap();
    plan_restore(staged, &device).unwrap().restores.into_iter().map(|(m, table)| (m, table.into_vec())).collect()
}

/// The review's trigger: identity 0 quarantined, a backup of identity 0 with
/// no pairings. The engine reports the quarantined table as one a restore
/// replaces, so the restore asks for its card (the firmware writes nothing
/// without one); a secret that does not decode makes the file one with
/// nothing to restore at all.
#[test]
fn a_restore_over_a_quarantined_table_asks_for_its_card() {
    use heartwood_common::backup::{plan_restore, stage_one_frame_import};
    restart();
    let mut nvs = EspNvs::new();
    nvs.backend.seed(CONNSLOTS_0, &damaged_table());
    let engine = PolicyEngine::load_from_nvs(&mut nvs, 2);
    assert!(!engine.storage_ready(0));
    assert!(engine.list_slots(0).is_empty());
    assert!(engine.restore_replaces(0));
    // Identity 1: an empty, readable table, then one with a pairing.
    assert!(!engine.restore_replaces(1));
    let mut holding = PolicyEngine::new();
    let slot = holding.create_slot(1, "old".to_string(), secret_hex(0x71)).unwrap();
    assert!(holding.assign_pubkey_to_slot(1, slot, pubkey_hex(0x71)));
    assert!(holding.restore_replaces(1));

    let file = |bridge: &str| {
        format!(
            r#"{{"created_at":0,"device_id":"","bridge_secret":"{bridge}","masters":[{{"slot":0,"label":"","mode":1,"pubkey":"{}","connection_slots":[]}}]}}"#,
            heartwood_common::hex::hex_encode(&master_key(0))
        )
    };
    let device = [(0u8, master_key(0)), (1u8, master_key(1))];
    assert_eq!(
        stage_one_frame_import(file("x").as_bytes()).err(),
        Some(heartwood_common::backup::ImportRefusal::NothingToRestore)
    );
    let secret = "ab".repeat(32); // pragma: allow-secret
    let plan = plan_restore(stage_one_frame_import(file(&secret).as_bytes()).unwrap(), &device).unwrap();
    assert_eq!(
        plan.prompt(|m| engine.restore_replaces(m)).as_deref(),
        Some("Empty 1 identity?\nbackup holds no slots")
    );
}

/// A board with three identities, each holding `old` pairings, saved.
fn three_saved_tables(old: usize) -> (EspNvs<NvsDefault>, PolicyEngine, Vec<Vec<ConnectSlot>>) {
    restart();
    let mut nvs = EspNvs::new();
    let mut engine = PolicyEngine::new();
    for m in 0..3u8 {
        for i in 0..old {
            // Distinct from the donor's pairings: secrets from 0x60 up.
            let b = 0x60 + m * 8 + i as u8;
            let slot = engine.create_slot(m, format!("old {m}/{i}"), secret_hex(b)).unwrap();
            assert!(engine.assign_pubkey_to_slot(m, slot, pubkey_hex(b)));
        }
        assert!(engine.persist_slots(&mut nvs, m));
    }
    let tables = (0..3).map(|m| engine.list_slots(m).to_vec()).collect();
    (nvs, engine, tables)
}

fn reload_three(nvs: &mut EspNvs<NvsDefault>) -> PolicyEngine {
    restart();
    PolicyEngine::load_from_nvs(nvs, 3)
}

#[test]
fn a_restore_moves_every_table_in_and_reloads_as_restored() {
    for old in [0, 3] {
        let (mut nvs, mut engine, _) = three_saved_tables(old);
        let plan = restore_plan(&[4, 2, 3], &[0, 1, 2]);
        let want: Vec<Vec<ConnectSlot>> = plan.iter().map(|(_, t)| t.clone()).collect();
        let epoch = engine.approval_epoch();
        assert_eq!(engine.apply_backup_restore(&mut nvs, plan), BackupApply::Applied);
        assert!(!engine.approval_is_current(epoch), "a restore withdraws waiting approvals");
        let reloaded = reload_three(&mut nvs);
        for m in 0..3u8 {
            assert!(tables_identical(reloaded.list_slots(m), &want[usize::from(m)]), "old {old}, master {m}");
            assert!(reloaded.list_slots(m).iter().all(|s| !s.signing_approved), "signing is never restored");
        }
    }
}

#[test]
fn a_cut_anywhere_in_a_restore_leaves_each_table_old_or_new() {
    let mut applied_at = None;
    for cut in 0..=24 {
        let (mut nvs, mut engine, old) = three_saved_tables(3);
        let plan = restore_plan(&[4, 2, 3], &[2, 0, 1]);
        let new: Vec<Vec<ConnectSlot>> = {
            let mut by_master = vec![Vec::new(); 3];
            for (m, t) in &plan {
                by_master[usize::from(*m)] = t.clone();
            }
            by_master
        };
        nvs.backend.cut_after_writes(cut);
        let outcome = engine.apply_backup_restore(&mut nvs, plan);
        nvs.backend.restore_power();
        if outcome == BackupApply::Applied && applied_at.is_none() {
            applied_at = Some(cut);
        }
        // Every boot after the cut serves, for each identity, either the
        // table it had or the one restored: never a mix, never nothing.
        let reloaded = reload_three(&mut nvs);
        for m in 0..3usize {
            assert!(reloaded.storage_ready(m as u8), "cut {cut}, master {m}: quarantined");
            let got = reloaded.list_slots(m as u8);
            let is_old = tables_identical(got, &old[m]);
            let is_new = tables_identical(got, &new[m]);
            assert!(is_old || is_new, "cut {cut}, master {m}: neither the old table nor the new");
            if outcome == BackupApply::Applied {
                assert!(is_new, "cut {cut}, master {m}: reported applied but not on flash");
            }
        }
        // A cut that left nothing restored reports a failure, never success.
        assert!(outcome == BackupApply::Applied || cut < applied_at.unwrap_or(usize::MAX));
    }
    assert!(applied_at.is_some(), "the sweep reached a cut past the last write");
}

#[test]
fn a_failed_save_rolls_every_restored_master_back_and_says_so() {
    for failing in 0..3u8 {
        let (mut nvs, mut engine, old) = three_saved_tables(2);
        let plan = restore_plan(&[3, 3, 3], &[0, 1, 2]);
        nvs.backend.fail_once(NvsOp::SetBlob, &format!("connslots_{failing}"), FaultKind::WriteFailBeforeCommit);
        assert_eq!(engine.apply_backup_restore(&mut nvs, plan), BackupApply::StorageFailed, "failing {failing}");
        // RAM and flash are both back as they were.
        for m in 0..3u8 {
            assert!(tables_identical(engine.list_slots(m), &old[usize::from(m)]), "RAM, failing {failing}, master {m}");
        }
        let reloaded = reload_three(&mut nvs);
        for m in 0..3u8 {
            assert!(tables_identical(reloaded.list_slots(m), &old[usize::from(m)]), "flash, failing {failing}, master {m}");
        }
    }
}

#[test]
fn a_restore_whose_rollback_cannot_be_written_is_a_storage_fault() {
    // The cut lands after master 0's new table: master 1's save and master
    // 0's rollback both fail. The answer is 9, and after power returns
    // master 0 serves its restored table (the one on flash), never a mix.
    let mut saw_fault = false;
    for cut in 1..=8 {
        let (mut nvs, mut engine, old) = three_saved_tables(2);
        let plan = restore_plan(&[3, 3, 3], &[0, 1, 2]);
        let new0 = plan[0].1.clone();
        nvs.backend.cut_after_writes(cut);
        let outcome = engine.apply_backup_restore(&mut nvs, plan);
        nvs.backend.restore_power();
        if outcome == BackupApply::StorageFault {
            saw_fault = true;
            assert!(!engine.storage_ready(0), "cut {cut}: an unverified rollback quarantines master 0 for this boot");
            let reloaded = reload_three(&mut nvs);
            let got = reloaded.list_slots(0);
            assert!(tables_identical(got, &old[0]) || tables_identical(got, &new0), "cut {cut}");
        }
    }
    assert!(saw_fault, "some cut lands between master 0's save and its rollback");
}

#[test]
fn a_restore_over_a_quarantined_table_beside_the_credential_never_brings_back_the_legacy_pairing() {
    use heartwood_common::nvs_budget::blob_entries;
    // Master 0 quarantined beside its pre-migration credential (#321), in a
    // three-identity restore whose order puts it in the middle, cut at
    // every write and with room for the empty baseline or not.
    let need = blob_entries(pairing_record::empty_table().len().max(2));
    for headroom in [None, Some(0), Some(need + 40)] {
        for remove_fails in [false, true] {
            for cut in 0..=24 {
                let when = format!("headroom {headroom:?}, remove fails {remove_fails}, cut {cut}");
                restart();
                let mut nvs = EspNvs::new();
                let mut donor = PolicyEngine::new();
                for m in 1..3u8 {
                    let slot = donor.create_slot(m, format!("old {m}"), secret_hex(0x70 + m)).unwrap();
                    assert!(donor.assign_pubkey_to_slot(m, slot, pubkey_hex(0x70 + m)));
                    assert!(donor.persist_slots(&mut nvs, m));
                }
                nvs.backend.seed(CONNSLOTS_0, &damaged_table());
                nvs.backend.seed(MASTER_0_CONN, &legacy_secret_bytes(0x5E));
                let mut engine = PolicyEngine::load_from_nvs(&mut nvs, 3);
                assert!(!engine.storage_ready(0));
                let old: Vec<Vec<ConnectSlot>> = (0..3).map(|m| engine.list_slots(m).to_vec()).collect();
                if let Some(h) = headroom {
                    nvs.backend.limit_headroom(h);
                }
                if remove_fails {
                    nvs.backend.fail_once(NvsOp::Remove, MASTER_0_CONN, FaultKind::RemoveFail);
                }
                let plan = restore_plan(&[2, 2, 2], &[1, 0, 2]);
                let new: Vec<Vec<ConnectSlot>> = {
                    let mut by_master = vec![Vec::new(); 3];
                    for (m, t) in &plan {
                        by_master[usize::from(*m)] = t.clone();
                    }
                    by_master
                };
                nvs.backend.cut_after_writes(cut);
                let outcome = engine.apply_backup_restore(&mut nvs, plan);
                nvs.backend.restore_power();
                for boot in 0..2 {
                    let reloaded = reload_three(&mut nvs);
                    assert_no_default_pairing(&reloaded, &format!("{when}, boot {boot}"));
                    let mut erased = 0;
                    for m in [1usize, 2] {
                        let got = reloaded.list_slots(m as u8);
                        if tables_identical(got, &old[m]) || tables_identical(got, &new[m]) {
                            continue;
                        }
                        // With no room for a second copy a table is erased
                        // before its rewrite (`nvs::ReplaceBlob`), so a cut
                        // between the two leaves it empty, as any save on a
                        // full partition would; never the legacy pairing.
                        // Only a real cut does it (the answer is then 9,
                        // never "back as it was"), and only to the one
                        // table being rewritten when the power went.
                        assert!(
                            headroom == Some(0) && got.is_empty() && outcome == BackupApply::StorageFault,
                            "{when}, boot {boot}, master {m}: {outcome:?}"
                        );
                        erased += 1;
                    }
                    assert!(erased <= 1, "{when}, boot {boot}: {erased} tables erased");
                    if outcome == BackupApply::StorageFailed {
                        for m in [1usize, 2] {
                            assert!(tables_identical(reloaded.list_slots(m as u8), &old[m]), "{when}: code 8, master {m}");
                        }
                    }
                    if reloaded.storage_ready(0) {
                        let got = reloaded.list_slots(0);
                        assert!(got.is_empty() || tables_identical(got, &new[0]), "{when}, boot {boot}, master 0");
                    }
                    if outcome == BackupApply::Applied {
                        for m in 0..3usize {
                            assert!(tables_identical(reloaded.list_slots(m as u8), &new[m]), "{when}: applied, master {m}");
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Persona registry restore (stream version 2): one commit point, the
// rollback and the boot-time trim, over the real `personas.rs` and the real
// `apply_backup_restore`.
// ---------------------------------------------------------------------------

use heartwood_common::backup::StagedPersona;
use personas::{RegistryCount, RegistryEnd, RegistryRestore};

/// The end a failed restore reported, `None` for an applied one.
fn end_of<T, E>(outcome: &RegistryRestore<T, E>) -> Option<RegistryEnd> {
    match outcome {
        RegistryRestore::Applied(_) => None,
        RegistryRestore::RegistryFailed { end } | RegistryRestore::ThenFailed { end, .. } => Some(*end),
    }
}

/// What a reported end must agree with: the count on flash read raw before
/// the boot (`raw`, against `held` and `total` entries), and the registry
/// once the board has booted. A count at the base is the old registry, at
/// the total the new one, and `Unknown` is honest only when flash holds
/// neither (these sweeps' reads never fail).
fn end_agrees(end: RegistryEnd, raw: Option<usize>, held: usize, total: usize, is_old: bool, is_new: bool) -> bool {
    match end.count {
        RegistryCount::Base => raw == Some(held) && is_old,
        RegistryCount::Total => raw == Some(total) && is_new,
        RegistryCount::Unknown => raw != Some(held) && raw != Some(total),
    }
}

/// The additions a restore registers, across identities in this order.
fn persona_additions(masters: &[u8]) -> Vec<(u8, StagedPersona)> {
    masters
        .iter()
        .enumerate()
        .map(|(i, &m)| {
            let n = i as u8;
            (
                m,
                StagedPersona {
                    purpose: format!("nostr:persona:restored-{n}"),
                    index: u32::from(n),
                    name: (n % 2 == 0).then(|| format!("Restored {n}")),
                    pubkey: persona_key(0x80 + n),
                },
            )
        })
        .collect()
}

/// How a test board's registry starts: no `pcnt` at all, `pcnt` = 0, or
/// `n` entries (on master 0) already registered.
#[derive(Clone, Copy, Debug)]
enum Base {
    NoCount,
    Empty,
    Entries(u8),
}

/// One registry entry in full, as `load_all` gives it back.
type Entry = (u8, String, u32, Option<String>, [u8; 32]);

fn full(loaded: &[personas::LoadedPersona]) -> Vec<Entry> {
    loaded.iter().map(|p| (p.master_slot, p.purpose.clone(), p.index, p.name.clone(), p.pubkey)).collect()
}

/// The entries `seed_registry` makes for `base`: registered the ordinary
/// way, varied in identity, purpose, index and label.
fn held_entries(base: Base) -> Vec<Entry> {
    let n = match base {
        Base::NoCount | Base::Empty => 0,
        Base::Entries(n) => n,
    };
    (0..n)
        .map(|i| (i % 2, format!("nostr:persona:held-{i}"), u32::from(i) * 3, (i % 3 != 0).then(|| format!("held {i}")), persona_key(i + 1)))
        .collect()
}

fn added_entries(additions: &[(u8, StagedPersona)]) -> Vec<Entry> {
    additions.iter().map(|(m, p)| (*m, p.purpose.clone(), p.index, p.name.clone(), p.pubkey)).collect()
}

fn seed_registry(nvs: &mut EspNvs<NvsDefault>, base: Base) -> Vec<Entry> {
    if let Base::Empty = base {
        nvs.backend.seed("pcnt", &[0]);
    }
    let held = held_entries(base);
    for (m, purpose, index, name, key) in &held {
        personas::add(nvs, *m, purpose, *index, name.as_deref(), key, Drop).unwrap();
    }
    held
}

/// A boot: power back, the write blocks cleared, the registry's boot chain
/// (`main.rs`), then the trim, best-effort as boot runs it.
fn boot_registry(nvs: &mut EspNvs<NvsDefault>) -> Vec<personas::LoadedPersona> {
    nvs.backend.restore_power();
    restart();
    personas::migrate_if_needed(nvs).unwrap();
    personas::resume_pending_removal(nvs).unwrap();
    personas::prepare_after_journal_recovery(nvs);
    personas::load_all(nvs)
}

/// A boot as the firmware runs it over a damaged registry: every step that
/// fails is logged and the boot goes on (main.rs: the recovery steps' own
/// failures, then the best-effort trim).
fn boot_tolerant(nvs: &mut EspNvs<NvsDefault>) -> Vec<personas::LoadedPersona> {
    nvs.backend.restore_power();
    restart();
    let _ = personas::migrate_if_needed(nvs);
    let _ = personas::resume_pending_removal(nvs);
    personas::prepare_after_journal_recovery(nvs);
    personas::load_all(nvs)
}

/// The chunk the count ends inside holds no more than its share. Chunks
/// wholly past the count may stay (a cut restore's): they are never loaded,
/// and `add` or a restore starts them afresh.
fn count_chunk_clean(nvs: &EspNvs<NvsDefault>, count: usize) -> bool {
    use heartwood_common::persona_pack::CHUNK_CAPACITY;
    let kept = count % CHUNK_CAPACITY;
    if kept == 0 {
        return true;
    }
    match nvs.backend.get(&format!("pc{}", count / CHUNK_CAPACITY)) {
        None => true,
        Some(bytes) => heartwood_common::persona_pack::decode_chunk(&bytes).is_some_and(|e| e.len() <= kept),
    }
}

/// Nothing stored past the count at all: what a rollback that ran whole
/// leaves (it clears the chunks it wrote).
fn nothing_past_the_count(nvs: &EspNvs<NvsDefault>, count: usize) -> bool {
    (0..heartwood_common::persona_pack::MAX_CHUNKS).all(|c| {
        let start = usize::from(c) * heartwood_common::persona_pack::CHUNK_CAPACITY;
        match nvs.backend.get(&format!("pc{c}")) {
            None => true,
            Some(_) if start >= count => false,
            Some(bytes) => heartwood_common::persona_pack::decode_chunk(&bytes)
                .is_some_and(|e| e.len() <= (count - start).min(heartwood_common::persona_pack::CHUNK_CAPACITY)),
        }
    })
}

fn apply_tables(
    engine: &mut PolicyEngine,
    plan: Vec<(u8, Vec<ConnectSlot>)>,
) -> impl FnOnce(&mut EspNvs<NvsDefault>) -> Result<BackupApply, BackupApply> + '_ {
    move |nvs| match engine.apply_backup_restore(nvs, plan) {
        BackupApply::Applied => Ok(BackupApply::Applied),
        other => Err(other),
    }
}

/// After the boots a test ran, the registry still takes an ordinary add and
/// loads it after what it held: a chunk left wholly past the count is never
/// in the way.
fn adds_after(nvs: &mut EspNvs<NvsDefault>, expected: &[Entry], why: &str) {
    personas::add(nvs, 1, "nostr:persona:later", 7, Some("later"), &persona_key(0xf0), Drop).unwrap();
    let mut want = expected.to_vec();
    want.push((1, "nostr:persona:later".into(), 7, Some("later".into()), persona_key(0xf0)));
    assert_eq!(full(&boot_registry(nvs)), want, "{why}: an add after it");
}

/// The owner's decision 2, swept: a cut after every write of a restore that
/// adds personas across three identities and replaces their tables, from
/// each starting registry (none, empty, and one whose additions cross into
/// the next chunk), then a boot. Each identity's registry is wholly old or
/// wholly new (they commit together, compared entry by entry in full), each
/// table old or new, the count's chunk clean, and an outcome that says the
/// count went back means the registry is old.
#[test]
fn a_cut_anywhere_in_a_persona_restore_leaves_the_registry_and_tables_old_or_new() {
    let order = [2u8, 0, 1, 0, 2];
    for base in [Base::NoCount, Base::Empty, Base::Entries(3), Base::Entries(14)] {
        let mut committed_at = None;
        let mut applied_at = None;
        for cut in 0..=40 {
            let (mut nvs, mut engine, old_tables) = three_saved_tables(3);
            let held = seed_registry(&mut nvs, base);
            let additions = persona_additions(&order);
            let plan = restore_plan(&[4, 2, 3], &[2, 0, 1]);
            let mut new_tables = vec![Vec::new(); 3];
            for (m, t) in &plan {
                new_tables[usize::from(*m)] = t.clone();
            }
            nvs.backend.cut_after_writes(cut);
            let outcome = personas::restore_with(&mut nvs, &additions, apply_tables(&mut engine, plan));
            let raw = raw_count(&nvs);
            let got = full(&boot_registry(&mut nvs));
            let mut new_entries = held.clone();
            new_entries.extend(added_entries(&additions));
            let is_old = got == held;
            let is_new = got == new_entries;
            assert!(is_old || is_new, "{base:?} cut {cut}: registry neither old nor new: {got:?}");
            assert!(count_chunk_clean(&nvs, got.len()), "{base:?} cut {cut}: entries past the count in its chunk");
            if is_new {
                committed_at.get_or_insert(cut);
            }
            match &outcome {
                RegistryRestore::Applied(_) => {
                    applied_at.get_or_insert(cut);
                    assert!(is_new, "{base:?} cut {cut}: applied but not on flash");
                }
                RegistryRestore::RegistryFailed { end } | RegistryRestore::ThenFailed { end, .. } => {
                    assert!(end_agrees(*end, raw, held.len(), new_entries.len(), is_old, is_new), "{base:?} cut {cut}: reported {end:?}, but flash disagrees");
                }
            }
            let reloaded = reload_three(&mut nvs);
            for m in 0..3usize {
                let got = reloaded.list_slots(m as u8);
                let old = tables_identical(got, &old_tables[m]);
                let new = tables_identical(got, &new_tables[m]);
                assert!(old || new, "{base:?} cut {cut}, master {m}: table neither old nor new");
                if matches!(outcome, RegistryRestore::Applied(_)) {
                    assert!(new, "{base:?} cut {cut}, master {m}: applied but the table is old");
                }
                // The registry commits before any table is written.
                if new && !old {
                    assert!(is_new, "{base:?} cut {cut}, master {m}: a table landed before the registry");
                }
            }
            let now = if is_new { new_entries } else { held };
            adds_after(&mut nvs, &now, &format!("{base:?} cut {cut}"));
        }
        assert!(committed_at.is_some() && applied_at.is_some(), "{base:?}: the sweep never reached the end");
        assert!(committed_at <= applied_at);
    }
}

/// The slot apply fails (a table that will not save): the registry count is
/// put back and what the restore wrote cleared, the tables are rolled back,
/// and the answer is the table's StorageFailed with the registry clean.
#[test]
fn a_failed_slot_apply_puts_the_registry_back() {
    for base in [Base::NoCount, Base::Entries(14)] {
        let (mut nvs, mut engine, old_tables) = three_saved_tables(2);
        let held = seed_registry(&mut nvs, base);
        let additions = persona_additions(&[0, 1, 2, 0]);
        let plan = restore_plan(&[3, 3, 3], &[0, 1, 2]);
        nvs.backend.fail_once(NvsOp::SetBlob, "connslots_1", FaultKind::WriteFailBeforeCommit);
        let outcome = personas::restore_with(&mut nvs, &additions, apply_tables(&mut engine, plan));
        assert_eq!(outcome, RegistryRestore::ThenFailed { value: BackupApply::StorageFailed, end: RegistryEnd::UNCHANGED }, "{base:?}");
        // Cleared already, before any boot.
        assert!(nothing_past_the_count(&nvs, held.len()), "{base:?}");
        assert_eq!(full(&boot_registry(&mut nvs)), held, "{base:?}");
        let reloaded = reload_three(&mut nvs);
        for m in 0..3u8 {
            assert!(tables_identical(reloaded.list_slots(m), &old_tables[usize::from(m)]), "{base:?} master {m}");
        }
    }
}

/// A double fault (review item 10): the slot apply fails and the tables'
/// own rollback cannot be verified (`StorageFault`). A restored table may be
/// the one on flash, bound to the restored personas, so the registry is
/// kept new rather than reverted: an extra persona grants nothing, a
/// pairing bound to a missing one is deaf. A plain failure still reverts.
#[test]
fn a_double_fault_keeps_the_restored_personas() {
    for base in [Base::NoCount, Base::Entries(14)] {
        let (mut nvs, _engine, _) = three_saved_tables(1);
        let held = seed_registry(&mut nvs, base);
        let additions = persona_additions(&[0, 1, 2]);
        let outcome = personas::restore_with(&mut nvs, &additions, |_| Err::<(), _>(BackupApply::StorageFault));
        assert_eq!(outcome, RegistryRestore::ThenFailed { value: BackupApply::StorageFault, end: RegistryEnd::NEW }, "{base:?}");
        let mut new_entries = held.clone();
        new_entries.extend(added_entries(&additions));
        assert_eq!(full(&boot_registry(&mut nvs)), new_entries, "{base:?}: kept");

        let (mut nvs, _engine, _) = three_saved_tables(1);
        let held = seed_registry(&mut nvs, base);
        let outcome = personas::restore_with(&mut nvs, &additions, |_| Err::<(), _>(BackupApply::StorageFailed));
        assert_eq!(outcome, RegistryRestore::ThenFailed { value: BackupApply::StorageFailed, end: RegistryEnd::UNCHANGED }, "{base:?}");
        assert_eq!(full(&boot_registry(&mut nvs)), held, "{base:?}: reverted");
    }
    // The real double fault, from the apply: a cut between master 0's new
    // table and its rollback. Whenever the apply answers StorageFault the
    // registry it committed is still there after power returns.
    let mut saw_fault = false;
    for cut in 1..=16 {
        let (mut nvs, mut engine, _) = three_saved_tables(2);
        let held = seed_registry(&mut nvs, Base::Entries(3));
        let additions = persona_additions(&[0, 1]);
        let plan = restore_plan(&[3, 3, 3], &[0, 1, 2]);
        nvs.backend.cut_after_writes(cut);
        let outcome = personas::restore_with(&mut nvs, &additions, apply_tables(&mut engine, plan));
        if let RegistryRestore::ThenFailed { value: BackupApply::StorageFault, .. } = outcome {
            saw_fault = true;
            let mut new_entries = held.clone();
            new_entries.extend(added_entries(&additions));
            assert_eq!(full(&boot_registry(&mut nvs)), new_entries, "cut {cut}");
        }
    }
    assert!(saw_fault, "some cut lands between a table's save and its rollback");
}

/// The rollback swept: the slot apply fails (a table that will not save),
/// and the power goes after every write from there on, so cuts land inside
/// the tables' rollback, the count's return (`put_count_back`) and its
/// clear. After a boot the registry is wholly old or wholly new, compared in
/// full, the count's chunk is clean, and an answer that says the count went
/// back means it did.
#[test]
fn a_cut_anywhere_in_the_rollback_leaves_the_registry_old_or_new() {
    for base in [Base::NoCount, Base::Empty, Base::Entries(3), Base::Entries(14)] {
        let mut clean_at = None;
        for cut in 0..=60 {
            let (mut nvs, mut engine, old_tables) = three_saved_tables(2);
            let held = seed_registry(&mut nvs, base);
            let additions = persona_additions(&[0, 1, 2, 0, 1]);
            let plan = restore_plan(&[3, 3, 3], &[0, 1, 2]);
            nvs.backend.fail_once(NvsOp::SetBlob, "connslots_1", FaultKind::WriteFailBeforeCommit);
            nvs.backend.cut_after_writes(cut);
            let outcome = personas::restore_with(&mut nvs, &additions, apply_tables(&mut engine, plan));
            let raw = raw_count(&nvs);
            let got = full(&boot_registry(&mut nvs));
            let mut new_entries = held.clone();
            new_entries.extend(added_entries(&additions));
            let (is_old, is_new) = (got == held, got == new_entries);
            assert!(is_old || is_new, "{base:?} cut {cut}: registry neither old nor new");
            assert!(count_chunk_clean(&nvs, got.len()), "{base:?} cut {cut}: entries past the count in its chunk");
            assert!(!matches!(outcome, RegistryRestore::Applied(_)), "{base:?} cut {cut}: a failed apply answered applied");
            let end = end_of(&outcome).unwrap();
            assert!(end_agrees(end, raw, held.len(), new_entries.len(), is_old, is_new), "{base:?} cut {cut}: reported {end:?}, but flash disagrees");
            if matches!(outcome, RegistryRestore::ThenFailed { end: RegistryEnd::UNCHANGED, .. }) {
                clean_at.get_or_insert(cut);
                let reloaded = reload_three(&mut nvs);
                for m in 0..3u8 {
                    assert!(tables_identical(reloaded.list_slots(m), &old_tables[usize::from(m)]), "{base:?} cut {cut} master {m}");
                }
            }
            let now = if is_new { new_entries } else { held };
            adds_after(&mut nvs, &now, &format!("{base:?} cut {cut}"));
        }
        assert!(clean_at.is_some(), "{base:?}: the sweep never reached a whole rollback");
    }
}

/// The boot trim swept: a restore cut after its chunks and before its count
/// leaves entries past the count; the next boot's trim is itself cut after
/// every write, then a second boot. The registry stays old, in full,
/// throughout, the count's chunk is clean after the second boot, and an
/// ordinary add then lands after the held entries.
#[test]
fn a_cut_anywhere_in_the_boot_trim_leaves_the_registry_old() {
    for base in [Base::NoCount, Base::Empty, Base::Entries(3), Base::Entries(14)] {
        let additions = persona_additions(&[0, 1, 2, 0, 1, 2, 0]);
        // The restore cut that leaves the most behind: every chunk written,
        // the count not.
        let mut leftovers = None;
        for cut in 0..=20 {
            let (mut nvs, _engine, _) = three_saved_tables(1);
            let held = seed_registry(&mut nvs, base);
            nvs.backend.cut_after_writes(cut);
            let outcome = personas::restore_with(&mut nvs, &additions, |_| Ok::<_, ()>(()));
            if matches!(outcome, RegistryRestore::RegistryFailed { .. }) && !nothing_past_the_count(&nvs, held.len()) {
                leftovers = Some(cut);
            }
        }
        let leftovers = leftovers.unwrap_or_else(|| panic!("{base:?}: no cut leaves entries past the count"));
        for trim_cut in 0..=10 {
            let (mut nvs, _engine, _) = three_saved_tables(1);
            let held = seed_registry(&mut nvs, base);
            nvs.backend.cut_after_writes(leftovers);
            let _ = personas::restore_with(&mut nvs, &additions, |_| Ok::<_, ()>(()));
            // A boot whose trim loses power after `trim_cut` writes.
            nvs.backend.restore_power();
            restart();
            nvs.backend.cut_after_writes(trim_cut);
            personas::migrate_if_needed(&mut nvs).unwrap();
            personas::resume_pending_removal(&mut nvs).unwrap();
            personas::reconcile_count(&mut nvs).unwrap();
            let _ = personas::trim_past_count(&mut nvs);
            assert_eq!(full(&personas::load_all(&nvs)), held, "{base:?} trim cut {trim_cut}: the trim changed what loads");
            assert_eq!(full(&boot_registry(&mut nvs)), held, "{base:?} trim cut {trim_cut}: registry not old after the second boot");
            assert!(count_chunk_clean(&nvs, held.len()), "{base:?} trim cut {trim_cut}: entries past the count in its chunk");
            adds_after(&mut nvs, &held, &format!("{base:?} trim cut {trim_cut}"));
        }
    }
}

/// Review item 1, chain one: a cut inside an erase-first rewrite of `pcnt`
/// (reconcile's or add's `write_packed_count`) leaves no count over entries
/// registered the ordinary way. Boot after boot, the trim leaves every chunk
/// exactly as it was, so a raw NVS dump can still recover them.
#[test]
fn the_boot_trim_leaves_chunks_alone_when_the_count_is_missing() {
    let (mut nvs, _engine, _) = three_saved_tables(1);
    seed_registry(&mut nvs, Base::Entries(personas::MAX_PERSONAS - 2));
    let before: Vec<Option<Vec<u8>>> = (0..4).map(|c| nvs.backend.get(&format!("pc{c}"))).collect();
    assert!(before.iter().take(2).all(Option::is_some), "more than one chunk");
    // The count erased and never rewritten.
    nvs.remove("pcnt").unwrap();
    for boot in 0..3 {
        let _ = boot_tolerant(&mut nvs);
        personas::trim_past_count(&mut nvs).unwrap();
        let now: Vec<Option<Vec<u8>>> = (0..4).map(|c| nvs.backend.get(&format!("pc{c}"))).collect();
        assert_eq!(now, before, "boot {boot}: a chunk changed with no count");
    }
}

/// Review item 1, chain two: a damaged `pc0` makes `reconcile_count` fall
/// to 0; the chunks after it, registered the ordinary way, are left exactly
/// as they were across repeated boots.
#[test]
fn the_boot_trim_leaves_intact_chunks_past_a_damaged_one() {
    let (mut nvs, _engine, _) = three_saved_tables(1);
    seed_registry(&mut nvs, Base::Entries(personas::MAX_PERSONAS));
    let before: Vec<Option<Vec<u8>>> = (1..4).map(|c| nvs.backend.get(&format!("pc{c}"))).collect();
    assert!(before[0].is_some(), "an intact chunk past pc0");
    nvs.backend.seed("pc0", &[0xff, 0x00, 0x13]);
    for boot in 0..3 {
        let loaded = boot_tolerant(&mut nvs);
        assert!(loaded.is_empty(), "boot {boot}: the count fell to 0");
        let now: Vec<Option<Vec<u8>>> = (1..4).map(|c| nvs.backend.get(&format!("pc{c}"))).collect();
        assert_eq!(now, before, "boot {boot}: an intact chunk past the damaged one changed");
    }
}

fn chunks(nvs: &EspNvs<NvsDefault>) -> Vec<Option<Vec<u8>>> {
    (0..heartwood_common::persona_pack::MAX_CHUNKS).map(|c| nvs.backend.get(&format!("pc{c}"))).collect()
}

/// An ordinary removal to a chunk boundary leaves the chunk past the count
/// as an empty blob (`resume_pending_removal`'s truncate: 17 to 16, or the
/// only persona, 1 to 0). An empty chunk is not data: a persona restore
/// over it succeeds, starts it afresh, and loses nothing; a rolled-back one
/// leaves the registry as it was. (Beta.46 refused every such restore as
/// "needs repair".) The harness caps at 32, so the T-Display's later
/// boundaries (33 to 32, 49 to 48) stand as empty pc2 and pc3 seeded past a
/// count of 16.
#[test]
fn an_empty_chunk_past_the_count_never_blocks_a_restore() {
    let empty = heartwood_common::persona_pack::encode_chunk(&[]).unwrap();
    // (entries seeded, removed, extra empty chunks seeded)
    let cases: [(u8, usize, &[u8]); 4] = [(17, 1, &[]), (1, 1, &[]), (32, 16, &[]), (16, 0, &[2, 3])];
    for (seeded, removed, extra) in cases {
        for fail in [false, true] {
            let why = format!("{seeded} less {removed}, empty {extra:?}, failing {fail}");
            let (mut nvs, mut engine, _) = three_saved_tables(1);
            let held = seed_registry(&mut nvs, Base::Entries(seeded));
            for gone in held.iter().rev().take(removed) {
                assert!(personas::remove_by_pubkey(&mut nvs, &gone.4).unwrap(), "{why}");
            }
            for c in extra {
                nvs.backend.seed(&format!("pc{c}"), &empty);
            }
            let want = full(&boot_registry(&mut nvs));
            let count = want.len();
            assert_eq!(count, usize::from(seeded) - removed, "{why}");
            // The chunks past the count are there, and empty: the one the
            // removal truncated, or the seeded ones.
            let past: Vec<u8> = if extra.is_empty() { vec![(count / 16) as u8] } else { extra.to_vec() };
            for c in past {
                let blob = nvs.backend.get(&format!("pc{c}"));
                assert_eq!(blob.as_deref().and_then(heartwood_common::persona_pack::decode_chunk), Some(Vec::new()), "{why}: pc{c}");
            }
            let additions = persona_additions(&[0, 1, 2]);
            assert!(personas::restore_room(&nvs, &additions, 0).is_ok(), "{why}: refused");
            if fail {
                let plan = restore_plan(&[3, 3, 3], &[0, 1, 2]);
                nvs.backend.fail_once(NvsOp::SetBlob, "connslots_1", FaultKind::WriteFailBeforeCommit);
                let outcome = personas::restore_with(&mut nvs, &additions, apply_tables(&mut engine, plan));
                assert_eq!(outcome, RegistryRestore::ThenFailed { value: BackupApply::StorageFailed, end: RegistryEnd::UNCHANGED }, "{why}");
                assert_eq!(full(&boot_registry(&mut nvs)), want, "{why}: rolled back");
                assert!(personas::restore_room(&nvs, &additions, 0).is_ok(), "{why}: refused after the rollback");
            } else {
                let outcome = personas::restore_with(&mut nvs, &additions, |_| Ok::<_, ()>(()));
                assert_eq!(outcome, RegistryRestore::Applied(()), "{why}");
                let mut now = want.clone();
                now.extend(added_entries(&additions));
                assert_eq!(full(&boot_registry(&mut nvs)), now, "{why}");
                adds_after(&mut nvs, &now, &why);
            }
        }
    }
}

/// A chunk past the count that does not decode is still data: refused,
/// nothing written. An empty chunk whose bytes are damaged, and one too
/// long to read, among them.
#[test]
fn an_undecodable_chunk_past_the_count_is_still_refused() {
    let mut damaged_empty = heartwood_common::persona_pack::encode_chunk(&[]).unwrap();
    let last = damaged_empty.len() - 1;
    damaged_empty[last] ^= 0x01;
    for (why, bytes) in [("damaged empty chunk", damaged_empty), ("garbage", vec![0xff, 0x00, 0x13]), ("too long", vec![0; 8192])] {
        let (mut nvs, _engine, _) = three_saved_tables(1);
        seed_registry(&mut nvs, Base::Entries(16));
        nvs.backend.seed("pc1", &bytes);
        let before = chunks(&nvs);
        let additions = persona_additions(&[0, 1]);
        assert_eq!(personas::restore_room(&nvs, &additions, 0), Err(personas::RESTORE_NEEDS_REPAIR), "{why}");
        assert_eq!(personas::restore_with(&mut nvs, &additions, |_| Ok::<_, ()>(())), RegistryRestore::RegistryFailed { end: RegistryEnd::UNCHANGED }, "{why}");
        assert_eq!(chunks(&nvs), before, "{why}: a chunk changed");
    }
}

/// A restore onto a registry holding data past its count is refused before
/// the card and, should one reach the hold, writes nothing (review, third
/// round): the cursor would start such a chunk afresh, and a rollback would
/// remove it. Two ways a board gets there with personas made the ordinary
/// way: `pcnt` lost to an erase-first rewrite cut or failed, and
/// `reconcile_count` lowering the count over a damaged chunk. Every chunk
/// stays byte for byte, for a raw-dump recovery, across boots.
#[test]
fn a_restore_over_data_past_the_count_is_refused_and_writes_nothing() {
    // `pcnt` gone over 30 entries (pc0 full, pc1 partly): the reviewer's case.
    let lose_count = |nvs: &mut EspNvs<NvsDefault>| {
        nvs.remove("pcnt").unwrap();
    };
    // pc1 damaged under a full registry: reconcile lowers the count to 16,
    // with pc1's bytes still there.
    let damage_pc1 = |nvs: &mut EspNvs<NvsDefault>| {
        nvs.backend.seed("pc1", &[0xff, 0x00, 0x13]);
        let _ = boot_tolerant(nvs);
        assert_eq!(personas::load_all(nvs).len(), 16);
    };
    // pc0 damaged: reconcile lowers the count to 0, pc1 intact past it.
    let damage_pc0 = |nvs: &mut EspNvs<NvsDefault>| {
        nvs.backend.seed("pc0", &[0xff, 0x00, 0x13]);
        let _ = boot_tolerant(nvs);
        assert!(personas::load_all(nvs).is_empty());
    };
    let cases: [(&str, u8, &dyn Fn(&mut EspNvs<NvsDefault>)); 3] = [
        ("no pcnt", personas::MAX_PERSONAS - 2, &lose_count),
        ("pc1 damaged", personas::MAX_PERSONAS, &damage_pc1),
        ("pc0 damaged", personas::MAX_PERSONAS, &damage_pc0),
    ];
    for (why, held, damage) in cases {
        for adding in [2usize, 18] {
            let (mut nvs, mut engine, old_tables) = three_saved_tables(2);
            seed_registry(&mut nvs, Base::Entries(held));
            damage(&mut nvs);
            let before = chunks(&nvs);
            let additions = persona_additions(&vec![0; adding]);
            let why = format!("{why}, adding {adding}");
            assert_eq!(
                personas::restore_room(&nvs, &additions, 0),
                Err(personas::RESTORE_NEEDS_REPAIR),
                "{why}: refused before the card"
            );
            // Should a restore reach the hold anyway, with a table apply
            // that fails: nothing written, and the answer is clean.
            nvs.backend.take_log();
            let plan = restore_plan(&[3, 3, 3], &[0, 1, 2]);
            nvs.backend.fail_once(NvsOp::SetBlob, "connslots_1", FaultKind::WriteFailBeforeCommit);
            let mut ran = false;
            let outcome = personas::restore_with(&mut nvs, &additions, |nvs| {
                ran = true;
                apply_tables(&mut engine, plan)(nvs)
            });
            assert!(!ran, "{why}: the tables ran");
            assert_eq!(outcome, RegistryRestore::RegistryFailed { end: RegistryEnd::UNCHANGED }, "{why}");
            assert!(nvs.backend.take_log().iter().all(|(_, op)| *op != NvsOp::SetBlob && *op != NvsOp::Remove), "{why}: wrote");
            assert_eq!(chunks(&nvs), before, "{why}: a chunk changed");
            for boot in 0..2 {
                let _ = boot_tolerant(&mut nvs);
                assert_eq!(chunks(&nvs), before, "{why} boot {boot}: a chunk changed");
            }
            let reloaded = reload_three(&mut nvs);
            for m in 0..3u8 {
                assert!(tables_identical(reloaded.list_slots(m), &old_tables[usize::from(m)]), "{why} master {m}");
            }
        }
    }
    // A normal board, partly full, with nothing past its count, is not
    // refused, and neither is one with no registry at all.
    for base in [Base::NoCount, Base::Empty, Base::Entries(14), Base::Entries(16)] {
        let (mut nvs, _engine, _) = three_saved_tables(1);
        let held = seed_registry(&mut nvs, base);
        let additions = persona_additions(&[0, 1, 2]);
        assert!(personas::restore_room(&nvs, &additions, 0).is_ok(), "{base:?}");
        assert_eq!(personas::restore_with(&mut nvs, &additions, |_| Ok::<_, ()>(())), RegistryRestore::Applied(()), "{base:?}");
        let mut want = held;
        want.extend(added_entries(&additions));
        assert_eq!(full(&boot_registry(&mut nvs)), want, "{base:?}");
    }
}

/// Entries on flash in chunks wholly past `count`, read raw (independent of
/// the code under test).
fn raw_entries_past(nvs: &EspNvs<NvsDefault>, count: usize) -> bool {
    use heartwood_common::persona_pack::{decode_chunk, CHUNK_CAPACITY, MAX_CHUNKS};
    let first = count.div_ceil(CHUNK_CAPACITY);
    (first..usize::from(MAX_CHUNKS)).any(|c| {
        nvs.backend.get(&format!("pc{c}")).is_some_and(|b| decode_chunk(&b).is_none_or(|e| !e.is_empty()))
    })
}

fn raw_count(nvs: &EspNvs<NvsDefault>) -> Option<usize> {
    match nvs.backend.get("pcnt") {
        None => Some(0),
        Some(b) if b.len() == 1 => Some(usize::from(b[0])),
        Some(_) => None,
    }
}

/// The post-merge review's repro, kept: a rollback whose truncate of the
/// count's own chunk fails used to stop there, leaving the next chunk's
/// entries past the count and answering code 8. The wholly-past chunks now
/// go first, so the board is exactly as it was once it boots, the answer
/// is code 8 truthfully, and the next persona restore is not refused.
#[test]
fn a_failed_truncate_no_longer_strands_the_chunks_after_it() {
    let (mut nvs, _engine, _) = three_saved_tables(1);
    let held = seed_registry(&mut nvs, Base::Entries(5));
    let additions = persona_additions(&[0; 15]);
    let outcome = personas::restore_with(&mut nvs, &additions, |nvs| {
        nvs.backend.fail_once(NvsOp::SetBlob, "pc0", FaultKind::WriteFailBeforeCommit);
        Err::<(), ()>(())
    });
    assert_eq!(outcome, RegistryRestore::ThenFailed { value: (), end: RegistryEnd::UNCHANGED });
    assert!(nvs.backend.get("pc1").is_none(), "pc1 cleared before the truncate");
    let answer = heartwood_common::backup::restore_answer(heartwood_common::backup::RestoreTables::RolledBack, RegistryEnd::UNCHANGED);
    assert_eq!(answer.refusal, Some(heartwood_common::backup::ImportRefusal::StorageFailed));
    assert!(personas::restore_room(&nvs, &persona_additions(&[0]), 0).is_ok(), "the next restore is not refused");
    assert_eq!(full(&boot_registry(&mut nvs)), held);
    assert!(count_chunk_clean(&nvs, held.len()), "the boot trim cut pc0 back");
}

/// A fault at each write of the rollback (the count's return, each chunk's
/// removal, the count chunk's truncate, writes that report failure but
/// land among them), from three starting registries. The end the restore
/// reports agrees with flash, read raw; the answer is code 8 exactly when
/// the board is as it was after a boot, chunks included, and the personas
/// are served exactly when the count on flash is new. Where it is code 8,
/// the board takes the next restore.
#[test]
fn every_rollback_fault_is_reported_as_what_flash_holds() {
    use heartwood_common::backup::{restore_answer, ImportRefusal, RestoreTables};
    // (registry, additions): the count's chunk cut back and pc1 removed;
    // pc1 removed alone from a boundary; pc1 then pc0 removed from no count.
    let cases: [(Base, usize); 3] = [(Base::Entries(5), 20), (Base::Entries(16), 10), (Base::NoCount, 20)];
    let faults: [(&str, NvsOp, FaultKind); 10] = [
        ("pcnt", NvsOp::SetBlob, FaultKind::WriteFailBeforeCommit),
        ("pcnt", NvsOp::SetBlob, FaultKind::WriteCommitsWithError),
        ("pcnt", NvsOp::GetBlob, FaultKind::ReadError),
        ("pc1", NvsOp::Remove, FaultKind::RemoveFail),
        ("pc1", NvsOp::Remove, FaultKind::RemoveLandsWithError),
        ("pc0", NvsOp::Remove, FaultKind::RemoveFail),
        ("pc0", NvsOp::Remove, FaultKind::RemoveLandsWithError),
        ("pc0", NvsOp::SetBlob, FaultKind::WriteFailBeforeCommit),
        ("pc0", NvsOp::SetBlob, FaultKind::WriteCommitsWithError),
        ("none", NvsOp::SetBlob, FaultKind::WriteFailBeforeCommit),
    ];
    // Faults that leave flash as it was: the put-back write that reports
    // failure but lands, its read-back failing once, and a removal that
    // reports failure but lands. Each is judged by what flash holds, so
    // each answers code 8 (#331 review, should-fix 1).
    let lands = |key: &str, op: NvsOp, kind: FaultKind| {
        matches!(
            (key, op, kind),
            ("pcnt", NvsOp::SetBlob, FaultKind::WriteCommitsWithError)
                | ("pcnt", NvsOp::GetBlob, FaultKind::ReadError)
                | (_, NvsOp::Remove, FaultKind::RemoveLandsWithError)
        )
    };
    let mut seen = Vec::new();
    for (base, adding) in cases {
        for (key, op, kind) in faults {
            let why = format!("{base:?} +{adding}, {key} {op:?} {kind:?}");
            let (mut nvs, _engine, _) = three_saved_tables(1);
            let held = seed_registry(&mut nvs, base);
            let additions = persona_additions(&vec![0; adding]);
            let mut new_entries = held.clone();
            new_entries.extend(added_entries(&additions));
            let outcome = personas::restore_with(&mut nvs, &additions, |nvs| {
                nvs.backend.fail_once(op, key, kind);
                Err::<(), ()>(())
            });
            nvs.backend.clear_faults();
            let end = end_of(&outcome).expect("failed");
            // The end against flash, read raw.
            let count = raw_count(&nvs);
            match end.count {
                RegistryCount::Base => assert_eq!(count, Some(held.len()), "{why}"),
                RegistryCount::Total => assert_eq!(count, Some(new_entries.len()), "{why}"),
                RegistryCount::Unknown => assert!(count != Some(held.len()) && count != Some(new_entries.len()), "{why}"),
            }
            let past = count.is_some_and(|c| raw_entries_past(&nvs, c));
            assert_eq!(end.left_behind, end.count == RegistryCount::Base && past, "{why}: left behind");
            let answer = restore_answer(RestoreTables::RolledBack, end);
            seen.push((answer.refusal, answer.registry_new, end.left_behind));
            // After a boot: the registry is what the answer says.
            let loaded = full(&boot_registry(&mut nvs));
            assert_eq!(answer.registry_new, loaded == new_entries, "{why}: served");
            let as_it_was = loaded == held && !raw_entries_past(&nvs, held.len()) && count_chunk_clean(&nvs, held.len());
            assert_eq!(answer.refusal == Some(ImportRefusal::StorageFailed), as_it_was, "{why}: code 8 iff unchanged");
            assert!(answer.refusal.is_some(), "{why}");
            if lands(key, op, kind) {
                assert_eq!(answer.refusal, Some(ImportRefusal::StorageFailed), "{why}: a fault that landed is code 8");
            }
            if as_it_was {
                // A normal board still restores.
                let later = persona_additions(&[1, 2]);
                let later: Vec<(u8, StagedPersona)> = later
                    .into_iter()
                    .map(|(m, mut p)| {
                        p.pubkey[0] ^= 0x5a;
                        (m, p)
                    })
                    .collect();
                assert!(personas::restore_room(&nvs, &later, 0).is_ok(), "{why}: refused after a clean rollback");
                assert_eq!(personas::restore_with(&mut nvs, &later, |_| Ok::<_, ()>(())), RegistryRestore::Applied(()), "{why}");
                let mut want = held.clone();
                want.extend(added_entries(&later));
                assert_eq!(full(&boot_registry(&mut nvs)), want, "{why}");
            }
        }
    }
    // Every end state was reached: (a) code 8; (b) code 9 with entries left
    // behind; (c) code 9 with the count still new and the personas served.
    let code8 = Some(ImportRefusal::StorageFailed);
    let code9 = Some(ImportRefusal::StorageFault);
    assert!(seen.contains(&(code8, false, false)), "(a) {seen:?}");
    assert!(seen.contains(&(code9, false, true)), "(b) {seen:?}");
    assert!(seen.contains(&(code9, true, false)), "(c) {seen:?}");
}

/// A rollback clears only the chunks the restore wrote: a fault at each
/// write of a restore that spans pc0's tail and pc1 leaves, after a boot,
/// pc0 byte for byte as it was (cut back to the same entries) and no chunk
/// past the count behind, whatever it reached, including a write that
/// reported failure but landed.
#[test]
fn a_rollback_clears_only_the_chunks_it_wrote() {
    for (key, kind) in [
        ("pc0", FaultKind::WriteFailBeforeCommit),
        ("pc0", FaultKind::WriteCommitsWithError),
        ("pc1", FaultKind::WriteFailBeforeCommit),
        ("pc1", FaultKind::WriteCommitsWithError),
        ("pcnt", FaultKind::WriteFailBeforeCommit),
    ] {
        let (mut nvs, _engine, _) = three_saved_tables(1);
        let held = seed_registry(&mut nvs, Base::Entries(10));
        let before = chunks(&nvs);
        assert!(before[1].is_none());
        let additions = persona_additions(&vec![0; 20]);
        nvs.backend.fail_once(NvsOp::SetBlob, key, kind);
        let outcome = personas::restore_with(&mut nvs, &additions, |_| Ok::<_, ()>(()));
        let why = format!("{key} {kind:?}");
        assert_eq!(outcome, RegistryRestore::RegistryFailed { end: RegistryEnd::UNCHANGED }, "{why}");
        // A write that failed blocks its key until the next boot, so the
        // clear of that one chunk may wait for the boot trim.
        assert_eq!(full(&boot_registry(&mut nvs)), held, "{why}");
        let now = chunks(&nvs);
        assert_eq!(now, before, "{why}: not as it was");
    }
}

/// The boot trim leaves a cut restore's chunk wholly past the count on
/// flash. Ordinary adds grow over it, up to the cap, and load exactly what
/// they should; a different backup's restore is refused while it is there
/// (it would not rewrite the chunk identically) and allowed once adds have
/// grown the count over it. The same backup's is allowed at once
/// (`the_same_backup_retried_after_a_cut_restore_succeeds`).
#[test]
fn a_stale_chunk_past_the_count_is_never_in_the_way() {
    let additions = persona_additions(&[0, 1, 2, 0, 1, 2, 0]);
    let leftovers = |nvs: &mut EspNvs<NvsDefault>| -> Vec<Entry> {
        let held = seed_registry(nvs, Base::Entries(14));
        // Every chunk written, the count not: pc0 then pc1, then the cut.
        nvs.backend.cut_after_writes(2);
        let _ = personas::restore_with(nvs, &additions, |_| Ok::<_, ()>(()));
        let loaded = full(&boot_registry(nvs));
        assert_eq!(loaded, held);
        assert!(nvs.backend.contains("pc1"), "the cut left pc1 past the count");
        held
    };
    let after = |i: u8| -> Entry {
        (1u8, format!("nostr:persona:after-{i}"), u32::from(i), Some(format!("after {i}")), persona_key(0xa0 + i))
    };
    let add = |nvs: &mut EspNvs<NvsDefault>, e: &Entry| {
        personas::add(nvs, e.0, &e.1, e.2, e.3.as_deref(), &e.4, Drop).unwrap();
    };
    // Adds across the boundary, to the cap.
    let (mut nvs, _engine, _) = three_saved_tables(1);
    let mut want = leftovers(&mut nvs);
    for i in 14..personas::MAX_PERSONAS {
        let e = after(i);
        add(&mut nvs, &e);
        want.push(e);
    }
    assert_eq!(full(&boot_registry(&mut nvs)), want, "adds over a stale chunk");
    // A restore: refused while the stale chunk is past the count, allowed
    // once two adds have taken the count into it.
    let (mut nvs, _engine, _) = three_saved_tables(1);
    let mut want = leftovers(&mut nvs);
    let later: Vec<(u8, StagedPersona)> = persona_additions(&[2, 2, 2, 2])
        .into_iter()
        .map(|(m, mut p)| {
            p.pubkey[0] ^= 0x55;
            (m, p)
        })
        .collect();
    assert_eq!(personas::restore_room(&nvs, &later, 0), Err(personas::RESTORE_NEEDS_REPAIR));
    for i in 14..17 {
        let e = after(i);
        add(&mut nvs, &e);
        want.push(e);
    }
    assert!(personas::restore_room(&nvs, &later, 0).is_ok());
    assert_eq!(personas::restore_with(&mut nvs, &later, |_| Ok::<_, ()>(())), RegistryRestore::Applied(()));
    want.extend(added_entries(&later));
    assert_eq!(full(&boot_registry(&mut nvs)), want, "a restore once the count is past the stale chunk");
}

/// The room check plans the `pcnt` = 0 write a board with no count gets
/// first: with headroom for the chunks and one count write only, it refuses
/// rather than let the hold run out of room part-way.
#[test]
fn the_room_check_counts_the_first_count_write_on_a_board_with_none() {
    let additions = persona_additions(&[0, 1, 2]);
    let fits = |seed: fn(&mut EspNvs<NvsDefault>)| {
        (0..200)
            .find(|h| {
                let (mut nvs, _, _) = three_saved_tables(1);
                seed(&mut nvs);
                nvs.backend.limit_headroom(*h);
                personas::restore_room(&nvs, &additions, 0).is_ok()
            })
            .expect("some headroom fits")
    };
    let none = fits(|_| {});
    let empty = fits(|nvs| nvs.backend.seed("pcnt", &[0]));
    assert!(none >= empty, "no count needs no less room than pcnt = 0 ({none} against {empty})");
    // At the headroom the check passes, the hold writes it all.
    let (mut nvs, _, _) = three_saved_tables(1);
    nvs.backend.limit_headroom(none);
    assert_eq!(personas::restore_with(&mut nvs, &additions, |_| Ok::<_, ()>(())), RegistryRestore::Applied(()));
    assert_eq!(full(&boot_registry(&mut nvs)), added_entries(&additions));
}

/// Personas alone: the registry commits and `then` writes nothing.
#[test]
fn a_restore_of_personas_alone_writes_no_table() {
    let (mut nvs, _engine, _) = three_saved_tables(1);
    let additions = persona_additions(&[1, 1]);
    nvs.backend.take_log();
    let outcome = personas::restore_with(&mut nvs, &additions, |_| Ok::<_, ()>(()));
    assert_eq!(outcome, RegistryRestore::Applied(()));
    assert!(nvs.backend.take_log().iter().all(|(k, op)| *op != NvsOp::SetBlob || k.starts_with("pc")));
    assert_eq!(full(&boot_registry(&mut nvs)), added_entries(&additions));
}

/// A chunk write that fails, or a count write that fails though its bytes
/// landed: the restore stops before the tables, and the count is old.
#[test]
fn a_failed_registry_write_stops_before_the_tables() {
    for (key, kind) in [
        ("pc0", FaultKind::WriteFailBeforeCommit),
        ("pc1", FaultKind::WriteFailBeforeCommit),
        ("pcnt", FaultKind::WriteCommitsWithError),
        ("pcnt", FaultKind::WriteFailBeforeCommit),
    ] {
        let (mut nvs, mut engine, old_tables) = three_saved_tables(2);
        let held = seed_registry(&mut nvs, Base::Entries(14));
        let additions = persona_additions(&[0, 1, 2, 0]);
        let plan = restore_plan(&[3, 3, 3], &[0, 1, 2]);
        nvs.backend.fail_once(NvsOp::SetBlob, key, kind);
        let mut ran = false;
        let outcome = personas::restore_with(&mut nvs, &additions, |nvs| {
            ran = true;
            apply_tables(&mut engine, plan)(nvs)
        });
        assert!(!ran, "{key}: the tables were written after a failed registry write");
        assert_eq!(outcome, RegistryRestore::RegistryFailed { end: RegistryEnd::UNCHANGED }, "{key} {kind:?}");
        assert_eq!(full(&boot_registry(&mut nvs)), held, "{key}");
        assert!(nothing_past_the_count(&nvs, held.len()), "{key}");
        let reloaded = reload_three(&mut nvs);
        for m in 0..3u8 {
            assert!(tables_identical(reloaded.list_slots(m), &old_tables[usize::from(m)]), "{key} master {m}");
        }
    }
}

/// The pre-card check: the registry's cap, and the flash with the hot floor
/// raised to the table the restore writes next.
#[test]
fn the_restore_room_check_counts_the_cap_and_the_tables_floor() {
    let mut nvs = EspNvs::new();
    seed_registry(&mut nvs, Base::Entries(personas::MAX_PERSONAS - 2));
    assert!(personas::restore_room(&nvs, &persona_additions(&[0, 0]), 0).is_ok());
    assert!(personas::restore_room(&nvs, &persona_additions(&[0, 0, 0]), 0).is_err());
    assert!(personas::restore_room(&nvs, &[], 0).is_ok());

    // Room for the chunks alone, but not once the next table's in-place
    // rewrite must still fit after them.
    let (mut nvs, _, _) = three_saved_tables(1);
    seed_registry(&mut nvs, Base::Entries(2));
    let additions = persona_additions(&[0, 1, 2, 0, 1, 2]);
    let fits_at = (0..200).find(|h| {
        nvs.backend.limit_headroom(*h);
        personas::restore_room(&nvs, &additions, 0).is_ok()
    });
    let headroom = fits_at.expect("some headroom fits");
    nvs.backend.limit_headroom(headroom);
    assert!(personas::restore_room(&nvs, &additions, 0).is_ok());
    assert!(personas::restore_room(&nvs, &additions, 6_000).is_err());
    // And the hold writes what the check passed, in place.
    let outcome = personas::restore_with(&mut nvs, &additions, |_| Ok::<_, ()>(()));
    assert_eq!(outcome, RegistryRestore::Applied(()));
    // One entry less of headroom: refused before the card.
    let (mut nvs, _, _) = three_saved_tables(1);
    seed_registry(&mut nvs, Base::Entries(2));
    nvs.backend.limit_headroom(headroom - 1);
    assert!(personas::restore_room(&nvs, &additions, 0).is_err());
}

/// The boot-time trim: only the chunk the count ends inside is cut back;
/// nothing with no count, nothing wholly past the count, nothing under a
/// legacy registry.
#[test]
fn the_trim_cuts_back_only_the_chunk_the_count_ends_inside() {
    let stray = heartwood_common::persona_pack::encode_chunk(&[heartwood_common::persona_pack::PackedPersona {
        master_slot: 0,
        index: 0,
        pubkey: persona_key(9),
        purpose: "p".into(),
        name: None,
    }])
    .unwrap();
    // No count at all: nothing is touched.
    let mut nvs = EspNvs::new();
    nvs.backend.seed("pc0", &stray);
    nvs.backend.seed("pc2", &stray);
    personas::trim_past_count(&mut nvs).unwrap();
    assert!(nvs.backend.contains("pc0") && nvs.backend.contains("pc2"));
    // A count inside chunk 0 with more entries stored: cut to the count;
    // chunk 1, wholly past it, stays.
    let mut nvs = EspNvs::new();
    let held = seed_registry(&mut nvs, Base::Entries(5));
    nvs.backend.seed("pcnt", &[3]);
    nvs.backend.seed("pc1", &stray);
    personas::trim_past_count(&mut nvs).unwrap();
    assert!(count_chunk_clean(&nvs, 3));
    assert_eq!(nvs.backend.get("pc1"), Some(stray.clone()));
    assert_eq!(full(&personas::load_all(&nvs)), held[..3].to_vec());
    // Idempotent.
    nvs.backend.take_log();
    personas::trim_past_count(&mut nvs).unwrap();
    assert!(nvs.backend.take_log().iter().all(|(_, op)| *op != NvsOp::SetBlob && *op != NvsOp::Remove));
    // A count on a chunk boundary: nothing to cut.
    let mut nvs = EspNvs::new();
    seed_registry(&mut nvs, Base::Entries(16));
    nvs.backend.seed("pc1", &stray);
    nvs.backend.take_log();
    personas::trim_past_count(&mut nvs).unwrap();
    assert!(nvs.backend.take_log().iter().all(|(_, op)| *op != NvsOp::SetBlob && *op != NvsOp::Remove));
    // A legacy registry not yet migrated is left alone.
    let mut nvs = EspNvs::new();
    nvs.backend.seed("persona_count", &[2]);
    nvs.backend.seed("pc0", &stray);
    personas::trim_past_count(&mut nvs).unwrap();
    assert!(nvs.backend.contains("pc0"));
}

/// The commit write fails though it lands (`pcnt` = total), and putting the
/// count back fails before committing: `RegistryFailed` with the count at
/// the total. The answer is code 9 and the additions are served, as the
/// board serves them after a boot (#331 review). (A board with no count
/// writes `pcnt` = 0 first, which the faults would hit instead.)
#[test]
fn a_failed_commit_whose_count_cannot_go_back_serves_the_new_registry() {
    use heartwood_common::backup::{restore_answer, ImportRefusal, RestoreTables};
    for base in [Base::Empty, Base::Entries(5), Base::Entries(16)] {
        let why = format!("{base:?}");
        let (mut nvs, _engine, _) = three_saved_tables(1);
        let held = seed_registry(&mut nvs, base);
        let additions = persona_additions(&[0, 1, 2]);
        // The commit, then the put-back: the two `pcnt` writes, in turn.
        nvs.backend.fail_once(NvsOp::SetBlob, "pcnt", FaultKind::WriteCommitsWithError);
        nvs.backend.fail_once(NvsOp::SetBlob, "pcnt", FaultKind::WriteFailBeforeCommit);
        let mut ran = false;
        let outcome = personas::restore_with(&mut nvs, &additions, |_| {
            ran = true;
            Ok::<_, ()>(())
        });
        nvs.backend.clear_faults();
        assert!(!ran, "{why}: the tables ran");
        assert_eq!(outcome, RegistryRestore::RegistryFailed { end: RegistryEnd::NEW }, "{why}");
        let answer = restore_answer(RestoreTables::NotRun, RegistryEnd::NEW);
        assert_eq!(answer.refusal, Some(ImportRefusal::StorageFault), "{why}");
        assert!(answer.registry_new, "{why}");
        let mut new_entries = held.clone();
        new_entries.extend(added_entries(&additions));
        assert_eq!(raw_count(&nvs), Some(new_entries.len()), "{why}");
        assert_eq!(full(&boot_registry(&mut nvs)), new_entries, "{why}: served after a boot");
    }
}

/// `registry_end`'s own reads failing. The count unreadable after a put-back
/// that failed (the reviewer's S3): flash holds the new total, RAM does not
/// serve it, and a retry before a restart would add the personas twice, so
/// persona restores wait for the restart (code 13 before the card, nothing
/// written), pairings alone still restore, and after the restart the board
/// serves each persona once. A chunk past the count that cannot be read is
/// reported as left behind (code 9), never as clean.
#[test]
fn registry_end_reads_that_fail_are_never_reported_clean() {
    use heartwood_common::backup::{restore_answer, ImportRefusal, RestoreTables};
    let (mut nvs, _engine, _) = three_saved_tables(1);
    let held = seed_registry(&mut nvs, Base::Entries(5));
    let additions = persona_additions(&[0, 0, 0]);
    let outcome = personas::restore_with(&mut nvs, &additions, |nvs| {
        nvs.backend.fail_once(NvsOp::SetBlob, "pcnt", FaultKind::WriteFailBeforeCommit);
        nvs.backend.push_fault(Fault { op: NvsOp::GetBlob, key: Some("pcnt".into()), remaining_calls: 2, kind: FaultKind::ReadError });
        Err::<(), ()>(())
    });
    nvs.backend.clear_faults();
    let end = end_of(&outcome).unwrap();
    assert_eq!(end, RegistryEnd { count: RegistryCount::Unknown, left_behind: false });
    assert!(end.wait_for_restart());
    let answer = restore_answer(RestoreTables::RolledBack, end);
    assert_eq!(answer.refusal, Some(ImportRefusal::StorageFault));
    assert!(!answer.registry_new, "an unreadable count is not served");
    let mut new_entries = held.clone();
    new_entries.extend(added_entries(&additions));
    assert_eq!(raw_count(&nvs), Some(new_entries.len()), "flash holds the new total");
    // The retry: RAM lacks the additions, so the host's plan sends them all.
    let before = (chunks(&nvs), nvs.backend.get("pcnt"));
    assert_eq!(personas::restore_room(&nvs, &additions, 0), Err(personas::RESTORE_RESTART_FIRST));
    nvs.backend.take_log();
    assert_eq!(personas::restore_with(&mut nvs, &additions, |_| Ok::<_, ()>(())), RegistryRestore::RegistryFailed { end: RegistryEnd::UNCHANGED });
    assert!(nvs.backend.take_log().iter().all(|(_, op)| *op != NvsOp::SetBlob && *op != NvsOp::Remove), "wrote");
    assert_eq!((chunks(&nvs), nvs.backend.get("pcnt")), before);
    // Pairings alone are not held.
    assert_eq!(personas::restore_room(&nvs, &[], 0), Ok(()));
    assert_eq!(personas::restore_with(&mut nvs, &[], |_| Ok::<_, ()>(())), RegistryRestore::Applied(()));
    // After the restart: each persona once, and restores are open again.
    let loaded = full(&boot_registry(&mut nvs));
    assert_eq!(loaded, new_entries);
    let later: Vec<(u8, StagedPersona)> = persona_additions(&[1])
        .into_iter()
        .map(|(m, mut p)| {
            p.pubkey[0] ^= 0x3c;
            (m, p)
        })
        .collect();
    assert_eq!(personas::restore_room(&nvs, &later, 0), Ok(()));

    // A chunk past the count unreadable when the end is read: the count is
    // back, but nothing proves the chunks clear, so left behind.
    let (mut nvs, _engine, _) = three_saved_tables(1);
    let held = seed_registry(&mut nvs, Base::Entries(5));
    let outcome = personas::restore_with(&mut nvs, &persona_additions(&[0, 1, 2]), |nvs| {
        nvs.backend.fail_once(NvsOp::BlobLen, "pc3", FaultKind::ReadError);
        Err::<(), ()>(())
    });
    nvs.backend.clear_faults();
    let end = end_of(&outcome).unwrap();
    assert_eq!(end, RegistryEnd { count: RegistryCount::Base, left_behind: true });
    assert_eq!(restore_answer(RestoreTables::RolledBack, end).refusal, Some(ImportRefusal::StorageFault));
    assert_eq!(full(&boot_registry(&mut nvs)), held);

    // The count's presence unreadable when the end is read (the tables
    // could not be put back, so nothing read `pcnt` before): unknown, and
    // persona restores wait for the restart.
    let (mut nvs, _engine, _) = three_saved_tables(1);
    seed_registry(&mut nvs, Base::Entries(5));
    let outcome = personas::restore_with(&mut nvs, &persona_additions(&[0, 1]), |nvs| {
        nvs.backend.fail_once(NvsOp::BlobLen, "pcnt", FaultKind::ReadError);
        Err::<(), _>(BackupApply::StorageFault)
    });
    nvs.backend.clear_faults();
    assert_eq!(end_of(&outcome).unwrap().count, RegistryCount::Unknown);
    assert_eq!(personas::restore_room(&nvs, &persona_additions(&[2]), 0), Err(personas::RESTORE_RESTART_FIRST));
    let _ = boot_registry(&mut nvs);
    assert!(personas::restore_room(&nvs, &persona_additions(&[2]).into_iter().map(|(m, mut p)| { p.pubkey[0] ^= 0x77; (m, p) }).collect::<Vec<_>>(), 0).is_ok());
}

// ---------------------------------------------------------------------------
// A retry of the same backup over what a cut left (PR B): chunks wholly past
// the count are started afresh only when they hold exactly a prefix of what
// the restore writes there (`persona_pack::retry_rewrites_identically`).
// ---------------------------------------------------------------------------

/// The additions a backup of `entries` plans on a board that counts none of
/// them, in the order given.
fn additions_of(entries: &[Entry]) -> Vec<(u8, StagedPersona)> {
    entries
        .iter()
        .map(|(m, purpose, index, name, key)| {
            (*m, StagedPersona { purpose: purpose.clone(), index: *index, name: name.clone(), pubkey: *key })
        })
        .collect()
}

/// `n` personas of one identity, added the ordinary way: the order an
/// export (identity by identity) lists them in, too.
fn seed_one_identity(nvs: &mut EspNvs<NvsDefault>, n: u8) -> Vec<Entry> {
    let held: Vec<Entry> = (0..n)
        .map(|i| (0u8, format!("nostr:persona:one-{i}"), u32::from(i), (i % 3 != 1).then(|| format!("one {i}")), persona_key(0x40 + i)))
        .collect();
    for (m, purpose, index, name, key) in &held {
        personas::add(nvs, *m, purpose, *index, name.as_deref(), key, Drop).unwrap();
    }
    held
}

/// The same backup again: allowed before the card, applied, and the board
/// loads exactly `held` then the additions, then takes an ordinary add.
fn retry_succeeds(nvs: &mut EspNvs<NvsDefault>, held: &[Entry], additions: &[(u8, StagedPersona)], why: &str) {
    assert_eq!(personas::restore_room(nvs, additions, 0), Ok(()), "{why}: refused before the card");
    assert_eq!(personas::restore_with(nvs, additions, |_| Ok::<_, ()>(())), RegistryRestore::Applied(()), "{why}");
    let mut want = held.to_vec();
    want.extend(added_entries(additions));
    assert_eq!(full(&boot_registry(nvs)), want, "{why}: loaded");
    assert!(nothing_past_the_count(nvs, want.len()), "{why}: leftovers past the new count");
    adds_after(nvs, &want, why);
}

/// Refused before the card and at the hold, nothing written, every chunk
/// and the count byte for byte as they were, across boots.
fn retry_refused(nvs: &mut EspNvs<NvsDefault>, additions: &[(u8, StagedPersona)], why: &str) {
    let before = (chunks(nvs), nvs.backend.get("pcnt"));
    assert_eq!(personas::restore_room(nvs, additions, 0), Err(personas::RESTORE_NEEDS_REPAIR), "{why}: before the card");
    nvs.backend.take_log();
    let mut ran = false;
    let outcome = personas::restore_with(nvs, additions, |_| {
        ran = true;
        Ok::<_, ()>(())
    });
    assert!(!ran, "{why}: the tables ran");
    assert_eq!(outcome, RegistryRestore::RegistryFailed { end: RegistryEnd::UNCHANGED }, "{why}");
    assert!(nvs.backend.take_log().iter().all(|(_, op)| *op != NvsOp::SetBlob && *op != NvsOp::Remove), "{why}: wrote");
    assert_eq!((chunks(nvs), nvs.backend.get("pcnt")), before, "{why}: changed");
    for boot in 0..2 {
        let _ = boot_tolerant(nvs);
        assert_eq!((chunks(nvs), nvs.backend.get("pcnt")), before, "{why} boot {boot}: changed");
    }
}

/// Cut a restore of `additions` after `cut` writes, from `base`: `Some`
/// with what is held when the cut left the registry old with entries
/// wholly past the count, `None` otherwise.
fn cut_restore(nvs: &mut EspNvs<NvsDefault>, base: Base, additions: &[(u8, StagedPersona)], cut: usize) -> Option<Vec<Entry>> {
    let held = seed_registry(nvs, base);
    nvs.backend.cut_after_writes(cut);
    let _ = personas::restore_with(nvs, additions, |_| Ok::<_, ()>(()));
    let loaded = full(&boot_registry(nvs));
    (loaded == held && raw_entries_past(nvs, held.len())).then_some(held)
}

/// A board on which a cut restore of `additions` from a blank registry
/// (no count) left entries in pc0 and pc1 past the count.
fn cut_after_pc1(additions: &[(u8, StagedPersona)]) -> EspNvs<NvsDefault> {
    for cut in 0..8 {
        let (mut nvs, _engine, _) = three_saved_tables(1);
        if cut_restore(&mut nvs, Base::NoCount, additions, cut).is_some() && nvs.backend.contains("pc1") {
            return nvs;
        }
    }
    panic!("no cut left pc0 and pc1 past the count");
}

/// The review's measured dead ends, swept: a restore cut after every write,
/// from a blank board (no count, or `pcnt` = 0) restoring 20 (pc0 then pc1),
/// five personas restoring 15 (pc0's tail then pc1), and 14 restoring 17
/// (pc0's tail, then all but one of pc1, leaving room for the add after:
/// the harness caps at 32, so a third chunk stands in the pure layout
/// test). Wherever the cut leaves entries past the count, the same backup
/// retried succeeds at once and loads exactly; it used to take 17, 12 and
/// 16 ordinary adds to clear.
#[test]
fn the_same_backup_retried_after_a_cut_restore_succeeds() {
    let mut reached = Vec::new();
    for (base, adding) in [(Base::NoCount, 20usize), (Base::Empty, 20), (Base::Entries(5), 15), (Base::Entries(14), 17)] {
        let additions = persona_additions(&(0..adding).map(|i| (i % 3) as u8).collect::<Vec<_>>());
        for cut in 0..=6 {
            let (mut nvs, _engine, _) = three_saved_tables(1);
            let Some(held) = cut_restore(&mut nvs, base, &additions, cut) else { continue };
            let past: Vec<bool> = chunks(&nvs).iter().map(Option::is_some).collect();
            reached.push((format!("{base:?}"), past.clone()));
            retry_succeeds(&mut nvs, &held, &additions, &format!("{base:?} +{adding} cut {cut}, chunks {past:?}"));
        }
    }
    // A blank board cut after pc0 alone, and after pc0 and pc1.
    for blank in ["NoCount", "Empty"] {
        assert!(reached.contains(&(blank.into(), vec![true, false, false, false])), "{blank}: pc0 alone {reached:?}");
        assert!(reached.contains(&(blank.into(), vec![true, true, false, false])), "{blank}: pc0 and pc1 {reached:?}");
    }
    assert!(reached.iter().any(|(b, _)| b == "Entries(5)"), "{reached:?}");
    assert!(reached.iter().any(|(b, _)| b == "Entries(14)"), "{reached:?}");
}

/// A different backup after a cut is refused and changes nothing: a
/// persona that differs in any field, the leftovers shifted by one, a plan
/// shorter than the leftovers, and one whose last chunk stops short of a
/// chunk the cut left behind (data past the new total's chunk).
#[test]
fn a_different_backup_after_a_cut_restore_is_refused() {
    let additions = persona_additions(&(0..20).map(|i| (i % 3) as u8).collect::<Vec<_>>());
    let tweaks: [(&str, fn(&mut Vec<(u8, StagedPersona)>)); 9] = [
        ("identity", |a| a[17].0 ^= 1),
        ("index", |a| a[17].1.index += 1),
        ("key", |a| a[17].1.pubkey[0] ^= 1),
        ("purpose", |a| a[17].1.purpose.push('x')),
        ("label", |a| a[16].1.name = Some("changed".into())),
        ("label gone", |a| a[16].1.name = None),
        ("shifted", |a| {
            let first = a.remove(0);
            a.push(first);
        }),
        ("one fewer", |a| {
            a.pop();
        }),
        ("short of pc1", |a| a.truncate(16)),
    ];
    for (why, tweak) in tweaks {
        let mut nvs = cut_after_pc1(&additions);
        let mut other = additions.clone();
        tweak(&mut other);
        retry_refused(&mut nvs, &other, why);
    }
    // A chunk past the plan's last chunk that holds data, after a cut that
    // left the plan's own chunk a true prefix: still refused.
    let (mut nvs, _engine, _) = three_saved_tables(1);
    let held = seed_registry(&mut nvs, Base::Entries(3));
    nvs.backend.seed("pc1", &heartwood_common::persona_pack::encode_chunk(&[PackedPersona {
        master_slot: 2,
        index: 9,
        pubkey: persona_key(0x99),
        purpose: "nostr:persona:stray".into(),
        name: None,
    }]).unwrap());
    assert_eq!(full(&boot_registry(&mut nvs)), held);
    retry_refused(&mut nvs, &persona_additions(&[0, 1]), "data past the new total's chunk");
    // And an undecodable chunk after a prefix.
    let mut nvs = cut_after_pc1(&additions);
    nvs.backend.seed("pc1", &[0xff, 0x00, 0x13]);
    retry_refused(&mut nvs, &additions, "undecodable pc1");
}

use heartwood_common::persona_pack::PackedPersona;

/// A's end state (b): a rollback whose clear failed leaves the restore's
/// entries past the count (code 9, `left_behind`). The same backup retried
/// once the board has booted succeeds.
#[test]
fn the_same_backup_retried_after_a_failed_rollback_clear_succeeds() {
    for (base, adding, key) in [(Base::Entries(5), 20usize, "pc1"), (Base::NoCount, 20, "pc1"), (Base::NoCount, 20, "pc0")] {
        let why = format!("{base:?} +{adding}, {key} not removed");
        let (mut nvs, _engine, _) = three_saved_tables(1);
        let held = seed_registry(&mut nvs, base);
        let additions = persona_additions(&vec![1; adding]);
        let outcome = personas::restore_with(&mut nvs, &additions, |nvs| {
            nvs.backend.fail_once(NvsOp::Remove, key, FaultKind::RemoveFail);
            Err::<(), ()>(())
        });
        nvs.backend.clear_faults();
        assert_eq!(outcome, RegistryRestore::ThenFailed { value: (), end: RegistryEnd { count: RegistryCount::Base, left_behind: true } }, "{why}");
        assert_eq!(full(&boot_registry(&mut nvs)), held, "{why}");
        retry_succeeds(&mut nvs, &held, &additions, &why);
    }
}

/// A lost `pcnt` (base 0) over chunks holding exactly what an identical
/// backup writes is repaired: the retry passes, and the board ends with the
/// same chunks byte for byte and its count back. Personas newer than the
/// backup, or a registry whose order is not the backup's (identity by
/// identity), are refused and left byte for byte; the latter is the limit
/// of the repair, since only creation order in identity groups matches.
#[test]
fn a_lost_count_is_repaired_only_by_a_backup_that_rewrites_it_identically() {
    let (mut nvs, _engine, _) = three_saved_tables(1);
    let held = seed_one_identity(&mut nvs, 20);
    let original = (chunks(&nvs), nvs.backend.get("pcnt"));
    nvs.remove("pcnt").unwrap();
    assert!(full(&boot_tolerant(&mut nvs)).is_empty());
    let additions = additions_of(&held);
    retry_succeeds(&mut nvs, &[], &additions, "identical backup");

    let (mut nvs, _engine, _) = three_saved_tables(1);
    let held = seed_one_identity(&mut nvs, 20);
    nvs.remove("pcnt").unwrap();
    assert_eq!(personas::restore_with(&mut nvs, &additions_of(&held), |_| Ok::<_, ()>(())), RegistryRestore::Applied(()));
    assert_eq!((chunks(&nvs), nvs.backend.get("pcnt")), original, "not as before the count was lost");

    // Newer than the backup: two (pc1 longer than planned) or five (pc1
    // not planned at all) personas made after it.
    for backed_up in [18usize, 15] {
        let (mut nvs, _engine, _) = three_saved_tables(1);
        let held = seed_one_identity(&mut nvs, 20);
        nvs.remove("pcnt").unwrap();
        retry_refused(&mut nvs, &additions_of(&held[..backed_up]), &format!("backup of {backed_up}"));
    }
    // Two identities made alternately: the backup lists them identity by
    // identity, which is not the order on flash.
    let (mut nvs, _engine, _) = three_saved_tables(1);
    let held = seed_registry(&mut nvs, Base::Entries(20));
    nvs.remove("pcnt").unwrap();
    let mut grouped = held.clone();
    grouped.sort_by_key(|e| e.0);
    retry_refused(&mut nvs, &additions_of(&grouped), "interleaved identities");
}

/// A cut ordinary `add` at a chunk boundary (count 16, pc1 written with its
/// one entry, `pcnt` not): refused unless the restore plans exactly that
/// entry first, in which case it succeeds.
#[test]
fn a_cut_add_at_a_boundary_is_refused_unless_planned_there() {
    let entry: Entry = (1, "nostr:persona:cut".into(), 4, Some("cut".into()), persona_key(0xc4));
    let leftover = || -> (EspNvs<NvsDefault>, Vec<Entry>) {
        for cut in 0..4 {
            let (mut nvs, _engine, _) = three_saved_tables(1);
            let held = seed_one_identity(&mut nvs, 16);
            nvs.backend.cut_after_writes(cut);
            let _ = personas::add(&mut nvs, entry.0, &entry.1, entry.2, entry.3.as_deref(), &entry.4, Drop);
            if full(&boot_registry(&mut nvs)) == held && nvs.backend.contains("pc1") {
                return (nvs, held);
            }
        }
        panic!("no cut left pc1 past the count");
    };
    let more = persona_additions(&[2, 0]);
    let mut planned = additions_of(std::slice::from_ref(&entry));
    planned.extend(more.clone());
    let (mut nvs, held) = leftover();
    retry_succeeds(&mut nvs, &held, &planned, "the cut entry planned first");

    for (why, additions) in [
        ("not planned", more.clone()),
        ("planned second", {
            let mut a = more.clone();
            a.extend(additions_of(std::slice::from_ref(&entry)));
            a
        }),
        ("planned with another label", {
            let mut a = additions_of(std::slice::from_ref(&entry));
            a[0].1.name = Some("other".into());
            a
        }),
    ] {
        let (mut nvs, _) = leftover();
        retry_refused(&mut nvs, &additions, why);
    }
}

/// A retry that passes over a chunk holding a prefix and then rolls back
/// (the table apply fails) cuts that chunk back to what it held instead of
/// removing it, so code 8 still means the board is as it was. A fault at
/// each rollback write is reported as what flash holds: `left_behind` is
/// more past the count than before the retry, and code 8 is answered
/// exactly when every chunk is byte for byte as it was after a boot.
#[test]
fn a_rolled_back_retry_puts_each_leftover_back_as_it_was() {
    use heartwood_common::backup::{restore_answer, ImportRefusal, RestoreTables};
    let faults: [(&str, NvsOp, FaultKind); 8] = [
        ("none", NvsOp::SetBlob, FaultKind::WriteFailBeforeCommit),
        ("pcnt", NvsOp::SetBlob, FaultKind::WriteFailBeforeCommit),
        ("pcnt", NvsOp::SetBlob, FaultKind::WriteCommitsWithError),
        ("pc1", NvsOp::SetBlob, FaultKind::WriteFailBeforeCommit),
        ("pc1", NvsOp::SetBlob, FaultKind::WriteCommitsWithError),
        ("pc1", NvsOp::Remove, FaultKind::RemoveFail),
        ("pc0", NvsOp::SetBlob, FaultKind::WriteFailBeforeCommit),
        ("pc0", NvsOp::Remove, FaultKind::RemoveFail),
    ];
    // (case, board, additions): pc1 holding one of four planned (a cut
    // add), the whole of pc0 and pc1 under a lost count, and a cut restore's
    // pc0 and pc1 from a blank board.
    type Setup = fn(&mut EspNvs<NvsDefault>) -> (Vec<Entry>, Vec<(u8, StagedPersona)>);
    let setups: [(&str, Setup); 3] = [
        ("cut add", |nvs| {
            let held = seed_one_identity(nvs, 16);
            let entry: Entry = (1, "nostr:persona:cut".into(), 4, None, persona_key(0xc4));
            nvs.backend.seed("pc1", &heartwood_common::persona_pack::encode_chunk(&[PackedPersona {
                master_slot: entry.0,
                index: entry.2,
                pubkey: entry.4,
                purpose: entry.1.clone(),
                name: None,
            }]).unwrap());
            let mut a = additions_of(std::slice::from_ref(&entry));
            a.extend(persona_additions(&[2, 0, 1]));
            (held, a)
        }),
        ("lost count", |nvs| {
            let held = seed_one_identity(nvs, 20);
            nvs.remove("pcnt").unwrap();
            (Vec::new(), additions_of(&held))
        }),
        ("cut restore", |nvs| {
            let additions = persona_additions(&(0..20).map(|i| (i % 3) as u8).collect::<Vec<_>>());
            let held = seed_registry(nvs, Base::Empty);
            nvs.backend.cut_after_writes(2);
            let _ = personas::restore_with(nvs, &additions, |_| Ok::<_, ()>(()));
            let _ = boot_registry(nvs);
            (held, additions)
        }),
    ];
    let mut seen = Vec::new();
    for (case, setup) in setups {
        for (key, op, kind) in faults {
            let why = format!("{case}, {key} {op:?} {kind:?}");
            let (mut nvs, _engine, _) = three_saved_tables(1);
            let (held, additions) = setup(&mut nvs);
            let _ = boot_tolerant(&mut nvs);
            let before = chunks(&nvs);
            assert!(before.iter().skip(held.len().div_ceil(16)).any(Option::is_some), "{why}: nothing past the count");
            assert_eq!(personas::restore_room(&nvs, &additions, 0), Ok(()), "{why}: refused");
            let outcome = personas::restore_with(&mut nvs, &additions, |nvs| {
                nvs.backend.fail_once(op, key, kind);
                Err::<(), ()>(())
            });
            nvs.backend.clear_faults();
            let end = end_of(&outcome).expect("failed");
            let mut new_entries = held.clone();
            new_entries.extend(added_entries(&additions));
            let count = raw_count(&nvs);
            match end.count {
                RegistryCount::Base => assert_eq!(count, Some(held.len()), "{why}"),
                RegistryCount::Total => assert_eq!(count, Some(new_entries.len()), "{why}"),
                RegistryCount::Unknown => assert!(count != Some(held.len()) && count != Some(new_entries.len()), "{why}"),
            }
            // More past the count than before the retry, read raw.
            let grown = (held.len().div_ceil(16)..before.len()).any(|c| {
                let had = before[c].as_deref().and_then(heartwood_common::persona_pack::decode_chunk).map_or(0, |e| e.len());
                nvs.backend.get(&format!("pc{c}")).is_some_and(|b| heartwood_common::persona_pack::decode_chunk(&b).is_none_or(|e| e.len() > had))
            });
            assert_eq!(end.left_behind, end.count == RegistryCount::Base && grown, "{why}: left behind");
            let answer = restore_answer(RestoreTables::RolledBack, end);
            seen.push((case, answer.refusal));
            let loaded = full(&boot_registry(&mut nvs));
            assert_eq!(answer.registry_new, loaded == new_entries, "{why}: served");
            let as_it_was = loaded == held && chunks(&nvs) == before;
            assert_eq!(answer.refusal == Some(ImportRefusal::StorageFailed), as_it_was, "{why}: code 8 iff as it was");
            if as_it_was {
                retry_succeeds(&mut nvs, &held, &additions, &format!("{why}, retried"));
            }
        }
    }
    for case in ["cut add", "lost count", "cut restore"] {
        assert!(seen.contains(&(case, Some(ImportRefusal::StorageFailed))), "{case}: never clean {seen:?}");
    }
    assert!(seen.iter().any(|(_, r)| *r == Some(ImportRefusal::StorageFault)), "{seen:?}");
}

/// What the board's "Retry the restore" screen promises, without a restart
/// in between: reach ending (b) by a removal that fails, and by an in-place
/// cut-back that fails (a retry that rolled back over a cut `add`'s pc1),
/// then retry the same backup at once.
#[test]
fn ending_b_is_cleared_by_a_retry_without_a_restart() {
    use heartwood_common::backup::{restore_failure_screen, RestoreFailureScreen, RestoreTables};
    // A removal that fails: a blank board restoring 20.
    let (mut nvs, _engine, _) = three_saved_tables(1);
    let held = seed_registry(&mut nvs, Base::Empty);
    let additions = persona_additions(&(0..20).map(|i| (i % 3) as u8).collect::<Vec<_>>());
    let outcome = personas::restore_with(&mut nvs, &additions, |nvs| {
        nvs.backend.fail_once(NvsOp::Remove, "pc1", FaultKind::RemoveFail);
        Err::<(), ()>(())
    });
    nvs.backend.clear_faults();
    let end = end_of(&outcome).unwrap();
    assert_eq!(restore_failure_screen(RestoreTables::RolledBack, end, personas::retry_needs_restart(&nvs, &additions)), Some(RestoreFailureScreen::RetryRestore), "remove");
    assert_eq!(personas::restore_room(&nvs, &additions, 0), Ok(()), "remove: refused");
    assert_eq!(personas::restore_with(&mut nvs, &additions, |_| Ok::<_, ()>(())), RegistryRestore::Applied(()), "remove");
    let mut want = held.clone();
    want.extend(added_entries(&additions));
    assert_eq!(full(&boot_registry(&mut nvs)), want, "remove");

    // A cut-back that fails: pc1 holds a cut add's one entry, the retry
    // writes four there and rolls back, and cutting pc1 back to one fails.
    let (mut nvs, _engine, _) = three_saved_tables(1);
    let held = seed_one_identity(&mut nvs, 16);
    let entry: Entry = (1, "nostr:persona:cut".into(), 4, None, persona_key(0xc4));
    nvs.backend.seed("pc1", &heartwood_common::persona_pack::encode_chunk(&[PackedPersona {
        master_slot: entry.0,
        index: entry.2,
        pubkey: entry.4,
        purpose: entry.1.clone(),
        name: None,
    }]).unwrap());
    let mut additions = additions_of(std::slice::from_ref(&entry));
    additions.extend(persona_additions(&[2, 0, 1]));
    let outcome = personas::restore_with(&mut nvs, &additions, |nvs| {
        nvs.backend.fail_once(NvsOp::SetBlob, "pc1", FaultKind::WriteFailBeforeCommit);
        Err::<(), ()>(())
    });
    nvs.backend.clear_faults();
    let end = end_of(&outcome).unwrap();
    assert_eq!(restore_failure_screen(RestoreTables::RolledBack, end, personas::retry_needs_restart(&nvs, &additions)), Some(RestoreFailureScreen::RetryRestore), "cut-back");
    let room = personas::restore_room(&nvs, &additions, 0);
    let retried = personas::restore_with(&mut nvs, &additions, |_| Ok::<_, ()>(()));
    eprintln!("cut-back retry without a restart: room {room:?}, outcome {retried:?}");
    assert_eq!(room, Ok(()), "cut-back: refused");
    assert_eq!(retried, RegistryRestore::Applied(()), "cut-back: the retry failed without a restart");
    let mut want = held.clone();
    want.extend(added_entries(&additions));
    assert_eq!(full(&boot_registry(&mut nvs)), want, "cut-back");
}

// ---------------------------------------------------------------------------
// Review of #331 and #332 (beta.49 follow-ups).
// ---------------------------------------------------------------------------

/// Ending (b) over a retry whose chunk held a prefix and outgrows one NVS
/// chunk (over 400 B): a failed write of it blocks the key until a restart,
/// so a same-boot retry cannot write it. The screen says so (reviewer's R7):
/// "Restart board / then retry", and after a restart the same retry
/// succeeds. The forward write landing with an error, and the cut-back
/// failing, both reach it.
#[test]
fn ending_b_with_a_blocked_key_says_restart_then_retry() {
    use heartwood_common::backup::{restore_answer, restore_failure_screen, ImportRefusal, RestoreFailureScreen, RestoreTables};
    for (case, kind) in [("forward write lands with an error", FaultKind::WriteCommitsWithError), ("cut-back fails", FaultKind::WriteFailBeforeCommit)] {
        let (mut nvs, _engine, _) = three_saved_tables(1);
        let held = seed_one_identity(&mut nvs, 16);
        let additions = persona_additions(&[0; 12]);
        let prefix: Vec<PackedPersona> = additions[..7]
            .iter()
            .map(|(m, p)| PackedPersona { master_slot: *m, index: p.index, pubkey: p.pubkey, purpose: p.purpose.clone(), name: p.name.clone() })
            .collect();
        let encoded = heartwood_common::persona_pack::encode_chunk(&prefix).unwrap();
        assert!(encoded.len() > 400, "{case}: the leftover must outgrow one NVS chunk");
        nvs.backend.seed("pc1", &encoded);
        let _ = boot_tolerant(&mut nvs);
        assert!(!personas::retry_needs_restart(&nvs, &additions), "{case}: nothing blocked yet");
        let outcome = if case.starts_with("forward") {
            nvs.backend.fail_once(NvsOp::SetBlob, "pc1", kind);
            personas::restore_with(&mut nvs, &additions, |_| Err::<(), ()>(()))
        } else {
            personas::restore_with(&mut nvs, &additions, |nvs| {
                nvs.backend.fail_once(NvsOp::SetBlob, "pc1", kind);
                Err::<(), ()>(())
            })
        };
        nvs.backend.clear_faults();
        let tables = match outcome {
            RegistryRestore::RegistryFailed { .. } => RestoreTables::NotRun,
            _ => RestoreTables::RolledBack,
        };
        let end = end_of(&outcome).unwrap();
        assert_eq!(end, RegistryEnd { count: RegistryCount::Base, left_behind: true }, "{case}");
        assert_eq!(restore_answer(tables, end).refusal, Some(ImportRefusal::StorageFault), "{case}");
        let blocked = personas::retry_needs_restart(&nvs, &additions);
        assert!(blocked, "{case}: pc1 is blocked");
        assert_eq!(restore_failure_screen(tables, end, blocked), Some(RestoreFailureScreen::RestartThenRetry), "{case}");
        // A same-boot retry fails, as the screen says it would, and says so
        // again: code 8, "Restart board / then retry".
        let again = personas::restore_with(&mut nvs, &additions, |_| Ok::<(), ()>(()));
        let again_end = end_of(&again).unwrap_or_else(|| panic!("{case}: a same-boot retry applied"));
        assert_eq!(restore_answer(RestoreTables::NotRun, again_end).refusal, Some(ImportRefusal::StorageFailed), "{case}: code 8");
        let blocked = personas::retry_needs_restart(&nvs, &additions);
        assert_eq!(
            restore_failure_screen(RestoreTables::NotRun, again_end, blocked),
            Some(RestoreFailureScreen::RestartThenRetry),
            "{case}: the retry's screen"
        );
        // After the restart it clears.
        let _ = boot_tolerant(&mut nvs);
        assert!(!personas::retry_needs_restart(&nvs, &additions), "{case}: a restart unblocks");
        retry_succeeds(&mut nvs, &held, &additions, &format!("{case}: after the restart"));
    }
    // A fresh board blocks nothing.
    let (nvs, _engine, _) = three_saved_tables(1);
    let additions = persona_additions(&[0, 1]);
    assert!(!personas::retry_needs_restart(&nvs, &additions));
}

/// An ordinary `add` while `pcnt` cannot be read (reviewer's R1) used to read
/// the count as 0, cut pc0 back to nothing and write one entry: ten personas
/// became one. Every count read that places or sizes a write is strict now:
/// `add`, `capacity_check`, `registrations_that_fit`, and the legacy-count
/// guards in `add` and the restore's base.
#[test]
fn an_unreadable_count_never_places_a_write() {
    let (mut nvs, _engine, _) = three_saved_tables(1);
    let held = seed_registry(&mut nvs, Base::Entries(10));
    let before = (chunks(&nvs), nvs.backend.get("pcnt"));
    nvs.backend.push_fault(Fault { op: NvsOp::GetBlob, key: Some("pcnt".into()), remaining_calls: 3, kind: FaultKind::ReadError });
    let added = personas::add(&mut nvs, 1, "nostr:persona:new", 1, Some("new"), &persona_key(0xee), Drop);
    nvs.backend.clear_faults();
    assert!(added.is_err(), "R1: {added:?}");
    assert_eq!((chunks(&nvs), nvs.backend.get("pcnt")), before, "R1: changed");
    assert_eq!(full(&boot_tolerant(&mut nvs)), held, "R1");

    // The pre-checks: refuse, or fit nothing, rather than read 0.
    let (mut nvs, _engine, _) = three_saved_tables(1);
    seed_registry(&mut nvs, Base::Entries(10));
    nvs.backend.push_fault(Fault { op: NvsOp::GetBlob, key: Some("pcnt".into()), remaining_calls: usize::MAX, kind: FaultKind::ReadError });
    assert!(personas::capacity_check(&nvs, Drop).is_err());
    assert_eq!(personas::registrations_that_fit(&nvs, 4), 0);
    assert!(personas::restore_room(&nvs, &persona_additions(&[0]), 0).is_err());
    nvs.backend.clear_faults();
    assert!(personas::capacity_check(&nvs, Drop).is_ok());
    assert_eq!(personas::registrations_that_fit(&nvs, 4), 4);

    // A legacy count that cannot be read, no `pcnt`: `add` would write
    // `pcnt` = 0 over a legacy registry and hide it; it refuses instead.
    let (mut nvs, _engine, _) = three_saved_tables(1);
    nvs.backend.seed("persona_count", &[2]);
    nvs.backend.push_fault(Fault { op: NvsOp::GetBlob, key: Some("persona_count".into()), remaining_calls: usize::MAX, kind: FaultKind::ReadError });
    assert!(personas::add(&mut nvs, 0, "nostr:persona:new", 1, None, &persona_key(0xed), Drop).is_err());
    assert!(personas::restore_room(&nvs, &persona_additions(&[0]), 0).is_err());
    assert!(!nvs.backend.contains("pcnt"), "a count written over a legacy registry");
    nvs.backend.clear_faults();
}

/// A restore whose count could not be read back holds the registry until a
/// restart (reviewer's R6): flash holds the additions, RAM does not, and a
/// derive of one used to store it a second time, after which the board's
/// own backup refused to import (code 1). Every add now refuses with the
/// restart words, as does a boot that cannot read the count; after the
/// restart each key is stored once.
#[test]
fn the_restart_hold_stops_a_derive_storing_a_key_twice() {
    let (mut nvs, _engine, _) = three_saved_tables(1);
    let held = seed_registry(&mut nvs, Base::Entries(5));
    let additions = persona_additions(&[0, 0, 0]);
    let outcome = personas::restore_with(&mut nvs, &additions, |nvs| {
        nvs.backend.fail_once(NvsOp::SetBlob, "pcnt", FaultKind::WriteFailBeforeCommit);
        nvs.backend.push_fault(Fault { op: NvsOp::GetBlob, key: Some("pcnt".into()), remaining_calls: 2, kind: FaultKind::ReadError });
        Err::<(), ()>(())
    });
    nvs.backend.clear_faults();
    assert_eq!(end_of(&outcome).unwrap().count, RegistryCount::Unknown);
    let before = (chunks(&nvs), nvs.backend.get("pcnt"));
    let (m, p) = &additions[0];
    assert_eq!(personas::capacity_check(&nvs, Drop), Err(personas::REGISTRY_NEEDS_RESTART));
    assert_eq!(personas::registrations_that_fit(&nvs, 4), 0);
    assert_eq!(
        personas::add(&mut nvs, *m, &p.purpose, p.index, p.name.as_deref(), &p.pubkey, Drop),
        Err(personas::REGISTRY_NEEDS_RESTART)
    );
    assert_eq!((chunks(&nvs), nvs.backend.get("pcnt")), before, "the hold wrote");
    let mut want = held.clone();
    want.extend(added_entries(&additions));
    let loaded = boot_registry(&mut nvs);
    assert_eq!(full(&loaded), want, "after the restart, each key once");
    assert!(personas::capacity_check(&nvs, Drop).is_ok(), "the restart lifts the hold");

    // A boot whose count read fails loads nothing and holds derives.
    let (mut nvs, _engine, _) = three_saved_tables(1);
    let held = seed_registry(&mut nvs, Base::Entries(5));
    nvs.backend.fail_once(NvsOp::GetBlob, "pcnt", FaultKind::ReadError);
    let loaded = personas::load_all(&nvs);
    assert!(loaded.is_empty());
    let (m, purpose, index, name, key) = &held[0];
    assert_eq!(personas::add(&mut nvs, *m, purpose, *index, name.as_deref(), key, Drop), Err(personas::REGISTRY_NEEDS_RESTART));
    assert_eq!(full(&boot_registry(&mut nvs)), held);
}

/// Boot's recovery steps before `reconcile_count`, as `boot_registry` runs
/// them, with power back and the write blocks cleared.
fn boot_until_reconcile(nvs: &mut EspNvs<NvsDefault>) {
    nvs.backend.restore_power();
    restart();
    personas::migrate_if_needed(nvs).unwrap();
    personas::resume_pending_removal(nvs).unwrap();
}

/// A one-off read error during boot's `reconcile_count` leaves the count
/// alone (#333 review, S6). It used to read as an absent entry: count 10 in
/// pc0 and one failed `blob_len` set `pcnt` to 0, the next `add` cut pc0 back
/// to its new entry, and after a restart the board held one persona of ten.
/// Lowered mid-chunk instead (10 to 5), the boot trim cut the chunk with no
/// add at all. Reconciliation now returns the error without writing.
#[test]
fn a_one_off_read_error_never_lowers_the_count() {
    // (seeded, chunk that fails, op)
    let cases: [(u8, &str, NvsOp); 4] =
        [(10, "pc0", NvsOp::BlobLen), (10, "pc0", NvsOp::GetBlob), (26, "pc1", NvsOp::BlobLen), (26, "pc1", NvsOp::GetBlob)];
    for (seeded, key, op) in cases {
        let why = format!("{seeded} seeded, {key} {op:?}");
        let (mut nvs, _engine, _) = three_saved_tables(1);
        let held = seed_registry(&mut nvs, Base::Entries(seeded));
        let before = (chunks(&nvs), nvs.backend.get("pcnt"));
        boot_until_reconcile(&mut nvs);
        nvs.backend.fail_once(op, key, FaultKind::ReadError);
        assert!(personas::reconcile_count(&mut nvs).is_err(), "{why}: the error is returned");
        nvs.backend.clear_faults();
        assert_eq!((chunks(&nvs), nvs.backend.get("pcnt")), before, "{why}: written on a read error");
        // After a clean restart, reconciliation, trim, load and add work.
        assert_eq!(personas::reconcile_count(&mut nvs), Ok(seeded), "{why}: the retry");
        personas::trim_past_count(&mut nvs).unwrap();
        assert_eq!((chunks(&nvs), nvs.backend.get("pcnt")), before, "{why}: the trim cut");
        assert_eq!(full(&personas::load_all(&nvs)), held, "{why}: loaded");
        let mut want = held.clone();
        let extra = (0u8, "nostr:persona:new".to_string(), 1u32, Some("new".to_string()), persona_key(0xee));
        personas::add(&mut nvs, extra.0, &extra.1, extra.2, extra.3.as_deref(), &extra.4, Drop).unwrap();
        want.push(extra);
        assert_eq!(full(&boot_registry(&mut nvs)), want, "{why}: after a restart");
    }

    // The reviewer's S6 chain as boot ran it before: the failed reconcile
    // is now an error, never a count of 0, so after recovery the add
    // appends and the next restart loads all eleven.
    let (mut nvs, _engine, _) = three_saved_tables(1);
    let held = seed_registry(&mut nvs, Base::Entries(10));
    boot_until_reconcile(&mut nvs);
    nvs.backend.fail_once(NvsOp::BlobLen, "pc0", FaultKind::ReadError);
    let _ = personas::reconcile_count(&mut nvs);
    nvs.backend.clear_faults();
    assert_eq!(nvs.backend.get("pcnt"), Some(vec![10]));
    personas::trim_past_count(&mut nvs).unwrap();
    assert_eq!(personas::load_all(&nvs).len(), 10);
    personas::add(&mut nvs, 1, "nostr:persona:new", 1, Some("new"), &persona_key(0xee), Drop).unwrap();
    let after = boot_registry(&mut nvs);
    assert_eq!(full(&after[..10]), held);
    assert_eq!(after.len(), 11);
}

#[test]
fn boot_after_a_registry_read_error_keeps_readable_personas_and_blocks_changes() {
    for (key, op) in [("pc0", NvsOp::GetBlob), ("pcnt", NvsOp::GetBlob)] {
        let (mut nvs, _engine, _) = three_saved_tables(1);
        let held = seed_registry(&mut nvs, Base::Entries(27));
        // Simulate the last append committing its chunk but losing power
        // before its count. Boot must skip even its best-effort trim.
        nvs.backend.seed("pcnt", &[26]);
        let before = (chunks(&nvs), nvs.backend.get("pcnt"));
        boot_until_reconcile(&mut nvs);
        nvs.backend.push_fault(Fault {
            op,
            key: Some(key.into()),
            remaining_calls: usize::MAX,
            kind: FaultKind::ReadError,
        });
        personas::prepare_after_journal_recovery(&mut nvs);
        let loaded = personas::load_all(&nvs);
        let expected = if key == "pc0" { &held[16..26] } else { &[] };
        assert_eq!(full(&loaded), expected);
        // Even if reads recover after boot, RAM was loaded without some
        // personas. Keep every registry writer and master-slot shift held.
        nvs.backend.clear_faults();
        assert_eq!(personas::capacity_check(&nvs, Drop), Err(personas::REGISTRY_NEEDS_RESTART));
        assert_eq!(personas::rename_by_pubkey(&mut nvs, &held[16].4, None), Err(personas::REGISTRY_NEEDS_RESTART));
        assert_eq!(personas::remove_by_pubkey(&mut nvs, &held[16].4), Err(personas::REGISTRY_NEEDS_RESTART));
        assert_eq!(masters::remove_master(&mut nvs, 0), Err(personas::REGISTRY_NEEDS_RESTART));
        assert_eq!((chunks(&nvs), nvs.backend.get("pcnt")), before);
        assert_eq!(full(&boot_registry(&mut nvs)), held[..26]);
        assert!(!personas::registry_held(&nvs));
    }
}

/// A chunk read whole but undecodable once (flipped bytes, an absurd
/// length) is read again: a second read that decodes leaves the count
/// alone. Damage both reads agree on lowers the count to the start of the
/// chunk, as #74 intended, with its bytes kept for a raw-dump recovery and a
/// readable chunk after it untouched.
#[test]
fn reconcile_lowers_the_count_only_over_damage_read_twice() {
    let one_off = [FaultKind::CorruptReadBackOnce, FaultKind::OversizeLen(usize::MAX)];
    for kind in one_off {
        let (mut nvs, _engine, _) = three_saved_tables(1);
        let held = seed_registry(&mut nvs, Base::Entries(10));
        let before = (chunks(&nvs), nvs.backend.get("pcnt"));
        boot_until_reconcile(&mut nvs);
        let op = if matches!(kind, FaultKind::OversizeLen(_)) { NvsOp::BlobLen } else { NvsOp::GetBlob };
        nvs.backend.fail_once(op, "pc0", kind);
        assert_eq!(personas::reconcile_count(&mut nvs), Ok(10), "{op:?}: a one-off");
        nvs.backend.clear_faults();
        personas::trim_past_count(&mut nvs).unwrap();
        assert_eq!((chunks(&nvs), nvs.backend.get("pcnt")), before, "{op:?}: written");
        assert_eq!(full(&personas::load_all(&nvs)), held, "{op:?}");
    }

    // Damage both reads see, in pc0 under 26: the count falls to 0, pc0's
    // reported length and pc1's bytes stay, and the boot trim cuts nothing.
    let (mut nvs, _engine, _) = three_saved_tables(1);
    seed_registry(&mut nvs, Base::Entries(26));
    let before = chunks(&nvs);
    boot_until_reconcile(&mut nvs);
    nvs.backend.push_fault(Fault { op: NvsOp::BlobLen, key: Some("pc0".into()), remaining_calls: 2, kind: FaultKind::OversizeLen(usize::MAX) });
    assert_eq!(personas::reconcile_count(&mut nvs), Ok(0));
    nvs.backend.clear_faults();
    personas::trim_past_count(&mut nvs).unwrap();
    assert_eq!(chunks(&nvs), before, "a chunk changed");
    assert_eq!(nvs.backend.get("pcnt"), Some(vec![0]));
}

/// An `add` whose count write lands but reports an error (#333 review, S1)
/// leaves the key on flash and not in RAM, with no hold. A retried derive
/// used to store it a second time, and removing it then left the other copy
/// to load after a restart. `add` now reads the registry under the count on
/// flash and answers a key already there as stored, so the caller puts it
/// in RAM and the key is held once.
#[test]
fn a_count_written_with_an_error_never_stores_a_key_twice() {
    let (mut nvs, _engine, _) = three_saved_tables(1);
    let mut held = seed_registry(&mut nvs, Base::Entries(5));
    let key = persona_key(0xee);
    nvs.backend.fail_once(NvsOp::SetBlob, "pcnt", FaultKind::WriteCommitsWithError);
    assert!(personas::add(&mut nvs, 0, "nostr:persona:new", 1, None, &key, Drop).is_err());
    nvs.backend.clear_faults();
    let before = (chunks(&nvs), nvs.backend.get("pcnt"));
    nvs.backend.take_log();
    assert_eq!(personas::add(&mut nvs, 0, "nostr:persona:new", 1, None, &key, Drop), Ok(()), "the retry answers stored");
    assert!(nvs.backend.take_log().iter().all(|(_, op)| *op != NvsOp::SetBlob), "the retry wrote");
    assert_eq!((chunks(&nvs), nvs.backend.get("pcnt")), before);
    held.push((0, "nostr:persona:new".into(), 1, None, key));
    assert_eq!(full(&boot_registry(&mut nvs)), held, "once");
    assert_eq!(personas::remove_by_pubkey(&mut nvs, &key), Ok(true));
    held.pop();
    assert_eq!(full(&boot_registry(&mut nvs)), held, "removed for good");
}

/// A boot load that misses entries flash holds (#333 review, S2 and S3:
/// the layout probe, or a chunk read, failing once after the count was
/// read) holds derives until a restart, as an unreadable count does: RAM
/// lacks those personas, and a derive of one would store it again.
#[test]
fn a_load_that_misses_entries_holds_derives_until_a_restart() {
    for (case, key) in [("layout probe", "pcnt"), ("chunk read", "pc0")] {
        let (mut nvs, _engine, _) = three_saved_tables(1);
        let held = seed_registry(&mut nvs, Base::Entries(5));
        boot_until_reconcile(&mut nvs);
        personas::reconcile_count(&mut nvs).unwrap();
        personas::trim_past_count(&mut nvs).unwrap();
        nvs.backend.fail_once(NvsOp::BlobLen, key, FaultKind::ReadError);
        let loaded = personas::load_all(&nvs);
        nvs.backend.clear_faults();
        assert!(loaded.len() < held.len(), "{case}: loaded {}", loaded.len());
        let before = (chunks(&nvs), nvs.backend.get("pcnt"));
        assert_eq!(personas::capacity_check(&nvs, Drop), Err(personas::REGISTRY_NEEDS_RESTART), "{case}");
        assert_eq!(personas::registrations_that_fit(&nvs, 4), 0, "{case}");
        assert!(personas::registry_held(&nvs), "{case}");
        assert!(personas::retry_needs_restart(&nvs, &persona_additions(&[0])), "{case}");
        // A restore with no personas never touches the registry, so a code 8
        // from its tables says "Storage error", not restart.
        assert!(!personas::retry_needs_restart(&nvs, &[]), "{case}: no additions");
        let (m, purpose, index, name, pubkey) = &held[0];
        assert_eq!(
            personas::add(&mut nvs, *m, purpose, *index, name.as_deref(), pubkey, Drop),
            Err(personas::REGISTRY_NEEDS_RESTART),
            "{case}"
        );
        assert_eq!((chunks(&nvs), nvs.backend.get("pcnt")), before, "{case}: the hold wrote");
        assert_eq!(full(&boot_registry(&mut nvs)), held, "{case}: each key once");
        assert!(!personas::registry_held(&nvs), "{case}: the restart lifts the hold");
    }
    // An unreadable count reads as held too, for the bundle's refusal.
    let (nvs, _engine, _) = three_saved_tables(1);
    nvs.backend.seed("pcnt", &[5]);
    assert!(!personas::registry_held(&nvs));
    nvs.backend.push_fault(Fault { op: NvsOp::GetBlob, key: Some("pcnt".into()), remaining_calls: usize::MAX, kind: FaultKind::ReadError });
    assert!(personas::registry_held(&nvs));
    assert_eq!(personas::capacity_check(&nvs, Drop), Err(personas::REGISTRY_NEEDS_RESTART));
    nvs.backend.clear_faults();
}

/// Ending (a), code 8, with a key the retry must write blocked until a
/// restart (#333 review, S4): a fresh pc1 over one NVS chunk failed before
/// commit. "Storage error" sent the owner round the same refusal; the
/// screen now says to restart, and after the restart the same backup
/// restores. Unblocked, ending (a) still says "Storage error", and a
/// same-boot retry succeeds.
#[test]
fn ending_a_with_a_blocked_key_says_restart_then_retry() {
    use heartwood_common::backup::{restore_answer, restore_failure_screen, ImportRefusal, RestoreFailureScreen, RestoreTables};
    // (additions, over one NVS chunk)
    for (adding, blocks) in [(12usize, true), (2, false)] {
        let why = format!("adding {adding}");
        let (mut nvs, _engine, _) = three_saved_tables(1);
        let held = seed_one_identity(&mut nvs, 16);
        let additions = persona_additions(&vec![0; adding]);
        let _ = boot_tolerant(&mut nvs);
        let before = (chunks(&nvs), nvs.backend.get("pcnt"));
        nvs.backend.fail_once(NvsOp::SetBlob, "pc1", FaultKind::WriteFailBeforeCommit);
        let outcome = personas::restore_with(&mut nvs, &additions, |_| Ok::<(), ()>(()));
        nvs.backend.clear_faults();
        let end = end_of(&outcome).unwrap();
        assert_eq!(end, RegistryEnd::UNCHANGED, "{why}");
        assert_eq!((chunks(&nvs), nvs.backend.get("pcnt")), before, "{why}: code 8 changed flash");
        let tables = RestoreTables::NotRun;
        assert_eq!(restore_answer(tables, end).refusal, Some(ImportRefusal::StorageFailed), "{why}: code 8");
        let blocked = personas::retry_needs_restart(&nvs, &additions);
        assert_eq!(blocked, blocks, "{why}");
        let screen = restore_failure_screen(tables, end, blocked);
        if blocks {
            assert_eq!(screen, Some(RestoreFailureScreen::RestartThenRetry), "{why}");
            // A same-boot retry fails the same way, and shows the same.
            let again = personas::restore_with(&mut nvs, &additions, |_| Ok::<(), ()>(()));
            let again_end = end_of(&again).unwrap_or_else(|| panic!("{why}: a same-boot retry applied"));
            assert_eq!(restore_answer(tables, again_end).refusal, Some(ImportRefusal::StorageFailed), "{why}: code 8");
            let blocked = personas::retry_needs_restart(&nvs, &additions);
            assert_eq!(restore_failure_screen(tables, again_end, blocked), Some(RestoreFailureScreen::RestartThenRetry), "{why}");
            let _ = boot_tolerant(&mut nvs);
            assert!(!personas::retry_needs_restart(&nvs, &additions), "{why}: a restart unblocks");
        } else {
            assert_eq!(screen, Some(RestoreFailureScreen::StorageError), "{why}");
        }
        retry_succeeds(&mut nvs, &held, &additions, &why);
    }
}

/// What code 8 promises, stated precisely (reviewer's R2): every entry the
/// board loads is as it was and nothing past the count is loaded, but an
/// empty chunk blob past the count (a removal to a chunk boundary leaves
/// one) may be removed by the rollback, and entries past the count inside
/// the count's own chunk stay until the boot trim. Every chunk that held an
/// entry is byte for byte as it was.
#[test]
fn code_8_keeps_every_entry_but_may_drop_an_empty_chunk() {
    use heartwood_common::backup::{restore_answer, ImportRefusal, RestoreTables};
    let (mut nvs, _engine, _) = three_saved_tables(1);
    let held = seed_registry(&mut nvs, Base::Entries(16));
    nvs.backend.seed("pc1", &heartwood_common::persona_pack::encode_chunk(&[]).unwrap());
    let before = chunks(&nvs);
    let outcome = personas::restore_with(&mut nvs, &persona_additions(&[0, 1, 2]), |_| Err::<(), ()>(()));
    let answer = restore_answer(RestoreTables::RolledBack, end_of(&outcome).unwrap());
    assert_eq!(answer.refusal, Some(ImportRefusal::StorageFailed));
    assert_eq!(full(&boot_registry(&mut nvs)), held);
    let now = chunks(&nvs);
    assert_eq!(now[0], before[0], "pc0 held entries: byte for byte");
    assert!(now[1].is_none(), "the empty pc1 blob was removed");
    assert_eq!(&now[2..], &before[2..]);
}
