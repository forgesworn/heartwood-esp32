// firmware/src/policy.rs
//
// Client approval policy engine. Connection slots are persisted to NVS.
// The slot -- not the ephemeral client pubkey -- is the stable identity.

use std::time::Instant;
use core::sync::atomic::{AtomicU32, Ordering};

// Per-process stamps also distinguish replaced PolicyEngine instances. Pending
// requests never survive a device reboot. Exhaustion disables deferred approval.
static NEXT_APPROVAL_EPOCH: AtomicU32 = AtomicU32::new(1);
fn next_approval_epoch() -> Option<u32> {
    NEXT_APPROVAL_EPOCH.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1)).ok()
}

use esp_idf_svc::nvs::{EspNvs, NvsDefault};
use crate::nvs::ReplaceBlob;
use heartwood_common::nip46::Nip46Method;
use heartwood_common::owner_pairing::VaultContext;
use heartwood_common::pairing_record;
use heartwood_common::policy::{
    authorize_pubkey_on_unique_slot, clear_approved_identities, evaluate_slot_policy_for_event,
    find_slot_by_pubkey,
    find_slot_by_pubkey_mut, find_slot_by_secret, gate_request_with_vault, grant_slot_method,
    grant_slot_signing, key_hex, next_slot_index, parse_key_hex, record_client_identity, remove_ambiguous_pubkeys,
    remove_authorized_pubkey, set_slot_bound_identity, strict_slot_denies_method,
    verdict_covers_identity, verdict_withdrawn, IdentityRef,
    validate_exact_slot_policy, ApprovalTier, ConnectSlot, ExactSlotPolicy, Gate, GateRequest,
    RemoveAuthorizedPubkey, CONNECT_SAFE_METHODS,
};

/// Parser/allocation cap, also enforced on writes. Actual storage capacity is
/// bounded by the board's NVS partition and other records; this is no promise
/// that every logically permitted combination fits physically.
const MAX_SLOT_BLOB_BYTES: usize = 64 * 1024;

/// The NVS key of master `slot`'s pairing table.
#[inline(never)]
fn slots_key(slot: u8) -> String {
    format!("connslots_{slot}")
}

/// How a slot-table write is judged against the NVS budget.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SlotWrite {
    /// A change someone asked for: growth is gated.
    Change,
    /// Authority removed: never gated.
    Revoke,
    /// Restoring or re-encoding what was already durable (rollback
    /// compensation, boot-time migrations): never gated.
    Repair,
}

/// What a restart finds after [`PolicyEngine::persist_revocation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationSave {
    /// The narrower table is on flash.
    Saved,
    /// The old table is still on flash: the revocation holds until the next
    /// restart only, and repeating the request saves it.
    OnlyUntilRestart,
    /// The old table may still be on flash, and nothing saves the revocation
    /// in this boot: the identity's pairings are quarantined or its stored
    /// table cannot be read, so a repeat answers "not found". A restart
    /// loads the table again (then a repeat saves it) or keeps the identity
    /// quarantined, serving no pairing.
    RestartFirst,
    /// The old table is still on flash and was not rewritten for lack of
    /// room: a repeat saves it only once room has been freed.
    NoRoom,
    /// The table was erased to make room and could not be rewritten: the
    /// revoked party is gone, and so is every other pairing of this master
    /// unless a later save succeeds.
    TableLost,
    /// As `TableLost`, but the rewrite failed part-way, so the key is blocked
    /// for this boot (`nvs::write_blocked`) and no later save can bring the
    /// other pairings back: a restart finds none.
    TableGone,
    /// A write of the table failed part-way and may have damaged the stored
    /// copy; it is not written again this boot. A restart finds either the
    /// old table or none.
    Uncertain,
}

/// Why a pairing-table save did not happen ([`PolicyEngine::try_persist_slots`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotSaveError {
    /// A new pairing was refused by the NVS growth gate (`nvs::growth_allowed`),
    /// and dropping the cached avatars would not have let it through (they
    /// are kept then, `nvs::make_room_to_grow`). Nothing was written: the
    /// board is short of room, not faulty.
    NoRoom,
    /// The table was invalid or the master unavailable, or the write or its
    /// read-back failed.
    Failed,
}

/// The refusal a pairing gets from the growth gate ([`SlotSaveError::NoRoom`]),
/// on every surface that creates one. `storage_full:` tells a client that
/// freeing room will help, where `storage_unavailable:` is a fault.
pub const PAIRING_STORAGE_FULL: &str =
    "storage_full: not enough storage left for another pairing; remove an unused pairing, persona or avatar first";

/// Appended to every reply after a write that blocks the pairing table for
/// the rest of the boot: until a restart this identity's pairings cannot
/// change, and a failed change quarantines them.
pub const RESTART_ADVICE: &str = "restart the device before making any other change";

impl From<heartwood_common::policy::UnsavedRevocation> for RevocationSave {
    fn from(outcome: heartwood_common::policy::UnsavedRevocation) -> Self {
        use heartwood_common::policy::UnsavedRevocation as U;
        match outcome {
            U::RepeatSaves => RevocationSave::OnlyUntilRestart,
            U::RestartFirst => RevocationSave::RestartFirst,
            U::NoRoom => RevocationSave::NoRoom,
            U::TableLost => RevocationSave::TableLost,
            U::TableGone => RevocationSave::TableGone,
            U::Uncertain => RevocationSave::Uncertain,
        }
    }
}

/// Why [`PolicyEngine::save_slots_as`] did not save. Finer than
/// [`SlotSaveError`]: `NoRoomInPlace` is a rewrite the store refused for lack
/// of room, keeping the old table (`nvs::is_no_room`). Only a revocation's
/// reply tells it apart; a pairing's still reports it as a failed write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SaveFailure {
    /// [`SlotSaveError::NoRoom`]: the growth gate refused a new pairing.
    Gated,
    /// The store refused the rewrite for lack of room.
    NoRoomInPlace,
    /// [`SlotSaveError::Failed`].
    Failed,
}

impl From<SaveFailure> for SlotSaveError {
    fn from(why: SaveFailure) -> Self {
        match why {
            SaveFailure::Gated => SlotSaveError::NoRoom,
            SaveFailure::NoRoomInPlace | SaveFailure::Failed => SlotSaveError::Failed,
        }
    }
}

impl RevocationSave {
    /// The outcome as a caller reports it: `Ok` only when it is on flash,
    /// otherwise what a restart would find, in words. `what` names the change
    /// ("pairing revocation").
    pub fn describe(self, what: &str) -> Result<(), String> {
        match self {
            RevocationSave::Saved => Ok(()),
            RevocationSave::OnlyUntilRestart => Err(format!(
                "storage_unavailable: {what} holds until the next restart only; it could not be saved; repeat the request to try the save again"
            )),
            RevocationSave::RestartFirst => Err(format!(
                "storage_unavailable: {what} holds until the next restart only; it could not be saved, and this identity's pairing table cannot be read or written again before a restart; restart the device, then repeat the request if the pairing is still listed"
            )),
            RevocationSave::NoRoom => Err(format!(
                "storage_full: {what} holds until the next restart only; there was no room to save it; free some room (remove an unused pairing, persona or avatar), then repeat the request"
            )),
            RevocationSave::TableLost => Err(format!(
                "storage_full: {what} is saved, but this identity's other pairings could not be rewritten and are lost at the next restart unless a later change saves them"
            )),
            RevocationSave::TableGone => Err(format!(
                "storage_full: {what} is saved, but every pairing of this identity is gone after a restart; {RESTART_ADVICE}, then re-pair or restore a backup"
            )),
            RevocationSave::Uncertain => Err(format!(
                "storage_failed: {what} holds until the next restart; the pairing table could not be written and after a restart it is either as it was or gone; {RESTART_ADVICE}, then check and revoke again"
            )),
        }
    }
}

/// Remove master `slot`'s pre-migration `master_N_conn` credential while its
/// `connslots_N` table is present, since boot synthesises a default pairing
/// from it whenever the table is absent, and a rewrite with no room erases
/// the table first. True when the credential is proven gone.
fn clear_legacy_connection(nvs: &mut EspNvs<NvsDefault>, slot: u8) -> bool {
    let legacy = format!("master_{slot}_conn");
    legacy_connection_absent(nvs, slot)
        || (nvs.remove(&legacy).is_ok() && matches!(nvs.blob_len(&legacy), Ok(None)))
}

/// Whether the pre-migration `master_N_conn` credential is proven absent.
/// No compact record may be written while it is not: firmware up to
/// 0.18.0-beta.12 reads a record as an absent table and rebuilds an
/// auto-approving default pairing from that credential.
fn legacy_connection_absent(nvs: &EspNvs<NvsDefault>, slot: u8) -> bool {
    matches!(nvs.blob_len(&format!("master_{slot}_conn")), Ok(None))
}

/// A new or renamed slot's label, cut to the cap at a character boundary.
/// A backstop: every caller that takes a label from the owner or the
/// operator has refused an over-long one already, and every caller that
/// takes an app's own name has cut it. Stored labels never pass through
/// here, so one of any length stays as it is until it is renamed.
fn capped_label(label: String) -> String {
    match heartwood_common::policy::truncate_slot_label(&label) {
        cut if cut.len() == label.len() => label,
        cut => cut.to_string(),
    }
}

/// Maximum concurrent client sessions (device-wide, RAM only). 64, twice
/// the per-identity pairing cap, so three identities' worth of apps (about
/// 50 on the family board) each keep their session; past it the table
/// evicts by [`session_to_evict`].
pub const MAX_SESSIONS: usize = 64;

/// Which session a full table gives up for a new client: the least recently
/// used of those with no persona switched in (`active_identity`, set by
/// `heartwood_switch`), and only when every session has one, the least
/// recently used of all. An evicted session's app is served as the master
/// on its next request until it switches again (`resolve_active_context`
/// finds no session), so a switched one goes last. Each item is a session's
/// (`last_seen`, switched).
pub fn session_to_evict(sessions: impl IntoIterator<Item = (u64, bool)>) -> Option<usize> {
    sessions
        .into_iter()
        .enumerate()
        .min_by_key(|(_, (last_seen, switched))| (*switched, *last_seen))
        .map(|(idx, _)| idx)
}

/// Per-master connection slot store.
pub struct MasterSlots {
    pub master_slot: u8,
    pub slots: Vec<ConnectSlot>,
}

/// In-memory rollback point around a request that may change slot authority.
/// Callers persist after dispatch; if that write fails, restoring this snapshot
/// prevents a success response from leaving volatile authority active in RAM.
#[derive(Clone)]
pub struct SlotStateSnapshot {
    master_slot: u8,
    slots: Option<Vec<ConnectSlot>>,
    slots_dirty: bool,
}

impl SlotStateSnapshot {
    /// The master this snapshot belongs to.
    pub fn master_slot(&self) -> u8 {
        self.master_slot
    }
}

/// How [`PolicyEngine::apply_backup_restore`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupApply {
    /// Every table is saved.
    Applied,
    /// A save failed and every master restored before it is back as it was,
    /// verified (refusal code 8).
    StorageFailed,
    /// A save failed and the rollback could not be verified either (code 9).
    StorageFault,
}

/// A failed apply put every table back unless its rollback failed too
/// (`StorageFault`): then a restore keeps the personas it registered.
impl crate::personas::TableRollback for BackupApply {
    fn rolled_back(&self) -> bool {
        !matches!(self, BackupApply::StorageFault)
    }
}

/// Per-client session state, RAM only: which persona the client has
/// switched in (`heartwood_switch`), and how recently it was heard from.
/// Nothing else: approvals live on the slot and in the engine's own tables,
/// and no request rate is counted here.
pub struct ClientSession {
    pub client_pubkey: [u8; 32],
    pub master_slot: u8,
    pub active_identity: Option<usize>,
    /// Monotonic recency stamp from `PolicyEngine::session_seq` — drives
    /// least-recently-used eviction when the table is full.
    pub last_seen: u64,
}

impl ClientSession {
    pub fn new(client_pubkey: [u8; 32], master_slot: u8) -> Self {
        Self {
            client_pubkey,
            master_slot,
            active_identity: None,
            last_seen: 0,
        }
    }
}

/// Room in `sessions` for one more, without an allocation that can abort.
/// Below [`MAX_SESSIONS`] the table grows only through `try_grow` (the
/// firmware passes `Vec::try_reserve`); when that fails, as when the table
/// is full, a session is given up by [`session_to_evict`] and the new one
/// takes its place in the capacity already held. A stranger chooses when
/// the table grows (a throwaway key per connect), so a failed grow must not
/// reset the board. False only when there is no room and nothing to evict.
fn room_for_session(sessions: &mut Vec<ClientSession>, try_grow: impl FnOnce(&mut Vec<ClientSession>) -> bool) -> bool {
    if sessions.len() < MAX_SESSIONS && (sessions.len() < sessions.capacity() || try_grow(sessions)) {
        return true;
    }
    match session_to_evict(sessions.iter().map(|s| (s.last_seen, s.active_identity.is_some()))) {
        Some(idx) => {
            let evicted = sessions.swap_remove(idx);
            log::info!(
                "Session table full -- evicted least-recent client {}…",
                &heartwood_common::hex::hex_encode(&evicted.client_pubkey)[..8]
            );
            true
        }
        None => false,
    }
}

/// C4 approve-once transient allow (schema doc §1.4): a guardian verdict
/// installs a short-lived silent approval for one (master, client,
/// method-or-kind) so the child's retry sails through. RAM-only by design —
/// it never touches NVS, and a reboot clears it.
pub struct TransientAllow {
    pub master_slot: u8,
    pub client_pubkey: String,
    /// `nip59::method_or_kind_key` of the approved request.
    pub key: String,
    /// The identity (x-only pubkey) the approved request acted as, when it
    /// was identity-scoped. The verdict covers that identity only: a retry as
    /// any other identity still meets the per-identity gate.
    pub identity: Option<[u8; 32]>,
    pub until: Instant,
}

/// Concurrent transient allows are capped (schema doc §1.4 suggests 8);
/// beyond the cap the oldest is dropped.
pub const MAX_TRANSIENT_ALLOWS: usize = 8;

/// The full policy state for the device.
pub struct PolicyEngine {
    /// Per-master connection slot stores.
    pub master_slots: Vec<MasterSlots>,
    /// Active client sessions.
    pub sessions: Vec<ClientSession>,
    /// Whether a bridge session is authenticated.
    pub bridge_authenticated: bool,
    /// Dirty flag: slots changed since last NVS write.
    pub slots_dirty: bool,
    /// A pairing was added since the last write: the one change the NVS
    /// growth gate applies to (`persist_slots`).
    slot_added: bool,
    approval_epoch: Option<u32>,
    quarantined_masters: Vec<u8>,
    /// Monotonic counter stamped onto sessions on every access — recency
    /// order for LRU eviction without depending on clock resolution.
    session_seq: u64,
    /// Live C4 approve-once windows. Consulted by `check`; installed only
    /// by a guardian `resolve_approval` verdict.
    transient_allows: Vec<TransientAllow>,
}

impl PolicyEngine {
    pub fn new() -> Self {
        Self {
            master_slots: Vec::new(),
            sessions: Vec::new(),
            bridge_authenticated: false,
            slots_dirty: false,
            slot_added: false,
            approval_epoch: next_approval_epoch(),
            quarantined_masters: Vec::new(),
            session_seq: 0,
            transient_allows: Vec::new(),
        }
    }

    pub fn storage_ready(&self, master: u8) -> bool {
        !self.quarantined_masters.contains(&master)
    }

    /// Whether restoring a table over `master`'s replaces anything: the
    /// pairings it holds, or a table it could not read, which the restore's
    /// recovery (`recover_pairings_for_backup_restore`) erases whatever it
    /// held. Only an empty, readable table has nothing to lose, and only
    /// then may a restore that writes no pairing go without its card.
    pub fn restore_replaces(&self, master: u8) -> bool {
        !self.storage_ready(master) || !self.list_slots(master).is_empty()
    }

    fn quarantine(&mut self, master: u8) {
        if !self.quarantined_masters.contains(&master) { self.quarantined_masters.push(master); }
        self.invalidate_approvals();
    }

    pub fn approval_epoch(&self) -> Option<u32> {
        self.approval_epoch
    }

    pub fn approval_is_current(&self, epoch: Option<u32>) -> bool {
        epoch.is_some() && epoch == self.approval_epoch
    }

    /// Withdraw pending device/guardian approvals before authority can move.
    /// Rollback never restores a stamp: a revoked request cannot be revived.
    pub fn invalidate_approvals(&mut self) {
        self.approval_epoch = next_approval_epoch();
        self.transient_allows.clear();
    }

    /// Install a C4 approve-once window for `(master, client, key)`. A fresh
    /// verdict for the same tuple replaces the old window; beyond the cap the
    /// oldest entry is dropped.
    pub fn install_transient_allow(
        &mut self,
        master_slot: u8,
        client_pubkey: String,
        key: String,
        identity: Option<[u8; 32]>,
        window_secs: u64,
    ) {
        let now = Instant::now();
        self.transient_allows.retain(|allow| {
            allow.until > now
                && !(allow.master_slot == master_slot
                    && allow.client_pubkey == client_pubkey
                    && allow.key == key)
        });
        if self.transient_allows.len() >= MAX_TRANSIENT_ALLOWS {
            self.transient_allows.remove(0);
        }
        self.transient_allows.push(TransientAllow {
            master_slot,
            client_pubkey,
            key,
            identity,
            until: now + std::time::Duration::from_secs(window_secs),
        });
    }

    /// True while a live approve-once window covers this request tuple.
    /// With `identity`, the window must also have been granted for exactly
    /// that identity.
    fn transient_allowed(
        &self,
        master_slot: u8,
        client_pubkey: &str,
        key: &str,
        identity: Option<&[u8; 32]>,
    ) -> bool {
        let now = Instant::now();
        self.transient_allows.iter().any(|allow| {
            allow.master_slot == master_slot
                && allow.client_pubkey == client_pubkey
                && allow.key == key
                && allow.until > now
                && verdict_covers_identity(allow.identity.as_ref(), identity)
        })
    }

    /// Test-only: the tier for a request that is not a login challenge.
    /// Production callers hold the event and use [`Self::check_for_event`].
    #[cfg(test)]
    pub fn check(
        &self,
        master_slot: u8,
        client_pubkey: &str,
        method: &Nip46Method,
        event_kind: Option<u64>,
    ) -> ApprovalTier {
        self.check_for_event(master_slot, client_pubkey, method, event_kind, false)
    }

    /// Determine the approval tier for a request. `login_challenge` is
    /// `heartwood_common::policy::is_login_challenge` of the event being
    /// signed (kind 22242 with a `code` tag): such a request is never lifted
    /// above a button press, by slot policy or by a guardian's window.
    pub fn check_for_event(
        &self,
        master_slot: u8,
        client_pubkey: &str,
        method: &Nip46Method,
        event_kind: Option<u64>,
        login_challenge: bool,
    ) -> ApprovalTier {
        // Protocol plumbing remains global even for an exact v2 slot.
        if matches!(
            method,
            Nip46Method::Connect
                | Nip46Method::Ping
                | Nip46Method::GetPublicKey
                | Nip46Method::SwitchRelays
        ) {
            return ApprovalTier::AutoApprove;
        }

        // Look up slot for this client pubkey.
        // Slots are consulted regardless of bridge authentication mode --
        // slots created after physical button approval are valid in
        // both legacy and passthrough modes.
        let slots = self
            .master_slots
            .iter()
            .find(|ms| ms.master_slot == master_slot);

        let slot = slots.and_then(|ms| find_slot_by_pubkey(&ms.slots, client_pubkey));

        // Exact v2 policy is a hard method ceiling, including Heartwood
        // extensions that legacy clients may button-approve or auto-run. Check
        // it before those legacy invariants so an omitted extension is denied,
        // not merely downgraded to a physical prompt.
        if let Some(slot) = slot {
            if strict_slot_denies_method(slot, method.as_str()) {
                return ApprovalTier::Denied;
            }
        }

        // One-hold pairing (spec 4.5): the setup hold always shows its own
        // FULL ACCESS card and always waits for its 5 s hold, whatever the
        // slot lists and whatever a guardian verdict says. Pinned before the
        // transient allow and before the `allowed_methods` lift below, like
        // `requires_fresh_physical_approval` without its rendezvous checks.
        // A strict slot was refused above (the bundle is never an exact
        // method), so it still answers "unauthorised".
        if method.always_shows_own_card() {
            return ApprovalTier::ButtonRequired;
        }

        // A rendezvous-child hand-off is not a reusable privilege. In
        // particular, an older broad slot must not turn a one-device physical
        // approval into a silent scalar-delivery capability. Exact slots are
        // still subject to the method ceiling above; a named exact slot gets a
        // button for every fresh request as well.
        if method.requires_fresh_physical_approval() {
            return ApprovalTier::ButtonRequired;
        }

        // C4 approve-once: a live transient allow lifts this exact
        // (client, method-or-kind) to silent approval — the guardian just
        // said yes to precisely this ask. Checked after the strict method
        // ceiling (a verdict never resurrects an unlisted method) and only
        // for slot-bound clients.
        // A login challenge is never lifted this way: it owes a press at the
        // device, so a guardian's remote yes cannot answer it.
        let is_login = method.as_str() == "sign_event" && login_challenge;
        if slot.is_some() && !is_login {
            let key = heartwood_common::nip59::method_or_kind_key(method.as_str(), event_kind);
            if self.transient_allowed(master_slot, client_pubkey, &key, None) {
                return ApprovalTier::AutoApprove;
            }
        }

        // Heartwood extension invariants: a physical press per request —
        // UNLESS this client's slot policy explicitly lists the method. That
        // ceiling was itself physically confirmed (CONNSLOT_UPDATE's button)
        // or operator-authorised (set_exact_slot_policy), so consent moved to
        // pairing time; the Sapwood manager pairing and the family-bunker
        // enrolment/D4 flows depend on exactly this delegation. An unlisted
        // extension keeps the per-request button, and no pre-existing slot
        // lists one (they were never settable before persona management).
        if method.always_requires_button() {
            if let Some(slot) = slot {
                if slot
                    .allowed_methods
                    .iter()
                    .any(|allowed| allowed == method.as_str())
                {
                    return evaluate_slot_policy_for_event(slot, method.as_str(), event_kind, login_challenge);
                }
            }
            return ApprovalTier::ButtonRequired;
        }
        if method.is_oled_notify() {
            return ApprovalTier::OledNotify;
        }
        if method.always_auto_approve() {
            return ApprovalTier::AutoApprove;
        }

        let slot = match slot {
            Some(s) => s,
            None => return ApprovalTier::ButtonRequired,
        };

        evaluate_slot_policy_for_event(slot, method.as_str(), event_kind, login_challenge)
    }

    /// The identity and list-identities gate for one request: the same pure
    /// decision (`heartwood_common::policy::gate_request`) whether the relay
    /// is planning escalation before dispatch or the handler is dispatching.
    /// `tier` is this request's policy tier; `identity` the x-only pubkey of
    /// the key it will use, when it uses one. A live approve-once verdict
    /// counts only for this exact request, and for an identity-scoped request
    /// only for the identity the guardian was shown.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn gate(
        &self,
        master_slot: u8,
        client_pubkey: &str,
        has_client: bool,
        method: &Nip46Method,
        method_name: &str,
        event_kind: Option<u64>,
        tier: ApprovalTier,
        explicit_context: bool,
        has_context: bool,
        identity: Option<&[u8; 32]>,
    ) -> Gate {
        self.gate_with_vault(
            master_slot,
            client_pubkey,
            has_client,
            method,
            method_name,
            event_kind,
            tier,
            explicit_context,
            has_context,
            identity,
            VaultContext::NONE,
        )
    }

    /// [`Self::gate`] with Rule V (one-hold pairing spec 6): `vault` says
    /// whether the CALLER supplied a vault context
    /// (`VaultContext::from_explicit`, never a session's active identity).
    /// The handler's `plan_gate` is the only production caller, and both the
    /// handler and the relay's pre-dispatch planner go through it, so the two
    /// build `vault` the same way and reach the same decision.
    #[allow(clippy::too_many_arguments)]
    pub fn gate_with_vault(
        &self,
        master_slot: u8,
        client_pubkey: &str,
        has_client: bool,
        method: &Nip46Method,
        method_name: &str,
        event_kind: Option<u64>,
        tier: ApprovalTier,
        explicit_context: bool,
        has_context: bool,
        identity: Option<&[u8; 32]>,
        vault: VaultContext,
    ) -> Gate {
        let slot = self.find_slot_by_pubkey(master_slot, client_pubkey);
        let key = heartwood_common::nip59::method_or_kind_key(method.as_str(), event_kind);
        gate_request_with_vault(&GateRequest {
            client_pubkey: Some(client_pubkey),
            has_client,
            slot,
            method: method_name,
            tier,
            explicit_context,
            has_context,
            identity,
            verdict: slot.is_some()
                && self.transient_allowed(master_slot, client_pubkey, &key, identity),
        }, vault)
    }

    /// Record a physically approved identity on a slot, found by client key
    /// (`Ok`) or by index (`Err`). True when the slot table changed (the caller
    /// makes it durable); a full list records nothing and the identity keeps
    /// prompting.
    pub fn record_identity(
        &mut self,
        master_slot: u8,
        slot: Result<&str, u8>,
        identity: &[u8; 32],
    ) -> bool {
        let changed = self
            .master_slots
            .iter_mut()
            .find(|ms| ms.master_slot == master_slot)
            .and_then(|ms| match slot {
                Ok(client_pubkey) => find_slot_by_pubkey_mut(&mut ms.slots, client_pubkey),
                Err(index) => ms.slots.iter_mut().find(|s| s.slot_index == index),
            })
            .is_some_and(|target| {
                let client = match slot { Ok(key) => Some(key.to_string()), Err(_) => target.current_pubkey.as_ref().map(key_hex) };
                client.is_some_and(|key| record_client_identity(target, &key, identity))
            });
        self.slots_dirty |= changed;
        changed
    }

    /// Add `heartwood_list_identities` to a legacy client's slot after its
    /// card was physically approved. Strict slots are never widened here.
    pub fn grant_list_identities(&mut self, master_slot: u8, client_pubkey: &str) -> bool {
        let changed = self
            .master_slots
            .iter_mut()
            .find(|ms| ms.master_slot == master_slot)
            .and_then(|ms| find_slot_by_pubkey_mut(&mut ms.slots, client_pubkey))
            .filter(|slot| !slot.strict_permissions)
            .is_some_and(|slot| grant_slot_method(slot, "heartwood_list_identities"));
        self.slots_dirty |= changed;
        changed
    }

    /// The setup hold's slot step (one-hold pairing spec 4.3, steps 2 to 5),
    /// after step 1 resolved or registered every name: grants for `act_as`
    /// (their x-only keys), the owner mark, LIST IDS, NIP-44 both ways,
    /// signing, and `style`'s kinds list. Adds and never removes (bar
    /// Everyday emptying Extra careful's list, a widening the hold consents
    /// to). Every other waiting card is withdrawn: the slot's authority is
    /// changing. Run inside a snapshot; on `Err` (a grant could not be
    /// recorded) the caller restores it. True when the slot changed.
    pub fn apply_bundle_press(
        &mut self,
        master_slot: u8,
        client_pubkey: &str,
        act_as: &[[u8; 32]],
        style: heartwood_common::owner_pairing::Style,
    ) -> Result<bool, heartwood_common::owner_pairing::BundleError> {
        let slot = find_slot_by_pubkey_mut(self.slots_mut(master_slot), client_pubkey)
            .filter(|slot| !slot.strict_permissions)
            .ok_or(heartwood_common::owner_pairing::BundleError::Unauthorised)?;
        let changed =
            heartwood_common::owner_pairing::apply_bundle_press(slot, client_pubkey, act_as, style)?;
        self.slots_dirty |= changed;
        Ok(changed)
    }

    /// `heartwood_owner_narrow` (spec 4.6) on the caller's own slot: sets
    /// Extra careful's list when the kinds list is empty, otherwise nothing.
    /// Never widens: a custom list (an operator narrowed it) stays as it is.
    /// `Unauthorised` without the owner mark. Waiting cards are withdrawn
    /// only when the slot actually changed. Whether it did, and the style now
    /// in force.
    pub fn owner_narrow(
        &mut self,
        master_slot: u8,
        client_pubkey: &str,
    ) -> Result<(bool, heartwood_common::owner_pairing::SlotStyle), heartwood_common::owner_pairing::BundleError> {
        let (changed, style) = self.with_slots_keeping_approvals(master_slot, |slots| {
            heartwood_common::owner_pairing::owner_narrow(find_slot_by_pubkey_mut(slots, client_pubkey))
        })?;
        self.slots_dirty |= changed;
        Ok((changed, style))
    }

    /// Find or create a client session. Returns mutable reference.
    pub fn get_or_create_session(
        &mut self,
        client_pubkey: [u8; 32],
        master_slot: u8,
    ) -> Option<&mut ClientSession> {
        self.session_seq += 1;
        let seq = self.session_seq;

        let existing = self
            .sessions
            .iter()
            .position(|s| s.client_pubkey == client_pubkey && s.master_slot == master_slot);

        if let Some(idx) = existing {
            let session = &mut self.sessions[idx];
            session.last_seen = seq;
            return Some(session);
        }

        // A full table, or one that cannot grow, evicts a session instead of
        // rejecting the new client: a full table used to ignore every new
        // client until reboot. An evicted session loses only its switched
        // persona (its app is served as the master until it switches
        // again), so `session_to_evict` keeps those while any session
        // without one is left.
        if !room_for_session(&mut self.sessions, |v| v.try_reserve(1).is_ok()) {
            return None;
        }

        let mut session = ClientSession::new(client_pubkey, master_slot);
        session.last_seen = seq;
        self.sessions.push(session);
        self.sessions.last_mut()
    }

    /// Clear all state (bridge disconnected).
    pub fn clear(&mut self) {
        self.invalidate_approvals();
        self.master_slots.clear();
        self.sessions.clear();
        self.bridge_authenticated = false;
        self.session_seq = 0;
    }

    // -------------------------------------------------------------------------
    // Slot CRUD
    // -------------------------------------------------------------------------

    /// List all slots for a master slot.
    pub fn list_slots(&self, master_slot: u8) -> &[ConnectSlot] {
        if !self.storage_ready(master_slot) { return &[]; }
        self.master_slots
            .iter()
            .find(|ms| ms.master_slot == master_slot)
            .map(|ms| ms.slots.as_slice())
            .unwrap_or(&[])
    }

    /// Mutable access to the slot vec for a master slot, creating the entry if absent.
    pub(crate) fn slots_mut(&mut self, master_slot: u8) -> &mut Vec<ConnectSlot> {
        self.invalidate_approvals();
        self.slot_vec(master_slot)
    }

    /// Change the slot table for a write that usually changes no authority (a
    /// retained client reconnecting, an app naming its pairing), withdrawing
    /// waiting approvals only if it turns out to have changed some after all.
    pub(crate) fn with_slots_keeping_approvals<R>(
        &mut self,
        master_slot: u8,
        change: impl FnOnce(&mut Vec<ConnectSlot>) -> R,
    ) -> R {
        let before = self.slot_vec(master_slot).clone();
        let result = change(self.slot_vec(master_slot));
        if heartwood_common::policy::slot_authority_changed(&before, self.slot_vec(master_slot)) {
            self.invalidate_approvals();
        }
        result
    }

    fn slot_vec(&mut self, master_slot: u8) -> &mut Vec<ConnectSlot> {
        if !self
            .master_slots
            .iter()
            .any(|ms| ms.master_slot == master_slot)
        {
            self.master_slots.push(MasterSlots {
                master_slot,
                slots: Vec::new(),
            });
        }
        // Safe: we just ensured the entry exists.
        self.master_slots
            .iter_mut()
            .find(|ms| ms.master_slot == master_slot)
            .map(|ms| &mut ms.slots)
            .unwrap()
    }

    /// Capture the complete slot state for one master before request dispatch.
    pub fn snapshot_slot_state(&self, master_slot: u8) -> SlotStateSnapshot {
        SlotStateSnapshot {
            master_slot,
            slots: self
                .master_slots
                .iter()
                .find(|entry| entry.master_slot == master_slot)
                .map(|entry| entry.slots.clone()),
            slots_dirty: self.slots_dirty,
        }
    }

    /// Fallibly capture the slot state for one master before mutating it.
    /// Reserves the outer `Vec<ConnectSlot>` fallibly via `try_reserve_exact`
    /// before cloning elements so low-heap connects fail closed rather than
    /// aborting on the outer vector allocation.
    pub fn try_snapshot_slot_state(&self, master_slot: u8) -> Option<SlotStateSnapshot> {
        let slots = match self
            .master_slots
            .iter()
            .find(|entry| entry.master_slot == master_slot)
        {
            Some(entry) => {
                let mut copy = Vec::new();
                copy.try_reserve_exact(entry.slots.len()).ok()?;
                copy.extend(entry.slots.iter().cloned());
                Some(copy)
            }
            None => None,
        };
        Some(SlotStateSnapshot {
            master_slot,
            slots,
            slots_dirty: self.slots_dirty,
        })
    }

    /// Restore a request's slot state after its durable write failed.
    pub fn restore_slot_state(&mut self, snapshot: SlotStateSnapshot) {
        self.invalidate_approvals();
        self.slot_added = false;
        match snapshot.slots {
            Some(slots) => match self
                .master_slots
                .iter_mut()
                .find(|entry| entry.master_slot == snapshot.master_slot)
            {
                Some(entry) => entry.slots = slots,
                None => self.master_slots.push(MasterSlots {
                    master_slot: snapshot.master_slot,
                    slots,
                }),
            },
            None => self
                .master_slots
                .retain(|entry| entry.master_slot != snapshot.master_slot),
        }
        self.slots_dirty = snapshot.slots_dirty;
    }

    /// Restore the prior in-memory authority and make that compensation
    /// durable. A failed write/read-back is ambiguous: the new blob may have
    /// landed even though it could not be verified, so RAM-only rollback is
    /// insufficient. RAM is restored first (fail closed for this boot), then
    /// the old snapshot is written and read back through the same authority
    /// boundary. A failed compensation leaves `slots_dirty` set for recovery.
    pub fn restore_slot_state_durably(
        &mut self,
        nvs: &mut EspNvs<NvsDefault>,
        snapshot: SlotStateSnapshot,
    ) -> bool {
        let master_slot = snapshot.master_slot;
        let prior_dirty = snapshot.slots_dirty;
        self.restore_slot_state(snapshot);
        self.slots_dirty = true;
        let restored = self.persist_slots_as(nvs, master_slot, SlotWrite::Repair);
        self.slots_dirty = if restored { prior_dirty } else { true };
        if !restored { self.quarantine(master_slot); }
        restored
    }

    /// Create a new connection slot with the given label and secret.
    /// Returns the new slot index, or None if all `MAX_CONNECT_SLOTS` are
    /// occupied.
    /// New slots are granted CONNECT_SAFE_METHODS with auto_approve=true,
    /// signing_approved=false.
    pub fn create_slot(&mut self, master_slot: u8, label: String, secret: String) -> Option<u8> {
        // The secret arrives as the hex the bunker URI carries; a slot holds
        // its bytes. Every caller generates it, so it always parses.
        let secret = parse_key_hex(&secret)?;
        let label = capped_label(label);
        let slot_index = {
            let slots = self.list_slots(master_slot);
            next_slot_index(slots)?
        };
        let new_slot = ConnectSlot {
            slot_index,
            label,
            secret,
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
            client_grants: Some(heartwood_common::client_grants::GrantSnapshot::empty()),
        };
        self.slots_mut(master_slot).push(new_slot);
        self.slots_dirty = true;
        self.slot_added = true;
        Some(slot_index)
    }

    /// Create a slot with an exact policy supplied by the authenticated remote
    /// operator. Validation happens before mutation, and signing authority is
    /// derived from the explicit `sign_event` method instead of a second flag.
    pub fn create_slot_with_exact_policy(
        &mut self,
        master_slot: u8,
        label: String,
        secret: String,
        policy: ExactSlotPolicy,
    ) -> Option<u8> {
        let secret = parse_key_hex(&secret)?;
        let label = capped_label(label);
        let slot_index = {
            let slots = self.list_slots(master_slot);
            next_slot_index(slots)?
        };
        self.slots_mut(master_slot).push(ConnectSlot {
            slot_index,
            label,
            secret,
            current_pubkey: None,
            allowed_methods: policy.allowed_methods.into(),
            allowed_kinds: policy.allowed_kinds,
            auto_approve: policy.auto_approve,
            signing_approved: policy.signing_approved,
            strict_permissions: true,
            authorized_pubkeys: vec![],
            escalate: policy.escalate,
            petition_on_deny: policy.petition_on_deny,
            audit_child_wrap: policy.audit_child_wrap,
            guardian_notice_wrap: policy.guardian_notice_wrap,
            bound_identity: policy.bound_identity,
            approved_identities: String::new(),
            was_bound: false,
            client_grants: Some(heartwood_common::client_grants::GrantSnapshot::empty()),
        });
        self.slots_dirty = true;
        self.slot_added = true;
        Some(slot_index)
    }

    /// Replace a slot's automatic authority as one validated unit. This is used
    /// only by the authenticated v2 management protocol; legacy USB/button
    /// flows retain their existing physical-approval rules.
    pub fn set_exact_slot_policy(
        &mut self,
        master_slot: u8,
        slot_index: u8,
        allowed_methods: Vec<String>,
        allowed_kinds: Vec<u64>,
        auto_approve: bool,
    ) -> Result<(), String> {
        let policy = validate_exact_slot_policy(allowed_methods, allowed_kinds, auto_approve)
            .map_err(str::to_string)?;
        // A write that leaves the slot's authority as it was (an operator's
        // policy push re-sending the same policy) withdraws no waiting card
        // (review m4): only a real change does (`slot_authority_changed`).
        self.with_slots_keeping_approvals(master_slot, |slots| {
            let slot = slots
                .iter_mut()
                .find(|slot| slot.slot_index == slot_index)
                .ok_or_else(|| "slot not found".to_string())?;
            slot.allowed_methods = policy.allowed_methods.into();
            slot.allowed_kinds = policy.allowed_kinds;
            slot.auto_approve = policy.auto_approve;
            slot.signing_approved = policy.signing_approved;
            slot.strict_permissions = true;
            Ok::<(), String>(())
        })?;
        self.slots_dirty = true;
        Ok(())
    }

    /// Apply the family-bunker C3 additive flags (escalate, petition,
    /// child-wrap, guardian-notice-wrap + identity binding) to an existing
    /// slot. Separate from
    /// `set_exact_slot_policy` so the exact-policy path and its tests stay
    /// untouched; callers that parsed the flags from the operator envelope
    /// apply them here. Returns true when the slot exists.
    pub fn set_slot_family_flags(
        &mut self,
        master_slot: u8,
        slot_index: u8,
        escalate: bool,
        petition_on_deny: bool,
        audit_child_wrap: bool,
        guardian_notice_wrap: bool,
        bound_identity: Option<String>,
    ) -> bool {
        // Withdraws waiting cards only on a real authority change (review m4).
        let found = self.with_slots_keeping_approvals(master_slot, |slots| {
            let Some(slot) = slots.iter_mut().find(|s| s.slot_index == slot_index) else {
                return false;
            };
            slot.escalate = escalate;
            slot.petition_on_deny = petition_on_deny;
            slot.audit_child_wrap = audit_child_wrap;
            slot.guardian_notice_wrap = guardian_notice_wrap;
            // A changed binding clears the approved identities, and the new
            // binding is itself approved.
            set_slot_bound_identity(slot, bound_identity);
            true
        });
        if found {
            self.slots_dirty = true;
        }
        found
    }

    /// Update fields on an existing slot. Returns true if the slot was found.
    pub fn update_slot(
        &mut self,
        master_slot: u8,
        slot_index: u8,
        label: Option<String>,
        allowed_methods: Option<Vec<String>>,
        allowed_kinds: Option<Vec<u64>>,
        auto_approve: Option<bool>,
    ) -> bool {
        // A no-op write (an operator's policy push re-sending what the slot
        // already holds) withdraws no waiting card, a FULL ACCESS card
        // included: only a real authority change does (review m4,
        // `slot_authority_changed`). Lists compare in order, so a reordered
        // list counts as a change and still withdraws (fails closed).
        let found = self.with_slots_keeping_approvals(master_slot, |slots| {
            let Some(slot) = slots.iter_mut().find(|s| s.slot_index == slot_index) else {
                return false;
            };
            // One-hold pairing (spec 4.6, 5.2): both lists are judged against
            // the slot as it was BEFORE this update. The owner mark may be
            // kept or dropped, never added; heartwood_approve_bundle is never
            // listed; and while the slot carried the mark its kinds list may
            // be kept or narrowed, never emptied or extended, even when this
            // same call drops the mark (methods are set first below).
            let allowed_methods = allowed_methods
                .map(|methods| heartwood_common::owner_pairing::update_slot_methods(slot, methods));
            let allowed_kinds = allowed_kinds
                .map(|kinds| heartwood_common::owner_pairing::update_slot_kinds(slot, kinds));
            if let Some(l) = label {
                slot.label = capped_label(l);
            }
            if let Some(methods) = allowed_methods {
                // Security: the management API cannot grant sign_event.
                // Only the physical button can do that (via upgrade_to_signing).
                // Filter out sign_event if the slot hasn't been button-approved.
                if !slot.signing_approved {
                    let filtered: Vec<String> =
                        methods.into_iter().filter(|m| m != "sign_event").collect();
                    slot.allowed_methods = filtered.into();
                } else {
                    slot.allowed_methods = methods.into();
                }
            }
            if let Some(kinds) = allowed_kinds {
                // Kind restrictions are stored regardless of signing_approved.
                // They take effect once the user physically approves the first
                // sign_event (which upgrades the slot and adds sign_event to
                // allowed_methods). Pre-configuring kinds before approval is
                // fine -- it just means the second sign onwards uses these rules.
                slot.allowed_kinds = kinds;
            }
            if let Some(approve) = auto_approve {
                slot.auto_approve = approve;
            }
            true
        });
        if found {
            self.slots_dirty = true;
        }
        found
    }

    /// Remove a slot by index. Returns true if found and removed.
    pub fn revoke_slot(&mut self, master_slot: u8, slot_index: u8) -> bool {
        let slots = self.slots_mut(master_slot);
        let before = slots.len();
        slots.retain(|s| s.slot_index != slot_index);
        let removed = slots.len() < before;
        if removed {
            self.slots_dirty = true;
        }
        removed
    }

    /// Prune a stale non-current client key from one slot.
    pub fn remove_authorized_pubkey(
        &mut self,
        master_slot: u8,
        slot_index: u8,
        pubkey: &str,
    ) -> Option<RemoveAuthorizedPubkey> {
        let slot = self
            .slots_mut(master_slot)
            .iter_mut()
            .find(|slot| slot.slot_index == slot_index)?;
        let outcome = remove_authorized_pubkey(slot, pubkey);
        if outcome == RemoveAuthorizedPubkey::Removed {
            self.slots_dirty = true;
        }
        Some(outcome)
    }

    /// `revoke_client_identity`: withdraw one identity's approval from a slot
    /// (`heartwood_common::mgmt::revoke_client_identity`). Returns the parsed
    /// identity and whether the approved list changed, or `None` for no such
    /// slot. Live verdicts are dropped separately, by
    /// [`Self::drop_withdrawn_verdicts`], before the change is saved.
    pub fn revoke_identity(
        &mut self,
        master_slot: u8,
        slot_index: u8,
        identity: &str,
        client: Option<&str>,
    ) -> Option<Result<(IdentityRef, bool), &'static str>> {
        let slot = self
            .slots_mut(master_slot)
            .iter_mut()
            .find(|slot| slot.slot_index == slot_index)?;
        let outcome = if let Some(client) = client {
            heartwood_common::policy::parse_identity_ref(identity).map(|id| {
                let result = heartwood_common::policy::revoke_client_identity_ref(slot, Some(client), &id);
                (id, result == heartwood_common::policy::RevokeIdentity::Removed)
            })
        } else { heartwood_common::mgmt::revoke_client_identity(slot, identity) };
        if matches!(outcome, Ok((_, true))) {
            self.slots_dirty = true;
        }
        Some(outcome)
    }

    /// `clear_client_identities`: withdraw every recorded identity approval
    /// from a slot, keeping its binding. `None` for no such slot.
    pub fn clear_identities(&mut self, master_slot: u8, slot_index: u8, client: Option<&str>) -> Option<bool> {
        let slot = self
            .slots_mut(master_slot)
            .iter_mut()
            .find(|slot| slot.slot_index == slot_index)?;
        let changed = match client {
            None => clear_approved_identities(slot),
            Some(client) => {
                let key = heartwood_common::policy::decode_client_key(client)?;
                slot.client_grants.as_mut()?.clear_client(&key).ok()?
            }
        };
        // "Forget approvals" also forgets the setup hold (spec 5.2), with or
        // without a client. Dropped only once the clear itself succeeded, so
        // a refused clear changes nothing at all.
        let changed = heartwood_common::owner_pairing::drop_owner_mark(slot) | changed;
        self.slots_dirty |= changed;
        Some(changed)
    }

    /// Drop the live approve-once verdicts an identity revocation withdraws:
    /// those given to any of the slot's client keys for `revoked`, or with
    /// `None` (clearing) for any identity but the slot's binding. Returns how
    /// many were dropped.
    pub fn drop_withdrawn_verdicts(
        &mut self,
        master_slot: u8,
        slot_index: u8,
        revoked: Option<&IdentityRef>,
    ) -> usize {
        let Some(slot) = self
            .master_slots
            .iter()
            .find(|ms| ms.master_slot == master_slot)
            .and_then(|ms| ms.slots.iter().find(|slot| slot.slot_index == slot_index))
        else {
            return 0;
        };
        let before = self.transient_allows.len();
        self.transient_allows.retain(|allow| {
            !(allow.master_slot == master_slot
                && verdict_withdrawn(slot, &allow.client_pubkey, allow.identity.as_ref(), revoked))
        });
        before - self.transient_allows.len()
    }

    /// The master's slots as a backup EXPORT writes them: unredacted, but
    /// without the owner mark or the bundle method (spec 5.2), so a new
    /// backup still imports on firmware that does not know the mark. The
    /// import strips them too (`sanitise_imported_slot`); the setup hold is
    /// the only way back to an owner pairing.
    pub fn exported_slots(&self, master_slot: u8) -> Vec<ConnectSlot> {
        let mut slots = self.list_slots(master_slot).to_vec();
        for slot in &mut slots {
            heartwood_common::owner_pairing::strip_owner_names(&mut slot.allowed_methods);
        }
        slots
    }

    /// Find a slot by the current client pubkey (immutable).
    pub fn find_slot_by_pubkey(&self, master_slot: u8, pubkey: &str) -> Option<&ConnectSlot> {
        find_slot_by_pubkey(self.list_slots(master_slot), pubkey)
    }

    /// Find a slot by its secret (constant-time comparison).
    pub fn find_slot_by_secret(&self, master_slot: u8, secret: &str) -> Option<&ConnectSlot> {
        find_slot_by_secret(self.list_slots(master_slot), secret)
    }

    /// Authorise a client pubkey on a slot (called on connect with valid secret).
    /// Adds it to the slot's authorised set and makes it the current binding,
    /// preserving any previously-bound client on that same shared-secret slot.
    /// The pubkey is removed from every other slot for this master first, so one
    /// client can never inherit an older slot's policy by vector ordering.
    /// Returns true if the target slot was found.
    pub fn assign_pubkey_to_slot(
        &mut self,
        master_slot: u8,
        slot_index: u8,
        pubkey: String,
    ) -> bool {
        let assigned = self.with_slots_keeping_approvals(master_slot, |slots| {
            authorize_pubkey_on_unique_slot(slots, slot_index, &pubkey)
        });
        if assigned {
            self.slots_dirty = true;
        }
        assigned
    }

    /// Upgrade a slot to signing tier after first physical button approval.
    /// Adds only sign_event, preserving any method/kind ceiling the operator
    /// configured before the first signature. A default connect slot already
    /// contains every CONNECT_SAFE_METHOD, so its historical result is still
    /// the complete TOFU set.
    /// Returns true for a non-strict slot, including an already granted slot.
    pub fn upgrade_to_signing(&mut self, master_slot: u8, slot_index: u8) -> bool {
        // A no-op must not invalidate sibling requests awaiting approval.
        // Only mutable access advances the authority epoch.
        let Some(slot) = self.list_slots(master_slot).iter().find(|s| s.slot_index == slot_index) else {
            return false;
        };
        if slot.strict_permissions {
            return false;
        }
        if slot.signing_approved && slot.allowed_methods.iter().any(|m| m == "sign_event") {
            return true;
        }
        let slots = self.slots_mut(master_slot);
        if let Some(slot) = slots.iter_mut().find(|s| s.slot_index == slot_index) {
            // Exact v2 authority is installed only as one validated unit. A
            // later legacy "approve" must never insert sign_event (with empty
            // kinds meaning all kinds) into a crypto-only strict slot.
            if slot.strict_permissions {
                return false;
            }
            grant_slot_signing(slot);
            self.slots_dirty = true;
            true
        } else {
            false
        }
    }

    // -------------------------------------------------------------------------
    // NVS persistence
    // -------------------------------------------------------------------------

    /// Persist all slots for a master slot to NVS if changed since last write.
    /// Transaction recovery relies on a single-key replace being wholly old or
    /// wholly new after a cut, never torn and never absent (`nvs::ReplaceBlob`).
    /// Exact immediate read-back proves which desired value is present;
    /// callers compensate with their prior snapshot when it does not.
    ///
    /// A new pairing must leave room to rewrite the largest pairing table in
    /// place afterwards (`nvs::growth_allowed`, headroom hygiene);
    /// cached avatars are dropped first only if that makes the room. Otherwise
    /// nothing is written and this returns false, so the caller rolls back.
    /// A table with no room for a second copy is erased before its rewrite
    /// (`nvs::ReplaceBlob`), so a cut there leaves this master with no
    /// pairings, as every rewrite did before this firmware.
    pub fn persist_slots(&mut self, nvs: &mut EspNvs<NvsDefault>, master_slot: u8) -> bool {
        self.try_persist_slots(nvs, master_slot).is_ok()
    }

    /// [`Self::persist_slots`], saying why a save did not happen, for the
    /// replies to a new pairing: [`SlotSaveError::NoRoom`] is the growth
    /// gate's refusal ([`PAIRING_STORAGE_FULL`]), anything else a fault.
    pub fn try_persist_slots(&mut self, nvs: &mut EspNvs<NvsDefault>, master_slot: u8) -> Result<(), SlotSaveError> {
        self.save_slots_as(nvs, master_slot, SlotWrite::Change).map_err(SlotSaveError::from)
    }

    /// Whether this master's pairing table is blocked until a restart after a
    /// failed write (`nvs::write_blocked`). Replies about it should say so.
    pub fn restart_needed(&self, master_slot: u8) -> bool {
        crate::nvs::write_blocked(&slots_key(master_slot))
    }

    /// Save a table that only lost authority (a revoked pairing, client key
    /// or identity grant, or permissions narrowed). Never gated, and on
    /// failure the prior table is NOT restored, in RAM or on flash: that
    /// would re-authorise what was just revoked. RAM keeps the narrower table,
    /// and the next change to this master writes it again (the dirty flag is
    /// shared, so a save of another master does not; and not in this boot at
    /// all after a write failed part-way, `nvs::write_blocked`). Live
    /// approvals are withdrawn, as the old rollback did. The outcome says what
    /// a restart would find.
    ///
    /// The dirty flag is shared by every master, so a save of another one
    /// clears it while this master's table is still unsaved. So when it is
    /// clear, the stored table is compared with RAM first
    /// ([`Self::table_unsaved`]): repeating a revocation whose save failed
    /// writes it, whatever was saved in between.
    /// Mark the pairing tables unsaved. For a caller that has itself just
    /// proven, by reading flash, that a master's stored table differs from
    /// RAM: [`Self::persist_revocation`] must then write, not read flash a
    /// second time and, on a read fault, answer saved without writing.
    pub fn mark_slots_unsaved(&mut self) {
        self.slots_dirty = true;
    }

    pub fn persist_revocation(&mut self, nvs: &mut EspNvs<NvsDefault>, master_slot: u8) -> RevocationSave {
        if !self.slots_dirty && self.table_unsaved(nvs, master_slot) {
            self.slots_dirty = true;
        }
        let saved = self.save_slots_as(nvs, master_slot, SlotWrite::Revoke);
        let Err(why) = saved else {
            return RevocationSave::Saved;
        };
        // What the old rollback did to live approvals, without the rollback:
        // no approve-once window outlives a revocation that did not save.
        self.invalidate_approvals();
        self.slots_dirty = true;
        use heartwood_common::policy::StoredSlotTable;
        // Read as the repeat path reads it (`stored_slots`), so a repeat is
        // advised only where it would find the stored table.
        let stored = match Self::stored_table_bytes(nvs, master_slot) {
            Some(None) => StoredSlotTable::Absent,
            Some(Some(bytes)) if pairing_record::decode_stored(&bytes).is_ok() => StoredSlotTable::Readable,
            _ => StoredSlotTable::Unreadable,
        };
        heartwood_common::policy::unsaved_revocation(
            crate::nvs::write_blocked(&slots_key(master_slot)),
            self.storage_ready(master_slot),
            stored,
            why == SaveFailure::NoRoomInPlace,
        )
        .into()
    }

    /// The bytes of this master's stored table: `Some(None)` when the key is
    /// absent, `None` when it cannot be read or is over the load cap.
    fn stored_table_bytes(nvs: &EspNvs<NvsDefault>, master_slot: u8) -> Option<Option<Vec<u8>>> {
        let key = slots_key(master_slot);
        match nvs.blob_len(&key) {
            Ok(None) => Some(None),
            Ok(Some(len)) if len <= MAX_SLOT_BLOB_BYTES => {
                let mut buf = vec![0u8; len];
                match nvs.get_blob(&key, &mut buf) {
                    Ok(Some(stored)) if stored.len() == len => Some(Some(buf)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// The stored table, parsed, in whichever codec wrote it. `None` when
    /// absent or unreadable.
    fn stored_slots(nvs: &EspNvs<NvsDefault>, master_slot: u8) -> Option<Vec<ConnectSlot>> {
        let bytes = Self::stored_table_bytes(nvs, master_slot)??;
        pairing_record::decode_stored(&bytes).ok().map(|(slots, _)| slots)
    }

    /// RAM's table for a master whose pairings can be written, or `None`.
    fn ram_table(&self, master_slot: u8) -> Option<&[ConnectSlot]> {
        if !self.storage_ready(master_slot) {
            return None;
        }
        self.master_slots
            .iter()
            .find(|ms| ms.master_slot == master_slot)
            .map(|ms| ms.slots.as_slice())
    }

    /// Whether this master's table in RAM differs from the one on flash
    /// (`heartwood_common::policy::slot_table_unsaved`): a change, such as a
    /// revocation whose save failed, that no save has written. False when
    /// RAM has no table for it, the master is quarantined, or the stored
    /// table cannot be read: nothing is written on a guess.
    pub fn table_unsaved(&self, nvs: &EspNvs<NvsDefault>, master_slot: u8) -> bool {
        let Some(ram) = self.ram_table(master_slot) else {
            return false;
        };
        Self::stored_table_bytes(nvs, master_slot)
            .is_some_and(|stored| heartwood_common::policy::slot_table_unsaved(stored.as_deref(), ram))
    }

    /// The stored copy of pairing `slot_index` when RAM has revoked it and
    /// flash still has it: an earlier revocation whose save failed
    /// ([`RevocationSave::OnlyUntilRestart`]). A revocation that finds no
    /// such pairing in RAM checks this before answering "not found", and if
    /// it is `Some`, saves with [`Self::persist_revocation`] instead.
    pub fn unsaved_slot_revocation(
        &self,
        nvs: &EspNvs<NvsDefault>,
        master_slot: u8,
        slot_index: u8,
    ) -> Option<ConnectSlot> {
        let ram = self.ram_table(master_slot)?;
        let stored = Self::stored_slots(nvs, master_slot)?;
        heartwood_common::policy::unsaved_slot_revocation(&stored, ram, slot_index).cloned()
    }

    /// As [`Self::unsaved_slot_revocation`], for one client key of a pairing
    /// (`heartwood_common::policy::unsaved_key_removal`).
    pub fn unsaved_key_removal(
        &self,
        nvs: &EspNvs<NvsDefault>,
        master_slot: u8,
        slot_index: u8,
        pubkey: &str,
    ) -> bool {
        let Some(ram) = self.ram_table(master_slot) else {
            return false;
        };
        Self::stored_slots(nvs, master_slot)
            .is_some_and(|stored| heartwood_common::policy::unsaved_key_removal(&stored, ram, slot_index, pubkey))
    }

    fn persist_slots_as(&mut self, nvs: &mut EspNvs<NvsDefault>, master_slot: u8, mode: SlotWrite) -> bool {
        self.save_slots_as(nvs, master_slot, mode).is_ok()
    }

    fn save_slots_as(
        &mut self,
        nvs: &mut EspNvs<NvsDefault>,
        master_slot: u8,
        mode: SlotWrite,
    ) -> Result<(), SaveFailure> {
        if !self.storage_ready(master_slot) { return Err(SaveFailure::Failed); }
        if !self.slots_dirty {
            return Ok(());
        }
        let key = slots_key(master_slot);
        let ms = self
            .master_slots
            .iter()
            .find(|ms| ms.master_slot == master_slot);
        if ms.is_some_and(|m| heartwood_common::policy::validate_slot_table(&m.slots).is_err()) {
            log::error!("Invalid slot table for master {master_slot}; not written");
            return Err(SaveFailure::Failed);
        }
        // Set when the store refused the write for lack of room.
        let mut no_room = false;
        let persisted = match ms {
            // The compact record (`pairing_record`), encoded straight from the
            // slots into one buffer sized and reserved first; JSON for a
            // table the record cannot hold, or while `master_N_conn` stays.
            Some(ms) => {
                // A present table may be erased before its rewrite, and boot
                // rebuilds a default pairing from a pre-migration
                // `master_N_conn` whenever the table is absent. So beside a
                // present table that credential goes first; if it cannot,
                // the write is in place only. Beside no table it stays (a
                // failed write would otherwise lose the rebuilt pairing and
                // its credential both). Either way a record is written only
                // once the credential is proven gone, JSON until then: up to
                // beta.12 a record reads as no table, which would bring the
                // credential's auto-approving pairing back.
                let stored_len = nvs.blob_len(&key);
                let table_present = !matches!(stored_len, Ok(None));
                let legacy_gone = if table_present {
                    clear_legacy_connection(nvs, master_slot)
                } else {
                    legacy_connection_absent(nvs, master_slot)
                };
                match pairing_record::encode_for_storage(&ms.slots, MAX_SLOT_BLOB_BYTES, legacy_gone) {
                    // A table the boot loader could not read back is refused, not
                    // written: persisting fails closed and the caller rolls back.
                    Err(pairing_record::EncodeError::TooLarge(_)) => {
                        log::error!("Slot table for slot {master_slot} exceeds the load cap; not written");
                        false
                    }
                    Err(pairing_record::EncodeError::OutOfMemory(len)) => {
                        log::error!("Slot table for slot {master_slot}: no heap for its {len}-byte buffer; not written");
                        false
                    }
                    Ok((encoded, format)) => {
                        if format == pairing_record::StoredFormat::Json {
                            log::warn!("Slot table for slot {master_slot} written as JSON, not a compact record");
                        }
                        let growing = !matches!(stored_len, Ok(Some(len)) if encoded.len() <= len);
                        let adding = core::mem::take(&mut self.slot_added);
                        if mode == SlotWrite::Change
                            && adding
                            && growing
                            && !crate::nvs::make_room_to_grow(nvs, &key, encoded.len())
                        {
                            log::error!(
                                "Slot table for slot {master_slot} would leave too little room to rewrite it in place; not written"
                            );
                            return Err(SaveFailure::Gated);
                        }
                        let may_erase = !table_present || legacy_gone;
                        let write = |nvs: &mut EspNvs<NvsDefault>| {
                            if may_erase {
                                nvs.replace_blob(&key, &encoded[..])
                            } else {
                                nvs.replace_blob_in_place(&key, &encoded[..])
                            }
                        };
                        // Pairings outrank the avatar cache (an avatar is a
                        // display nicety Sapwood can send again; a pairing cannot
                        // be re-created): drop the avatars BEFORE writing when the
                        // write is predicted to be refused or lost with them kept
                        // (the bound is a worst case, so their room may be what
                        // lets it land; an in-place-only save, never tried past
                        // the bound, only when their room does), or when dropping
                        // them takes it from an erase to in place
                        // (`nvs::make_room_to_replace`). A table
                        // predicted to land after its erase either way keeps them:
                        // on a full T-Display every save dropped the picture
                        // (beta.38). Not
                        // after a failure: a table is several chunks, and a failed
                        // multi-chunk write must not be repeated in the same boot
                        // (`nvs::write_blocked`).
                        let fallback = if may_erase {
                            heartwood_common::nvs_budget::fallback_for(&key)
                        } else {
                            heartwood_common::nvs_budget::Fallback::Never
                        };
                        let dropped = crate::nvs::make_room_to_replace(nvs, &key, &encoded[..], fallback);
                        if dropped > 0 {
                            log::warn!("Slot table for slot {master_slot} short of room: dropped {dropped} cached avatar(s)");
                        }
                        let written = write(nvs);
                        if let Err(e) = written {
                            log::error!("Failed to persist slots for slot {master_slot}: {e:?}");
                            no_room = crate::nvs::is_no_room(&e);
                        }
                        // A success return from replace_blob is not the authority
                        // boundary. Read the exact bytes back before a caller may
                        // ACK a new client or signing grant.
                        match nvs.blob_len(&key) {
                            Ok(Some(len)) if len == encoded.len() => {
                                let mut verify = vec![0u8; len];
                                matches!(
                                    nvs.get_blob(&key, &mut verify),
                                    Ok(Some(stored)) if stored == &encoded[..]
                                )
                            }
                            Ok(Some(len)) => {
                                log::error!(
                                    "Slot persistence read-back length mismatch for slot {master_slot}: {len} != {}",
                                    encoded.len()
                                );
                                false
                            }
                            Ok(None) => {
                                log::error!(
                                    "Slot persistence read-back missing for slot {master_slot}"
                                );
                                false
                            }
                            Err(e) => {
                                log::error!(
                                    "Slot persistence read-back failed for slot {master_slot}: {e:?}"
                                );
                                false
                            }
                        }
                    }
                    Err(_) => {
                        log::error!("Slot table for slot {master_slot} could not be encoded; not written");
                        false
                    }
                }
            }
            None => {
                if let Err(e) = nvs.remove(&key) {
                    log::error!("Failed to remove persisted slots for slot {master_slot}: {e:?}");
                }
                match nvs.blob_len(&key) {
                    Ok(None) => true,
                    Ok(Some(_)) => {
                        log::error!(
                            "Persisted slots still present after remove for slot {master_slot}"
                        );
                        false
                    }
                    Err(e) => {
                        log::error!(
                            "Could not verify persisted slot removal for slot {master_slot}: {e:?}"
                        );
                        false
                    }
                }
            }
        };
        if persisted {
            self.slots_dirty = false;
            Ok(())
        } else if no_room {
            Err(SaveFailure::NoRoomInPlace)
        } else {
            Err(SaveFailure::Failed)
        }
    }

    /// Start a physically approved backup recovery from a quarantined table.
    /// Install and verify an empty table before lifting quarantine; never delete
    /// its key (absence could resurrect a pre-migration connection secret).
    /// If later backup replacement fails, this empty baseline remains safe.
    /// Only the USB backup path, after its physical hold, may call this method.
    ///
    /// The empty table is written in place only (`replace_blob_in_place`),
    /// never erased first, whatever the key's own policy says: the credential
    /// may still be on flash (its removal can fail), and a cut between an
    /// erase and the write would leave the table absent beside it, so the
    /// next boot would rebuild the credential's auto-approving default
    /// pairing for a restore the owner was replacing. An empty table is a
    /// few entries, so it fits beside the old one on any board that still
    /// has room to run; where it does not, this returns false with the old
    /// table untouched and the restore refuses (`backup.rs`, which rolls back
    /// the masters already restored and answers a storage failure). In place
    /// whether or not the credential went, to keep one path.
    pub fn recover_pairings_for_backup_restore(&mut self, nvs: &mut EspNvs<NvsDefault>, master_slot: u8) -> bool {
        if self.storage_ready(master_slot) { return true; }
        let key = slots_key(master_slot);
        // The empty record only once `master_N_conn` is gone (see
        // `legacy_connection_absent`); `[]` beside it, as before the record.
        let record = pairing_record::empty_table();
        let empty: &[u8] = if clear_legacy_connection(nvs, master_slot) { &record } else { b"[]" };
        let _ = nvs.replace_blob_in_place(&key, empty);
        let mut verify = [0u8; 7];
        let verified = matches!(nvs.blob_len(&key), Ok(Some(len)) if len == empty.len())
            && matches!(nvs.get_blob(&key, &mut verify), Ok(Some(bytes)) if bytes == empty);
        if !verified { return false; }
        self.invalidate_approvals();
        self.master_slots.retain(|entry| entry.master_slot != master_slot);
        self.master_slots.push(MasterSlots { master_slot, slots: Vec::new() });
        self.quarantined_masters.retain(|slot| *slot != master_slot);
        true
    }

    /// Install a physically approved restore (`backup::RestorePlan`'s
    /// tables, each for the device master slot it matched), for the one-frame
    /// import and the record stream alike. Only the USB backup path, after
    /// its hold, may call this.
    ///
    /// Per master, in order: a quarantined table first gets its verified
    /// empty baseline (`recover_pairings_for_backup_restore`, #321's in-place
    /// rule), then the new table moves in (the old one moves into the
    /// rollback list rather than being cloned) and is saved. NVS is atomic
    /// per key, not across masters, so a failed recovery or save rolls every
    /// master already restored back durably, newest first, and the answer
    /// says whether that rollback could be verified. Never reports a partly
    /// written restore as complete.
    pub fn apply_backup_restore(
        &mut self,
        nvs: &mut EspNvs<NvsDefault>,
        restores: Vec<(u8, Vec<ConnectSlot>)>,
    ) -> BackupApply {
        let mut rollback: Vec<SlotStateSnapshot> = Vec::new();
        for (device_slot, table) in restores {
            let count = table.len();
            let recovered = self.recover_pairings_for_backup_restore(nvs, device_slot);
            if recovered {
                let present = self.master_slots.iter().any(|entry| entry.master_slot == device_slot);
                let slots_dirty = self.slots_dirty;
                let old = core::mem::replace(self.slots_mut(device_slot), table);
                rollback.push(SlotStateSnapshot { master_slot: device_slot, slots: present.then_some(old), slots_dirty });
                self.slots_dirty = true;
            }
            if !recovered || !self.persist_slots(nvs, device_slot) {
                let mut rollback_ok = true;
                for snapshot in rollback.into_iter().rev() {
                    rollback_ok &= self.restore_slot_state_durably(nvs, snapshot);
                }
                log::error!("Backup import failed: slot persistence; rollback verified={rollback_ok}");
                return if rollback_ok { BackupApply::StorageFailed } else { BackupApply::StorageFault };
            }
            log::info!("Backup import: restored {count} slots for master slot {device_slot}");
        }
        BackupApply::Applied
    }

    /// Rewrite master `slot`'s JSON table (`json`, as read at boot, and
    /// `slots`, what it decoded to) as a compact record in the same key.
    /// True once the record is on flash and reads back as `slots`.
    ///
    /// Never quarantines, and never leaves neither copy: the record is
    /// written in place only (`replace_blob_in_place`), beside the JSON, so a
    /// cut leaves one or the other, and both fit since the record is about a
    /// sixth of the JSON. Every failure keeps serving `slots` from RAM, which
    /// the JSON still holds; the next boot finds the JSON and tries again.
    /// Nothing is written when the legacy `master_N_conn` credential cannot be
    /// proven gone, when the key is blocked after a failed write this boot
    /// (`nvs::write_blocked`), or when the record does not decode back to
    /// `slots` before it is written.
    fn migrate_table_format(nvs: &mut EspNvs<NvsDefault>, slot: u8, slots: &[ConnectSlot], json: &[u8]) -> bool {
        let key = slots_key(slot);
        if crate::nvs::write_blocked(&key) {
            return false;
        }
        // Later rewrites may erase the table first, and an absent table with
        // this credential still present comes back as a default pairing.
        if !clear_legacy_connection(nvs, slot) {
            log::warn!("Pairing table for master {slot} stays JSON this boot: legacy credential not removed");
            return false;
        }
        let Ok(record) = pairing_record::encode(slots, MAX_SLOT_BLOB_BYTES) else {
            log::warn!("Pairing table for master {slot} stays JSON: no record for it");
            return false;
        };
        // Proven in RAM before flash is touched.
        if !pairing_record::decode(&record).is_ok_and(|back| pairing_record::tables_identical(&back, slots)) {
            log::error!("Pairing table for master {slot} stays JSON: its record does not read back");
            return false;
        }
        let written = nvs.replace_blob_in_place(&key, &record).is_ok();
        // The bytes on flash against the record already proven above: equal
        // bytes need no second decode. Length first, so a write that did not
        // land costs no buffer.
        let landed = matches!(nvs.blob_len(&key), Ok(Some(len)) if len == record.len()) && {
            let mut verify = vec![0u8; record.len()];
            matches!(nvs.get_blob(&key, &mut verify), Ok(Some(bytes)) if bytes == &record[..])
        };
        if landed {
            log::info!("Pairing table for master {slot}: {} bytes of JSON now a {}-byte record", json.len(), record.len());
            return true;
        }
        drop(record);
        log::warn!("Pairing table for master {slot} stays JSON this boot (write ok: {written})");
        // An in-place write that did not land leaves the JSON. If flash holds
        // something else and the key may still be written, put the JSON back.
        let still_json = matches!(nvs.blob_len(&key), Ok(Some(len)) if len == json.len()) && {
            let mut verify = vec![0u8; json.len()];
            matches!(nvs.get_blob(&key, &mut verify), Ok(Some(bytes)) if bytes == json)
        };
        if !still_json && !crate::nvs::write_blocked(&key) {
            let restored = nvs.replace_blob_in_place(&key, json);
            log::error!("Pairing table for master {slot} did not read back after migration; JSON restored: {}", restored.is_ok());
        }
        false
    }

    /// Load persisted slots from NVS for all master slots.
    ///
    /// Migration: if the new `connslots_{slot}` key is absent but the old
    /// `policy_{slot}` key exists alongside `master_{slot}_conn`, a single
    /// default slot (index 0, label "default") is synthesised from the old
    /// secret. The old `policy_{slot}` key is deleted; `master_{slot}_conn`
    /// is left for Task 5 to clean up.
    pub fn load_from_nvs(nvs: &mut EspNvs<NvsDefault>, master_count: u8) -> Self {
        let mut engine = Self::new();
        let mut persist_migrations: Vec<u8> = Vec::new();

        for slot in 0..master_count {
            let new_key = slots_key(slot);
            // Size the read from the stored blob: per-slot approved identity
            // lists can take the table past a fixed buffer, and a blob that
            // does not fit must not read back as "no slots" (every pairing
            // silently lost). Bounded so a corrupt length cannot exhaust heap.
            match nvs.blob_len(&new_key) {
                Ok(Some(len)) if len <= MAX_SLOT_BLOB_BYTES => {
                    let mut buf = vec![0u8; len];
                    // A compact record or, until it is migrated, the JSON
                    // written before it. A record that does not decode is
                    // unreadable, never retried as JSON.
                    let parsed = match nvs.get_blob(&new_key, &mut buf) {
                        Ok(Some(data)) if data.len() == len => pairing_record::decode_stored(data).ok(),
                        _ => None,
                    };
                    if let Some((mut slots, format)) = parsed {
                        let mut repaired = false;
                        if remove_ambiguous_pubkeys(&mut slots) {
                            log::warn!(
                                "Removed ambiguous client ownership for master slot {slot}"
                            );
                            persist_migrations.push(slot);
                            repaired = true;
                        }
                        match heartwood_common::policy::migrate_client_grants(&mut slots) {
                            Ok(true) => {
                                repaired = true;
                                if !persist_migrations.contains(&slot) { persist_migrations.push(slot); }
                            }
                            Ok(false) => {}
                            Err(reason) => {
                                log::error!("Invalid client authority for master {slot}: {reason}; pairings disabled");
                                engine.quarantine(slot);
                                continue;
                            }
                        }
                        // JSON whose slots needed no repair: only its format
                        // changes, so a failure here costs nothing but a retry
                        // next boot. A repaired table is written by the
                        // persist below, which quarantines on failure, as the
                        // client-grants migration always has.
                        if format == pairing_record::StoredFormat::Json && !repaired {
                            Self::migrate_table_format(nvs, slot, &slots, &buf);
                        }
                        drop(buf);
                        engine.master_slots.push(MasterSlots {
                            master_slot: slot,
                            slots,
                        });
                    } else {
                        log::error!("Unreadable slot table for master {slot}; pairings disabled");
                        engine.quarantine(slot);
                    }
                    // A present but unreadable table is not evidence of an
                    // unmigrated master. Never resurrect its old credential.
                    continue;
                }
                Ok(Some(_)) | Err(_) => {
                    log::error!("Invalid slot table length for master {slot}; pairings disabled");
                    engine.quarantine(slot);
                    continue;
                }
                Ok(None) => {} // Only proven absence permits the legacy migration.
            }

            // --- Migration: check old format ---
            let old_secret_key = format!("master_{slot}_conn");
            let mut secret_buf = [0u8; 32];
            let secret: [u8; 32] = match nvs.get_blob(&old_secret_key, &mut secret_buf) {
                Ok(Some(bytes)) if bytes.len() == 32 => {
                    let mut secret = [0u8; 32];
                    secret.copy_from_slice(bytes);
                    secret
                }
                Ok(None) => continue,
                _ => {
                    engine.quarantine(slot);
                    continue;
                }
            };
            {
                let migrated_slot = ConnectSlot {
                    slot_index: 0,
                    label: "default".to_string(),
                    secret,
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
                    client_grants: Some(heartwood_common::client_grants::GrantSnapshot::empty()),
                };

                log::info!("Migrated legacy policy for master slot {slot} to connslots format");

                engine.master_slots.push(MasterSlots {
                    master_slot: slot,
                    slots: vec![migrated_slot],
                });
                persist_migrations.push(slot);
            }
        }

        // Make each repaired master durable before normal request handling. If
        // NVS is unavailable, RAM remains fail-closed for this boot and the
        // dirty flag asks a later request to retry persistence.
        let mut persist_failed = false;
        for master_slot in persist_migrations {
            engine.slots_dirty = true;
            if !engine.persist_slots_as(nvs, master_slot, SlotWrite::Repair) {
                // Migration is not active until its exact durable form verifies.
                // Retain the old disk value for recovery but serve no volatile grants.
                engine.quarantine(master_slot);
                log::error!("Client consent migration could not persist for master {master_slot}; pairings disabled");
                persist_failed = true;
            } else {
                // Retire old metadata only after the replacement is verified.
                // Failure leaves redundant data; the present new table always wins.
                let _ = nvs.remove(&format!("policy_{master_slot}"));
            }
        }
        engine.slots_dirty = persist_failed;
        engine
    }
}

#[cfg(test)]
mod tests {
    use super::PolicyEngine;
    use heartwood_common::nip46::Nip46Method;
    use heartwood_common::policy::{validate_exact_slot_policy, ApprovalTier};

    const CLIENT: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    /// A bound, non-strict pairing for `CLIENT` on master 0.
    fn paired_engine() -> (PolicyEngine, u8) {
        let mut engine = PolicyEngine::new();
        let index = engine.create_slot(0, "My Signet".into(), "55".repeat(32)).unwrap();
        assert!(engine.assign_pubkey_to_slot(0, index, CLIENT.into()));
        (engine, index)
    }

    use heartwood_common::owner_pairing::{
        self, is_owner_pairing, slot_has_owner_mark, Style, CAREFUL_KINDS, OWNER_MARK,
    };

    /// Put the setup hold's grants on the pairing (common's press, steps 2-5).
    fn press(engine: &mut PolicyEngine, index: u8, style: Style) {
        let slot = engine.slots_mut(0).iter_mut().find(|s| s.slot_index == index).unwrap();
        owner_pairing::apply_bundle_press(slot, CLIENT, &[[0x11; 32]], style).unwrap();
        assert!(is_owner_pairing(slot));
    }

    fn slot(engine: &PolicyEngine, index: u8) -> &heartwood_common::policy::ConnectSlot {
        engine.list_slots(0).iter().find(|s| s.slot_index == index).unwrap()
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|m| m.to_string()).collect()
    }

    #[test]
    fn an_operator_create_then_update_naming_the_mark_leaves_no_mark() {
        // The stolen-operator-key case (spec 12): create_client then
        // update_client listing the mark (and the bundle) never makes an
        // owner pairing.
        let (mut engine, index) = paired_engine();
        let mut methods = names(heartwood_common::policy::CONNECT_SAFE_METHODS);
        methods.push(OWNER_MARK.into());
        methods.push("heartwood_approve_bundle".into());
        assert!(engine.update_slot(0, index, None, Some(methods), Some(vec![]), Some(true)));
        let after = slot(&engine, index);
        assert!(!slot_has_owner_mark(after));
        assert!(!after.allowed_methods.iter().any(|m| m == "heartwood_approve_bundle"));
        // And a slot the update tried to list the bundle on still cards it.
        assert_eq!(
            engine.check(0, CLIENT, &Nip46Method::HeartwoodApproveBundle, None),
            ApprovalTier::ButtonRequired
        );
    }

    #[test]
    fn update_slot_keeps_or_drops_the_mark_and_never_lists_the_bundle() {
        let (mut engine, index) = paired_engine();
        press(&mut engine, index, Style::Everyday);
        // Keeping it in the list keeps it; the bundle is filtered even here.
        let mut kept = slot(&engine, index).allowed_methods.to_vec();
        kept.push("heartwood_approve_bundle".into());
        assert!(engine.update_slot(0, index, None, Some(kept), None, None));
        assert!(slot_has_owner_mark(slot(&engine, index)));
        assert!(!slot(&engine, index).allowed_methods.iter().any(|m| m == "heartwood_approve_bundle"));
        // Omitting it drops it (Sapwood's Edit).
        let dropped: Vec<String> = slot(&engine, index)
            .allowed_methods
            .iter()
            .filter(|m| *m != OWNER_MARK)
            .map(String::from)
            .collect();
        assert!(engine.update_slot(0, index, None, Some(dropped.clone()), None, None));
        assert!(!slot_has_owner_mark(slot(&engine, index)));
        // And naming it again cannot bring it back.
        let mut again = dropped;
        again.push(OWNER_MARK.into());
        assert!(engine.update_slot(0, index, None, Some(again), None, None));
        assert!(!slot_has_owner_mark(slot(&engine, index)));
    }

    #[test]
    fn a_no_op_slot_write_keeps_waiting_cards_and_a_real_change_withdraws_them() {
        // Review m4: an operator's policy push that re-sends what the owner
        // pairing already holds must not void a waiting FULL ACCESS card.
        let (mut engine, index) = paired_engine();
        press(&mut engine, index, Style::Everyday);
        let current = slot(&engine, index).clone();
        let epoch = engine.approval_epoch();
        assert!(engine.update_slot(
            0,
            index,
            Some("Renamed".into()),
            Some(current.allowed_methods.to_vec()),
            Some(current.allowed_kinds.clone()),
            Some(current.auto_approve),
        ));
        assert!(engine.approval_is_current(epoch), "same lists and a new label");
        let mut with_bundle = current.allowed_methods.to_vec();
        with_bundle.push("heartwood_approve_bundle".into());
        assert!(engine.update_slot(0, index, None, Some(with_bundle), None, None));
        assert!(engine.approval_is_current(epoch), "the bundle is filtered, so nothing changed");
        assert!(engine.set_slot_family_flags(
            0,
            index,
            current.escalate,
            current.petition_on_deny,
            current.audit_child_wrap,
            current.guardian_notice_wrap,
            current.bound_identity.clone(),
        ));
        assert!(engine.approval_is_current(epoch), "the same family flags");
        assert!(!engine.update_slot(0, 99, None, Some(vec![]), None, None));
        assert!(engine.approval_is_current(epoch), "no such slot");

        // A real change withdraws them.
        assert!(engine.update_slot(0, index, None, None, Some(vec![1]), None));
        assert!(!engine.approval_is_current(epoch), "a kinds change");
        let epoch = engine.approval_epoch();
        assert!(engine.set_slot_family_flags(0, index, true, false, false, false, current.bound_identity.clone()));
        assert!(!engine.approval_is_current(epoch), "escalate set");

        // The strict path: the same exact policy twice withdraws only once.
        let (mut engine, index) = paired_engine();
        let methods = names(&["get_public_key", "nip44_encrypt"]);
        let epoch = engine.approval_epoch();
        engine.set_exact_slot_policy(0, index, methods.clone(), vec![], true).unwrap();
        assert!(!engine.approval_is_current(epoch), "the slot became strict");
        let epoch = engine.approval_epoch();
        engine.set_exact_slot_policy(0, index, methods, vec![], true).unwrap();
        assert!(engine.approval_is_current(epoch), "the same exact policy again");
    }

    #[test]
    fn a_marked_slot_kinds_list_may_narrow_but_never_widen() {
        let (mut engine, index) = paired_engine();
        press(&mut engine, index, Style::Careful);
        assert_eq!(slot(&engine, index).allowed_kinds, CAREFUL_KINDS.to_vec());
        // Emptying (all kinds) and extending are applied with the old list.
        assert!(engine.update_slot(0, index, None, None, Some(vec![]), None));
        assert_eq!(slot(&engine, index).allowed_kinds, CAREFUL_KINDS.to_vec());
        assert!(engine.update_slot(0, index, None, None, Some(vec![30078, 22242, 1]), None));
        assert_eq!(slot(&engine, index).allowed_kinds, CAREFUL_KINDS.to_vec());
        // Narrowing is kept.
        assert!(engine.update_slot(0, index, None, None, Some(vec![30078]), None));
        assert_eq!(slot(&engine, index).allowed_kinds, vec![30078]);

        // One call that drops the mark AND empties the list keeps the list:
        // the rule reads the slot as it was before the update.
        let (mut engine, index) = paired_engine();
        press(&mut engine, index, Style::Careful);
        let unmarked: Vec<String> = slot(&engine, index)
            .allowed_methods
            .iter()
            .filter(|m| *m != OWNER_MARK)
            .map(String::from)
            .collect();
        assert!(engine.update_slot(0, index, None, Some(unmarked), Some(vec![]), None));
        assert!(!slot_has_owner_mark(slot(&engine, index)));
        assert_eq!(slot(&engine, index).allowed_kinds, CAREFUL_KINDS.to_vec());
        // Once the mark is gone an operator may widen it, as today.
        assert!(engine.update_slot(0, index, None, None, Some(vec![]), None));
        assert!(slot(&engine, index).allowed_kinds.is_empty());

        // An unmarked slot takes any list, as today.
        let (mut engine, index) = paired_engine();
        assert!(engine.update_slot(0, index, None, None, Some(vec![1, 7]), None));
        assert!(engine.update_slot(0, index, None, None, Some(vec![]), None));
        assert!(slot(&engine, index).allowed_kinds.is_empty());
    }

    #[test]
    fn forget_approvals_drops_the_mark_and_revoke_leaves_it() {
        for client in [None, Some(CLIENT)] {
            let (mut engine, index) = paired_engine();
            press(&mut engine, index, Style::Everyday);
            engine.slots_dirty = false;
            assert_eq!(engine.clear_identities(0, index, client), Some(true), "{client:?}");
            assert!(!slot_has_owner_mark(slot(&engine, index)), "{client:?}");
            assert!(engine.slots_dirty);
        }
        // An unmarked slot with nothing to forget is unchanged.
        let (mut engine, index) = paired_engine();
        assert_eq!(engine.clear_identities(0, index, None), Some(false));

        let (mut engine, index) = paired_engine();
        press(&mut engine, index, Style::Everyday);
        let identity = heartwood_common::hex::hex_encode(&[0x11; 32]);
        assert!(matches!(engine.revoke_identity(0, index, &identity, Some(CLIENT)), Some(Ok((_, true)))));
        assert!(slot_has_owner_mark(slot(&engine, index)));
    }

    #[test]
    fn binding_a_second_client_key_drops_the_mark() {
        let (mut engine, index) = paired_engine();
        press(&mut engine, index, Style::Everyday);
        // The same key reconnecting keeps it.
        assert!(engine.assign_pubkey_to_slot(0, index, CLIENT.into()));
        assert!(slot_has_owner_mark(slot(&engine, index)));
        assert!(engine.assign_pubkey_to_slot(0, index, "bb".repeat(32)));
        assert!(!slot_has_owner_mark(slot(&engine, index)));
    }

    #[test]
    fn a_backup_export_omits_the_mark_and_still_imports() {
        let (mut engine, index) = paired_engine();
        press(&mut engine, index, Style::Careful);
        engine.slots_mut(0)[0].allowed_methods.push("heartwood_approve_bundle");
        let exported = engine.exported_slots(0);
        let out = exported.iter().find(|s| s.slot_index == index).unwrap();
        assert!(!slot_has_owner_mark(out));
        assert!(!out.allowed_methods.iter().any(|m| m == "heartwood_approve_bundle"));
        // The engine itself still has it; only the export leaves it out.
        assert!(slot_has_owner_mark(slot(&engine, index)));
        // The export imports (older firmware's sanitiser rejects any unknown
        // name; this one accepts what it exported).
        let mut imported = out.clone();
        assert!(heartwood_common::policy::sanitise_imported_slot(&mut imported).is_ok());
        assert!(!slot_has_owner_mark(&imported));
    }

    #[test]
    fn set_exact_slot_policy_rejects_the_mark_and_the_bundle() {
        let (mut engine, index) = paired_engine();
        for name in [OWNER_MARK, "heartwood_approve_bundle", "heartwood_owner_status", "heartwood_owner_narrow"] {
            let result = engine.set_exact_slot_policy(0, index, vec!["sign_event".into(), name.into()], vec![], true);
            assert!(result.is_err(), "{name}");
        }
        assert!(!slot(&engine, index).strict_permissions);
    }

    #[test]
    fn rule_v_skips_the_identity_card_only_for_an_explicit_vault_context_on_an_owner_pairing() {
        use heartwood_common::owner_pairing::VaultContext;
        use heartwood_common::policy::{CardKind, Gate};
        let vault_key = [0x77; 32];
        let gate = |engine: &PolicyEngine, method: &Nip46Method, name: &str, kind: Option<u64>, explicit: bool, vault: VaultContext| {
            let tier = engine.check(0, CLIENT, method, kind);
            engine.gate_with_vault(0, CLIENT, true, method, name, kind, tier, explicit, true, Some(&vault_key), vault)
        };
        let vault = |kind| VaultContext::from_explicit(Some("signet:vault:contacts"), kind);

        let (mut engine, index) = paired_engine();
        // Before the setup hold: today's path, an identity card.
        assert!(matches!(
            gate(&engine, &Nip46Method::Nip44Encrypt, "nip44_encrypt", None, true, vault(None)),
            Gate::Card(CardKind::AllowAs { .. }) | Gate::Deny
        ));
        press(&mut engine, index, Style::Everyday);
        for (method, name, kind) in [
            (Nip46Method::GetPublicKey, "get_public_key", None),
            (Nip46Method::Nip44Encrypt, "nip44_encrypt", None),
            (Nip46Method::Nip44Decrypt, "nip44_decrypt", None),
            (Nip46Method::SignEvent, "sign_event", Some(30078)),
            (Nip46Method::SignEvent, "sign_event_compact", Some(30078)),
        ] {
            assert_eq!(gate(&engine, &method, name, kind, true, vault(kind)), Gate::Allow, "{name}");
            // The tier still governs, and is automatic after the hold.
            assert_eq!(engine.check(0, CLIENT, &method, kind), ApprovalTier::AutoApprove, "{name}");
            // A context the caller did not supply never counts.
            assert_ne!(gate(&engine, &method, name, kind, false, VaultContext::from_explicit(None, kind)), Gate::Allow, "{name}");
        }
        // Another kind under a vault context takes today's path.
        assert_ne!(
            gate(&engine, &Nip46Method::SignEvent, "sign_event", Some(1), true, vault(Some(1))),
            Gate::Allow
        );
        // A context that is not a vault purpose takes today's path.
        assert_ne!(
            gate(&engine, &Nip46Method::Nip44Encrypt, "nip44_encrypt", None, true,
                 VaultContext::from_explicit(Some("nostr:persona:persona"), None)),
            Gate::Allow
        );
    }

    #[test]
    fn the_press_grants_withdraws_waiting_cards_and_runs_again_adding_only() {
        let (mut engine, index) = paired_engine();
        let epoch = engine.approval_epoch();
        let persona = [0x22; 32];
        assert_eq!(engine.apply_bundle_press(0, CLIENT, &[persona], Style::Careful), Ok(true));
        assert!(!engine.approval_is_current(epoch), "waiting cards are withdrawn");
        assert!(engine.slots_dirty);
        let after = slot(&engine, index).clone();
        assert!(is_owner_pairing(&after));
        for name in owner_pairing::BUNDLE_GRANTED_METHODS {
            assert!(after.allowed_methods.iter().any(|m| m == name), "{name}");
        }
        assert!(after.signing_approved);
        assert_eq!(after.allowed_kinds, CAREFUL_KINDS.to_vec());
        assert!(heartwood_common::policy::client_identity_approved(&after, Some(CLIENT), &persona));
        // Again, Everyday: adds nothing, removes nothing, widens kinds.
        assert_eq!(engine.apply_bundle_press(0, CLIENT, &[persona], Style::Everyday), Ok(true));
        let again = slot(&engine, index);
        assert!(again.allowed_kinds.is_empty());
        assert!(heartwood_common::policy::client_identity_approved(again, Some(CLIENT), &persona));
        assert_eq!(engine.apply_bundle_press(0, CLIENT, &[persona], Style::Everyday), Ok(false));
        // A stranger's key or a strict slot gets nothing.
        assert!(engine.apply_bundle_press(0, &"cc".repeat(32), &[], Style::Everyday).is_err());
    }

    // Host harness only: the fault-injecting NVS exists in common's test
    // crate, not on the device target.
    #[cfg(not(target_os = "espidf"))]
    #[test]
    fn a_press_that_cannot_persist_is_rolled_back_durably() {
        // Spec 12: rollback on a failed persist, the handler's
        // persist-or-rollback sequence over common's fault-injecting NVS
        // (this module only compiles in that host harness).
        use crate::firmware_policy_host_tests::{FaultKind, NvsOp};
        let mut nvs = esp_idf_svc::nvs::EspNvs::new();
        let (mut engine, index) = paired_engine();
        assert!(engine.persist_slots(&mut nvs, 0));
        let before = slot(&engine, index).clone();
        let snapshot = engine.snapshot_slot_state(0);
        assert_eq!(engine.apply_bundle_press(0, CLIENT, &[[0x33; 32]], Style::Everyday), Ok(true));
        nvs.backend.fail_once(NvsOp::SetBlob, "connslots_0", FaultKind::WriteFailBeforeCommit);
        assert!(!engine.persist_slots(&mut nvs, 0));
        assert!(engine.restore_slot_state_durably(&mut nvs, snapshot));
        let after = slot(&engine, index);
        assert_eq!(after.allowed_methods, before.allowed_methods);
        assert!(!slot_has_owner_mark(after));
        // What is on flash is the old table too.
        let reloaded = PolicyEngine::load_from_nvs(&mut nvs, 1);
        assert!(!slot_has_owner_mark(&reloaded.list_slots(0)[0]));
    }

    #[test]
    fn narrow_never_widens_and_needs_the_mark() {
        use heartwood_common::owner_pairing::{BundleError, SlotStyle};
        let (mut engine, index) = paired_engine();
        assert_eq!(engine.owner_narrow(0, CLIENT), Err(BundleError::Unauthorised));
        press(&mut engine, index, Style::Everyday);
        let epoch = engine.approval_epoch();
        assert_eq!(engine.owner_narrow(0, CLIENT), Ok((true, SlotStyle::Careful)));
        assert_eq!(slot(&engine, index).allowed_kinds, CAREFUL_KINDS.to_vec());
        let epoch2 = engine.approval_epoch();
        assert_ne!(epoch, epoch2);
        // Already careful: nothing changes, nothing withdrawn.
        assert_eq!(engine.owner_narrow(0, CLIENT), Ok((false, SlotStyle::Careful)));
        assert!(engine.approval_is_current(epoch2));
        // An operator narrowed it: custom, and narrow leaves it as it is.
        assert!(engine.update_slot(0, index, None, None, Some(vec![30078]), None));
        assert_eq!(engine.owner_narrow(0, CLIENT), Ok((false, SlotStyle::Custom)));
        assert_eq!(slot(&engine, index).allowed_kinds, vec![30078]);
        assert_eq!(engine.owner_narrow(0, &"dd".repeat(32)), Err(BundleError::Unauthorised));
    }

    #[test]
    fn a_bundle_replaces_the_list_an_operator_narrowed_on_an_owner_pairing() {
        // Review round W5: the hold is the consent, so a marked slot's
        // narrowed list is replaced by the chosen style's list, either way.
        for (style, expected) in [(Style::Everyday, vec![]), (Style::Careful, CAREFUL_KINDS.to_vec())] {
            let (mut engine, index) = paired_engine();
            press(&mut engine, index, Style::Careful);
            assert!(engine.update_slot(0, index, None, None, Some(vec![30078]), None));
            assert!(heartwood_common::owner_pairing::check_bundle_slot(Some(slot(&engine, index)), CLIENT).is_ok());
            assert_eq!(engine.apply_bundle_press(0, CLIENT, &[[0x22; 32]], style), Ok(true), "{style:?}");
            assert_eq!(slot(&engine, index).allowed_kinds, expected, "{style:?}");
            assert!(slot_has_owner_mark(slot(&engine, index)));
        }
    }

    #[test]
    fn the_bundle_always_raises_its_own_card_whatever_the_slot_lists() {
        // Spec 4.5 / 12: a slot listing heartwood_approve_bundle (however it
        // got there) still gets the FULL ACCESS card, and a guardian's
        // approve-once window does not lift it either.
        let (mut engine, index) = paired_engine();
        let bundle = Nip46Method::HeartwoodApproveBundle;
        assert_eq!(engine.check(0, CLIENT, &bundle, None), ApprovalTier::ButtonRequired);
        engine.slots_mut(0)[index as usize]
            .allowed_methods
            .push("heartwood_approve_bundle");
        assert_eq!(engine.check(0, CLIENT, &bundle, None), ApprovalTier::ButtonRequired);
        engine.install_transient_allow(0, CLIENT.into(), "heartwood_approve_bundle".into(), None, 60);
        assert_eq!(engine.check(0, CLIENT, &bundle, None), ApprovalTier::ButtonRequired);

        // A strict slot refuses it before the pin (never an exact method).
        let exact = validate_exact_slot_policy(vec!["sign_event".into()], vec![], true).unwrap();
        let strict = engine
            .create_slot_with_exact_policy(0, "strict".into(), "66".repeat(32), exact)
            .unwrap();
        let other = "aa".repeat(32);
        assert!(engine.assign_pubkey_to_slot(0, strict, other.clone()));
        assert_eq!(engine.check(0, &other, &bundle, None), ApprovalTier::Denied);
    }

    #[test]
    fn slot_snapshot_restores_authority_and_prior_dirty_state() {
        let mut engine = PolicyEngine::new();
        let first = engine
            .create_slot(0, "first".into(), "11".repeat(32))
            .unwrap();
        let second = engine
            .create_slot(0, "second".into(), "22".repeat(32))
            .unwrap();
        assert!(engine.assign_pubkey_to_slot(0, first, "aa".repeat(32)));
        engine.slots_dirty = false;

        let snapshot = engine.snapshot_slot_state(0);
        assert!(engine.assign_pubkey_to_slot(0, second, "aa".repeat(32)));
        assert_eq!(
            engine.find_slot_by_pubkey(0, &"aa".repeat(32)).map(|slot| slot.slot_index),
            Some(second),
        );

        engine.restore_slot_state(snapshot);
        assert_eq!(
            engine.find_slot_by_pubkey(0, &"aa".repeat(32)).map(|slot| slot.slot_index),
            Some(first),
        );
        assert!(!engine.slots_dirty);
    }

    #[test]
    fn slot_snapshot_removes_entry_created_by_failed_request() {
        let mut engine = PolicyEngine::new();
        let snapshot = engine.snapshot_slot_state(3);
        assert!(engine
            .create_slot(3, "volatile".into(), "33".repeat(32))
            .is_some());
        engine.restore_slot_state(snapshot);
        assert!(engine.list_slots(3).is_empty());
        assert!(!engine.slots_dirty);
    }

    #[test]
    fn a_new_or_renamed_label_is_capped_and_a_stored_one_is_left_alone() {
        use heartwood_common::policy::MAX_SLOT_LABEL_LEN;
        let mut engine = PolicyEngine::new();
        let long = "\u{20AC}".repeat(40); // 120 bytes
        let index = engine.create_slot(0, long.clone(), "55".repeat(32)).unwrap();
        let cut = "\u{20AC}".repeat(21);
        assert_eq!(engine.list_slots(0)[0].label, cut);
        let exact = validate_exact_slot_policy(vec!["nip44_encrypt".into()], vec![], true).unwrap();
        let strict = engine.create_slot_with_exact_policy(0, "x".repeat(65), "66".repeat(32), exact).unwrap();
        assert_eq!(engine.list_slots(0)[1].label.len(), MAX_SLOT_LABEL_LEN);
        assert!(engine.update_slot(0, index, Some("y".repeat(200)), None, None, None));
        assert_eq!(engine.list_slots(0)[0].label, "y".repeat(64));
        // A label stored long (by older firmware, or a restore) stays long
        // through an update that does not rename it.
        engine.slots_mut(0)[1].label = "z".repeat(200);
        assert!(engine.update_slot(0, strict, None, None, None, None));
        assert_eq!(engine.list_slots(0)[1].label.len(), 200);
    }

    #[test]
    fn a_full_session_table_keeps_switched_personas_while_it_can() {
        use super::session_to_evict;
        assert_eq!(session_to_evict(core::iter::empty()), None);
        // Least recent of the unswitched, whatever the switched ones' age.
        assert_eq!(session_to_evict([(1, true), (9, false), (5, false), (2, true)]), Some(2));
        // All switched: least recent of all.
        assert_eq!(session_to_evict([(7, true), (3, true), (8, true)]), Some(1));
        // None switched: least recent of all, as before.
        assert_eq!(session_to_evict([(7, false), (3, false), (8, false)]), Some(1));

        // Through the engine at 64: the oldest session has a persona
        // switched in, so the oldest without one goes instead.
        let mut engine = PolicyEngine::new();
        for i in 0..super::MAX_SESSIONS {
            let mut pk = [0u8; 32];
            pk[0] = i as u8;
            engine.get_or_create_session(pk, 0).unwrap().active_identity = (i % 2 == 0).then_some(0);
        }
        assert_eq!(super::MAX_SESSIONS, 64);
        assert!(engine.get_or_create_session([0xFF; 32], 0).is_some());
        assert_eq!(engine.sessions.len(), super::MAX_SESSIONS);
        let present = |b: u8| engine.sessions.iter().any(|s| s.client_pubkey[0] == b && s.client_pubkey[1] == 0);
        assert!(present(0), "the oldest, switched, is kept");
        assert!(!present(1), "the oldest unswitched goes");
        // Fill the table with switched sessions only: the oldest of all goes.
        let mut engine = PolicyEngine::new();
        for i in 0..super::MAX_SESSIONS {
            let mut pk = [0u8; 32];
            pk[0] = i as u8;
            engine.get_or_create_session(pk, 0).unwrap().active_identity = Some(1);
        }
        assert!(engine.get_or_create_session([0xFF; 32], 0).is_some());
        assert!(!engine.sessions.iter().any(|s| s.client_pubkey == [0u8; 32]));
    }

    #[test]
    fn a_session_table_that_cannot_grow_evicts_into_what_it_holds() {
        use super::{room_for_session, ClientSession};
        let session = |b: u8, seen: u64, switched: bool| {
            let mut s = ClientSession::new([b; 32], 0);
            s.last_seen = seen;
            s.active_identity = switched.then_some(0);
            s
        };
        // Room in the capacity held: no grow asked for, nothing evicted.
        let mut table = Vec::with_capacity(4);
        table.push(session(1, 1, false));
        assert!(room_for_session(&mut table, |_| panic!("no grow while there is room")));
        assert_eq!(table.len(), 1);

        // At capacity, below the cap, and the grow fails: the oldest
        // unswitched session goes, and the new one fits what is held.
        let mut table = Vec::with_capacity(3);
        table.push(session(1, 1, true));
        table.push(session(2, 5, false));
        table.push(session(3, 9, false));
        let capacity = table.capacity();
        assert!(table.len() < super::MAX_SESSIONS && table.len() == capacity);
        assert!(room_for_session(&mut table, |_| false));
        assert_eq!(table.len(), capacity - 1);
        assert!(!table.iter().any(|s| s.client_pubkey[0] == 2), "the oldest unswitched goes");
        table.push(session(4, 10, false));
        assert_eq!(table.capacity(), capacity, "the new session took the freed place");

        // The grow succeeds: nothing evicted.
        assert!(room_for_session(&mut table, |v| v.try_reserve(1).is_ok()));
        assert_eq!(table.len(), capacity);

        // Nothing held and nothing to evict: no room, no session.
        let mut empty: Vec<ClientSession> = Vec::new();
        assert!(!room_for_session(&mut empty, |_| false));
    }

    #[test]
    fn the_session_table_costs_what_it_says() {
        // Host size of one session. On the ESP32 it is 56 B,
        // aligned to 8 (measured 2026-12-04 from a T-Display build, a const
        // array of the wrong length naming the size): 3,584 B for a
        // full table of 64, in one vector, which grows from 32 to 64 places
        // once it passes 32 sessions, fallibly (`room_for_session`).
        let size = core::mem::size_of::<super::ClientSession>();
        println!("ClientSession: {size} B on this host; {} B for {} sessions", size * super::MAX_SESSIONS, super::MAX_SESSIONS);
        assert!(size <= 96, "{size}");
    }

    #[test]
    fn session_table_evicts_least_recent_when_full() {
        let mut engine = PolicyEngine::new();
        for i in 0..super::MAX_SESSIONS {
            let mut pk = [0u8; 32];
            pk[0] = i as u8;
            assert!(engine.get_or_create_session(pk, 0).is_some());
        }

        // Touch the first client so it becomes the most recently used.
        let first = [0u8; 32];
        assert!(engine.get_or_create_session(first, 0).is_some());

        // A new client is admitted by evicting the least-recent (client 1),
        // never by rejection.
        let new_client = [0xFF; 32];
        assert!(engine.get_or_create_session(new_client, 0).is_some());
        assert_eq!(engine.sessions.len(), super::MAX_SESSIONS);
        assert!(engine.sessions.iter().any(|s| s.client_pubkey == new_client));
        assert!(engine.sessions.iter().any(|s| s.client_pubkey == first));
        let mut evicted = [0u8; 32];
        evicted[0] = 1;
        assert!(!engine.sessions.iter().any(|s| s.client_pubkey == evicted));
    }

    #[test]
    fn legacy_signing_upgrade_cannot_broaden_a_strict_crypto_slot() {
        let mut engine = PolicyEngine::new();
        let exact = validate_exact_slot_policy(vec!["nip44_encrypt".into()], vec![], true)
            .unwrap();
        let index = engine
            .create_slot_with_exact_policy(0, "crypto only".into(), "44".repeat(32), exact)
            .unwrap();
        engine.slots_dirty = false;

        assert!(!engine.upgrade_to_signing(0, index));
        let slot = &engine.list_slots(0)[0];
        assert!(slot.strict_permissions);
        assert!(!slot.signing_approved);
        assert!(!slot.allowed_methods.iter().any(|method| method == "sign_event"));
        assert!(!engine.slots_dirty);
    }
}
