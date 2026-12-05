//! The note-locker wire commands — lnurl-vault's JSON protocol over a
//! [`crate::note_store::NoteStore`].
//!
//! One JSON command object in, one JSON response object out, exactly the
//! contract lnurl-wallet's `device.ts` client speaks: every response carries
//! a boolean `ok`, failures carry `error` (a fixed code) and optionally a
//! human-readable `message`. This module is transport-blind — the firmware
//! wraps each message in a `FRAME_TYPE_NOTE_CMD`/`NOTE_RESP` serial frame,
//! and a future relay path carries the same objects inside
//! `heartwood_note_*` NIP-46 extensions.
//!
//! Physical gating is injected. The dispatcher below asks the hook before
//! any gated command touches the store, handing it the command kind and the
//! note's metadata so the screen can show what is actually being decided.
//! Which kinds gate is the firmware's policy; the vault gates disclosure
//! (`export_secret`) and the destructive commands (`mark_spent`, `discard`,
//! `rename`, `delete`) — the latter because a host marking a CONFIRMED note
//! spent locks its value forever, which is why "destructive" includes
//! commands that delete nothing.
//!
//! One exception, and only one: a `mark_spent` may ride the `export_secret`
//! hold that just released the SAME note to the SAME client, once, inside a
//! short window ([`SpendGrant`], #129). A collect is those two commands back
//! to back, and by the time the second runs the mint has already burned the
//! note, so the second card bought a press and nothing else.
//!
//! That window opens when the reply is handed to the caller, not when the
//! secret is generated (#137). The export arm only records what a delivered
//! reply would earn; the surface that publishes arms it.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde_json::{json, Map, Value};
use zeroize::Zeroize;

use crate::hex::{hex_decode, hex_encode};
#[cfg(feature = "device-identity")]
use crate::device_identity::{
    DeviceIdentityProof, IDENTITY_NONCE_MAX_LEN, IDENTITY_NONCE_MIN_LEN,
};
use crate::note_store::{NoteError, NoteMeta, NoteState, NoteStorage, NoteStore, Peer, SECRET_LEN};
use crate::trust::TrustList;

/// Which command is asking for physical approval, so the OLED can name the
/// action rather than showing a generic prompt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GatedCmd {
    ExportSecret,
    MarkSpent,
    Discard,
    Rename,
    Delete,
    /// Seal the secret to another pubkey on-device (note_wrap.rs). A
    /// disclosure, like export, but the host never sees the plaintext.
    Send,
    /// Add a sender whose wraps are stored without a hold (trust.rs). Not
    /// about a note, so it goes through `approve_trust`, not `approve`.
    Trust,
}

impl GatedCmd {
    pub fn as_str(&self) -> &'static str {
        match self {
            GatedCmd::ExportSecret => "export_secret",
            GatedCmd::MarkSpent => "mark_spent",
            GatedCmd::Discard => "discard",
            GatedCmd::Rename => "rename",
            GatedCmd::Delete => "delete",
            GatedCmd::Send => "send",
            GatedCmd::Trust => "trust",
        }
    }
}

/// Builds the signed kind-1059 event for `send`: `(secret, note, recipient)`
/// in, the wrap as JSON out. Injected because it needs the signing identity,
/// an RNG and a clock the dispatcher does not have. `None` on a surface with
/// no identity to seal as (direct USB), where `send` answers `bad_request`.
pub type WrapFn<'a> =
    &'a mut dyn FnMut(&[u8; SECRET_LEN], &NoteMeta, &[u8; 32]) -> Result<Value, &'static str>;

/// Supplies the proof for the cable-only `identify` challenge. The dispatcher
/// receives only the public result, never the persisted per-board seed.
#[cfg(feature = "device-identity")]
pub type DeviceIdentityFn<'a> =
    &'a mut dyn FnMut(&[u8]) -> Result<DeviceIdentityProof, &'static str>;

/// The owner's answer to a gated command. `Unavailable` is the vault's
/// `display_unavailable`: the device could not ask, which is deliberately
/// distinct from a refusal — nobody declined, and a client that cannot tell
/// the difference sends its owner hunting for a button they were never
/// shown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Approval {
    Approved,
    Declined,
    TimedOut,
    Unavailable,
}

/// Which surface a command arrived on, so a grant can never cross from one
/// to another. The cable is one identity because physical possession is its
/// whole pairing; a relay client is its slot pubkey.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantClient {
    /// The USB cable (NOTE_CMD frames). Whoever holds the cable is the client.
    Cable,
    /// A relay client, by the pubkey its connection slot is bound to.
    Relay([u8; 32]),
}

/// How long after an approved `export_secret` that note's `mark_spent` may
/// run with no card of its own, in seconds (#129).
///
/// Two minutes. What the window has to cover is one mint round trip: the
/// wallet melts the `ck1` it was just handed, then writes the device record
/// off, which on a slow mint over a slow link is tens of seconds, not one,
/// and a batch collect runs several of those back to back. It is
/// deliberately far shorter than someone walking away: a grant that outlived
/// the owner's attention would be a card they never saw for a command they
/// never watched. Measured on the same seconds-since-boot stamp the notes
/// carry, so a reboot cannot extend it; the grants are gone by then anyway.
pub const SPEND_GRANT_WINDOW_SECS: u32 = 120;

/// How many exports may be riding at once. Matches
/// [`crate::approval_queue::MAX_BATCH`], the most gated asks one card already
/// answers: a wallet that released eight notes on one hold leaves eight
/// grants, and writes the eight records off on none. The oldest is evicted
/// past that, which costs a card, never a secret.
pub const MAX_SPEND_GRANTS: usize = crate::approval_queue::MAX_BATCH;

/// One note's permission to be marked spent without a card of its own.
struct Grant {
    id: String,
    client: GrantClient,
    /// The stamp the export was approved at (seconds since boot).
    granted_at: u32,
}

/// Single-use permission for `mark_spent` to ride the `export_secret`
/// approval that just happened (#129).
///
/// A collect is two gated commands, release the secret then write the
/// record off, so the owner used to hold the button twice for one note. By
/// the time the second one runs the mint has already burned the note, so the
/// device record is worthless and the card guards only against a paired
/// client lying "that one is spent" to hide live money from its owner: a
/// nuisance, not theft, and it cost a press on every single collect.
///
/// So an approved export leaves a grant behind, and the `mark_spent` for THAT
/// note, from THAT client, inside a short window, runs without asking again.
/// The grant never widens: not to another note, not to another client, not to
/// `discard`, `send` or `delete`, and a declined, timed-out or failed export
/// leaves none. It is consumed by the first `mark_spent` attempt for its note
/// whether that attempt succeeds or fails, and it lives in RAM only and
/// never in NVS, so a reboot between the two halves brings the card back.
///
/// # When the grant starts (#137)
///
/// Not when the secret is generated. When the reply carrying it is handed to
/// the caller.
///
/// The premise the grant rests on is that the mint has already burned the
/// note by the time the spend mark runs, so the device record is worthless
/// and the card guards nothing. That premise holds only if the caller
/// actually received the `ck1`. Minting inside the dispatch, as this
/// originally did, left a live card-free write-off for a note whose secret
/// was generated and then lost in transit, and `mark_spent` takes a note out
/// of exportable state for good.
///
/// So the export arm calls [`SpendGrant::earn`], which grants nothing and
/// only records what a delivered reply would be worth, and the surface that
/// publishes calls [`SpendGrant::grant`] once the reply is on its way. The
/// window is measured from that call, so a reply held across a reconnect
/// (#82) does not spend most of its window waiting in RAM.
///
/// The failure direction is deliberate: a surface that forgets to arm costs
/// the owner a card, never a silent write-off.
#[derive(Default)]
pub struct SpendGrant {
    live: Vec<Grant>,
    /// What the last export earned, waiting for its reply to be handed over.
    /// Not a grant: nothing consults it, and [`SpendGrant::take`] cannot see
    /// it. One slot, because the surfaces run one command at a time and take
    /// what it earned before dispatching the next; a second export before the
    /// first is claimed simply drops the first, which costs a card.
    pending: Option<Earned>,
}

/// What a delivered export reply would be worth, before it is delivered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Earned {
    /// The note whose record the grant would cover.
    pub id: String,
    /// The client the secret was released to.
    pub client: GrantClient,
}

impl SpendGrant {
    pub const fn new() -> Self {
        SpendGrant { live: Vec::new(), pending: None }
    }

    /// Record what an export has released, WITHOUT granting anything (#137).
    ///
    /// Called from the export arm, where the secret is generated. Nothing can
    /// be spent against this: it is a note for the publishing surface, which
    /// turns it into a grant with [`SpendGrant::grant`] if and only if the
    /// reply reaches the caller.
    pub fn earn(&mut self, id: &str, client: GrantClient) {
        self.pending = Some(Earned { id: id.to_string(), client });
    }

    /// Take what the last export earned, clearing it.
    ///
    /// The publishing surface calls this straight after a dispatch and holds
    /// the result until it knows whether the reply went out. Dropping the
    /// result is always safe and always means "no grant".
    pub fn take_earned(&mut self) -> Option<Earned> {
        self.pending.take()
    }

    /// Whether an export is waiting on its reply. Diagnostics and tests only.
    pub fn has_earned(&self) -> bool {
        self.pending.is_some()
    }

    /// Arm a grant, now that the reply carrying the secret has been handed to
    /// its caller (#137). `now` is that handover, and the window runs from it.
    ///
    /// Re-exporting a note replaces its grant rather than adding a second one,
    /// so one note can never be behind two grants.
    pub fn grant(&mut self, id: &str, client: GrantClient, now: u32) {
        self.live.retain(|g| g.id != id);
        if self.live.len() >= MAX_SPEND_GRANTS {
            self.live.remove(0);
        }
        self.live.push(Grant { id: id.to_string(), client, granted_at: now });
    }

    /// Arm what a dispatch earned, for a surface that has just handed the
    /// reply over. Convenience over [`SpendGrant::grant`] so a caller never
    /// has to rebuild the pair and cannot mismatch the two halves.
    pub fn arm(&mut self, earned: Earned, now: u32) {
        self.grant(&earned.id, earned.client, now);
    }

    /// Spend the grant for `id`, if this client has a live one. `true` means
    /// the caller may skip the card.
    ///
    /// A matching grant is removed either way, which is what makes it single
    /// use, and it is why a timed-out grant answers `false` here rather than
    /// being left to be found again. A grant for some OTHER note is left
    /// alone: this attempt is not the one it was minted for.
    pub fn take(&mut self, id: &str, client: GrantClient, now: u32) -> bool {
        let Some(at) = self.live.iter().position(|g| g.id == id && g.client == client) else {
            return false;
        };
        let grant = self.live.remove(at);
        // Monotonic: `now` going backwards means something other than the
        // boot clock supplied it, which is not a window this can measure.
        now.checked_sub(grant.granted_at)
            .is_some_and(|elapsed| elapsed <= SPEND_GRANT_WINDOW_SECS)
    }

    /// Drop every grant, armed or merely earned. For a caller that has just
    /// changed what "this client" means underneath them.
    pub fn clear(&mut self) {
        self.live.clear();
        self.pending = None;
    }

    /// How many grants are live. Diagnostics and tests only.
    pub fn len(&self) -> usize {
        self.live.len()
    }

    pub fn is_empty(&self) -> bool {
        self.live.is_empty()
    }
}

/// Everything the firmware injects into one command dispatch. Kept as a
/// struct so the signature survives the relay path growing extra context.
pub struct NoteCmdContext<'a> {
    pub store: &'a mut NoteStore,
    pub storage: &'a mut dyn NoteStorage,
    pub rng: &'a mut dyn FnMut(&mut [u8]),
    /// Asked before any gated command runs. Firmware policy decides per kind
    /// whether to put a card up or answer `Approved` immediately; the
    /// dispatcher itself gates everything in [`GatedCmd`].
    pub approve: &'a mut dyn FnMut(GatedCmd, &NoteMeta) -> Approval,
    /// The device's live spend grants (#129). An approved `export_secret`
    /// leaves one here; the `mark_spent` for that note, from that client,
    /// inside [`SPEND_GRANT_WINDOW_SECS`], spends it instead of raising a
    /// second card. RAM only on the firmware, so a reboot brings the card
    /// back. See [`SpendGrant`].
    pub grant: &'a mut SpendGrant,
    /// Which surface this dispatch is serving, so a grant earned on the
    /// cable can never be spent by a relay client or the other way round.
    pub client: GrantClient,
    pub wrap: Option<WrapFn<'a>>,
    /// A board-local trust-on-first-use identity. It is intentionally absent
    /// on the relay surface: Nostr already identifies that remote signer by
    /// its master npub, while this cable command proves only a physical board.
    #[cfg(feature = "device-identity")]
    pub device_identity: Option<DeviceIdentityFn<'a>>,
    /// Senders whose wraps are stored without a hold. Persisted through
    /// `storage.save_trust`; a refusal there is `storage_full`.
    pub trust: &'a mut TrustList,
    /// Asked before a sender is trusted: the card names the key, not a note.
    pub approve_trust: &'a mut dyn FnMut(&[u8; 32]) -> Approval,
    /// Asked before a mint's LUD-25 subtree is stored: the card names the
    /// HOST, not a note and not the node.
    ///
    /// It is a hold rather than a quiet write because of what the node is:
    /// whoever supplied it can derive every note secret this device will ever
    /// hold at that mint. The card cannot show the owner the node — 64 bytes
    /// of hex is not something anyone checks off a panel — so it shows the one
    /// thing they can check, which is which mint they were expecting to set up.
    #[cfg(feature = "cash")]
    pub approve_cash: &'a mut dyn FnMut(&str) -> Approval,
    /// Asked before an address proof is signed: the card names the lightning
    /// address, the action and which of this device's branches agrees to it
    /// ([`address_proof_card`]). Asked only once the request is known to be
    /// one this device can sign (a valid mint, name and action, and a `cx1`
    /// that is one of its own branches there).
    #[cfg(feature = "cash")]
    pub approve_address_proof: &'a mut dyn FnMut(&AddressProofAsk<'_>) -> Approval,
    /// Seconds since some fixed epoch for created_at/updated_at. Boot time is
    /// fine — informational, never authoritative (the mint's state is).
    pub now: u32,
    /// `get_info` passthroughs.
    pub fw_version: &'a str,
    pub board: &'a str,
    /// The `storage` string `get_info` reports (`ok`, `full`, `unavailable`,
    /// `index_unreadable`, ...). The firmware owns the diagnosis; this layer
    /// only forwards it.
    pub storage_state: &'a str,
    /// Which mints this device can derive seed-recoverable note secrets for.
    ///
    /// Absent on a build without the `cash` feature (the lx106, whose DRAM
    /// cannot hold a second BIP-32 walk), and on one that simply has nothing
    /// provisioned. Either way `new_secret` without a `host` behaves as it
    /// always has.
    #[cfg(feature = "cash")]
    pub cash: &'a mut crate::cash_store::CashRegistry,
    /// The secret key of the identity this request is served as: the npub a
    /// lightning address belongs to, and so the root of the address branches
    /// its payments are minted to (`cash_key.rs`). `None` on a surface with
    /// no identity (direct USB), where the commands that need it answer
    /// `bad_request`, as `send` does without a `wrap`.
    #[cfg(feature = "cash")]
    pub identity: Option<&'a [u8; 32]>,
}

/// Hard ceiling on notes per `list_notes` page. A vault-protocol client
/// pages via `next_offset`, so a small page size costs round trips, not
/// completeness — and keeps the response inside one serial frame.
pub const LIST_PAGE_MAX: usize = 8;

fn ok() -> Value {
    json!({"ok": true})
}

fn err(code: &str) -> Value {
    json!({"ok": false, "error": code})
}

fn err_msg(code: &str, message: &str) -> Value {
    json!({"ok": false, "error": code, "message": message})
}

fn note_err(e: NoteError) -> Value {
    err(e.code())
}

/// Turn a command's optional `host` into a draw against that mint's ladder.
///
/// No `host` means no derivation: the secret comes from the RNG exactly as it
/// always did. That is not a fallback, it is the documented old behaviour, and
/// a client that has not been taught about mints keeps working unchanged.
///
/// A `host` that is NOT provisioned is refused rather than quietly drawn at
/// random. The caller asked for a note its seed phrase could find again; a
/// random one would satisfy the request and silently not be that, and nobody
/// would learn otherwise until a restore came up empty.
#[cfg(feature = "cash")]
fn cash_draw<'a>(
    registry: &'a mut crate::cash_store::CashRegistry,
    host: Option<&'a str>,
) -> Result<Option<crate::note_store::CashDraw<'a>>, Value> {
    let Some(host) = host else { return Ok(None) };
    if registry.get(host).is_none() {
        return Err(err_msg(
            "bad_request",
            "no cash node is provisioned for that host - provision_cash_node first",
        ));
    }
    Ok(Some(crate::note_store::CashDraw { registry, host }))
}

fn approval_err(a: Approval) -> Option<Value> {
    match a {
        Approval::Approved => None,
        Approval::Declined => Some(err("user_declined")),
        Approval::TimedOut => Some(err("timeout")),
        Approval::Unavailable => Some(err("display_unavailable")),
    }
}

fn meta_json(m: &NoteMeta) -> Value {
    let mut obj = Map::new();
    obj.insert("id".into(), Value::String(m.id.clone()));
    obj.insert("state".into(), Value::String(m.state.as_str().to_string()));
    obj.insert("amount_msat".into(), json!(m.amount_msat));
    obj.insert("host".into(), Value::String(m.host.clone()));
    obj.insert("label".into(), Value::String(m.label.clone()));
    if !m.sig.is_empty() {
        obj.insert("sig".into(), Value::String(m.sig.clone()));
    }
    obj.insert(
        "parent_ids".into(),
        Value::Array(m.parent_ids.iter().map(|p| Value::String(p.clone())).collect()),
    );
    obj.insert("created_at".into(), json!(m.created_at));
    obj.insert("updated_at".into(), json!(m.updated_at));
    match m.peer {
        None => {}
        Some(Peer::From(pk)) => {
            obj.insert("from".into(), Value::String(hex_encode(&pk)));
        }
        Some(Peer::To(pk)) => {
            obj.insert("sent_to".into(), Value::String(hex_encode(&pk)));
        }
    }
    // A key note is filed at the mint under its public key, which is what a
    // wallet looks it up by (`?p=`) and checks its certificate against.
    if let Some(key) = m.key {
        obj.insert("p".into(), Value::String(crate::encoding::encode_cp1(&key.pubkey)));
        obj.insert("index".into(), json!(key.index));
    }
    Value::Object(obj)
}

fn str_field<'a>(cmd: &'a Value, key: &str) -> Option<&'a str> {
    cmd.get(key).and_then(Value::as_str)
}

fn u64_field(cmd: &Value, key: &str) -> Option<u64> {
    cmd.get(key).and_then(Value::as_u64)
}

/// An optional share number (LUD-26): absent or null is `None`; anything
/// but an integer this device hands out is refused, never clamped.
#[cfg(feature = "cash")]
fn share_field(cmd: &Value, key: &str) -> Result<Option<u32>, &'static str> {
    match cmd.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => match v.as_u64().and_then(|n| u32::try_from(n).ok()) {
            Some(n) if crate::cash_key::valid_share(n) => Ok(Some(n)),
            _ => Err("a share is 0 to 19"),
        },
    }
}

fn pubkey_field(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    hex_decode(hex).ok().and_then(|v| v.try_into().ok())
}

/// Parse and answer the cable-only `identify` request. Kept public so the
/// locked USB path can offer exactly this read-only operation too, without
/// opening any note command that could touch value-bearing state.
#[cfg(feature = "device-identity")]
pub fn identify_response(
    nonce_hex: Option<&str>,
    identity: &mut dyn FnMut(&[u8]) -> Result<DeviceIdentityProof, &'static str>,
) -> Value {
    let Some(nonce_hex) = nonce_hex else {
        return err_msg("bad_request", "identify requires a hex \"nonce\"");
    };
    if nonce_hex.len() % 2 != 0
        || nonce_hex.len() < IDENTITY_NONCE_MIN_LEN * 2
        || nonce_hex.len() > IDENTITY_NONCE_MAX_LEN * 2
    {
        return err_msg("bad_request", "nonce must be 16 to 32 bytes of hex");
    }
    let Ok(nonce) = hex_decode(nonce_hex) else {
        return err_msg("bad_request", "nonce is not hex");
    };
    let Ok(proof) = identity(&nonce) else {
        return err_msg("unsupported", "this device has no identity key");
    };
    json!({
        "ok": true,
        "pubkey": hex_encode(&proof.pubkey),
        "sig": hex_encode(&proof.signature),
    })
}

fn parent_ids(cmd: &Value) -> Result<Vec<String>, Value> {
    match cmd.get("parent_ids") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| v.as_str().map(|s| s.to_string()).ok_or_else(|| err("bad_request")))
            .collect(),
        Some(_) => Err(err("bad_request")),
    }
}

/// Longest `tag` a client may send, in bytes. Matches `lnurl-vault`'s
/// `TAG_MAX_LEN` and the fixed buffer behind it, so one client driving either
/// device gets the same answer to the same tag.
pub const TAG_MAX_LEN: usize = 32;

/// Dispatch one command message (already parsed from its transport frame).
/// Always returns a response object — an unparseable or unknown command is a
/// `bad_request` response, never silence, because the client's only timeout
/// is the long physical-confirm one.
///
/// A command may carry `tag`, echoed verbatim on whatever answers it. The
/// wire has no request ids, so without one a reply that is never coming looks
/// exactly like a slow one, and a late reply looks exactly like the reply to
/// the next command — which is why a client's own timeout had to be fatal, and
/// why this firmware poisons a serial session after one (#102). A tag makes
/// that survivable: the client keeps the stream open, retires the straggler by
/// its tag when it turns up, and retries an idempotent command whose reply
/// arrived torn. Same field, same limit and same refusal as `lnurl-vault`'s
/// dispatcher, because one CLI drives both devices and a protocol that is
/// almost the same on each is worse than one that differs openly.
pub fn handle_note_cmd(ctx: &mut NoteCmdContext<'_>, msg: &str) -> Value {
    let cmd: Value = match serde_json::from_str(msg) {
        Ok(v) => v,
        // No tag to echo: nothing here parsed. A client correlating replies
        // treats a line with no tag as not being the answer to anything it
        // tagged, which is exactly right for a line the device could not read.
        Err(_) => return err_msg("bad_request", "not a JSON object"),
    };

    // Read before anything can answer, so even a refusal carries it: a client
    // correlating replies needs its errors matched too. A tag that cannot be
    // echoed as given is refused outright rather than echoed truncated or
    // coerced, which would match nothing the client sent — and that refusal
    // carries no tag, for the same reason.
    let tag = match cmd.get("tag") {
        None => None,
        Some(Value::String(value)) if !value.is_empty() && value.len() <= TAG_MAX_LEN => {
            Some(value.clone())
        }
        Some(_) => {
            return err_msg(
                "bad_request",
                "tag must be a non-empty string of at most 32 characters",
            )
        }
    };

    let mut response = dispatch(ctx, &cmd);
    if let (Some(tag), Some(obj)) = (tag, response.as_object_mut()) {
        obj.insert("tag".into(), Value::String(tag));
    }
    response
}

/// The command itself. Split out from [`handle_note_cmd`] so that every
/// top-level reply — a success, an error, a listing page — leaves through one
/// place and none can miss the tag.
fn dispatch(ctx: &mut NoteCmdContext<'_>, cmd: &Value) -> Value {
    let Some(name) = str_field(cmd, "cmd") else {
        return err_msg("bad_request", "missing cmd");
    };

    match name {
        #[cfg(feature = "device-identity")]
        "identify" => {
            let Some(identity) = ctx.device_identity.as_mut() else {
                return err_msg("unsupported", "this build has no device identity");
            };
            identify_response(str_field(cmd, "nonce"), &mut **identity)
        }

        "get_info" => {
            let (note_count, pending_count) = ctx.store.counts();
            let mut info = json!({
                "ok": true,
                "fw_version": ctx.fw_version,
                "board": ctx.board,
                "storage": ctx.storage_state,
                "note_count": note_count,
                "pending_count": pending_count,
                "received_count": ctx.store.received_count(),
                "trusted_count": ctx.trust.len(),
            });
            // Notes this boot cannot read hold slots too, so note_count plus
            // this is what the cap is measured against. Omitted when zero.
            let unreadable = ctx.store.unreadable_count();
            if unreadable > 0 {
                info["unreadable_count"] = json!(unreadable);
            }
            info
        }

        // ---- trusted senders: wraps from these are stored without a hold ----
        "list_trusted" => json!({
            "ok": true,
            "trusted": ctx.trust.iter().map(|k| Value::String(hex_encode(k))).collect::<Vec<_>>(),
        }),

        "trust" => {
            let Some(pubkey) = str_field(&cmd, "pubkey").and_then(pubkey_field) else {
                return err_msg("bad_request", "pubkey must be 32 bytes of hex");
            };
            if cmd.get("remove").and_then(Value::as_bool) == Some(true) {
                // Withdrawing trust only ever adds a hold back; no button.
                let was = ctx.trust.remove(&pubkey);
                if was && ctx.storage.save_trust(&ctx.trust.encode()).is_err() {
                    return err("storage_full");
                }
                return json!({"ok": true, "trusted": false, "changed": was});
            }
            if ctx.trust.contains(&pubkey) {
                return json!({"ok": true, "trusted": true, "changed": false});
            }
            if ctx.trust.len() >= crate::trust::MAX_TRUSTED {
                return err_msg("bad_request", "trust list full");
            }
            if let Some(resp) = approval_err((ctx.approve_trust)(&pubkey)) {
                return resp;
            }
            if ctx.trust.add(pubkey) != Ok(true) {
                return err_msg("bad_request", "trust list full");
            }
            if ctx.storage.save_trust(&ctx.trust.encode()).is_err() {
                ctx.trust.remove(&pubkey);
                return err("storage_full");
            }
            json!({"ok": true, "trusted": true, "changed": true})
        }

        // ---- LUD-25 seed-recoverable note secrets ----

        #[cfg(feature = "cash")]
        "provision_cash_node" => {
            let Some(host) = str_field(&cmd, "host") else {
                return err_msg("bad_request", "host is required");
            };
            let Some(node_hex) = str_field(&cmd, "node") else {
                return err_msg("bad_request", "node must be 64 bytes of hex");
            };
            let Ok(bytes) = crate::hex::hex_decode(node_hex) else {
                return err_msg("bad_request", "node must be 64 bytes of hex");
            };
            let Ok(node_bytes) = <[u8; 64]>::try_from(bytes.as_slice()) else {
                return err_msg("bad_request", "node must be 64 bytes of hex");
            };
            // The host is checked HERE, before the card, not left to
            // `provision` below. A card naming a host the registry would
            // refuse is a hold that could never have succeeded, and this
            // device has learned once already what that teaches an owner. It
            // also keeps a non-ASCII host away from the card, whose eliding
            // slices by byte.
            if !crate::cash_store::valid_host(host) {
                return err_msg("bad_request", "host must be a lowercase mint host");
            }
            // Approval AFTER the request is known to be well-formed and
            // BEFORE anything is written. A card for a request that could
            // never succeed teaches the owner to press without reading, and
            // this device already learned that lesson once.
            if let Some(resp) = approval_err((ctx.approve_cash)(host)) {
                return resp;
            }
            let node = crate::cash::cash_node_from_bytes(&node_bytes);
            // Reported back so a client can tell "set up" from "restarted the
            // ladder at zero", which are very different things to have just
            // done to a mint you already had notes at.
            let replaced = ctx.cash.get(host).is_some();
            match ctx.cash.provision(host, node) {
                Ok(()) => {}
                Err(crate::cash_store::CashError::Full) => return err("storage_full"),
                Err(_) => return err_msg("bad_request", "host must be a lowercase mint host"),
            }
            if ctx.storage.save_cash(&ctx.cash.encode()).is_err() {
                // Roll RAM back to match what survived: a registry that says
                // it can derive for a mint whose counter is not persisted
                // would re-issue secrets after a reboot.
                ctx.cash.forget(host);
                return err("storage_full");
            }
            json!({"ok": true, "host": host, "replaced": replaced, "next_index": 0})
        }

        #[cfg(feature = "cash")]
        "forget_cash_node" => {
            // No hold. Forgetting only ever removes an ability — the secrets
            // of notes already held are stored, never re-derived, so this
            // cannot lose money. Same reasoning as withdrawing trust.
            let Some(host) = str_field(&cmd, "host") else {
                return err_msg("bad_request", "host is required");
            };
            let changed = ctx.cash.forget(host);
            if changed && ctx.storage.save_cash(&ctx.cash.encode()).is_err() {
                return err("storage_full");
            }
            json!({"ok": true, "changed": changed})
        }

        #[cfg(feature = "cash")]
        "list_cash_mints" => {
            let mints: Vec<Value> = ctx
                .cash
                .hosts()
                .map(|(host, next_index)| json!({"host": host, "next_index": next_index}))
                .collect();
            // Never the node. It is bearer material for every note at that
            // mint, and nothing a client does needs it back.
            json!({"ok": true, "mints": mints})
        }

        #[cfg(feature = "cash")]
        "set_cash_index" => {
            // Raising only. A wallet that has minted further than this device
            // knows says so here, and the ladder skips to meet it. Lowering is
            // not offered at all: an index handed out twice is two notes
            // answering to one k1, and no client is well placed to ask for it.
            let Some(host) = str_field(&cmd, "host") else {
                return err_msg("bad_request", "host is required");
            };
            let Some(at_least) = u64_field(&cmd, "next_index") else {
                return err_msg("bad_request", "next_index is required");
            };
            if at_least > crate::cash::MAX_NOTE_INDEX as u64 {
                return err_msg("bad_request", "next_index must be below 2^31");
            }
            match ctx.cash.raise_index(host, at_least as u32) {
                Ok(next_index) => {
                    if ctx.storage.save_cash(&ctx.cash.encode()).is_err() {
                        return err("storage_full");
                    }
                    json!({"ok": true, "host": host, "next_index": next_index})
                }
                Err(_) => err_msg("bad_request", "no cash node is provisioned for that host"),
            }
        }

        // ---- LUD-25 Part 2: notes paid to this device's own keys ----

        #[cfg(feature = "cash")]
        "cash_address" => {
            // A share's watch-only cx1 (LUD-26), what a mint mints this
            // identity's payments to. No hold: it spends nothing. It does let
            // whoever holds it link every payment made to that share, which is
            // why there is one share per name or counterparty and it goes to a
            // bound client and, from there, to the one mint it is for.
            //
            // Exactly one of `share` (a LUD-26 share, what a name is
            // registered to now) or `branch` (`legacy` or `superseded`: the
            // 64-byte whole-branch cx1 this device handed out before LUD-26,
            // which no mint registers any more but under which a name may
            // still be on file, so a host needs it as `on_file` to move or
            // clear that name, and to scan it for payments whose wrap never
            // arrived). A request naming neither is a host from before
            // LUD-26, and gets neither.
            let Some(identity) = ctx.identity else {
                return err_msg("bad_request", "cash_address is not available on this surface");
            };
            let Some(host) = str_field(&cmd, "host") else {
                return err_msg("bad_request", "host is required");
            };
            // The old rule here, the port rule for a share below: a legacy
            // branch hashes the host as stored, and may be on file under a
            // spelling from before the port rule.
            if !crate::cash_key::valid_stored_mint_host(host) {
                return err_msg("bad_request", "host must be a lowercase mint host");
            }
            let share = match share_field(&cmd, "share") {
                Ok(share) => share,
                Err(m) => return err_msg("bad_request", m),
            };
            let branch = match cmd.get("branch") {
                None | Some(Value::Null) => None,
                Some(v) => match v.as_str().and_then(crate::cash_key::BranchKind::parse) {
                    Some(kind) => Some(kind),
                    None => return err_msg("bad_request", "branch must be legacy or superseded"),
                },
            };
            let mut obj = Map::new();
            obj.insert("ok".into(), Value::Bool(true));
            obj.insert("host".into(), json!(host));
            let cx1 = match (share, branch) {
                (Some(share), None) => {
                    if !crate::cash_key::valid_mint_host(host) {
                        return err_msg("bad_request", "host must be a lowercase mint host");
                    }
                    obj.insert("share".into(), json!(share));
                    crate::cash_key::share_node(identity, host, share).and_then(|node| crate::cash_key::share_cx1_of(&node))
                }
                (None, Some(kind)) => {
                    obj.insert("branch".into(), json!(kind.as_str()));
                    crate::cash_key::legacy_branch(identity, host, kind).and_then(|node| crate::cash_key::cx1_of(&node))
                }
                _ => return err_msg("bad_request", "exactly one of share or branch is required"),
            };
            let cx1 = match cx1 {
                Ok(cx1) => cx1,
                Err(m) => return err_msg("bad_request", m),
            };
            let Ok(pubkey) = crate::derive::public_key_xonly(identity) else {
                return err("bad_request");
            };
            // The owner's key comes back with it, so a client can check the
            // keys belong to the npub the lightning address does.
            obj.insert("cx1".into(), json!(cx1));
            obj.insert("pubkey".into(), json!(hex_encode(&pubkey)));
            Value::Object(obj)
        }

        #[cfg(feature = "cash")]
        "cash_address_proof" => {
            // LUD-26's registration proofs: register (POST, by the share
            // itself), update (PUT, by the key on file, with the new share's
            // register proof as `newsig`, on one hold) and unregister
            // (DELETE, by the key on file). Gated: it is what lets a mint
            // point, move or clear where this owner's lightning address pays,
            // so the owner sees which address, which way and which keys before
            // it exists. Only signatures and the keys they verify under come
            // back, never a key itself.
            let Some(identity) = ctx.identity else {
                return err_msg("bad_request", "cash_address_proof is not available on this surface");
            };
            // Everything that could refuse, refused BEFORE the card: a hold
            // for a proof that could never be signed teaches the owner to
            // press without reading.
            let ask = match address_proof_ask(&cmd, identity) {
                Ok(ask) => ask,
                Err(m) => return err_msg("bad_request", m),
            };
            if let Some(resp) = approval_err((ctx.approve_address_proof)(&ask)) {
                return resp;
            }
            let proofs = match crate::cash_key::address_proofs(identity, &ask.request()) {
                Ok(proofs) => proofs,
                Err(m) => return err_msg("bad_request", m),
            };
            // Not an echo of the request: the host knows what it asked, and
            // the card is where the owner checks it.
            let mut obj = Map::new();
            obj.insert("ok".into(), Value::Bool(true));
            if ask.format == crate::cash_key::ProofFormat::Tagged {
                obj.insert("proof_format".into(), json!("tagged"));
            }
            if let (Some(share), Some(cx1)) = (ask.share, proofs.cx1) {
                obj.insert("share".into(), json!(share));
                obj.insert("cx1".into(), json!(cx1));
            }
            obj.insert("sig".into(), json!(hex_encode(&proofs.sig.signature)));
            obj.insert("pubkey".into(), json!(hex_encode(&proofs.sig.pubkey)));
            if let Some(newsig) = proofs.newsig {
                obj.insert("newsig".into(), json!(hex_encode(&newsig.signature)));
                obj.insert("newpubkey".into(), json!(hex_encode(&newsig.pubkey)));
            }
            Value::Object(obj)
        }

        #[cfg(feature = "cash")]
        "claim_key_note" => {
            // A payment a wallet found by scanning a share (or a legacy
            // branch), whose wrap never arrived: the device derives the key at
            // `index` and keeps the note.
            // No hold, as import has none: it discloses nothing and the note
            // was already this device's.
            let Some(identity) = ctx.identity else {
                return err_msg("bad_request", "claim_key_note is not available on this surface");
            };
            let Some(host) = str_field(&cmd, "host") else { return err("bad_request") };
            let Some(amount) = u64_field(&cmd, "amount_msat") else {
                return err("bad_request");
            };
            let Some(index) = u64_field(&cmd, "index").and_then(|i| u32::try_from(i).ok()) else {
                return err_msg("bad_request", "index must be a uint32");
            };
            // The share the wallet found it on, if it says: tried first,
            // and the only key derived when the claim names no `p`.
            let share = match share_field(&cmd, "share") {
                Ok(share) => share,
                Err(m) => return err_msg("bad_request", m),
            };
            // For the legacy branches only: a scan finds what a mint minted on
            // its own there, which is always the Lightning Address purpose; a
            // wallet may name another.
            let purpose = match cmd.get("purpose") {
                None | Some(Value::Null) => crate::cash_key::PURPOSE_LIGHTNING_ADDRESS,
                Some(v) => match v.as_u64().and_then(|p| u32::try_from(p).ok()) {
                    Some(p) => p,
                    None => return err_msg("bad_request", "purpose must be a uint32"),
                },
            };
            // `c` from LUD-25 `50d740a`; `sig` is the older name
            let sig = str_field(&cmd, "c").or_else(|| str_field(&cmd, "sig")).unwrap_or("");
            let branch = crate::cash_key::branch_host(host);
            // The old rule until the key is found: a note on a legacy branch
            // was paid to a key hashed on the host as stored.
            if !crate::cash_key::valid_stored_mint_host(branch) {
                return err_msg("bad_request", "host must be a lowercase mint host");
            }
            // The key the wallet expected, if it says: a claim for a key this
            // device would not derive is refused, not stored under another.
            let expected = match str_field(&cmd, "p") {
                None => None,
                Some(p) => match crate::encoding::decode_cp1(p) {
                    Some(pk) => Some(pk),
                    None => return err_msg("bad_request", "p is not a cp1"),
                },
            };
            let found =
                match crate::cash_key::claim_note_key(identity, branch, index, expected.as_ref(), share, purpose) {
                    Ok(found) => found,
                    Err(m) => return err_msg("bad_request", m),
                };
            // A share hashes the domain without its port, so a note on one
            // at a port no wallet could spell is refused, and is the same key
            // claimed at the host spelt right.
            if matches!(found.origin, crate::cash_key::KeyOrigin::Share(_)) && !crate::cash_key::valid_mint_host(branch) {
                return err_msg("bad_request", "host must be a lowercase mint host");
            }
            let key = crate::note_store::KeyNote { index, pubkey: found.pubkey };
            match ctx
                .store
                .import_key(ctx.storage, ctx.rng, &found.secret, key, host, amount, sig, ctx.now)
            {
                Ok((id, created)) => {
                    let mut obj = Map::new();
                    obj.insert("ok".into(), Value::Bool(true));
                    obj.insert("id".into(), json!(id));
                    obj.insert("created".into(), json!(created));
                    obj.insert("p".into(), json!(crate::encoding::encode_cp1(&found.pubkey)));
                    // Where the key was, so a wallet scanning shares knows
                    // which one it was on, or that it was on old keys.
                    match found.origin {
                        crate::cash_key::KeyOrigin::Share(n) => obj.insert("share".into(), json!(n)),
                        crate::cash_key::KeyOrigin::Branch(kind) => obj.insert("branch".into(), json!(kind.as_str())),
                    };
                    Value::Object(obj)
                }
                Err(e) => note_err(e),
            }
        }

        "list_notes" => {
            let offset = u64_field(&cmd, "offset").unwrap_or(0) as usize;
            let limit = u64_field(&cmd, "limit")
                .map(|l| l as usize)
                .unwrap_or(LIST_PAGE_MAX)
                .clamp(1, LIST_PAGE_MAX);
            let page = ctx.store.list(offset, limit);
            let mut obj = Map::new();
            obj.insert("ok".into(), Value::Bool(true));
            obj.insert("total".into(), json!(page.total));
            obj.insert("offset".into(), json!(page.offset));
            obj.insert(
                "notes".into(),
                Value::Array(page.notes.iter().map(meta_json).collect()),
            );
            if let Some(next) = page.next_offset {
                obj.insert("next_offset".into(), json!(next));
            }
            Value::Object(obj)
        }

        "new_secret" => {
            let parents = match parent_ids(&cmd) {
                Ok(p) => p,
                Err(e) => return e,
            };
            let label = str_field(&cmd, "label").unwrap_or("");
            #[cfg(feature = "cash")]
            let result = {
                let host = str_field(&cmd, "host");
                match cash_draw(ctx.cash, host) {
                    Err(resp) => return resp,
                    Ok(mut draw) => ctx.store.new_secret(
                        ctx.storage,
                        ctx.rng,
                        draw.as_mut(),
                        &parents,
                        label,
                        ctx.now,
                    ),
                }
            };
            #[cfg(not(feature = "cash"))]
            let result = ctx.store.new_secret(ctx.storage, ctx.rng, &parents, label, ctx.now);
            match result {
                Ok((id, h)) => json!({"ok": true, "id": id, "h": h}),
                Err(e) => note_err(e),
            }
        }

        "new_secret_pair" => {
            let parents = match parent_ids(&cmd) {
                Ok(p) => p,
                Err(e) => return e,
            };
            let label = str_field(&cmd, "label").unwrap_or("");
            #[cfg(feature = "cash")]
            let result = {
                let host = str_field(&cmd, "host");
                match cash_draw(ctx.cash, host) {
                    Err(resp) => return resp,
                    Ok(mut draw) => ctx.store.new_secret_pair(
                        ctx.storage,
                        ctx.rng,
                        draw.as_mut(),
                        &parents,
                        label,
                        ctx.now,
                    ),
                }
            };
            #[cfg(not(feature = "cash"))]
            let result = ctx.store.new_secret_pair(ctx.storage, ctx.rng, &parents, label, ctx.now);
            match result {
                Ok((id, h, id2, h2)) => json!({"ok": true, "id": id, "h": h, "id2": id2, "h2": h2}),
                Err(e) => note_err(e),
            }
        }

        "confirm" => {
            let Some(id) = str_field(&cmd, "id") else { return err("bad_request") };
            let Some(amount) = u64_field(&cmd, "amount_msat") else {
                return err("bad_request");
            };
            let Some(host) = str_field(&cmd, "host") else { return err("bad_request") };
            let sig = str_field(&cmd, "sig");
            match ctx.store.confirm(ctx.storage, id, amount, host, sig, ctx.now) {
                Ok(()) => ok(),
                Err(e) => note_err(e),
            }
        }

        "discard" => gated_by_id(ctx, &cmd, GatedCmd::Discard, |ctx, id| {
            ctx.store.discard(ctx.storage, id)
        }),

        "export_secret" => {
            let Some(id) = str_field(&cmd, "id") else { return err("bad_request") };
            let Some(meta) = ctx.store.get_meta(id) else { return err("not_found") };
            // State-check before the owner is asked: a prompt for a note that
            // could never export teaches the owner to press without reading.
            if let Err(e) = ctx.store.can_export(id) {
                return note_err(e);
            }
            if let Some(resp) = approval_err((ctx.approve)(GatedCmd::ExportSecret, &meta)) {
                return resp;
            }
            let exported = ctx.store.export_secret(id);
            match exported {
                Ok(k1) => {
                    // #129: the hold that just released this note also buys
                    // the right to write its record off. Recorded on success
                    // only: an export that failed released nothing, so
                    // there is nothing for a spend mark to follow.
                    //
                    // #137: recorded, not granted. The secret exists here;
                    // the caller does not have it yet, and on the relay tier
                    // it may never get it. The surface that publishes arms
                    // this once the reply is on its way, and the window runs
                    // from then.
                    ctx.grant.earn(id, ctx.client);
                    json!({"ok": true, "k1": k1})
                }
                Err(e) => note_err(e),
            }
        }

        "import_secret" => {
            let Some(k1) = str_field(&cmd, "k1") else { return err("bad_request") };
            let Some(host) = str_field(&cmd, "host") else { return err("bad_request") };
            let Some(amount) = u64_field(&cmd, "amount_msat") else {
                return err("bad_request");
            };
            let label = str_field(&cmd, "label").unwrap_or("");
            match ctx
                .store
                .import_secret(ctx.storage, ctx.rng, k1, host, amount, label, ctx.now)
            {
                Ok((id, _created)) => json!({"ok": true, "id": id}),
                Err(e) => note_err(e),
            }
        }

        "mark_spent" => gated_by_id(ctx, &cmd, GatedCmd::MarkSpent, |ctx, id| {
            let now = ctx.now;
            ctx.store.mark_spent(ctx.storage, id, now)
        }),

        "rename" => {
            let Some(label) = str_field(&cmd, "label") else { return err("bad_request") };
            if label.len() > crate::note_store::MAX_LABEL_LEN {
                // Checked here as well as in the store so the owner is never
                // prompted to approve a rename that cannot succeed.
                return err("bad_request");
            }
            let label = label.to_string();
            gated_by_id(ctx, &cmd, GatedCmd::Rename, move |ctx, id| {
                let now = ctx.now;
                ctx.store.rename(ctx.storage, id, &label, now)
            })
        }

        "delete" => gated_by_id(ctx, &cmd, GatedCmd::Delete, |ctx, id| {
            ctx.store.delete(ctx.storage, id)
        }),

        "send" => {
            let Some(id) = str_field(&cmd, "id") else { return err("bad_request") };
            let Some(to) = str_field(&cmd, "to").and_then(pubkey_field) else {
                return err("bad_request");
            };
            let Some(meta) = ctx.store.get_meta(id) else { return err("not_found") };
            if let Err(e) = ctx.store.can_send(id) {
                return note_err(e);
            }
            if ctx.wrap.is_none() {
                return err_msg("bad_request", "send is not available on this surface");
            }
            if let Some(resp) = approval_err((ctx.approve)(GatedCmd::Send, &meta)) {
                return resp;
            }
            let mut secret = match ctx.store.secret_for_send(id) {
                Ok(s) => s,
                Err(e) => return note_err(e),
            };
            let wrapped = (ctx.wrap.as_mut().expect("checked above"))(&secret, &meta, &to);
            secret.zeroize();
            let event = match wrapped {
                Ok(v) => v,
                Err(m) => return err_msg("bad_request", m),
            };
            // Persisted before the wrap leaves: a cut here strands an
            // unpublished wrap, never a note that can be sent twice.
            match ctx.store.mark_sent(ctx.storage, id, &to, ctx.now) {
                Ok(()) => json!({"ok": true, "event": event}),
                Err(e) => note_err(e),
            }
        }

        other => err_msg("bad_request", &format!("unknown cmd {other}")),
    }
}

/// The note state a gated command needs to be able to succeed, checked
/// BEFORE the owner is prompted: a card for a command that could never run
/// teaches the owner to press without reading (the recorded design rule).
/// `None` means any state is acceptable (rename).
fn required_state(kind: GatedCmd) -> Option<NoteState> {
    match kind {
        GatedCmd::ExportSecret | GatedCmd::MarkSpent | GatedCmd::Send => {
            Some(NoteState::Confirmed)
        }
        GatedCmd::Discard => Some(NoteState::Pending),
        GatedCmd::Delete => Some(NoteState::Spent),
        // Rename takes any state; trust is not about a note at all.
        GatedCmd::Rename | GatedCmd::Trust => None,
    }
}

/// The shared shape of every gated id-addressed command: resolve the note,
/// state-check, ask the owner with its metadata on screen, then run the
/// mutation. The mutation's own state check runs regardless — approval never
/// overrides the lifecycle rules.
fn gated_by_id(
    ctx: &mut NoteCmdContext<'_>,
    cmd: &Value,
    kind: GatedCmd,
    mutate: impl FnOnce(&mut NoteCmdContext<'_>, &str) -> Result<(), NoteError>,
) -> Value {
    let Some(id) = str_field(cmd, "id") else { return err("bad_request") };
    let Some(meta) = ctx.store.get_meta(id) else { return err("not_found") };
    if let Some(required) = required_state(kind) {
        if meta.state != required {
            return err("invalid_state");
        }
    }
    // #129: ONLY mark_spent may ride an export's hold, and only its own
    // note's, from its own client, inside the window. Everything else in
    // GatedCmd asks every time; a grant that widened to `discard`, `send`
    // or `delete` would be a hold answering a question nobody was shown.
    let granted = kind == GatedCmd::MarkSpent && ctx.grant.take(id, ctx.client, ctx.now);
    if !granted {
        if let Some(resp) = approval_err((ctx.approve)(kind, &meta)) {
            return resp;
        }
    }
    let id = id.to_string();
    match mutate(ctx, &id) {
        Ok(()) => ok(),
        Err(e) => note_err(e),
    }
}

// ---- LUD-26 address proofs ----

/// A `cash_address_proof` request this device can sign, checked whole.
#[cfg(feature = "cash")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressProofAsk<'a> {
    /// The mint as given, port included (a legacy branch hashes it).
    pub host: &'a str,
    /// The lightning-address username, exactly as the proof signs it.
    pub name: &'a str,
    pub action: crate::cash_key::AddressAction,
    pub format: crate::cash_key::ProofFormat,
    /// The share the name is bound to: register and update only.
    pub share: Option<u32>,
    /// The key that signs `sig`: for register the share itself, for update
    /// and unregister the one on file.
    pub signer: crate::cash_key::ProofKey,
}

#[cfg(feature = "cash")]
impl AddressProofAsk<'_> {
    pub fn request(&self) -> crate::cash_key::ProofRequest<'_> {
        crate::cash_key::ProofRequest {
            action: self.action,
            format: self.format,
            host: self.host,
            username: self.name,
            share: self.share,
            signer: self.signer,
        }
    }
}

/// Check a `cash_address_proof` command for the identity it would be signed
/// as, without signing anything. Pure, so the relay path's pre-card check
/// and the dispatcher refuse exactly the same requests. `Err` is the message
/// for a `bad_request`.
///
/// Fields: `host`, `name`, `action` (`register`, `update` or `unregister`),
/// and optional `proof_format` (`tagged` for current LUD-26, `legacy` by
/// default for older clients). The fields specific to each action are:
///
/// - register: `cx1` and `share`, the share being registered, which also
///   signs. A 64-byte whole-branch `cx1` is refused: no mint registers one.
/// - update: `cx1` and `share`, the share the name moves to, and `on_file`,
///   the `cx1` on file now, whose key signs (`on_file_share` optionally names
///   its share; a 64-byte `on_file` is a legacy branch).
/// - unregister: `on_file` (and optionally `on_file_share`) only.
///
/// A field the action does not take is refused rather than ignored, so a
/// host can never believe it asked for something the device did not sign.
/// The bound `cx1` must be exactly the named share's, compared as decoded
/// bytes. The host is checked first because everything else is about it, and
/// because it is what makes the card safe to draw: a valid host and a valid
/// name are both lowercase ASCII. Its port is checked last, once the signer
/// is known: a legacy branch on file keeps the rule it was handed out under.
#[cfg(feature = "cash")]
pub fn address_proof_ask<'a>(cmd: &'a Value, identity: &[u8; 32]) -> Result<AddressProofAsk<'a>, &'static str> {
    use crate::cash_key::{AddressAction, ProofFormat, ProofKey};
    let host = str_field(cmd, "host").ok_or("host is required")?;
    if !crate::cash_key::valid_stored_mint_host(host) {
        return Err(BAD_MINT_HOST);
    }
    let name = str_field(cmd, "name").ok_or("name is required")?;
    if !crate::cash_key::valid_username(name) {
        return Err("a name is 3 to 32 of a-z, 0-9, dot, dash or underscore, starting with a letter or digit");
    }
    // The card shows the whole domain; one too long to leave room for the
    // name is refused rather than shown in part.
    card_address(name, &crate::cash_key::spend_domain(host)).ok_or("that mint's domain is too long for the card")?;
    let action = str_field(cmd, "action")
        .and_then(AddressAction::parse)
        .ok_or("action must be register, update or unregister")?;
    let format = match cmd.get("proof_format") {
        None => ProofFormat::Legacy,
        Some(Value::String(format)) if format == "legacy" => ProofFormat::Legacy,
        Some(Value::String(format)) if format == "tagged" => ProofFormat::Tagged,
        _ => return Err("proof_format must be tagged or legacy"),
    };
    let present = |key: &str| !matches!(cmd.get(key), None | Some(Value::Null));
    let binds = action.binds_cx1();
    let on_file_taken = action != AddressAction::Register;
    if !binds && (present("cx1") || present("share")) {
        return Err(UNEXPECTED_FIELD);
    }
    if !on_file_taken && (present("on_file") || present("on_file_share")) {
        return Err(UNEXPECTED_FIELD);
    }
    let share = if binds {
        let cx1 = str_field(cmd, "cx1").ok_or("cx1 is required")?;
        let share = share_field(cmd, "share")?.ok_or("share is required")?;
        match crate::cash_key::proof_key_of(identity, host, cx1, Some(share)) {
            Ok(ProofKey::Share(n)) if n == share => Some(share),
            Ok(_) => return Err(crate::cash_key::NOT_OURS_CX1),
            Err(m) => return Err(m),
        }
    } else {
        None
    };
    let signer = if on_file_taken {
        let on_file = str_field(cmd, "on_file").ok_or("on_file is required")?;
        let hint = share_field(cmd, "on_file_share")?;
        crate::cash_key::proof_key_of(identity, host, on_file, hint)?
    } else {
        ProofKey::Share(share.expect("register binds a share"))
    };
    if action == AddressAction::Update && share.map(ProofKey::Share) == Some(signer) {
        return Err("that share is the one on file already");
    }
    // Only a legacy branch on file may be spelt under the old rule: it
    // hashes the host as stored. A share does not, so a share signing at a
    // port no wallet could spell is refused, and is the same key at the host
    // spelt right.
    if !matches!(signer, ProofKey::Branch(_)) && !crate::cash_key::valid_mint_host(host) {
        return Err(BAD_MINT_HOST);
    }
    Ok(AddressProofAsk { host, name, action, format, share, signer })
}

#[cfg(feature = "cash")]
const BAD_MINT_HOST: &str = "host must be a lowercase mint host";

/// A field the proof's action does not take: `cx1` or `share` on an
/// unregister, `on_file` on a register.
#[cfg(feature = "cash")]
const UNEXPECTED_FIELD: &str = "a field this action does not take";

/// Line one of an address-proof card: always the whole domain, and the name
/// beside it, its head and tail around `..` when the two do not fit one card
/// line together. `None` when the domain leaves room for fewer than three of
/// the name's characters, which the card would have to guess at. Both are
/// ASCII by then (valid_stored_mint_host, valid_username), so byte slicing is safe.
#[cfg(feature = "cash")]
fn card_address(name: &str, domain: &str) -> Option<String> {
    let line = crate::note_fmt::CARD_LINE_CHARS;
    if name.len() + 1 + domain.len() <= line {
        return Some(format!("{name}@{domain}"));
    }
    let room = line.checked_sub(domain.len() + 3)?;
    if room < 3 {
        return None;
    }
    let tail = room / 2;
    Some(format!("{}..{}@{domain}", &name[..room - tail], &name[name.len() - tail..]))
}

/// The header an address-proof card is drawn under, on every surface.
#[cfg(feature = "cash")]
pub const ADDRESS_PROOF_HEADER: &str = "ADDRESS PROOF";

/// Header and two-line title for an address-proof card.
///
/// Line one is the lightning address the proof is about, `name@domain`: the
/// domain the proof is bound to, which is the address as anyone writes it.
/// The domain is always shown whole, since it is what the proof is bound to;
/// past one card line the NAME is shortened to its head and tail
/// ([`card_address`]), and a domain too long to leave room for it is refused
/// before the card.
///
/// Line two is what is agreed to and by which keys: `register, share 3`,
/// `move: old keys > share 3` (an update, from the key on file to the new
/// share) or `unregister, share 3`. "old keys" is either legacy whole branch:
/// a name registered before LUD-26 can be moved or cleared only with its
/// agreement, and an owner moving their address should see that is the one
/// being asked. Shares are below 20, so the longest line two is 25
/// characters. Never a third line: `show_titled_approval` draws two and
/// drops the rest.
#[cfg(feature = "cash")]
pub fn address_proof_card(ask: &AddressProofAsk<'_>) -> (&'static str, String) {
    use crate::cash_key::{AddressAction, ProofKey};
    let domain = crate::cash_key::spend_domain(ask.host);
    // address_proof_ask refuses a domain this cannot show; only a hand-built
    // ask reaches the fallback, which shows the domain's end.
    let shown = card_address(ask.name, &domain).unwrap_or_else(|| {
        let keep = crate::note_fmt::CARD_LINE_CHARS - 2;
        format!("..{}", &domain[domain.len().saturating_sub(keep)..])
    });
    let keys = |key: ProofKey| match key {
        ProofKey::Share(n) => format!("share {n}"),
        ProofKey::Branch(_) => "old keys".to_string(),
    };
    let to = ask.share.map(ProofKey::Share).map(keys).unwrap_or_default();
    let what = match ask.action {
        AddressAction::Register => format!("register, {to}"),
        AddressAction::Update => format!("move: {} > {to}", keys(ask.signer)),
        AddressAction::Unregister => format!("unregister, {}", keys(ask.signer)),
    };
    (ADDRESS_PROOF_HEADER, format!("{shown}\n{what}"))
}

// ---- relay-path mapping (heartwood_note_* NIP-46 extensions) ----

/// The note methods served over the relay path, in the order the
/// capabilities advert lists them.
///
/// `delete` is deliberately absent, and staying absent (#96): `MAX_SPENT`
/// caps spent records at the spend transition and every creation path makes
/// room out of the oldest one, so the record a `delete` would remove is
/// about to age out anyway and no locker can wedge on them. `rename` is not
/// the same question: it touches a LIVE note, a label is what a wallet's
/// list shows, and no amount of pruning corrects one typed wrong, so it is
/// served here rather than left cable-only on a tier that has no cable.
pub const NOTE_METHODS: [&str; 15] = [
    "heartwood_note_list",
    "heartwood_note_new",
    "heartwood_note_new_pair",
    "heartwood_note_confirm",
    "heartwood_note_discard",
    "heartwood_note_export",
    "heartwood_note_import",
    "heartwood_note_spent",
    "heartwood_note_send",
    "heartwood_note_rename",
    "heartwood_note_trust",
    "heartwood_note_trusted",
    "heartwood_note_address",
    "heartwood_note_claim",
    "heartwood_note_address_proof",
];

/// Map a `heartwood_note_*` NIP-46 request onto the wire command object the
/// dispatcher above already handles — `params[0]` is an optional object of
/// the command's own fields, exactly the USB JSON minus the `cmd` key. Pure
/// so the translation is host-tested; `Err` is the NIP-46 error string.
/// Unknown methods and non-object params are refused here, so the firmware
/// arm stays a straight pipe.
/// One note a relay card speaks for: what the locker knows about it.
pub struct BatchNote<'a> {
    pub amount_msat: u64,
    pub host: &'a str,
}

/// Header and title for a relay card that answers MORE THAN ONE gated note
/// command with a single hold.
///
/// The batch machinery (approval_queue) lets the same client's repeat asks
/// for the same method share a card, which is how a wallet collects three
/// notes with one hold instead of three. That is fine only if the card says
/// so: a card reading "RELEASE NOTE / 12 sats" whose hold releases three
/// notes worth 1,110 sats has told the owner a lie about their money. So a
/// batch card names the count, the total, and the mint (or how many mints)
/// — the same rule the signing card follows with its "x3".
///
/// `header` is the single-note header ("RELEASE NOTE"); `notes` is every
/// ask on the card, locker-known amounts only (a missing note contributes
/// nothing and the count still includes it, so the total can only ever be
/// an under-statement, never an over-statement that hides a note).
pub fn batch_card(header: &str, notes: &[BatchNote<'_>], recipient: Option<&str>) -> (String, String) {
    let action = header.strip_suffix(" NOTE").unwrap_or(header);
    let head = format!("{action} {} NOTES", notes.len());
    // Summed in msat and formatted ONCE. Truncating each note to sats first
    // and adding those loses up to a sat per note: three notes of 1 999 msat
    // are 5 997 msat, not the 3 sats a per-note division reports.
    let total = notes.iter().fold(0u64, |acc, n| acc.saturating_add(n.amount_msat));
    let amount = crate::note_fmt::format_amount(total);
    let mut hosts: Vec<&str> = notes.iter().map(|n| n.host).filter(|h| !h.is_empty()).collect();
    hosts.sort_unstable();
    hosts.dedup();
    let first = match hosts.as_slice() {
        [] => amount,
        [one] => format!("{amount} @ {}", crate::note_fmt::elide_host(one, crate::note_fmt::CARD_LINE_CHARS)),
        many => format!("{amount} @ {} mints", many.len()),
    };
    let title = match recipient {
        Some(to) if to.len() == 64 => format!("{first}\nto {}..{}", &to[..8], &to[56..]),
        Some(_) => format!("{first}\nto ?"),
        None => first,
    };
    (head, title)
}

pub fn note_cmd_for_method(method: &str, params: &[Value]) -> Result<Value, &'static str> {
    let cmd = match method {
        "heartwood_note_list" => "list_notes",
        "heartwood_note_new" => "new_secret",
        "heartwood_note_new_pair" => "new_secret_pair",
        "heartwood_note_confirm" => "confirm",
        "heartwood_note_discard" => "discard",
        "heartwood_note_export" => "export_secret",
        "heartwood_note_import" => "import_secret",
        "heartwood_note_spent" => "mark_spent",
        "heartwood_note_send" => "send",
        // The SAME wire command the cable runs, so the label rules, the
        // gate and the card wording cannot drift between the two surfaces.
        "heartwood_note_rename" => "rename",
        "heartwood_note_trust" => "trust",
        "heartwood_note_trusted" => "list_trusted",
        "heartwood_note_address" => "cash_address",
        "heartwood_note_claim" => "claim_key_note",
        "heartwood_note_address_proof" => "cash_address_proof",
        _ => return Err("unknown note method"),
    };
    let mut fields = match params.first() {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(map)) => map.clone(),
        Some(_) => return Err("params[0] must be an object"),
    };
    // The wire command name is this layer's to set — a caller-supplied `cmd`
    // must not be able to redirect a gated method onto an ungated command.
    fields.insert("cmd".into(), Value::String(cmd.into()));
    Ok(Value::Object(fields))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::note_store::{NoteState, StorageError, MAX_NOTES};
    use std::collections::BTreeMap;
    use std::string::ToString;
    use std::vec;
    use std::vec::Vec;

    struct MemStorage {
        index: Option<Vec<String>>,
        notes: BTreeMap<String, Vec<u8>>,
        trust: Option<Vec<u8>>,
        cash: Option<Vec<u8>>,
        persist_ok: bool,
        /// Whether a note blob may be written. A record rewrite that fails is
        /// how a gated command gets to fail AFTER its approval was settled.
        note_write_ok: bool,
    }

    impl MemStorage {
        fn new() -> Self {
            MemStorage {
                index: None,
                notes: BTreeMap::new(),
                trust: None,
                cash: None,
                persist_ok: true,
                note_write_ok: true,
            }
        }
    }

    impl NoteStorage for MemStorage {
        fn load_index(&mut self) -> Result<Option<Vec<String>>, StorageError> {
            Ok(self.index.clone())
        }
        fn save_index(&mut self, ids: &[String]) -> Result<(), StorageError> {
            self.index = Some(ids.to_vec());
            Ok(())
        }
        fn load_note(&mut self, id: &str) -> Result<Option<Vec<u8>>, StorageError> {
            Ok(self.notes.get(id).cloned())
        }
        fn save_note(&mut self, id: &str, blob: &[u8]) -> Result<(), StorageError> {
            if !self.note_write_ok {
                return Err(StorageError);
            }
            self.notes.insert(id.to_string(), blob.to_vec());
            Ok(())
        }
        fn delete_note(&mut self, id: &str) -> Result<(), StorageError> {
            self.notes.remove(id);
            Ok(())
        }
        fn save_trust(&mut self, blob: &[u8]) -> Result<(), StorageError> {
            if !self.persist_ok {
                return Err(StorageError);
            }
            self.trust = Some(blob.to_vec());
            Ok(())
        }
        fn load_cash(&mut self) -> Result<Option<Vec<u8>>, StorageError> {
            Ok(self.cash.clone())
        }
        fn save_cash(&mut self, blob: &[u8]) -> Result<(), StorageError> {
            if !self.persist_ok {
                return Err(StorageError);
            }
            self.cash = Some(blob.to_vec());
            Ok(())
        }
    }

    struct Harness {
        store: NoteStore,
        storage: MemStorage,
        answer: Approval,
        asked: Vec<(GatedCmd, String)>,
        /// Secrets handed to the wrap hook, so a test can check the plaintext
        /// went where it should and nowhere else.
        wrapped: Vec<([u8; SECRET_LEN], [u8; 32])>,
        can_wrap: bool,
        trust: TrustList,
        trust_asked: Vec<[u8; 32]>,
        cash: crate::cash_store::CashRegistry,
        cash_asked: Vec<String>,
        /// Address-proof cards, as the owner would read them.
        proof_asked: Vec<(&'static str, String)>,
        persist_ok: bool,
        note_write_ok: bool,
        /// The identity the request is served as; `None` is direct USB.
        identity: Option<[u8; 32]>,
        /// Live spend grants (#129), and the two dials a test needs to move:
        /// which surface is asking, and what the boot clock says.
        grant: SpendGrant,
        client: GrantClient,
        now: u32,
    }

    impl Harness {
        fn new() -> Self {
            let mut storage = MemStorage::new();
            let store = NoteStore::load(&mut storage, MAX_NOTES).store;
            Harness {
                store,
                storage,
                answer: Approval::Approved,
                asked: Vec::new(),
                wrapped: Vec::new(),
                can_wrap: true,
                trust: TrustList::new(),
                trust_asked: Vec::new(),
                cash: crate::cash_store::CashRegistry::new(),
                cash_asked: Vec::new(),
                proof_asked: Vec::new(),
                persist_ok: true,
                note_write_ok: true,
                identity: Some([7u8; 32]),
                grant: SpendGrant::new(),
                client: GrantClient::Relay([0xc1; 32]),
                now: 42,
            }
        }

        fn run(&mut self, msg: &str) -> Value {
            let mut counter: u64 = 0;
            let mut rng = move |buf: &mut [u8]| {
                for chunk in buf.chunks_mut(8) {
                    counter += 1;
                    let bytes = counter.to_be_bytes();
                    let n = chunk.len().min(8);
                    chunk[..n].copy_from_slice(&bytes[8 - n..]);
                }
            };
            let answer = self.answer;
            let asked = &mut self.asked;
            let mut approve = move |kind: GatedCmd, meta: &NoteMeta| {
                asked.push((kind, meta.id.clone()));
                answer
            };
            let wrapped = &mut self.wrapped;
            let mut wrap = move |secret: &[u8; SECRET_LEN], _meta: &NoteMeta, to: &[u8; 32]| {
                wrapped.push((*secret, *to));
                Ok(serde_json::json!({"kind": 1059, "content": "sealed"}))
            };
            let trust_asked = &mut self.trust_asked;
            let mut approve_trust = move |pk: &[u8; 32]| {
                trust_asked.push(*pk);
                answer
            };
            let cash_asked = &mut self.cash_asked;
            let mut approve_cash = move |host: &str| {
                cash_asked.push(host.to_string());
                answer
            };
            let proof_asked = &mut self.proof_asked;
            let mut approve_address_proof = move |ask: &AddressProofAsk<'_>| {
                proof_asked.push(address_proof_card(ask));
                answer
            };
            #[cfg(feature = "device-identity")]
            let mut device_identity = |nonce: &[u8]| {
                crate::device_identity::sign_challenge(&[0x5au8; 32], nonce)
                    .ok_or("test identity signing refused")
            };
            self.storage.persist_ok = self.persist_ok;
            self.storage.note_write_ok = self.note_write_ok;
            let mut ctx = NoteCmdContext {
                store: &mut self.store,
                storage: &mut self.storage,
                rng: &mut rng,
                approve: &mut approve,
                grant: &mut self.grant,
                client: self.client,
                wrap: if self.can_wrap { Some(&mut wrap) } else { None },
                #[cfg(feature = "device-identity")]
                device_identity: Some(&mut device_identity),
                trust: &mut self.trust,
                approve_trust: &mut approve_trust,
                cash: &mut self.cash,
                approve_cash: &mut approve_cash,
                approve_address_proof: &mut approve_address_proof,
                now: self.now,
                fw_version: "0.0.0-test",
                board: "host",
                storage_state: "ok",
                identity: self.identity.as_ref(),
            };
            handle_note_cmd(&mut ctx, msg)
        }

        /// Drive a note to CONFIRMED and return its id.
        fn confirmed_note(&mut self) -> String {
            let res = self.run(r#"{"cmd":"new_secret","label":"float"}"#);
            assert_eq!(res["ok"], true, "{res}");
            let id = res["id"].as_str().unwrap().to_string();
            let res = self.run(&format!(
                r#"{{"cmd":"confirm","id":"{id}","amount_msat":21000,"host":"mint.example"}}"#
            ));
            assert_eq!(res["ok"], true, "{res}");
            id
        }

        /// Run a request the way the relay path runs one: a
        /// `heartwood_note_*` method and its `params[0]` object, mapped onto
        /// the wire command by `note_cmd_for_method` and then dispatched.
        /// Nothing here re-implements a command; that both surfaces reach
        /// the same arm is the property being tested.
        fn run_method(&mut self, method: &str, params: Value) -> Value {
            let cmd = note_cmd_for_method(method, &[params]).expect("method maps");
            self.run(&cmd.to_string())
        }

        /// Power-cycle the device. The store is NVS-backed and survives; the
        /// spend grants are RAM only and do not, and the boot clock the
        /// window is measured on restarts at zero.
        fn reboot(&mut self) {
            self.grant = SpendGrant::new();
            self.now = 0;
        }

        /// Hand the last reply to its caller, the way a publishing surface
        /// does (#137). This is what arms a grant: `run` on its own only
        /// generates the secret, and a test that never calls this is a test
        /// of a reply that never arrived.
        ///
        /// Returns whether anything was armed.
        fn deliver(&mut self) -> bool {
            let now = self.now;
            match self.grant.take_earned() {
                Some(earned) => {
                    self.grant.arm(earned, now);
                    true
                }
                None => false,
            }
        }

        /// The reply was lost, refused or expired: whatever it earned is
        /// dropped and nothing is armed.
        fn lose_reply(&mut self) {
            self.grant.take_earned();
        }

        /// Export and deliver in one step, for the many tests whose subject
        /// is something other than the handover itself.
        fn export_and_deliver(&mut self, id: &str) -> Value {
            let res = self.run(&format!(r#"{{"cmd":"export_secret","id":"{id}"}}"#));
            if res["ok"] == true {
                assert!(self.deliver(), "a successful export earns a grant");
            }
            res
        }
    }

    // ---- LUD-25 seed-recoverable note secrets ----
    //
    // Without a host, new_secret draws at random exactly as it always has.
    // With one, the secret comes off that mint's ladder so a seed phrase can
    // find it again. The rules with teeth are all about the counter.

    #[cfg(feature = "cash")]
    mod cash_tests {
        use super::*;
        use crate::cash::{cash_secret_at, derive_cash_domain_node, derive_cash_root};
        use crate::cash_store::MAX_CASH_MINTS;

        const SEED_HEX: &str = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";

        fn seed() -> [u8; 64] {
            let mut out = [0u8; 64];
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = u8::from_str_radix(&SEED_HEX[i * 2..i * 2 + 2], 16).unwrap();
            }
            out
        }

        fn node_hex(host: &str) -> String {
            let node =
                derive_cash_domain_node(&derive_cash_root(&seed()).unwrap(), host).unwrap();
            crate::hex::hex_encode(crate::cash::cash_node_to_bytes(&node).as_ref())
        }

        /// What the wallet would derive at this index, to compare against.
        fn expected_h(host: &str, index: u32) -> String {
            let node =
                derive_cash_domain_node(&derive_cash_root(&seed()).unwrap(), host).unwrap();
            let secret = cash_secret_at(&node, index).unwrap();
            crate::note_store::secret_hash_hex(&secret)
        }

        fn provision(h: &mut Harness, host: &str) -> Value {
            h.run(&format!(
                r#"{{"cmd":"provision_cash_node","host":"{host}","node":"{}"}}"#,
                node_hex(host)
            ))
        }

        #[test]
        fn a_provisioned_mint_mints_the_secret_the_wallet_would_derive() {
            // The whole point: the device and the wallet, from one seed, have
            // to produce the same 32 bytes, or the money is findable from only
            // one of them.
            let mut h = Harness::new();
            assert_eq!(provision(&mut h, "mint.example")["ok"], true);

            let res = h.run(r#"{"cmd":"new_secret","host":"mint.example"}"#);
            assert_eq!(res["ok"], true, "{res}");
            assert_eq!(res["h"], expected_h("mint.example", 0));

            let res = h.run(r#"{"cmd":"new_secret","host":"mint.example"}"#);
            assert_eq!(res["h"], expected_h("mint.example", 1));
        }

        #[test]
        fn a_split_takes_two_indices_in_order() {
            let mut h = Harness::new();
            provision(&mut h, "mint.example");
            let res = h.run(r#"{"cmd":"new_secret_pair","host":"mint.example"}"#);
            assert_eq!(res["ok"], true, "{res}");
            assert_eq!(res["h"], expected_h("mint.example", 0));
            assert_eq!(res["h2"], expected_h("mint.example", 1));
            // and the next one carries on rather than repeating either
            let res = h.run(r#"{"cmd":"new_secret","host":"mint.example"}"#);
            assert_eq!(res["h"], expected_h("mint.example", 2));
        }

        #[test]
        fn no_host_still_draws_at_random() {
            // A client that never learned about mints keeps working, and its
            // notes are still perfectly good - just not findable from a seed.
            let mut h = Harness::new();
            provision(&mut h, "mint.example");
            let a = h.run(r#"{"cmd":"new_secret"}"#);
            assert_eq!(a["ok"], true);
            assert_ne!(a["h"], expected_h("mint.example", 0));
            // and it did not move the ladder
            let b = h.run(r#"{"cmd":"new_secret","host":"mint.example"}"#);
            assert_eq!(b["h"], expected_h("mint.example", 0));
        }

        #[test]
        fn an_unprovisioned_host_is_refused_rather_than_quietly_drawn() {
            // The caller asked for a note its seed could find. A random one
            // would satisfy the request and silently not be that, and nobody
            // would learn otherwise until a restore came up empty.
            let mut h = Harness::new();
            let res = h.run(r#"{"cmd":"new_secret","host":"mint.example"}"#);
            assert_eq!(res["ok"], false, "{res}");
            assert_eq!(res["error"], "bad_request");
            assert_eq!(h.run(r#"{"cmd":"get_info"}"#)["note_count"], 0);
        }

        #[test]
        fn the_counter_is_persisted_before_the_secret_exists() {
            // The ordering that matters. A counter written after the secret
            // was used would, on a cut in between, come back one index low,
            // and the next mint there would hand out a secret the SERVICE has
            // already issued a note against.
            let mut h = Harness::new();
            provision(&mut h, "mint.example");
            h.run(r#"{"cmd":"new_secret","host":"mint.example"}"#);

            // Reload the registry from what actually reached storage.
            let blob = h.storage.cash.clone().expect("a cash blob was written");
            let reloaded = crate::cash_store::CashRegistry::decode(&blob).expect("decodes");
            assert_eq!(reloaded.get("mint.example").unwrap().next_index, 1);
        }

        #[test]
        fn a_storage_that_cannot_keep_the_counter_mints_nothing() {
            // Deriving against a counter that will not survive a reboot is how
            // one k1 ends up behind two notes. Refusing is the only safe
            // answer, and it has to refuse BEFORE the note exists.
            let mut h = Harness::new();
            provision(&mut h, "mint.example");
            h.persist_ok = false;
            let res = h.run(r#"{"cmd":"new_secret","host":"mint.example"}"#);
            assert_eq!(res["ok"], false, "{res}");
            assert_eq!(res["error"], "storage_full");
            h.persist_ok = true;
            assert_eq!(h.run(r#"{"cmd":"get_info"}"#)["note_count"], 0);
        }

        #[test]
        fn provisioning_asks_the_owner_and_names_the_host() {
            // The card cannot show 64 bytes of hex to check, so it shows the
            // one thing the owner can check: which mint this is.
            let mut h = Harness::new();
            provision(&mut h, "mint.example");
            assert_eq!(h.cash_asked, alloc::vec!["mint.example".to_string()]);
        }

        #[test]
        fn a_declined_provision_stores_nothing() {
            let mut h = Harness::new();
            h.answer = Approval::Declined;
            let res = provision(&mut h, "mint.example");
            assert_eq!(res["ok"], false, "{res}");
            assert_eq!(res["error"], "user_declined");
            assert_eq!(h.run(r#"{"cmd":"list_cash_mints"}"#)["mints"].as_array().unwrap().len(), 0);
        }

        #[test]
        fn a_host_that_could_never_be_provisioned_never_reaches_a_card() {
            // Checked before the hold, not left to the registry underneath.
            // A card naming a host that would be refused anyway is a hold
            // that could never have succeeded, and the non-ASCII case would
            // also reach a card that elides by byte.
            let mut h = Harness::new();
            let node = node_hex("mint.example");
            for host in ["Mint.Example", "mint.example/w", "héllo.example", ""] {
                let res = h.run(&format!(
                    r#"{{"cmd":"provision_cash_node","host":"{host}","node":"{node}"}}"#
                ));
                assert_eq!(res["ok"], false, "{host} -> {res}");
                assert_eq!(res["error"], "bad_request", "{host} -> {res}");
            }
            assert!(h.cash_asked.is_empty(), "asked: {:?}", h.cash_asked);
        }

        #[test]
        fn a_port_no_wallet_could_spell_is_never_provisioned() {
            let mut h = Harness::new();
            for host in super::UNSPELLABLE_PORTS.iter().copied().chain([":443"]) {
                let res = provision(&mut h, host);
                assert_eq!(res["error"], "bad_request", "{host} -> {res}");
            }
            assert!(h.cash_asked.is_empty(), "asked: {:?}", h.cash_asked);
            assert!(h.cash.is_empty());
            for host in ["mint.example:443", "mint.example:8080"] {
                assert_eq!(provision(&mut h, host)["ok"], true, "{host}");
                let res = h.run(&format!(r#"{{"cmd":"new_secret","host":"{host}"}}"#));
                assert_eq!(res["h"], expected_h(host, 0), "{host}");
            }
        }

        #[test]
        fn a_mint_provisioned_before_the_port_rule_still_mints_and_forgets() {
            // Stored when any run of `:`, digits and letters passed. Drawing,
            // raising, listing and forgetting look the host up as stored, so
            // the entry keeps its whole ladder: the secrets are the ones the
            // wallet derives from the same seed and spelling.
            for host in ["mint.example:0443", "mint.example:x"] {
                let wallet_node = derive_cash_domain_node(&derive_cash_root(&seed()).unwrap(), host).unwrap();
                let mut reg = crate::cash_store::CashRegistry::new();
                let stand_in = format!("mint.example:{}", "1".repeat(host.len() - "mint.example:".len()));
                reg.provision(&stand_in, wallet_node).unwrap();
                reg.raise_index(&stand_in, 4).unwrap();
                let mut blob = reg.encode();
                let at = blob.windows(stand_in.len()).position(|w| w == stand_in.as_bytes()).unwrap();
                blob[at..at + host.len()].copy_from_slice(host.as_bytes());

                let mut h = Harness::new();
                h.cash = crate::cash_store::CashRegistry::decode(&blob).expect("an old entry still decodes");
                let res = h.run(&format!(r#"{{"cmd":"new_secret","host":"{host}"}}"#));
                assert_eq!(res["ok"], true, "{host} -> {res}");
                assert_eq!(res["h"], expected_h(host, 4), "{host}");
                let res = h.run(&format!(r#"{{"cmd":"set_cash_index","host":"{host}","next_index":9}}"#));
                assert_eq!(res["next_index"], 9, "{host} -> {res}");
                assert_eq!(h.run(&format!(r#"{{"cmd":"new_secret","host":"{host}"}}"#))["h"], expected_h(host, 9));
                assert_eq!(h.run(r#"{"cmd":"list_cash_mints"}"#)["mints"][0]["host"], host);
                // it survives the save its own draws make
                let saved = h.storage.cash.clone().expect("saved");
                assert_eq!(crate::cash_store::CashRegistry::decode(&saved).unwrap().hosts().next(), Some((host, 10)));
                let res = h.run(&format!(r#"{{"cmd":"forget_cash_node","host":"{host}"}}"#));
                assert_eq!(res["changed"], true, "{host} -> {res}");
            }
        }

        #[test]
        fn a_malformed_node_never_reaches_a_card() {
            // A card for a request that could never succeed teaches the owner
            // to press without reading.
            let mut h = Harness::new();
            for msg in [
                r#"{"cmd":"provision_cash_node","host":"mint.example"}"#,
                r#"{"cmd":"provision_cash_node","host":"mint.example","node":"beef"}"#,
                r#"{"cmd":"provision_cash_node","host":"mint.example","node":"zz"}"#,
                r#"{"cmd":"provision_cash_node","node":"00"}"#,
            ] {
                let res = h.run(msg);
                assert_eq!(res["ok"], false, "{msg} -> {res}");
                assert_eq!(res["error"], "bad_request", "{msg} -> {res}");
            }
            assert!(h.cash_asked.is_empty(), "asked: {:?}", h.cash_asked);
        }

        #[test]
        fn replacing_a_node_says_so_and_restarts_the_ladder() {
            // Two very different things to have just done to a mint you
            // already hold notes at, so the answer distinguishes them.
            let mut h = Harness::new();
            assert_eq!(provision(&mut h, "mint.example")["replaced"], false);
            h.run(r#"{"cmd":"new_secret","host":"mint.example"}"#);
            let again = provision(&mut h, "mint.example");
            assert_eq!(again["replaced"], true);
            assert_eq!(again["next_index"], 0);
            let res = h.run(r#"{"cmd":"new_secret","host":"mint.example"}"#);
            assert_eq!(res["h"], expected_h("mint.example", 0));
        }

        #[test]
        fn the_index_can_be_raised_but_never_lowered() {
            // A wallet that has minted further than this device knows says so
            // here. Lowering is not offered: an index handed out twice is two
            // notes answering to one k1.
            let mut h = Harness::new();
            provision(&mut h, "mint.example");
            let res = h.run(r#"{"cmd":"set_cash_index","host":"mint.example","next_index":9}"#);
            assert_eq!(res["next_index"], 9, "{res}");
            let res = h.run(r#"{"cmd":"set_cash_index","host":"mint.example","next_index":3}"#);
            assert_eq!(res["next_index"], 9, "{res}");
            let res = h.run(r#"{"cmd":"new_secret","host":"mint.example"}"#);
            assert_eq!(res["h"], expected_h("mint.example", 9));
        }

        #[test]
        fn an_index_past_the_ladder_is_refused() {
            let mut h = Harness::new();
            provision(&mut h, "mint.example");
            let res =
                h.run(r#"{"cmd":"set_cash_index","host":"mint.example","next_index":2147483648}"#);
            assert_eq!(res["ok"], false, "{res}");
            assert_eq!(res["error"], "bad_request");
        }

        #[test]
        fn listing_mints_never_shows_the_node() {
            // It is bearer material for every note at that mint, and nothing
            // a client does needs it back.
            let mut h = Harness::new();
            provision(&mut h, "mint.example");
            h.run(r#"{"cmd":"new_secret","host":"mint.example"}"#);
            let res = h.run(r#"{"cmd":"list_cash_mints"}"#);
            let mints = res["mints"].as_array().unwrap();
            assert_eq!(mints.len(), 1);
            assert_eq!(mints[0]["host"], "mint.example");
            assert_eq!(mints[0]["next_index"], 1);
            assert!(!res.to_string().contains(&node_hex("mint.example")));
        }

        #[test]
        fn forgetting_a_mint_needs_no_hold_and_loses_no_note() {
            // It only ever removes an ability. Secrets already held are
            // stored, never re-derived.
            let mut h = Harness::new();
            provision(&mut h, "mint.example");
            let minted = h.run(r#"{"cmd":"new_secret","host":"mint.example"}"#);
            let id = minted["id"].as_str().unwrap().to_string();
            h.cash_asked.clear();

            let res = h.run(r#"{"cmd":"forget_cash_node","host":"mint.example"}"#);
            assert_eq!(res["changed"], true, "{res}");
            assert!(h.cash_asked.is_empty(), "forgetting asked for a hold");
            // the note is still there, and still spendable
            assert_eq!(h.run(r#"{"cmd":"get_info"}"#)["note_count"], 1);
            let res = h.run(&format!(r#"{{"cmd":"list_notes","id":"{id}"}}"#));
            assert_eq!(res["ok"], true, "{res}");
            // but no more can be minted there
            let res = h.run(r#"{"cmd":"new_secret","host":"mint.example"}"#);
            assert_eq!(res["error"], "bad_request");
            // and forgetting twice is not a change
            assert_eq!(
                h.run(r#"{"cmd":"forget_cash_node","host":"mint.example"}"#)["changed"],
                false
            );
        }

        #[test]
        fn two_mints_keep_separate_ladders() {
            // One counter shared across mints would skip indices at both and
            // leave a restore scanning gaps it should never have.
            let mut h = Harness::new();
            provision(&mut h, "mint.example");
            provision(&mut h, "127.0.0.1:8899");
            let a = h.run(r#"{"cmd":"new_secret","host":"mint.example"}"#);
            let b = h.run(r#"{"cmd":"new_secret","host":"127.0.0.1:8899"}"#);
            assert_eq!(a["h"], expected_h("mint.example", 0));
            assert_eq!(b["h"], expected_h("127.0.0.1:8899", 0));
            assert_ne!(a["h"], b["h"]);
        }

        #[test]
        fn the_registry_fills_up_and_says_storage_full() {
            let mut h = Harness::new();
            for i in 0..MAX_CASH_MINTS {
                let host = format!("mint{i}.example");
                assert_eq!(provision(&mut h, &host)["ok"], true);
            }
            let res = provision(&mut h, "one.too.many");
            assert_eq!(res["ok"], false, "{res}");
            assert_eq!(res["error"], "storage_full");
        }
    }

    // ---- the client's tag ----
    //
    // The wire has no request ids. Without a tag, a reply that is never
    // coming is indistinguishable from a slow one, and a late reply from the
    // reply to the next command, so this firmware had to poison a serial
    // session after a timeout (#102). With one, a client keeps the stream open
    // and retires the straggler when it turns up. Same field and same limit as
    // lnurl-vault, because one CLI drives both.

    #[test]
    fn a_tag_comes_back_on_a_success() {
        let mut h = Harness::new();
        let res = h.run(r#"{"cmd":"get_info","tag":"a1"}"#);
        assert_eq!(res["ok"], true);
        assert_eq!(res["tag"], "a1");
    }

    #[test]
    fn a_tag_comes_back_on_an_error_too() {
        // The refusals are what a client most needs matched: an untagged
        // error is a line it cannot attribute to any command it sent.
        let mut h = Harness::new();
        for msg in [
            r#"{"cmd":"nonsense","tag":"a2"}"#,
            r#"{"cmd":"confirm","tag":"a2"}"#,
            r#"{"cmd":"export_secret","id":"deadbeef","tag":"a2"}"#,
        ] {
            let res = h.run(msg);
            assert_eq!(res["ok"], false, "{res}");
            assert_eq!(res["tag"], "a2", "{res}");
        }
    }

    #[test]
    fn a_tag_comes_back_on_a_listing_page() {
        let mut h = Harness::new();
        for _ in 0..10 {
            h.run(r#"{"cmd":"new_secret"}"#);
        }
        let res = h.run(r#"{"cmd":"list_notes","tag":"a3"}"#);
        assert_eq!(res["tag"], "a3");
        assert_eq!(res["next_offset"], LIST_PAGE_MAX);
        let res = h.run(&format!(
            r#"{{"cmd":"list_notes","offset":{LIST_PAGE_MAX},"tag":"a3"}}"#
        ));
        assert_eq!(res["tag"], "a3");
    }

    #[test]
    fn a_tag_survives_the_round_trip_verbatim() {
        // Echoed as given, not re-encoded: a client matches the bytes it sent.
        let mut h = Harness::new();
        for tag in [r#"a " quote"#, "spaces and 🔑", "0", "-"] {
            let msg = serde_json::json!({"cmd": "get_info", "tag": tag}).to_string();
            assert_eq!(h.run(&msg)["tag"], tag);
        }
    }

    #[test]
    fn a_tag_that_cannot_be_echoed_as_given_is_refused() {
        // Truncating or coercing would echo something the client never sent,
        // which is worse than refusing: it would match the wrong reply.
        let mut h = Harness::new();
        let at_limit = "t".repeat(TAG_MAX_LEN);
        assert_eq!(h.run(&format!(r#"{{"cmd":"get_info","tag":"{at_limit}"}}"#))["tag"], at_limit);

        let too_long = "t".repeat(TAG_MAX_LEN + 1);
        for msg in [
            format!(r#"{{"cmd":"get_info","tag":"{too_long}"}}"#),
            r#"{"cmd":"get_info","tag":""}"#.to_string(),
            r#"{"cmd":"get_info","tag":7}"#.to_string(),
            r#"{"cmd":"get_info","tag":null}"#.to_string(),
            r#"{"cmd":"get_info","tag":["a"]}"#.to_string(),
        ] {
            let res = h.run(&msg);
            assert_eq!(res["ok"], false, "{msg} -> {res}");
            assert_eq!(res["error"], "bad_request", "{msg} -> {res}");
            // and the refusal carries no tag, for the same reason
            assert!(res.get("tag").is_none(), "{msg} -> {res}");
        }
    }

    #[test]
    fn a_bad_tag_never_runs_the_command() {
        // Read before anything can answer: a refused tag must not leave a
        // note behind, or a client retrying under a good tag would make two.
        let mut h = Harness::new();
        let too_long = "t".repeat(TAG_MAX_LEN + 1);
        let res = h.run(&format!(r#"{{"cmd":"new_secret","tag":"{too_long}"}}"#));
        assert_eq!(res["error"], "bad_request", "{res}");
        assert_eq!(h.run(r#"{"cmd":"get_info"}"#)["note_count"], 0);
    }

    #[test]
    fn a_tag_does_not_leak_into_the_next_command() {
        let mut h = Harness::new();
        assert_eq!(h.run(r#"{"cmd":"get_info","tag":"a4"}"#)["tag"], "a4");
        assert!(h.run(r#"{"cmd":"get_info"}"#).get("tag").is_none());
    }

    #[test]
    fn an_unparseable_line_is_answered_without_one() {
        // Nothing parsed, so there is no tag to echo - and a client treating
        // an untagged line as the answer to nothing it sent is exactly right.
        let mut h = Harness::new();
        let res = h.run(r#"{"cmd":"get_info","tag":"a5""#);
        assert_eq!(res["error"], "bad_request");
        assert!(res.get("tag").is_none(), "{res}");
    }

    #[test]
    fn a_client_that_sends_no_tags_sees_the_wire_as_before() {
        let mut h = Harness::new();
        let res = h.run(r#"{"cmd":"get_info"}"#);
        assert_eq!(res["ok"], true);
        assert!(res.get("tag").is_none(), "{res}");
    }

    #[test]
    fn get_info_reports_counts_and_storage() {
        let mut h = Harness::new();
        h.confirmed_note();
        h.run(r#"{"cmd":"new_secret"}"#);
        let res = h.run(r#"{"cmd":"get_info"}"#);
        assert_eq!(res["ok"], true);
        assert_eq!(res["note_count"], 2);
        assert_eq!(res["pending_count"], 1);
        assert_eq!(res["storage"], "ok");
        assert_eq!(res["board"], "host");
    }

    #[test]
    fn get_info_counts_the_notes_this_boot_cannot_read() {
        // A note this boot cannot read still holds a slot: without the count
        // a wallet reads note_count 1 of 2 and is still told storage_full.
        let mut h = Harness::new();
        let newer = h.confirmed_note();
        h.confirmed_note();
        let res = h.run(r#"{"cmd":"get_info"}"#);
        assert!(res.get("unreadable_count").is_none(), "zero is omitted: {res}");

        // A record format newer than this firmware, as an upgrade-then-
        // rollback leaves one.
        h.storage.notes.get_mut(&newer).unwrap()[4] = 99;
        h.store = NoteStore::load(&mut h.storage, MAX_NOTES).store;
        let res = h.run(r#"{"cmd":"get_info"}"#);
        assert_eq!(res["note_count"], 1, "{res}");
        assert_eq!(res["unreadable_count"], 1, "{res}");
        assert_eq!(res["pending_count"], 0);
    }

    #[cfg(feature = "device-identity")]
    #[test]
    fn identify_returns_a_verifiable_fresh_challenge_proof() {
        let mut h = Harness::new();
        let nonce = "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5";
        let response = h.run(&format!(r#"{{"cmd":"identify","nonce":"{nonce}"}}"#));
        assert_eq!(response["ok"], true);
        let pubkey: [u8; 32] = hex_decode(response["pubkey"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let signature: [u8; 64] = hex_decode(response["sig"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert!(crate::device_identity::verify_challenge(
            &pubkey,
            &hex_decode(nonce).unwrap(),
            &signature,
        ));
        assert_eq!(
            h.run(r#"{"cmd":"identify","nonce":"abcd"}"#)["error"],
            "bad_request"
        );
    }

    #[cfg(feature = "device-identity")]
    #[test]
    fn identify_refuses_when_the_board_cannot_supply_a_stable_key() {
        let mut unavailable = |_nonce: &[u8]| Err("identity storage unavailable");
        let response = identify_response(
            Some("a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"),
            &mut unavailable,
        );
        assert_eq!(
            response,
            json!({"ok": false, "error": "unsupported", "message": "this device has no identity key"})
        );
    }

    #[test]
    fn list_notes_pages_and_never_carries_secrets() {
        let mut h = Harness::new();
        for _ in 0..10 {
            h.run(r#"{"cmd":"new_secret"}"#);
        }

        let res = h.run(r#"{"cmd":"list_notes"}"#);
        assert_eq!(res["total"], 10);
        assert_eq!(res["notes"].as_array().unwrap().len(), LIST_PAGE_MAX);
        assert_eq!(res["next_offset"], LIST_PAGE_MAX);
        // No response field anywhere may carry a secret or hash.
        let text = res.to_string();
        assert!(!text.contains("secret"), "{text}");
        assert!(!text.contains("k1"), "{text}");

        let res = h.run(&format!(r#"{{"cmd":"list_notes","offset":{LIST_PAGE_MAX}}}"#));
        assert_eq!(res["notes"].as_array().unwrap().len(), 2);
        assert!(res.get("next_offset").is_none());
    }

    #[test]
    fn export_asks_with_the_notes_meta_and_returns_k1() {
        let mut h = Harness::new();
        let id = h.confirmed_note();
        let res = h.run(&format!(r#"{{"cmd":"export_secret","id":"{id}"}}"#));
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(res["k1"].as_str().unwrap().len(), 64);
        assert_eq!(h.asked, vec![(GatedCmd::ExportSecret, id)]);
    }

    #[test]
    fn export_maps_every_refusal_distinctly() {
        let mut h = Harness::new();
        let id = h.confirmed_note();
        for (answer, code) in [
            (Approval::Declined, "user_declined"),
            (Approval::TimedOut, "timeout"),
            (Approval::Unavailable, "display_unavailable"),
        ] {
            h.answer = answer;
            let res = h.run(&format!(r#"{{"cmd":"export_secret","id":"{id}"}}"#));
            assert_eq!(res["ok"], false);
            assert_eq!(res["error"], code);
        }
    }

    #[test]
    fn export_state_errors_never_reach_the_owner() {
        let mut h = Harness::new();
        // A PENDING note cannot export; the owner must not be prompted.
        let res = h.run(r#"{"cmd":"new_secret"}"#);
        let id = res["id"].as_str().unwrap().to_string();
        let res = h.run(&format!(r#"{{"cmd":"export_secret","id":"{id}"}}"#));
        assert_eq!(res["error"], "invalid_state");
        assert!(h.asked.is_empty());
        // Unknown id likewise.
        let res = h.run(r#"{"cmd":"export_secret","id":"00000000"}"#);
        assert_eq!(res["error"], "not_found");
        assert!(h.asked.is_empty());
    }

    #[test]
    fn destructive_commands_are_gated() {
        let mut h = Harness::new();
        let id = h.confirmed_note();
        h.answer = Approval::Declined;
        let res = h.run(&format!(r#"{{"cmd":"mark_spent","id":"{id}"}}"#));
        assert_eq!(res["error"], "user_declined");
        // The note is untouched.
        assert_eq!(h.store.get_meta(&id).unwrap().state, NoteState::Confirmed);

        h.answer = Approval::Approved;
        let res = h.run(&format!(r#"{{"cmd":"mark_spent","id":"{id}"}}"#));
        assert_eq!(res["ok"], true);
        let res = h.run(&format!(r#"{{"cmd":"delete","id":"{id}"}}"#));
        assert_eq!(res["ok"], true);
        assert!(h.store.get_meta(&id).is_none());
        assert_eq!(
            h.asked,
            vec![
                (GatedCmd::MarkSpent, id.clone()),
                (GatedCmd::MarkSpent, id.clone()),
                (GatedCmd::Delete, id)
            ]
        );
    }

    #[test]
    fn wrong_state_never_prompts_for_any_gated_command() {
        let mut h = Harness::new();
        let confirmed = h.confirmed_note();
        let res = h.run(r#"{"cmd":"new_secret"}"#);
        let pending = res["id"].as_str().unwrap().to_string();

        // Each of these could never succeed; the owner must not be asked.
        for msg in [
            format!(r#"{{"cmd":"delete","id":"{confirmed}"}}"#),   // needs SPENT
            format!(r#"{{"cmd":"discard","id":"{confirmed}"}}"#),  // needs PENDING
            format!(r#"{{"cmd":"mark_spent","id":"{pending}"}}"#), // needs CONFIRMED
            format!(r#"{{"cmd":"export_secret","id":"{pending}"}}"#),
        ] {
            let res = h.run(&msg);
            assert_eq!(res["error"], "invalid_state", "{msg}");
        }
        assert!(h.asked.is_empty(), "owner was prompted for a doomed command");
    }

    #[test]
    fn rename_is_gated_and_validates_before_prompting() {
        let mut h = Harness::new();
        let id = h.confirmed_note();
        // Over-long label: refused without a prompt.
        let long = "x".repeat(crate::note_store::MAX_LABEL_LEN + 1);
        let res = h.run(&format!(r#"{{"cmd":"rename","id":"{id}","label":"{long}"}}"#));
        assert_eq!(res["error"], "bad_request");
        assert!(h.asked.is_empty());
        // A declinable rename is declined; an approved one lands.
        h.answer = Approval::Declined;
        let res = h.run(&format!(r#"{{"cmd":"rename","id":"{id}","label":"a"}}"#));
        assert_eq!(res["error"], "user_declined");
        h.answer = Approval::Approved;
        let res = h.run(&format!(r#"{{"cmd":"rename","id":"{id}","label":"b"}}"#));
        assert_eq!(res["ok"], true);
        assert_eq!(h.store.get_meta(&id).unwrap().label, "b");
    }

    // ---- rename over the relay (#96) ----
    //
    // A WiFi-standalone board NACKs the whole 0x70 surface, so until now a
    // label typed wrong on that tier could not be corrected by any route.
    // The method maps onto the SAME wire command the cable runs, so these
    // pin the properties the mapping must not lose.

    #[test]
    fn a_relay_rename_applies_on_approval_and_shows_in_the_next_list() {
        // The client contract, verbatim: method `heartwood_note_rename`,
        // params `[{id, label}]`, `{"ok":true}`.
        let mut h = Harness::new();
        let id = h.confirmed_note();
        let res = h.run_method("heartwood_note_rename", json!({"id": id, "label": "holiday"}));
        assert_eq!(res, json!({"ok": true}), "{res}");
        assert_eq!(h.asked, vec![(GatedCmd::Rename, id.clone())]);
        // A list is the only place a label is ever read back (the device
        // never draws one), so this is the whole observable effect.
        let listed = h.run_method("heartwood_note_list", json!({}));
        let note = listed["notes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["id"] == id.as_str())
            .expect("the note is listed")
            .clone();
        assert_eq!(note["label"], "holiday");
    }

    #[test]
    fn a_declined_relay_rename_changes_nothing() {
        let mut h = Harness::new();
        let id = h.confirmed_note(); // labelled "float"
        h.answer = Approval::Declined;
        let res = h.run_method("heartwood_note_rename", json!({"id": id, "label": "holiday"}));
        assert_eq!(res["error"], "user_declined");
        assert_eq!(h.asked, vec![(GatedCmd::Rename, id.clone())]);
        assert_eq!(h.store.get_meta(&id).unwrap().label, "float");
    }

    #[test]
    fn a_relay_rename_the_device_would_refuse_never_raises_a_card() {
        // Same rule as the cable, for the same reason: a card for a command
        // that could never run teaches the owner to press without reading.
        let mut h = Harness::new();
        let id = h.confirmed_note();
        let long = "x".repeat(crate::note_store::MAX_LABEL_LEN + 1);
        for params in [
            json!({"id": id, "label": long}),
            json!({"id": id}),             // no label at all
            json!({"id": id, "label": 7}), // not a string
        ] {
            let res = h.run_method("heartwood_note_rename", params.clone());
            assert_eq!(res["error"], "bad_request", "{params}");
        }
        assert!(h.asked.is_empty(), "a label the device refuses raised a card");
        assert_eq!(h.store.get_meta(&id).unwrap().label, "float");
        // The length boundary itself is accepted, and costs a hold like any
        // other rename; so does clearing the label with an empty string.
        let max = "y".repeat(crate::note_store::MAX_LABEL_LEN);
        let res = h.run_method("heartwood_note_rename", json!({"id": id, "label": max}));
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(h.asked.len(), 1);
        let res = h.run_method("heartwood_note_rename", json!({"id": id, "label": ""}));
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(h.store.get_meta(&id).unwrap().label, "");
    }

    #[test]
    fn a_relay_rename_never_rides_a_spend_grant() {
        // #129 buys exactly one thing: the mark_spent that finishes a
        // collect. A rename of the SAME note, from the SAME client, inside
        // the window still asks, and the grant is still there afterwards
        // for the spend mark it was earned for.
        let mut h = Harness::new();
        let id = h.confirmed_note();
        let res = h.run_method("heartwood_note_export", json!({"id": id}));
        assert!(res["k1"].is_string(), "{res}");
        assert!(h.deliver());
        assert_eq!(h.grant.len(), 1);
        h.asked.clear();

        let res = h.run_method("heartwood_note_rename", json!({"id": id, "label": "collected"}));
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(
            h.asked,
            vec![(GatedCmd::Rename, id.clone())],
            "the rename rode the export's hold"
        );
        assert_eq!(h.grant.len(), 1, "the rename spent the grant");

        h.asked.clear();
        assert_eq!(h.run_method("heartwood_note_spent", json!({"id": id}))["ok"], true);
        assert!(h.asked.is_empty(), "the spend mark it was granted for asked anyway");
        assert_eq!(h.grant.len(), 0);
    }

    #[test]
    fn list_limit_is_clamped() {
        let mut h = Harness::new();
        for _ in 0..10 {
            h.run(r#"{"cmd":"new_secret"}"#);
        }
        // limit 0 clamps up to 1; an absurd limit clamps down to the page max.
        let res = h.run(r#"{"cmd":"list_notes","limit":0}"#);
        assert_eq!(res["notes"].as_array().unwrap().len(), 1);
        let res = h.run(r#"{"cmd":"list_notes","limit":10000}"#);
        assert_eq!(res["notes"].as_array().unwrap().len(), LIST_PAGE_MAX);
    }

    #[test]
    fn full_wallet_flow_over_the_wire() {
        let mut h = Harness::new();
        // Mint: browser pays, preimage imported, then rotated per LUD-25.
        let preimage = "5a".repeat(32);
        let res = h.run(&format!(
            r#"{{"cmd":"import_secret","k1":"{preimage}","host":"mint.example","amount_msat":10000,"label":"mint"}}"#
        ));
        let minted = res["id"].as_str().unwrap().to_string();
        // Import retry converges on the same id.
        let res = h.run(&format!(
            r#"{{"cmd":"import_secret","k1":"{preimage}","host":"evil.example","amount_msat":1,"label":"x"}}"#
        ));
        assert_eq!(res["id"].as_str().unwrap(), minted);

        let res = h.run(&format!(r#"{{"cmd":"new_secret","parent_ids":["{minted}"]}}"#));
        let (rot, h_hex) = (
            res["id"].as_str().unwrap().to_string(),
            res["h"].as_str().unwrap().to_string(),
        );
        assert_eq!(h_hex.len(), 64);
        h.run(&format!(
            r#"{{"cmd":"confirm","id":"{rot}","amount_msat":10000,"host":"mint.example"}}"#
        ));
        h.run(&format!(r#"{{"cmd":"mark_spent","id":"{minted}"}}"#));

        // Spend: split target + change, melt target.
        let res = h.run(&format!(r#"{{"cmd":"export_secret","id":"{rot}"}}"#));
        assert_eq!(res["k1"].as_str().unwrap().len(), 64);
        let res = h.run(&format!(r#"{{"cmd":"new_secret_pair","parent_ids":["{rot}"]}}"#));
        let (tgt, chg) = (
            res["id"].as_str().unwrap().to_string(),
            res["id2"].as_str().unwrap().to_string(),
        );
        assert_ne!(res["h"], res["h2"]);
        h.run(&format!(
            r#"{{"cmd":"confirm","id":"{tgt}","amount_msat":3000,"host":"mint.example"}}"#
        ));
        h.run(&format!(
            r#"{{"cmd":"confirm","id":"{chg}","amount_msat":7000,"host":"mint.example"}}"#
        ));
        h.run(&format!(r#"{{"cmd":"mark_spent","id":"{rot}"}}"#));
        h.run(&format!(r#"{{"cmd":"mark_spent","id":"{tgt}"}}"#));

        // What remains spendable is exactly the change note.
        let res = h.run(r#"{"cmd":"list_notes"}"#);
        let confirmed: Vec<&str> = res["notes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|n| n["state"] == "confirmed")
            .map(|n| n["id"].as_str().unwrap())
            .collect();
        assert_eq!(confirmed, vec![chg.as_str()]);
    }

    #[test]
    fn note_methods_map_onto_the_wire_commands() {
        let cmd = note_cmd_for_method(
            "heartwood_note_confirm",
            &[serde_json::json!({"id":"a1b2c3d4","amount_msat":21000,"host":"mint.example"})]
        )
        .unwrap();
        assert_eq!(cmd["cmd"], "confirm");
        assert_eq!(cmd["amount_msat"], 21000);
        // No params at all is a valid empty command (list with defaults).
        let cmd = note_cmd_for_method("heartwood_note_list", &[]).unwrap();
        assert_eq!(cmd["cmd"], "list_notes");
        // Every advertised method maps, and maps onto a command the
        // dispatcher knows (an unknown one would answer bad_request).
        for method in NOTE_METHODS {
            let cmd = note_cmd_for_method(method, &[]).unwrap();
            assert!(cmd["cmd"].is_string(), "{method}");
        }
    }

    #[test]
    fn note_method_mapping_refuses_cmd_smuggling() {
        // A caller must not redirect a gated method onto an ungated command.
        let cmd = note_cmd_for_method(
            "heartwood_note_export",
            &[serde_json::json!({"cmd":"list_notes","id":"a1b2c3d4"})]
        )
        .unwrap();
        assert_eq!(cmd["cmd"], "export_secret");
        assert_eq!(
            note_cmd_for_method("heartwood_note_frobnicate", &[]),
            Err("unknown note method")
        );
        assert_eq!(
            note_cmd_for_method("heartwood_note_list", &[serde_json::json!(7)]),
            Err("params[0] must be an object")
        );
    }

    #[test]
    fn gated_note_methods_are_pinned_always_button() {
        use crate::nip46::Nip46Method;
        for (method, gated) in [
            ("heartwood_note_export", true),
            ("heartwood_note_spent", true),
            ("heartwood_note_discard", true),
            ("heartwood_note_send", true),
            // #96: a rename touches a live note, so it answers the button
            // like the rest of the mutating set, and, being pinned here,
            // can never be covered by a #129 spend grant either.
            ("heartwood_note_rename", true),
            // An address proof moves or clears where a lightning address
            // pays, so it answers the button like the mutating set.
            ("heartwood_note_address_proof", true),
            ("heartwood_note_list", false),
            ("heartwood_note_new", false),
            ("heartwood_note_new_pair", false),
            ("heartwood_note_confirm", false),
            ("heartwood_note_import", false),
        ] {
            assert_eq!(
                Nip46Method::from_str(method).always_requires_button(),
                gated,
                "{method}"
            );
            // Advertised and round-tripping: a method the enum parses but
            // the advert omits is one no wallet ever finds.
            assert!(NOTE_METHODS.contains(&method), "{method}");
            assert_eq!(Nip46Method::from_str(method).as_str(), method);
        }
    }


    // ---- #129: a spend mark rides the export hold that just happened ----
    //
    // A collect is `export_secret` then `mark_spent`, and both were gated, so
    // the owner held the button twice for one note. The second hold bought
    // nothing: the mint had already burned the note by then, and the card
    // guards only against a paired client lying "that one is spent". These
    // tests pin what the grant may and may not do.

    #[test]
    fn a_spend_mark_rides_the_export_hold_that_just_happened() {
        let mut h = Harness::new();
        let id = h.confirmed_note();
        h.asked.clear();

        let res = h.run(&format!(r#"{{"cmd":"export_secret","id":"{id}"}}"#));
        assert_eq!(res["ok"], true, "{res}");
        assert!(res["k1"].is_string());
        assert_eq!(h.asked, vec![(GatedCmd::ExportSecret, id.clone())]);
        // Nothing is granted until the reply is handed over (#137): the
        // secret exists, the caller does not have it yet.
        assert!(h.grant.is_empty(), "the export granted before it was delivered");
        assert!(h.deliver(), "delivering the reply is what arms the grant");

        // The other half of the same collect: no second card.
        let res = h.run(&format!(r#"{{"cmd":"mark_spent","id":"{id}"}}"#));
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(
            h.asked,
            vec![(GatedCmd::ExportSecret, id.clone())],
            "the spend mark asked again"
        );
        assert!(h.grant.is_empty(), "the grant outlived its one use");
        let list = h.run(r#"{"cmd":"list_notes"}"#);
        assert_eq!(list["notes"][0]["state"], "spent");
    }

    // ---- #137: the grant starts when the reply is handed over ----
    //
    // The premise #129 rests on is that the mint has already burned the note
    // by the time the spend mark runs. That is true only if the caller
    // actually received the ck1. Minting inside the dispatch left a live,
    // card-free write-off for a note whose secret was generated and then lost
    // in transit, and mark_spent takes a note out of exportable state for
    // good. So the export arm only records what a delivered reply is worth.

    #[test]
    fn an_export_grants_nothing_until_its_reply_is_handed_over() {
        let mut h = Harness::new();
        let id = h.confirmed_note();
        let res = h.run(&format!(r#"{{"cmd":"export_secret","id":"{id}"}}"#));
        assert_eq!(res["ok"], true, "{res}");
        assert!(res["k1"].is_string(), "the secret was generated");

        // Generated, but not granted. Nothing can be spent against this.
        assert!(h.grant.is_empty(), "a grant existed before the reply went out");
        assert!(h.grant.has_earned(), "nothing was recorded for the handover");
        assert!(
            !h.grant.take(&id, h.client, h.now),
            "an earned-but-undelivered export answered a spend mark"
        );
    }

    #[test]
    fn a_lost_reply_leaves_no_grant_at_all() {
        // The failure this exists for: the secret is released, the reply
        // never reaches the caller, and a spend mark arrives anyway. It must
        // raise its own card, because the owner is the only one who knows
        // whether that note was ever collected.
        let mut h = Harness::new();
        let id = h.confirmed_note();
        assert_eq!(h.run(&format!(r#"{{"cmd":"export_secret","id":"{id}"}}"#))["ok"], true);
        h.lose_reply();
        h.asked.clear();

        let res = h.run(&format!(r#"{{"cmd":"mark_spent","id":"{id}"}}"#));
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(
            h.asked,
            vec![(GatedCmd::MarkSpent, id.clone())],
            "a lost export reply bought a card-free write-off"
        );
    }

    #[test]
    fn a_reply_that_is_never_delivered_cannot_be_armed_later() {
        // A held reply that expires, is dropped for a revoked client, or is
        // lost to a reboot is dropped along with what it earned. There is no
        // way back to it.
        let mut h = Harness::new();
        let id = h.confirmed_note();
        assert_eq!(h.run(&format!(r#"{{"cmd":"export_secret","id":"{id}"}}"#))["ok"], true);
        h.lose_reply();
        assert!(!h.grant.has_earned());
        assert!(!h.deliver(), "a dropped reply armed a grant anyway");
        assert!(h.grant.is_empty());
    }

    #[test]
    fn the_window_is_measured_from_the_handover_not_the_dispatch() {
        // A reply held across a reconnect (#82) can wait up to a minute. If
        // the window still ran from the dispatch, a slow flush would eat most
        // of it and the caller would be handed a secret it had no time to
        // spend against.
        let held_for = 55;
        let mut h = Harness::new();
        let id = h.confirmed_note();
        let dispatched = h.now;
        assert_eq!(h.run(&format!(r#"{{"cmd":"export_secret","id":"{id}"}}"#))["ok"], true);

        // The outbox finally gets a session.
        h.now = dispatched + held_for;
        assert!(h.deliver());
        h.asked.clear();

        // A full window from the handover, not what was left of one from the
        // dispatch.
        h.now = dispatched + held_for + SPEND_GRANT_WINDOW_SECS;
        let res = h.run(&format!(r#"{{"cmd":"mark_spent","id":"{id}"}}"#));
        assert_eq!(res["ok"], true, "{res}");
        assert!(
            h.asked.is_empty(),
            "the window was measured from the dispatch: {:?}",
            h.asked
        );

        // And it is still a window, not an open door.
        let mut h = Harness::new();
        let id = h.confirmed_note();
        let dispatched = h.now;
        assert_eq!(h.run(&format!(r#"{{"cmd":"export_secret","id":"{id}"}}"#))["ok"], true);
        h.now = dispatched + held_for;
        assert!(h.deliver());
        h.asked.clear();
        h.now = dispatched + held_for + SPEND_GRANT_WINDOW_SECS + 1;
        assert_eq!(h.run(&format!(r#"{{"cmd":"mark_spent","id":"{id}"}}"#))["ok"], true);
        assert_eq!(h.asked, vec![(GatedCmd::MarkSpent, id.clone())]);
    }

    #[test]
    fn a_second_export_before_the_first_is_claimed_costs_a_card_never_a_grant() {
        // One pending slot. A surface that dispatched twice without claiming
        // in between loses the first, which is a card the owner has to give.
        // What it must never do is arm the wrong note.
        let mut h = Harness::new();
        let a = h.confirmed_note();
        let b = h.confirmed_note();
        assert_eq!(h.run(&format!(r#"{{"cmd":"export_secret","id":"{a}"}}"#))["ok"], true);
        assert_eq!(h.run(&format!(r#"{{"cmd":"export_secret","id":"{b}"}}"#))["ok"], true);
        assert!(h.deliver());
        assert_eq!(h.grant.len(), 1, "two grants from one claim");
        h.asked.clear();

        // b's reply is the one that was claimed, so b's write-off is free...
        assert_eq!(h.run(&format!(r#"{{"cmd":"mark_spent","id":"{b}"}}"#))["ok"], true);
        assert!(h.asked.is_empty(), "{:?}", h.asked);
        // ...and a's is not.
        assert_eq!(h.run(&format!(r#"{{"cmd":"mark_spent","id":"{a}"}}"#))["ok"], true);
        assert_eq!(h.asked, vec![(GatedCmd::MarkSpent, a.clone())]);
    }

    #[test]
    fn claiming_is_single_shot() {
        // The publishing surface takes what a dispatch earned and holds it.
        // A second claim must find nothing, or a retry loop could arm the
        // same export twice, which is a second window on one hold.
        let mut h = Harness::new();
        let id = h.confirmed_note();
        assert_eq!(h.run(&format!(r#"{{"cmd":"export_secret","id":"{id}"}}"#))["ok"], true);
        let first = h.grant.take_earned().expect("the export earned one");
        assert_eq!(first.id, id);
        assert_eq!(first.client, h.client);
        assert!(h.grant.take_earned().is_none(), "claimed twice");
    }

    #[test]
    fn an_earned_export_is_dropped_by_a_clear() {
        // clear() is for a caller that has just changed what "this client"
        // means. Something waiting to be armed is exactly as stale as a live
        // grant at that moment.
        let mut h = Harness::new();
        let id = h.confirmed_note();
        assert_eq!(h.run(&format!(r#"{{"cmd":"export_secret","id":"{id}"}}"#))["ok"], true);
        assert!(h.grant.has_earned());
        h.grant.clear();
        assert!(!h.grant.has_earned());
        assert!(!h.deliver());
    }

    #[test]
    fn a_spend_mark_with_no_grant_asks_exactly_as_before() {
        let mut h = Harness::new();
        let id = h.confirmed_note();
        h.asked.clear();
        let res = h.run(&format!(r#"{{"cmd":"mark_spent","id":"{id}"}}"#));
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(h.asked, vec![(GatedCmd::MarkSpent, id.clone())]);
    }

    #[test]
    fn the_grant_is_spent_by_the_attempt_not_by_its_success() {
        // Single use, and single use counts FAILURES. A grant left behind by
        // a spend mark that errored would let a client retry its way to a
        // free second write-off long after the owner stopped watching.
        let mut h = Harness::new();
        let id = h.confirmed_note();
        assert_eq!(h.export_and_deliver(&id)["ok"], true);
        h.asked.clear();

        h.note_write_ok = false;
        let res = h.run(&format!(r#"{{"cmd":"mark_spent","id":"{id}"}}"#));
        assert_eq!(res["error"], "storage_full", "{res}");
        assert!(h.asked.is_empty(), "a granted spend mark must not ask");
        assert!(h.grant.is_empty(), "a failed attempt still spends the grant");

        h.note_write_ok = true;
        let res = h.run(&format!(r#"{{"cmd":"mark_spent","id":"{id}"}}"#));
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(h.asked, vec![(GatedCmd::MarkSpent, id.clone())]);
    }

    #[test]
    fn a_grant_never_covers_another_note() {
        let mut h = Harness::new();
        let a = h.confirmed_note();
        let b = h.confirmed_note();
        assert_eq!(h.export_and_deliver(&a)["ok"], true);
        h.asked.clear();

        let res = h.run(&format!(r#"{{"cmd":"mark_spent","id":"{b}"}}"#));
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(h.asked, vec![(GatedCmd::MarkSpent, b.clone())]);
        // ...and b's card did not eat a's grant: that was not the attempt it
        // was minted for.
        let res = h.run(&format!(r#"{{"cmd":"mark_spent","id":"{a}"}}"#));
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(h.asked.len(), 1, "a's spend mark asked: {:?}", h.asked);
    }

    #[test]
    fn a_grant_never_crosses_to_another_client() {
        // The hold proves a human was present for THAT client's request. A
        // second client riding it would be a card answered on its behalf.
        for other in [GrantClient::Relay([0xc2; 32]), GrantClient::Cable] {
            let mut h = Harness::new();
            let id = h.confirmed_note();
            assert_eq!(h.export_and_deliver(&id)["ok"], true);
            h.asked.clear();
            h.client = other;
            let res = h.run(&format!(r#"{{"cmd":"mark_spent","id":"{id}"}}"#));
            assert_eq!(res["ok"], true, "{res}");
            assert_eq!(h.asked, vec![(GatedCmd::MarkSpent, id.clone())], "{other:?}");
        }

        // And the other way round: a cable hold is not a relay client's.
        let mut h = Harness::new();
        h.client = GrantClient::Cable;
        let id = h.confirmed_note();
        assert_eq!(h.export_and_deliver(&id)["ok"], true);
        h.asked.clear();
        h.client = GrantClient::Relay([0xc1; 32]);
        let res = h.run(&format!(r#"{{"cmd":"mark_spent","id":"{id}"}}"#));
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(h.asked, vec![(GatedCmd::MarkSpent, id.clone())]);
    }

    #[test]
    fn a_grant_expires_and_the_card_comes_back() {
        let mut h = Harness::new();
        let id = h.confirmed_note();
        let at = h.now;
        assert_eq!(h.export_and_deliver(&id)["ok"], true);
        h.asked.clear();
        h.now = at + SPEND_GRANT_WINDOW_SECS + 1;
        let res = h.run(&format!(r#"{{"cmd":"mark_spent","id":"{id}"}}"#));
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(h.asked, vec![(GatedCmd::MarkSpent, id.clone())]);

        // The last second inside the window is still inside it.
        let mut h = Harness::new();
        let id = h.confirmed_note();
        let at = h.now;
        assert_eq!(h.export_and_deliver(&id)["ok"], true);
        h.asked.clear();
        h.now = at + SPEND_GRANT_WINDOW_SECS;
        let res = h.run(&format!(r#"{{"cmd":"mark_spent","id":"{id}"}}"#));
        assert_eq!(res["ok"], true, "{res}");
        assert!(h.asked.is_empty(), "asked inside the window: {:?}", h.asked);
    }

    #[test]
    fn a_reboot_between_the_two_halves_brings_the_card_back() {
        // Grants are RAM only and never NVS. A board that came back up has
        // no memory of the hold, and must not behave as though it did.
        let mut h = Harness::new();
        let id = h.confirmed_note();
        assert_eq!(h.export_and_deliver(&id)["ok"], true);
        assert_eq!(h.grant.len(), 1, "the delivered export earned a grant");
        h.reboot();
        h.asked.clear();
        let res = h.run(&format!(r#"{{"cmd":"mark_spent","id":"{id}"}}"#));
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(h.asked, vec![(GatedCmd::MarkSpent, id.clone())]);
    }

    #[test]
    fn an_export_that_was_not_approved_grants_nothing() {
        for answer in [Approval::Declined, Approval::TimedOut, Approval::Unavailable] {
            let mut h = Harness::new();
            let id = h.confirmed_note();
            h.answer = answer;
            let res = h.run(&format!(r#"{{"cmd":"export_secret","id":"{id}"}}"#));
            assert_eq!(res["ok"], false, "{res}");
            assert!(h.grant.is_empty(), "{answer:?} left a grant");
            assert!(!h.grant.has_earned(), "{answer:?} left something to arm");
            assert!(!h.deliver(), "{answer:?} armed a grant on delivery");

            h.answer = Approval::Approved;
            h.asked.clear();
            let res = h.run(&format!(r#"{{"cmd":"mark_spent","id":"{id}"}}"#));
            assert_eq!(res["ok"], true, "{res}");
            assert_eq!(h.asked, vec![(GatedCmd::MarkSpent, id.clone())], "{answer:?}");
        }
    }

    #[test]
    fn a_grant_covers_the_spend_mark_and_no_other_command() {
        // Forge a live grant against a note in each command's required state:
        // it must still raise that command's own card, and still be there
        // afterwards. A grant that widened to `discard`, `send` or `delete`
        // would answer a question the owner was never shown.
        let mut h = Harness::new();
        let pending = h.run(r#"{"cmd":"new_secret"}"#)["id"].as_str().unwrap().to_string();
        h.grant.grant(&pending, h.client, h.now);
        h.asked.clear();
        assert_eq!(h.run(&format!(r#"{{"cmd":"discard","id":"{pending}"}}"#))["ok"], true);
        assert_eq!(h.asked, vec![(GatedCmd::Discard, pending.clone())]);
        assert_eq!(h.grant.len(), 1, "discard spent the grant");

        let mut h = Harness::new();
        let id = h.confirmed_note();
        h.grant.grant(&id, h.client, h.now);
        h.asked.clear();
        let bob = "bb".repeat(32);
        let res = h.run(&format!(r#"{{"cmd":"send","id":"{id}","to":"{bob}"}}"#));
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(h.asked, vec![(GatedCmd::Send, id.clone())]);
        assert_eq!(h.grant.len(), 1, "send spent the grant");

        let mut h = Harness::new();
        let id = h.confirmed_note();
        h.grant.grant(&id, h.client, h.now);
        h.asked.clear();
        let res = h.run(&format!(r#"{{"cmd":"rename","id":"{id}","label":"x"}}"#));
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(h.asked, vec![(GatedCmd::Rename, id.clone())]);
        assert_eq!(h.grant.len(), 1, "rename spent the grant");

        let mut h = Harness::new();
        let id = h.confirmed_note();
        assert_eq!(h.run(&format!(r#"{{"cmd":"mark_spent","id":"{id}"}}"#))["ok"], true);
        h.grant.grant(&id, h.client, h.now);
        h.asked.clear();
        let res = h.run(&format!(r#"{{"cmd":"delete","id":"{id}"}}"#));
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(h.asked, vec![(GatedCmd::Delete, id.clone())]);
        assert_eq!(h.grant.len(), 1, "delete spent the grant");
    }

    #[test]
    fn every_note_in_a_batch_release_leaves_its_own_grant() {
        // A wallet collecting several notes fires the exports together, which
        // is what lets ONE card answer them all. Each leaves its own grant, so
        // the write-offs that follow cost no second hold.
        let mut h = Harness::new();
        let mut ids = Vec::new();
        for _ in 0..MAX_SPEND_GRANTS {
            ids.push(h.confirmed_note());
        }
        // One card answered them all, and each reply is handed over in turn,
        // the way the relay path publishes a batch.
        for id in &ids {
            let res = h.run(&format!(r#"{{"cmd":"export_secret","id":"{id}"}}"#));
            assert_eq!(res["ok"], true, "{res}");
            assert!(h.deliver(), "each delivered reply arms its own grant");
        }
        assert_eq!(h.grant.len(), MAX_SPEND_GRANTS);
        h.asked.clear();
        for id in &ids {
            let res = h.run(&format!(r#"{{"cmd":"mark_spent","id":"{id}"}}"#));
            assert_eq!(res["ok"], true, "{res}");
        }
        assert!(h.asked.is_empty(), "a batch collect asked again: {:?}", h.asked);
        assert!(h.grant.is_empty());
    }

    #[test]
    fn the_grant_table_is_bounded_and_a_re_export_replaces_rather_than_stacks() {
        let client = GrantClient::Cable;
        let mut g = SpendGrant::new();
        for i in 0..=MAX_SPEND_GRANTS {
            g.grant(&format!("note{i}"), client, 10);
        }
        assert_eq!(g.len(), MAX_SPEND_GRANTS);
        assert!(!g.take("note0", client, 10), "the oldest should have been evicted");
        assert!(g.take(&format!("note{MAX_SPEND_GRANTS}"), client, 10));

        let mut g = SpendGrant::new();
        g.grant("a1b2c3d4", client, 10);
        g.grant("a1b2c3d4", client, 20);
        assert_eq!(g.len(), 1, "one note behind two grants");
        assert!(g.take("a1b2c3d4", client, 20));
        assert!(!g.take("a1b2c3d4", client, 20));
    }

    #[test]
    fn send_seals_on_device_once_and_records_the_recipient() {
        let mut h = Harness::new();
        let id = h.confirmed_note();
        let bob = "bb".repeat(32);
        let res = h.run(&format!(r#"{{"cmd":"send","id":"{id}","to":"{bob}"}}"#));
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(res["event"]["kind"], 1059);
        // The secret went to the wrap hook and nowhere in the response.
        assert_eq!(h.wrapped.len(), 1);
        assert_eq!(h.wrapped[0].1, [0xbb; 32]);
        assert!(res.get("k1").is_none());
        assert_eq!(h.asked, vec![(GatedCmd::Send, id.clone())]);
        // Listed as sent, still confirmed on the wire.
        let list = h.run(r#"{"cmd":"list_notes"}"#);
        assert_eq!(list["notes"][0]["state"], "confirmed");
        assert_eq!(list["notes"][0]["sent_to"], bob);
        // A second send never reaches the owner.
        let res = h.run(&format!(r#"{{"cmd":"send","id":"{id}","to":"{bob}"}}"#));
        assert_eq!(res["error"], "invalid_state");
        assert_eq!(h.asked.len(), 1);
        assert_eq!(h.wrapped.len(), 1);
        // Unsend path: export still works (gated) so the owner's wallet can
        // rotate the note out from under an unclaimed wrap.
        let res = h.run(&format!(r#"{{"cmd":"export_secret","id":"{id}"}}"#));
        assert_eq!(res["ok"], true);
    }

    #[test]
    fn send_validates_before_prompting_and_needs_a_surface_that_can_seal() {
        let mut h = Harness::new();
        let id = h.confirmed_note();
        for bad in [
            format!(r#"{{"cmd":"send","id":"{id}"}}"#),
            format!(r#"{{"cmd":"send","id":"{id}","to":"abc"}}"#),
            format!(r#"{{"cmd":"send","id":"{id}","to":"{}"}}"#, "zz".repeat(32)),
        ] {
            assert_eq!(h.run(&bad)["error"], "bad_request", "{bad}");
        }
        let res = h.run(&format!(r#"{{"cmd":"send","id":"deadbeef","to":"{}"}}"#, "bb".repeat(32)));
        assert_eq!(res["error"], "not_found");
        // Pending note: state error, no prompt.
        let pending = h.run(r#"{"cmd":"new_secret"}"#)["id"].as_str().unwrap().to_string();
        let res = h.run(&format!(r#"{{"cmd":"send","id":"{pending}","to":"{}"}}"#, "bb".repeat(32)));
        assert_eq!(res["error"], "invalid_state");
        assert!(h.asked.is_empty());
        // Declined: nothing sealed, nothing marked.
        h.answer = Approval::Declined;
        let res = h.run(&format!(r#"{{"cmd":"send","id":"{id}","to":"{}"}}"#, "bb".repeat(32)));
        assert_eq!(res["error"], "user_declined");
        assert!(h.wrapped.is_empty());
        assert!(h.run(r#"{"cmd":"list_notes"}"#)["notes"][0].get("sent_to").is_none());
        // No wrap hook (direct USB): refused before the owner is asked.
        h.answer = Approval::Approved;
        h.can_wrap = false;
        let res = h.run(&format!(r#"{{"cmd":"send","id":"{id}","to":"{}"}}"#, "bb".repeat(32)));
        assert_eq!(res["error"], "bad_request");
        assert_eq!(h.asked.len(), 1);
    }

    #[test]
    fn received_notes_list_their_sender_and_count() {
        let mut h = Harness::new();
        let mut rng = |buf: &mut [u8]| buf.fill(9);
        h.store
            .receive(&mut h.storage, &mut rng, &[5u8; SECRET_LEN], None, "mint.example/w", 3_000, "", &[0xaa; 32], 1, false)
            .unwrap();
        let list = h.run(r#"{"cmd":"list_notes"}"#);
        assert_eq!(list["notes"][0]["state"], "confirmed");
        assert_eq!(list["notes"][0]["from"], "aa".repeat(32));
        assert!(list["notes"][0].get("sent_to").is_none());
        assert_eq!(h.run(r#"{"cmd":"get_info"}"#)["received_count"], 1);
        let id = list["notes"][0]["id"].as_str().unwrap().to_string();
        // Forwarding a received note is refused without a prompt.
        let res = h.run(&format!(r#"{{"cmd":"send","id":"{id}","to":"{}"}}"#, "bb".repeat(32)));
        assert_eq!(res["error"], "invalid_state");
        assert!(h.asked.is_empty());
    }

    #[test]
    fn malformed_input_is_answered_not_dropped() {
        let mut h = Harness::new();
        for msg in [
            "not json",
            "{}",
            r#"{"cmd":"frobnicate"}"#,
            r#"{"cmd":"confirm","id":"x"}"#,
            r#"{"cmd":"new_secret","parent_ids":[7]}"#,
        ] {
            let res = h.run(msg);
            assert_eq!(res["ok"], false, "{msg}");
            assert_eq!(res["error"], "bad_request", "{msg}");
        }
    }

    #[test]
    fn trusting_a_sender_is_gated_once_and_persisted() {
        let mut h = Harness::new();
        let mint = "ab".repeat(32);
        let res = h.run(&format!(r#"{{"cmd":"trust","pubkey":"{mint}"}}"#));
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(res["changed"], true);
        assert_eq!(h.trust_asked.len(), 1, "one hold to trust");
        assert!(h.trust.contains(&[0xab; 32]));
        assert_eq!(h.storage.trust.as_deref(), Some(h.trust.encode().as_slice()));

        // Again: already trusted, no second hold.
        let res = h.run(&format!(r#"{{"cmd":"trust","pubkey":"{mint}"}}"#));
        assert_eq!(res["changed"], false);
        assert_eq!(h.trust_asked.len(), 1);

        let res = h.run(r#"{"cmd":"list_trusted"}"#);
        assert_eq!(res["trusted"], serde_json::json!([mint]));
        let info = h.run(r#"{"cmd":"get_info"}"#);
        assert_eq!(info["trusted_count"], 1);

        // Withdrawing trust needs no hold.
        let res = h.run(&format!(r#"{{"cmd":"trust","pubkey":"{mint}","remove":true}}"#));
        assert_eq!(res["ok"], true);
        assert_eq!(res["changed"], true);
        assert!(h.trust.is_empty());
        assert_eq!(h.trust_asked.len(), 1);
    }

    #[test]
    fn trust_refuses_a_bad_key_a_declined_hold_and_a_full_list() {
        let mut h = Harness::new();
        assert_eq!(h.run(r#"{"cmd":"trust","pubkey":"abc"}"#)["error"], "bad_request");
        assert_eq!(h.run(r#"{"cmd":"trust"}"#)["error"], "bad_request");
        assert!(h.trust_asked.is_empty(), "nothing askable was asked");

        h.answer = Approval::Declined;
        let res = h.run(&format!(r#"{{"cmd":"trust","pubkey":"{}"}}"#, "cd".repeat(32)));
        assert_eq!(res["error"], "user_declined");
        assert!(h.trust.is_empty());
        assert!(h.storage.trust.is_none(), "a refusal writes nothing");

        h.answer = Approval::Approved;
        for n in 0..crate::trust::MAX_TRUSTED as u8 {
            let res = h.run(&format!(r#"{{"cmd":"trust","pubkey":"{}"}}"#, format!("{n:02x}").repeat(32)));
            assert_eq!(res["ok"], true, "{res}");
        }
        let res = h.run(&format!(r#"{{"cmd":"trust","pubkey":"{}"}}"#, "ff".repeat(32)));
        assert_eq!(res["error"], "bad_request");
        assert_eq!(res["message"], "trust list full");
        // The declined one above, plus the eight that filled it; not the ninth.
        assert_eq!(h.trust_asked.len(), 1 + crate::trust::MAX_TRUSTED, "a full list is refused before the hold");
    }

    #[test]
    fn a_trust_that_cannot_be_persisted_is_not_trusted() {
        let mut h = Harness::new();
        h.persist_ok = false;
        let res = h.run(&format!(r#"{{"cmd":"trust","pubkey":"{}"}}"#, "ee".repeat(32)));
        assert_eq!(res["error"], "storage_full");
        assert!(h.trust.is_empty(), "an unpersisted trust would vanish at reboot and mislead until then");
    }

    #[test]
    fn trust_methods_map_onto_the_wire_commands() {
        let cmd = note_cmd_for_method("heartwood_note_trust", &[serde_json::json!({"pubkey": "ab"})]).unwrap();
        assert_eq!(cmd["cmd"], "trust");
        assert_eq!(cmd["pubkey"], "ab");
        assert_eq!(note_cmd_for_method("heartwood_note_trusted", &[]).unwrap()["cmd"], "list_trusted");
        assert!(NOTE_METHODS.contains(&"heartwood_note_trust"));
        assert!(NOTE_METHODS.contains(&"heartwood_note_trusted"));
    }

    #[test]
    fn a_batch_card_names_the_count_total_and_mint() {
        let notes = [
            BatchNote { amount_msat: 12_000, host: "mint.forgesworn.dev" },
            BatchNote { amount_msat: 104_000, host: "mint.forgesworn.dev" },
            BatchNote { amount_msat: 994_000, host: "mint.forgesworn.dev" },
        ];
        let (head, title) = batch_card("RELEASE NOTE", &notes, None);
        assert_eq!(head, "RELEASE 3 NOTES");
        assert_eq!(title, "1 110 sats @ mint.forgesworn.dev");
        let (head, title) = batch_card("SPEND NOTE", &notes[..2], None);
        assert_eq!(head, "SPEND 2 NOTES");
        assert_eq!(title, "116 sats @ mint.forgesworn.dev");
    }

    #[test]
    fn a_batch_across_mints_says_how_many_mints() {
        let notes = [
            BatchNote { amount_msat: 50_000, host: "a.example" },
            BatchNote { amount_msat: 50_000, host: "b.example" },
            BatchNote { amount_msat: 1_000, host: "a.example" },
        ];
        let (_, title) = batch_card("RELEASE NOTE", &notes, None);
        assert_eq!(title, "101 sats @ 2 mints");
    }

    #[test]
    fn a_batch_send_names_the_recipient_once() {
        let to = "ab".repeat(32);
        let notes = [
            BatchNote { amount_msat: 5_000, host: "a.example" },
            BatchNote { amount_msat: 5_000, host: "a.example" },
        ];
        let (head, title) = batch_card("SEND NOTE", &notes, Some(&to));
        assert_eq!(head, "SEND 2 NOTES");
        assert_eq!(title, "10 sats @ a.example\nto abababab..abababab");
        let (_, title) = batch_card("SEND NOTE", &notes, Some("junk"));
        assert!(title.ends_with("\nto ?"));
    }

    #[test]
    fn a_batch_of_sub_sat_notes_is_not_rounded_to_nothing() {
        let notes = [
            BatchNote { amount_msat: 1_999, host: "a.example" },
            BatchNote { amount_msat: 1_999, host: "a.example" },
            BatchNote { amount_msat: 1_999, host: "a.example" },
        ];
        let (_, title) = batch_card("RELEASE NOTE", &notes, None);
        // Dividing each note by 1000 first and adding those would have said
        // "3 sats" for 5 997 msat, and "0 sats" for any note under one sat.
        assert_eq!(title, "5 997 msat @ a.example");
    }

    #[test]
    fn a_batch_with_an_unknown_note_still_counts_it() {
        // The total can under-state (an unknown amount adds nothing) but the
        // count never does: the owner is told how many holds this one is.
        let notes = [
            BatchNote { amount_msat: 7_000, host: "a.example" },
            BatchNote { amount_msat: 0, host: "" },
        ];
        let (head, title) = batch_card("DISCARD NOTE", &notes, None);
        assert_eq!(head, "DISCARD 2 NOTES");
        assert_eq!(title, "7 sats @ a.example");
    }

    // ---- LUD-26 shares and key notes ----

    const LA: u32 = crate::cash_key::PURPOSE_LIGHTNING_ADDRESS;

    fn share_cx1(identity: &[u8; 32], host: &str, share: u32) -> String {
        crate::cash_key::share_cx1_of(&crate::cash_key::share_node(identity, host, share).unwrap()).unwrap()
    }

    fn legacy_cx1(kind: crate::cash_key::BranchKind) -> String {
        crate::cash_key::cx1_of(&crate::cash_key::legacy_branch(&[7u8; 32], "moneyer.dev", kind).unwrap()).unwrap()
    }

    /// Note `index` of `share` for the harness identity.
    fn share_key(share: u32, index: u32) -> crate::cash_key::ClaimedKey {
        crate::cash_key::claim_note_key(&[7u8; 32], "moneyer.dev", index, None, Some(share), LA).unwrap()
    }

    #[test]
    fn cash_address_hands_out_the_share_it_is_asked_for() {
        let mut h = Harness::new();
        for share in [0, 4, crate::cash_key::SHARE_LIMIT - 1] {
            let res = h.run(&format!(r#"{{"cmd":"cash_address","host":"moneyer.dev","share":{share}}}"#));
            assert_eq!(res["ok"], true, "{res}");
            assert_eq!(res["cx1"], share_cx1(&[7u8; 32], "moneyer.dev", share));
            assert_eq!(res["cx1"].as_str().unwrap().len(), 113);
            assert_eq!(res["share"], json!(share));
            assert_eq!(res["pubkey"], hex_encode(&crate::derive::public_key_xonly(&[7u8; 32]).unwrap()));
        }
        // the port is in the host and not in the share
        let res = h.run(r#"{"cmd":"cash_address","host":"127.0.0.1:8899","share":0}"#);
        assert_eq!(res["cx1"], json!(share_cx1(&[7u8; 32], "127.0.0.1", 0)));
        // it spends nothing, so nobody was asked
        assert!(h.asked.is_empty() && h.proof_asked.is_empty());

        // An old host's request names no share: never the whole branch.
        let res = h.run(r#"{"cmd":"cash_address","host":"moneyer.dev"}"#);
        assert_eq!(res["error"], "bad_request");
        assert!(res.get("cx1").is_none());
        for bad in [r#""share":20"#, r#""share":-1"#, r#""share":"0""#, r#""share":2147483648"#, r#""share":1.5"#] {
            let res = h.run(&format!(r#"{{"cmd":"cash_address","host":"moneyer.dev",{bad}}}"#));
            assert_eq!(res["error"], "bad_request", "{bad}");
        }
        for bad in ["", "Moneyer.dev", "moneyer.dev/w", "https://moneyer.dev"] {
            let res = h.run(&format!(r#"{{"cmd":"cash_address","host":"{bad}","share":0}}"#));
            assert_eq!(res["error"], "bad_request", "{bad}");
        }
        h.identity = None;
        let res = h.run(r#"{"cmd":"cash_address","host":"moneyer.dev","share":0}"#);
        assert_eq!(res["error"], "bad_request");
    }

    fn claim(p: Option<&[u8; 32]>, index: u32, extra: &str) -> String {
        let p = p.map(|p| format!(r#","p":"{}""#, crate::encoding::encode_cp1(p))).unwrap_or_default();
        format!(r#"{{"cmd":"claim_key_note","host":"moneyer.dev/w","index":{index},"amount_msat":21000{p}{extra}}}"#)
    }

    #[test]
    fn a_claim_finds_a_share_note_and_says_which_share() {
        let mut h = Harness::new();
        let cs1 = "cs210n1f5txhr3ay38cty8zga95stka2t3q8exz6jzu4f7ewj9ryz62jz3rcww92gmwsqr78scv0sv37sf7627tkgl3xl9wvtn6gvhmcgsyypqqjyw5r9";
        let on_three = share_key(3, 7).pubkey;
        // found without a hint, and the certificate arrives as `c`
        let res = h.run(&claim(Some(&on_three), 7, &format!(r#","c":"{cs1}""#)));
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!(res["share"], 3);
        assert!(res.get("branch").is_none());
        assert_eq!(h.run(r#"{"cmd":"list_notes"}"#)["notes"][0]["sig"], cs1);
        // with a hint, right or wrong, the key decides
        let on_one = share_key(1, 2).pubkey;
        assert_eq!(h.run(&claim(Some(&on_one), 2, r#","share":1"#))["share"], 1);
        let on_two = share_key(2, 2).pubkey;
        assert_eq!(h.run(&claim(Some(&on_two), 2, r#","share":5"#))["share"], 2);
        // without a p, the share named is the one derived
        let res = h.run(&claim(None, 9, r#","share":6"#));
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!((res["share"].clone(), res["p"].clone()), (json!(6), json!(crate::encoding::encode_cp1(&share_key(6, 9).pubkey))));
        for bad in [r#","share":20"#, r#","share":-1"#, r#","share":"1""#] {
            assert_eq!(h.run(&claim(Some(&on_one), 2, bad))["error"], "bad_request", "{bad}");
        }
        // no p and no share: nothing to check a guess against
        assert_eq!(h.run(&claim(None, 9, ""))["error"], "bad_request");
    }

    #[test]
    fn a_claim_still_finds_notes_on_the_legacy_branches() {
        use crate::cash_key::{legacy_branch, note_pubkey, note_secret_key, pre_purpose_note_secret_key, BranchKind};
        let mut h = Harness::new();
        for (kind, index) in [(BranchKind::Legacy, 3), (BranchKind::Superseded, 4)] {
            let node = legacy_branch(&[7u8; 32], "moneyer.dev", kind).unwrap();
            let paid = note_pubkey(&note_secret_key(&node, LA, index).unwrap()).unwrap();
            let res = h.run(&claim(Some(&paid), index, ""));
            assert_eq!(res["ok"], true, "{res}");
            assert_eq!(res["branch"], kind.as_str());
            assert!(res.get("share").is_none());
            let pre = note_pubkey(&pre_purpose_note_secret_key(&node, index + 10).unwrap()).unwrap();
            assert_eq!(h.run(&claim(Some(&pre), index + 10, ""))["branch"], kind.as_str());
        }
        // a wallet-purpose key on a legacy branch is found only where named
        let node = legacy_branch(&[7u8; 32], "moneyer.dev", BranchKind::Legacy).unwrap();
        let wallet = note_pubkey(&note_secret_key(&node, crate::cash_key::PURPOSE_WALLET, 5).unwrap()).unwrap();
        assert_eq!(h.run(&claim(Some(&wallet), 5, ""))["error"], "bad_request");
        assert_eq!(h.run(&claim(Some(&wallet), 5, r#","purpose":0"#))["ok"], true);
        for bad in [r#","purpose":-1"#, r#","purpose":4294967296"#, r#","purpose":"2""#] {
            assert_eq!(h.run(&claim(Some(&wallet), 5, bad))["error"], "bad_request", "{bad}");
        }
        // and a legacy index past 2^31 is still a legacy key
        let high = note_pubkey(&note_secret_key(&node, LA, u32::MAX).unwrap()).unwrap();
        assert_eq!(h.run(&claim(Some(&high), u32::MAX, ""))["branch"], "legacy");
    }

    #[test]
    fn a_claimed_key_note_lists_its_key_and_exports_its_ck1() {
        let mut h = Harness::new();
        let key = share_key(0, 12);
        let cp1 = crate::encoding::encode_cp1(&key.pubkey);
        let certificate = crate::encoding::TIMED_CS1_VECTOR;
        let res = h.run(&claim(Some(&key.pubkey), 12, &format!(r#","c":"{certificate}""#)));
        assert_eq!(res["ok"], true, "{res}");
        assert_eq!((res["created"].clone(), res["p"].clone()), (json!(true), json!(cp1)));
        let id = res["id"].as_str().unwrap().to_string();
        // claimed again, it is the same note
        assert_eq!(h.run(&claim(Some(&key.pubkey), 12, ""))["id"], id.as_str());

        let listed = h.run(r#"{"cmd":"list_notes"}"#);
        let note = &listed["notes"][0];
        assert_eq!((note["p"].clone(), note["index"].clone()), (json!(cp1), json!(12)));
        assert_eq!(note["state"], "confirmed");
        assert_eq!(note["sig"], certificate);
        assert!(note.get("from").is_none());

        let res = h.run(&format!(r#"{{"cmd":"export_secret","id":"{id}"}}"#));
        let k1 = res["k1"].as_str().unwrap();
        assert!(k1.starts_with("ck1"), "{k1}");
        assert_eq!(k1, crate::cash_key::ck1_of(&key.secret, "moneyer.dev/w").unwrap());
        assert!(!k1.contains(&hex_encode(key.secret.as_ref())));
        assert_eq!(h.asked, vec![(GatedCmd::ExportSecret, id.clone())]);

        // and it is never sealed into a wrap as though its key were a k1
        let res = h.run(&format!(r#"{{"cmd":"send","id":"{id}","to":"{}"}}"#, "bb".repeat(32)));
        assert_eq!(res["error"], "invalid_state");
        assert!(h.wrapped.is_empty());
    }

    #[test]
    fn a_claim_for_a_key_this_device_would_not_derive_is_refused() {
        let mut h = Harness::new();
        let cp1 = crate::encoding::encode_cp1(&share_key(0, 12).pubkey);
        for (index, host) in [(13, "moneyer.dev/w"), (12, "mint.example/w")] {
            let res = h.run(&format!(
                r#"{{"cmd":"claim_key_note","host":"{host}","index":{index},"amount_msat":1000,"p":"{cp1}"}}"#
            ));
            assert_eq!(res["error"], "bad_request", "{host} {index}");
        }
        for bad in [
            r#"{"cmd":"claim_key_note","host":"moneyer.dev/w","index":4294967296,"amount_msat":1000,"share":0}"#,
            r#"{"cmd":"claim_key_note","host":"moneyer.dev/w","index":1,"amount_msat":1000,"p":"cp1nope"}"#,
            r#"{"cmd":"claim_key_note","host":"moneyer.dev/w","index":1,"amount_msat":1000,"sig":"CS1"}"#,
            r#"{"cmd":"claim_key_note","host":"Moneyer.dev/w","index":1,"amount_msat":1000,"share":0}"#,
            r#"{"cmd":"claim_key_note","host":"moneyer.dev/w","amount_msat":1000,"share":0}"#,
            // a mint host whose domain is empty or dotted, which no mint has
            r#"{"cmd":"claim_key_note","host":":8443/w","index":1,"amount_msat":1000,"share":0}"#,
            r#"{"cmd":"claim_key_note","host":"moneyer.dev./w","index":1,"amount_msat":1000,"share":0}"#,
            // a share note's index is below 2^31
            r#"{"cmd":"claim_key_note","host":"moneyer.dev/w","index":2147483648,"amount_msat":1000,"share":0}"#,
        ] {
            assert_eq!(h.run(bad)["error"], "bad_request", "{bad}");
        }
        assert_eq!(h.store.counts().0, 0);
        h.identity = None;
        let res = h.run(r#"{"cmd":"claim_key_note","host":"moneyer.dev/w","index":1,"amount_msat":1000,"share":0}"#);
        assert_eq!(res["error"], "bad_request");
    }

    #[test]
    fn the_key_note_methods_map_and_are_not_gated() {
        use crate::nip46::Nip46Method;
        assert_eq!(note_cmd_for_method("heartwood_note_address", &[]).unwrap()["cmd"], "cash_address");
        assert_eq!(note_cmd_for_method("heartwood_note_claim", &[]).unwrap()["cmd"], "claim_key_note");
        for method in ["heartwood_note_address", "heartwood_note_claim"] {
            assert!(NOTE_METHODS.contains(&method));
            let parsed = Nip46Method::from_str(method);
            assert_eq!(parsed.as_str(), method);
            assert!(!parsed.always_requires_button(), "{method}");
        }
    }

    // ---- LUD-26 address proofs ----

    fn proof_cmd(fields: &str) -> String {
        format!(r#"{{"cmd":"cash_address_proof","host":"moneyer.dev","name":"alice",{fields}}}"#)
    }

    fn register_cmd(share: u32) -> String {
        proof_cmd(&format!(r#""action":"register","share":{share},"cx1":"{}""#, share_cx1(&[7u8; 32], "moneyer.dev", share)))
    }

    fn update_cmd(share: u32, on_file: &str) -> String {
        proof_cmd(&format!(
            r#""action":"update","share":{share},"cx1":"{}","on_file":"{on_file}""#,
            share_cx1(&[7u8; 32], "moneyer.dev", share)
        ))
    }

    fn unregister_cmd(on_file: &str) -> String {
        proof_cmd(&format!(r#""action":"unregister","on_file":"{on_file}""#))
    }

    #[test]
    fn tagged_address_proof_requests_keep_the_same_approval_card() {
        let mut h = Harness::new();
        let share = share_cx1(&[7u8; 32], "moneyer.dev", 0);
        for cmd in [register_cmd(0), update_cmd(1, &share), unregister_cmd(&share)] {
            let legacy = h.run(&cmd);
            let mut request: Value = serde_json::from_str(&cmd).unwrap();
            request["proof_format"] = json!("tagged");
            let tagged = h.run(&request.to_string());
            assert_eq!(tagged["ok"], true, "{tagged}");
            assert_eq!(tagged["proof_format"], "tagged");
            assert_ne!(tagged["sig"], legacy["sig"]);
            assert_eq!(tagged["pubkey"], legacy["pubkey"]);
            if request["action"] == "update" {
                assert_ne!(tagged["newsig"], legacy["newsig"]);
                assert_eq!(tagged["newpubkey"], legacy["newpubkey"]);
            }
            let cards = &h.proof_asked[h.proof_asked.len() - 2..];
            assert_eq!(cards[0], cards[1]);
        }
        let mut request: Value = serde_json::from_str(&register_cmd(0)).unwrap();
        request["proof_format"] = json!("unknown");
        assert_eq!(h.run(&request.to_string())["error"], "bad_request");
        assert_eq!(h.proof_asked.len(), 6);
    }

    /// Check a proof reply against the proof made directly.
    fn signed_by(res: &Value, key: &str, action: crate::cash_key::AddressAction, cx1: Option<&str>, node: &crate::cash::CashNode) {
        let digest = crate::cash_key::address_proof_digest(action, "moneyer.dev", "alice", cx1).unwrap();
        let want = crate::cash_key::sign_address_proof(node, &digest).unwrap();
        assert_eq!(res[key], hex_encode(&want.signature), "{key}");
        let pubkey = if key == "sig" { "pubkey" } else { "newpubkey" };
        assert_eq!(res[pubkey], hex_encode(&want.pubkey), "{pubkey}");
    }

    #[test]
    fn a_register_proof_is_held_for_and_returns_only_the_signature() {
        use crate::cash_key::{share_node, AddressAction};
        let mut h = Harness::new();
        let res = h.run(&register_cmd(2));
        assert_eq!(res["ok"], true, "{res}");
        let cx1 = share_cx1(&[7u8; 32], "moneyer.dev", 2);
        let node = share_node(&[7u8; 32], "moneyer.dev", 2).unwrap();
        signed_by(&res, "sig", AddressAction::Register, Some(&cx1), &node);
        assert_eq!((res["share"].clone(), res["cx1"].clone()), (json!(2), json!(cx1)));
        // no echo of the request
        for echo in ["host", "domain", "name", "action", "signer"] {
            assert!(res.get(echo).is_none(), "{echo}");
        }
        assert!(res.get("newsig").is_none());
        // One card, naming the address, the action and the share.
        assert_eq!(h.proof_asked, vec![("ADDRESS PROOF", "alice@moneyer.dev\nregister, share 2".to_string())]);
        assert!(h.asked.is_empty() && h.trust_asked.is_empty() && h.cash_asked.is_empty());
        // Never the key: not the identity, not the share's.
        let text = res.to_string();
        for secret in [hex_encode(&node.private_key), hex_encode(&[7u8; 32])] {
            assert!(!text.contains(&secret));
        }
        // an uppercase cx1 is the same share, signed in lowercase
        let upper = proof_cmd(&format!(r#""action":"register","share":2,"cx1":"{}""#, cx1.to_ascii_uppercase()));
        let res = h.run(&upper);
        assert_eq!(res["cx1"], cx1.as_str());
        signed_by(&res, "sig", AddressAction::Register, Some(&cx1), &node);
    }

    #[test]
    fn a_share_named_for_old_keys_on_file_is_refused_before_the_card() {
        // a 64-byte cx1 is a whole branch, which has no share number
        use crate::cash_key::BranchKind;
        let mut h = Harness::new();
        for kind in [BranchKind::Legacy, BranchKind::Superseded] {
            let on_file = legacy_cx1(kind);
            let update = proof_cmd(&format!(
                r#""action":"update","share":1,"cx1":"{}","on_file":"{on_file}","on_file_share":0"#,
                share_cx1(&[7u8; 32], "moneyer.dev", 1)
            ));
            let unregister = proof_cmd(&format!(r#""action":"unregister","on_file":"{on_file}","on_file_share":0"#));
            for cmd in [update, unregister] {
                assert_eq!(h.run(&cmd)["error"], "bad_request", "{cmd}");
            }
        }
        assert!(h.proof_asked.is_empty());
    }

    #[test]
    fn an_update_off_old_keys_is_one_hold_for_both_proofs() {
        // A live name on file with a whole branch, moved to a share
        // by a PUT that needs the branch's sig and the share's newsig.
        use crate::cash_key::{legacy_branch, share_node, AddressAction, BranchKind};
        for kind in [BranchKind::Legacy, BranchKind::Superseded] {
            let mut h = Harness::new();
            let res = h.run(&update_cmd(0, &legacy_cx1(kind)));
            assert_eq!(res["ok"], true, "{res}");
            let cx1 = share_cx1(&[7u8; 32], "moneyer.dev", 0);
            let branch = legacy_branch(&[7u8; 32], "moneyer.dev", kind).unwrap();
            signed_by(&res, "sig", AddressAction::Update, Some(&cx1), &branch);
            // the key on file is x(P), the key its 64-byte cx1 carries
            assert_eq!(res["pubkey"], hex_encode(&crate::cash_key::branch_of(&branch).unwrap().pubkey));
            signed_by(&res, "newsig", AddressAction::Register, Some(&cx1), &share_node(&[7u8; 32], "moneyer.dev", 0).unwrap());
            assert_eq!(res["share"], json!(0));
            assert_eq!(h.proof_asked, vec![("ADDRESS PROOF", "alice@moneyer.dev\nmove: old keys > share 0".to_string())]);
        }
    }

    #[test]
    fn an_update_from_one_share_to_another_names_both() {
        use crate::cash_key::{share_node, AddressAction};
        let mut h = Harness::new();
        let on_file = share_cx1(&[7u8; 32], "moneyer.dev", 18);
        for hint in ["", r#","on_file_share":18"#] {
            let res = h.run(&format!("{}{hint}}}", update_cmd(19, &on_file).trim_end_matches('}')));
            assert_eq!(res["ok"], true, "{res}");
            let cx1 = share_cx1(&[7u8; 32], "moneyer.dev", 19);
            signed_by(&res, "sig", AddressAction::Update, Some(&cx1), &share_node(&[7u8; 32], "moneyer.dev", 18).unwrap());
        }
        assert_eq!(h.proof_asked[0].1, "alice@moneyer.dev\nmove: share 18 > share 19");
    }

    #[test]
    fn an_unregister_proof_is_by_the_key_on_file() {
        use crate::cash_key::{legacy_branch, share_node, AddressAction, BranchKind};
        let mut h = Harness::new();
        let res = h.run(&unregister_cmd(&share_cx1(&[7u8; 32], "moneyer.dev", 5)));
        assert_eq!(res["ok"], true, "{res}");
        signed_by(&res, "sig", AddressAction::Unregister, None, &share_node(&[7u8; 32], "moneyer.dev", 5).unwrap());
        assert!(res.get("cx1").is_none() && res.get("share").is_none() && res.get("newsig").is_none());
        let res = h.run(&unregister_cmd(&legacy_cx1(BranchKind::Legacy)));
        signed_by(&res, "sig", AddressAction::Unregister, None, &legacy_branch(&[7u8; 32], "moneyer.dev", BranchKind::Legacy).unwrap());
        assert_eq!(
            h.proof_asked.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>(),
            vec!["alice@moneyer.dev\nunregister, share 5", "alice@moneyer.dev\nunregister, old keys"]
        );
    }

    #[test]
    fn an_address_proof_that_could_not_be_signed_raises_no_card() {
        let mut h = Harness::new();
        let ours = share_cx1(&[7u8; 32], "moneyer.dev", 0);
        let theirs = share_cx1(&[8u8; 32], "moneyer.dev", 0);
        let elsewhere = share_cx1(&[7u8; 32], "mint.example", 0);
        let legacy = legacy_cx1(crate::cash_key::BranchKind::Legacy);
        let at = |host: &str, name: &str| {
            format!(r#"{{"cmd":"cash_address_proof","host":"{host}","name":"{name}","action":"register","share":0,"cx1":"{ours}"}}"#)
        };
        let long = "a".repeat(33);
        for bad in [
            at("Moneyer.dev", "alice"),
            at("moneyer.dev/w", "alice"),
            at("https://moneyer.dev", "alice"),
            at("", "alice"),
            at("moneyer.dev", "Alice"),
            at("moneyer.dev", "al"),
            at("moneyer.dev", &long),
            at("moneyer.dev", "al:ce"),
            at("moneyer.dev", "al+ce"),
            proof_cmd(&format!(r#""action":"Register","share":0,"cx1":"{ours}""#)),
            proof_cmd(&format!(r#""action":"clear","share":0,"cx1":"{ours}""#)),
            // the bound cx1: not one, not ours, not here, not that share,
            // a whole branch, or no share named
            proof_cmd(r#""action":"register","share":0,"cx1":"cx1nope""#),
            proof_cmd(&format!(r#""action":"register","share":0,"cx1":"{theirs}""#)),
            proof_cmd(&format!(r#""action":"register","share":0,"cx1":"{elsewhere}""#)),
            proof_cmd(&format!(r#""action":"register","share":1,"cx1":"{ours}""#)),
            proof_cmd(&format!(r#""action":"register","share":0,"cx1":"{legacy}""#)),
            proof_cmd(&format!(r#""action":"register","cx1":"{ours}""#)),
            proof_cmd(&format!(r#""action":"register","share":20,"cx1":"{ours}""#)),
            proof_cmd(r#""action":"register","share":0"#),
            // fields the action does not take
            proof_cmd(&format!(r#""action":"register","share":0,"cx1":"{ours}","on_file":"{legacy}""#)),
            proof_cmd(&format!(r#""action":"unregister","on_file":"{ours}","cx1":"{ours}""#)),
            proof_cmd(&format!(r#""action":"unregister","on_file":"{ours}","share":0"#)),
            // the key on file: missing, not ours, or the share it moves to
            update_cmd(1, ""),
            proof_cmd(&format!(r#""action":"update","share":1,"cx1":"{}""#, share_cx1(&[7u8; 32], "moneyer.dev", 1))),
            update_cmd(1, &theirs),
            update_cmd(0, &ours),
            unregister_cmd(&theirs),
            unregister_cmd(&elsewhere),
            proof_cmd(r#""action":"unregister""#),
            proof_cmd(&format!(r#""action":"unregister","on_file":"{ours}","on_file_share":1"#)),
            // the v1 shape: an unregister naming the branch as cx1
            proof_cmd(&format!(r#""action":"unregister","cx1":"{legacy}""#)),
            r#"{"cmd":"cash_address_proof","name":"alice","action":"register"}"#.to_string(),
            format!(r#"{{"cmd":"cash_address_proof","host":"moneyer.dev","action":"register","share":0,"cx1":"{ours}"}}"#),
        ] {
            let res = h.run(&bad);
            assert_eq!(res["error"], "bad_request", "{bad}");
            assert!(res.get("sig").is_none(), "{bad}");
        }
        assert!(h.proof_asked.is_empty(), "no refusal costs a hold");
        // No identity on this surface (the cable): refused before anything.
        h.identity = None;
        let res = h.run(&register_cmd(0));
        assert_eq!(res["error"], "bad_request");
        assert!(h.proof_asked.is_empty());
    }

    #[test]
    fn a_declined_address_proof_signs_nothing() {
        for (answer, code) in [
            (Approval::Declined, "user_declined"),
            (Approval::TimedOut, "timeout"),
            (Approval::Unavailable, "display_unavailable"),
        ] {
            let mut h = Harness::new();
            h.answer = answer;
            for cmd in [register_cmd(0), update_cmd(0, &legacy_cx1(crate::cash_key::BranchKind::Legacy))] {
                let res = h.run(&cmd);
                assert_eq!(res["error"], code);
                assert!(res.get("sig").is_none() && res.get("newsig").is_none());
            }
            assert_eq!(h.proof_asked.len(), 2);
        }
    }

    #[test]
    fn the_address_proof_card_fits_two_lines() {
        use crate::cash_key::{AddressAction, BranchKind, ProofKey, SHARE_LIMIT};
        let long_name = "z".repeat(32);
        let top = SHARE_LIMIT - 1;
        let asks = |host, name| {
            let ask = |action, share, signer| AddressProofAsk { host, name, action, format: crate::cash_key::ProofFormat::Legacy, share, signer };
            let mut all = Vec::new();
            for n in [0, top] {
                all.push(ask(AddressAction::Register, Some(n), ProofKey::Share(n)));
                for from in [ProofKey::Share(top - 1), ProofKey::Branch(BranchKind::Legacy), ProofKey::Branch(BranchKind::Superseded)] {
                    all.push(ask(AddressAction::Update, Some(n), from));
                    all.push(ask(AddressAction::Unregister, None, from));
                }
            }
            all
        };
        for name in ["abc", "alice", long_name.as_str()] {
            for host in ["moneyer.dev", "moneyer.dev:8443", "mint.lnurlcash.com", "a-very-long-mint-hostname.example.com"] {
                for ask in asks(host, name) {
                    let (header, title) = address_proof_card(&ask);
                    assert_eq!(header, "ADDRESS PROOF");
                    let lines: Vec<&str> = title.lines().collect();
                    assert_eq!(lines.len(), 2, "{title}");
                    for line in &lines {
                        assert!(line.len() <= crate::note_fmt::CARD_LINE_CHARS, "{line}");
                    }
                    // the whole domain whenever the ask would be accepted;
                    // only a hand-built ask past that shows the domain's end
                    let domain = crate::cash_key::spend_domain(host);
                    if card_address(name, &domain).is_some() {
                        assert!(lines[0].ends_with(&format!("@{domain}")), "{title}");
                    } else {
                        assert!(lines[0].starts_with("..") && lines[0].ends_with(".example.com"), "{title}");
                    }
                    let verb = if ask.action == AddressAction::Update { "move" } else { ask.action.as_str() };
                    assert!(lines[1].starts_with(verb), "{title}");
                    // every share on the card is named by number
                    if let Some(n) = ask.share {
                        assert!(lines[1].ends_with(&format!("share {n}")), "{title}");
                    }
                }
            }
        }
        // The port is in the host, not the address; a long address keeps
        // the whole domain and shortens the name.
        let ask = |host, name| AddressProofAsk {
            host,
            name,
            action: AddressAction::Register,
            format: crate::cash_key::ProofFormat::Legacy,
            share: Some(0),
            signer: ProofKey::Share(0),
        };
        assert_eq!(address_proof_card(&ask("moneyer.dev:8443", "alice")).1, "alice@moneyer.dev\nregister, share 0");
        assert_eq!(
            address_proof_card(&ask("moneyer.dev", "averyveryverylongname")).1,
            "averyv..gname@moneyer.dev\nregister, share 0"
        );
        assert_eq!(
            address_proof_card(&AddressProofAsk { share: Some(19), signer: ProofKey::Share(18), action: AddressAction::Update, ..ask("moneyer.dev", "alice") }).1.lines().nth(1).unwrap().len(),
            25
        );
    }

    #[test]
    fn the_card_always_shows_the_whole_domain_or_refuses() {
        let long = "z".repeat(32);
        // fits whole
        assert_eq!(card_address("alice", "moneyer.dev").unwrap(), "alice@moneyer.dev");
        // a long name is shortened, head and tail, and the domain kept
        let line = card_address(&long, "mint.lnurlcash.com").unwrap();
        assert_eq!(line, "zz..zz@mint.lnurlcash.com");
        assert_eq!(line.len(), crate::note_fmt::CARD_LINE_CHARS);
        assert_eq!(card_address("abcdefghijklmnopqrst", "moneyer.dev").unwrap(), "abcdef..pqrst@moneyer.dev");
        // the longest domain that still leaves three of a long name: 19
        assert!(card_address(&long, &"d".repeat(19)).is_some());
        assert!(card_address(&long, &"d".repeat(20)).is_none());
        // a short name fits beside a longer domain whole
        assert_eq!(card_address("abc", &"d".repeat(21)).unwrap(), format!("abc@{}", "d".repeat(21)));
        assert!(card_address("abc", &"d".repeat(22)).is_none());

        // and the ask refuses before any card what the card cannot show
        let mut h = Harness::new();
        let host = "mint.longhost.example";
        let cx1 = share_cx1(&[7u8; 32], host, 0);
        let ask = |name: &str| {
            format!(r#"{{"cmd":"cash_address_proof","host":"{host}","name":"{name}","action":"register","share":0,"cx1":"{cx1}"}}"#)
        };
        assert_eq!(h.run(&ask(&long))["error"], "bad_request");
        assert!(h.proof_asked.is_empty());
        assert_eq!(h.run(&ask("abc"))["ok"], true);
        assert_eq!(h.proof_asked[0].1.lines().next().unwrap(), format!("abc@{host}"));
    }

    #[test]
    fn a_host_whose_domain_is_empty_or_dotted_is_refused_before_anything() {
        let mut h = Harness::new();
        for host in [":x", ":8443", "moneyer.dev.", ".moneyer.dev", "moneyer.dev.:8443", "."] {
            let res = h.run(&format!(r#"{{"cmd":"cash_address","host":"{host}","share":0}}"#));
            assert_eq!(res["error"], "bad_request", "{host}");
            let res = h.run(&format!(r#"{{"cmd":"cash_address","host":"{host}","branch":"legacy"}}"#));
            assert_eq!(res["error"], "bad_request", "{host}");
            let res = h.run(&format!(
                r#"{{"cmd":"cash_address_proof","host":"{host}","name":"alice","action":"unregister","on_file":"{}"}}"#,
                share_cx1(&[7u8; 32], "moneyer.dev", 0)
            ));
            assert_eq!(res["error"], "bad_request", "{host}");
            assert!(!crate::cash_key::valid_mint_host(host), "{host}");
        }
        assert!(h.proof_asked.is_empty());
        for good in ["moneyer.dev", "moneyer.dev:8443", "127.0.0.1:8899", "localhost"] {
            assert!(crate::cash_key::valid_mint_host(good), "{good}");
        }
    }

    /// Spellings the port rule refuses: a colon brings a decimal port, 1 to
    /// 65535, no leading zero, and nothing else.
    const UNSPELLABLE_PORTS: [&str; 7] = [
        "moneyer.dev:x",
        "moneyer.dev::443",
        "moneyer.dev:44:3",
        "moneyer.dev:0",
        "moneyer.dev:65536",
        "moneyer.dev:0443",
        "moneyer.dev:",
    ];

    #[test]
    fn a_port_no_wallet_could_spell_is_refused_wherever_a_share_is_named() {
        // A share hashes the domain without its port, so refusing these
        // strands nothing: the same keys are at the host spelt right.
        let mut h = Harness::new();
        let share = |n| share_cx1(&[7u8; 32], "moneyer.dev", n);
        let on_three = share_key(3, 7).pubkey;
        let claim_at = |host: &str, p: Option<&[u8; 32]>, extra: &str| {
            claim(p, 7, extra).replace("moneyer.dev/w", &format!("{host}/w"))
        };
        let proofs = [
            format!(r#""action":"register","share":0,"cx1":"{}""#, share(0)),
            format!(r#""action":"update","share":1,"cx1":"{}","on_file":"{}""#, share(1), share(0)),
            format!(r#""action":"unregister","on_file":"{}""#, share(0)),
        ];
        for host in UNSPELLABLE_PORTS {
            let res = h.run(&format!(r#"{{"cmd":"cash_address","host":"{host}","share":0}}"#));
            assert_eq!(res["error"], "bad_request", "{host} -> {res}");
            for fields in &proofs {
                let res = h.run(&format!(r#"{{"cmd":"cash_address_proof","host":"{host}","name":"alice",{fields}}}"#));
                assert_eq!(res["error"], "bad_request", "{host} {fields} -> {res}");
            }
            for cmd in [claim_at(host, Some(&on_three), ""), claim_at(host, None, r#","share":6"#)] {
                assert_eq!(h.run(&cmd)["error"], "bad_request", "{cmd}");
            }
            assert!(!crate::cash_key::valid_mint_host(host), "{host}");
        }
        assert!(h.proof_asked.is_empty(), "no refusal costs a hold");
        assert_eq!(h.store.counts().0, 0);

        // a port as a wallet spells one goes through, and is not in the share
        for host in ["moneyer.dev:443", "moneyer.dev:8080"] {
            let mut h = Harness::new();
            let res = h.run(&format!(r#"{{"cmd":"cash_address","host":"{host}","share":0}}"#));
            assert_eq!(res["cx1"], share(0), "{host} -> {res}");
            for fields in &proofs {
                let res = h.run(&format!(r#"{{"cmd":"cash_address_proof","host":"{host}","name":"alice",{fields}}}"#));
                assert_eq!(res["ok"], true, "{host} {fields} -> {res}");
            }
            assert_eq!(h.run(&claim_at(host, Some(&on_three), ""))["share"], 3, "{host}");
        }
    }

    #[test]
    fn a_legacy_branch_spelt_under_the_old_host_rule_is_still_reached() {
        // A whole branch hashes the host as stored, port and all, and was
        // handed out before the port rule under any run of `:`, digits and
        // letters. A name may still be on file there and paid there, so
        // every path that reaches one keeps the old rule: the branch, its
        // notes and its proofs derive exactly as they did. Frozen from main
        // before the port rule.
        use crate::cash_key::{legacy_branch, note_pubkey, note_secret_key, BranchKind};
        let frozen = [
            (
                "moneyer.dev:0443",
                "cx103y0a0czjt6fsu5enpy2hq8fegmtqsteklesq0udg2hwrwudz8ahnw6narudxr2lks2ln0llc8zwn6xugawjft97crq4wjcjtswfgds8r55zp",
                "cp13h3pg4m9wvftne3wmms7gdzhhpq0qmyd43mvx86rgtmgay2c9rssn87rma",
            ),
            (
                "moneyer.dev:x",
                "cx17kx0wpvqtj7tfwdmnv5uqu7ef5u0r4e2ymdf6pqhz24cum994s7kmhw2eykwdsffsldf8s8tt8dm4nswtx7jtdft7w66u9g95xgjcpqyv980j",
                "cp1dz96wu3xm7kdvds0w2e48472750f3k5qet4v49yhagzdw6n972ts809gd6",
            ),
        ];
        for (host, want_cx1, want_p) in frozen {
            let mut h = Harness::new();
            let res = h.run(&format!(r#"{{"cmd":"cash_address","host":"{host}","branch":"legacy"}}"#));
            assert_eq!(res["cx1"], want_cx1, "{host} -> {res}");
            let node = legacy_branch(&[7u8; 32], host, BranchKind::Legacy).unwrap();
            let paid = note_pubkey(&note_secret_key(&node, LA, 3).unwrap()).unwrap();
            let res = h.run(&claim(Some(&paid), 3, "").replace("moneyer.dev/w", &format!("{host}/w")));
            assert_eq!((res["branch"].clone(), res["p"].clone()), (json!("legacy"), json!(want_p)), "{host} -> {res}");
            // and the name on file there can still be moved off or cleared
            let to = share_cx1(&[7u8; 32], "moneyer.dev", 0);
            let at = |fields: String| format!(r#"{{"cmd":"cash_address_proof","host":"{host}","name":"alice",{fields}}}"#);
            let res = h.run(&at(format!(r#""action":"update","share":0,"cx1":"{to}","on_file":"{want_cx1}""#)));
            assert_eq!(res["ok"], true, "{host} -> {res}");
            assert_eq!(res["pubkey"], hex_encode(&crate::cash_key::branch_of(&node).unwrap().pubkey));
            let res = h.run(&at(format!(r#""action":"unregister","on_file":"{want_cx1}""#)));
            assert_eq!(res["ok"], true, "{host} -> {res}");
            // The card names the address, which has no port.
            assert_eq!(
                h.proof_asked.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>(),
                vec!["alice@moneyer.dev\nmove: old keys > share 0", "alice@moneyer.dev\nunregister, old keys"]
            );
        }
    }

    #[test]
    fn cash_address_hands_out_a_legacy_branch_to_move_a_name_off() {
        use crate::cash_key::BranchKind;
        let mut h = Harness::new();
        for kind in [BranchKind::Legacy, BranchKind::Superseded] {
            let res = h.run(&format!(r#"{{"cmd":"cash_address","host":"moneyer.dev","branch":"{}"}}"#, kind.as_str()));
            assert_eq!(res["ok"], true, "{res}");
            let cx1 = legacy_cx1(kind);
            assert_eq!(cx1.len(), 112);
            assert_eq!((res["branch"].clone(), res["cx1"].clone()), (json!(kind.as_str()), json!(cx1)));
            assert!(res.get("share").is_none());
            assert_eq!(res["pubkey"], hex_encode(&crate::derive::public_key_xonly(&[7u8; 32]).unwrap()));
            // and it is exactly the on_file that moves the name to a share
            let res = h.run(&update_cmd(0, res["cx1"].as_str().unwrap()));
            assert_eq!(res["ok"], true, "{res}");
        }
        // a legacy branch hashes the host as stored, port and all
        let res = h.run(r#"{"cmd":"cash_address","host":"moneyer.dev:8443","branch":"legacy"}"#);
        let ported = crate::cash_key::legacy_branch(&[7u8; 32], "moneyer.dev:8443", BranchKind::Legacy).unwrap();
        assert_eq!(res["cx1"], crate::cash_key::cx1_of(&ported).unwrap());
        // exactly one of share and branch, and only those two branches
        for bad in [
            r#""share":0,"branch":"legacy""#,
            r#""branch":"current""#,
            r#""branch":"Legacy""#,
            r#""branch":1"#,
            r#""branch":"legacy","share":"0""#,
        ] {
            let res = h.run(&format!(r#"{{"cmd":"cash_address","host":"moneyer.dev",{bad}}}"#));
            assert_eq!(res["error"], "bad_request", "{bad}");
            assert!(res.get("cx1").is_none(), "{bad}");
        }
        // no card: it is as public as a share's cx1
        assert_eq!(h.proof_asked.len(), 2, "only the two updates held");
        assert!(h.asked.is_empty());
        h.identity = None;
        assert_eq!(h.run(r#"{"cmd":"cash_address","host":"moneyer.dev","branch":"legacy"}"#)["error"], "bad_request");
    }

    #[test]
    fn the_address_proof_method_maps_and_is_pinned_to_the_button() {
        use crate::nip46::Nip46Method;
        let method = "heartwood_note_address_proof";
        // a caller-supplied cmd cannot redirect it onto the ungated cash_address
        let cmd = note_cmd_for_method(method, &[json!({"cmd": "cash_address", "host": "moneyer.dev"})]).unwrap();
        assert_eq!(cmd["cmd"], "cash_address_proof");
        assert!(NOTE_METHODS.contains(&method));
        let parsed = Nip46Method::from_str(method);
        assert_eq!(parsed.as_str(), method);
        assert!(parsed.is_note_method());
        assert!(parsed.always_requires_button());
        assert!(parsed.pinned_physical());
        assert!(crate::policy::method_uses_served_key(method));
    }
}
