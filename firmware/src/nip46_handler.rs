// firmware/src/nip46_handler.rs
//
// NIP-46 request dispatcher for the Heartwood HSM.
//
// Handles the following methods:
//   sign_event      — shows event on OLED, waits for button approval, signs
//   get_public_key  — returns the hex public key immediately (no approval needed)
//   connect         — returns ACK to complete the handshake
//   ping            — returns pong
//   nip44_encrypt / nip44_decrypt / nip04_encrypt / nip04_decrypt — delegated to NIP-44/NIP-04 helpers
//   heartwood_derive / heartwood_derive_persona / heartwood_switch — tree-mode key derivation
//   heartwood_list_identities / heartwood_recover               — identity cache management
//   heartwood_create_proof / heartwood_verify_proof              — stubs (not yet implemented)
//
// Return convention:
//   Every method returns a JSON response string. The caller is responsible for
//   framing and sending it — plaintext 0x03 or encrypted 0x11 as appropriate.
//   sign_event now runs the interactive approval loop and returns a JSON string
//   for all outcomes (approved, denied, timed out) rather than writing directly.

use std::sync::Arc;


use heartwood_common::derive;
use heartwood_common::frame::Frame;
use heartwood_common::hex::hex_encode;
use heartwood_common::nip04;
use heartwood_common::nip44;
use heartwood_common::nip46::{self, HeartwoodContext, SignedEvent, UnsignedEvent};
use heartwood_common::request_cost::{self, Cost};
use heartwood_common::rendezvous_receipts::{ProvisionReplay, RendezvousProvisionReceipt, MAX_RECEIPTS};
use heartwood_common::types::MasterMode;
use heartwood_common::validate::validate_persona_name;
use secp256k1::{Secp256k1, SignOnly};
use serde_json::Value;
use zeroize::Zeroize;

use crate::approval::ApprovalResult;
use crate::oled::Display;
use heartwood_common::policy::{
    classify_connect_pubkey, connect_card, resume_decision, CardKind, ConnectPubkeyClass, Gate,
    ResumeDecision, ShownCard,
};
use crate::policy::PolicyEngine;

/// Timeout in seconds shown on the OLED countdown bar.
const APPROVAL_TIMEOUT_SECS: u64 = 30;

// The pure pre-dispatch gates live in nip46_gates.rs, which common's host
// tests compile, so their tests run in CI.
use crate::nip46_gates::{remote_extension_requires_approval, unbound_remote_request_denied};
pub(crate) use crate::nip46_gates::request_may_mutate_slot_state;

/// The bearer-note locker's relay methods. All of them require a bound
/// slot (see `unbound_remote_request_denied`), and the disclosure and
/// destructive ones are additionally pinned ButtonRequired whatever the
/// slot's tier says (see the pin in dispatch_inner).
fn is_note_method(method: &nip46::Nip46Method) -> bool {
    method.is_note_method()
}

/// Whether an approved `heartwood_note_export` has left this client a live,
/// unused grant for the note this `heartwood_note_spent` names (#129), and
/// spend it if so.
///
/// Consumes on every call, which is why the caller must only reach it for
/// `heartwood_note_spent`: the grant is single use, and a spend mark that
/// errors has still had its one free pass. A request that names no note, or
/// whose params do not map, finds nothing and raises its card as before.
fn spend_grant_covers(method: &str, params: &[Value], client_hex: &str) -> bool {
    let Some(client) = hex_decode_32(client_hex) else { return false };
    let Ok(cmd) = heartwood_common::note_cmd::note_cmd_for_method(method, params) else {
        return false;
    };
    let Some(id) = cmd.get("id").and_then(Value::as_str) else { return false };
    crate::notes::take_spend_grant(id, &client)
}

/// Route a `heartwood_derive_persona` by the identity it was addressed to (see
/// `nip46::persona_derive_route`). `None` when the params do not parse or
/// validate, which the handler arm then reports.
fn route_persona_derive(
    params: &[Value],
    personas: &[crate::personas::LoadedPersona],
    secp: &Arc<Secp256k1<SignOnly>>,
    served_secret: &[u8; 32],
) -> Option<nip46::PersonaDeriveRoute> {
    let nip46::PersonaParams { name, index } = nip46::PersonaParams::from_params(params).ok()?;
    validate_persona_name(name).ok()?;
    let served = served_persona(personas, secp, served_secret);
    Some(nip46::persona_derive_route(
        served.map(|p| (p.purpose.as_str(), p.index)),
        &format!("nostr:persona:{name}"),
        index,
    ))
}

/// The registry entry of the identity a request is served as, when that
/// identity is a persona rather than a master.
fn served_persona<'a>(
    personas: &'a [crate::personas::LoadedPersona],
    secp: &Arc<Secp256k1<SignOnly>>,
    served_secret: &[u8; 32],
) -> Option<&'a crate::personas::LoadedPersona> {
    let pubkey = secp256k1::Keypair::from_seckey_slice(secp, served_secret)
        .ok()?
        .x_only_public_key()
        .0
        .serialize();
    personas.iter().find(|p| p.pubkey == pubkey)
}

/// Whether this `heartwood_derive_persona` only looks up a persona the client
/// is already approved to act as (see
/// `heartwood_common::policy::persona_rederive_is_lookup`). Anything that does
/// not parse, validate or derive keeps the press.
fn persona_rederive_is_lookup(
    params: &[Value],
    policy_engine: &PolicyEngine,
    master_slot: u8,
    client_hex: &str,
    personas: &[crate::personas::LoadedPersona],
    master_secret: &[u8; 32],
    master_mode: MasterMode,
) -> bool {
    let Ok(nip46::PersonaParams { name, index }) = nip46::PersonaParams::from_params(params) else {
        return false;
    };
    if validate_persona_name(name).is_err() {
        return false;
    }
    let Ok((_secret, pubkey)) =
        derive_identity(master_secret, master_mode, &format!("nostr:persona:{name}"), index)
    else {
        return false;
    };
    heartwood_common::policy::persona_rederive_is_lookup(
        policy_engine.find_slot_by_pubkey(master_slot, client_hex),
        client_hex,
        crate::personas::contains_pubkey(personas, &pubkey),
        &pubkey,
    )
}

/// `None` is the only outcome that permits dispatch. Denial and timeout become
/// normal NIP-46 errors before any extension state can be touched.
fn extension_approval_failure(request_id: &str, result: ApprovalResult) -> Option<String> {
    match result {
        ApprovalResult::Approved => None,
        ApprovalResult::Denied => Some(build_error_json(request_id, -1, "user denied")),
        ApprovalResult::TimedOut => Some(build_error_json(request_id, -1, "timeout")),
    }
}

/// Keep the approval preview ASCII and bounded because the OLED renderer uses
/// byte-oriented truncation. Include both requester and first parameter (the
/// derive purpose, persona target, or recovery lookahead) when available.
fn extension_approval_preview(requester: &str, params: &[Value]) -> String {
    let sanitise = |raw: &str| {
        raw.chars()
            .map(|ch| if ch.is_ascii_graphic() || ch == ' ' { ch } else { '?' })
            .take(18)
            .collect::<String>()
    };
    let requester = sanitise(requester);
    let target = params.first().map(|value| match value {
        Value::String(value) => sanitise(value),
        other => sanitise(&other.to_string()),
    });
    match target.filter(|value| !value.is_empty()) {
        Some(target) => format!("{requester}: {target}"),
        None => requester,
    }
}

/// The registry's key for a persona name at index 0 under this master, the
/// bundle's lookup (spec 4.1: every derive uses index 0).
fn registered_persona(
    personas: &[crate::personas::LoadedPersona],
    master_slot: u8,
    name: &str,
) -> Option<[u8; 32]> {
    let purpose = format!("nostr:persona:{name}");
    personas
        .iter()
        .find(|p| p.master_slot == master_slot && p.index == 0 && p.purpose == purpose)
        .map(|p| p.pubkey)
}

/// Derive and register one persona the setup hold names (spec 4.3 step 1),
/// the `heartwood_derive_persona` path: into the identity cache, then the
/// persisted registry (refusing cleanly when it is full), then the in-memory
/// registry. The key is checked against `expect` before anything is written.
/// A registration that lands stays even if the slot step is later rolled
/// back: a later derive is then a lookup.
#[allow(clippy::too_many_arguments)]
fn register_bundle_persona(
    bundle: &heartwood_common::owner_pairing::BundleRequest,
    name: &str,
    master_secret: &[u8; 32],
    master_mode: MasterMode,
    master_slot: u8,
    identity_caches: &mut [crate::identity_cache::IdentityCache],
    nvs: &mut esp_idf_svc::nvs::EspNvs<esp_idf_svc::nvs::NvsDefault>,
    personas: &mut Vec<crate::personas::LoadedPersona>,
) -> Result<[u8; 32], (i32, String)> {
    use heartwood_common::owner_pairing::BundleError;
    let bundle_err = |e: BundleError| (e.code(), e.message().to_string());
    let derive_secret = derivation_secret(master_secret, master_mode)
        .map_err(|_| bundle_err(BundleError::NoPersonaTree))?;
    let cache = identity_caches
        .iter_mut()
        .find(|c| c.master_slot == master_slot)
        .ok_or((-4, "no identity cache for this master".to_string()))?;
    let purpose = format!("nostr:persona:{name}");
    let len_before = cache.identities.len();
    let idx = cache
        .derive_and_cache(&derive_secret, &purpose, 0, Some(name.to_string()))
        .map_err(|e| (-4, e.to_string()))?;
    let pubkey = cache.identities[idx].public_key;
    let undo = |cache: &mut crate::identity_cache::IdentityCache| {
        if cache.identities.len() > len_before {
            cache.identities.truncate(len_before);
        }
    };
    if let Err(e) = heartwood_common::owner_pairing::check_expect(bundle, name, &pubkey) {
        undo(cache);
        return Err(bundle_err(e));
    }
    if !crate::personas::contains_pubkey(personas, &pubkey) {
        // `Keep`: the pre-card check counted the cached pictures as room for
        // the slot table this press saves next, not for these names.
        let room = crate::personas::AvatarRoom::Keep;
        if let Err(e) = crate::personas::capacity_check(nvs, room) {
            undo(cache);
            // The restart hold says so; anything else is the storage-full
            // refusal the bundle contract names.
            return Err(if e == crate::personas::REGISTRY_NEEDS_RESTART {
                (-4, e.to_string())
            } else {
                bundle_err(BundleError::StorageFull)
            });
        }
        if let Err(e) = crate::personas::add(nvs, master_slot, &purpose, 0, Some(name), &pubkey, room) {
            undo(cache);
            log::warn!("heartwood_approve_bundle: registry write failed — {e}");
            return Err(if e.starts_with("identity storage full") {
                bundle_err(BundleError::StorageFull)
            } else {
                (-4, e.to_string())
            });
        }
        personas.push(crate::personas::LoadedPersona {
            master_slot,
            purpose,
            index: 0,
            name: Some(name.to_string()),
            pubkey,
        });
    }
    Ok(pubkey)
}

/// When the last FULL ACCESS card closed, in milliseconds since boot, on
/// either transport (review round W3): the relay's card resolution and the
/// cable's blocking loop both record it.
static FULL_ACCESS_LAST_CLOSED_MS: std::sync::Mutex<Option<u64>> = std::sync::Mutex::new(None);

/// The bundle whose FULL ACCESS card closed last, next to its close time
/// (review round 3, S2): a late copy of it is dropped, not answered `shown
/// recently` ([`is_closed_bundle_copy`]).
static FULL_ACCESS_LAST_CLOSED_BUNDLE: std::sync::Mutex<Option<heartwood_common::owner_pairing::ClosedBundle>> =
    std::sync::Mutex::new(None);

/// A FULL ACCESS card has just closed, whatever its outcome; `bundle` is
/// the bundle it held.
pub(crate) fn full_access_closed(bundle: Option<heartwood_common::owner_pairing::BundleKey<'_>>) {
    let now = crate::uptime_ms();
    if let Ok(mut last) = FULL_ACCESS_LAST_CLOSED_MS.lock() {
        *last = Some(now);
    }
    if let Ok(mut closed) = FULL_ACCESS_LAST_CLOSED_BUNDLE.lock() {
        *closed = bundle.map(|bundle| heartwood_common::owner_pairing::ClosedBundle::new(&bundle, now));
    }
}

/// Whether this request is a late copy of the bundle whose FULL ACCESS card
/// closed last, inside the minute (`owner_pairing::is_closed_bundle_copy`,
/// review round 3, S2). Dropped by the caller with no reply and no card,
/// and the minute is not restarted. A poisoned lock is no copy: the bundle
/// then meets the one-card rule, which refuses it.
pub(crate) fn is_closed_bundle_copy(client_hex: &str, target_pk: &[u8; 32], request: &nip46::Nip46Request) -> bool {
    use heartwood_common::owner_pairing::BundleKey;
    let incoming = BundleKey { client_hex, target: target_pk, id: &request.id, params: &request.params };
    FULL_ACCESS_LAST_CLOSED_BUNDLE.lock().is_ok_and(|closed| {
        heartwood_common::owner_pairing::is_closed_bundle_copy(
            closed.as_ref(),
            &request.method,
            &incoming,
            crate::uptime_ms(),
        )
    })
}

/// Whether a bundle may raise a FULL ACCESS card now
/// (`owner_pairing::full_access_admission`); `another_waiting` is whether a
/// FULL ACCESS card is already queued or on screen. A poisoned lock refuses.
pub(crate) fn full_access_admission(another_waiting: bool) -> Result<(), heartwood_common::owner_pairing::BundleError> {
    let last = FULL_ACCESS_LAST_CLOSED_MS
        .lock()
        .map_err(|_| heartwood_common::owner_pairing::BundleError::ShownRecently)?;
    heartwood_common::owner_pairing::full_access_admission(another_waiting, *last, crate::uptime_ms())
}

/// Whether a relay FULL ACCESS card is queued or on screen while the
/// current request is dispatched; set only inside
/// [`with_full_access_waiting`], false everywhere else (the USB-bridged loop
/// has no relay cards, and a cable card blocks its loop, so nothing else can
/// wait beside it).
static FULL_ACCESS_WAITING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether the relay's card queue would answer a bundle's card busy
/// (`approval_queue::unshared_ask_busy`), set only inside
/// [`with_full_access_waiting`]; false on the cable, whose card blocks.
static FULL_ACCESS_QUEUE_BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Set when a bundle dispatched inside [`with_full_access_waiting`] was
/// refused because a FULL ACCESS card was waiting: the caller closes that
/// card with the same reply.
static FULL_ACCESS_RACED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Dispatch with `waiting` (a relay FULL ACCESS card is queued or on
/// screen) and `queue_busy` (the relay's card queue has no room for one
/// more card, review round 2) visible to a bundle's one-card rule (review round W3), which
/// runs inside `validate_bundle`, after the slot and before room and the
/// registry (review round 2, S3), where the relay loop's card queue cannot
/// be seen. Returns `f`'s result and whether a bundle was refused for that
/// card, in which case the caller must close every waiting FULL ACCESS card
/// with `AnotherFullAccess` (review round 2, S1: this is how a cable bundle
/// closes a relay card too). Single-threaded: the relay loop and the
/// USB-bridged loop never dispatch at once.
pub(crate) fn with_full_access_waiting<R>(waiting: bool, queue_busy: bool, f: impl FnOnce() -> R) -> (R, bool) {
    use std::sync::atomic::Ordering;
    FULL_ACCESS_WAITING.store(waiting, Ordering::SeqCst);
    FULL_ACCESS_QUEUE_BUSY.store(queue_busy, Ordering::SeqCst);
    FULL_ACCESS_RACED.store(false, Ordering::SeqCst);
    let out = f();
    FULL_ACCESS_WAITING.store(false, Ordering::SeqCst);
    FULL_ACCESS_QUEUE_BUSY.store(false, Ordering::SeqCst);
    (out, FULL_ACCESS_RACED.swap(false, Ordering::SeqCst))
}

/// The one-card rule, and the relay queue's room, for a bundle that may
/// raise its card on this pass (`owner_pairing::bundle_admission`). A
/// poisoned lock refuses.
fn bundle_admission() -> Result<(), heartwood_common::owner_pairing::BundleError> {
    use std::sync::atomic::Ordering;
    let waiting = FULL_ACCESS_WAITING.load(Ordering::SeqCst);
    let queue_busy = FULL_ACCESS_QUEUE_BUSY.load(Ordering::SeqCst);
    let admitted = match FULL_ACCESS_LAST_CLOSED_MS.lock() {
        Ok(last) => heartwood_common::owner_pairing::bundle_admission(waiting, queue_busy, *last, crate::uptime_ms()),
        Err(_) => Err(heartwood_common::owner_pairing::BundleError::ShownRecently),
    };
    if admitted == Err(heartwood_common::owner_pairing::BundleError::AnotherFullAccess) {
        FULL_ACCESS_RACED.store(true, Ordering::SeqCst);
    }
    admitted
}

/// `heartwood_approve_bundle` (one-hold pairing spec 4.1-4.3), after the
/// shared gates (an unbound client and a strict slot were refused there, an
/// escalate slot by the relay planner and again here).
///
/// Every check of 4.1 runs first, in the settled order (param, persona
/// target, slot, the one-card rule, room ending with room to save the slot
/// table, registry and `expect`), on every
/// pass: nothing is shown or changed when one fails, and the answer is its
/// message alone. Keys the press would derive are computed now and compared
/// with `expect` before the card. Then the FULL ACCESS card (5 s hold, 45 s
/// window, never shared, never a verdict's to answer), never two at once
/// and never within a minute of the last (review round W3, checked after
/// the slot and before room and the registry on the passes that may raise
/// the card, review round 2 S3). The press registers the missing names,
/// then takes
/// one slot step (snapshot, grants, mark, methods, signing, kinds) that is
/// made durable before the reply, or rolled back. Other waiting cards are
/// withdrawn by the slot step; this ask's own resume carries the authority
/// epoch, so a slot change while it waited refuses it ("send the request
/// again").
#[allow(clippy::too_many_arguments)]
fn approve_bundle(
    request: nip46::Nip46Request,
    resume: Resume,
    master_secret: &[u8; 32],
    master_mode: MasterMode,
    master_slot: u8,
    secp: &Arc<Secp256k1<SignOnly>>,
    display: &mut Display<'_>,
    buttons: &crate::button::Buttons<'_>,
    policy_engine: &mut PolicyEngine,
    identity_caches: &mut [crate::identity_cache::IdentityCache],
    nvs: &mut esp_idf_svc::nvs::EspNvs<esp_idf_svc::nvs::NvsDefault>,
    personas: &mut Vec<crate::personas::LoadedPersona>,
    client_hex: &str,
    approval: ApprovalDecision,
    deferred: &mut Option<Box<DeferredAsk>>,
) -> String {
    use heartwood_common::owner_pairing::{self as op, BundleError};
    let refuse = |e: BundleError| build_error_json(&request.id, e.code(), e.message());

    // The param. A Heartwood context means nothing to the bundle (it names
    // its personas itself), so a request carrying one is malformed rather
    // than quietly served as some other identity.
    if let Err(e) = op::parse_bundle_params(&request.params) {
        return refuse(e);
    }
    if resume.explicit_context {
        return refuse(BundleError::Malformed);
    }
    // The personas are the master's own: a request addressed to a persona
    // would derive under that persona's tree. Refused here, before the slot,
    // the room and the registry (review round 2, S2): it depends on none of
    // them, and after the registry it told a guessing client, with no card,
    // whether its `expect` matched (a match reached this refusal, a miss got
    // `pubkey mismatch`).
    if served_persona(personas, secp, master_secret).is_some() {
        log::warn!("heartwood_approve_bundle: refused — addressed to a persona");
        return build_error_json(&request.id, -1, nip46::PERSONA_DERIVE_NEEDS_MASTER);
    }
    // The slot, room (save room last), the registry and `expect`
    // (`validate_bundle` runs the param check again; it is cheap). Direct
    // USB has no client key and so no slot: the slot check refuses it.
    let board = op::BundleBoard {
        has_tree: derivation_secret(master_secret, master_mode).is_ok(),
        // Every name the press could register, each through the gate
        // `personas::add` applies, as if the names before it were written.
        registry_free: crate::personas::registrations_that_fit(nvs, op::MAX_BUNDLE_PERSONAS),
        registry_held: crate::personas::registry_held(nvs),
    };
    let slot = policy_engine.find_slot_by_pubkey(master_slot, client_hex);
    // The one-card rule on the passes that may raise the card. Never on the
    // pass a hold answered: the card it answered has just closed, and that
    // re-run would refuse the owner's own approval as shown recently.
    let may_raise_card = matches!(approval, ApprovalDecision::Deferred | ApprovalDecision::Interactive);
    let admission = || if may_raise_card { bundle_admission() } else { Ok(()) };
    // Room to save (the last room row, before the registry): the persona
    // registrations the press makes first must fit without the cached
    // avatars, and the slot table it then writes beside the one it replaces
    // with them, or the owner would hold for a grant that `personas::add` or
    // `persist_bind_or_rollback` then refuses. Those writes stay the
    // authority; this makes their refusal rare. Stats read here, only once
    // the earlier rows have passed, from the source FIRMWARE_INFO and
    // `get_status` report. Every pass, the held one too: nothing is written
    // before it. An unreadable registry refuses a press that registers.
    let table = policy_engine.list_slots(master_slot);
    let nvs_read: &esp_idf_svc::nvs::EspNvs<esp_idf_svc::nvs::NvsDefault> = nvs;
    let save_room = |checked: &op::BundleRequest, plan: &op::BundlePlan| {
        let Some(slot) = slot else {
            return Err(BundleError::Unauthorised);
        };
        let room = nvs_room(nvs_read);
        let registry = crate::personas::registry_tail(nvs_read);
        let verdict = op::check_bundle_save_room(table, slot, client_hex, checked, plan, room, registry);
        if verdict.is_err() {
            log::warn!(
                "heartwood_approve_bundle: slot table would not fit in NVS ({:?})",
                room.map(|r| (r.free_entries, r.reclaimable_entries))
            );
        }
        verdict
    };
    let (bundle, plan) = match op::validate_bundle(&request.params, slot, client_hex, board, admission, save_room, |name| {
        registered_persona(personas, master_slot, name)
    }) {
        Ok(checked) => checked,
        Err(e) => {
            log::warn!("heartwood_approve_bundle: refused — {}", e.message());
            return refuse(e);
        }
    };
    let Some(label) = slot.map(|slot| slot.label.clone()) else {
        return refuse(BundleError::Unauthorised);
    };
    let Some(client_pubkey) = heartwood_common::policy::decode_client_key(client_hex) else {
        return refuse(BundleError::Unauthorised);
    };
    // Keys the press would derive are pure computations: compare them with
    // `expect` now, so a mismatch is refused before the card.
    for (name, registered) in &plan.resolved {
        if registered.is_some() {
            continue;
        }
        match derive_identity(master_secret, master_mode, &format!("nostr:persona:{name}"), 0) {
            Ok((_secret, pubkey)) => {
                if let Err(e) = op::check_expect(&bundle, name, &pubkey) {
                    return refuse(e);
                }
            }
            Err(e) => {
                log::warn!("heartwood_approve_bundle: derive failed — {e}");
                return build_error_json(&request.id, -4, "key derivation failure");
            }
        }
    }

    // The FULL ACCESS card.
    match approval {
        ApprovalDecision::Deferred => {
            *deferred = Some(Box::new(DeferredAsk {
                card: AskCard::FullAccess {
                    label,
                    client_pubkey,
                    act_as: bundle.act_as.clone(),
                    style: bundle.style,
                },
                request,
                event: None,
                identity: None,
                resume,
            }));
            return String::new();
        }
        // `device_press_only`: no guardian verdict answers this card.
        ApprovalDecision::VerdictApproved => {
            log::warn!("heartwood_approve_bundle: refused: a verdict cannot answer this card");
            return build_error_json(&request.id, -1, heartwood_common::escalate::DEVICE_APPROVAL_REQUIRED);
        }
        ApprovalDecision::ButtonApproved => {}
        ApprovalDecision::Interactive => {
            // The one-card rule ran in `validate_bundle`. Nothing can wait
            // beside this card while it blocks: in the USB-bridged loop
            // there are no relay cards, and in the WiFi loop a relay FULL
            // ACCESS card, even one whose window has passed, was seen by
            // `with_full_access_waiting` and refused this bundle there.
            let total = op::FULL_ACCESS_CARD_SECS;
            let result = crate::approval::run_full_access_approval_loop(
                display,
                buttons,
                total,
                |d, remaining, page, armed| {
                    crate::oled::show_full_access(
                        d,
                        &client_pubkey,
                        &bundle.act_as,
                        bundle.style,
                        remaining,
                        total as u32,
                        page,
                        armed,
                    )
                },
                |d, pct| crate::oled::show_full_access_hold(d, &label, &client_pubkey, pct),
            );
            // A bundle addressed to a persona was refused above, so the
            // identity it addresses is the master.
            let target = secp256k1::Keypair::from_seckey_slice(secp, master_secret)
                .map(|kp| kp.x_only_public_key().0.serialize())
                .ok();
            full_access_closed(target.as_ref().map(|target| op::BundleKey {
                client_hex,
                target,
                id: &request.id,
                params: &request.params,
            }));
            if let Some(response) = extension_approval_failure(&request.id, result) {
                crate::oled::show_result(display, "Not approved");
                return response;
            }
        }
    }

    // The press, step 1: every name resolved, or derived and registered.
    let mut keys: Vec<(String, [u8; 32])> = Vec::with_capacity(plan.resolved.len());
    for (name, registered) in &plan.resolved {
        let pubkey = match registered {
            Some(pubkey) => *pubkey,
            None => match register_bundle_persona(
                &bundle,
                name,
                master_secret,
                master_mode,
                master_slot,
                identity_caches,
                nvs,
                personas,
            ) {
                Ok(pubkey) => pubkey,
                Err((code, message)) => return build_error_json(&request.id, code, &message),
            },
        };
        keys.push((name.clone(), pubkey));
    }
    let act_as: Vec<[u8; 32]> = bundle
        .act_as
        .iter()
        .filter_map(|name| keys.iter().find(|(n, _)| n == name).map(|(_, key)| *key))
        .collect();

    // Steps 2 to 5: one durable slot step.
    let snapshot = policy_engine.snapshot_slot_state(master_slot);
    match policy_engine.apply_bundle_press(master_slot, client_hex, &act_as, bundle.style) {
        Ok(changed) => {
            if let Err(response) = persist_grant(policy_engine, nvs, master_slot, &request.id, snapshot, changed) {
                return response;
            }
        }
        Err(e) => {
            policy_engine.restore_slot_state(snapshot);
            log::warn!("heartwood_approve_bundle: press not applied — {}", e.message());
            return refuse(e);
        }
    }
    log::info!("heartwood_approve_bundle: owner pairing set ({} personas, style {})", keys.len(), bundle.style.as_str());
    nip46::build_result_response(&request.id, &op::bundle_success_json(&keys, &bundle.act_as, bundle.style))
        .unwrap_or_default()
}

/// `heartwood_owner_status` and `heartwood_owner_narrow` (one-hold pairing
/// spec 4.1, 4.6), answered before the tier check with no card.
///
/// Status: `{"owner", "style"}` for the caller's slot, changing nothing;
/// `owner` is false on a strict slot, and with no client (direct USB). A
/// remote client must be slot-bound: an unbound one is refused, as every
/// other slot question is.
///
/// Narrow: `{"v":1,"style":"careful"}` sets Extra careful's kinds list on
/// the caller's own owner pairing when its list is empty and does nothing
/// otherwise; it never widens, so it needs no press. The reply names the
/// style now in force (`custom` for a list an operator narrowed).
/// `unauthorised` without the mark. A change is durable before the reply,
/// or rolled back.
#[allow(clippy::too_many_arguments)]
fn answer_owner_method(
    request: &nip46::Nip46Request,
    method: &nip46::Nip46Method,
    policy_engine: &mut PolicyEngine,
    nvs: &mut esp_idf_svc::nvs::EspNvs<esp_idf_svc::nvs::NvsDefault>,
    master_slot: u8,
    client_hex: &str,
    has_client: bool,
    client_is_bound: bool,
) -> String {
    use heartwood_common::owner_pairing::{self as op, BundleError};
    let refuse = |e: BundleError| build_error_json(&request.id, e.code(), e.message());
    match method {
        nip46::Nip46Method::HeartwoodOwnerStatus => {
            if has_client && !client_is_bound {
                log::warn!("heartwood_owner_status: refused — unbound client");
                return refuse(BundleError::Unauthorised);
            }
            let slot = has_client
                .then(|| policy_engine.find_slot_by_pubkey(master_slot, client_hex))
                .flatten();
            nip46::build_result_response(&request.id, &op::owner_status_json(slot)).unwrap_or_default()
        }
        nip46::Nip46Method::HeartwoodOwnerNarrow => {
            if let Err(e) = op::parse_narrow_params(&request.params) {
                return refuse(e);
            }
            if !client_is_bound {
                return refuse(BundleError::Unauthorised);
            }
            let snapshot = policy_engine.snapshot_slot_state(master_slot);
            match policy_engine.owner_narrow(master_slot, client_hex) {
                Ok((changed, style)) => {
                    if let Err(response) =
                        persist_grant(policy_engine, nvs, master_slot, &request.id, snapshot, changed)
                    {
                        return response;
                    }
                    if changed {
                        log::info!("heartwood_owner_narrow: pairing narrowed to Extra careful");
                    }
                    nip46::build_result_response(&request.id, &op::owner_narrow_json(style, changed)).unwrap_or_default()
                }
                Err(e) => refuse(e),
            }
        }
        // Only the two methods above are answered before the tier.
        _ => build_error_json(&request.id, -2, "unknown method"),
    }
}

/// Local alias for the compact method name, which lives with the protocol.
pub(crate) use heartwood_common::nip46::SIGN_EVENT_COMPACT_METHOD as SIGN_EVENT_COMPACT;

/// Build the reply for a completed signature, compact when the client asked.
///
/// The full form echoes the whole signed event back, which costs one contiguous
/// allocation of about twice the content and is what aborts the chip once the
/// parse cost is removed. The compact form returns a couple of hundred bytes
/// whatever the size.
fn build_sign_reply(
    request: &nip46::Nip46Request,
    signed: &SignedEvent,
) -> Result<String, String> {
    if request.method == SIGN_EVENT_COMPACT {
        nip46::build_sign_response_compact(&request.id, signed)
    } else if reply_fits(nip46::sign_response_capacity(&request.id, signed)) {
        nip46::build_sign_response(&request.id, signed)
    } else {
        log::warn!("signed reply for {} too large for free heap", request.id);
        Err(REPLY_TOO_LARGE.to_string())
    }
}

/// The transports' own wording for a reply the heap cannot send.
pub(crate) const REPLY_TOO_LARGE: &str = "response too large for this signer's memory; the request was not completed";

/// Whether the heap can hold a reply of `len` bytes. The transports check
/// that a finished reply can be sent; this is for the ones whose building is
/// itself large, and may come a whole approval window after the request was
/// admitted.
fn reply_fits(len: usize) -> bool {
    crate::relay::heap_now().fits(Cost::block(len))
}

fn reply_too_large(request_id: &str) -> String {
    log::warn!("reply for {request_id} too large for free heap; returning an error instead");
    build_error_json(request_id, -4, REPLY_TOO_LARGE)
}

/// Whether the heap can hold an encrypt or decrypt of this payload. Asked
/// where the work is done, because an approval can come long after the request
/// was admitted.
fn crypto_fits(request: &nip46::Nip46Request, payload: &str) -> bool {
    request_cost::crypto_cost(&request.method, payload.len())
        .is_none_or(|cost| crate::relay::heap_now().fits(cost))
}

/// The reply to an encrypt or decrypt, whose size follows its payload's.
fn build_crypto_reply(request_id: &str, result: &str) -> String {
    if !reply_fits(nip46::result_response_len(request_id, result)) {
        return reply_too_large(request_id);
    }
    nip46::build_result_response(request_id, result).unwrap_or_default()
}

/// Persist a connect-slot bind or identity approval, undoing it if the write
/// does not land.
///
/// #75: `connect` used to answer success as soon as the pubkey was assigned in
/// RAM, so a full NVS produced a client that believed it was paired against a
/// slot the board held no key for — every later request then failed as an
/// unknown client, and the obvious reading was "the signer is broken" rather
/// than "the bind never persisted". Mirrors the relay path's
/// `persist_slot_mutation_or_rollback` (the #67 pattern): a reply that says
/// success must mean the authority survives a reboot.
fn persist_bind_or_rollback(
    policy_engine: &mut PolicyEngine,
    nvs: &mut esp_idf_svc::nvs::EspNvs<esp_idf_svc::nvs::NvsDefault>,
    master_slot: u8,
    snapshot: crate::policy::SlotStateSnapshot,
) -> Result<(), String> {
    if policy_engine.persist_slots(nvs, master_slot) {
        return Ok(());
    }
    if policy_engine.restore_slot_state_durably(nvs, snapshot) {
        log::error!("slot authority was not durable; prior slot authority restored durably");
        Err("could not persist client policy; request was not applied".into())
    } else {
        log::error!(
            "FATAL: slot authority not durable and prior authority could not be restored durably"
        );
        Err("fatal storage error: could not restore prior client policy; \
             take the device offline for USB recovery"
            .into())
    }
}

fn connect_success_response(request_id: &str, client_secret: &str) -> String {
    if client_secret.is_empty() {
        nip46::build_connect_response(request_id).unwrap_or_default()
    } else {
        nip46::build_connect_response_with_secret(request_id, client_secret).unwrap_or_default()
    }
}

fn metadata_name(value: &Value) -> Option<String> {
    let metadata = match value {
        Value::String(s) => serde_json::from_str::<Value>(s).ok()?,
        Value::Object(_) => value.clone(),
        _ => return None,
    };

    metadata
        .get("name")
        .and_then(|name| name.as_str())
        .filter(|name| !name.is_empty())
        .map(|name| name.to_string())
}

fn connect_app_label(params: &[Value]) -> String {
    // Standard NIP-46 connect params are:
    // [remote_pubkey, secret, permissions, metadata].
    // Older Heartwood clients placed metadata at params[2], so keep a fallback.
    // The app names itself, so its name is cut to the slot label cap rather
    // than refused (`policy::truncate_slot_label`).
    let name = params
        .get(3)
        .and_then(metadata_name)
        .or_else(|| params.get(2).and_then(metadata_name))
        .unwrap_or_default();
    match heartwood_common::policy::truncate_slot_label(&name) {
        cut if cut.len() == name.len() => name,
        cut => cut.to_string(),
    }
}

/// Return the 32-byte secret to use for nsec-tree derivation.
///
/// In tree modes (TreeMnemonic, TreeNsec) the stored master secret is already
/// the tree root — use it directly. In Bunker mode the stored secret is a raw
/// nsec, so apply the intermediate HMAC to produce the tree root on demand.
/// The returned bytes are wrapped in `Zeroizing` for automatic cleanup.
fn derivation_secret(
    master_secret: &[u8; 32],
    master_mode: MasterMode,
) -> Result<zeroize::Zeroizing<[u8; 32]>, &'static str> {
    if master_mode.is_tree() {
        Ok(zeroize::Zeroizing::new(*master_secret))
    } else {
        derive::nsec_to_tree_root(master_secret)
    }
}

/// Derive a child identity's signing key and x-only pubkey from its owning
/// master. Mirrors the derivation chain in `do_sign` / `handle_get_public_key`
/// (mode → tree root → derive(purpose, index)). Used by the transport layer to
/// resolve a persona that a request was addressed to by its own pubkey.
pub(crate) fn derive_identity(
    master_secret: &[u8; 32],
    master_mode: MasterMode,
    purpose: &str,
    index: u32,
) -> Result<(zeroize::Zeroizing<[u8; 32]>, [u8; 32]), String> {
    let derive_secret = derivation_secret(master_secret, master_mode)
        .map_err(|e| format!("derivation_secret: {e}"))?;
    let root =
        derive::create_tree_root(&derive_secret).map_err(|e| format!("create_tree_root: {e}"))?;
    let identity = derive::derive(&root, purpose, index).map_err(|e| format!("derive: {e}"))?;
    Ok((identity.private_key, identity.public_key))
}

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

/// Whether a plaintext request may be parsed: its byte ceiling, then the heap.
pub(crate) fn admit(json: &str) -> Result<(), request_cost::Refusal> {
    let budget = nip46::request_ceiling(
        json,
        crate::board::MAX_SIGN_BYTES,
        crate::board::MAX_SIGN_BYTES_OBJECT,
    ) + heartwood_common::types::SIGN_RESPONSE_OVERHEAD;
    request_cost::admit_request(json, budget, crate::relay::heap_now())
}

/// Dispatch a NIP-46 request frame.
///
/// Returns a JSON response string for all methods. The caller is responsible
/// for framing and sending it — as a plaintext 0x03 frame or encrypted 0x11
/// frame depending on the transport. sign_event runs the interactive approval
/// loop and returns a JSON string for all outcomes (approved, denied, timed out).
pub fn handle_request(
    frame: Frame,
    master_secret: &[u8; 32],
    master_label: &str,
    master_mode: MasterMode,
    master_slot: u8,
    secp: &Arc<Secp256k1<SignOnly>>,
    display: &mut Display<'_>,
    buttons: &crate::button::Buttons<'_>,
    policy_engine: &mut PolicyEngine,
    identity_caches: &mut Vec<crate::identity_cache::IdentityCache>,
    client_pubkey: Option<&[u8; 32]>,
    nvs: &mut esp_idf_svc::nvs::EspNvs<esp_idf_svc::nvs::NvsDefault>,
    personas: &mut Vec<crate::personas::LoadedPersona>,
) -> String {
    // Bound the request BEFORE serde_json sees it, as the relay and the
    // encrypted path both do. MAX_PAYLOAD_SIZE admits a 32 KB frame, and
    // unescaping the event NIP-46 carries as a string would then ask for ~64 KB
    // in one contiguous block: the allocator aborts and the chip reboots rather
    // than refusing. The guard below runs after parsing and cannot help.
    //
    // This is the plaintext frame, so the payload IS the request. JSON is
    // UTF-8, so one that is not is refused here, where it cannot reach the
    // parser without having been measured.
    let Ok(json) = core::str::from_utf8(&frame.payload) else {
        log::warn!("NIP-46 request is not UTF-8; refusing");
        return nip46::build_invalid_request_response(
            nip46::recover_request_id(&frame.payload).unwrap_or("unknown"),
            -3,
        );
    };
    if let Err(refusal) = admit(json) {
        log::warn!("NIP-46 request of {} bytes refused ({refusal:?})", json.len());
        return request_cost::refusal_response(json, refusal)
            .unwrap_or_else(|| build_error_json("unknown", -3, refusal.message()));
    }

    let request = match nip46::parse_request(&frame.payload) {
        Ok(r) => r,
        Err(e) => {
            log::warn!("Failed to parse NIP-46 request: {e}");
            return nip46::build_invalid_request_response(
                nip46::recover_request_id(&frame.payload).unwrap_or("unknown"),
                -3,
            );
        }
    };
    drop(frame);

    handle_parsed_request(
        request,
        master_secret,
        master_label,
        master_mode,
        master_slot,
        secp,
        display,
        buttons,
        policy_engine,
        identity_caches,
        client_pubkey,
        nvs,
        personas,
    )
}

/// How the physical approval for a request is being obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDecision {
    /// Put the card up and block here until the operator answers. The USB
    /// paths use this: the host is synchronously waiting on the reply frame,
    /// so deferring would buy nothing.
    Interactive,
    /// Never block. Return [`Dispatch::NeedsApproval`] at the point the card
    /// would have gone up, so a caller with a loop to keep alive can hold the
    /// ask on screen itself and re-enter once the button is done (#64).
    Deferred,
    /// The operator has already completed the hold for this exact request.
    /// Skip the card and dispatch as approved.
    ButtonApproved,
    /// A guardian verdict answered the park this exact request was raised as
    /// (#160). It is an approval, but it is not a press: it skips only the
    /// cards a verdict may answer
    /// ([`nip46::Nip46Method::verdict_may_answer_card`], the bearer-note set,
    /// and then only because the notice carried the card's own preview).
    /// Any other card refuses here rather than being pressed by proxy, so a
    /// scalar hand-off or a wallet pairing can never be approved from a
    /// phone.
    VerdictApproved,
}

/// What the operator is being asked to approve, enough to draw the card.
pub enum AskCard {
    /// `identity` is the card line naming the identity the request signs as
    /// (label and short npub), present for every slot-bound remote client.
    /// `heading` replaces `HOLD TO SIGN` when the card also approves the
    /// identity (`ALLOW AS <identity>?`).
    ///
    /// `login_code` is set only for a kind 22242 login challenge carrying one
    /// valid `code` tag; the card then reads LOG IN and shows the code large.
    Sign {
        requester: String,
        kind: u64,
        identity: Option<String>,
        heading: Option<String>,
        login_code: Option<String>,
    },
    /// A card drawn by `show_master_sign_request`: the full heading, the line
    /// under it (a method name, or the app for a gate card) and a preview.
    Extension {
        heading: String,
        method: String,
        preview: String,
    },
    /// A bearer note that arrived by gift wrap (relay.rs). No client is
    /// owed an answer; the rumor rides `DeferredAsk::event`.
    Receive { title: String },
    /// A phone asked to be added as an unlock phone over the relay
    /// management channel (relay.rs, `enrol_unlock_phone`). The device
    /// operator is owed a kind-24134 answer, not a NIP-46 one.
    PhoneEnrol {
        enrol_pubkey: [u8; 32],
        label: String,
        /// The request code's words (`phone_unlock::request_words`), which
        /// the owner compares with the phone that made the key.
        words: [&'static str; heartwood_common::phone_unlock::REQUEST_CODE_WORDS],
    },
    /// The setup hold, `heartwood_approve_bundle` (one-hold pairing spec
    /// 4.2): the inverted FULL ACCESS card, a 5 s hold, a 45 s window, never
    /// shared. Its lines come from `owner_pairing::full_access_card`: the
    /// pairing's `label`, the five words of `client_pubkey` (paged at rest,
    /// all on the hold screen), the scope
    /// `act_as` grants and the `style`'s lines.
    FullAccess {
        label: String,
        client_pubkey: [u8; 32],
        act_as: Vec<String>,
        style: heartwood_common::owner_pairing::Style,
    },
    /// A site link, `heartwood_link_create` (site links design 4.4): the
    /// LINK card, a 2 s hold, a 30 s window, never shared. Relay only; the
    /// relay loop raises and answers it itself (`relay::site_link`), and
    /// the request is re-checked against the slot tables at the hold.
    SiteLink {
        card: heartwood_common::site_link::LinkCard,
        create: heartwood_common::site_link::CreateRequest,
    },
}

/// An ask handed back to a deferring caller, and handed in again once the
/// hold completes. It carries the request itself so nothing is re-parsed,
/// including `sign_event`'s already-extracted event (its `params` were taken
/// on the way in, so the request alone would no longer be dispatchable).
pub struct DeferredAsk {
    pub card: AskCard,
    pub request: nip46::Nip46Request,
    pub event: Option<UnsignedEvent>,
    /// X-only pubkey of the identity the request acts as, when identity-scoped.
    /// Part of the card's batching key, so one hold never answers asks for an
    /// identity its card did not name. The resumed dispatch re-derives the
    /// same identity from the same served pubkey and request context.
    pub identity: Option<[u8; 32]>,
    /// What the resumed dispatch must know about the first pass.
    pub resume: Resume,
}

/// Facts from a deferred ask's first pass that its resumed dispatch cannot
/// recompute.
#[derive(Debug, Clone, Copy, Default)]
pub struct Resume {
    /// Authority generation when this device card or guardian request was raised.
    pub authority_epoch: Option<u32>,
    /// Whether the CALLER sent a Heartwood context. The first pass writes a
    /// session's active identity into the request, which would otherwise read
    /// as caller-supplied on resume and be refused on a strict slot.
    pub explicit_context: bool,
    /// The card the hold answers and the identity it named. The resumed
    /// dispatch acts only if the request still needs exactly this card and
    /// acts as exactly this identity (`common::policy::resume_decision`).
    pub shown: ShownCard,
}

/// How a card's hold came out.
enum Hold {
    Approved,
    /// The caller must hand the ask back (`ApprovalDecision::Deferred`).
    Deferred,
    /// Denied or timed out: this response ends the request.
    Refused(String),
}

/// Obtain a hold on one `show_master_sign_request` card under `approval`.
///
/// `verdict_answers` says whether a guardian verdict may answer THIS card
/// (#160). It is false for every card by default, including all the gate
/// cards: a verdict covers the identity gate by being a verdict (the gate
/// reads it and asks for no card at all), so a gate card still standing here
/// means the verdict does not cover this request.
fn hold_for_card(
    approval: ApprovalDecision,
    verdict_answers: bool,
    display: &mut Display<'_>,
    buttons: &crate::button::Buttons<'_>,
    heading: &str,
    line: &str,
    preview: &str,
    request_id: &str,
) -> Hold {
    match approval {
        ApprovalDecision::Deferred => Hold::Deferred,
        ApprovalDecision::ButtonApproved => Hold::Approved,
        ApprovalDecision::VerdictApproved if verdict_answers => Hold::Approved,
        ApprovalDecision::VerdictApproved => {
            log::warn!("{line}: refused: a verdict cannot answer this card");
            Hold::Refused(build_error_json(
                request_id,
                -1,
                heartwood_common::escalate::DEVICE_APPROVAL_REQUIRED,
            ))
        }
        ApprovalDecision::Interactive => {
            let result = crate::approval::run_approval_loop(
                display,
                buttons,
                APPROVAL_TIMEOUT_SECS,
                |d, remaining| {
                    crate::oled::show_master_sign_request(d, heading, line, None, preview, remaining);
                },
            );
            match extension_approval_failure(request_id, result) {
                Some(response) => {
                    crate::oled::show_result(display, "Not approved");
                    Hold::Refused(response)
                }
                None => Hold::Approved,
            }
        }
    }
}

/// Outcome of a dispatch attempt.
pub enum Dispatch {
    /// A response to send, whatever it says.
    Answered(String),
    /// Nothing was done: this request needs a physical approval the caller
    /// asked to obtain for itself. Re-enter [`dispatch`] with the same ask
    /// and [`ApprovalDecision::ButtonApproved`] once the hold completes.
    NeedsApproval(Box<DeferredAsk>),
}

/// Dispatch an already-parsed request, blocking for any approval it needs.
///
/// Encrypted transports use this entry point so the decrypted JSON buffer can
/// be released before signing. The old frame entry point remains for plaintext
/// USB compatibility and forwards here after one parse.
#[allow(clippy::too_many_arguments)]
pub fn handle_parsed_request(
    request: nip46::Nip46Request,
    master_secret: &[u8; 32],
    master_label: &str,
    master_mode: MasterMode,
    master_slot: u8,
    secp: &Arc<Secp256k1<SignOnly>>,
    display: &mut Display<'_>,
    buttons: &crate::button::Buttons<'_>,
    policy_engine: &mut PolicyEngine,
    identity_caches: &mut Vec<crate::identity_cache::IdentityCache>,
    client_pubkey: Option<&[u8; 32]>,
    nvs: &mut esp_idf_svc::nvs::EspNvs<esp_idf_svc::nvs::NvsDefault>,
    personas: &mut Vec<crate::personas::LoadedPersona>,
) -> String {
    match dispatch(
        request,
        None,
        None,
        master_secret,
        master_label,
        master_mode,
        master_slot,
        secp,
        display,
        buttons,
        policy_engine,
        identity_caches,
        client_pubkey,
        nvs,
        personas,
        ApprovalDecision::Interactive,
    ) {
        Dispatch::Answered(json) => json,
        // Unreachable: only a Deferred caller is ever handed an ask back.
        Dispatch::NeedsApproval(ask) => {
            log::error!("interactive dispatch deferred an approval; refusing");
            build_error_json(&ask.request.id, -4, "internal approval error")
        }
    }
}

/// Dispatch an already-parsed request under an explicit approval decision.
///
/// `prepared_event` re-supplies `sign_event`'s event when resuming a deferred
/// ask; pass `None` for a fresh request.
#[allow(clippy::too_many_arguments)]
pub fn dispatch(
    request: nip46::Nip46Request,
    prepared_event: Option<UnsignedEvent>,
    // A resumed ask's `DeferredAsk::resume`; `None` for a fresh request.
    resume: Option<Resume>,
    master_secret: &[u8; 32],
    master_label: &str,
    master_mode: MasterMode,
    master_slot: u8,
    secp: &Arc<Secp256k1<SignOnly>>,
    display: &mut Display<'_>,
    buttons: &crate::button::Buttons<'_>,
    policy_engine: &mut PolicyEngine,
    identity_caches: &mut Vec<crate::identity_cache::IdentityCache>,
    client_pubkey: Option<&[u8; 32]>,
    nvs: &mut esp_idf_svc::nvs::EspNvs<esp_idf_svc::nvs::NvsDefault>,
    personas: &mut Vec<crate::personas::LoadedPersona>,
    approval: ApprovalDecision,
) -> Dispatch {
    let mut deferred: Option<Box<DeferredAsk>> = None;
    let json = dispatch_inner(
        request,
        prepared_event,
        resume,
        master_secret,
        master_label,
        master_mode,
        master_slot,
        secp,
        display,
        buttons,
        policy_engine,
        identity_caches,
        client_pubkey,
        nvs,
        personas,
        approval,
        &mut deferred,
    );
    match deferred {
        Some(ask) => Dispatch::NeedsApproval(ask),
        None => Dispatch::Answered(json),
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_inner(
    mut request: nip46::Nip46Request,
    prepared_event: Option<UnsignedEvent>,
    resume: Option<Resume>,
    master_secret: &[u8; 32],
    master_label: &str,
    master_mode: MasterMode,
    master_slot: u8,
    secp: &Arc<Secp256k1<SignOnly>>,
    display: &mut Display<'_>,
    buttons: &crate::button::Buttons<'_>,
    policy_engine: &mut PolicyEngine,
    identity_caches: &mut Vec<crate::identity_cache::IdentityCache>,
    client_pubkey: Option<&[u8; 32]>,
    // Registry access for the storage-full refusal on derivation and for the
    // remove/rename extensions, which mutate the persisted registry directly.
    // Every path here is behind the pre-dispatch policy gates above the match.
    nvs: &mut esp_idf_svc::nvs::EspNvs<esp_idf_svc::nvs::NvsDefault>,
    personas: &mut Vec<crate::personas::LoadedPersona>,
    approval: ApprovalDecision,
    // Set instead of answering when `approval` is `Deferred` and the request
    // reaches a point that would have put a card up. The returned String is
    // ignored in that case.
    deferred: &mut Option<Box<DeferredAsk>>,
) -> String {
    // Enforce the ceiling we advertise in FIRMWARE_INFO, before anything
    // allocates at signing size.
    //
    // Sited here, at the one point every transport funnels through, rather
    // than on the individual entry paths. USB plaintext, USB encrypted and
    // relay all reach dispatch by different routes, and only some of them had
    // any size guard: response_transportable covers the encrypted and relay
    // RESPONSE, but nothing bounded the request on the way in, on any path.
    //
    // Both failures this prevents were measured on a V4 on 2026-08-06. Over
    // USB it signed 28672 bytes of content and then PANICKED on 32000, which
    // MAX_PAYLOAD_SIZE (32768) admits without complaint. Over the relay it
    // signed 16384 and then panicked on 20480, leaving the breadcrumb
    // "relay inbound event (heap 130k)" — with 130 KB still free, so this is
    // not a plain out-of-memory, and a size ceiling is the reliable defence
    // rather than a heap threshold.
    //
    // The allowance over MAX_SIGN_BYTES covers the event's own JSON
    // scaffolding — pubkey, created_at, kind, tags — which wraps the content.
    //
    // params[0] arrives in one of two encodings and BOTH must be measured. The
    // object form used to return None from as_str() and take `unwrap_or(0)`,
    // which skipped this guard entirely: the only thing standing in front of it
    // was the pre-parse budget in relay.rs, and nothing at all on the USB path.
    // Its ceiling is higher because it costs no unescape pass, not because it is
    // unbounded.
    if request.method == "sign_event" || request.method == SIGN_EVENT_COMPACT {
        let (event_bytes, limit) = match request.params.first() {
            Some(Value::String(s)) => (
                s.len(),
                crate::board::MAX_SIGN_BYTES + heartwood_common::types::SIGN_RESPONSE_OVERHEAD,
            ),
            Some(Value::Object(object)) => {
                // Measure the parts that carry size, rather than re-serialising
                // the event just to length it: that copy is the cost this whole
                // guard exists to avoid.
                let content = object
                    .get("content")
                    .and_then(Value::as_str)
                    .map(str::len)
                    .unwrap_or(0);
                let tags = object
                    .get("tags")
                    .and_then(Value::as_array)
                    .map(|tags| {
                        tags.iter()
                            .flat_map(|tag| tag.as_array().into_iter().flatten())
                            .filter_map(Value::as_str)
                            .map(str::len)
                            .sum::<usize>()
                    })
                    .unwrap_or(0);
                // Same rule as the pre-parse budget in relay.rs, and it must stay
                // the same: an object that still wants the full event echoed back
                // pays the reply allocation, so it gets the standard ceiling.
                let ceiling = if request.method == SIGN_EVENT_COMPACT {
                    crate::board::MAX_SIGN_BYTES_OBJECT
                } else {
                    crate::board::MAX_SIGN_BYTES
                };
                (
                    content.saturating_add(tags),
                    ceiling + heartwood_common::types::SIGN_RESPONSE_OVERHEAD,
                )
            }
            _ => (0, crate::board::MAX_SIGN_BYTES),
        };
        if event_bytes > limit {
            log::warn!(
                "sign_event event is {event_bytes} B; this board signs at most {limit} B"
            );
            return nip46::build_error_response(
                &request.id,
                -4,
                "event is too large for this signer",
            )
            .unwrap_or_default();
        }
    }

    // Capture caller intent before a legacy session's active identity may be
    // resolved into this field below. Only a caller-supplied context is a
    // strict-policy redirection attempt.
    let explicit_heartwood_context =
        resume.map_or(request.heartwood.is_some(), |resume| resume.explicit_context);

    log::info!(
        "NIP-46 request: method={} id={} master_slot={}",
        request.method,
        request.id,
        master_slot,
    );

    // If no heartwood context in the request, resolve from the session's
    // active identity (set by a prior heartwood_switch call).
    // A resumed ask keeps the context its card was shown with: a switch while
    // the card waited must not change who the hold acts as.
    if request.heartwood.is_none() && resume.is_none() {
        if let Some(context) =
            resolve_active_context(policy_engine, identity_caches, client_pubkey, master_slot)
        {
            log::info!(
                "Resolving active identity: purpose={} index={}",
                context.purpose,
                context.index,
            );
            request.heartwood = Some(context);
        }
    }

    let method = nip46::Nip46Method::from_str(&request.method);
    // Provisioning always derives from the selected root. A caller-selected
    // context would make the word "root" ambiguous, even though the handler
    // itself never reads it, so reject it at the protocol boundary.
    if method.requires_fresh_physical_approval() && explicit_heartwood_context {
        return build_error_json(&request.id, -3, "rendezvous provision does not accept a Heartwood context");
    }
    let sign_event = if let Some(event) = prepared_event {
        // Resuming a deferred ask: `params` was emptied when the event was
        // parsed on the first pass, so the event comes back in with the ask
        // rather than being parsed a second time.
        Some(Ok(event))
    } else if matches!(method, nip46::Nip46Method::SignEvent) {
        // Parse once, by value, then release the stringified event before any
        // approval UI, signing or response construction begins.
        Some(nip46::parse_unsigned_event_owned(std::mem::take(
            &mut request.params,
        )))
    } else {
        None
    };
    let event_kind = sign_event
        .as_ref()
        .and_then(|event| event.as_ref().ok())
        .map(|event| event.kind);
    // A login challenge (kind 22242 with a `code` tag) shows its code on the
    // card. One whose code cannot be shown is refused outright: never sign
    // what the owner cannot compare, and never fall back to an ordinary card.
    let login_class = sign_event
        .as_ref()
        .and_then(|event| event.as_ref().ok())
        .map(|event| heartwood_common::policy::classify_login(event.kind, &event.tags));
    if matches!(login_class, Some(heartwood_common::policy::LoginChallenge::Malformed)) {
        log::warn!("sign_event: refused: malformed login challenge");
        return build_error_json(&request.id, -3, "malformed login challenge");
    }
    let login_challenge = login_class.is_some_and(|class| class != heartwood_common::policy::LoginChallenge::No);

    // Determine the client pubkey for policy lookups.
    // In encrypted mode (passthrough), it comes from the frame header.
    // In legacy mode, the bridge injects `_client_pubkey` into the JSON.
    let client_hex = if let Some(pk) = client_pubkey {
        heartwood_common::hex::hex_encode(pk)
    } else {
        // Legacy mode — bridge injects the relay event author as _client_pubkey.
        request.legacy_client_pubkey.take().unwrap_or_default()
    };
    if !client_hex.is_empty() && heartwood_common::policy::decode_client_key(&client_hex).is_none() {
        return build_error_json(&request.id, -3, "invalid client credential");
    }
    let has_client = !client_hex.is_empty();
    let client_is_bound =
        has_client && policy_engine.find_slot_by_pubkey(master_slot, &client_hex).is_some();
    // One-hold pairing (spec 4.1, 4.6): the owner-status probe and narrow are
    // answered here, before the tier check, with no card, for the caller's
    // own slot. The tier is decided from the method name alone, so left to
    // it they would prompt (legacy), be refused (strict) or be parked for a
    // guardian (escalate), and a status question must do none of those.
    // Site links (site links design 4.5) are made over the board's relay
    // connection, where the card queue and the ledger live; the relay loop
    // answers them before dispatch. The USB-bridged cable and the Pi get
    // this refusal, before any tier, card or slot is looked at; in the WiFi
    // loop a cable copy is NACKed before it gets here
    // (`site_link::cable_nacks`), so nothing is published for it.
    if method.is_site_link() {
        let refusal = heartwood_common::site_link::LinkError::RelayOnly;
        return build_error_json(&request.id, refusal.code(), refusal.message());
    }
    if method.answered_before_tier() {
        return answer_owner_method(&request, &method, policy_engine, nvs, master_slot, &client_hex, has_client, client_is_bound);
    }
    let requester_label = if has_client {
        format!("{} {}", &client_hex[..8], signing_requester_label(policy_engine, master_slot, &client_hex))
    } else {
        "direct app".to_string()
    };
    let tier = if has_client {
        policy_engine.check_for_event(master_slot, &client_hex, &method, event_kind, login_challenge)
    } else {
        heartwood_common::policy::ApprovalTier::ButtonRequired
    };
    // Bearer-note disclosure and destruction are pinned always-ask: naming
    // them in a slot policy must never silence the button (the note-locker
    // goal doc's recorded decision — cheap to relax later, impossible to
    // un-leak). The pin runs the SAME pre-dispatch gate below, so Deferred
    // callers hold the card exactly like any other extension ask.
    //
    // The pin is about policy, not about who answers. An approval of THIS
    // request satisfies it: the operator's hold, or, on an escalate slot,
    // the guardian's verdict for the park this request was raised as, which
    // arrives here as `ButtonApproved` from `relay::complete_parked` (#160).
    let tier = if method.pinned_physical() {
        heartwood_common::policy::ApprovalTier::ButtonRequired
    } else {
        tier
    };

    // Requests that can enter the physical approval loop are served remotely
    // only to a slot-bound client. Besides blocking unapproved identity-state
    // mutation, this protects the single-threaded shelf signer from strangers
    // keeping it permanently inside repeated 30-second sign prompts. Direct
    // USB retains its physical-possession semantics.
    if unbound_remote_request_denied(has_client, client_is_bound, &method) {
        log::warn!("{}: refused — unbound client", request.method);
        return build_error_json(&request.id, -1, "unauthorised");
    }

    // This ceremony is relay/device scoped by design. Direct USB has physical
    // possession, but not a bound NIP-46 client identity to put on the
    // receipt, so it cannot become a scalar hand-off backdoor.
    if method.requires_fresh_physical_approval() && !has_client {
        return build_error_json(&request.id, -1, "unauthorised");
    }

    // SECURITY BOUNDARY: one pure gate (`heartwood_common::policy::gate_request`,
    // which the relay's pre-dispatch plan calls too) decides, for a remote
    // client: the exact v2 ceiling; an explicit Heartwood context on a strict
    // slot (strict authority names methods and kinds for the identity relay
    // routing selects, never a caller-chosen child); whether the client may act
    // as the identity whose key the request will use (the served identity, or
    // the child a caller context or session active identity derives from it);
    // and whether it may list identities. Direct USB keeps physical-possession
    // semantics. The gate runs before any card or match arm, so a new method
    // cannot bypass it by omitting approval code.
    let note_scoped = heartwood_common::policy::method_uses_served_key(&request.method);
    // A resumed ask re-derives the same identity: the served key is resolved
    // again from the same pubkey and the context travels in the request.
    let (gate, identity) = match plan_gate(
        policy_engine,
        master_slot,
        &client_hex,
        has_client,
        &method,
        &request.method,
        event_kind,
        tier,
        explicit_heartwood_context,
        request.heartwood.as_ref(),
        master_secret,
        master_mode,
        secp,
    ) {
        Ok(plan) => plan,
        Err(()) => return build_error_json(&request.id, -4, "key derivation failure"),
    };
    let gate_card = match gate {
        Gate::Deny => {
            log::warn!("{}: refused — outside slot policy or identity scope", request.method);
            return build_error_json(&request.id, -1, "unauthorised");
        }
        Gate::Allow => None,
        Gate::Card(kind) => Some(kind),
    };
    let identity_label = identity.as_ref().map(|pubkey| {
        identity_label_for(personas, master_label, pubkey, request.heartwood.as_ref().filter(|_| !note_scoped))
    });
    let identity_line = identity
        .as_ref()
        .zip(identity_label.as_deref())
        .map(|(pubkey, label)| heartwood_common::encoding::identity_card_line(label, pubkey));
    // A sign carries ALLOW AS on its own card, so the owner sees the kind with
    // the identity and presses once.
    let allow_sign = matches!(method, nip46::Nip46Method::SignEvent)
        && matches!(gate_card, Some(CardKind::AllowAs { .. }));

    // Validate replay, trusted expiry and receipt storage *before* raising a
    // card. A retried or stale request must not consume another physical hold.
    if method.requires_fresh_physical_approval() {
        if let Err(error) = rendezvous_provision_preflight(&request, nvs, master_slot) {
            return build_error_json(&request.id, -1, error);
        }
    }

    // Zero-trust USB (FW-M2): with a bridge secret provisioned, an
    // unauthenticated plaintext-USB peer (`has_client == false`) must not use
    // the master as a NIP-44/04 decrypt oracle nor mutate the persisted
    // persona registry — those need SESSION_AUTH first. A device with NO
    // bridge secret deliberately keeps this open direct-USB tier: a locally
    // cabled app is then the whole trust anchor (physical-possession
    // semantics), which the tethered setup flows rely on.
    if !has_client
        && !policy_engine.bridge_authenticated
        && matches!(
            method,
            nip46::Nip46Method::Nip44Decrypt
                | nip46::Nip46Method::Nip04Decrypt
                | nip46::Nip46Method::HeartwoodDerive
                | nip46::Nip46Method::HeartwoodDerivePersona
                | nip46::Nip46Method::HeartwoodRemovePersona
                | nip46::Nip46Method::HeartwoodRenamePersona
                | nip46::Nip46Method::HeartwoodRecover
        )
        && crate::session::read_bridge_secret(nvs).is_some()
    {
        log::warn!(
            "{}: refused — bridge secret provisioned; USB channel needs SESSION_AUTH first",
            request.method
        );
        return build_error_json(&request.id, -1, "unauthorised");
    }

    // #129: a collect is `heartwood_note_export` then `heartwood_note_spent`,
    // and both are pinned ButtonRequired, so the owner used to hold the button
    // twice for one note. The second hold bought nothing: by the time it runs
    // the mint has already burned the note. So an approved export leaves a
    // single-use grant, and the spend mark for THAT note, from THAT client,
    // inside a short window, runs with no card.
    //
    // It has to be consulted HERE and not only in the dispatcher: on this path
    // the card decision is made before the command runs at all. The method's
    // policy pin is untouched; `always_requires_button()` still answers true
    // for `heartwood_note_spent`, because this is a runtime grant the owner
    // just earned, not a change to what the method is.
    let spend_granted = matches!(method, nip46::Nip46Method::HeartwoodNoteSpent)
        && spend_grant_covers(&request.method, &request.params, &client_hex);
    if spend_granted {
        log::info!("{}: riding the export hold just approved for this note", request.method);
    }
    // A ButtonRequired tier is meaningful only if the handler actually stops
    // for the button. Keep this single gate before dispatch so a new extension
    // cannot accidentally mutate state merely by omitting approval code from
    // its individual match arm. Strict v2 denials returned above never prompt.
    // A switch's press is the gate's SWITCH TO card, never a second one.
    let persona_route = if matches!(method, nip46::Nip46Method::HeartwoodDerivePersona) {
        route_persona_derive(&request.params, personas, secp, master_secret)
    } else {
        None
    };
    // Refused before any card: a press could only end in the same refusal.
    if persona_route == Some(nip46::PersonaDeriveRoute::Refuse) {
        log::warn!("{}: refused — addressed to a persona", request.method);
        return build_error_json(&request.id, -1, nip46::PERSONA_DERIVE_NEEDS_MASTER);
    }
    // A persona asked for itself answers with itself: nothing is written and
    // the client already acts as it.
    let rederive_lookup = persona_route == Some(nip46::PersonaDeriveRoute::SelfLookup)
        || (has_client
            && persona_route == Some(nip46::PersonaDeriveRoute::Master)
            && persona_rederive_is_lookup(
                &request.params,
                policy_engine,
                master_slot,
                &client_hex,
                personas,
                master_secret,
                master_mode,
            ));
    if rederive_lookup {
        log::info!("{}: an existing persona this app may act as; no card", request.method);
    }
    // The setup hold raises its own FULL ACCESS card below, never the
    // generic extension card.
    let own_card = !spend_granted
        && !rederive_lookup
        && !method.always_shows_own_card()
        && !matches!(gate_card, Some(CardKind::SwitchTo { .. }))
        && remote_extension_requires_approval(has_client, &method, tier);

    // A switch card names, approves and switches to one resolved pubkey. A
    // fresh request resolves the target now; a resumed one keeps the pubkey
    // its card showed, and only if that identity is still in the cache.
    let switch_target_now = matches!(gate_card, Some(CardKind::SwitchTo { .. })).then(|| {
        match resume {
            Some(resume) => resume.shown.identity.filter(|pubkey| {
                switch_target_exists(pubkey, identity_caches, master_slot, master_secret, master_mode, secp)
            }),
            None => switch_target(&request.params, identity_caches, master_slot, master_secret, master_mode, secp),
        }
    });
    let shown_now = ShownCard {
        card: gate_card,
        identity: match switch_target_now {
            Some(target) => target,
            None => identity,
        },
    };
    if resume.is_some_and(|r| !policy_engine.approval_is_current(r.authority_epoch)) {
        return build_error_json(&request.id, -1, "approval_changed: pairing or permissions changed; send the request again");
    }

    // A hold answers exactly the card it was shown on, for exactly the
    // identity it named. Never act on or record an identity the card did not.
    if let Some(resume) = resume {
        // Whether the slot itself now holds what the shown card grants (an
        // earlier ask in the same batch recorded it), as opposed to a verdict.
        let recorded = policy_engine
            .find_slot_by_pubkey(master_slot, &client_hex)
            .is_some_and(|slot| match resume.shown.card {
                Some(CardKind::AllowAs { .. }) => shown_now
                    .identity
                    .as_ref()
                    .is_some_and(|pubkey| heartwood_common::policy::client_identity_approved(slot, Some(&client_hex), pubkey)),
                Some(CardKind::ListIds) => {
                    slot.allowed_methods.iter().any(|m| m == "heartwood_list_identities")
                }
                _ => false,
            });
        match resume_decision(&resume.shown, shown_now.card, shown_now.identity.as_ref(), own_card, recorded) {
            ResumeDecision::Proceed => {}
            ResumeDecision::IdentityChanged => {
                log::warn!("{}: refused: identity changed while the card waited", request.method);
                return build_error_json(&request.id, -1, "unauthorised");
            }
            ResumeDecision::CardChanged => {
                return build_error_json(&request.id, -1, "approval changed while waiting; send the request again");
            }
            ResumeDecision::OwnCardNext => {
                return build_error_json(&request.id, -1, "identity approved; send the request again");
            }
        }
    }

    // One-hold pairing (spec 4.1, 4.3): the setup hold. Validated before its
    // card, on every pass (a resumed ask is checked again against the
    // registry; the slot's authority epoch was checked above), then the
    // FULL ACCESS card and its 5 s hold, then one durable slot step.
    if matches!(method, nip46::Nip46Method::HeartwoodApproveBundle) {
        return approve_bundle(
            request,
            Resume {
                authority_epoch: policy_engine.approval_epoch(),
                explicit_context: explicit_heartwood_context,
                shown: shown_now,
            },
            master_secret,
            master_mode,
            master_slot,
            secp,
            display,
            buttons,
            policy_engine,
            identity_caches,
            nvs,
            personas,
            &client_hex,
            approval,
            deferred,
        );
    }

    // The gate's own card, before the method's flow: ALLOW AS <identity>?
    // (this app may act as the identity for every method; recorded unless the
    // list is full), NPUB AS <identity>? (one derived pubkey, recorded nowhere)
    // or LIST IDS FOR <app>? (adds the method to a legacy slot).
    if let Some(kind) = gate_card.filter(|_| !allow_sign) {
        // The identity a SWITCH TO card names and approves: the switch target,
        // resolved exactly as the switch arm resolves it.
        let (identity, identity_label) = match kind {
            CardKind::SwitchTo { .. } => {
                let target = shown_now.identity;
                let label = target.as_ref().map(|pubkey| {
                    let context = cached_context(pubkey, identity_caches, master_slot);
                    identity_label_for(personas, master_label, pubkey, context.as_ref())
                });
                (target, label)
            }
            _ => (identity, identity_label.clone()),
        };
        let (heading, preview) = match kind {
            CardKind::ListIds => (
                heartwood_common::encoding::card_heading("LIST IDS FOR", &requester_label),
                "names and npubs".to_string(),
            ),
            _ => (
                heartwood_common::encoding::card_heading(
                    match kind {
                        CardKind::NpubAs => "NPUB AS",
                        CardKind::ListIds => "LIST IDS FOR",
                        CardKind::SwitchTo { record: false } | CardKind::AllowAs { record: false } => "ONCE AS",
                        CardKind::SwitchTo { record: true } => "REMEMBER AS",
                        CardKind::AllowAs { record: true } => "REMEMBER AS",
                    },
                    identity_label.as_deref().unwrap_or("?"),
                ),
                identity.as_ref().map(heartwood_common::encoding::short_npub).unwrap_or_default(),
            ),
        };
        // A gate card under a verdict means the verdict does not cover this
        // request: never pressed by proxy, and never recorded.
        match hold_for_card(approval, false, display, buttons, &heading, &requester_label, &preview, &request.id) {
            Hold::Refused(response) => return response,
            Hold::Deferred => {
                *deferred = Some(Box::new(DeferredAsk {
                    card: AskCard::Extension { heading, method: requester_label, preview },
                    request,
                    event: None,
                    identity,
                    resume: Resume { authority_epoch: policy_engine.approval_epoch(), explicit_context: explicit_heartwood_context, shown: shown_now },
                }));
                return String::new();
            }
            Hold::Approved => {}
        }
        let snapshot = policy_engine.snapshot_slot_state(master_slot);
        let changed = match (kind, identity.as_ref()) {
            (CardKind::AllowAs { record: true } | CardKind::SwitchTo { record: true }, Some(pubkey)) => {
                policy_engine.record_identity(master_slot, Ok(&client_hex), pubkey)
            }
            (CardKind::ListIds, _) => policy_engine.grant_list_identities(master_slot, &client_hex),
            _ => false,
        };
        if let Err(response) = persist_grant(policy_engine, nvs, master_slot, &request.id, snapshot, changed) {
            return response;
        }
    }
    if own_card {
        // A note card shows the money, not the method name: amount, mint
        // and (for send) the recipient, as the cable path already does.
        let note_card = if method.requires_fresh_physical_approval() {
            match rendezvous_provision_preview(&request.params) {
                Ok(preview) => Some(("PROVISION RENDEZVOUS", preview)),
                Err(error) => return build_error_json(&request.id, -3, error),
            }
        } else if matches!(method, nip46::Nip46Method::HeartwoodPairWallet) {
            let label = pair_wallet_label(&request.params);
            Some(("PAIR NEW WALLET", format!("for '{label}'\nit will see your notes")))
        } else if is_note_method(&method) {
            let cmd = heartwood_common::note_cmd::note_cmd_for_method(&request.method, &request.params).ok();
            if let Some(refusal) = cmd.as_ref().and_then(|cmd| crate::notes::relay_precheck(cmd, master_secret)) {
                if !matches!(
                    approval,
                    ApprovalDecision::ButtonApproved | ApprovalDecision::VerdictApproved
                ) {
                    return build_error_json(&request.id, -1, refusal);
                }
            }
            cmd.and_then(|cmd| crate::notes::relay_card(&cmd, Some(master_secret)))
        } else {
            None
        };
        let preview = match note_card {
            Some((_, title)) => title,
            None => extension_approval_preview(&requester_label, &request.params),
        };
        let heading = crate::oled::master_sign_heading(master_label);
        match hold_for_card(
            approval,
            method.verdict_may_answer_card(),
            display,
            buttons,
            &heading,
            &request.method,
            &preview,
            &request.id,
        ) {
            Hold::Refused(response) => return response,
            Hold::Deferred => {
                *deferred = Some(Box::new(DeferredAsk {
                    card: AskCard::Extension { heading, method: request.method.clone(), preview },
                    request,
                    event: None,
                    identity: None,
                    resume: Resume { authority_epoch: policy_engine.approval_epoch(), explicit_context: explicit_heartwood_context, shown: shown_now },
                }));
                return String::new();
            }
            Hold::Approved => {}
        }
    }

    // The signing card carries the identity decision: an unapproved identity
    // raises a sign that policy would auto-approve to the physical prompt.
    let sign_tier = if allow_sign {
        heartwood_common::policy::ApprovalTier::ButtonRequired
    } else {
        tier
    };

    match request.method.as_str() {
        "sign_event" | SIGN_EVENT_COMPACT => {
            let event = match sign_event.expect("sign_event request must prepare an event") {
                Ok(event) => event,
                Err(e) => {
                    log::warn!("sign_event: bad event format: {e}");
                    return build_error_json(&request.id, -3, "bad event format");
                }
            };
            match sign_tier {
                heartwood_common::policy::ApprovalTier::AutoApprove => {
                    log::info!("sign_event: auto-approved by policy");
                    crate::confirm::present(
                        display,
                        crate::confirm::Card {
                            requester: requester_label.clone(),
                            kind: event.kind,
                            auto: true,
                        },
                    );
                    match handle_auto_sign(master_secret, master_mode, secp, &request, event) {
                        Ok(json) => json,
                        Err(e) => build_error_json(&request.id, -4, &e),
                    }
                }
                heartwood_common::policy::ApprovalTier::OledNotify => {
                    crate::confirm::present(
                        display,
                        crate::confirm::Card {
                            requester: requester_label.clone(),
                            kind: event.kind,
                            auto: true,
                        },
                    );
                    match handle_auto_sign(master_secret, master_mode, secp, &request, event) {
                        Ok(json) => json,
                        Err(e) => build_error_json(&request.id, -4, &e),
                    }
                }
                heartwood_common::policy::ApprovalTier::ButtonRequired => {
                    let heading = allow_sign.then(|| {
                        heartwood_common::encoding::card_heading(
                            // A login keeps saying so: an identity grant must
                            // never turn the card into an unexplained number.
                            if login_challenge {
                                "LOG IN AS"
                            } else if matches!(gate_card, Some(CardKind::AllowAs { record: false })) {
                                "ONCE AS"
                            } else {
                                "REMEMBER AS"
                            },
                            identity_label.as_deref().unwrap_or_default(),
                        )
                    });
                    if matches!(approval, ApprovalDecision::Deferred) {
                        *deferred = Some(Box::new(DeferredAsk {
                            card: AskCard::Sign {
                                requester: requester_label.clone(),
                                kind: event.kind,
                                identity: identity_line.clone(),
                                heading,
                                login_code: login_code_of(&event),
                            },
                            request,
                            event: Some(event),
                            identity,
                            resume: Resume {
                                authority_epoch: policy_engine.approval_epoch(),
                                explicit_context: explicit_heartwood_context,
                                shown: shown_now,
                            },
                        }));
                        return String::new();
                    }
                    // A verdict never presses a sign card. Reaching here under
                    // one means no approve-once window lifted this sign, so
                    // the verdict does not cover it and the hold is still
                    // owed at the device (#160).
                    if matches!(approval, ApprovalDecision::VerdictApproved) {
                        log::warn!("sign_event: refused: a verdict cannot answer this card");
                        return build_error_json(
                            &request.id,
                            -1,
                            heartwood_common::escalate::DEVICE_APPROVAL_REQUIRED,
                        );
                    }
                    // Taken before any authority change a successful sign
                    // makes, so a failed write can undo all of it.
                    let identity_snapshot =
                        allow_sign.then(|| policy_engine.snapshot_slot_state(master_slot));
                    let result = if matches!(approval, ApprovalDecision::ButtonApproved) {
                        sign_approved_event(
                            master_secret,
                            master_mode,
                            secp,
                            display,
                            &request,
                            &requester_label,
                            event,
                        )
                    } else {
                        handle_sign_event(
                            master_secret,
                            master_mode,
                            secp,
                            display,
                            buttons,
                            &request,
                            &requester_label,
                            identity_line.as_deref(),
                            heading.as_deref(),
                            event,
                        )
                    };
                    let is_success = nip46::response_succeeded(&result);
                    if has_client && is_success {
                        // Upgrade the slot to full signing if not already.
                        if let Some(slot) =
                            policy_engine.find_slot_by_pubkey(master_slot, &client_hex)
                        {
                            let idx = slot.slot_index;
                            policy_engine.upgrade_to_signing(master_slot, idx);
                        }
                        if let (Some(snapshot), Some(pubkey)) = (identity_snapshot, identity.as_ref()) {
                            let changed = heartwood_common::policy::press_records_identity(gate_card, login_challenge)
                                && policy_engine.record_identity(master_slot, Ok(&client_hex), pubkey);
                            if let Err(response) = persist_grant(
                                policy_engine,
                                nvs,
                                master_slot,
                                &request.id,
                                snapshot,
                                changed,
                            ) {
                                return response;
                            }
                        }
                    }
                    result
                }
                heartwood_common::policy::ApprovalTier::Denied => {
                    log::warn!("sign_event: refused — outside exact slot policy");
                    build_error_json(&request.id, -1, "unauthorised")
                }
            }
        }

        "get_public_key" => handle_get_public_key(master_secret, master_mode, secp, &request),

        "connect" => {
            // params[0] is the client pubkey; params[1] is the optional secret;
            // params[2] is permissions; params[3] is optional JSON metadata.
            if has_client {
                if let Ok(pk_bytes) = hex_decode_32_safe(&client_hex) {
                    policy_engine.get_or_create_session(pk_bytes, master_slot);
                }
            }

            let app_label = connect_app_label(&request.params);

            let client_secret = request.params.get(1).and_then(|v| v.as_str()).unwrap_or("");
            if client_secret.is_empty() {
                // No secret -- accept but no slot assigned. Stranger path.
                connect_success_response(&request.id, client_secret)
            } else if !has_client {
                build_error_json(&request.id, -1, "missing client pubkey")
            } else {
                // Look up slot by secret.
                match policy_engine.find_slot_by_secret(master_slot, client_secret) {
                    None => {
                        log::warn!(
                            "connect: secret mismatch from {}",
                            &client_hex[..16.min(client_hex.len())]
                        );
                        build_error_json(&request.id, -1, "unauthorised")
                    }
                    Some(slot) => {
                        let slot_index = slot.slot_index;
                        let slot_label = slot.label.clone();
                        // The authority that matters for a rebind (DS-H2): can
                        // this slot sign RIGHT NOW. A stored signing grant whose
                        // method ceiling no longer lists sign_event is not
                        // currently exercisable and keeps the flash-only path.
                        let slot_can_sign =
                            slot.allowed_methods.iter().any(|m| m == "sign_event");
                        // Classify against the pre-mutation state: this is what
                        // decides how the client's key is treated below, and
                        // whether the owner must hold before it is bound.
                        let class = classify_connect_pubkey(slot, &client_hex);
                        let card = connect_card(slot, &client_hex);
                        // #75: mutations must be durable before acknowledgement.
                        // Capture the rollback snapshot fallibly only when a
                        // branch is actually going to mutate slot state (after
                        // any physical hold), avoiding an OOM clone on `Current`.
                        let mut bind_snapshot = None;
                        let mut flash_non_signing_rebind = false;

                        match class {
                            ConnectPubkeyClass::Current => {
                                // Same pubkey reconnecting -- no-op, no flash.
                                log::info!(
                                    "Slot {} ({}) reconnected (same pubkey)",
                                    slot_index,
                                    slot_label
                                );
                            }
                            ConnectPubkeyClass::Known => {
                                let Some(snap) = policy_engine.try_snapshot_slot_state(master_slot) else {
                                    return build_error_json(&request.id, -4, "device low on memory; retry shortly");
                                };
                                // Retained client of this pairing: silent rebind
                                // back to it. `assign_pubkey_to_slot` preserves
                                // unique-slot ownership and the current-key
                                // display; it does not re-seed identity because
                                // `slot_authorizes` already sees this key.
                                if !policy_engine.assign_pubkey_to_slot(
                                    master_slot,
                                    slot_index,
                                    client_hex.clone(),
                                ) {
                                    return build_error_json(&request.id, -1, "client_capacity: remove an unused device from this pairing first");
                                }
                                log::info!(
                                    "Slot {} ({}) reconnected (retained client)",
                                    slot_index,
                                    slot_label
                                );
                                bind_snapshot = Some(snap);
                            }
                            ConnectPubkeyClass::FirstUse => {
                                let Some(snap) = policy_engine.try_snapshot_slot_state(master_slot) else {
                                    return build_error_json(&request.id, -4, "device low on memory; retry shortly");
                                };
                                // First-ever binding of the slot. Preserve the
                                // historic semantics even when sign_event is
                                // already in the ceiling: the holder supplied
                                // the slot secret, and operator-issued unused
                                // pairing retains first-connect semantics rather
                                // than inheriting an existing authority.
                                if !policy_engine.assign_pubkey_to_slot(
                                    master_slot,
                                    slot_index,
                                    client_hex.clone(),
                                ) {
                                    return build_error_json(&request.id, -1, "client_capacity: remove an unused device from this pairing first");
                                }
                                // A site link's first bind inside the minute
                                // after its hold (site links design 4.2):
                                // this key also gets the identity grant, so
                                // the site's first signature asks nothing.
                                // The entry goes whatever the outcome; a
                                // late bind or another credential gets none.
                                // Written with the bind below.
                                if let Some(identity) = crate::relay::site_link::take_on_bind(
                                    master_slot,
                                    slot_index,
                                    client_secret,
                                ) {
                                    policy_engine.record_identity(master_slot, Ok(&client_hex), &identity);
                                }
                                // Update label from app metadata if slot is still "default".
                                if !app_label.is_empty() {
                                    policy_engine.with_slots_keeping_approvals(master_slot, |slots| {
                                        if let Some(s) =
                                            slots.iter_mut().find(|s| s.slot_index == slot_index)
                                        {
                                            if s.label == "default" {
                                                s.label = app_label.clone();
                                            }
                                        }
                                    });
                                }
                                log::info!(
                                    "Slot {} ({}) assigned to {}",
                                    slot_index,
                                    slot_label,
                                    &client_hex[..16.min(client_hex.len())]
                                );
                                bind_snapshot = Some(snap);
                            }
                            ConnectPubkeyClass::Unknown => {
                                // New ephemeral key, or an evicted/revoked one,
                                // for a slot with prior history.
                                //
                                // DS-H2: a slot whose policy currently includes
                                // sign_event must never SILENTLY re-bind to a
                                // new client key — the slot secret is a bearer
                                // credential, so a captured bunker URI would
                                // otherwise inherit the slot's whole approved
                                // signing authority with only a transient OLED
                                // flash. The swap now needs the same physical
                                // hold as any other authority grant. (Spec
                                // deviation, deliberate: connect-slots-design
                                // §"Connect Flow" specified the flash; the audit
                                // showed the flash is not an approval.)
                                //
                                // A full pairing takes the hold whether or not
                                // it can sign, because binding the key pushes
                                // the oldest device out (#228).
                                if let Some(card) = card {
                                    let preview = format!("{}... / {}", &client_hex[..8], slot_label);
                                    let heading = "ADD DEVICE".to_string();
                                    match hold_for_card(approval, false, display, buttons, &heading, card.line(), &preview, &request.id) {
                                        Hold::Refused(response) => return response,
                                        Hold::Deferred => {
                                            *deferred = Some(Box::new(DeferredAsk {
                                                card: AskCard::Extension {
                                                    heading,
                                                    method: card.line().to_string(),
                                                    preview,
                                                },
                                                request,
                                                event: None,
                                                identity: None,
                                                resume: Resume { authority_epoch: policy_engine.approval_epoch(), ..Resume::default() },
                                            }));
                                            return String::new();
                                        }
                                        Hold::Approved => {}
                                    }
                                }
                                let Some(snap) = policy_engine.try_snapshot_slot_state(master_slot) else {
                                    return build_error_json(&request.id, -4, "device low on memory; retry shortly");
                                };
                                // On a pairing that can sign, the hold approves this new
                                // client for the served identity; existing clients retain
                                // their own consent. On one that cannot, it only lets the
                                // client in, and its first use still asks.
                                if !policy_engine.assign_pubkey_to_slot(
                                    master_slot,
                                    slot_index,
                                    client_hex.clone(),
                                ) {
                                    return build_error_json(&request.id, -1, "client_capacity: remove an unused device from this pairing first");
                                }
                                if slot_can_sign {
                                    if let Some(served) =
                                        effective_identity(master_secret, master_mode, secp, None)
                                    {
                                        policy_engine.record_identity(master_slot, Err(slot_index), &served);
                                    }
                                } else {
                                    flash_non_signing_rebind = card.is_none();
                                }
                                log::info!("Slot {} ({}) pubkey swapped", slot_index, slot_label);
                                bind_snapshot = Some(snap);
                            }
                        }

                        // Answer only once the bind is on flash. Before #75 a
                        // full NVS let `connect` report success while the slot
                        // kept no key, so the client believed it was paired and
                        // every later request failed as an unknown client.
                        if let Some(snap) = bind_snapshot {
                            if let Err(reason) = persist_bind_or_rollback(
                                policy_engine,
                                nvs,
                                master_slot,
                                snap,
                            ) {
                                return build_error_json(&request.id, -4, &reason);
                            }
                            if flash_non_signing_rebind {
                                crate::oled::show_auto_approved(
                                    display,
                                    &slot_label,
                                    "reconnected",
                                );
                            }
                        }

                        connect_success_response(&request.id, client_secret)
                    }
                }
            }
        }

        "ping" => nip46::build_ping_response(&request.id).unwrap_or_default(),

        // Encrypt/decrypt as the master's identity are safe ONLY for a client
        // bound to a connect slot (which lifts `tier` to AutoApprove/OledNotify)
        // or for the physically-present direct-USB path (no remote client at
        // all — `has_client` is false there). A *remote* client that is not
        // slot-bound lands on ButtonRequired; we refuse rather than act as an
        // encryption/decryption oracle for keys addressed to the master.
        //
        // This is the fix for the relay-path oracle: `handle_nip46_event`
        // dispatches for ANY event author, so without this gate an unbound
        // relay peer could send `nip44_decrypt([alice, C])` and get back the
        // plaintext of any NIP-44 message Alice sent to the master (the ECDH
        // key is master_secret × alice, so the MAC verifies regardless of who
        // asks). `has_client` keeps the local USB user (client = None)
        // unaffected — physical possession is its own authorisation.
        "nip44_encrypt" | "nip44_decrypt" | "nip04_encrypt" | "nip04_decrypt"
            if has_client
                && matches!(
                    tier,
                    heartwood_common::policy::ApprovalTier::ButtonRequired
                        | heartwood_common::policy::ApprovalTier::Denied
                ) =>
        {
            log::warn!("{}: refused — unbound client", request.method);
            build_error_json(&request.id, -1, "unauthorised")
        }

        "nip44_encrypt" => handle_nip44_encrypt(master_secret, master_mode, &request),

        "nip44_decrypt" => handle_nip44_decrypt(master_secret, master_mode, &request),

        "nip04_encrypt" => handle_nip04_encrypt(master_secret, master_mode, &request),

        "nip04_decrypt" => handle_nip04_decrypt(master_secret, master_mode, &request),

        "heartwood_derive" => {
            let derive_secret = match derivation_secret(master_secret, master_mode) {
                Ok(s) => s,
                Err(e) => return build_error_json(&request.id, -4, e),
            };
            let nip46::DeriveParams { purpose, index } =
                match nip46::DeriveParams::from_params(&request.params) {
                    Ok(p) => p,
                    Err(e) => return build_error_json(&request.id, -3, e),
                };

            let cache = match identity_caches
                .iter_mut()
                .find(|c| c.master_slot == master_slot)
            {
                Some(c) => c,
                None => {
                    return build_error_json(&request.id, -4, "no identity cache for this master")
                }
            };

            let len_before = cache.identities.len();
            match cache.derive_and_cache(&derive_secret, purpose, index, None) {
                Ok(idx) => {
                    // Persist a NEW registry entry before answering, and fail
                    // the request when the write fails: the capacity pre-check
                    // counts entries, but a chunk write can still fail under
                    // blob-page pressure, and a success answer for an
                    // unpersisted identity evaporates at reboot (#67). The
                    // post-request sweep remains as a retry for strays only.
                    let pubkey = cache.identities[idx].public_key;
                    if !crate::personas::contains_pubkey(personas, &pubkey) {
                        if let Err(full) = crate::personas::capacity_check(nvs, crate::personas::AvatarRoom::Drop) {
                            if cache.identities.len() > len_before {
                                cache.identities.truncate(len_before);
                            }
                            log::warn!("heartwood_derive: refused — {full}");
                            return build_error_json(&request.id, -4, full);
                        }
                        let (purpose, index, name) = {
                            let id = &cache.identities[idx];
                            (id.purpose.clone(), id.index, id.persona_name.clone())
                        };
                        if let Err(e) = crate::personas::add(
                            nvs,
                            master_slot,
                            &purpose,
                            index,
                            name.as_deref(),
                            &pubkey,
                            crate::personas::AvatarRoom::Drop,
                        ) {
                            if cache.identities.len() > len_before {
                                cache.identities.truncate(len_before);
                            }
                            log::warn!("heartwood_derive: registry write failed — {e}");
                            return build_error_json(&request.id, -4, e);
                        }
                        personas.push(crate::personas::LoadedPersona {
                            master_slot,
                            purpose,
                            index,
                            name,
                            pubkey,
                        });
                    }
                    let id = &cache.identities[idx];
                    let result = serde_json::json!({
                        "npub": id.npub,
                        "purpose": id.purpose,
                        "index": id.index,
                    });
                    nip46::build_result_response(&request.id, &result.to_string())
                        .unwrap_or_default()
                }
                Err(e) => build_error_json(&request.id, -4, e),
            }
        }

        "heartwood_derive_persona" => {
            let derive_secret = match derivation_secret(master_secret, master_mode) {
                Ok(s) => s,
                Err(e) => return build_error_json(&request.id, -4, e),
            };
            let nip46::PersonaParams { name, index } =
                match nip46::PersonaParams::from_params(&request.params) {
                    Ok(p) => p,
                    Err(e) => return build_error_json(&request.id, -3, e),
                };
            if let Err(e) = validate_persona_name(name) {
                return build_error_json(&request.id, -3, e);
            }
            // Reserved persona namespace (PROTOCOL v1.1 §3.1) — the same purpose
            // signet, the library, and the CLI's `derive persona` use, so a
            // persona reproduces byte-for-byte across all of them.
            let purpose = format!("nostr:persona:{name}");
            match route_persona_derive(&request.params, personas, secp, master_secret) {
                Some(nip46::PersonaDeriveRoute::Refuse) => {
                    return build_error_json(&request.id, -1, nip46::PERSONA_DERIVE_NEEDS_MASTER);
                }
                Some(nip46::PersonaDeriveRoute::SelfLookup) => {
                    if let Some(persona) = served_persona(personas, secp, master_secret) {
                        let result = serde_json::json!({
                            "npub": heartwood_common::encoding::encode_npub(&persona.pubkey),
                            "purpose": persona.purpose,
                            "index": persona.index,
                            "personaName": name,
                        });
                        return nip46::build_result_response(&request.id, &result.to_string())
                            .unwrap_or_default();
                    }
                }
                _ => {}
            }

            let cache = match identity_caches
                .iter_mut()
                .find(|c| c.master_slot == master_slot)
            {
                Some(c) => c,
                None => {
                    return build_error_json(&request.id, -4, "no identity cache for this master")
                }
            };

            let len_before = cache.identities.len();
            match cache.derive_and_cache(&derive_secret, &purpose, index, Some(name.to_string())) {
                Ok(idx) => {
                    // Same clean storage-full refusal as heartwood_derive:
                    // re-deriving an already-registered persona still succeeds
                    // (it is a lookup), only a NEW registry entry is refused.
                    // A new entry is persisted before answering and the
                    // request fails when the write fails (#67) — a success
                    // answer must mean the persona survives reboot.
                    let pubkey = cache.identities[idx].public_key;
                    let newly_registered = !crate::personas::contains_pubkey(personas, &pubkey);
                    if newly_registered {
                        if let Err(full) = crate::personas::capacity_check(nvs, crate::personas::AvatarRoom::Drop) {
                            if cache.identities.len() > len_before {
                                cache.identities.truncate(len_before);
                            }
                            log::warn!("heartwood_derive_persona: refused — {full}");
                            return build_error_json(&request.id, -4, full);
                        }
                        let (reg_purpose, reg_index, reg_name) = {
                            let id = &cache.identities[idx];
                            (id.purpose.clone(), id.index, id.persona_name.clone())
                        };
                        if let Err(e) = crate::personas::add(
                            nvs,
                            master_slot,
                            &reg_purpose,
                            reg_index,
                            reg_name.as_deref(),
                            &pubkey,
                            crate::personas::AvatarRoom::Drop,
                        ) {
                            if cache.identities.len() > len_before {
                                cache.identities.truncate(len_before);
                            }
                            log::warn!("heartwood_derive_persona: registry write failed — {e}");
                            return build_error_json(&request.id, -4, e);
                        }
                        personas.push(crate::personas::LoadedPersona {
                            master_slot,
                            purpose: reg_purpose,
                            index: reg_index,
                            name: reg_name,
                            pubkey,
                        });
                    }
                    // Rule D (one-hold pairing spec 6): on an owner pairing, a
                    // derive that newly registered this name records it for
                    // the client that made it, card-approved or auto-approved
                    // alike, while the grant list has room. Never a real
                    // identity (`natural-person`, `dependant-<n>-np`), never a
                    // lookup of a name already registered. Durable before the
                    // answer, like every grant.
                    if newly_registered
                        && has_client
                        && policy_engine
                            .find_slot_by_pubkey(master_slot, &client_hex)
                            .is_some_and(|slot| heartwood_common::owner_pairing::rule_d_records(slot, name, true))
                    {
                        let snapshot = policy_engine.snapshot_slot_state(master_slot);
                        let changed = policy_engine.record_identity(master_slot, Ok(&client_hex), &pubkey);
                        if let Err(response) =
                            persist_grant(policy_engine, nvs, master_slot, &request.id, snapshot, changed)
                        {
                            return response;
                        }
                        log::info!("heartwood_derive_persona: recorded for its owner pairing (Rule D)");
                    }
                    let id = &cache.identities[idx];
                    let result = serde_json::json!({
                        "npub": id.npub,
                        "purpose": id.purpose,
                        "index": id.index,
                        "personaName": name,
                    });
                    nip46::build_result_response(&request.id, &result.to_string())
                        .unwrap_or_default()
                }
                Err(e) => build_error_json(&request.id, -4, e),
            }
        }

        "heartwood_remove_persona" => {
            // Params: [persona pubkey hex]. Registry-only: the derivation tree
            // is untouched, so re-deriving the same purpose later reproduces
            // the identity. Gated like every mutating extension (unbound
            // remote clients never reach here; ButtonRequired tiers stop for
            // the physical button above).
            let pubkey_hex = match request.params.first().and_then(|v| v.as_str()) {
                Some(hex) if hex.len() == 64 => hex,
                _ => return build_error_json(&request.id, -3, "params[0] must be a persona pubkey (64-char hex)"),
            };
            let pubkey: [u8; 32] = match heartwood_common::hex::hex_decode(pubkey_hex)
                .ok()
                .and_then(|v| v.try_into().ok())
            {
                Some(pk) => pk,
                None => return build_error_json(&request.id, -3, "params[0] must be a persona pubkey (64-char hex)"),
            };
            match crate::personas::remove_by_pubkey(nvs, &pubkey) {
                Ok(true) => {
                    if let Some(idx) = crate::personas::find_by_pubkey(personas, &pubkey) {
                        personas.remove(idx);
                    }
                    // Purge the cache too, or the post-request persistence
                    // loop re-adds the persona immediately. Sessions hold
                    // active-identity indices into this cache, so fix them up
                    // as the removal shifts entries.
                    if let Some(cache) = identity_caches
                        .iter_mut()
                        .find(|c| c.master_slot == master_slot)
                    {
                        if let Some(cidx) =
                            cache.identities.iter().position(|i| i.public_key == pubkey)
                        {
                            cache.identities.remove(cidx);
                            for session in policy_engine
                                .sessions
                                .iter_mut()
                                .filter(|s| s.master_slot == master_slot)
                            {
                                match session.active_identity {
                                    Some(ai) if ai == cidx => session.active_identity = None,
                                    Some(ai) if ai > cidx => {
                                        session.active_identity = Some(ai - 1)
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    nip46::build_result_response(&request.id, "{\"removed\":true}")
                        .unwrap_or_default()
                }
                Ok(false) => build_error_json(&request.id, -3, "no such persona"),
                Err(e) => build_error_json(&request.id, -4, e),
            }
        }

        "heartwood_rename_persona" => {
            // Params: [persona pubkey hex, new name or empty to clear]. Label
            // only — purpose, index and pubkey are untouched.
            let pubkey_hex = match request.params.first().and_then(|v| v.as_str()) {
                Some(hex) if hex.len() == 64 => hex,
                _ => return build_error_json(&request.id, -3, "params[0] must be a persona pubkey (64-char hex)"),
            };
            let pubkey: [u8; 32] = match heartwood_common::hex::hex_decode(pubkey_hex)
                .ok()
                .and_then(|v| v.try_into().ok())
            {
                Some(pk) => pk,
                None => return build_error_json(&request.id, -3, "params[0] must be a persona pubkey (64-char hex)"),
            };
            let raw_name = request
                .params
                .get(1)
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if raw_name.len() > 64 {
                return build_error_json(&request.id, -3, "persona name too long (64 bytes max)");
            }
            let name = if raw_name.is_empty() { None } else { Some(raw_name) };
            match crate::personas::rename_by_pubkey(nvs, &pubkey, name) {
                Ok(true) => {
                    if let Some(idx) = crate::personas::find_by_pubkey(personas, &pubkey) {
                        personas[idx].name = name.map(|n| n.to_string());
                    }
                    if let Some(cache) = identity_caches
                        .iter_mut()
                        .find(|c| c.master_slot == master_slot)
                    {
                        if let Some(id) =
                            cache.identities.iter_mut().find(|i| i.public_key == pubkey)
                        {
                            id.persona_name = name.map(|n| n.to_string());
                        }
                    }
                    nip46::build_result_response(&request.id, "{\"renamed\":true}")
                        .unwrap_or_default()
                }
                Ok(false) => build_error_json(&request.id, -3, "no such persona"),
                Err(e) => build_error_json(&request.id, -4, e),
            }
        }

        "heartwood_switch" => {
            let nip46::SwitchParams { target, index_hint } =
                match nip46::SwitchParams::from_params(&request.params) {
                    Ok(p) => p,
                    Err(e) => return build_error_json(&request.id, -3, e),
                };

            // A carded switch goes to exactly the pubkey its card named.
            let carded = switch_target_now.map(|target| target.ok_or(()));
            if let Some(Err(())) = carded {
                return build_error_json(&request.id, -4, "identity not found in cache");
            }
            let carded = carded.and_then(Result::ok);
            let served_pubkey = effective_identity(master_secret, master_mode, secp, None);
            let to_master = match carded {
                Some(pubkey) => Some(pubkey) == served_pubkey,
                None => target == "master",
            };

            // "master" resets to the master identity — return its npub.
            if to_master {
                // Clear active identity on the session.
                if let Some(cpk) = client_pubkey {
                    if let Some(session) = policy_engine.get_or_create_session(*cpk, master_slot) {
                        session.active_identity = None;
                    }
                }
                use heartwood_common::encoding::encode_npub;
                let pubkey_result = secp256k1::Keypair::from_seckey_slice(secp, master_secret)
                    .map(|kp| {
                        let (xonly, _) = kp.x_only_public_key();
                        encode_npub(&xonly.serialize())
                    })
                    .map_err(|_| "invalid master secret".to_string());
                return match pubkey_result {
                    Ok(npub) => {
                        crate::oled::show_identity_switch(display, master_label, "master", &npub);
                        let result =
                            serde_json::json!({ "npub": npub, "purpose": "master", "index": 0 });
                        nip46::build_result_response(&request.id, &result.to_string())
                            .unwrap_or_default()
                    }
                    Err(e) => build_error_json(&request.id, -4, &e),
                };
            }

            let cache = match identity_caches
                .iter_mut()
                .find(|c| c.master_slot == master_slot)
            {
                Some(c) => c,
                None => {
                    return build_error_json(&request.id, -4, "no identity cache for this master")
                }
            };

            // Search by npub, then persona name, then purpose+index, unless a
            // card already fixed the pubkey.
            let found = match carded {
                Some(pubkey) => cache.identities.iter().position(|id| id.public_key == pubkey),
                None => cache
                    .find_by_npub(target)
                    .or_else(|| cache.find_by_persona(target))
                    .or_else(|| cache.find(target, index_hint)),
            };

            match found {
                Some(idx) => {
                    // Set active identity on the client session.
                    if let Some(cpk) = client_pubkey {
                        if let Some(session) =
                            policy_engine.get_or_create_session(*cpk, master_slot)
                        {
                            session.active_identity = Some(idx);
                            log::info!("Set active identity to index {idx}");
                        }
                    }
                    let id = &cache.identities[idx];
                    // Show the completed switch after the pre-dispatch button
                    // approval, so the owner sees both the request and result.
                    crate::oled::show_identity_switch(display, master_label, &id.purpose, &id.npub);
                    let mut result = serde_json::json!({
                        "npub": id.npub,
                        "purpose": id.purpose,
                        "index": id.index,
                    });
                    if let Some(name) = &id.persona_name {
                        result["personaName"] = serde_json::json!(name);
                    }
                    nip46::build_result_response(&request.id, &result.to_string())
                        .unwrap_or_default()
                }
                None => build_error_json(&request.id, -4, "identity not found in cache"),
            }
        }

        "heartwood_list_identities" => {
            let cache = match identity_caches
                .iter()
                .find(|c| c.master_slot == master_slot)
            {
                Some(c) => c,
                None => {
                    return build_error_json(&request.id, -4, "no identity cache for this master")
                }
            };

            nip46::build_result_response(&request.id, &cache.list_json()).unwrap_or_default()
        }

        "heartwood_recover" => {
            let derive_secret = match derivation_secret(master_secret, master_mode) {
                Ok(s) => s,
                Err(e) => return build_error_json(&request.id, -4, e),
            };
            let nip46::RecoverParams { lookahead } =
                nip46::RecoverParams::from_params(&request.params);

            let cache = match identity_caches
                .iter_mut()
                .find(|c| c.master_slot == master_slot)
            {
                Some(c) => c,
                None => {
                    return build_error_json(&request.id, -4, "no identity cache for this master")
                }
            };

            match cache.recover(&derive_secret, lookahead) {
                Ok(count) => {
                    let identities_json = cache.list_json();
                    let result =
                        format!(r#"{{"recovered":{count},"identities":{identities_json}}}"#);
                    nip46::build_result_response(&request.id, &result).unwrap_or_default()
                }
                Err(e) => build_error_json(&request.id, -4, e),
            }
        }

        "heartwood_create_proof" => {
            // Proof generation not yet implemented.
            build_error_json(&request.id, -6, "not yet implemented")
        }

        "heartwood_verify_proof" => {
            // Proof verification not yet implemented.
            build_error_json(&request.id, -6, "not yet implemented")
        }

        "switch_relays" => {
            // NIP-46: the signer's relays, or null for nothing to change. The
            // relay loop answers it itself from its own relay list (relay.rs),
            // so this arm serves only the USB paths, where heartwoodd or the
            // cable owns the transport and the board has no relays to offer.
            // Clients such as Coracle send it during their handshake, and a
            // null result keeps that handshake working.
            nip46::build_result_response(&request.id, &nip46::switch_relays_result(&[], false, false))
                .unwrap_or_default()
        }

        "heartwood_capabilities" => {
            // Extension discovery — handshake-level plumbing, answerable
            // before any slot binding (auto-approved, like ping). The stubbed
            // proof methods are deliberately absent: an advertised method is
            // a promise that it works.
            const METHODS: &[&str] = &[
                "connect",
                "ping",
                "get_public_key",
                "sign_event",
                "sign_event_compact",
                "nip44_encrypt",
                "nip44_decrypt",
                "nip04_encrypt",
                "nip04_decrypt",
                "switch_relays",
                "heartwood_capabilities",
                "heartwood_derive",
                "heartwood_derive_persona",
                "heartwood_remove_persona",
                "heartwood_rename_persona",
                "heartwood_switch",
                "heartwood_list_identities",
                "heartwood_recover",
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
                "heartwood_pair_wallet",
                "heartwood_provision_rendezvous",
                // One-hold pairing (spec 4.1, 4.5, 4.6). The owner mark
                // (`heartwood_owner_vault`) is not a method and is never
                // listed.
                "heartwood_approve_bundle",
                "heartwood_owner_status",
                "heartwood_owner_narrow",
                // Site links (site links design 4.5), relay only.
                heartwood_common::site_link::METHOD_CREATE,
                heartwood_common::site_link::METHOD_STATUS,
                heartwood_common::site_link::METHOD_REVOKE,
            ];
            nip46::build_capabilities_response(&request.id, METHODS).unwrap_or_default()
        }

        "heartwood_pair_wallet" => {
            // A wallet that is already bound mints a slot for another one.
            // The only unauthenticated way onto this device stays "none":
            // the caller proved a binding, and the owner held the button for
            // this specific card. The URI's secret is shown exactly once.
            if !has_client {
                return build_error_json(&request.id, -1, "unauthorised");
            }
            let label = pair_wallet_label(&request.params);
            let mut secret_bytes = [0u8; 32];
            crate::fill_random_strong(&mut secret_bytes);
            let secret_hex = hex_encode(&secret_bytes);
            secret_bytes.iter_mut().for_each(|b| *b = 0);
            let Some(slot_index) = policy_engine.create_slot(master_slot, label.clone(), secret_hex.clone()) else {
                return build_error_json(&request.id, -1, "no free slot");
            };
            if let Err(why) = policy_engine.try_persist_slots(nvs, master_slot) {
                // A slot that would not survive a reboot is one the other
                // wallet binds to and then loses: refuse rather than mislead.
                // `storage_full` only for the growth gate's refusal; a fault
                // is not something freeing room would fix. The bare code, as
                // the wallet's other methods (`note_cmd`) answer it.
                policy_engine.revoke_slot(master_slot, slot_index);
                return build_error_json(&request.id, -1, match why {
                    crate::policy::SlotSaveError::NoRoom => "storage_full",
                    crate::policy::SlotSaveError::Failed => "storage_unavailable: pairing was not saved",
                });
            }
            let master_hex = match secp256k1::Keypair::from_seckey_slice(secp, master_secret) {
                Ok(kp) => hex_encode(&kp.x_only_public_key().0.serialize()),
                Err(_) => return build_error_json(&request.id, -1, "invalid master secret"),
            };
            let relays = crate::net_config_store::read_net_config(nvs)
                .and_then(|raw| heartwood_common::net_config::parse_net_config(&raw).ok())
                .map(|cfg| cfg.relays)
                .unwrap_or_default();
            let relay_query = relays
                .iter()
                .map(|r| format!("&relay={r}"))
                .collect::<String>();
            let uri = format!("bunker://{master_hex}?secret={secret_hex}{relay_query}");
            log::info!("{m}: slot {slot_index} '{label}' minted for another wallet", m = "heartwood_pair_wallet");
            let body = serde_json::json!({"ok": true, "slot_index": slot_index, "label": label, "uri": uri});
            nip46::build_result_response(&request.id, &body.to_string()).unwrap_or_default()
        }

        "heartwood_provision_rendezvous" => handle_rendezvous_provision(master_secret, master_mode, master_slot, secp, &request, nvs),

        m if m.starts_with("heartwood_note_") => {
            // Direct USB NIP-46 (no client) has its own surface for the
            // locker — the NOTE_CMD frame, where the blocking approval
            // belongs. The relay methods exist for bound clients only.
            if !has_client {
                log::warn!("{m}: refused — note methods serve bound clients (USB uses NOTE_CMD frames)");
                return build_error_json(&request.id, -1, "unauthorised");
            }
            match heartwood_common::note_cmd::note_cmd_for_method(m, &request.params) {
                Err(e) => build_error_json(&request.id, -3, e),
                Ok(cmd) => {
                    // Approval for the gated methods happened in the
                    // pre-dispatch gate above (pinned ButtonRequired);
                    // lifecycle rules still apply inside. Send seals the
                    // note as the served identity, so the client relays an
                    // opaque wrap and never sees k1.
                    let mut wrap = |secret: &[u8; 32],
                                    meta: &heartwood_common::note_store::NoteMeta,
                                    to: &[u8; 32]| {
                        crate::relay::seal_note_wrap(secp, master_secret, secret, meta, to)
                    };
                    // The served identity is also the root of the LUD-26
                    // shares a mint pays this npub's lightning address to
                    // (cash_address, claim_key_note), and of the keys that
                    // sign its address proofs (cash_address_proof).
                    // The client hex is 64 chars here (has_client checked
                    // it), so the decode cannot fail; an all-zero fallback
                    // would only ever fail to match a grant, which costs a
                    // card and nothing else.
                    let client = hex_decode_32(&client_hex).unwrap_or([0u8; 32]);
                    let response = crate::notes::run_note_cmd_approved(
                        &cmd.to_string(),
                        Some(&mut wrap),
                        Some(master_secret),
                        &client,
                    );
                    if response.get("ok") == Some(&serde_json::Value::Bool(true)) {
                        nip46::build_result_response(&request.id, &response.to_string())
                            .unwrap_or_default()
                    } else {
                        let code = response
                            .get("error")
                            .and_then(|v| v.as_str())
                            .unwrap_or("bad_request");
                        build_error_json(&request.id, -1, code)
                    }
                }
            }
        }

        other => {
            log::warn!("Unknown NIP-46 method: {other}");
            build_error_json(&request.id, -2, "unknown method")
        }
    }
}

fn signing_requester_label(
    policy_engine: &PolicyEngine,
    master_slot: u8,
    client_hex: &str,
) -> String {
    policy_engine
        .find_slot_by_pubkey(master_slot, client_hex)
        .map(|slot| slot.label.trim())
        .filter(|label| !label.is_empty())
        .map(|label| label.to_string())
        .unwrap_or_else(|| anonymous_client_label(client_hex))
}

/// The session's active identity (set by an approved `heartwood_switch`) as
/// a Heartwood context, when the session has one.
pub(crate) fn resolve_active_context(
    policy_engine: &PolicyEngine,
    identity_caches: &[crate::identity_cache::IdentityCache],
    client_pubkey: Option<&[u8; 32]>,
    master_slot: u8,
) -> Option<HeartwoodContext> {
    let cpk = client_pubkey?;
    let identity_idx = policy_engine
        .sessions
        .iter()
        .find(|s| s.client_pubkey == *cpk && s.master_slot == master_slot)?
        .active_identity?;
    let identity = identity_caches
        .iter()
        .find(|c| c.master_slot == master_slot)?
        .identities
        .get(identity_idx)?;
    Some(HeartwoodContext {
        purpose: identity.purpose.clone(),
        index: identity.index,
    })
}

/// X-only pubkey of the key a request will actually use: the served
/// identity's own key with no context, else the child the context derives
/// from it (the same chain `do_sign` and `resolve_signing_secret` follow).
pub(crate) fn effective_identity(
    served_secret: &[u8; 32],
    master_mode: MasterMode,
    secp: &Arc<Secp256k1<SignOnly>>,
    heartwood: Option<&HeartwoodContext>,
) -> Option<[u8; 32]> {
    match heartwood {
        Some(ctx) => derive_identity(served_secret, master_mode, &ctx.purpose, ctx.index)
            .ok()
            .map(|(_secret, pubkey)| pubkey),
        None => secp256k1::Keypair::from_seckey_slice(secp, served_secret)
            .ok()
            .map(|kp| kp.x_only_public_key().0.serialize()),
    }
}

/// The gate decision for a request and the identity it acts as, shared by the
/// handler and the relay's pre-dispatch plan so the two derive the same
/// identity and reach the same decision. `context` is the Heartwood context in
/// force (caller-supplied, or the session's active identity); `explicit_context`
/// whether the caller supplied it. `Err` when that context does not derive.
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_gate(
    policy_engine: &PolicyEngine,
    master_slot: u8,
    client_hex: &str,
    has_client: bool,
    method: &nip46::Nip46Method,
    method_name: &str,
    event_kind: Option<u64>,
    tier: heartwood_common::policy::ApprovalTier,
    explicit_context: bool,
    context: Option<&HeartwoodContext>,
    served_secret: &[u8; 32],
    master_mode: MasterMode,
    secp: &Arc<Secp256k1<SignOnly>>,
) -> Result<(Gate, Option<[u8; 32]>), ()> {
    use heartwood_common::policy::{method_uses_identity_key, method_uses_served_key};
    let slot = has_client
        .then(|| policy_engine.find_slot_by_pubkey(master_slot, client_hex))
        .flatten();
    let note_scoped = method_uses_served_key(method_name);
    let identity = if slot.is_some_and(|slot| !(slot.strict_permissions && explicit_context))
        && (note_scoped || method_uses_identity_key(method_name, context.is_some()))
    {
        // Note methods act with the served key and ignore any context.
        let context = if note_scoped { None } else { context };
        Some(effective_identity(served_secret, master_mode, secp, context).ok_or(())?)
    } else {
        None
    };
    // Rule V (one-hold pairing spec 6) counts only a context the CALLER
    // supplied: a vault purpose set as a session's active identity
    // (`resolve_active_context`) is no vault context. Built here, once, so
    // the handler and the relay's pre-dispatch planner build it the same way.
    let vault = heartwood_common::owner_pairing::VaultContext::from_explicit(
        context.filter(|_| explicit_context).map(|c| c.purpose.as_str()),
        event_kind,
    );
    let gate = policy_engine.gate_with_vault(
        master_slot,
        client_hex,
        has_client,
        method,
        method_name,
        event_kind,
        tier,
        explicit_context,
        context.is_some(),
        identity.as_ref(),
        vault,
    );
    Ok((gate, identity))
}

/// The NVS room a pre-hold check reads (the bundle's and a site link's):
/// FIRMWARE_INFO's entry stats, with the avatar cache counted reclaimable.
pub(crate) fn nvs_room(
    nvs: &esp_idf_svc::nvs::EspNvs<esp_idf_svc::nvs::NvsDefault>,
) -> Option<heartwood_common::nvs_room::NvsRoom> {
    crate::nvs_stats::read().map(|stats| heartwood_common::nvs_room::NvsRoom {
        free_entries: stats.free_entries,
        total_entries: stats.total_entries,
        reclaimable_entries: crate::nvs::avatar_reclaim(nvs),
    })
}

/// The card label of an identity: a registered persona's name (or purpose
/// tail), else an unregistered child's marked purpose tail and index, else the
/// served identity's label. See `heartwood_common::encoding::identity_label`.
pub(crate) fn identity_label_for(
    personas: &[crate::personas::LoadedPersona],
    served_label: &str,
    pubkey: &[u8; 32],
    context: Option<&HeartwoodContext>,
) -> String {
    use heartwood_common::encoding::identity_label;
    match (crate::personas::find_by_pubkey(personas, pubkey), context) {
        (Some(idx), _) => {
            let p = &personas[idx];
            identity_label(p.name.as_deref(), Some(&p.purpose), p.index, true, pubkey)
        }
        (None, Some(ctx)) => identity_label(None, Some(&ctx.purpose), ctx.index, false, pubkey),
        (None, None) => identity_label(Some(served_label), None, 0, true, pubkey),
    }
}

/// Resolve a `heartwood_switch` target to its pubkey the way an uncarded
/// switch does: `master` is the served identity, else the cache by npub,
/// persona name, then purpose and index.
fn switch_target(
    params: &[Value],
    identity_caches: &[crate::identity_cache::IdentityCache],
    master_slot: u8,
    master_secret: &[u8; 32],
    master_mode: MasterMode,
    secp: &Arc<Secp256k1<SignOnly>>,
) -> Option<[u8; 32]> {
    let nip46::SwitchParams { target, index_hint } = nip46::SwitchParams::from_params(params).ok()?;
    if target == "master" {
        return effective_identity(master_secret, master_mode, secp, None);
    }
    let cache = identity_caches.iter().find(|c| c.master_slot == master_slot)?;
    let idx = cache
        .find_by_npub(target)
        .or_else(|| cache.find_by_persona(target))
        .or_else(|| cache.find(target, index_hint))?;
    Some(cache.identities[idx].public_key)
}

/// Whether a switch card's stored target is still a switchable identity: the
/// served identity, or an entry in the identity cache.
fn switch_target_exists(
    pubkey: &[u8; 32],
    identity_caches: &[crate::identity_cache::IdentityCache],
    master_slot: u8,
    master_secret: &[u8; 32],
    master_mode: MasterMode,
    secp: &Arc<Secp256k1<SignOnly>>,
) -> bool {
    effective_identity(master_secret, master_mode, secp, None).as_ref() == Some(pubkey)
        || cached_context(pubkey, identity_caches, master_slot).is_some()
}

/// The context naming a cached identity, by pubkey.
fn cached_context(
    pubkey: &[u8; 32],
    identity_caches: &[crate::identity_cache::IdentityCache],
    master_slot: u8,
) -> Option<HeartwoodContext> {
    identity_caches
        .iter()
        .filter(|c| c.master_slot == master_slot)
        .flat_map(|c| c.identities.iter())
        .find(|id| id.public_key == *pubkey)
        .map(|id| HeartwoodContext { purpose: id.purpose.clone(), index: id.index })
}

/// Make a slot grant from a physically approved card durable before the
/// request's answer may go out, undoing it when the write does not land (the
/// connect-bind rule, #75). `snapshot` is the slot state before the grant.
fn persist_grant(
    policy_engine: &mut PolicyEngine,
    nvs: &mut esp_idf_svc::nvs::EspNvs<esp_idf_svc::nvs::NvsDefault>,
    master_slot: u8,
    request_id: &str,
    snapshot: crate::policy::SlotStateSnapshot,
    changed: bool,
) -> Result<(), String> {
    if !changed {
        return Ok(());
    }
    persist_bind_or_rollback(policy_engine, nvs, master_slot, snapshot)
        .map_err(|reason| build_error_json(request_id, -4, &reason))
}

/// Label for a client with no slot label: truncated npub, or the legacy hex
/// prefix if the pubkey string is malformed. Identification UX only —
/// approval policy does not depend on the label.
fn anonymous_client_label(client_hex: &str) -> String {
    hex_decode_32(client_hex)
        .map(|pk| heartwood_common::encoding::client_fallback_label(&pk))
        .unwrap_or_else(|| format!("client {}", &client_hex[..client_hex.len().min(8)]))
}

// ---------------------------------------------------------------------------
// Auto-sign (policy-approved, no button required)
// ---------------------------------------------------------------------------

fn handle_auto_sign(
    master_secret: &[u8; 32],
    master_mode: MasterMode,
    secp: &Arc<Secp256k1<SignOnly>>,
    request: &nip46::Nip46Request,
    event: UnsignedEvent,
) -> Result<String, String> {
    let signed = do_sign(
        event,
        master_secret,
        master_mode,
        secp,
        request.heartwood.as_ref(),
    )?;
    build_sign_reply(request, &signed)
}

// ---------------------------------------------------------------------------
// sign_event (interactive, button-required)
// ---------------------------------------------------------------------------

/// The code a login card shows for this event: set only for a login challenge
/// with one valid `code` tag (a malformed one never reaches a card).
fn login_code_of(event: &UnsignedEvent) -> Option<String> {
    match heartwood_common::policy::classify_login(event.kind, &event.tags) {
        heartwood_common::policy::LoginChallenge::Valid(code) => Some(code.to_string()),
        _ => None,
    }
}

fn handle_sign_event(
    master_secret: &[u8; 32],
    master_mode: MasterMode,
    secp: &Arc<Secp256k1<SignOnly>>,
    display: &mut Display<'_>,
    buttons: &crate::button::Buttons<'_>,
    request: &nip46::Nip46Request,
    requester_label: &str,
    identity_line: Option<&str>,
    heading: Option<&str>,
    event: UnsignedEvent,
) -> String {
    let (kind, _content_preview) = nip46::event_display_summary(&event, 50);
    let login_code = login_code_of(&event);

    // Show the signing request on the OLED and wait for button approval.
    // The countdown bar updates every second; the approval module handles
    // "Hold 2s..." feedback while the button is held down.
    let result = crate::approval::run_approval_loop(
        display,
        buttons,
        APPROVAL_TIMEOUT_SECS,
        |d, remaining| {
            crate::oled::show_sign_request_as(d, requester_label, kind, identity_line, heading, login_code.as_deref(), remaining);
        },
    );

    match result {
        ApprovalResult::Approved => sign_approved_event(
            master_secret,
            master_mode,
            secp,
            display,
            request,
            requester_label,
            event,
        ),
        ApprovalResult::Denied => {
            log::info!("sign_event: denied by user");
            crate::oled::show_result(display, "Denied");
            build_error_json(&request.id, -1, "user denied")
        }
        ApprovalResult::TimedOut => {
            log::info!("sign_event: timed out");
            // Not a failure to shout about: the prompt just expired unanswered.
            crate::oled::show_result(display, "Not signed");
            build_error_json(&request.id, -1, "timeout")
        }
    }
}

/// Sign an event whose physical approval is already in hand.
///
/// This is the tail the blocking loop runs once the operator completes the
/// hold, and the same tail the non-blocking card runs when its own hold
/// completes (#64) — one signing path, so the two approval styles cannot
/// drift apart in what they do after the button.
fn sign_approved_event(
    master_secret: &[u8; 32],
    master_mode: MasterMode,
    secp: &Arc<Secp256k1<SignOnly>>,
    display: &mut Display<'_>,
    request: &nip46::Nip46Request,
    requester_label: &str,
    event: UnsignedEvent,
) -> String {
    let (kind, _) = nip46::event_display_summary(&event, 50);
    log::info!("sign_event: approved");
    crate::oled::show_signing(display);
    match do_sign(
        event,
        master_secret,
        master_mode,
        secp,
        request.heartwood.as_ref(),
    ) {
        Ok(signed) => match build_sign_reply(request, &signed) {
            Ok(json) => {
                crate::confirm::present(
                    display,
                    crate::confirm::Card {
                        requester: requester_label.to_string(),
                        kind,
                        auto: false,
                    },
                );
                json
            }
            Err(e) => {
                log::error!("Failed to build sign response: {e}");
                crate::oled::show_result(display, "Sign error");
                let error = if e == REPLY_TOO_LARGE { REPLY_TOO_LARGE } else { "signing failed" };
                build_error_json(&request.id, -4, error)
            }
        },
        Err(ref e) => {
            log::error!("Signing failed: {e}");
            crate::oled::show_error(display, &format!("ERR:{}", &e[..e.len().min(18)]));
            esp_idf_hal::delay::FreeRtos::delay_ms(3000);
            crate::oled::show_result(display, "Sign error");
            build_error_json(&request.id, -4, "signing/derivation failure")
        }
    }
}

// ---------------------------------------------------------------------------
// do_sign — runs inline on the main thread
// ---------------------------------------------------------------------------

fn do_sign(
    mut event: UnsignedEvent,
    master_secret: &[u8; 32],
    master_mode: MasterMode,
    secp: &Arc<Secp256k1<SignOnly>>,
    heartwood: Option<&HeartwoodContext>,
) -> Result<SignedEvent, String> {
    // Derive the signing identity first -- we may need the pubkey to fill the template.
    let (mut signing_secret, hex_pubkey) = match heartwood {
        Some(ctx) => {
            let derive_secret = derivation_secret(master_secret, master_mode)
                .map_err(|e| format!("derivation_secret: {e}"))?;
            let root = derive::create_tree_root(&derive_secret)
                .map_err(|e| format!("create_tree_root: {e}"))?;
            let identity = derive::derive(&root, &ctx.purpose, ctx.index)
                .map_err(|e| format!("derive: {e}"))?;
            let pubkey_hex = hex_encode(&identity.public_key);
            let private_bytes = *identity.private_key;
            (private_bytes, pubkey_hex)
        }
        None => {
            let keypair = secp256k1::Keypair::from_seckey_slice(secp, master_secret)
                .map_err(|_| "invalid master secret".to_string())?;
            let (xonly, _) = keypair.x_only_public_key();
            let pubkey_hex = hex_encode(&xonly.serialize());
            (*master_secret, pubkey_hex)
        }
    };

    // NIP-46 spec: the signer owns the identity, so ALWAYS stamp the resolved
    // signer's pubkey onto the template before hashing — never trust a
    // client-supplied value. A pubkey that disagreed with the signer (reachable
    // now that personas exist: the client sends the master while we resolve a
    // persona) would otherwise be hashed into the event id while the returned
    // event reports `hex_pubkey`, yielding an id that fails NIP-01 verification.
    // Overwriting guarantees id, pubkey and sig all agree. Matches the esp8266
    // signer, which already overwrites unconditionally (sign_path.rs).
    event.pubkey = hex_pubkey;

    let event_id_bytes = nip46::compute_event_id(&event);

    let sig_bytes = crate::sign::sign_hash(secp, &signing_secret, &event_id_bytes)
        .map_err(|e| e.to_string())?;

    signing_secret.zeroize();

    let event_id_hex = hex_encode(&event_id_bytes);
    let sig_hex = hex_encode(&sig_bytes);

    Ok(SignedEvent {
        id: event_id_hex,
        pubkey: event.pubkey,
        created_at: event.created_at,
        kind: event.kind,
        tags: event.tags,
        content: event.content,
        sig: sig_hex,
    })
}

// ---------------------------------------------------------------------------
// get_public_key
// ---------------------------------------------------------------------------

/// Returns a NIP-46 JSON response string (or an error JSON on failure).
fn handle_get_public_key(
    master_secret: &[u8; 32],
    master_mode: MasterMode,
    secp: &Arc<Secp256k1<SignOnly>>,
    request: &nip46::Nip46Request,
) -> String {
    let pubkey_result = match &request.heartwood {
        Some(ctx) => derivation_secret(master_secret, master_mode)
            .map_err(|e| format!("derivation_secret: {e}"))
            .and_then(|ds| {
                derive::create_tree_root(&ds).map_err(|e| format!("create_tree_root: {e}"))
            })
            .and_then(|root| {
                derive::derive(&root, &ctx.purpose, ctx.index).map_err(|e| format!("derive: {e}"))
            })
            .map(|identity| hex_encode(&identity.public_key)),
        None => secp256k1::Keypair::from_seckey_slice(secp, master_secret)
            .map(|keypair| {
                let (xonly, _) = keypair.x_only_public_key();
                hex_encode(&xonly.serialize())
            })
            .map_err(|_| "invalid master secret".to_string()),
    };

    match pubkey_result {
        Ok(hex_pubkey) => match nip46::build_pubkey_response(&request.id, &hex_pubkey) {
            Ok(json) => {
                log::info!("get_public_key: built pubkey response for {hex_pubkey}");
                json
            }
            Err(e) => {
                log::error!("Failed to build pubkey response: {e}");
                build_error_json(&request.id, -4, "failed to build response")
            }
        },
        Err(e) => {
            log::error!("get_public_key failed: {e}");
            build_error_json(&request.id, -4, "signing/derivation failure")
        }
    }
}

// ---------------------------------------------------------------------------
// nip44_encrypt
// ---------------------------------------------------------------------------

fn handle_nip44_encrypt(
    master_secret: &[u8; 32],
    master_mode: MasterMode,
    request: &nip46::Nip46Request,
) -> String {
    let nip46::CryptoParams { peer_pubkey: peer_hex, payload: plaintext } =
        match nip46::CryptoParams::from_params(&request.params) {
            Ok(p) => p,
            Err(e) => return build_error_json(&request.id, -3, e),
        };
    if !crypto_fits(request, plaintext) {
        return reply_too_large(&request.id);
    }

    let mut signing_secret =
        match resolve_signing_secret(master_secret, master_mode, request.heartwood.as_ref()) {
            Ok(s) => s,
            Err(e) => {
                log::error!("nip44_encrypt: key derivation failed: {e}");
                return build_error_json(&request.id, -4, "key derivation failure");
            }
        };

    let peer_bytes = match hex_decode_32(peer_hex) {
        Some(b) => b,
        None => {
            signing_secret.zeroize();
            return build_error_json(&request.id, -3, "peer pubkey must be 64-char hex");
        }
    };

    let conv_key = match nip44::get_conversation_key(&signing_secret, &peer_bytes) {
        Ok(k) => k,
        Err(e) => {
            signing_secret.zeroize();
            log::error!("nip44_encrypt: conversation key failed: {e}");
            return build_error_json(&request.id, -4, "conversation key derivation failed");
        }
    };
    signing_secret.zeroize();

    let nonce = random_nonce_32();
    match nip44::encrypt(&conv_key, plaintext, &nonce) {
        Ok(ciphertext) => {
            build_crypto_reply(&request.id, &ciphertext)
        }
        Err(e) => {
            log::error!("nip44_encrypt: encrypt failed: {e}");
            build_error_json(&request.id, -4, "encryption failed")
        }
    }
}

// ---------------------------------------------------------------------------
// nip44_decrypt
// ---------------------------------------------------------------------------

fn handle_nip44_decrypt(
    master_secret: &[u8; 32],
    master_mode: MasterMode,
    request: &nip46::Nip46Request,
) -> String {
    let nip46::CryptoParams { peer_pubkey: peer_hex, payload: ciphertext_b64 } =
        match nip46::CryptoParams::from_params(&request.params) {
            Ok(p) => p,
            Err(e) => return build_error_json(&request.id, -3, e),
        };
    if !crypto_fits(request, ciphertext_b64) {
        return reply_too_large(&request.id);
    }

    let mut signing_secret =
        match resolve_signing_secret(master_secret, master_mode, request.heartwood.as_ref()) {
            Ok(s) => s,
            Err(e) => {
                log::error!("nip44_decrypt: key derivation failed: {e}");
                return build_error_json(&request.id, -4, "key derivation failure");
            }
        };

    let peer_bytes = match hex_decode_32(peer_hex) {
        Some(b) => b,
        None => {
            signing_secret.zeroize();
            return build_error_json(&request.id, -3, "peer pubkey must be 64-char hex");
        }
    };

    let conv_key = match nip44::get_conversation_key(&signing_secret, &peer_bytes) {
        Ok(k) => k,
        Err(e) => {
            signing_secret.zeroize();
            log::error!("nip44_decrypt: conversation key failed: {e}");
            return build_error_json(&request.id, -4, "conversation key derivation failed");
        }
    };
    signing_secret.zeroize();

    match nip44::decrypt(&conv_key, ciphertext_b64) {
        Ok(plaintext) => build_crypto_reply(&request.id, &plaintext),
        Err(e) => {
            log::error!("nip44_decrypt: decrypt failed: {e}");
            build_error_json(&request.id, -4, "decryption failed")
        }
    }
}

// ---------------------------------------------------------------------------
// nip04_encrypt
// ---------------------------------------------------------------------------

fn handle_nip04_encrypt(
    master_secret: &[u8; 32],
    master_mode: MasterMode,
    request: &nip46::Nip46Request,
) -> String {
    let nip46::CryptoParams { peer_pubkey: peer_hex, payload: plaintext } =
        match nip46::CryptoParams::from_params(&request.params) {
            Ok(p) => p,
            Err(e) => return build_error_json(&request.id, -3, e),
        };
    if !crypto_fits(request, plaintext) {
        return reply_too_large(&request.id);
    }

    let mut signing_secret =
        match resolve_signing_secret(master_secret, master_mode, request.heartwood.as_ref()) {
            Ok(s) => s,
            Err(e) => {
                log::error!("nip04_encrypt: key derivation failed: {e}");
                return build_error_json(&request.id, -4, "key derivation failure");
            }
        };

    let peer_bytes = match hex_decode_32(peer_hex) {
        Some(b) => b,
        None => {
            signing_secret.zeroize();
            return build_error_json(&request.id, -3, "peer pubkey must be 64-char hex");
        }
    };

    let shared_secret = match nip04::get_shared_secret(&signing_secret, &peer_bytes) {
        Ok(s) => s,
        Err(e) => {
            signing_secret.zeroize();
            log::error!("nip04_encrypt: shared secret failed: {e}");
            return build_error_json(&request.id, -4, "shared secret derivation failed");
        }
    };
    signing_secret.zeroize();

    let iv = random_iv_16();
    match nip04::encrypt(&shared_secret, plaintext, &iv) {
        Ok(ciphertext) => {
            build_crypto_reply(&request.id, &ciphertext)
        }
        Err(e) => {
            log::error!("nip04_encrypt: encrypt failed: {e}");
            build_error_json(&request.id, -4, "encryption failed")
        }
    }
}

// ---------------------------------------------------------------------------
// nip04_decrypt
// ---------------------------------------------------------------------------

fn handle_nip04_decrypt(
    master_secret: &[u8; 32],
    master_mode: MasterMode,
    request: &nip46::Nip46Request,
) -> String {
    let nip46::CryptoParams { peer_pubkey: peer_hex, payload: ciphertext } =
        match nip46::CryptoParams::from_params(&request.params) {
            Ok(p) => p,
            Err(e) => return build_error_json(&request.id, -3, e),
        };
    if !crypto_fits(request, ciphertext) {
        return reply_too_large(&request.id);
    }

    let mut signing_secret =
        match resolve_signing_secret(master_secret, master_mode, request.heartwood.as_ref()) {
            Ok(s) => s,
            Err(e) => {
                log::error!("nip04_decrypt: key derivation failed: {e}");
                return build_error_json(&request.id, -4, "key derivation failure");
            }
        };

    let peer_bytes = match hex_decode_32(peer_hex) {
        Some(b) => b,
        None => {
            signing_secret.zeroize();
            return build_error_json(&request.id, -3, "peer pubkey must be 64-char hex");
        }
    };

    let shared_secret = match nip04::get_shared_secret(&signing_secret, &peer_bytes) {
        Ok(s) => s,
        Err(e) => {
            signing_secret.zeroize();
            log::error!("nip04_decrypt: shared secret failed: {e}");
            return build_error_json(&request.id, -4, "shared secret derivation failed");
        }
    };
    signing_secret.zeroize();

    match nip04::decrypt(&shared_secret, ciphertext) {
        Ok(plaintext) => build_crypto_reply(&request.id, &plaintext),
        Err(e) => {
            log::error!("nip04_decrypt: decrypt failed: {e}");
            build_error_json(&request.id, -4, "decryption failed")
        }
    }
}

// ---------------------------------------------------------------------------
// Crypto helpers
// ---------------------------------------------------------------------------

/// Resolve the signing secret — master key or a derived child based on the
/// heartwood context.
fn resolve_signing_secret(
    master_secret: &[u8; 32],
    master_mode: MasterMode,
    heartwood: Option<&HeartwoodContext>,
) -> Result<[u8; 32], String> {
    match heartwood {
        Some(ctx) => {
            let derive_secret = derivation_secret(master_secret, master_mode)
                .map_err(|e| format!("derivation_secret: {e}"))?;
            let root = derive::create_tree_root(&derive_secret)
                .map_err(|e| format!("create_tree_root: {e}"))?;
            let identity = derive::derive(&root, &ctx.purpose, ctx.index)
                .map_err(|e| format!("derive: {e}"))?;
            Ok(*identity.private_key)
        }
        None => Ok(*master_secret),
    }
}

/// Decode a 64-character hex string into 32 bytes (Result version).
fn hex_decode_32_safe(hex: &str) -> Result<[u8; 32], ()> {
    hex_decode_32(hex).ok_or(())
}

/// Decode a 64-character hex string into 32 bytes.
/// Returns `None` if the string is not exactly 64 hex characters.
fn hex_decode_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut bytes = [0u8; 32];
    for i in 0..32 {
        bytes[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

/// Generate a random 32-byte nonce. Used as the NIP-44 per-message nonce —
/// routed through `fill_random` so the radio-off USB tier still gets a true
/// entropy source.
fn random_nonce_32() -> [u8; 32] {
    let mut nonce = [0u8; 32];
    crate::fill_random(&mut nonce);
    nonce
}

/// The signer alone owns expiry. Inbound request time is never accepted as a
/// clock source: without a recent relay-derived hint there is no safe way to
/// tell a live pairing request from an old QR or relay replay.
fn rendezvous_provision_preflight(request: &nip46::Nip46Request, nvs: &mut esp_idf_svc::nvs::EspNvs<esp_idf_svc::nvs::NvsDefault>, master_slot: u8) -> Result<(), &'static str> {
    let params = nip46::RendezvousProvisionParams::from_params(&request.params)?;
    let target = hex_decode_32(params.target_device_pubkey).ok_or("target device pubkey must be 64 lowercase hex characters")?;
    let now = crate::relay::wall_clock_estimate();
    if now == 0 { return Err("trusted clock unavailable"); }
    if params.expires_at <= now || params.expires_at - now > 600 { return Err("rendezvous expiry must be after signer time and within ten minutes"); }
    let mut receipts = crate::rendezvous_provision::load(nvs, master_slot)?;
    if receipts.discard_expired(now) > 0 { crate::rendezvous_provision::persist(nvs, master_slot, &receipts)?; }
    match receipts.classify(&target, params.index, params.nonce, params.expires_at) {
        ProvisionReplay::Fresh if receipts.len() < MAX_RECEIPTS => Ok(()),
        ProvisionReplay::Fresh => Err("rendezvous provision receipt store full"),
        ProvisionReplay::Exact => Err("rendezvous provision already completed"),
        ProvisionReplay::NonceReused => Err("rendezvous provision nonce already used"),
    }
}

/// The owner card must show the public approval bindings, never a scalar or
/// pairing ciphertext.
fn rendezvous_provision_preview(params: &[Value]) -> Result<String, &'static str> {
    let params = nip46::RendezvousProvisionParams::from_params(params)?;
    Ok(format!("device {}…\nindex {}\nexpires {}", &params.target_device_pubkey[..8], params.index, params.expires_at))
}

/// Execute only after the central relay/slot/physical gates. The scalar exists
/// solely in the plaintext String consumed by `encrypt_owned` for the target.
fn handle_rendezvous_provision(master_secret: &[u8; 32], master_mode: MasterMode, master_slot: u8, secp: &Arc<Secp256k1<SignOnly>>, request: &nip46::Nip46Request, nvs: &mut esp_idf_svc::nvs::EspNvs<esp_idf_svc::nvs::NvsDefault>) -> String {
    let params = match nip46::RendezvousProvisionParams::from_params(&request.params) { Ok(params) => params, Err(error) => return build_error_json(&request.id, -3, error) };
    // Repeat preflight after an asynchronous hold: another path may have
    // completed this nonce while the owner was deciding.
    if let Err(error) = rendezvous_provision_preflight(request, nvs, master_slot) { return build_error_json(&request.id, -1, error); }
    let target = match hex_decode_32(params.target_device_pubkey) { Some(target) => target, None => return build_error_json(&request.id, -3, "invalid target device pubkey") };
    let issuer = match secp256k1::Keypair::from_seckey_slice(secp, master_secret) { Ok(keypair) => keypair.x_only_public_key().0.serialize(), Err(_) => return build_error_json(&request.id, -4, "invalid master secret") };
    let (mut child_secret, child_pubkey) = match derive_identity(master_secret, master_mode, "rendezvous", params.index) { Ok(identity) => identity, Err(error) => return build_error_json(&request.id, -4, &error) };
    let record = heartwood_common::rendezvous_provision::encode_record(&issuer, &target, &child_pubkey, params.index, params.nonce, params.expires_at, &child_secret);
    let mut conversation_key = match nip44::get_conversation_key(&child_secret, &target) { Ok(key) => key, Err(error) => { child_secret.zeroize(); return build_error_json(&request.id, -4, error); } };
    child_secret.zeroize();
    let nonce = random_nonce_32();
    let ciphertext = match nip44::encrypt_owned(&conversation_key, record, &nonce) { Ok(ciphertext) => ciphertext, Err(error) => { conversation_key.zeroize(); return build_error_json(&request.id, -4, error); } };
    conversation_key.zeroize();
    let mut receipts = match crate::rendezvous_provision::load(nvs, master_slot) { Ok(receipts) => receipts, Err(error) => return build_error_json(&request.id, -4, error) };
    let receipt = RendezvousProvisionReceipt { target_device_pubkey: target, rendezvous_pubkey: child_pubkey, index: params.index, nonce_digest: heartwood_common::rendezvous_receipts::nonce_digest(params.nonce), expires_at: params.expires_at };
    if let Err(error) = receipts.record(receipt) { return build_error_json(&request.id, -1, error); }
    if let Err(error) = crate::rendezvous_provision::persist(nvs, master_slot, &receipts) { return build_error_json(&request.id, -4, error); }
    // These values are fixed-width encodings or were validated by
    // `RendezvousProvisionParams`, so hand-building this compact public
    // envelope cannot admit JSON syntax from a caller. Keeping it direct also
    // avoids pulling serde's map machinery into the constrained Heltec-v3
    // release image.
    let result = format!(
        "{{\"v\":1,\"p\":\"{}\",\"d\":\"{}\",\"rz\":\"{}\",\"u\":\"rendezvous\",\"i\":{},\"n\":\"{}\",\"e\":{},\"c\":\"{}\"}}",
        hex_encode(&issuer),
        params.target_device_pubkey,
        hex_encode(&child_pubkey),
        params.index,
        params.nonce,
        params.expires_at,
        ciphertext,
    );
    nip46::build_result_response(&request.id, &result).unwrap_or_default()
}

/// Generate a random 16-byte IV for per-message NIP-04 encryption. Same
/// entropy-source guarantee as `random_nonce_32`.
fn random_iv_16() -> [u8; 16] {
    let mut iv = [0u8; 16];
    crate::fill_random(&mut iv);
    iv
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Build a NIP-46 error response JSON string.
/// Falls back to an empty string on serialisation failure (should never occur).
/// The label a new slot is minted under, from `params[0].label`, bounded
/// and ASCII so the card and the slot list stay legible.
fn pair_wallet_label(params: &[Value]) -> String {
    let raw = params
        .first()
        .and_then(|p| p.get("label"))
        .and_then(|v| v.as_str())
        .unwrap_or("another wallet");
    let clean: String = raw.chars().filter(|c| c.is_ascii_graphic() || *c == ' ').take(24).collect();
    if clean.trim().is_empty() { "another wallet".to_string() } else { clean.trim().to_string() }
}

fn build_error_json(request_id: &str, code: i32, message: &str) -> String {
    nip46::build_error_response(request_id, code, message).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use heartwood_common::nip46;
    use heartwood_common::policy::{ApprovalTier, ConnectSlot};

    use heartwood_common::policy::{gate_request, Gate, GateRequest};

    // The pure gates' own tests (unbound refusal, the central extension
    // gate, the slot-mutation snapshot table) are in nip46_gates.rs, where
    // common's host build runs them.
    use super::{connect_success_response, extension_approval_failure, remote_extension_requires_approval};
    use crate::approval::ApprovalResult;
    use crate::policy::PolicyEngine;

    /// The handler's pre-dispatch refusal of a policy denial, which the pure
    /// gate now owns.
    fn denied_before_dispatch(has_client: bool, tier: ApprovalTier) -> bool {
        gate_request(&GateRequest {
            client_pubkey: None,
            has_client,
            slot: None,
            method: "ping",
            tier,
            explicit_context: false,
            has_context: false,
            identity: None,
            verdict: false,
        }) == Gate::Deny
    }

    /// The handler's refusal of a caller-supplied context on a strict slot.
    fn strict_slot_denies_explicit_context(has_client: bool, strict: bool, explicit: bool) -> bool {
        let engine = engine_with_slot(strict, &["sign_event"]);
        let slot = &engine.list_slots(0)[0];
        gate_request(&GateRequest {
            client_pubkey: None,
            has_client,
            slot: Some(slot),
            method: "connect",
            tier: ApprovalTier::AutoApprove,
            explicit_context: explicit,
            has_context: explicit,
            identity: None,
            verdict: false,
        }) == Gate::Deny
    }

    const CLIENT_HEX: &str =
        "1111111111111111111111111111111111111111111111111111111111111111"; // pragma: allow-secret — fixed test vector

    fn engine_with_slot(strict: bool, allowed_methods: &[&str]) -> PolicyEngine {
        let mut engine = PolicyEngine::new();
        engine.slots_mut(0).push(ConnectSlot {
            slot_index: 0,
            label: "handler regression".into(),
            secret: [0x22; 32],
            current_pubkey: Some(heartwood_common::hex::parse_key_hex(CLIENT_HEX).unwrap()),
            allowed_methods: allowed_methods.iter().copied().collect(),
            allowed_kinds: vec![],
            auto_approve: true,
            signing_approved: allowed_methods.contains(&"sign_event"),
            strict_permissions: strict,
            authorized_pubkeys: vec![],
            escalate: false,
            petition_on_deny: false,
            audit_child_wrap: false,
            guardian_notice_wrap: false,
            bound_identity: None,
            approved_identities: String::new(),
            was_bound: false,
            client_grants: None,
        });
        engine
    }

    #[test]
    fn strict_denial_blocks_every_extension_before_handler_dispatch() {
        let engine = engine_with_slot(true, &["get_public_key", "sign_event"]);

        for method_name in [
            "heartwood_derive",
            "heartwood_derive_persona",
            "heartwood_switch",
            "heartwood_list_identities",
            "heartwood_recover",
            "heartwood_create_proof",
            "heartwood_verify_proof",
            "future_unknown_method",
        ] {
            let method = nip46::Nip46Method::from_str(method_name);
            let tier = engine.check(0, CLIENT_HEX, &method, None);
            assert_eq!(
                tier,
                ApprovalTier::Denied,
                "{method_name} must be outside the strict slot ceiling",
            );
            assert!(
                denied_before_dispatch(true, tier),
                "{method_name} escaped the handler's pre-dispatch denial",
            );
        }
    }

    #[test]
    fn pre_dispatch_gate_preserves_allowed_and_legacy_control_paths() {
        let strict = engine_with_slot(true, &["nip44_encrypt"]);
        let allowed = nip46::Nip46Method::from_str("nip44_encrypt");
        let allowed_tier = strict.check(0, CLIENT_HEX, &allowed, None);
        assert_eq!(allowed_tier, ApprovalTier::AutoApprove);
        assert!(!denied_before_dispatch(true, allowed_tier));

        // Protocol plumbing remains global even when omitted from a strict
        // slot's explicit automatic-authority list.
        for method_name in [
            "connect",
            "ping",
            "get_public_key",
            "switch_relays",
            "heartwood_capabilities",
        ] {
            let method = nip46::Nip46Method::from_str(method_name);
            let tier = strict.check(0, CLIENT_HEX, &method, None);
            assert_eq!(
                tier,
                ApprovalTier::AutoApprove,
                "{method_name} must remain global protocol plumbing",
            );
            assert!(!denied_before_dispatch(true, tier));
        }

        // Legacy slots retain their historical physical-button fallback rather
        // than being converted into hard denials by the handler gate.
        let legacy = engine_with_slot(false, &[]);
        for method_name in ["heartwood_derive", "heartwood_switch"] {
            let method = nip46::Nip46Method::from_str(method_name);
            let tier = legacy.check(0, CLIENT_HEX, &method, None);
            assert_eq!(tier, ApprovalTier::ButtonRequired);
            assert!(!denied_before_dispatch(true, tier));
            assert!(remote_extension_requires_approval(true, &method, tier));
        }

        // No remote client means the direct USB path remains outside this gate.
        assert!(!denied_before_dispatch(false, ApprovalTier::Denied));
    }

    #[test]
    fn exact_slots_reject_caller_selected_derived_identity_context() {
        // The gate is deliberately method-independent: get_public_key,
        // sign_event and every standard crypto method could otherwise resolve
        // the same caller-selected child secret.
        for method_name in [
            "get_public_key",
            "sign_event",
            "nip44_encrypt",
            "nip44_decrypt",
            "nip04_encrypt",
            "nip04_decrypt",
        ] {
            let _method = nip46::Nip46Method::from_str(method_name);
            assert!(
                strict_slot_denies_explicit_context(true, true, true),
                "{method_name} escaped strict identity scoping",
            );
        }

        assert!(!strict_slot_denies_explicit_context(true, false, true));
        assert!(!strict_slot_denies_explicit_context(true, true, false));
        assert!(!strict_slot_denies_explicit_context(false, true, true));
    }

    #[test]
    fn remote_mutating_extensions_dispatch_only_after_approval() {
        for method_name in [
            "heartwood_derive",
            "heartwood_derive_persona",
            "heartwood_recover",
            "heartwood_switch",
        ] {
            let method = nip46::Nip46Method::from_str(method_name);
            assert!(
                remote_extension_requires_approval(
                    true,
                    &method,
                    ApprovalTier::ButtonRequired,
                ),
                "{method_name} escaped the central remote approval gate",
            );
        }

        assert!(extension_approval_failure("approved", ApprovalResult::Approved).is_none());

        let denied = extension_approval_failure("denied", ApprovalResult::Denied)
            .expect("denial must stop dispatch");
        let denied: serde_json::Value = serde_json::from_str(&denied).unwrap();
        assert_eq!(denied["id"], "denied");
        assert_eq!(denied["error"], "user denied");

        let timed_out = extension_approval_failure("timed-out", ApprovalResult::TimedOut)
            .expect("timeout must stop dispatch");
        let timed_out: serde_json::Value = serde_json::from_str(&timed_out).unwrap();
        assert_eq!(timed_out["id"], "timed-out");
        assert_eq!(timed_out["error"], "timeout");
    }

    #[test]
    fn connect_response_echoes_a_supplied_secret_but_keeps_stranger_ack() {
        let stranger: serde_json::Value = serde_json::from_str(&connect_success_response(
            "connect-without-secret",
            "",
        ))
        .expect("secretless connect response should be valid JSON");
        assert_eq!(stranger["id"], "connect-without-secret");
        assert_eq!(stranger["result"], "ack");

        let secret = "aabbccdd".repeat(8);
        let paired: serde_json::Value = serde_json::from_str(&connect_success_response(
            "connect-with-secret",
            &secret,
        ))
        .expect("secret-bearing connect response should be valid JSON");
        assert_eq!(paired["id"], "connect-with-secret");
        assert_eq!(paired["result"], secret);
    }

    /// Coracle sends switch_relays during its NIP-46 handshake. On the USB
    /// paths the handler must answer a success with NIP-46's "nothing to
    /// change" (null), never an error, so that handshake completes normally.
    #[test]
    fn switch_relays_returns_success() {
        let request_id = "test-switch-relays-1";

        // Simulate what the handler does for the switch_relays arm.
        let response_json = nip46::build_result_response(
            request_id,
            &nip46::switch_relays_result(&[], false, false),
        )
        .unwrap();

        let parsed: serde_json::Value =
            serde_json::from_str(&response_json).expect("response should be valid JSON");

        // The id must be echoed back.
        assert_eq!(
            parsed["id"], request_id,
            "response id must match request id"
        );

        // result must be present and must not be an error.
        assert!(
            parsed.get("error").is_none(),
            "switch_relays must not return an error field"
        );
        assert_eq!(
            parsed["result"], "null",
            "switch_relays result should be the JSON text null"
        );
    }
}
