// firmware/src/relay/mgmt.rs

use super::*;
use heartwood_common::mgmt;

/// Relay-management path (kind 24134): authenticate the author against the
/// baked operator key, decrypt, replay-guard, dispatch, then sign + publish.
pub(super) fn handle_mgmt_event(
    s: &mut RelaySession,
    ev: &SignedEvent,
    ctx: &mut SignCtx,
    master_idx: usize,
    pool: &mut RelayPool,
) -> Result<(), String> {
    // Receipt time on the monotonic counter, so an ack for a command that
    // stopped for the button (or completed a park) is not backdated (#64).
    let received_uptime = crate::uptime_s();
    // SECURITY CRUX: the command runs only if it comes from an operator
    // authorised for THIS identity — either the device-wide operator or the
    // per-identity operator this master was delegated to. NIP-44 (below) already
    // makes forgery impossible (a third party can't encrypt under the
    // master⇄operator conversation key without the operator secret); this author
    // gate is the explicit authority check on top. The rule itself,
    // `mgmt::is_authorised_operator`, is unit-tested on the host.
    let author: [u8; 32] = match hex_decode(&ev.pubkey).ok().and_then(|v| v.try_into().ok()) {
        Some(a) => a,
        None => return Ok(()),
    };
    let device_op = ctx.op_mgmt;
    let identity_op = ctx.masters[master_idx].operator;
    if !mgmt::is_authorised_operator(&author, identity_op.as_ref(), device_op.as_ref()) {
        log::warn!(
            "[relay] mgmt from unauthorised {}…; rejecting",
            &ev.pubkey[..ev.pubkey.len().min(16)]
        );
        return Ok(());
    }
    // Device-level actions (adding identities, delegating operators) stay with
    // the device operator; a delegated per-identity operator is confined to
    // managing the one identity it was granted.
    let is_device_op = device_op == Some(author);
    // The owner retains the legacy device-wide replay boundary. A delegated
    // per-identity operator gets an independent one, so its mutation cannot
    // make an owner's already-fetched challenge stale (or vice versa).
    let challenge_scope = if is_device_op {
        crate::management_challenge::Scope::Device
    } else {
        crate::management_challenge::Scope::Operator(author)
    };

    // Conversation key is master ⇄ the authenticated operator (device or the
    // per-identity delegate), so the response seals back to whoever sent the
    // command. Scope the borrow so `ctx` is free for the mutable dispatch below.
    let conversation_key = {
        let master = &ctx.masters[master_idx];
        match nip44::get_conversation_key(&master.secret, &author) {
            Ok(ck) => ck,
            Err(e) => {
                log::error!("[relay] mgmt conversation key: {e}");
                return Ok(());
            }
        }
    };

    let plaintext = match nip44::decrypt(&conversation_key, &ev.content) {
        Ok(pt) => pt,
        Err(e) => {
            log::warn!("[relay] mgmt NIP-44 decrypt failed: {e}");
            return Ok(());
        }
    };
    let req: serde_json::Value = match serde_json::from_str(&plaintext) {
        Ok(v) => v,
        Err(e) => {
            log::warn!("[relay] mgmt request not JSON: {e}");
            return Ok(());
        }
    };
    // An avatar-carrying request is ~11KB of plaintext; free it before dispatch
    // rather than hold it through the NVS write on an already-tight heap.
    drop(plaintext);
    let id = req
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let method = req
        .get("method")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    // The same encrypted management event may be delivered by both the
    // configured primary and an unrelated client-pinned relay. A pinned copy
    // must not enter the replay seen-set first and poison the later valid
    // primary delivery. Silently pre-gate it (and any non-candidate source)
    // before remembering the inner request id.
    if method == "commit_network_config" {
        if s.pinned {
            log::warn!(
                "[relay] ignoring network commit delivered by pinned relay {}",
                s.url
            );
            return Ok(());
        }
        if let Some(trial) = crate::net_config_store::read_trial(ctx.nvs) {
            if trial.phase == NetworkTrialPhase::Staged
                || (trial.phase == NetworkTrialPhase::Trying && trial.attempts == 0)
            {
                log::warn!("[relay] ignoring network commit before candidate boot");
                return Ok(());
            }
            if !network_commit_source_allowed(false, &s.url, &trial.candidate.relays) {
                log::warn!(
                    "[relay] ignoring network commit from non-candidate relay {}",
                    s.url
                );
                return Ok(());
            }
        }
    }

    // Duplicate-delivery guard. The id checked here is the *inner* request id —
    // it lives inside the NIP-44 ciphertext, so it cannot be forged or altered
    // without the operator secret. The persisted set is deliberately bounded;
    // the one-time mutation challenge below is the durable replay boundary once
    // an old id has been evicted. No wall-clock is needed.
    match mgmt::classify_replay(&id, &ctx.seen) {
        mgmt::Replay::Fresh => {}
        mgmt::Replay::Empty => {
            log::warn!("[relay] mgmt request with empty id; ignoring");
            return Ok(());
        }
        mgmt::Replay::Seen => {
            log::warn!("[relay] mgmt replay (id {id}); ignoring");
            return Ok(());
        }
    }
    mgmt::remember(&id, &mut ctx.seen, SEEN_MAX);
    log::info!("[relay] mgmt request: method={method} id={id} (operator authenticated)");

    // Breadcrumb the management op so a crash while handling it (e.g. an
    // identity-card render) is attributable on the next boot, not just the
    // NIP-46 signing path. Cleared after dispatch returns.
    crate::crash_crumb::set(&format!("relay mgmt {method}"));

    let dispatch_result = (|| {
        if mgmt::requires_mutation_challenge(&method) {
            let current = crate::management_challenge::current_scoped(
                ctx.nvs,
                challenge_scope,
                crate::management_challenge::EntropySource::RadioActive,
            )
            .map_err(|e| {
                log::error!("[relay] {e}");
                "management challenge unavailable; mutation was not applied".to_string()
            })?;
            let current_hex = hex_encode(&current);
            let supplied = req.get("mutation_challenge").and_then(|value| value.as_str());
            match mgmt::classify_mutation_challenge(&method, supplied, &current_hex) {
                mgmt::MutationChallenge::Current => {
                    crate::management_challenge::rotate_scoped(
                        ctx.nvs,
                        challenge_scope,
                        &current,
                        crate::management_challenge::EntropySource::RadioActive,
                    )
                    .map_err(|e| {
                        log::error!("[relay] {e}");
                        "management challenge could not be rotated; mutation was not applied"
                            .to_string()
                    })?;
                }
                mgmt::MutationChallenge::Missing => {
                    return Err("replay_safe_mutation_required: request get_management_challenge before changing the device".into());
                }
                mgmt::MutationChallenge::Malformed => {
                    return Err("invalid_management_challenge: expected 64 hex characters".into());
                }
                mgmt::MutationChallenge::Stale => {
                    return Err("stale_management_challenge: another manager changed the device; refresh state and retry".into());
                }
                mgmt::MutationChallenge::NotRequired => unreachable!(),
            }
        }
        // Adding an unlock phone waits on the button as a card, and the card
        // answers when it resolves (resolve_phone_enrol_card). The challenge
        // above is already spent, so this request can never raise a second.
        if method == heartwood_common::phone_unlock::ENROL_METHOD {
            return queue_phone_enrol(
                ctx,
                &req,
                &id,
                master_idx,
                &author,
                is_device_op,
                ev.created_at,
                received_uptime,
            )
            .map(|()| None);
        }
        // `list_clients` is serialised straight into one buffer of its exact
        // size rather than built as a `Value` tree and wrapped again: on the
        // no-PSRAM T-Display that tree was many times the reply, and a board
        // reset under this method's breadcrumb. `params.from` asks for one
        // page instead (`mgmt::list_clients_request`); either way the list is
        // the routed master's own table, behind the same operator gate.
        if method == "list_clients" {
            let master_slot = ctx.masters[master_idx].slot;
            let request = mgmt::list_clients_request(req.get("params")).map_err(str::to_string)?;
            return encode_list_clients(&id, ctx.policy_engine.list_slots(master_slot), request)
                .map(|reply| Some(MgmtReply::Encoded(reply)));
        }
        dispatch_mgmt(
            &method,
            &req,
            s,
            ctx,
            master_idx,
            pool,
            is_device_op,
            challenge_scope,
        )
        .map(|result| Some(MgmtReply::Value(result)))
    })();
    // The breadcrumb stays set across the response publish below too;
    // handle_relay_msg clears it once the whole event is processed.

    // Whether the method returned a result: a mutation that did has been
    // applied, which the low-memory error below must not deny.
    let succeeded = dispatch_result.is_ok();
    let response_json = match dispatch_result {
        // Held on a card: nothing is owed until it resolves.
        Ok(None) => return Ok(()),
        Ok(Some(MgmtReply::Value(result))) => {
            serde_json::json!({ "id": id, "result": result }).to_string()
        }
        Ok(Some(MgmtReply::Encoded(reply))) => reply,
        Err(e) => serde_json::json!({ "id": id, "error": e }).to_string(),
    };

    // Heap guard on the management publish, mirroring the NIP-46 sign path
    // above. Publishing re-encrypts, pads, base64-encodes and signs the response
    // — several transient buffers a few times its size — and on a fragmented
    // no-PSRAM heap a large one aborts the allocator and reboots the signer.
    // get_status is the offender: polled every few seconds, it carries the whole
    // audit ring plus relay lists (field-observed crash breadcrumb: "relay mgmt
    // get_status"). Rather than crash, degrade. For get_status, resend the vital
    // status without the heavy arrays, so the crash telemetry itself still
    // reaches the manager; for any other method, a clean error that says
    // whether a mutation was applied (`mgmt::low_memory_reply`).
    let response_json = if response_transportable(response_json.len()) {
        response_json
    } else if method == "get_status" {
        log::warn!(
            "[relay] get_status response ({} B) too large for free heap; sending minimal status",
            response_json.len()
        );
        minimal_status_json(&id, ctx, master_idx, is_device_op)
    } else {
        log::warn!(
            "[relay] mgmt {method} response ({} B) too large for free heap; returning error instead of risking a crash",
            response_json.len()
        );
        serde_json::json!({
            "id": id,
            "error": mgmt::low_memory_reply(&method, succeeded),
        })
        .to_string()
    };

    let stamped = ctx
        .reply_clock
        .stamp(ev.created_at, received_uptime, crate::uptime_s());
    let master = &ctx.masters[master_idx];
    sign_and_publish(
        &mut s.tls,
        ctx.secp,
        &master.secret,
        &conversation_key,
        &ev.pubkey,
        MGMT_KIND,
        stamped,
        response_json,
    )
}

/// What a management method answered: a `Value` the caller wraps with the
/// request id, or a reply already serialised whole (`list_clients`).
enum MgmtReply {
    Value(serde_json::Value),
    Encoded(String),
}

/// `list_clients` through `mgmt::encode_list_clients_reply`, its failures
/// turned into replies a manager already understands. The caller's
/// `response_transportable` guard still runs on the finished reply.
fn encode_list_clients(
    id: &str,
    slots: &[heartwood_common::policy::ConnectSlot],
    request: mgmt::ListClientsRequest,
) -> Result<String, String> {
    use heartwood_common::mgmt::{
        encode_list_clients_page, encode_list_clients_reply, ListClientsEncodeError, ListClientsRequest,
    };
    let encoded = match request {
        ListClientsRequest::Whole => encode_list_clients_reply(id, slots),
        ListClientsRequest::Page { from } => encode_list_clients_page(id, slots, from),
    };
    encoded.map_err(|e| match e {
        ListClientsEncodeError::TooLarge(n) => {
            log::warn!("[relay] list_clients reply would be at least {n} B, over the NIP-44 limit");
            format!(
                "client list too large for one reply (at least {n} bytes; the limit is {})",
                mgmt::NIP44_MAX_PLAINTEXT
            )
        }
        ListClientsEncodeError::OutOfMemory(n) => {
            log::warn!("[relay] list_clients: no {n} B block free; returning the low-memory error");
            mgmt::LOW_MEMORY_UNCHANGED.to_string()
        }
        ListClientsEncodeError::Encode => "list_clients reply could not be encoded".to_string(),
    })
}

/// The identity a pairing mint is addressed to (D2 persona-addressed
/// pairing). Resolved from an optional `params.identity`; absent means the
/// master, exactly the pre-D2 behaviour.
enum AddressedIdentity {
    Master,
    Persona {
        hex: String,
        purpose: String,
        index: u32,
    },
}

/// Resolve an optional `params.identity` (x-only hex) against the identities
/// THIS master serves — itself or one of its registry personas. An operator
/// can therefore never mint a URI pointing at a key the signer will not
/// answer for, and a persona of a *different* master is rejected rather than
/// silently cross-wired.
fn identity_param(
    req: &serde_json::Value,
    masters: &[crate::masters::LoadedMaster],
    personas: &[crate::personas::LoadedPersona],
    master_idx: usize,
) -> Result<AddressedIdentity, String> {
    let raw = match req.pointer("/params/identity").and_then(|v| v.as_str()) {
        None => return Ok(AddressedIdentity::Master),
        Some(s) => s,
    };
    let bytes: [u8; 32] = hex_decode(raw)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or("identity must be 32-byte hex")?;
    let master = &masters[master_idx];
    if bytes == master.pubkey {
        return Ok(AddressedIdentity::Master);
    }
    match crate::personas::find_by_pubkey(personas, &bytes) {
        Some(pidx) if personas[pidx].master_slot == master.slot => {
            let p = &personas[pidx];
            Ok(AddressedIdentity::Persona {
                hex: hex_encode(&bytes),
                purpose: p.purpose.clone(),
                index: p.index,
            })
        }
        _ => Err("identity not served by this master".into()),
    }
}

/// Parse the v2 exact-policy envelope strictly. The versioned method name is
/// intentional: old firmware rejects it before mutation instead of silently
/// ignoring fields it does not understand and creating a broad signing slot.
fn exact_policy_from_request(req: &serde_json::Value) -> Result<ExactSlotPolicy, String> {
    let raw_methods = req
        .pointer("/params/policy/allowed_methods")
        .and_then(|value| value.as_array())
        .ok_or("v2 policy requires params.policy.allowed_methods")?;
    let mut methods = Vec::with_capacity(raw_methods.len());
    for value in raw_methods {
        methods.push(
            value
                .as_str()
                .ok_or("v2 policy allowed_methods must contain only strings")?
                .to_string(),
        );
    }

    let raw_kinds = req
        .pointer("/params/policy/allowed_kinds")
        .and_then(|value| value.as_array())
        .ok_or("v2 policy requires params.policy.allowed_kinds")?;
    let mut kinds = Vec::with_capacity(raw_kinds.len());
    for value in raw_kinds {
        kinds.push(
            value
                .as_u64()
                .ok_or("v2 policy allowed_kinds must contain only unsigned integers")?,
        );
    }

    let auto_approve = req
        .pointer("/params/policy/auto_approve")
        .and_then(|value| value.as_bool())
        .ok_or("v2 policy requires params.policy.auto_approve")?;

    let mut policy =
        validate_exact_slot_policy(methods, kinds, auto_approve).map_err(str::to_string)?;

    // Family-bunker C3 additive flags (escalation schema §1.5/§2.1):
    // optional, default false/absent — older operators that never send them
    // are byte-for-byte unaffected.
    policy.escalate = req
        .pointer("/params/policy/escalate")
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    policy.petition_on_deny = req
        .pointer("/params/policy/petition_on_deny")
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    policy.audit_child_wrap = req
        .pointer("/params/policy/audit_child_wrap")
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    policy.guardian_notice_wrap = req
        .pointer("/params/policy/guardian_notice_wrap")
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    policy.bound_identity = req
        .pointer("/params/policy/bound_identity")
        .and_then(|value| value.as_str())
        .filter(|s| is_hex64(s))
        .map(|s| s.to_ascii_lowercase());
    Ok(policy)
}

/// Make a slot-authority mutation durable before its management response may
/// report success. The complete per-master snapshot closes partial rollback
/// gaps (including client keys moved out of another slot by uniqueness rules).
pub(super) fn persist_slot_mutation_or_rollback(
    ctx: &mut SignCtx,
    master_slot: u8,
    snapshot: crate::policy::SlotStateSnapshot,
    action: &str,
) -> Result<(), String> {
    let persisted = ctx.policy_engine.try_persist_slots(ctx.nvs, master_slot);
    finish_slot_mutation(ctx, persisted, snapshot, action)
}

/// Save a mutation that only removes authority (a revoked pairing, client
/// key or identity grant, or narrowed permissions). Never rolled back on
/// failure, since that would re-authorise the revoked party; the error says
/// what a restart would find (`PolicyEngine::persist_revocation`).
fn persist_revocation(ctx: &mut SignCtx, master_slot: u8, action: &str) -> Result<(), String> {
    let outcome = ctx.policy_engine.persist_revocation(ctx.nvs, master_slot);
    if outcome != crate::policy::RevocationSave::Saved {
        log::error!("[relay] {action} not fully saved: {outcome:?}");
    }
    outcome.describe(action)
}

/// The management error for a slot index the master does not have. One copy
/// of the format for every method that takes a slot.
#[inline(never)]
fn no_such_slot(slot_index: u8) -> String {
    format!("no such slot: {slot_index}")
}

/// `revoke_client` for a pairing RAM no longer has. If flash still has it, an
/// earlier revocation's save failed (`RevocationSave::OnlyUntilRestart`), and
/// repeating the revocation saves it now. The credential is checked against
/// the stored copy, so a stale screen cannot confirm some other pairing's
/// revocation. Otherwise "no such slot", as before. Kept out of
/// `dispatch_mgmt`, which is already as large as the Xtensa debug build copes
/// with.
#[inline(never)]
fn save_unsaved_client_revocation(
    ctx: &mut SignCtx,
    req: &serde_json::Value,
    master_slot: u8,
    slot_index: u8,
    is_device_op: bool,
) -> Result<serde_json::Value, String> {
    let stored = ctx
        .policy_engine
        .unsaved_slot_revocation(ctx.nvs, master_slot, slot_index)
        .ok_or_else(|| no_such_slot(slot_index))?;
    let secret_fingerprint = require_expected_slot_fingerprint(req, &stored)?;
    ctx.policy_engine.mark_slots_unsaved();
    let saved = persist_revocation(ctx, master_slot, "client revocation");
    // The old table, slot secret included, is left as erased entries by the
    // rewrite; zero them whatever the save did.
    let scrub = crate::nvs_scrub::run("pairing revoke");
    saved?;
    log::info!("[relay] mgmt: saved the earlier revocation of client slot {slot_index} (operator)");
    Ok(client_revoked_reply(slot_index, secret_fingerprint, is_device_op, &scrub))
}

/// `revoke_client`'s reply, live or saving an earlier revocation.
#[inline(never)]
fn client_revoked_reply(
    slot_index: u8,
    secret_fingerprint: String,
    is_device_op: bool,
    scrub: &heartwood_common::nvs_scrub::ScrubReport,
) -> serde_json::Value {
    let mut reply = serde_json::json!({
        "slot_index": slot_index,
        "secret_fingerprint": secret_fingerprint,
        "revoked": true,
    });
    // The scrub covers the whole partition, every identity's entries
    // included, so only the device operator is told.
    if is_device_op {
        reply["scrub"] = scrub.to_json();
    }
    reply
}

/// `remove_authorized_pubkey` for a key the pairing no longer has in RAM. If
/// the stored copy of the same pairing still has it, an earlier removal's
/// save failed, and repeating the removal saves it now; otherwise
/// `authorized_pubkey_not_found`, as before.
#[inline(never)]
fn save_unsaved_key_removal(
    ctx: &mut SignCtx,
    master_slot: u8,
    slot_index: u8,
    pubkey: &str,
    secret_fingerprint: String,
) -> Result<serde_json::Value, String> {
    if !ctx.policy_engine.unsaved_key_removal(ctx.nvs, master_slot, slot_index, pubkey) {
        return Err("authorized_pubkey_not_found".into());
    }
    ctx.policy_engine.mark_slots_unsaved();
    let saved = persist_revocation(ctx, master_slot, "authorised client-key removal");
    let _ = crate::nvs_scrub::run("authorised key removal");
    saved?;
    Ok(key_removed_reply(slot_index, pubkey, secret_fingerprint))
}

/// `remove_authorized_pubkey`'s reply, live or saving an earlier removal.
#[inline(never)]
fn key_removed_reply(slot_index: u8, pubkey: &str, secret_fingerprint: String) -> serde_json::Value {
    serde_json::json!({
        "slot_index": slot_index,
        "pubkey": pubkey,
        "secret_fingerprint": secret_fingerprint,
        "removed": true,
    })
}

/// The reply when a nostrconnect pairing's save failed and was rolled back.
#[inline(never)]
fn nostrconnect_not_applied(why: crate::policy::SlotSaveError) -> String {
    if why == crate::policy::SlotSaveError::NoRoom {
        format!("{}; pairing was not applied", crate::policy::PAIRING_STORAGE_FULL)
    } else {
        "could not persist nostrconnect policy; pairing was not applied".into()
    }
}

fn finish_slot_mutation(
    ctx: &mut SignCtx,
    persisted: Result<(), crate::policy::SlotSaveError>,
    snapshot: crate::policy::SlotStateSnapshot,
    action: &str,
) -> Result<(), String> {
    let Err(why) = persisted else {
        return Ok(());
    };
    let master_slot = snapshot.master_slot();
    let restored = ctx.policy_engine.restore_slot_state_durably(ctx.nvs, snapshot);
    let advice = if ctx.policy_engine.restart_needed(master_slot) {
        format!("; {}", crate::policy::RESTART_ADVICE)
    } else {
        String::new()
    };
    if restored && why == crate::policy::SlotSaveError::NoRoom {
        // The growth gate refused before anything was written: say so, so a
        // client can tell "free some room" from a fault.
        log::warn!("[relay] {action} refused: not enough NVS room for another pairing");
        Err(format!("{}; {action} was not applied{advice}", crate::policy::PAIRING_STORAGE_FULL))
    } else if restored {
        log::error!("[relay] {action} was not durable; prior slot authority restored durably");
        Err(format!("could not persist {action}; request was not applied{advice}"))
    } else {
        log::error!(
            "[relay] FATAL: {action} failed and prior slot authority could not be restored durably"
        );
        Err(format!(
            "fatal storage error: could not restore prior client policy after {action}; take the device offline for USB recovery{advice}"
        ))
    }
}

/// Bind a numeric-slot management action to the credential the operator last
/// observed. Slot indices are reused after revocation, so the index alone is
/// not a stable identity: a delayed/stale UI action could otherwise target a
/// newly-created client that inherited the same index.
fn require_expected_slot_fingerprint(
    req: &serde_json::Value,
    slot: &heartwood_common::policy::ConnectSlot,
) -> Result<String, String> {
    let actual = mgmt::secret_fingerprint(&slot.secret);
    match mgmt::classify_credential_fingerprint(
        req.pointer("/params/expected_secret_fingerprint")
            .and_then(|value| value.as_str()),
        &actual,
    ) {
        mgmt::CredentialFingerprintMatch::Match => Ok(actual),
        mgmt::CredentialFingerprintMatch::Missing => {
            Err("expected_secret_fingerprint is required".into())
        }
        mgmt::CredentialFingerprintMatch::Malformed => Err(
            "invalid expected_secret_fingerprint: expected 64 lowercase hex characters".into(),
        ),
        mgmt::CredentialFingerprintMatch::Mismatch => {
            Err("stale_client_slot: slot credential changed; refresh clients and try again".into())
        }
    }
}

/// Execute one authenticated management method. Maps onto the same
/// connslot/policy operations as the USB path. `create_client` mirrors
/// `CONNSLOT_CREATE`; `list_identities` enumerates the served identities
/// (master + personas) with their bunker URIs for discovery; trust-root/seed
/// changes are deliberately NOT exposed.
pub(super) fn dispatch_mgmt(
    method: &str,
    req: &serde_json::Value,
    // The session the command arrived on — `nostrconnect` publishes the connect
    // ACK on it when the client's relay is already served.
    s: &mut RelaySession,
    ctx: &mut SignCtx,
    master_idx: usize,
    // The other live sessions + pinned bookkeeping, for nostrconnect dial-out.
    pool: &mut RelayPool,
    // True when the authenticated author is the device-wide operator (not a
    // per-identity delegate). Gates identity-adding and delegation methods.
    is_device_op: bool,
    // The challenge scope was selected from the already-authenticated author
    // before decryption/dispatch; do not derive it from untrusted request data.
    challenge_scope: crate::management_challenge::Scope,
) -> Result<serde_json::Value, String> {
    // Extract owned master facts before borrowing policy_engine mutably.
    let master_slot = ctx.masters[master_idx].slot;
    let master_hex = hex_encode(&ctx.masters[master_idx].pubkey);

    match method {
        "get_management_challenge" => {
            let challenge = crate::management_challenge::current_scoped(
                ctx.nvs,
                challenge_scope,
                crate::management_challenge::EntropySource::RadioActive,
            )
            .map_err(|e| {
                log::error!("[relay] {e}");
                "management challenge unavailable".to_string()
            })?;
            Ok(serde_json::json!({
                "version": 1,
                "challenge": hex_encode(&challenge),
            }))
        }

        "get_network_config" => {
            if !is_device_op {
                return Err("reading the device network configuration is a device-level operation and requires the device operator".into());
            }
            // Capture the atomic marker before best-effort cleanup. Once this
            // exists, B and a committed outcome are authoritative even when
            // active/terminal NVS writes are temporarily unavailable.
            let committed_marker = crate::net_config_store::read_trial(ctx.nvs)
                .filter(|trial| trial.phase == NetworkTrialPhase::Committed);
            let _ = crate::net_config_store::reconcile_terminal_state(ctx.nvs);
            let persisted_terminal = crate::net_config_store::read_terminal(ctx.nvs);
            let terminal = match committed_marker.as_ref() {
                Some(marker) => persisted_terminal
                    .filter(|last| {
                        last.transaction_id == marker.transaction_id
                            && last.revision == marker.accepted_revision
                            && last.outcome
                                == heartwood_common::net_config::NetworkTerminalOutcome::Committed
                    })
                    .or_else(|| {
                        Some(heartwood_common::net_config::NetworkTerminalRecord {
                            version: 1,
                            transaction_id: marker.transaction_id.clone(),
                            revision: marker.accepted_revision,
                            outcome:
                                heartwood_common::net_config::NetworkTerminalOutcome::Committed,
                        })
                    }),
                None => persisted_terminal,
            };
            if terminal.as_ref().map(|last| {
                last.outcome == heartwood_common::net_config::NetworkTerminalOutcome::Committed
                    && ctx.network_trial_id.as_deref() == Some(last.transaction_id.as_str())
            }) == Some(true)
            {
                ctx.network_trial_id = None;
                ctx.network_trial_deadline = None;
            }
            let active = committed_marker
                .as_ref()
                .map(|trial| trial.candidate.clone())
                .or_else(|| {
                    crate::net_config_store::read_net_config(ctx.nvs).and_then(|raw| {
                        heartwood_common::net_config::parse_net_config(&raw).ok()
                    })
                })
                .ok_or("active network config unavailable")?;
            let active_json = serde_json::json!({
                "mode": active.mode,
                "ssid": active.ssid,
                "relays": active.relays,
                "password_set": !active.password.is_empty(),
                "networks": crate::net_config_store::redacted_networks(&active),
            });
            let terminal_transaction = terminal
                .as_ref()
                .map(|last| (last.transaction_id.as_str(), last.revision));
            let trial_json = crate::net_config_store::read_trial(ctx.nvs)
                .filter(|trial| {
                    trial.phase != NetworkTrialPhase::Committed
                        && terminal_transaction
                            != Some((trial.transaction_id.as_str(), trial.accepted_revision))
                })
                .map(|trial| {
                    serde_json::json!({
                        "transaction_id": trial.transaction_id,
                        "revision": trial.accepted_revision,
                        "phase": trial.phase,
                        "mode": trial.candidate.mode,
                        "ssid": trial.candidate.ssid,
                        "relays": trial.candidate.relays,
                        "password_set": !trial.candidate.password.is_empty(),
                        "networks": crate::net_config_store::redacted_networks(&trial.candidate),
                        "attempted": trial.attempts > 0,
                    })
                });
            let last_result = terminal.map(|last| {
                serde_json::json!({
                    "transaction_id": last.transaction_id,
                    "revision": last.revision,
                    "outcome": last.outcome,
                })
            });
            let revision = crate::net_config_store::reconcile_network_revision(ctx.nvs);
            Ok(serde_json::json!({
                "revision": revision,
                "active": active_json,
                "trial": trial_json,
                "last_result": last_result,
                // The network the station joined, as a position in `active`
                // (see NetworkRuntimeStatus::wifi_index). Only this field of
                // the runtime: the rest are cable diagnostics.
                "wifi_index": ctx.network_runtime.wifi_index,
            }))
        }

        "stage_network_config" => {
            if !is_device_op {
                return Err("network configuration is a device-level operation and requires the device operator".into());
            }
            let params: StageNetworkConfigParams = serde_json::from_value(
                req.get("params")
                    .cloned()
                    .ok_or("stage_network_config requires params")?,
            )
            .map_err(|e| format!("invalid stage_network_config params: {e}"))?;
            let committed_marker = crate::net_config_store::read_trial(ctx.nvs)
                .filter(|trial| trial.phase == NetworkTrialPhase::Committed);
            let _ = crate::net_config_store::reconcile_terminal_state(ctx.nvs);
            let active = committed_marker
                .map(|trial| trial.candidate)
                .or_else(|| {
                    crate::net_config_store::read_net_config(ctx.nvs).and_then(|raw| {
                        heartwood_common::net_config::parse_net_config(&raw).ok()
                    })
                })
                .ok_or("active network config unavailable")?;
            let candidate =
                apply_remote_net_config_patch(&active, &params.patch).map_err(str::to_string)?;
            let revision = crate::net_config_store::stage_trial(
                ctx.nvs,
                params.base_revision,
                &params.transaction_id,
                &candidate,
            )?;
            log::info!(
                "[relay] staged network trial {} at revision {}",
                params.transaction_id,
                revision
            );
            show_network_feedback(
                ctx,
                NetworkDisplayState::Saving,
                true,
                Some(Duration::from_secs(2)),
            );
            Ok(serde_json::json!({
                "transaction_id": params.transaction_id,
                "revision": revision,
                "phase": "staged",
                "staged": true,
            }))
        }

        "activate_network_config" => {
            if !is_device_op {
                return Err("network configuration is a device-level operation and requires the device operator".into());
            }
            if !network_activation_source_allowed(s.recv_timeout_on) {
                return Err(
                    "activate_network_config requires a relay session with bounded reads".into(),
                );
            }
            match masters::pin_unlock_required_after_reboot(ctx.nvs, ctx.masters) {
                Ok(false) => {}
                Ok(true) => {
                    return Err(
                        "activate_network_config unavailable: reboot requires local PIN unlock"
                            .into(),
                    );
                }
                Err(_) => {
                    return Err(
                        "activate_network_config unavailable: could not verify PIN reboot safety"
                            .into(),
                    );
                }
            }
            let params: NetworkConfigTransactionParams = serde_json::from_value(
                req.get("params")
                    .cloned()
                    .ok_or("activate_network_config requires params")?,
            )
            .map_err(|e| format!("invalid activate_network_config params: {e}"))?;
            crate::net_config_store::activate_trial(
                ctx.nvs,
                &params.transaction_id,
                params.revision,
            )?;
            let trial = crate::net_config_store::read_trial(ctx.nvs)
                .ok_or("network trial disappeared after activation")?;
            ctx.network_restart_at = Some(Instant::now() + NETWORK_RESTART_DELAY);
            log::info!(
                "[relay] activated network trial {} at revision {}; restart scheduled",
                params.transaction_id,
                trial.accepted_revision
            );
            show_network_feedback(ctx, NetworkDisplayState::JoiningWifi, true, None);
            Ok(serde_json::json!({
                "transaction_id": params.transaction_id,
                "revision": trial.accepted_revision,
                "phase": "trying",
                "rebooting": true,
            }))
        }

        "commit_network_config" => {
            if !is_device_op {
                return Err("network configuration is a device-level operation and requires the device operator".into());
            }
            let params: NetworkConfigTransactionParams = serde_json::from_value(
                req.get("params")
                    .cloned()
                    .ok_or("commit_network_config requires params")?,
            )
            .map_err(|e| format!("invalid commit_network_config params: {e}"))?;
            if let Some(marker) = crate::net_config_store::read_trial(ctx.nvs)
                .filter(|trial| trial.phase == NetworkTrialPhase::Committed)
            {
                if marker.transaction_id != params.transaction_id {
                    return Err("network transaction id mismatch".into());
                }
                if marker.accepted_revision != params.revision {
                    return Err("network transaction revision mismatch".into());
                }
                let _ = crate::net_config_store::reconcile_terminal_state(ctx.nvs);
                ctx.network_trial_id = None;
                ctx.network_trial_deadline = None;
                show_network_feedback(
                    ctx,
                    NetworkDisplayState::Online,
                    true,
                    Some(Duration::from_secs(2)),
                );
                return Ok(serde_json::json!({
                    "transaction_id": params.transaction_id,
                    "revision": params.revision,
                    "phase": "committed",
                    "committed": true,
                }));
            }
            let _ = crate::net_config_store::reconcile_terminal_state(ctx.nvs)?;
            let trial = match crate::net_config_store::read_trial(ctx.nvs) {
                Some(trial) => trial,
                None => {
                    if let Some(last) = crate::net_config_store::read_terminal(ctx.nvs) {
                        if last.transaction_id == params.transaction_id
                            && last.revision == params.revision
                            && last.outcome
                                == heartwood_common::net_config::NetworkTerminalOutcome::Committed
                        {
                            ctx.network_trial_id = None;
                            ctx.network_trial_deadline = None;
                            show_network_feedback(
                                ctx,
                                NetworkDisplayState::Online,
                                true,
                                Some(Duration::from_secs(2)),
                            );
                            return Ok(serde_json::json!({
                                "transaction_id": params.transaction_id,
                                "revision": params.revision,
                                "phase": "committed",
                                "committed": true,
                            }));
                        }
                    }
                    return Err("no network trial pending".into());
                }
            };
            if trial.transaction_id != params.transaction_id {
                return Err("network transaction id mismatch".into());
            }
            if trial.accepted_revision != params.revision {
                return Err("network transaction revision mismatch".into());
            }
            if ctx.network_trial_id.as_deref() != Some(params.transaction_id.as_str())
                || trial.phase != NetworkTrialPhase::Trying
                || trial.attempts != 1
            {
                return Err("network trial is not active on this boot".into());
            }
            if !network_commit_source_allowed(s.pinned, &s.url, &trial.candidate.relays) {
                return Err("network commit must arrive through a candidate primary relay".into());
            }
            let revision = trial.accepted_revision;
            crate::net_config_store::commit_trial(
                ctx.nvs,
                &params.transaction_id,
                params.revision,
            )?;
            ctx.network_trial_id = None;
            ctx.network_trial_deadline = None;
            log::info!(
                "[relay] committed network trial {} at revision {}",
                params.transaction_id,
                revision
            );
            show_network_feedback(
                ctx,
                NetworkDisplayState::Online,
                true,
                Some(Duration::from_secs(2)),
            );
            Ok(serde_json::json!({
                "transaction_id": params.transaction_id,
                "revision": revision,
                "phase": "committed",
                "committed": true,
            }))
        }

        "abort_network_config" => {
            if !is_device_op {
                return Err("network configuration is a device-level operation and requires the device operator".into());
            }
            let params: NetworkConfigTransactionParams = serde_json::from_value(
                req.get("params")
                    .cloned()
                    .ok_or("abort_network_config requires params")?,
            )
            .map_err(|e| format!("invalid abort_network_config params: {e}"))?;
            if let Some(marker) = crate::net_config_store::read_trial(ctx.nvs)
                .filter(|trial| trial.phase == NetworkTrialPhase::Committed)
            {
                if marker.transaction_id != params.transaction_id {
                    return Err("network transaction id mismatch".into());
                }
                if marker.accepted_revision != params.revision {
                    return Err("network transaction revision mismatch".into());
                }
                let _ = crate::net_config_store::reconcile_terminal_state(ctx.nvs);
                ctx.network_trial_id = None;
                ctx.network_trial_deadline = None;
                return Err("network transaction is already committed".into());
            }
            let _ = crate::net_config_store::reconcile_terminal_state(ctx.nvs)?;
            let trial = match crate::net_config_store::read_trial(ctx.nvs) {
                Some(trial) => trial,
                None => {
                    if let Some(last) = crate::net_config_store::read_terminal(ctx.nvs) {
                        if last.transaction_id == params.transaction_id
                            && last.revision == params.revision
                            && last.outcome
                                == heartwood_common::net_config::NetworkTerminalOutcome::Aborted
                        {
                            show_network_feedback(
                                ctx,
                                NetworkDisplayState::Cancelled,
                                true,
                                Some(Duration::from_secs(2)),
                            );
                            return Ok(serde_json::json!({
                                "transaction_id": params.transaction_id,
                                "revision": params.revision,
                                "phase": "aborted",
                                "aborted": true,
                                "rebooting": false,
                            }));
                        }
                        if last.transaction_id == params.transaction_id
                            && last.revision == params.revision
                            && last.outcome
                                == heartwood_common::net_config::NetworkTerminalOutcome::Committed
                        {
                            ctx.network_trial_id = None;
                            ctx.network_trial_deadline = None;
                            return Err("network transaction is already committed".into());
                        }
                    }
                    return Err("no network trial pending".into());
                }
            };
            if trial.transaction_id != params.transaction_id {
                return Err("network transaction id mismatch".into());
            }
            if trial.accepted_revision != params.revision {
                return Err("network transaction revision mismatch".into());
            }
            let revision = trial.accepted_revision;
            let live_candidate =
                ctx.network_trial_id.as_deref() == Some(params.transaction_id.as_str());
            crate::net_config_store::abort_trial(ctx.nvs, &params.transaction_id, params.revision)?;
            ctx.network_trial_id = None;
            ctx.network_trial_deadline = None;
            // Cancels a not-yet-fired activation restart. Only a device
            // currently running B needs to reboot back to A after abort.
            ctx.network_restart_at = live_candidate.then(|| Instant::now() + NETWORK_RESTART_DELAY);
            log::info!(
                "[relay] aborted network trial {} at revision {}",
                params.transaction_id,
                revision
            );
            show_network_feedback(
                ctx,
                if live_candidate {
                    NetworkDisplayState::RollingBack
                } else {
                    NetworkDisplayState::Cancelled
                },
                true,
                (!live_candidate).then_some(Duration::from_secs(2)),
            );
            Ok(serde_json::json!({
                "transaction_id": params.transaction_id,
                "revision": revision,
                "phase": "aborted",
                "aborted": true,
                "rebooting": live_candidate,
            }))
        }

        // Derive a named child identity from the ADDRESSED master's tree root
        // and store it as a new master. No key material crosses the wire — the
        // device already holds the root, the operator only names the branch —
        // so this is safe over WiFi where key IMPORT (provision) is not.
        // Mutation-challenge protected like every other mutation. A successful
        // store schedules the standard deferred restart so the relay
        // re-subscribes with the fresh master set after the response publishes.
        "derive_identity" => {
            if !is_device_op {
                return Err("derive_identity adds an identity and requires the device operator".into());
            }
            let name = req
                .pointer("/params/name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .ok_or("derive_identity requires params.name")?;
            heartwood_common::validate::validate_raw_derive_purpose(name)?;

            let parent = &ctx.masters[master_idx];
            if parent.locked {
                return Err("parent identity is PIN-locked".into());
            }
            let (child_secret, child_pubkey) =
                crate::nip46_handler::derive_identity(&parent.secret, parent.mode, name, 0)?;

            // Idempotent: the same name from the same root is the same key.
            if let Some(existing) = ctx.masters.iter().find(|m| m.pubkey == child_pubkey) {
                log::info!("[relay] mgmt: derive_identity '{name}' already in slot {}", existing.slot);
                return Ok(serde_json::json!({
                    "slot": existing.slot,
                    "label": existing.label,
                    "npub_hex": hex_encode(&existing.pubkey),
                    "parent_slot": master_slot,
                    "purpose": name,
                    "existing": true,
                }));
            }

            let stored = crate::provision::store_master(
                ctx.nvs,
                *child_secret,
                name.to_string(),
                heartwood_common::types::MasterMode::Bunker,
                ctx.secp,
            )?;
            log::info!(
                "[relay] mgmt: derived identity '{name}' from slot {master_slot} into slot {}",
                stored.slot
            );
            ctx.network_restart_at = Some(Instant::now() + NETWORK_RESTART_DELAY);
            Ok(serde_json::json!({
                "slot": stored.slot,
                "label": stored.label,
                "npub_hex": hex_encode(&stored.pubkey),
                "parent_slot": master_slot,
                "purpose": name,
                "existing": false,
                "note": "signer restarts shortly to serve the new identity",
            }))
        }

        // Provision a new master over the relay: the counterpart of the USB
        // PROVISION frame for operators managing a shelf signer remotely. The
        // secret arrives inside the NIP-44 envelope encrypted end-to-end under
        // the operator⇄master conversation key — the relay and every network
        // hop carry only ciphertext. Mutation-challenge protected; idempotent
        // by pubkey; a successful store schedules the deferred restart so the
        // relay re-subscribes with the fresh master set.
        "provision_identity" => {
            if !is_device_op {
                return Err("provision_identity adds an identity and requires the device operator".into());
            }
            let mode_byte = req
                .pointer("/params/mode")
                .and_then(|v| v.as_u64())
                .ok_or("provision_identity requires params.mode (0 bunker, 1 tree-mnemonic, 2 tree-nsec)")? as u8;
            let mode = heartwood_common::types::MasterMode::from_u8(mode_byte)
                .ok_or("unknown provision mode byte")?;
            let label = req
                .pointer("/params/label")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .ok_or("provision_identity requires params.label")?
                .to_string();
            let secret_hex = req
                .pointer("/params/secret_hex")
                .and_then(|v| v.as_str())
                .ok_or("provision_identity requires params.secret_hex")?;
            let mut secret: [u8; 32] = hex_decode(secret_hex)
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or("secret_hex must be 64 hex characters")?;

            let keypair = secp256k1::Keypair::from_seckey_slice(ctx.secp, &secret)
                .map_err(|_| "invalid secret key".to_string())?;
            let (xonly, _) = keypair.x_only_public_key();
            let pubkey = xonly.serialize();

            if let Some(existing) = ctx.masters.iter().find(|m| m.pubkey == pubkey) {
                secret.iter_mut().for_each(|b| *b = 0);
                log::info!("[relay] mgmt: provision_identity already in slot {}", existing.slot);
                return Ok(serde_json::json!({
                    "slot": existing.slot,
                    "label": existing.label,
                    "npub_hex": hex_encode(&existing.pubkey),
                    "existing": true,
                }));
            }

            let stored = crate::provision::store_master(ctx.nvs, secret, label, mode, ctx.secp)?;
            log::info!(
                "[relay] mgmt: provisioned '{}' into slot {} (mode {mode_byte})",
                stored.label,
                stored.slot
            );
            ctx.network_restart_at = Some(Instant::now() + NETWORK_RESTART_DELAY);
            Ok(serde_json::json!({
                "slot": stored.slot,
                "label": stored.label,
                "npub_hex": hex_encode(&stored.pubkey),
                "existing": false,
                "note": "signer restarts shortly to serve the new identity",
            }))
        }

        "create_client" | "create_client_v2" => {
            let is_v2 = method == "create_client_v2";
            let mut exact_policy = if is_v2 {
                Some(exact_policy_from_request(req)?)
            } else {
                None
            };
            // D2 persona-addressed mint: v2-only, so a legacy create_client
            // errors rather than silently minting a master-addressed slot
            // when the operator asked for a persona endpoint.
            if !is_v2 && req.pointer("/params/identity").is_some() {
                return Err("params.identity requires create_client_v2".into());
            }
            let addressed = identity_param(req, ctx.masters, ctx.personas, master_idx)?;
            let endpoint_hex = match &addressed {
                AddressedIdentity::Master => master_hex.clone(),
                AddressedIdentity::Persona { hex, .. } => hex.clone(),
            };
            // A persona-addressed slot defaults its child-wrap binding to the
            // addressed persona unless the operator bound something explicitly.
            if let (Some(policy), AddressedIdentity::Persona { hex, .. }) =
                (exact_policy.as_mut(), &addressed)
            {
                if policy.bound_identity.is_none() {
                    policy.bound_identity = Some(hex.clone());
                }
            }
            let label = req
                .pointer("/params/label")
                .and_then(|v| v.as_str())
                .unwrap_or("relay-client")
                .to_string();
            // The operator typed it: refused, not cut.
            heartwood_common::policy::check_slot_label(&label)?;

            // Fresh secrets need fresh entropy — fail closed like the USB
            // connslot path if the boot-time RNG self-test didn't pass.
            if !crate::entropy::rng_ok() {
                let why = crate::entropy::rng_refusal();
                log::error!("[relay] mgmt: create_client refused: {why}");
                return Err(why.into());
            }

            // Slot secret from the hardware RNG (never leaves except in the URI).
            let mut secret_bytes = [0u8; 32];
            crate::fill_random(&mut secret_bytes);
            let secret_hex = hex_encode(&secret_bytes);
            secret_bytes.iter_mut().for_each(|b| *b = 0);

            // Optional: grant signing authority in the same call so the operator
            // can provision a ready-to-sign shelf client in one round-trip. This
            // is the op_mgmt-authority-for-physical-button substitution.
            let auto_sign = exact_policy
                .as_ref()
                .map(|policy| policy.signing_approved)
                .unwrap_or_else(|| {
                    req.pointer("/params/approve_signing")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                });

            let slot_snapshot = ctx.policy_engine.snapshot_slot_state(master_slot);
            let created = match exact_policy {
                Some(policy) => ctx.policy_engine.create_slot_with_exact_policy(
                    master_slot,
                    label.clone(),
                    secret_hex.clone(),
                    policy,
                ),
                None => {
                    ctx.policy_engine
                        .create_slot(master_slot, label.clone(), secret_hex.clone())
                }
            };
            match created {
                Some(index) => {
                    if auto_sign && !is_v2 {
                        ctx.policy_engine.upgrade_to_signing(master_slot, index);
                    }
                    persist_slot_mutation_or_rollback(
                        ctx,
                        master_slot,
                        slot_snapshot,
                        "client creation",
                    )?;
                    let bunker_uri =
                        mgmt::bunker_uri(&endpoint_hex, &ctx.relays, Some(&secret_hex));
                    log::info!(
                        "[relay] mgmt: created client slot {index} ({label}){}",
                        if auto_sign {
                            " [signing pre-approved]"
                        } else {
                            ""
                        }
                    );
                    let note = if auto_sign {
                        "signing pre-approved by operator — client auto-signs once it connects with the secret"
                    } else {
                        "first sign_event needs approval — call approve_signing or one physical PRG press"
                    };
                    let applied = ctx
                        .policy_engine
                        .list_slots(master_slot)
                        .iter()
                        .find(|slot| slot.slot_index == index);
                    let secret_fingerprint = mgmt::credential_fingerprint(&secret_hex);
                    Ok(serde_json::json!({
                        "slot_index": index,
                        "label": label,
                        "secret": secret_hex,
                        "secret_fingerprint": secret_fingerprint,
                        "npub_hex": endpoint_hex,
                        "bunker_uri": bunker_uri,
                        "signing_approved": auto_sign,
                        "policy_version": if is_v2 { Some(2u8) } else { None },
                        "allowed_methods": applied.map(|slot| slot.allowed_methods.clone()).unwrap_or_default(),
                        "allowed_kinds": applied.map(|slot| slot.allowed_kinds.clone()).unwrap_or_default(),
                        "auto_approve": applied.map(|slot| slot.auto_approve).unwrap_or(false),
                        "note": note,
                    }))
                }
                None => Err("create_slot failed (slot table full?)".into()),
            }
        }

        // Client-initiated pairing (nostrconnect://): the app already told us its
        // pubkey, relay and a one-time secret, so we bind a slot to that pubkey
        // and publish the connect ACK — a NIP-46 response whose result echoes the
        // secret. The ACK goes out on the relay the app listens on: a served
        // relay when they overlap, otherwise the signer DIALS the app's relay as
        // a pinned session (params.relay, capacity permitting) and keeps serving
        // it so the pairing outlives the handshake.
        // The device has no wall-clock, so the operator (SPA) supplies created_at.
        "nostrconnect" | "nostrconnect_v2" => {
            let is_v2 = method == "nostrconnect_v2";
            let mut exact_policy = if is_v2 {
                Some(exact_policy_from_request(req)?)
            } else {
                None
            };
            // D2 persona-addressed pairing: v2-only, same fail-closed rule as
            // create_client.
            if !is_v2 && req.pointer("/params/identity").is_some() {
                return Err("params.identity requires nostrconnect_v2".into());
            }
            let addressed = identity_param(req, ctx.masters, ctx.personas, master_idx)?;
            let endpoint_hex = match &addressed {
                AddressedIdentity::Master => master_hex.clone(),
                AddressedIdentity::Persona { hex, .. } => hex.clone(),
            };
            if let (Some(policy), AddressedIdentity::Persona { hex, .. }) =
                (exact_policy.as_mut(), &addressed)
            {
                if policy.bound_identity.is_none() {
                    policy.bound_identity = Some(hex.clone());
                }
            }
            let client_hex = req
                .pointer("/params/client_pubkey")
                .and_then(|v| v.as_str())
                .ok_or("nostrconnect requires params.client_pubkey")?;
            let client_bytes: [u8; 32] = hex_decode(client_hex)
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or("client_pubkey must be 32-byte hex")?;
            let secret = req
                .pointer("/params/secret")
                .and_then(|v| v.as_str())
                .ok_or("nostrconnect requires params.secret")?
                .to_string();
            let created_at = req
                .pointer("/params/created_at")
                .and_then(|v| v.as_u64())
                .ok_or("nostrconnect requires params.created_at")?;
            // The app's own name (the manager copies it from the
            // nostrconnect URI): cut to the cap, never a refused pairing.
            let label = heartwood_common::policy::truncate_slot_label(
                req.pointer("/params/label")
                    .and_then(|v| v.as_str())
                    .unwrap_or("nostrconnect app"),
            )
            .to_string();
            let auto_sign = exact_policy
                .as_ref()
                .map(|policy| policy.signing_approved)
                .unwrap_or_else(|| {
                    req.pointer("/params/approve_signing")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                });
            let allowed_kinds: Vec<u64> = if let Some(policy) = &exact_policy {
                policy.allowed_kinds.clone()
            } else {
                req.pointer("/params/allowed_kinds")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|k| k.as_u64()).collect())
                    .unwrap_or_default()
            };
            // The app's relay from its nostrconnect URI. Optional: absent means
            // the SPA established overlap and the arriving session carries it.
            let client_relay = req
                .pointer("/params/relay")
                .and_then(|v| v.as_str())
                .map(|r| r.trim().to_string())
                .filter(|r| !r.is_empty());

            // Where will the ACK go? Resolve BEFORE creating the slot so a
            // failed dial leaves no half-paired state behind.
            enum AckTarget {
                Arriving,
                Other(usize),
                Dial(String),
            }
            // The named relay is where the APP listens — the ACK must land
            // there. The arriving session is only the OPERATOR's path to us;
            // being "in the primary rotation" is not enough, because the
            // rotation serves one relay at a time and the app may not watch
            // the one currently connected (seen live: ACK published to the
            // arriving session while the app listened elsewhere → the pairing
            // hung at 'verifying approval' despite a saved slot).
            let ack_target = match &client_relay {
                None => AckTarget::Arriving,
                Some(r) if same_relay(r, &s.url) => AckTarget::Arriving,
                Some(r) => match pool.others.iter().position(|o| same_relay(&o.url, r)) {
                    Some(i) => AckTarget::Other(i),
                    None => AckTarget::Dial(r.clone()),
                },
            };
            if let AckTarget::Dial(url) = &ack_target {
                if !url.starts_with("wss://") {
                    return Err("relay must be wss://".into());
                }
                // A secondary is redundancy (#92) and never blocks a pairing:
                // it is not counted, and gives up its slot below.
                let committed = usize::from(!s.secondary)
                    + pool.others.iter().filter(|o| !o.secondary).count();
                if committed >= MAX_SESSIONS {
                    return Err("relay_capacity: signer already serves its maximum relays".into());
                }
                // Given back before the guards below, so the heap it held
                // counts towards the dial. The loop re-dials it later.
                if let Some(pos) = pool.others.iter().position(|o| o.secondary) {
                    let yielded = pool.others.remove(pos);
                    log::info!("[relay] secondary {} yields its slot to a pairing", relay_host(&yielded.url));
                    ctx.network_runtime.secondary_index = None;
                }
                // A dial for a relay that is ALREADY pinned (session currently
                // down — a re-pair while the pinned link is between retries)
                // reuses that pin rather than counting as a new one; only a
                // dial for a different relay is capacity-checked. The adoption
                // block below updates the matching entry in place, so a slot
                // never gains a second PinnedRelay.
                let reusing_pin = pool.pinned.iter().any(|p| same_relay(&p.url, url));
                if !reusing_pin && pool.pinned.len() >= MAX_SESSIONS - 1 {
                    return Err("relay_capacity: a pinned relay is already configured".into());
                }
                // Operator-driven retries against a dead relay would otherwise
                // re-run the ~10s blocking dial back to back: the exponential
                // backoff only throttles the automatic reconnect loop, which
                // has no state until a pin actually lands.
                if let Some((u, t)) = &ctx.dial_cooldown {
                    if same_relay(u, url) && t.elapsed() < PINNED_BACKOFF {
                        return Err(
                            "relay_dial_failed: a dial to this relay just failed; retry shortly"
                                .into(),
                        );
                    }
                }
                // A session without a recv timeout blocks the loop on quiet
                // reads; a second socket would multiply that stall, so refuse
                // to grow the pool while any live session runs degraded.
                if !s.recv_timeout_on || pool.others.iter().any(|o| !o.recv_timeout_on) {
                    return Err(
                        "relay_dial_failed: signer relay link is degraded (no recv timeout)".into(),
                    );
                }
                // Heap guard: a second mbedTLS session needs ~40-50KB of often
                // fragmented heap, and an allocation failure deep inside the
                // TLS stack can abort the chip (observed as a reset on the
                // no-PSRAM T-Display, 2026-07-08). Refuse gracefully instead.
                let free = unsafe { esp_idf_svc::sys::esp_get_free_heap_size() };
                let largest = unsafe {
                    esp_idf_svc::sys::heap_caps_get_largest_free_block(
                        esp_idf_svc::sys::MALLOC_CAP_8BIT,
                    )
                };
                if free < DIAL_MIN_FREE_HEAP || largest < DIAL_MIN_LARGEST_BLOCK {
                    return Err(format!(
                        "relay_dial_failed: not enough free memory for a second relay session (free {free} B, largest block {largest} B); pair on a shared relay instead"
                    ));
                }
            }

            // Re-pairing dedupe: a client retrying with the same keypair (or
            // pairing again after a reinstall) rebinds its existing slot rather
            // than minting a duplicate — retries must not fill the slot table.
            let existing_index = ctx
                .policy_engine
                .find_slot_by_pubkey(master_slot, client_hex)
                .map(|slot| slot.slot_index);
            // Capture the complete master table, not just the target. Pubkey
            // uniqueness can move this client out of another slot, so every
            // failed pairing path must restore the whole authority state.
            let slot_snapshot = ctx.policy_engine.snapshot_slot_state(master_slot);

            // Capacity check BEFORE the expensive dial, so a full table cannot
            // waste a complete TLS + WS handshake.
            if existing_index.is_none()
                && ctx.policy_engine.list_slots(master_slot).len()
                    >= heartwood_common::policy::MAX_CONNECT_SLOTS as usize
            {
                return Err("create_slot failed (slot table full)".into());
            }

            // Own the ACK authoring secret up front so publishing below needs
            // no live borrow of ctx while the slot table is mutated. The app
            // pins its signer from the ACK's author, so a persona-addressed
            // pairing must author as that persona — re-derived here; a master
            // pairing authors as the master exactly as before.
            let ack_secret: zeroize::Zeroizing<[u8; 32]> = match &addressed {
                AddressedIdentity::Master => {
                    zeroize::Zeroizing::new(ctx.masters[master_idx].secret)
                }
                AddressedIdentity::Persona { purpose, index, .. } => {
                    let owning = &ctx.masters[master_idx];
                    crate::nip46_handler::derive_identity(
                        &owning.secret,
                        owning.mode,
                        purpose,
                        *index,
                    )
                    .map_err(|e| format!("identity key derivation: {e}"))?
                    .0
                }
            };
            // Hex shape is not enough: validate/lift the x-only key and derive
            // the ACK conversation key before dialling or touching slot RAM.
            // No fallible key operation may strand an orphan authority change.
            let ck = nip44::get_conversation_key(&ack_secret, &client_bytes)
                .map_err(|e| format!("conversation key: {e}"))?;

            // Fresh secrets need fresh entropy — fail closed like the USB
            // connslot path if the boot-time RNG self-test didn't pass.
            if !crate::entropy::rng_ok() {
                let why = crate::entropy::rng_refusal();
                log::error!("[relay] nostrconnect refused: {why}");
                return Err(why.into());
            }

            // A slot secret is still minted (bunker parity), even though this slot
            // is bound by pubkey rather than by a secret handshake.
            let mut secret_bytes = [0u8; 32];
            crate::fill_random(&mut secret_bytes);
            let slot_secret = hex_encode(&secret_bytes);
            secret_bytes.iter_mut().for_each(|b| *b = 0);

            // Dial the app's relay first (when needed): the expensive, fallible
            // step. Only a successful dial mutates any state. Free-heap logging
            // brackets the dial while the two-session model beds in on the
            // no-PSRAM boards.
            let mut dialled: Option<RelaySession> = None;
            if let AckTarget::Dial(url) = &ack_target {
                let heap = unsafe { esp_idf_svc::sys::esp_get_free_heap_size() };
                log::info!("[relay] nostrconnect: dialling client relay {url} (free heap {heap})");
                dialled = Some(match connect_relay(url, true, ctx) {
                    Ok(ns) => {
                        ctx.dial_cooldown = None;
                        // Arrived on the secondary: it closes as this step
                        // returns, so the new pin keeps the slot.
                        if s.secondary {
                            ctx.shed_secondary = true;
                        }
                        ns
                    }
                    Err(e) => {
                        ctx.dial_cooldown = Some((url.clone(), Instant::now()));
                        return Err(e);
                    }
                });
                let heap = unsafe { esp_idf_svc::sys::esp_get_free_heap_size() };
                log::info!("[relay] nostrconnect: dial ok (free heap {heap})");
            }

            let index = match existing_index {
                Some(i) => {
                    // Rebind: v2 replaces the complete policy as one validated
                    // unit; legacy keeps its historical partial-kind behavior.
                    //
                    // One-hold pairing (review m6), a known operator-key gap
                    // accepted until spec stage 3: re-pairing the owner phone's
                    // own client key with `nostrconnect_v2` replaces an owner
                    // pairing's policy in one call. The slot becomes strict, so
                    // the owner mark and both gate rules go with it (fails
                    // closed for Rule V and Rule D), but Extra careful's kinds
                    // list is replaced by whatever the exact policy names, so
                    // it can widen in that one call. `update_slot`'s
                    // no-silent-widening rule (owner_pairing::update_slot_kinds)
                    // is not applied here on purpose: whoever holds the
                    // operator key can already drop the mark and widen in two
                    // calls. Behaviour unchanged; the stage 3 design covers it.
                    if let Some(policy) = &exact_policy {
                        ctx.policy_engine.update_slot(
                            master_slot,
                            i,
                            Some(label.clone()),
                            None,
                            None,
                            None,
                        );
                        if let Err(error) = ctx.policy_engine.set_exact_slot_policy(
                            master_slot,
                            i,
                            policy.allowed_methods.clone(),
                            policy.allowed_kinds.clone(),
                            policy.auto_approve,
                        ) {
                            ctx.policy_engine.restore_slot_state(slot_snapshot);
                            return Err(error);
                        }
                        ctx.policy_engine.set_slot_family_flags(
                            master_slot,
                            i,
                            policy.escalate,
                            policy.petition_on_deny,
                            policy.audit_child_wrap,
                            policy.guardian_notice_wrap,
                            policy.bound_identity.clone(),
                        );
                    } else {
                        ctx.policy_engine.update_slot(
                            master_slot,
                            i,
                            Some(label.clone()),
                            None,
                            if allowed_kinds.is_empty() {
                                None
                            } else {
                                Some(allowed_kinds.clone())
                            },
                            None,
                        );
                    }
                    log::info!("[relay] nostrconnect: rebinding existing slot {i}");
                    i
                }
                None => {
                    let i = if let Some(policy) = &exact_policy {
                        ctx.policy_engine.create_slot_with_exact_policy(
                            master_slot,
                            label.clone(),
                            slot_secret,
                            policy.clone(),
                        )
                    } else {
                        ctx.policy_engine
                            .create_slot(master_slot, label.clone(), slot_secret)
                    }
                    .ok_or("create_slot failed (slot table full?)")?;
                    ctx.policy_engine
                        .assign_pubkey_to_slot(master_slot, i, client_hex.to_string());
                    if !is_v2 && !allowed_kinds.is_empty() {
                        ctx.policy_engine.update_slot(
                            master_slot,
                            i,
                            None,
                            None,
                            Some(allowed_kinds.clone()),
                            None,
                        );
                    }
                    i
                }
            };
            if auto_sign && !is_v2 {
                ctx.policy_engine.upgrade_to_signing(master_slot, index);
            }

            // Publish the connect ACK to the app, authored by the addressed
            // identity.
            let mut id_bytes = [0u8; 8];
            crate::fill_random(&mut id_bytes);
            let ack =
                serde_json::json!({ "id": hex_encode(&id_bytes), "result": secret }).to_string();
            let joined_relay = dialled.is_some();
            let ack_tls = match (&ack_target, dialled.as_mut()) {
                (AckTarget::Other(i), _) => &mut pool.others[*i].tls,
                (_, Some(ns)) => &mut ns.tls,
                _ => &mut s.tls,
            };
            if let Err(e) = sign_and_publish(
                ack_tls,
                ctx.secp,
                &ack_secret,
                &ck,
                client_hex,
                NIP46_KIND,
                created_at,
                ack,
            ) {
                // The client never saw its secret and no slot write was
                // attempted, so restoring the complete RAM snapshot is enough.
                ctx.policy_engine.restore_slot_state(slot_snapshot);
                return Err(e);
            }

            // Persist a newly joined route before the slot authority that needs
            // it. If this write fails, NVS still contains the prior slot table,
            // so rolling RAM back is enough to keep the ACK from granting a
            // volatile/reboot-fragile pairing.
            let pinned_before = dialled.as_ref().map(|_| pool.pinned.clone());
            if let Some(ns) = dialled.as_ref() {
                match pool.pinned.iter_mut().find(|p| same_relay(&p.url, &ns.url)) {
                    Some(p) => {
                        p.ms = master_slot;
                        p.si = index;
                        p.connected();
                    }
                    None => pool.pinned.push(PinnedRelay {
                        url: ns.url.clone(),
                        ms: master_slot,
                        si: index,
                        next_attempt: Instant::now(),
                        fails: 0,
                    }),
                }
                if !save_pinned(ctx.nvs, pool.pinned) {
                    ctx.policy_engine.restore_slot_state(slot_snapshot);
                    let pin_rollback_durable = if let Some(before) = pinned_before.as_ref() {
                        *pool.pinned = before.clone();
                        save_pinned(ctx.nvs, pool.pinned)
                    } else {
                        true
                    };
                    return if pin_rollback_durable {
                        Err("could not persist the app relay; pairing was not applied".into())
                    } else {
                        Err("fatal storage error: could not restore the prior app relay configuration; take the device offline for USB recovery".into())
                    };
                }
            }

            // The app has received its ACK, but management does not report
            // success until the complete policy is durable. If NVS rejects the
            // write, restore RAM and the prior pin; boot-time pruning is an
            // additional fail-closed guard if pin rollback itself cannot write.
            if let Err(why) = ctx.policy_engine.try_persist_slots(ctx.nvs, master_slot) {
                let slot_rollback_durable = ctx
                    .policy_engine
                    .restore_slot_state_durably(ctx.nvs, slot_snapshot);
                let pin_rollback_durable = if let Some(before) = pinned_before.as_ref() {
                    *pool.pinned = before.clone();
                    save_pinned(ctx.nvs, pool.pinned)
                } else {
                    true
                };
                return if slot_rollback_durable && pin_rollback_durable {
                    Err(nostrconnect_not_applied(why))
                } else {
                    Err("fatal storage error: could not restore prior pairing state; take the device offline for USB recovery".into())
                };
            }

            // Both pin and policy are durable; only now adopt the live socket.
            if let Some(ns) = dialled {
                pool.others.push(ns);
                // Split the recv timeout across the grown session set. The
                // arriving session is not in `others`, hence the +1 and the
                // separate call on `s`.
                let n = (pool.others.len() + 1) as i64;
                for o in pool.others.iter_mut() {
                    if o.recv_timeout_on {
                        let _ = set_recv_timeout(&mut o.tls, RECV_TIMEOUT_MS / n);
                    }
                }
                if s.recv_timeout_on {
                    let _ = set_recv_timeout(&mut s.tls, RECV_TIMEOUT_MS / n);
                }
            }

            log::info!(
                "[relay] nostrconnect: bound slot {index} to client {}…, ACK published{}{}",
                &client_hex[..client_hex.len().min(16)],
                if joined_relay {
                    " [joined client relay]"
                } else {
                    ""
                },
                if auto_sign {
                    " [signing pre-approved]"
                } else {
                    ""
                }
            );
            let applied = ctx
                .policy_engine
                .find_slot_by_pubkey(master_slot, client_hex);
            Ok(serde_json::json!({
                "slot_index": index,
                "client_pubkey": client_hex,
                "identity": endpoint_hex,
                "secret_fingerprint": applied
                    .map(|slot| mgmt::secret_fingerprint(&slot.secret))
                    .unwrap_or_default(),
                "signing_approved": auto_sign,
                "joined_relay": joined_relay,
                "policy_version": if is_v2 { Some(2u8) } else { None },
                "allowed_methods": applied.map(|slot| slot.allowed_methods.clone()).unwrap_or_default(),
                "allowed_kinds": applied.map(|slot| slot.allowed_kinds.clone()).unwrap_or_default(),
                "auto_approve": applied.map(|slot| slot.auto_approve).unwrap_or(false),
                "note": if joined_relay {
                    "connect ACK published; the signer joined the app's relay and will keep serving it"
                } else {
                    "connect ACK published; the app is paired on this relay"
                },
            }))
        }

        "approve_signing" => {
            // Operator grants a slot signing authority — substitutes op_mgmt's
            // cryptographic authority for the physical button on the wifi tier
            // (see relay-mediated-management design). Destructive ops stay USB.
            let slot_index =
                req.pointer("/params/slot_index")
                    .and_then(|v| v.as_u64())
                    .ok_or("approve_signing requires params.slot_index")? as u8;
            let target = ctx
                .policy_engine
                .list_slots(master_slot)
                .iter()
                .find(|slot| slot.slot_index == slot_index)
                .ok_or_else(|| no_such_slot(slot_index))?;
            let secret_fingerprint = require_expected_slot_fingerprint(req, target)?;
            if target.strict_permissions {
                return Err(
                    "approve_signing is legacy-only; replace the exact v2 policy instead".into(),
                );
            }
            let slot_snapshot = ctx.policy_engine.snapshot_slot_state(master_slot);
            if ctx
                .policy_engine
                .upgrade_to_signing(master_slot, slot_index)
            {
                persist_slot_mutation_or_rollback(
                    ctx,
                    master_slot,
                    slot_snapshot,
                    "signing approval",
                )?;
                log::info!("[relay] mgmt: slot {slot_index} upgraded to signing (operator)");
                Ok(serde_json::json!({
                    "slot_index": slot_index,
                    "secret_fingerprint": secret_fingerprint,
                    "signing_approved": true,
                }))
            } else {
                Err(no_such_slot(slot_index))
            }
        }

        "client_uri" => {
            let slot_index = req
                .pointer("/params/slot_index")
                .and_then(|v| v.as_u64())
                .ok_or("client_uri requires params.slot_index")? as u8;
            let slot = ctx
                .policy_engine
                .list_slots(master_slot)
                .iter()
                .find(|s| s.slot_index == slot_index)
                .ok_or_else(|| no_such_slot(slot_index))?;
            let secret_fingerprint = require_expected_slot_fingerprint(req, slot)?;
            // D2: optional persona-addressed URI for an existing slot. The
            // method name is unversioned, so older firmware ignores the
            // param — operators must gate on the `pairing_identity_v1`
            // capability before relying on it.
            let addressed = identity_param(req, ctx.masters, ctx.personas, master_idx)?;
            let endpoint_hex = match &addressed {
                AddressedIdentity::Master => master_hex.clone(),
                AddressedIdentity::Persona { hex, .. } => hex.clone(),
            };
            Ok(serde_json::json!({
                "slot_index": slot_index,
                "secret_fingerprint": secret_fingerprint,
                "identity": endpoint_hex,
                "bunker_uri": mgmt::bunker_uri(&endpoint_hex, &ctx.relays, Some(&heartwood_common::policy::key_hex(&slot.secret))),
            }))
        }

        // Enumerate every identity this master serves (itself + its personas)
        // with a ready-to-paste bunker URI — the wifi-standalone analogue of the
        // sidecar's `bunker-uris.json` manifest. Closes the discovery gap: the
        // operator no longer has to hand-build a persona URI from a known npub.
        //
        // Discovery only — the URIs carry NO secret. Authorisation is orthogonal:
        // the `#p` pubkey selects the signing identity, while a client is bound to
        // a policy slot by the per-client secret from `create_client`. (One secret
        // shared across identities would make distinct client keys collide on a
        // single slot.) Until a client is bound to a signing-approved slot the
        // first sign_event needs a physical PRG press; safe methods auto-approve.
        "list_identities" => {
            // EVERY identity the signer serves — all masters plus all derived
            // personas — not just the addressed one. The signer answers NIP-46
            // for all of them, so the operator's inventory should match; each
            // master is itself a management target (address it by its pubkey).
            // Precomputed to keep the policy-engine borrow out of the masters
            // iterator below.
            // A delegated per-identity operator sees only the identity it was
            // granted; the device operator sees the whole inventory.
            let app_counts: Vec<usize> = ctx
                .masters
                .iter()
                .filter(|m| is_device_op || m.slot == master_slot)
                .map(|m| ctx.policy_engine.list_slots(m.slot).len())
                .collect();
            let mut identities: Vec<serde_json::Value> = ctx
                .masters
                .iter()
                .filter(|m| is_device_op || m.slot == master_slot)
                .zip(app_counts)
                .map(|(m, apps)| {
                    let pk_hex = hex_encode(&m.pubkey);
                    let uri = mgmt::bunker_uri(&pk_hex, &ctx.relays, None);
                    serde_json::json!({
                        "label": m.label,
                        "kind": "master",
                        "slot": m.slot,
                        "npub_hex": pk_hex,
                        "bunker_uri": uri,
                        "addressed": m.slot == master_slot,
                        "apps": apps,
                        "operator": m.operator.map(|op| hex_encode(&op)),
                    })
                })
                .collect();
            let master_count = identities.len();
            for p in ctx.personas.iter() {
                if !(is_device_op || p.master_slot == master_slot) {
                    continue;
                }
                let pk_hex = hex_encode(&p.pubkey);
                let label = p.name.clone().unwrap_or_else(|| p.purpose.clone());
                let uri = mgmt::bunker_uri(&pk_hex, &ctx.relays, None);
                identities.push(serde_json::json!({
                    "label": label,
                    "kind": "persona",
                    "slot": p.master_slot,
                    "purpose": p.purpose.clone(),
                    "index": p.index,
                    "npub_hex": pk_hex,
                    "bunker_uri": uri,
                }));
            }
            let persona_count = identities.len() - master_count;
            log::info!("[relay] mgmt: list_identities → {master_count} master(s) + {persona_count} persona(s)");
            Ok(serde_json::json!({
                "identities": identities,
                "note": "discovery only — URIs carry no secret; for unattended signing bind a client with create_client (use its secret) or approve the first sign_event with a physical PRG press",
            }))
        }

        // Revoke a client slot (operator-authorised — same authority as create).
        "revoke_client" => {
            let slot_index =
                req.pointer("/params/slot_index")
                    .and_then(|v| v.as_u64())
                    .ok_or("revoke_client requires params.slot_index")? as u8;
            let Some(target) = ctx
                .policy_engine
                .list_slots(master_slot)
                .iter()
                .find(|slot| slot.slot_index == slot_index)
            else {
                return save_unsaved_client_revocation(ctx, req, master_slot, slot_index, is_device_op);
            };
            let secret_fingerprint = require_expected_slot_fingerprint(req, target)?;
            if ctx.policy_engine.revoke_slot(master_slot, slot_index) {
                let saved = persist_revocation(ctx, master_slot, "client revocation");
                // The old table, slot secret included, is left as erased
                // entries by the rewrite; zero them whatever the save did.
                let scrub = crate::nvs_scrub::run("pairing revoke");
                saved?;
                log::info!("[relay] mgmt: revoked client slot {slot_index} (operator)");
                Ok(client_revoked_reply(slot_index, secret_fingerprint, is_device_op, &scrub))
            } else {
                Err(no_such_slot(slot_index))
            }
        }

        // Remove a dead remembered key while retaining the slot secret and
        // policy. The current key is live authority, so this method refuses it;
        // revoking the slot is the deliberate response to a compromised secret.
        "remove_authorized_pubkey" => {
            let slot_index = req
                .pointer("/params/slot_index")
                .and_then(|v| v.as_u64())
                .ok_or("remove_authorized_pubkey requires params.slot_index")? as u8;
            let pubkey = req
                .pointer("/params/pubkey")
                .and_then(|v| v.as_str())
                .ok_or("remove_authorized_pubkey requires params.pubkey")?;
            if pubkey.len() != 64
                || !pubkey
                    .as_bytes()
                    .iter()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            {
                return Err("invalid_authorized_pubkey: expected 64 lowercase hex characters".into());
            }
            let target = ctx
                .policy_engine
                .list_slots(master_slot)
                .iter()
                .find(|slot| slot.slot_index == slot_index)
                .ok_or_else(|| no_such_slot(slot_index))?;
            let secret_fingerprint = require_expected_slot_fingerprint(req, target)?;
            match ctx
                .policy_engine
                .remove_authorized_pubkey(master_slot, slot_index, pubkey)
            {
                Some(heartwood_common::policy::RemoveAuthorizedPubkey::Removed) => {
                    let saved = persist_revocation(ctx, master_slot, "authorised client-key removal");
                    let _ = crate::nvs_scrub::run("authorised key removal");
                    saved?;
                    Ok(key_removed_reply(slot_index, pubkey, secret_fingerprint))
                }
                Some(heartwood_common::policy::RemoveAuthorizedPubkey::Current) => {
                    Err("current_authorized_pubkey: revoke the slot to remove its current key".into())
                }
                Some(heartwood_common::policy::RemoveAuthorizedPubkey::Missing) => {
                    save_unsaved_key_removal(ctx, master_slot, slot_index, pubkey, secret_fingerprint)
                }
                None => Err(no_such_slot(slot_index)),
            }
        }

        // Withdraw one identity approval (`params.identity`, a 64-hex pubkey,
        // an npub, or the 16-hex tag `list_clients` shows) from a slot, or
        // every one of them, leaving the pairing,
        // its methods, kinds, binding and client keys alone. Same authority as
        // `update_client` and `remove_authorized_pubkey`: an authorised
        // operator, the mutation challenge and the slot's credential
        // fingerprint, and no button, since it only ever narrows. The next
        // request as a withdrawn identity meets ALLOW AS again, a live
        // approve-once verdict for it is dropped, and an ask already waiting
        // on a card that relied on the approval is refused when it resumes
        // (`common::policy::resume_decision`). G4 also withdraws consent for
        // a bound identity; the binding still selects which identity is served.
        "revoke_client_identity" | "clear_client_identities" => {
            let clearing = method == "clear_client_identities";
            let slot_index = req
                .pointer("/params/slot_index")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| format!("{method} requires params.slot_index"))?
                as u8;
            let identity = if clearing {
                None
            } else {
                Some(
                    req.pointer("/params/identity")
                        .and_then(|v| v.as_str())
                        .ok_or("revoke_client_identity requires params.identity")?,
                )
            };
            let target = ctx
                .policy_engine
                .list_slots(master_slot)
                .iter()
                .find(|slot| slot.slot_index == slot_index)
                .ok_or_else(|| no_such_slot(slot_index))?;
            require_expected_slot_fingerprint(req, target)?;
            let client = req.pointer("/params/client_pubkey").map(|value| {
                let key = value.as_str().ok_or("invalid client_pubkey")?;
                if heartwood_common::policy::decode_client_key(key).is_none()
                    || !heartwood_common::policy::slot_authorizes(target, key)
                    || target.client_grants.is_none() {
                    return Err("unknown client credential");
                }
                Ok(key)
            }).transpose()?;
            let (revoked, changed) = match identity {
                Some(identity) => {
                    let (revoked, changed) = ctx
                        .policy_engine
                        .revoke_identity(master_slot, slot_index, identity, client)
                        .ok_or_else(|| no_such_slot(slot_index))??;
                    (Some(revoked), changed)
                }
                None => (
                    None,
                    ctx.policy_engine
                        .clear_identities(master_slot, slot_index, client)
                        .ok_or_else(|| no_such_slot(slot_index))?,
                ),
            };
            // Withdraw the live approve-once windows first, whatever the save
            // does: an unsaved revocation must not leave them running.
            let dropped =
                ctx.policy_engine
                    .drop_withdrawn_verdicts(master_slot, slot_index, revoked.as_ref());
            // Also when nothing changed but the table is unsaved: an
            // earlier withdrawal whose save failed is saved by repeating it.
            if changed || ctx.policy_engine.table_unsaved(ctx.nvs, master_slot) {
                ctx.policy_engine.mark_slots_unsaved();
                persist_revocation(ctx, master_slot, "identity approval revocation")?;
            }
            log::info!(
                "[relay] mgmt: {method} on slot {slot_index} (changed {changed}, verdicts dropped {dropped})"
            );
            let slot = ctx
                .policy_engine
                .list_slots(master_slot)
                .iter()
                .find(|slot| slot.slot_index == slot_index)
                .ok_or_else(|| no_such_slot(slot_index))?;
            Ok(mgmt::identity_revocation_result(slot, changed, dropped))
        }

        // Update a client slot's label / policy. Legacy slots retain the
        // historical partial-update/sign_event filter. Strict slots merge
        // omitted fields with their current ceiling, then replace the complete
        // exact policy through the same validator used at v2 creation.
        "update_client" => {
            let slot_index =
                req.pointer("/params/slot_index")
                    .and_then(|v| v.as_u64())
                    .ok_or("update_client requires params.slot_index")? as u8;
            let target = ctx
                .policy_engine
                .list_slots(master_slot)
                .iter()
                .find(|slot| slot.slot_index == slot_index)
                .cloned()
                .ok_or_else(|| no_such_slot(slot_index))?;
            let secret_fingerprint = require_expected_slot_fingerprint(req, &target)?;
            let before = target.clone();
            let label = req
                .pointer("/params/label")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            // A rename the operator typed: refused, not cut. An update that
            // names no label leaves a stored one of any length alone.
            if let Some(label) = &label {
                heartwood_common::policy::check_slot_label(label)?;
            }
            let methods = if target.strict_permissions {
                match req.pointer("/params/allowed_methods") {
                    None => None,
                    Some(value) => {
                        let values = value
                            .as_array()
                            .ok_or("allowed_methods must be an array")?;
                        let mut parsed = Vec::with_capacity(values.len());
                        for value in values {
                            parsed.push(
                                value
                                    .as_str()
                                    .ok_or("allowed_methods must contain only strings")?
                                    .to_string(),
                            );
                        }
                        Some(parsed)
                    }
                }
            } else {
                req.pointer("/params/allowed_methods")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(String::from))
                            .collect()
                    })
            };
            let kinds = if target.strict_permissions {
                match req.pointer("/params/allowed_kinds") {
                    None => None,
                    Some(value) => {
                        let values = value
                            .as_array()
                            .ok_or("allowed_kinds must be an array")?;
                        let mut parsed = Vec::with_capacity(values.len());
                        for value in values {
                            parsed.push(
                                value
                                    .as_u64()
                                    .ok_or("allowed_kinds must contain only unsigned integers")?,
                            );
                        }
                        Some(parsed)
                    }
                }
            } else {
                req.pointer("/params/allowed_kinds")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_u64()).collect())
            };
            let auto = if target.strict_permissions {
                match req.pointer("/params/auto_approve") {
                    None => None,
                    Some(value) => Some(
                        value
                            .as_bool()
                            .ok_or("auto_approve must be a boolean")?,
                    ),
                }
            } else {
                req.pointer("/params/auto_approve")
                    .and_then(|v| v.as_bool())
            };
            let slot_snapshot = ctx.policy_engine.snapshot_slot_state(master_slot);
            let updated = if target.strict_permissions {
                ctx.policy_engine.set_exact_slot_policy(
                    master_slot,
                    slot_index,
                    methods.unwrap_or_else(|| target.allowed_methods.to_vec()),
                    kinds.unwrap_or(target.allowed_kinds),
                    auto.unwrap_or(target.auto_approve),
                )?;
                // Family-bunker C3 flags: absent params keep the slot's
                // existing values, matching the per-field merge rule above.
                ctx.policy_engine.set_slot_family_flags(
                    master_slot,
                    slot_index,
                    req.pointer("/params/escalate")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(target.escalate),
                    req.pointer("/params/petition_on_deny")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(target.petition_on_deny),
                    req.pointer("/params/audit_child_wrap")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(target.audit_child_wrap),
                    req.pointer("/params/guardian_notice_wrap")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(target.guardian_notice_wrap),
                    req.pointer("/params/bound_identity")
                        .and_then(|v| v.as_str())
                        .filter(|s| is_hex64(s))
                        .map(|s| s.to_ascii_lowercase())
                        .or(target.bound_identity),
                );
                ctx.policy_engine
                    .update_slot(master_slot, slot_index, label, None, None, None)
            } else {
                // Away approval: `escalate` is honoured on a legacy slot too,
                // as the cable's CONNSLOT_UPDATE already does, so a slot
                // flagged at the cable can be unflagged from the phone. Only
                // this one family flag; the others keep their strict-only
                // path. Parsed before anything changes, so a bad value
                // leaves the slot untouched.
                let escalate = match req.pointer("/params/escalate") {
                    None => None,
                    Some(value) => {
                        Some(value.as_bool().ok_or("escalate must be a boolean")?)
                    }
                };
                let updated = ctx
                    .policy_engine
                    .update_slot(master_slot, slot_index, label, methods, kinds, auto);
                if let Some(escalate) = escalate.filter(|e| updated && *e != target.escalate) {
                    ctx.policy_engine.set_slot_family_flags(
                        master_slot,
                        slot_index,
                        escalate,
                        target.petition_on_deny,
                        target.audit_child_wrap,
                        target.guardian_notice_wrap,
                        target.bound_identity.clone(),
                    );
                }
                updated
            };
            if updated {
                let narrowing = ctx
                    .policy_engine
                    .list_slots(master_slot)
                    .iter()
                    .find(|slot| slot.slot_index == slot_index)
                    .is_some_and(|after| heartwood_common::policy::narrows_only(&before, after));
                if narrowing {
                    // Only takes permissions away: saved as a revocation,
                    // never rolled back to the wider ones.
                    drop(slot_snapshot);
                    persist_revocation(ctx, master_slot, "client permission change")?;
                } else {
                    persist_slot_mutation_or_rollback(
                        ctx,
                        master_slot,
                        slot_snapshot,
                        "client update",
                    )?;
                }
                log::info!("[relay] mgmt: updated client slot {slot_index} (operator)");
                Ok(serde_json::json!({
                    "slot_index": slot_index,
                    "secret_fingerprint": secret_fingerprint,
                    "updated": true,
                }))
            } else {
                Err(no_such_slot(slot_index))
            }
        }

        // Delegate (or un-delegate) management of THIS identity to a
        // per-identity operator. Device-operator only: sharing an operator for
        // one identity must never let that delegate re-delegate or reach the
        // owner's other identities. Absent/empty operator clears the delegation,
        // returning the identity to device-operator-only management.
        "set_identity_operator" => {
            if !is_device_op {
                return Err(
                    "set_identity_operator requires the device operator".into(),
                );
            }
            let raw = req
                .pointer("/params/operator")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let new_op: Option<[u8; 32]> = match raw {
                None => None,
                Some(hex) => Some(
                    hex_decode(hex)
                        .ok()
                        .and_then(|v| v.try_into().ok())
                        .ok_or("operator must be 32-byte hex")?,
                ),
            };
            match &new_op {
                Some(op) => crate::masters::set_master_operator(ctx.nvs, master_slot, op)?,
                None => crate::masters::clear_master_operator(ctx.nvs, master_slot)?,
            }
            // The in-memory master list is immutable here; the delegation is
            // read at boot, so schedule the same restart that provisioning a
            // master uses to reload the roster with the new operator.
            ctx.network_restart_at = Some(Instant::now() + NETWORK_RESTART_DELAY);
            log::info!(
                "[relay] mgmt: identity slot {master_slot} operator {}",
                if new_op.is_some() { "delegated" } else { "cleared" }
            );
            Ok(serde_json::json!({
                "slot": master_slot,
                "delegated": new_op.is_some(),
                "note": "signer restarts shortly to apply the operator change",
            }))
        }

        // The cable-free twin of the USB SET_IDENTITY_META (0x5b) frame:
        // Sapwood resolves the kind-0 and shrinks the picture in-browser,
        // then hands over ready bytes (base64 inside the NIP-44 ciphertext):
        // Rgb565 (w*h*2) or RGB332 (w*h), the length picking the format. The
        // signer still never fetches or decodes images.
        "set_identity_meta" => {
            use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
            let name = req
                .pointer("/params/name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            if name.is_empty() || name.len() > 255 {
                return Err("name must be 1-255 bytes".into());
            }
            let w = req
                .pointer("/params/w")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let h = req
                .pointer("/params/h")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            if !(1..=255).contains(&w) || !(1..=255).contains(&h) {
                return Err("avatar dimensions must be 1-255".into());
            }
            let avatar = B64
                .decode(
                    req.pointer("/params/avatar_b64")
                        .and_then(|v| v.as_str())
                        .unwrap_or(""),
                )
                .map_err(|e| format!("avatar_b64: {e}"))?;
            if heartwood_common::identity_avatar::classify(w as u8, h as u8, avatar.len()).is_none() {
                return Err(format!("avatar length {} is neither w*h*2 nor w*h", avatar.len()));
            }
            crate::identity_meta::save(ctx.nvs, master_slot, name, w as u8, h as u8, &avatar)?;
            log::info!(
                "[relay] mgmt: identity meta stored for slot {master_slot}: '{name}' {w}x{h}"
            );
            // Refresh the single-master identity card, as the USB path does.
            // Redraw straight from the values in hand — reloading from NVS here
            // allocated a fresh avatar buffer at the request's peak heap use,
            // which is exactly when a fragmented mid-TLS heap says no.
            // Never wakes a blanked panel — operator config, not a user request.
            // Not over a card or a held result: the identity card would hide
            // the words the owner is reading.
            if ctx.masters.len() == 1 && ctx.display_on && !approval_card_open(ctx) {
                let npub = heartwood_common::encoding::encode_npub(&ctx.masters[0].pubkey);
                crate::oled::show_npub(
                    ctx.display,
                    Some(name),
                    &npub,
                    Some((w as u8, h as u8, avatar.as_slice())),
                );
            }
            Ok(serde_json::json!({ "ok": true, "name": name, "w": w, "h": h }))
        }

        // Runtime log verbosity. Quiet drops logging to warnings — on boards
        // whose activity LED is wired to the log UART (the T-Display's blue
        // light), this is the "turn the flashing light off" control. Persisted
        // and applied immediately; the confirmation logs at WARN so it is
        // visible either way.
        "set_log_level" => {
            if !is_device_op {
                return Err("changing the device log level is a device-level operation and requires the device operator".into());
            }
            let quiet = req
                .pointer("/params/quiet")
                .and_then(|v| v.as_bool())
                .ok_or("set_log_level requires params.quiet (bool)")?;
            crate::log_quiet::write(ctx.nvs, quiet)?;
            crate::log_quiet::apply(quiet);
            log::warn!(
                "[relay] logging set to {}",
                if quiet { "quiet (warnings only)" } else { "normal (info)" }
            );
            Ok(serde_json::json!({ "quiet": quiet }))
        }

        // Phones that can unlock this board. These three need no press;
        // enrol_unlock_phone never reaches here (handle_mgmt_event holds it on
        // a card, queue_phone_enrol). See phone_unlock_cmd.rs.
        "list_unlock_phones" | "revoke_unlock_phone" | "set_announce_operator" => {
            if !is_device_op {
                return Err(format!("{method} is a device-level operation and requires the device operator"));
            }
            let cmd = heartwood_common::phone_unlock::PhoneCmd::from_mgmt(method, req.get("params"))
                .unwrap_or(Err("unknown phone-unlock method"))?;
            crate::phone_unlock_cmd::run(cmd, ctx.nvs)
        }

        // Screen orientation: upright, or turned through 180 degrees.
        // Persisted and applied at once; grants nothing, so no press.
        "set_display_flip" => {
            if !is_device_op {
                return Err("turning the screen is a device-level operation and requires the device operator".into());
            }
            let flip = req
                .pointer("/params/flip")
                .and_then(|v| v.as_bool())
                .ok_or("set_display_flip requires params.flip (bool)")?;
            crate::display_flip::set(ctx.nvs, ctx.display, flip)?;
            Ok(serde_json::json!({ "flip": flip }))
        }

        "get_status" => {
            let capabilities = serde_json::json!([
                    // Screen orientation: USB frame 0x66 and set_display_flip.
                    "display_flip_v1",
                    // Phone unlock: USB frame 0x64 and the list/revoke/
                    // set_announce_operator management methods.
                    "phone_unlock_v1",
                    // Deleted NVS entries are zeroed at boot, after a phone
                    // or pairing revoke, an identity removal, a backup import
                    // and every at-rest change; revoke_unlock_phone (and
                    // revoke_client, to the device operator) answer with a
                    // `scrub` result.
                    "nvs_scrub_v1",
                    // enrol_unlock_phone: adding a phone over the relay, on
                    // a deferred card with the request code.
                    heartwood_common::phone_unlock::RELAY_ENROL_CAPABILITY,
                    "client_policy_v2",
                    // Schema addendum §1.5 family flags (escalate,
                    // petition_on_deny, audit_child_wrap, bound_identity)
                    // accepted on create_client_v2 / nostrconnect_v2 /
                    // update_client — the C3 compiler push feature-detects
                    // on this entry.
                    "client_policy_flags_v1",
                    // D2 persona-addressed pairing: create_client_v2 /
                    // nostrconnect_v2 / client_uri accept params.identity
                    // (an identity this master serves) and mint the pairing
                    // addressed to it, defaulting bound_identity to a persona
                    // endpoint.
                    "pairing_identity_v1",
                    // Exact v2 policies may name persona derivation, removal
                    // and rename. Legacy TOFU policies deliberately do not
                    // inherit those permissions.
                    "exact_persona_management_v1",
                    "atomic_nostrconnect_policy_v2",
                    "staged_network_config_v1",
                    "mutation_challenge_v1",
                    "resolve_approval_v1",
                    // Per-identity operator delegation: set_identity_operator
                    // scopes a shared operator key to a single identity; the
                    // device operator still manages every identity.
                    "per_identity_operator_v1",
                    // Bearer-note locker served over heartwood_note_*
                    // extensions (gated methods pinned always-button, held
                    // through the deferred-approval machinery).
                    "note_locker_v1",
                    // Bearer notes as gift wraps: heartwood_note_send seals
                    // on-device, and a kind-1059 to a master npub puts a
                    // RECEIVE card up.
                    "note_wrap_v1",
                    // LUD-26 shares, one string for the three methods that
                    // changed together: heartwood_note_address hands out
                    // share n's 65-byte cx1 (`share` required),
                    // heartwood_note_claim takes an optional `share` and finds
                    // a key on any share or legacy branch, and
                    // heartwood_note_address_proof signs register, update
                    // (sig and newsig on one hold) or unregister, by a share
                    // or a legacy branch on file, on a pinned ADDRESS PROOF
                    // card. Replaces note_address_proof_v1, whose message and
                    // whole-branch answer are gone.
                    "note_address_v2",
                    // revoke_client_identity / clear_client_identities withdraw
                    // identity approvals from a slot without revoking it.
                    "client_identity_revoke_v1",
                    "per_client_identity_consent_v1",
                    // WiFi relay loop: each live session must have its own
                    // probe delivered back or it is redialled; get_status
                    // reports `delivery_selfcheck`.
                    "relay_delivery_selfcheck_v1",
                    // Up to 32 pairings per identity, and list_clients (and
                    // the USB slot list) answer one page at a time when
                    // asked (`params.from`), with `next` naming the next.
                    mgmt::LIST_CLIENTS_PAGED_CAPABILITY,
                    // The cable's backup as a record stream (frames 0x68 to
                    // 0x6E), as FIRMWARE_INFO lists it, and its version 2,
                    // which carries the persona registry.
                    heartwood_common::backup_stream::BACKUP_STREAM_CAPABILITY,
                    heartwood_common::backup_stream::BACKUP_PERSONAS_CAPABILITY
            ]);
            // A delegate (per-identity operator) sees only what it needs to
            // feature-detect and manage its own identity — never the
            // device-wide audit ring, relay topology, storage inventory, an
            // enumeration of the owner's other identities, or the at-rest
            // mode, phone count and phone-relay-drift status below
            // (device-wide properties, not this identity's). Built from
            // `heartwood_common::at_rest_status::DELEGATE_STATUS_KEYS`, not
            // just typed out to match it, for the same reason
            // `minimal_status_json`'s fallback is: a key added here without
            // updating the constant is a panic, not a silent leak past the
            // host-tested subset check the fallback depends on.
            if !is_device_op {
                let mut fields = serde_json::Map::new();
                for key in heartwood_common::at_rest_status::DELEGATE_STATUS_KEYS {
                    let value = match *key {
                        "master_npub_hex" => serde_json::Value::String(master_hex.clone()),
                        "mode" => serde_json::Value::String("wifi-standalone".to_string()),
                        // The operator's list less the cable's backup
                        // (`at_rest_status::delegate_capability`).
                        "capabilities" => serde_json::Value::Array(
                            capabilities
                                .as_array()
                                .into_iter()
                                .flatten()
                                .filter(|c| {
                                    c.as_str().is_some_and(heartwood_common::at_rest_status::delegate_capability)
                                })
                                .cloned()
                                .collect(),
                        ),
                        "slots" => serde_json::json!(ctx.policy_engine.list_slots(master_slot).len()),
                        "client_storage_ready" => {
                            serde_json::json!(ctx.policy_engine.storage_ready(master_slot))
                        }
                        "version" => serde_json::Value::String(env!("CARGO_PKG_VERSION").to_string()),
                        "board" => serde_json::Value::String(crate::board::BOARD.to_string()),
                        other => unreachable!(
                            "DELEGATE_STATUS_KEYS names {other}, with no matching arm here"
                        ),
                    };
                    fields.insert((*key).to_string(), value);
                }
                return Ok(serde_json::Value::Object(fields));
            }
            let mut relays_live = vec![s.url.clone()];
            relays_live.extend(pool.others.iter().map(|o| o.url.clone()));
            // Plan G2: one call resolves both fields (mode from the
            // wrap/marker, count from `dk_ph`, and how the two combine) —
            // see `pin::at_rest_status` and `heartwood_common::
            // at_rest_status::resolve`. Never a phone id, label or hint.
            let (at_rest, unlock_phone_count) = crate::pin::at_rest_status(ctx.nvs);
            // Plan G2's Sapwood follow-up: "phones not yet told", the third
            // item on the follow-up list once #191 (relay update) and #192
            // (at-rest state) both merged. Same call-site pattern as
            // `at_rest`/`unlock_phone_count`; see `pin::phone_relay_status`.
            // `ctx.relays`, not a fresh net-config read: the list this relay
            // loop is actually running (same list `relays_at_boot` compared
            // against), and no extra heap parse per poll.
            let phone_relays = crate::pin::phone_relay_status(ctx.nvs, &ctx.relays, unlock_phone_count);
            let mut status = serde_json::json!({
                "master_count": ctx.masters.len(),
                "master_npub_hex": master_hex,
                "mode": "wifi-standalone",
                "relay": ctx.relay_url,
                "capabilities": capabilities,
                "relays_live": relays_live,
                "relays_pinned": pool.pinned.iter().map(|p| p.url.clone()).collect::<Vec<_>>(),
                "slots": ctx.policy_engine.list_slots(master_slot).len(),
                    "client_storage_ready": ctx.policy_engine.storage_ready(master_slot),
                "audit": sign_audit_json(ctx),
                // Reboot attribution: managers show "up 3h, last restart:
                // software" so a crash-reboot is visible instead of silently
                // wiping the RAM audit and looking like relay flakiness.
                "uptime_s": crate::uptime_s(),
                "last_reset": crate::reset_reason_str(),
                "crashed_during": crate::crash_context(),
                // Panic site or failed allocation behind that crash, from the
                // same final crumb window (heartwood_common::crash_record).
                "crash_detail": crate::crash_detail_value(),
                // Live memory health: total free and the largest single block.
                // A largest block much smaller than free means a fragmented
                // heap — the condition behind the bulk-decrypt crashes.
                "free_heap": unsafe { esp_idf_svc::sys::esp_get_free_heap_size() },
                "largest_free_block": unsafe {
                    esp_idf_svc::sys::heap_caps_get_largest_free_block(esp_idf_svc::sys::MALLOC_CAP_8BIT)
                } as u32,
                "log_quiet": crate::log_quiet::read(ctx.nvs),
                "display_flip": crate::display_flip::is_flipped(),
                // Identity & app storage share one NVS entry table; the
                // manager's storage gauge is driven from this (null when the
                // stats API fails, so "unknown" is not "empty").
                "nvs": crate::nvs_stats::as_json(),
                "max_personas": crate::personas::MAX_PERSONAS,
                // At-rest mode ("none"/"pin"/"vault"/"encrypted") and how
                // many phones can unlock this board (plan G2). Only reachable
                // here at all once genuinely unlocked — a locked board runs
                // `locked_relay_phase` instead, which never reaches
                // `dispatch_mgmt`; FIRMWARE_INFO is the surface that reports
                // this while locked (see its doc comment).
                "at_rest": at_rest.wire(),
                "unlock_phone_count": unlock_phone_count,
                "phone_relays": phone_relays.wire(),
                // Delivery self-check (heartwood_common::delivery_probe):
                // sessions redialled since boot because their own probes
                // stopped coming back, the current run of them with nothing
                // delivered in between, and the last one's evidence (host,
                // relay index, seconds since a delivered probe, last_rx age,
                // re-REQs, free/largest heap). Device-wide, so not in either
                // delegate shape.
                "delivery_selfcheck": {
                    "redials": ctx.selfcheck.redials(),
                    "streak": ctx.selfcheck.streak(),
                    "last_reason": ctx.selfcheck.last_reason(),
                },
                // Running firmware, so managers can show version state over
                // WiFi too — the FIRMWARE_INFO frame only answers over USB.
                "version": env!("CARGO_PKG_VERSION"),
                "board": crate::board::BOARD,
            });
            // Heap-fall diagnostics, inserted after the literal: inside the
            // `json!` they cost about 1.1 KB more app image than here.
            status["min_free_heap"] = unsafe { esp_idf_svc::sys::esp_get_minimum_free_heap_size() }.into();
            status["relay_connects"] = RELAY_CONNECTS.load(Ordering::Relaxed).into();
            // The pairing cap, for a manager to read rather than infer.
            status[mgmt::MAX_CLIENT_SLOTS_KEY] = heartwood_common::policy::MAX_CONNECT_SLOTS.into();
            status[heartwood_common::task_stacks::STACK_FREE_KEY] = stack_free();
            // Stored lengths of the largest hot blob and each cached picture
            // (`nvs_budget::BlobSizes`): lengths only, full reply only.
            status[heartwood_common::nvs_budget::BLOB_SIZES_KEY] =
                serde_json::from_str(&crate::nvs::blob_sizes(ctx.nvs).to_json(true))
                    .unwrap_or(serde_json::Value::Null);
            Ok(status)
        }

        // C4 verdict (schema §1.4). Every case resolves cleanly: an unknown
        // or reboot-cleared park is a no-op with an honest `applied`, never
        // an error. Single-guardian scope — only this master's parks resolve.
        "resolve_approval" => {
            let park_id = req
                .pointer("/params/park")
                .and_then(|v| v.as_str())
                .ok_or("resolve_approval requires params.park")?
                .to_string();
            let action_str = req
                .pointer("/params/action")
                .and_then(|v| v.as_str())
                .ok_or("resolve_approval requires params.action")?;
            let action = heartwood_common::escalate::parse_verdict_action(action_str)
                .ok_or("params.action must be approve-once, approve-remember or deny")?;
            let window = heartwood_common::escalate::clamp_window(
                req.pointer("/params/window").and_then(|v| v.as_u64()),
            );

            // A verdict resolves the park it names, on this master only.
            let park_idx = ctx.parks.iter().position(|p| {
                ctx.policy_engine.approval_is_current(p.authority_epoch) && heartwood_common::escalate::park_verdict_matches(
                    &p.park_id,
                    p.master_slot,
                    &park_id,
                    master_slot,
                )
            });
            let park_live = park_idx.is_some();
            let tombstone = ctx
                .park_tombstones
                .iter()
                .find(|t| {
                    ctx.policy_engine.approval_is_current(t.authority_epoch) && heartwood_common::escalate::park_verdict_matches(
                        &t.park_id,
                        t.master_slot,
                        &park_id,
                        master_slot,
                    )
                })
                .cloned();

            let mut completed = false;
            let mut allow_installed = false;
            let mut policy_written = false;
            match action {
                heartwood_common::escalate::VerdictAction::ApproveOnce => {
                    if let Some(idx) = park_idx {
                        let park = ctx.parks.remove(idx);
                        // complete_parked installs the allow first, so even a
                        // failed completion leaves the retry window in place.
                        allow_installed = true;
                        completed = complete_parked(&mut s.tls, ctx, park, window);
                    } else if let Some(t) = tombstone {
                        ctx.policy_engine.install_transient_allow(
                            master_slot,
                            t.client_hex,
                            t.key,
                            t.identity,
                            window,
                        );
                        allow_installed = true;
                    }
                }
                heartwood_common::escalate::VerdictAction::ApproveRemember => {
                    let policy = exact_policy_from_request(req)?;
                    let approved_identity = park_idx
                        .and_then(|idx| ctx.parks[idx].identity)
                        .or_else(|| tombstone.as_ref().and_then(|t| t.identity));
                    let client_hex = park_idx
                        .map(|idx| ctx.parks[idx].client_hex.clone())
                        .or_else(|| tombstone.as_ref().map(|t| t.client_hex.clone()));
                    if let Some(client_hex) = client_hex {
                        if let Some(slot_index) = ctx
                            .policy_engine
                            .find_slot_by_pubkey(master_slot, &client_hex)
                            .map(|slot| slot.slot_index)
                        {
                            let snapshot = ctx.policy_engine.snapshot_slot_state(master_slot);
                            ctx.policy_engine
                                .set_exact_slot_policy(
                                    master_slot,
                                    slot_index,
                                    policy.allowed_methods.clone(),
                                    policy.allowed_kinds.clone(),
                                    policy.auto_approve,
                                )
                                .map_err(|e| format!("policy write: {e}"))?;
                            ctx.policy_engine.set_slot_family_flags(
                                master_slot,
                                slot_index,
                                policy.escalate,
                                policy.petition_on_deny,
                                policy.audit_child_wrap,
                                policy.guardian_notice_wrap,
                                policy.bound_identity.clone(),
                            );
                            if let Some(identity) = approved_identity {
                                ctx.policy_engine.record_identity(master_slot, Ok(&client_hex), &identity);
                                let remembered = ctx.policy_engine.find_slot_by_pubkey(master_slot, &client_hex)
                                    .is_some_and(|slot| heartwood_common::policy::client_identity_approved(slot, Some(&client_hex), &identity));
                                if !remembered {
                                    ctx.policy_engine.restore_slot_state(snapshot);
                                    return Err("consent_capacity: remove an unused persona approval or choose approve-once".into());
                                }
                            }
                            persist_slot_mutation_or_rollback(
                                ctx,
                                master_slot,
                                snapshot,
                                "resolve_approval policy",
                            )?;
                            policy_written = true;
                        } else {
                            log::warn!(
                                "[relay] resolve_approval: client slot no longer exists"
                            );
                        }
                    }
                    if let Some(idx) = park_idx {
                        let mut park = ctx.parks.remove(idx);
                        // This same current request was just explicitly approved;
                        // policy replacement invalidated every other old park.
                        park.authority_epoch = ctx.policy_engine.approval_epoch();
                        // A short allow guarantees the completion dispatch is
                        // silent even where the written policy is narrower
                        // than this exact ask; the policy is the durable half.
                        completed = complete_parked(
                            &mut s.tls,
                            ctx,
                            park,
                            heartwood_common::escalate::WINDOW_DEFAULT_SECS,
                        );
                    }
                }
                heartwood_common::escalate::VerdictAction::Deny => {
                    if let Some(idx) = park_idx {
                        let park = ctx.parks.remove(idx);
                        deny_parked(&mut s.tls, ctx, park);
                    }
                }
            }
            ctx.park_tombstones.retain(|t| t.park_id != park_id);
            let applied = heartwood_common::escalate::applied_value(
                action,
                completed,
                allow_installed,
                policy_written,
            );
            Ok(serde_json::json!({
                "park": if park_live { "live" } else { "expired" },
                "applied": applied,
            }))
        }

        other => Err(format!("unknown method: {other}")),
    }
}

