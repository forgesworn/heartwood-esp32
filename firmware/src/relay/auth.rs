// firmware/src/relay/auth.rs

use super::*;

/// One idle tick of a session's delivery self-check (see
/// `heartwood_common::delivery_probe`): send a probe when one is due, count a
/// probe that never came back, and drop the session when two in a row have
/// not. An `Err` takes the ordinary reconnect path for the kind of session
/// this is: the primary rotates, a secondary or pinned relay backs off.
pub(super) fn delivery_selfcheck(s: &mut RelaySession, ctx: &mut SignCtx) -> Result<(), String> {
    let now_ms = uptime_ms();
    let suppress = Suppress {
        card: approval_card_open(ctx),
        ota: ctx.ota_session.is_some(),
        trial: ctx.network_trial_id.is_some(),
    };
    match s.probe.tick(now_ms, suppress) {
        Tick::Idle => Ok(()),
        Tick::Send => send_probe(s, ctx, now_ms),
        Tick::Missed { misses } => {
            s.probe_id = None;
            log::warn!(
                "[relay] delivery self-check: probe not delivered back on {} within {}s ({misses} of {} before a redial)",
                relay_host(&s.url),
                delivery_probe::PROBE_WAIT_MS / 1_000,
                delivery_probe::MISS_LIMIT
            );
            Ok(())
        }
        Tick::Redial => selfcheck_redial(s, ctx, now_ms),
    }
}

/// Publish one delivery probe on `s`: kind 24133, authored by the per-boot
/// probe key and p-tagged to that same key (which `build_sub_req` puts in the
/// live 24133 filter's `#p` list), with a nonce tag. Skipped, never counted
/// as a miss, when there is no wall clock to stamp it with (relays reject an
/// ephemeral event dated 1970) or a heap below the publish guard.
fn send_probe(s: &mut RelaySession, ctx: &mut SignCtx, now_ms: u64) -> Result<(), String> {
    let created_at = session_wall_clock(s, now_ms);
    if created_at == 0 || !response_transportable(delivery_probe::PROBE_CONTENT.len()) {
        log::debug!("[relay] delivery probe deferred on {} (no clock or heap tight)", s.url);
        s.probe.skipped(now_ms);
        return Ok(());
    }
    ctx.probe_seq = ctx.probe_seq.wrapping_add(1);
    let nonce = ctx.probe_seq;
    let unsigned = UnsignedEvent {
        pubkey: ctx.probe_key.pk_hex.clone(),
        created_at,
        kind: NIP46_KIND,
        tags: delivery_probe::probe_tags(&ctx.probe_key.pk_hex, nonce),
        content: delivery_probe::PROBE_CONTENT.to_string(),
    };
    let event_id = nip46::compute_event_id(&unsigned);
    let sig = match sign::sign_hash(ctx.secp, &ctx.probe_key.sk, &event_id) {
        Ok(sig) => sig,
        Err(e) => {
            log::warn!("[relay] delivery probe not signed ({e}); deferred");
            s.probe.skipped(now_ms);
            return Ok(());
        }
    };
    let signed = SignedEvent {
        id: hex_encode(&event_id),
        pubkey: unsigned.pubkey,
        created_at: unsigned.created_at,
        kind: unsigned.kind,
        tags: unsigned.tags,
        content: unsigned.content,
        sig: hex_encode(&sig),
    };
    ws_send_event(&mut s.tls, &signed)?;
    s.probe.sent(nonce, now_ms);
    log::debug!("[relay] delivery probe {nonce} out on {}", relay_host(&s.url));
    s.probe_id = Some(signed.id);
    Ok(())
}

/// Best wall-clock reading for stamping an event on `s`: the loop's estimate,
/// else this relay's own `Date` header plus the time since it connected.
/// 0 when neither is known.
fn session_wall_clock(s: &RelaySession, now_ms: u64) -> u64 {
    let wall = wall_clock_estimate();
    if wall > 0 {
        return wall;
    }
    s.server_time
        .map(|t| t + now_ms.saturating_sub(s.probe.connected_ms()) / 1_000)
        .unwrap_or(0)
}

/// One NIP-42 sign-in event for `relay_url`, signed with `sk` (borrowed, not
/// copied: the caller's key stays where it is zeroised). The shape is
/// `relay_auth::auth_event`'s and nothing else.
pub(super) fn sign_auth_event(
    secp: &Secp256k1<SignOnly>,
    sk: &[u8; 32],
    pubkey_hex: String,
    relay_url: &str,
    challenge: &str,
    created_at: u64,
) -> Result<SignedEvent, String> {
    let unsigned = relay_auth::auth_event(&pubkey_hex, relay_url, challenge, created_at);
    let event_id = nip46::compute_event_id(&unsigned);
    let sig = sign::sign_hash(secp, sk, &event_id).map_err(|e| format!("sign: {e}"))?;
    Ok(SignedEvent {
        id: hex_encode(&event_id),
        pubkey: unsigned.pubkey,
        created_at: unsigned.created_at,
        kind: unsigned.kind,
        tags: unsigned.tags,
        content: unsigned.content,
        sig: hex_encode(&sig),
    })
}

/// The relay sent `["AUTH", challenge]` on `s`: sign in as every unlocked
/// master, and as this boot's delivery-probe key, with the URL this board
/// dialled as the `relay` tag. No button: this answers the board's own
/// connection, in a shape that carries nothing but that URL and the
/// challenge.
///
/// Masters, because the owner's relay admits a REQ from any signed-in key on
/// its allowlist. The probe key, because it costs one signature and makes the
/// live 24133 filter's `#p` list fully signed in on a relay that applies only
/// the authors/`#p` rule, whenever the board serves no personas. Personas are
/// NOT signed in: each one is a re-derivation plus a signature on every
/// connect to every relay (up to 64 of them on a T-Display), and a 22242 per
/// persona over the same challenge as its master is a proof anyone can check
/// that the two are held together, which a persona exists to avoid. A relay
/// that needs them closes the subscription again and is backed off.
pub(super) fn answer_auth(s: &mut RelaySession, raw: &[u8], ctx: &mut SignCtx) -> Result<(), String> {
    let Some(challenge) = relay_auth::parse_challenge(raw) else {
        log::warn!("[relay] AUTH from {} not answered: not a challenge this board signs", relay_host(&s.url));
        return Ok(());
    };
    if !s.auth.challenge(&challenge) {
        log::info!("[relay] AUTH from {} not answered: repeat, in flight, or past the per-connection cap", relay_host(&s.url));
        return Ok(());
    }
    let now_ms = uptime_ms();
    let created_at = session_wall_clock(s, now_ms);
    let mut ids = Vec::new();
    if created_at == 0 {
        log::warn!("[relay] AUTH from {}: no wall clock to stamp a sign-in with", relay_host(&s.url));
    } else {
        let unlocked: Vec<_> = ctx.masters.iter().filter(|m| !m.locked).collect();
        for role in relay_auth::auth_sign_order(unlocked.len()) {
            let (pk_hex, sk) = match role {
                relay_auth::AuthKeyRole::Probe => (ctx.probe_key.pk_hex.clone(), &ctx.probe_key.sk),
                relay_auth::AuthKeyRole::Master(idx) => {
                    let m = unlocked[idx];
                    (hex_encode(&m.pubkey), &m.secret)
                }
            };
            match sign_auth_event(ctx.secp, sk, pk_hex, &s.url, &challenge, created_at) {
                Ok(ev) => {
                    ws_send_auth(&mut s.tls, &ev)?;
                    ids.push(ev.id);
                }
                Err(e) => log::warn!("[relay] sign-in event not signed ({e})"),
            }
        }
        log::info!("[relay] signing in to {} as {} key(s)", relay_host(&s.url), ids.len());
    }
    let step = s.auth.sent(ids, now_ms);
    apply_auth_step(s, step, ctx)
}

/// Act on what the sign-in state machine decided for `s`.
pub(super) fn apply_auth_step(s: &mut RelaySession, step: relay_auth::Step, ctx: &mut SignCtx) -> Result<(), String> {
    match step {
        relay_auth::Step::Nothing => Ok(()),
        relay_auth::Step::Resend(subs) => {
            if subs.iter().any(|sub| sub == "hw") {
                // The connect-time REQ again, catch-up included: the one the
                // relay closed delivered nothing. Stored copy stays live-only.
                let sub_req = build_sub_req(ctx, true);
                s.sub_req = build_sub_req(ctx, false);
                ctx.catch_up = Some(CatchUp { delivered: 0, oldest: u64::MAX, pages: 0 });
                s.last_resub = Instant::now();
                ws_send(&mut s.tls, OP_TEXT, sub_req.as_bytes())?;
                log::info!("[relay] signed in to {}; subscription re-sent", relay_host(&s.url));
            } else if subs.iter().any(|sub| sub == CATCH_UP_PAGE_SUB) {
                // A page is not worth a REQ of its own: the next catch-up
                // starts from the top again.
                ctx.catch_up = None;
                log::info!("[relay] catch-up page closed on {} for sign-in; left to the next catch-up", relay_host(&s.url));
            }
            Ok(())
        }
        relay_auth::Step::BackOff => {
            Err(refused(relay_host(&s.url), relay_cooldown::Refusal::AuthRefused, ctx))
        }
    }
}

/// A probe of ours arrived on `s`. It counts only if it is the one this
/// session published (a probe published on S must be seen on S).
pub(super) fn probe_delivered(s: &mut RelaySession, ev: &SignedEvent, ctx: &mut SignCtx) {
    let Some(nonce) = delivery_probe::our_probe_nonce(&ev.pubkey, &ev.tags, &ctx.probe_key.pk_hex) else {
        return;
    };
    if s.probe.delivered(nonce, uptime_ms()) {
        s.probe_id = None;
        ctx.selfcheck.delivered(relay_host(&s.url));
        log::info!("[relay] delivery probe {nonce} back on {}", relay_host(&s.url));
    } else {
        log::debug!(
            "[relay] delivery probe {nonce} on {} is not this session's; ignored",
            relay_host(&s.url)
        );
    }
}

/// The relay's `OK` for an event we published: when it is the probe in
/// flight and the relay refused it (an allowlist, auth, a policy on unknown
/// authors), the probe can never come back, so the self-check goes inert for
/// this session instead of reading the refusal as deafness.
pub(super) fn probe_ok(s: &mut RelaySession, raw: &[u8]) {
    let Some(id) = s.probe_id.as_deref() else {
        return;
    };
    if !raw.windows(id.len()).any(|w| w == id.as_bytes()) {
        return;
    }
    let accepted = serde_json::from_slice::<serde_json::Value>(raw)
        .ok()
        .and_then(|v| v.get(2).and_then(|b| b.as_bool()));
    if accepted != Some(false) {
        return;
    }
    if let Some(nonce) = s.probe.outstanding_nonce() {
        if s.probe.refused(nonce) {
            log::warn!(
                "[relay] {} refused the delivery probe ({}); self-check off for this session",
                relay_host(&s.url),
                snippet(raw, 120)
            );
        }
    }
    s.probe_id = None;
}

/// Two probes in a row did not come back on `s`. Record it (log, crumb,
/// get_status), then drop the session, or, when redialling has stopped
/// helping, take the relay-health watchdog's controlled restart.
fn selfcheck_redial(s: &mut RelaySession, ctx: &mut SignCtx, now_ms: u64) -> Result<(), String> {
    let host = relay_host(&s.url).to_string();
    let escalate = match ctx.selfcheck.on_redial_due(&host) {
        MissAction::Inert => {
            s.probe.go_inert();
            s.probe_id = None;
            log::warn!(
                "[relay] delivery self-check: {host} has not delivered a probe this boot and was already redialled once for it; it may not echo events to their publisher, so the self-check is off for this session"
            );
            return Ok(());
        }
        MissAction::Redial { escalate } => escalate,
    };
    let since_s = s.probe.since_delivered_ms(now_ms) / 1_000;
    let rx_age_s = s.last_rx.elapsed().as_secs();
    let free = unsafe { esp_idf_svc::sys::esp_get_free_heap_size() };
    let largest = unsafe {
        esp_idf_svc::sys::heap_caps_get_largest_free_block(esp_idf_svc::sys::MALLOC_CAP_8BIT)
    } as u32;
    let index = if s.pinned {
        None
    } else {
        ctx.relays.iter().position(|r| same_relay(r, &s.url))
    };
    let reason = delivery_probe::redial_reason(&host, index, since_s, rx_age_s, s.resubs, free, largest);
    log::warn!(
        "[relay] delivery self-check failed ({reason}): the session answers pings but its own probes never came back; redialling"
    );
    crate::crash_crumb::set(&delivery_probe::redial_crumb(
        &host, index, since_s, rx_age_s, s.resubs, free, largest,
    ));
    ctx.selfcheck.set_reason(reason);
    if escalate && ctx.network_trial_id.is_none() && ctx.ota_session.is_none() {
        log::error!(
            "[relay] delivery self-check: {} redials in a row and no probe delivered on any session; restarting, as the relay-health watchdog does",
            ctx.selfcheck.streak()
        );
        crate::crash_crumb::set(&delivery_probe::escalation_crumb(
            ctx.selfcheck.streak(),
            since_s,
            largest,
        ));
        FreeRtos::delay_ms(200);
        unsafe { esp_idf_svc::sys::esp_restart() };
    }
    Err(format!(
        "relay {} silent to its own delivery probes (self-check); reconnecting",
        s.url
    ))
}

