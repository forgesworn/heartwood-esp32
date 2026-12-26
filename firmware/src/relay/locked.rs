// firmware/src/relay/locked.rs

use super::*;

// ---------------------------------------------------------------------------
// Locked-boot vault phase (WiFi-standalone)
// ---------------------------------------------------------------------------

/// Ephemeral kind: locked-signer boot announcement, device → operator. Signed
/// by the one-time unlock keypair; content is unauthenticated metadata only.
const LOCKED_ANNOUNCE_KIND: u64 = 24135;
/// Ephemeral kind: vault-key delivery, operator → one-time unlock pubkey.
/// Content is NIP-44(operator → unlock_pk) of the 64-char hex vault key.
const VAULT_DELIVERY_KIND: u64 = 24136;
/// How often a locked signer re-announces. Ephemeral events are not stored,
/// so an operator who opens Sapwood after the boot must still hear it.
const LOCKED_ANNOUNCE_INTERVAL: Duration = Duration::from_secs(60);
/// How long a publish-only connection waits for the relay's OK frames.
const PUBLISH_ONCE_ACK_WAIT: Duration = Duration::from_secs(3);


/// Publish the locked-boot announcement: a one-time unlock pubkey the
/// operator's Sapwood can encrypt the vault key to. See the security notes on
/// [`locked_relay_phase`].
fn publish_locked_announce(
    tls: &mut Tls,
    secp: &Arc<Secp256k1<SignOnly>>,
    unlock_sk: &[u8; 32],
    unlock_pk_hex: &str,
    op_mgmt: &[u8; 32],
    created_at: u64,
) -> Result<(), String> {
    let unsigned = UnsignedEvent {
        pubkey: unlock_pk_hex.to_string(),
        // Wall clock, sampled from the relay — NOT seconds-since-boot, which is
        // what this used to send. Relays age-filter ephemeral events precisely
        // *because* they are forwarded live rather than stored, and a freshly
        // booted signer stamping `created_at` in the low tens is announcing
        // from January 1970. Measured 2026-09-07 publishing this very kind:
        // nos.lol and relay.damus.io both answered `invalid: ephemeral event
        // expired`, relay.primal.net dropped it with no OK at all, and all
        // three accepted the identical event carrying a wall clock. The
        // announcement therefore never reached an operator, the one-time
        // unlock pubkey was never learned, no kind-24136 delivery could be
        // addressed, and every unlock fell back to the cable — which is the
        // whole thing the WiFi path exists to avoid.
        created_at,
        kind: LOCKED_ANNOUNCE_KIND,
        tags: vec![vec!["p".to_string(), hex_encode(op_mgmt)]],
        content: "{\"status\":\"locked\"}".to_string(),
    };
    let event_id = nip46::compute_event_id(&unsigned);
    let sig = sign::sign_hash(secp, unlock_sk, &event_id).map_err(|e| format!("sign: {e}"))?;
    let signed = SignedEvent {
        id: hex_encode(&event_id),
        pubkey: unsigned.pubkey,
        created_at: unsigned.created_at,
        kind: unsigned.kind,
        tags: unsigned.tags,
        content: unsigned.content,
        sig: hex_encode(&sig),
    };
    ws_send_event(tls, &signed)?;
    log::info!("[relay] locked: announced unlock pubkey {}…", &unlock_pk_hex[..16]);
    Ok(())
}

/// Serve the relays while the seeds are locked: announce the one-time unlock
/// pubkey, wait for the operator's vault-key delivery, and keep the USB cable
/// live for PIN/vault unlock. Returns once the seeds are decrypted in RAM.
///
/// Security notes (docs/specs/2026-08-08-encrypted-at-rest-unlock-design.md):
/// - The unlock keypair is generated fresh each locked boot and lives only in
///   RAM — a flash dump yields no unlock capability.
/// - Delivery is a live push to an ephemeral kind addressed to the one-time
///   pubkey; relays never store it, so there is no standing ciphertext to
///   scrape.
/// - The announcement is NOT authenticated (it cannot be — every attesting
///   key is locked). A fake announcement could phish a vault key out of an
///   inattentive operator, but exploiting it still requires the physical
///   flash. Sapwood therefore never auto-sends: the operator taps, and the UI
///   tells them to unlock only a signer they know rebooted.
#[allow(clippy::too_many_arguments)]
/// Client configuration for one stored network. The auth/PMF pairing keeps
/// the original single-network behaviour: ESP-IDF treats auth_method as a
/// minimum-strength scan threshold, so WPA2 admits WPA2 and stronger WPA3
/// APs, while PMF-capable supplies the WPA3 requirement without excluding a
/// WPA2 AP that does not advertise PMF. Open networks advertise no PMF.
///
/// Returns `None` when a stored credential does not fit the fixed-capacity
/// ESP-IDF fields — never a panic (FW-M4): a malformed stored config must
/// degrade to a USB-servable config error, not a boot loop.
pub(super) fn wifi_client_config(ssid: &str, password: &str) -> Option<WifiConfig> {
    let (auth, pmf_cfg) = if password.is_empty() {
        (AuthMethod::None, PmfConfiguration::NotCapable)
    } else {
        (
            AuthMethod::WPA2Personal,
            PmfConfiguration::Capable { required: false },
        )
    };
    Some(WifiConfig::Client(ClientConfiguration {
        ssid: ssid.try_into().ok()?,
        password: password.try_into().ok()?,
        auth_method: auth,
        pmf_cfg,
        ..Default::default()
    }))
}

/// Adapter for the host-tested retry sequence. A failed configuration is
/// propagated: connecting here with the previous SSID would fake a rotation.
pub(super) struct WifiStation<'a, 'd> {
    pub(super) wifi: &'a mut BlockingWifi<EspWifi<'d>>,
    pub(super) candidates: &'a [(String, String)],
}

impl crate::wifi_retry::Station for WifiStation<'_, '_> {
    type Error = esp_idf_svc::sys::EspError;

    fn disconnect(&mut self) -> Result<(), Self::Error> {
        // Also cancels a pending association. Waiting for the disconnect
        // event when associated prevents a stale is_up() from completing the
        // new join before the driver has left the old AP.
        self.wifi.wifi_mut().disconnect()?;
        self.wifi.wifi_wait_while(
            || self.wifi.is_connected(),
            Some(Duration::from_secs(1)),
        )
    }

    fn configure(&mut self, index: usize) -> Result<(), Self::Error> {
        let invalid = || Self::Error::from_infallible::<{ esp_idf_svc::sys::ESP_ERR_INVALID_ARG }>();
        let (ssid, password) = self.candidates.get(index).ok_or_else(invalid)?;
        let config = wifi_client_config(ssid, password).ok_or_else(invalid)?;
        log::info!(
            "[relay] wifi network {}/{}: {:?}",
            index + 1,
            self.candidates.len(),
            ssid
        );
        self.wifi.set_configuration(&config)
    }

    fn connect(&mut self) -> Result<(), Self::Error> {
        self.wifi.wifi_mut().connect()
    }
}

pub(super) fn locked_relay_phase(
    wifi: &mut BlockingWifi<EspWifi<'_>>,
    wifi_candidates: &[(String, String)],
    wifi_retry: &mut crate::wifi_retry::WifiRetry,
    wifi_selector: &mut WifiSelector,
    relays: &[String],
    op_mgmt: Option<&[u8; 32]>,
    phones: &PhoneSet,
    told_old: &[String],
    secp: &Arc<Secp256k1<SignOnly>>,
    masters: &mut [LoadedMaster],
    personas: &[crate::personas::LoadedPersona],
    nvs: &mut EspNvs<NvsDefault>,
    usb: &mut SerialPort<'_>,
    display: &mut Display<'_>,
    buttons: &crate::button::Buttons<'_>,
) {
    // One-time unlock keypair, RAM only. Loop in the (astronomically
    // unlikely) case the draw is not a valid scalar.
    let mut unlock_sk = [0u8; 32];
    let unlock_pk = loop {
        crate::fill_random(&mut unlock_sk);
        if let Ok(kp) = Keypair::from_seckey_slice(secp, &unlock_sk) {
            break kp.x_only_public_key().0.serialize();
        }
    };
    let unlock_pk_hex = hex_encode(&unlock_pk);
    crate::oled::show_error(display, "Locked\nAwait unlock...");

    let sub_req = format!(
        r##"["REQ","locked",{{"kinds":[{VAULT_DELIVERY_KIND}],"#p":["{unlock_pk_hex}"],"limit":0}}]"##
    );

    // Phone unlock: count this locked restart for the phones' prompt rule, and
    // publish the operator's announcement (the one stable `p` tag) only if the
    // owner has not switched it off, or no phone could answer instead.
    let locked_boot = if phones.is_empty() {
        0
    } else {
        crate::data_key_store::next_locked_boot(nvs)
    };
    let op_announce = op_mgmt.filter(|_| phones.is_empty() || crate::data_key_store::announce_operator(nvs));
    if !phones.is_empty() {
        log::info!(
            "[relay] locked: {} phone(s) can unlock; operator announcement {}",
            phones.records().len(),
            if op_announce.is_some() { "on" } else { "off" }
        );
    }

    // PIN state for the USB path mirrors the main locked loop exactly.
    let mut failed_attempts: u8 = match crate::pin::read_failed_attempts(nvs) {
        Ok(count) => count,
        Err(e) => {
            log::error!("PIN-attempt state invalid ({e}) — wiping fail-closed");
            crate::pin::wipe_and_reboot(usb, display);
        }
    };
    if failed_attempts >= crate::pin::MAX_FAILED_ATTEMPTS {
        log::error!("PIN wipe threshold persisted across reboot — completing wipe");
        crate::pin::wipe_and_reboot(usb, display);
    }
    let mut vault_authed = false;

    let mut relay_idx = 0usize;
    let mut session: Option<RelaySession> = None;
    let mut next_announce = Instant::now();
    let mut next_wifi_attempt = Instant::now();
    let mut wifi_join: Option<WifiJoin> = None;
    // Wall clock, learned from the relay. Until it has a reading there is
    // nothing worth publishing: an announcement stamped from boot time is
    // rejected as an expired ephemeral event, so it would be a signature and a
    // round trip spent on an event no operator will ever see. Reset per dial —
    // the sample belongs to the relay that gave it.
    let mut clock = heartwood_common::reply_clock::ReplyClock::new();
    // Relays changed since the phones were told (`told_old`): the phones
    // listen there, not here, so each phone's announcement is repeated on
    // them. When, and how a dead one backs off: phone_relays::OldRelayDials.
    let mut old_dials = phone_relays::OldRelayDials::new(if phones.is_empty() { &[] } else { told_old });
    // Relays whose NIP-42 sign-in failed or did not help this phase, passed
    // by in the rotation for a while (`locked_relay_auth`). Empty, and so no
    // change to the rotation, unless a relay asked for a sign-in.
    let mut auth_cooldowns = RelayCooldowns::new();
    let mut dial_after = Instant::now();

    loop {
        crate::wdt::feed();
        // Set by the pass that put the phones' announcement on the live
        // relay: the one pass an old-relay dial may take.
        let mut just_announced = false;
        // This phase runs before the main loop ever connects the station, so
        // it owns its own join attempts — without this, the unlock announce
        // could never reach a relay. Rotates through the stored network list,
        // paced so USB unlock stays served between attempts. Each attempt is
        // polled across passes (WifiJoin), so USB unlock is served during it
        // too, not only in the 3 s between.
        let selection_ready = if wifi_join.is_none() && Instant::now() >= next_wifi_attempt {
            wifi_selector.poll(wifi, wifi_candidates, wifi_retry, true)
        } else {
            true
        };
        if !wifi_retry.needs_join(wifi.is_up().unwrap_or(false)) {
            if wifi_join.take().is_some() {
                log::info!("[relay] locked: wifi up");
            }
        } else {
            if session.is_some() {
                session = None;
            }
            let failed = match wifi_join.as_mut().map(|join| join.poll(wifi)) {
                Some(JoinPoll::Pending) => None,
                Some(JoinPoll::Joined) => {
                    wifi_join = None;
                    wifi_retry.mark_joined();
                    wifi_selector.roam.reset();
                    wifi_selector.next_survey = Instant::now() + Duration::from_secs(60);
                    log::info!("[relay] locked: wifi up");
                    None
                }
                Some(JoinPoll::Failed(_, e)) => Some(e),
                None if selection_ready && Instant::now() >= next_wifi_attempt => {
                    match WifiJoin::start(wifi, wifi_candidates, wifi_retry) {
                        Ok(join) => {
                            wifi_join = Some(join);
                            None
                        }
                        Err(e) => Some(e),
                    }
                }
                None => None,
            };
            if let Some(e) = failed {
                log::warn!("[relay] locked: wifi connect failed: {e:?}; retry in 3s");
                wifi_join = None;
                wifi_selector.roam.failed(wifi_retry.index(), crate::uptime_s());
                wifi_retry.advance(wifi_candidates.len());
                next_wifi_attempt = Instant::now() + Duration::from_secs(3);
            }
        }
        // (Re)connect round-robin until a relay holds.
        if session.is_none()
            && !wifi_retry.needs_join(wifi.is_up().unwrap_or(false))
            && Instant::now() >= dial_after
        {
            // Pass by a relay that refused the sign-in; when every one has,
            // dial the soonest to cool, no more often than the main loop does.
            let hosts: Vec<&str> = relays.iter().map(|r| relay_host(r)).collect();
            if let Some(pick) = auth_cooldowns.pick(&hosts, relay_idx, uptime_ms()) {
                relay_idx = pick.index;
                if pick.all_cooling {
                    dial_after = Instant::now() + COOLED_DIAL_SPACING;
                }
            }
            drop(hosts);
            match connect_relay_raw(&relays[relay_idx], sub_req.clone(), false, true) {
                Ok(s) => {
                    log::info!("[relay] locked: connected {}", relays[relay_idx]);
                    // The upgrade response already told us the time. A reading
                    // from the previous relay is not carried over: the dial
                    // that failed may have been minutes ago.
                    clock = heartwood_common::reply_clock::ReplyClock::new();
                    match s.server_time {
                        Some(now) => {
                            clock.observe(now, crate::uptime_s());
                            log::info!("[relay] locked: clock {now} from Date header");
                        }
                        None => {
                            // No clock, no announcement a relay would keep. Try
                            // the next one rather than sit here stamping events
                            // that will be rejected as expired.
                            log::warn!(
                                "[relay] locked: no Date header from {}; rotating",
                                relays[relay_idx]
                            );
                            relay_idx = (relay_idx + 1) % relays.len();
                            FreeRtos::delay_ms(1000);
                            continue;
                        }
                    }
                    session = Some(s);
                    // Announce immediately on every (re)connect.
                    next_announce = Instant::now();
                }
                Err(e) => {
                    log::warn!("[relay] locked: connect {} failed: {e}", relays[relay_idx]);
                    relay_idx = (relay_idx + 1) % relays.len();
                    FreeRtos::delay_ms(1000);
                }
            }
        }

        if let Some(s) = session.as_mut() {
            // Periodic boot announcement, but only once the relay has said what
            // time it is. Without a reading there is nothing to publish that a
            // relay would keep, so this waits rather than spending a signature
            // and a round trip on an event that is rejected as expired.
            let now_wall = clock.projected(crate::uptime_s());
            if now_wall > 0 && Instant::now() >= next_announce {
                let mut published = op_announce.map_or(Ok(()), |op| {
                    publish_locked_announce(&mut s.tls, secp, &unlock_sk, &unlock_pk_hex, op, now_wall)
                });
                if published.is_ok() && !phones.is_empty() {
                    // One phone at a time: built, sent, dropped.
                    let ctx = phone_lock_context(wifi, relays, locked_boot);
                    published = phones.records().iter().try_for_each(|rec| {
                        let ev = build_phone_event(secp, &unlock_sk, &unlock_pk, rec, &ctx, now_wall)?;
                        ws_send_event(&mut s.tls, &ev).map(|_| ())
                    });
                }
                if let Err(e) = published {
                    log::warn!("[relay] locked: announce failed: {e}");
                    session = None;
                    continue;
                }
                next_announce = Instant::now() + LOCKED_ANNOUNCE_INTERVAL;
                just_announced = !phones.is_empty();
            }

            // Sign-in deadlines (see `locked_relay_auth`).
            let step = s.auth.tick(uptime_ms());
            match locked_auth_step(s, step) {
                Ok(LockedAuth::Continue) => {}
                Ok(LockedAuth::BackOff) => {
                    auth_cooldowns.cool(relay_host(&s.url), relay_cooldown::Refusal::AuthRefused, uptime_ms());
                    log::warn!("[relay] locked: {} refused the sign-in; rotating", relay_host(&s.url));
                    relay_idx = (relay_idx + 1) % relays.len();
                    session = None;
                    continue;
                }
                Err(e) => {
                    log::warn!("[relay] locked: re-subscribe failed: {e}");
                    session = None;
                    continue;
                }
            }

            // Drain one buffered frame, else one read (recv-timeout paced).
            match try_parse(&mut s.rx, &mut s.skip, &mut frame_fits) {
                Ok(Some(WsMsg::Text(raw))) => {
                    s.last_rx = Instant::now();
                    // An event is weighed on its own terms below. Dropped by falling
                    // through: the cable is polled further down this loop.
                    let tag = nip46::relay_message_tag(&raw).filter(|tag| {
                        let fits = *tag == "EVENT"
                            || request_cost::relay_message_cost(&raw).is_some_and(|cost| heap_now().fits(cost));
                        if !fits {
                            log::warn!("[relay] locked: no memory to read a {} B message; dropped", raw.len());
                        }
                        fits
                    });
                    if let Some(tag @ ("AUTH" | "OK" | "CLOSED")) = tag {
                        let wall = clock.projected(crate::uptime_s());
                        match locked_relay_auth(s, tag, &raw, secp, &unlock_sk, &unlock_pk_hex, wall) {
                            Ok(LockedAuth::Continue) => {}
                            Ok(LockedAuth::BackOff) => {
                                auth_cooldowns.cool(relay_host(&s.url), relay_cooldown::Refusal::AuthRefused, uptime_ms());
                                log::warn!("[relay] locked: {} refused the sign-in; rotating", relay_host(&s.url));
                                relay_idx = (relay_idx + 1) % relays.len();
                                session = None;
                                continue;
                            }
                            Err(e) => {
                                log::warn!("[relay] locked: sign-in send failed: {e}");
                                session = None;
                                continue;
                            }
                        }
                    } else if tag == Some("EVENT")
                        && request_cost::relay_event_cost(&raw).is_some_and(|cost| heap_now().fits(cost))
                    {
                        let parsed = serde_json::from_slice::<nip46::RelayEventMessage>(&raw);
                        drop(raw);
                        // Checked here for both kinds of delivery, before a
                        // key is read or anything is decrypted: the relay is
                        // not trusted to have checked who signed it.
                        if let Some(ev) =
                            parsed.as_ref().ok().map(|msg| &msg.2).filter(|ev| authentic_delivery(ev))
                        {
                            // Deliberately NOT fed to the clock. Events are
                            // stamped by whoever wrote them and can be in the
                            // future — measured 2026-09-07, one relay's newest
                            // note was 42 s ahead — and `projected` has no skew
                            // cap. The Date header is the relay's own clock and
                            // is the only source used here.
                            // The operator's key is the only stable author;
                            // anything else is a phone's throwaway key, and
                            // holding a slot secret is its only credential.
                            let from_operator = op_mgmt.is_some_and(|op| {
                                hex_decode(&ev.pubkey).ok().as_deref() == Some(op.as_slice())
                            });
                            let unlocked = match op_mgmt {
                                Some(op) if from_operator => handle_vault_delivery(
                                    ev, &unlock_sk, op, nvs, masters, display,
                                ),
                                _ => {
                                    !phones.is_empty()
                                        && handle_phone_delivery(
                                            ev,
                                            &unlock_sk,
                                            &unlock_pk_hex,
                                            phones,
                                            nvs,
                                            masters,
                                            display,
                                        )
                                }
                            };
                            if unlocked {
                                unlock_sk.iter_mut().for_each(|b| *b = 0);
                                crate::oled::show_error(display, "Unlocked!");
                                FreeRtos::delay_ms(500);
                                return;
                            }
                        }
                    }
                }
                Ok(Some(WsMsg::Ping(p))) => {
                    if ws_send(&mut s.tls, OP_PONG, &p).is_err() {
                        session = None;
                        continue;
                    }
                }
                Ok(Some(WsMsg::Close)) => {
                    session = None;
                    continue;
                }
                Ok(Some(WsMsg::Pong)) | Ok(Some(WsMsg::Other)) => {}
                Ok(None) => match pump(&mut s.tls, &mut s.rx) {
                    Ok(n) if n > 0 => s.last_rx = Instant::now(),
                    Ok(_) => {}
                    Err(e) => {
                        log::warn!("[relay] locked: read failed: {e}");
                        session = None;
                        continue;
                    }
                },
                Err(e) => {
                    log::warn!("[relay] locked: frame parse failed: {e}");
                    session = None;
                    continue;
                }
            }
        }

        // At most one old relay per announce interval, in the pass straight
        // after the live announcement, before anyone can have answered it. A
        // dial blocks for at most about 35 s (phone_relays::OldRelayDials), so
        // it ends well before the next announcement, and a delivery that
        // arrives during it is read first. The announcements carry this
        // boot's one-time author, exactly as on the live relay: a phone that
        // hears both prompts once. Its delivery goes to the relays the
        // announcement lists, where this phase listens.
        let now_s = crate::uptime_s();
        let now_wall = clock.projected(now_s);
        let dial = session
            .as_ref()
            .filter(|_| now_wall > 0)
            .and_then(|s| old_dials.next(now_s, just_announced, &s.url).map(str::to_string));
        if let Some(url) = dial {
            let ctx = phone_lock_context(wifi, relays, locked_boot);
            // One live session here, so the ordinary dial guard, as for a
            // pinned relay beside the primary.
            let outcome = publish_once(&url, now_wall, |created_at, send| {
                phones.records().iter().try_for_each(|rec| {
                    send(build_phone_event(secp, &unlock_sk, &unlock_pk, rec, &ctx, created_at)?)
                })
            });
            let reached = matches!(outcome, Ok(n) if n > 0);
            match outcome {
                Ok(accepted) => log::info!(
                    "[relay] locked: announced on old relay {} ({accepted} accepted)",
                    relay_host(&url)
                ),
                Err(e) => log::warn!("[relay] locked: old relay {}: {e}", relay_host(&url)),
            }
            // A heap too tight to dial is not the relay's fault, but backing
            // off is still right: the heap will not be looser in a minute.
            old_dials.report(&url, reached, crate::uptime_s());
        }

        // USB stays live while locked over relay: PIN or vault unlock locally.
        // `mut`: secret-bearing payloads are scrubbed after use (FW-L3).
        if let Some(mut frame) = crate::protocol::try_read_frame(usb, 0) {
            match frame.frame_type {
                FRAME_TYPE_PIN_UNLOCK => {
                    if crate::pin::handle_pin_unlock(
                        usb,
                        &frame.payload,
                        nvs,
                        masters,
                        &mut failed_attempts,
                        display,
                    ) {
                        // Same proven secret unwraps the note key (and
                        // self-heals torn sealed state) — relay-created
                        // notes must not sit plaintext under sealed seeds.
                        crate::notes::sync_sealed(&frame.payload);
                        frame.scrub_payload();
                        unlock_sk.iter_mut().for_each(|b| *b = 0);
                        return;
                    }
                    frame.scrub_payload();
                }
                FRAME_TYPE_SESSION_AUTH => {
                    match crate::session::verify_bridge_secret(&frame.payload, nvs) {
                        Some(true) => {
                            vault_authed = true;
                            crate::protocol::write_frame(usb, FRAME_TYPE_SESSION_ACK, &[0x00]);
                        }
                        Some(false) => {
                            // A wrong secret must not deauthenticate an
                            // already-authenticated vault session (FW-M1).
                            crate::protocol::write_frame(usb, FRAME_TYPE_SESSION_ACK, &[0x01]);
                        }
                        None => {
                            crate::protocol::write_frame(usb, FRAME_TYPE_SESSION_ACK, &[0x02]);
                        }
                    }
                    frame.scrub_payload();
                }
                FRAME_TYPE_SESSION_END => {
                    crate::session::handle_end(usb, &frame.payload, nvs, &mut vault_authed);
                    frame.scrub_payload();
                }
                FRAME_TYPE_VAULT_UNLOCK => {
                    if !vault_authed {
                        crate::protocol::write_frame(usb, FRAME_TYPE_NACK, b"bridge auth required");
                        frame.scrub_payload();
                    } else if crate::pin::handle_vault_unlock(
                        usb,
                        &frame.payload,
                        nvs,
                        masters,
                        display,
                    ) {
                        // See PIN_UNLOCK above: the note key rides the same
                        // secret.
                        crate::notes::sync_sealed(&frame.payload);
                        frame.scrub_payload();
                        unlock_sk.iter_mut().for_each(|b| *b = 0);
                        return;
                    } else {
                        frame.scrub_payload();
                    }
                }
                FRAME_TYPE_FIRMWARE_INFO => crate::protocol::write_frame(
                    usb,
                    FRAME_TYPE_FIRMWARE_INFO_RESPONSE,
                    // `Some(relays)`: the locked phase's own list, the same
                    // one `relays_at_boot` compared against this boot.
                    crate::firmware_info_json(nvs, Some(relays), false).as_bytes(),
                ),
                FRAME_TYPE_PROVISION_LIST => {
                    // Safe while locked (npubs only, no secrets) and REQUIRED
                    // for Sapwood to recognise the signer and show its locked
                    // banner — without it a locked signer looks brand new.
                    crate::provision::handle_list(usb, masters, personas, None);
                }
                FRAME_TYPE_FACTORY_RESET => {
                    // A locked device MUST stay resettable: with the unlock
                    // secret lost, the button-gated wipe is the only way back
                    // to a restorable state. Always physically confirmed.
                    crate::provision::handle_factory_reset(usb, nvs, display, buttons);
                }
                _ => crate::protocol::write_frame(usb, FRAME_TYPE_NACK, &[]),
            }
        }

        FreeRtos::delay_ms(10);
    }
}

/// What the locked phase does with its session after a sign-in frame.
enum LockedAuth {
    Continue,
    /// Drop the session and pass the relay by for a while.
    BackOff,
}

/// NIP-42 on the locked phase's session: sign in as this boot's one-time
/// unlock key, the one key the `locked` REQ names (`#p`), so a relay that
/// applies the authors/`#p` rule lets the vault delivery through. The key is
/// per boot and already on the wire as that `#p`, so the sign-in links
/// nothing new. Only the relay's own challenge, only the URL this phase
/// dialled. A closure that is not the sign-in's is ignored, as it always was
/// here. `Err` is a send that failed: drop the session.
fn locked_relay_auth(
    s: &mut RelaySession,
    tag: &str,
    raw: &[u8],
    secp: &Secp256k1<SignOnly>,
    unlock_sk: &[u8; 32],
    unlock_pk_hex: &str,
    wall: u64,
) -> Result<LockedAuth, String> {
    let step = match tag {
        "AUTH" => {
            let Some(challenge) = relay_auth::parse_challenge(raw) else {
                log::warn!("[relay] locked: AUTH not answered: not a challenge this board signs");
                return Ok(LockedAuth::Continue);
            };
            if !s.auth.challenge(&challenge) {
                return Ok(LockedAuth::Continue);
            }
            let mut ids = Vec::new();
            if wall == 0 {
                log::warn!("[relay] locked: no wall clock to stamp a sign-in with");
            } else {
                match sign_auth_event(secp, unlock_sk, unlock_pk_hex.to_string(), &s.url, &challenge, wall) {
                    Ok(ev) => {
                        ws_send_auth(&mut s.tls, &ev)?;
                        ids.push(ev.id);
                        log::info!("[relay] locked: signing in to {} as the unlock key", relay_host(&s.url));
                    }
                    Err(e) => log::warn!("[relay] locked: sign-in event not signed ({e})"),
                }
            }
            s.auth.sent(ids, uptime_ms())
        }
        "OK" => match relay_auth::parse_ok(raw).and_then(|(id, ok)| s.auth.ok(&id, ok)) {
            Some(step) => step,
            None => return Ok(LockedAuth::Continue),
        },
        "CLOSED" => {
            let step = relay_auth::parse_closed(raw).and_then(|(sub, message)| {
                s.auth.closed(&sub, relay_auth::closed_reason(&message), uptime_ms())
            });
            match step {
                Some(step) => step,
                None => {
                    log::warn!("[relay] locked: CLOSED: {}", snippet(raw, 160));
                    return Ok(LockedAuth::Continue);
                }
            }
        }
        _ => return Ok(LockedAuth::Continue),
    };
    locked_auth_step(s, step)
}

/// Act on the sign-in state machine's step for the locked session: the only
/// subscription it has is `locked`, re-sent as dialled.
fn locked_auth_step(s: &mut RelaySession, step: relay_auth::Step) -> Result<LockedAuth, String> {
    match step {
        relay_auth::Step::Nothing => Ok(LockedAuth::Continue),
        relay_auth::Step::Resend(subs) => {
            if subs.iter().any(|sub| sub == "locked") {
                ws_send(&mut s.tls, OP_TEXT, s.sub_req.as_bytes())?;
                log::info!("[relay] locked: signed in to {}; subscription re-sent", relay_host(&s.url));
            }
            Ok(LockedAuth::Continue)
        }
        relay_auth::Step::BackOff => Ok(LockedAuth::BackOff),
    }
}

/// The context every phone announcement this boot shares, minus the phone
/// id. Read fresh on each announce tick so it names the network actually in
/// use.
fn phone_lock_context(
    wifi: &BlockingWifi<EspWifi<'_>>,
    relays: &[String],
    locked_boot: u32,
) -> LockContext {
    let ssid = match wifi.get_configuration() {
        Ok(WifiConfig::Client(c)) => c.ssid.as_str().to_string(),
        _ => String::new(),
    };
    let bssid = {
        let mut ap: esp_idf_svc::sys::wifi_ap_record_t = Default::default();
        // SAFETY: a plain out-parameter call; ESP-IDF fills `ap` or errors.
        if unsafe { esp_idf_svc::sys::esp_wifi_sta_get_ap_info(&mut ap) } == 0 {
            ap.bssid.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
        } else {
            String::new()
        }
    };
    LockContext {
        v: 1,
        t: phone_unlock::TYPE_LOCKED.to_string(),
        id: 0,
        boot: locked_boot,
        reset: crate::reset_reason_str().to_string(),
        ssid,
        bssid,
        fw: env!("CARGO_PKG_VERSION").to_string(),
        relays: relays.to_vec(),
    }
}

/// One phone's event under the one-time key `sk`: tagged only with the hint
/// that phone can recognise, content sealed to that phone's key. Nothing in
/// it names the phone. A lock announcement or a relay update, as `shared.t`
/// says. Built one at a time, so a board never holds every phone's event.
fn build_phone_event(
    secp: &Arc<Secp256k1<SignOnly>>,
    sk: &[u8; 32],
    pk: &[u8; 32],
    rec: &heartwood_common::data_key::PhoneRecord,
    shared: &LockContext,
    created_at: u64,
) -> Result<SignedEvent, String> {
    let mut nonce = [0u8; 12];
    crate::fill_random(&mut nonce);
    let (hint, content) = phone_unlock::phone_message(rec, shared, pk, &nonce);
    let unsigned = UnsignedEvent {
        pubkey: hex_encode(pk),
        created_at,
        kind: LOCKED_ANNOUNCE_KIND,
        tags: vec![vec![phone_unlock::HINT_TAG.to_string(), hint]],
        content,
    };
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

/// Why a publish-only dial did not happen or did not finish.
enum PublishOnceError {
    /// The heap cannot spare another TLS session now. Not the relay's fault.
    HeapTight(String),
    Failed(String),
}

impl core::fmt::Display for PublishOnceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PublishOnceError::HeapTight(e) | PublishOnceError::Failed(e) => f.write_str(e),
        }
    }
}

/// Publish on a connection of its own: dial `url` with no subscription (so
/// nothing on it names the signer), let `emit` build and `send` its events
/// one at a time, wait up to [`PUBLISH_ONCE_ACK_WAIT`] for the relay's OKs,
/// and close. `created_at` is `wall` when the caller knows the time, else the
/// relay's own `Date` header. Returns how many events the relay accepted.
/// Refuses, before dialling, on a heap below the ordinary dial guard: the
/// session lives for seconds, and every caller keeps within MAX_SESSIONS.
/// Worst case it blocks about 35 s: TLS 10 s, the WebSocket upgrade
/// (WS_UPGRADE_TIMEOUT) 10 s, one stalled send (SEND_TIMEOUT_MS) 8 s, the OK
/// wait 3 s plus one 1 s read, and DNS.
fn publish_once(
    url: &str,
    wall: u64,
    emit: impl FnOnce(u64, &mut dyn FnMut(SignedEvent) -> Result<(), String>) -> Result<(), String>,
) -> Result<usize, PublishOnceError> {
    let free = unsafe { esp_idf_svc::sys::esp_get_free_heap_size() };
    let largest = unsafe {
        esp_idf_svc::sys::heap_caps_get_largest_free_block(esp_idf_svc::sys::MALLOC_CAP_8BIT)
    };
    if free < DIAL_MIN_FREE_HEAP || largest < DIAL_MIN_LARGEST_BLOCK {
        return Err(PublishOnceError::HeapTight(format!(
            "heap too tight to dial (free {free} B, largest {largest} B)"
        )));
    }
    crate::wdt::feed();
    let mut s = connect_relay_raw(url, String::new(), false, true).map_err(PublishOnceError::Failed)?;
    crate::wdt::feed();
    let created_at = if wall > 0 { wall } else { s.server_time.unwrap_or(0) };
    if created_at == 0 {
        return Err(PublishOnceError::Failed("no clock to stamp with".into()));
    }
    let mut tally = phone_relays::OkTally::new();
    {
        let tls = &mut s.tls;
        let mut send = |ev: SignedEvent| -> Result<(), String> {
            ws_send_event(tls, &ev)?;
            tally.expect(ev.id);
            Ok(())
        };
        emit(created_at, &mut send).map_err(PublishOnceError::Failed)?;
    }
    crate::wdt::feed();
    let until = Instant::now() + PUBLISH_ONCE_ACK_WAIT;
    while !tally.done() && Instant::now() < until {
        match try_parse(&mut s.rx, &mut s.skip, &mut frame_fits) {
            Ok(Some(WsMsg::Text(raw))) => {
                if request_cost::relay_message_cost(&raw).is_some_and(|cost| heap_now().fits(cost)) {
                    tally.feed(&raw);
                }
            }
            Ok(Some(WsMsg::Ping(p))) => {
                let _ = ws_send(&mut s.tls, OP_PONG, &p);
            }
            Ok(Some(WsMsg::Close)) | Err(_) => break,
            Ok(Some(_)) => {}
            Ok(None) => {
                if pump(&mut s.tls, &mut s.rx).is_err() {
                    break;
                }
            }
        }
    }
    let _ = ws_send(&mut s.tls, OP_CLOSE, &[]);
    Ok(tally.accepted())
}

/// An unlocked board's relay update: the plan (common::phone_relays, which
/// decides everything) and this round's one-time key. RAM only; the round
/// count is persisted after each round.
pub(super) struct RelayUpdate {
    pub(super) plan: phone_relays::UpdatePlan,
    pub(super) key: Option<RoundKey>,
    /// A deferral is logged once per round, not every DEFER_SECS.
    pub(super) deferral_logged: bool,
}

/// A round's fresh one-time key: nothing inside a round's events ties it to
/// another round, to a boot's lock announcements, or to a phone. (Timing and
/// the board's IP address are what a relay can still see; see phone_relays.)
pub(super) struct RoundKey {
    sk: [u8; 32],
    pk: [u8; 32],
}

impl Drop for RoundKey {
    fn drop(&mut self) {
        self.sk.zeroize();
    }
}

fn secure_draw() -> u32 {
    let mut b = [0u8; 4];
    crate::fill_random(&mut b);
    u32::from_le_bytes(b)
}

/// Advance the relay update by one step of its plan. Every update goes out
/// on a publish-only connection of its own, never on a session that carries
/// the signer's subscription, and never as a third TLS session: the
/// secondary closes for the round (the main loop does not redial it while a
/// round is under way), and a pinned relay steps aside for one dial after the
/// plan has waited MAX_DEFER_SECS on a full ceiling, redialling after
/// PINNED_BACKOFF. Each step checks that the stored record is still the
/// plan's and addresses only the round's phones that are still enrolled.
pub(super) fn service_relay_update(
    update: &mut Option<RelayUpdate>,
    ctx: &mut SignCtx,
    sessions: &mut Vec<RelaySession>,
    pinned: &mut [PinnedRelay],
    wifi: &BlockingWifi<EspWifi<'_>>,
    relays: &[String],
) {
    let Some(u) = update.as_mut() else {
        return;
    };
    // A revoke or an enrolment since the last pass may have replaced or
    // removed the record: if so, end now rather than at the next round.
    if crate::phone_unlock_cmd::take_phones_changed()
        && !phone_relays::record_is(&crate::data_key_store::NvsBlobs(ctx.nvs), u.plan.expected()).unwrap_or(false)
    {
        log::info!("[relay] phones' relay record changed (revoke or enrolment); relay update ended");
        *update = None;
        return;
    }
    let now = crate::uptime_s();
    let view = phone_relays::Sessions {
        live: sessions.len(),
        secondary: sessions.iter().any(|s| s.secondary),
        pinned: sessions.iter().any(|s| s.pinned),
    };
    match u.plan.next_action(now, view, MAX_SESSIONS) {
        phone_relays::UpdateAction::Wait => {}
        phone_relays::UpdateAction::Arm => u.plan.arm(now, secure_draw()),
        phone_relays::UpdateAction::StartRound => {
            let record = phone_relays::record_is(&crate::data_key_store::NvsBlobs(ctx.nvs), u.plan.expected())
                .map_err(|_| ());
            let ids = heartwood_common::data_key::load_phones(&crate::data_key_store::NvsBlobs(ctx.nvs))
                .map(|p| p.records().iter().map(|r| r.id).collect::<Vec<u32>>())
                .map_err(|_| ());
            match u.plan.begin_round(record, ids) {
                phone_relays::RoundStart::Go => {
                    let mut sk = [0u8; 32];
                    let pk = loop {
                        crate::fill_random(&mut sk);
                        if let Ok(kp) = Keypair::from_seckey_slice(ctx.secp, &sk) {
                            break kp.x_only_public_key().0.serialize();
                        }
                    };
                    log::info!(
                        "[relay] relay update round {} of {}: {} phone(s), {} old relay(s)",
                        u.plan.rounds_done() + 1,
                        phone_relays::ROUNDS,
                        u.plan.round_ids().len(),
                        u.plan.old().len()
                    );
                    u.key = Some(RoundKey { sk, pk });
                    sk.zeroize();
                    u.deferral_logged = false;
                }
                phone_relays::RoundStart::NoPhones => {
                    log::info!("[relay] no phones left to tell about the relay change");
                }
                phone_relays::RoundStart::Superseded => {
                    log::info!("[relay] phones' relay record changed (revoke or enrolment); relay update ended");
                }
                phone_relays::RoundStart::Unreadable => {
                    log::error!("[relay] phone records or relay record unreadable; relay update ended");
                }
            }
        }
        phone_relays::UpdateAction::Defer => {
            if !u.deferral_logged {
                log::info!("[relay] relay update waiting: the primary and a pinned relay fill the session ceiling");
                u.deferral_logged = true;
            }
            u.plan.defer(now);
        }
        phone_relays::UpdateAction::Dial { url, step_aside } => {
            let Some(key) = u.key.as_ref() else {
                u.plan.end();
                return;
            };
            // Still the plan's record, and still these phones.
            let store = crate::data_key_store::NvsBlobs(ctx.nvs);
            if !phone_relays::record_is(&store, u.plan.expected()).unwrap_or(false) {
                log::info!("[relay] phones' relay record changed; relay update ended");
                u.plan.end();
                *update = None;
                return;
            }
            let table = match heartwood_common::data_key::load_phones(&store) {
                Ok(t) => t,
                Err(_) => {
                    log::error!("[relay] phone records unreadable; relay update ended");
                    u.plan.end();
                    *update = None;
                    return;
                }
            };
            if phone_relays::round_phones(u.plan.round_ids(), &table).next().is_none() {
                log::info!("[relay] no phone of this round is still enrolled; round skips {}", relay_host(&url));
                u.plan.skip();
                return;
            }
            match step_aside {
                phone_relays::StepAside::None => {}
                phone_relays::StepAside::Secondary => {
                    if let Some(pos) = sessions.iter().position(|s| s.secondary) {
                        let shed = sessions.remove(pos);
                        log::info!("[relay] secondary {} closes for the relay update round", relay_host(&shed.url));
                        ctx.network_runtime.secondary_index = None;
                        retune_recv_timeouts(sessions);
                    }
                }
                phone_relays::StepAside::Pinned => {
                    if let Some(pos) = sessions.iter().position(|s| s.pinned) {
                        // Only an idle pinned session closes: nothing buffered,
                        // nothing received for a few seconds, so no NIP-46
                        // request is dropped. Otherwise try again next pass.
                        let quiet = &sessions[pos];
                        if !phone_relays::pinned_may_step_aside(
                            quiet.rx.is_empty() && quiet.skip == 0,
                            quiet.last_rx.elapsed().as_secs(),
                        ) {
                            return;
                        }
                        let shed = sessions.remove(pos);
                        log::info!("[relay] pinned {} steps aside for one relay update dial", relay_host(&shed.url));
                        if let Some(p) = pinned.iter_mut().find(|p| same_relay(&p.url, &shed.url)) {
                            p.next_attempt = Instant::now() + PINNED_BACKOFF;
                        }
                        retune_recv_timeouts(sessions);
                    }
                }
            }
            let shared = phone_lock_context(wifi, relays, crate::data_key_store::locked_boots(ctx.nvs)).as_relay_update();
            let wall = ctx.reply_clock.projected(crate::uptime_s());
            let secp = ctx.secp;
            let round_ids = u.plan.round_ids();
            let outcome = publish_once(&url, wall, |created_at, send| {
                phone_relays::round_phones(round_ids, &table).try_for_each(|rec| {
                    send(build_phone_event(secp, &key.sk, &key.pk, rec, &shared, created_at)?)
                })
            });
            match outcome {
                Ok(accepted) => {
                    log::info!("[relay] relay update on old relay {} ({accepted} accepted)", relay_host(&url));
                    u.plan.dialled(accepted > 0);
                }
                Err(PublishOnceError::HeapTight(e)) => {
                    if u.plan.heap_tight(crate::uptime_s()) {
                        log::warn!("[relay] relay update gives up {} this round: {e}", relay_host(&url));
                    } else if !u.deferral_logged {
                        log::info!("[relay] relay update waiting: {e}");
                        u.deferral_logged = true;
                    }
                }
                Err(PublishOnceError::Failed(e)) => {
                    log::warn!("[relay] relay update on old relay {}: {e}", relay_host(&url));
                    u.plan.dialled(false);
                }
            }
        }
        phone_relays::UpdateAction::FinishRound => {
            u.key = None;
            let reached = u.plan.reached();
            let phone_relays::RoundEnd::Counted { done } = u.plan.finish_round(now, secure_draw()) else {
                log::info!("[relay] relay update round dialled no relay (heap too tight); it will run again");
                return;
            };
            log::info!(
                "[relay] relay update round {done} done: {reached} of {} old relay(s) took it",
                u.plan.old().len()
            );
            let recorded = phone_relays::record_round(
                &mut crate::data_key_store::NvsBlobs(ctx.nvs),
                u.plan.expected(),
                relays,
                done,
                u.plan.reached_any(),
            );
            match recorded {
                Ok(phone_relays::RoundRecorded::Progress(record)) => u.plan.recorded(record),
                Ok(phone_relays::RoundRecorded::Ended) => {
                    log::info!("[relay] phones told about the relay change; recorded")
                }
                Ok(phone_relays::RoundRecorded::Superseded) => {
                    log::info!("[relay] phones' relay record changed; relay update ended");
                    u.plan.end();
                }
                Err(_) => log::warn!("[relay] relay record not saved; this round repeats next boot"),
            }
        }
    }
    if u.plan.is_over() {
        *update = None;
    }
}

/// A delivery whose author really signed it. This also settles that the author
/// is 64 hex characters, which the callers decode.
fn authentic_delivery(ev: &SignedEvent) -> bool {
    if ev.kind != VAULT_DELIVERY_KIND || ev.pubkey.len() != 64 {
        return false;
    }
    match nip46::verify_signed_event(ev) {
        Ok(()) => true,
        Err(e) => {
            log::warn!("[relay] locked: delivery ignored: {e}");
            false
        }
    }
}

/// Whether there is memory to decrypt a delivery. A genuine one is a few
/// hundred characters, below `request_cost::ALWAYS_FITS`, so this never stands
/// in the way of an unlock.
fn delivery_fits(ev: &SignedEvent) -> bool {
    let fits = heap_now().fits(request_cost::decrypt_cost(ev.content.len()));
    if !fits {
        log::warn!("[relay] locked: no memory to open a {} B delivery; dropped", ev.content.len());
    }
    fits
}

/// Handle a delivery that is not from the operator: a phone's `{v, id, s}`,
/// NIP-44 from a throwaway key to our one-time key. S unwraps the data key
/// from that phone's record, and the data key opens the seeds with no
/// stretching. A failure is a plain refusal: it never feeds the PIN wipe
/// counter, and costs the board one HKDF and one MAC. Returns true when the
/// seeds unlocked.
fn handle_phone_delivery(
    ev: &SignedEvent,
    unlock_sk: &[u8; 32],
    unlock_pk_hex: &str,
    phones: &PhoneSet,
    nvs: &mut EspNvs<NvsDefault>,
    masters: &mut [LoadedMaster],
    display: &mut Display<'_>,
) -> bool {
    // The subscription filters on our `p` tag; relays are not trusted, so
    // check it again.
    if !ev.tags.iter().any(|t| t.len() >= 2 && t[0] == "p" && t[1] == unlock_pk_hex) {
        return false;
    }
    let Some(author) = hex_decode(&ev.pubkey).ok().and_then(|v| <[u8; 32]>::try_from(v).ok()) else {
        return false;
    };
    // `Delivery::parse` refuses anything longer than a delivery, so the decrypt
    // is the only part whose size the sender chooses.
    if !delivery_fits(ev) {
        return false;
    }
    let Ok(conversation_key) = nip44::get_conversation_key(unlock_sk, &author) else {
        log::warn!("[relay] phone delivery: bad author key");
        return false;
    };
    let mut plaintext = match nip44::decrypt(&conversation_key, &ev.content) {
        Ok(p) => p,
        Err(e) => {
            log::warn!("[relay] phone delivery decrypt failed: {e}");
            return false;
        }
    };
    let delivery = phone_unlock::Delivery::parse(&plaintext);
    plaintext.zeroize();
    let Ok(delivery) = delivery else {
        log::warn!("[relay] phone delivery malformed");
        return false;
    };
    let mut dk = match phones.unwrap(delivery.id, &delivery.slot_secret) {
        Ok(dk) => dk,
        Err(e) => {
            log::warn!("[relay] phone delivery refused: {e:?}");
            return false;
        }
    };
    let locked: Vec<u8> = masters.iter().filter(|m| m.locked).map(|m| m.slot).collect();
    let unlocked = heartwood_common::data_key::unlock_with_data_key(
        &crate::data_key_store::NvsBlobs(nvs),
        &locked,
        &dk,
    );
    let unlocked = match unlocked {
        Ok(u) => u,
        Err(e) => {
            // NeedsSecret: a seed is still in the pre-data-key format. The
            // PIN or vault key has to be used once to migrate it.
            log::warn!("[relay] phone delivery could not open the seeds: {e:?}");
            dk.zeroize();
            return false;
        }
    };
    for (slot, seed) in unlocked.seeds.iter() {
        if let Some(m) = masters.iter_mut().find(|m| m.slot == *slot) {
            m.secret = *seed;
            m.locked = false;
        }
    }
    crate::data_key_store::remember(dk);
    dk.zeroize();
    let label = phones
        .records()
        .iter()
        .find(|r| r.id == delivery.id)
        .map(|r| r.label.clone())
        .unwrap_or_default();
    log::info!("[relay] phone {} unlocked the board", delivery.id);
    crate::oled::show_result(display, &format!("Unlocked by\n{label}"));
    crate::notes::sync_sealed_with_data_key();
    true
}

/// Handle one vault-delivery event. The event must be authored by the
/// operator and p-tagged to our one-time unlock pubkey (the subscription
/// already filters the tag; re-check both regardless — relays are not
/// trusted). Content decrypts with the operator⇄unlock conversation key to
/// the 64-char hex vault key. Returns true when the seeds unlocked.
fn handle_vault_delivery(
    ev: &SignedEvent,
    unlock_sk: &[u8; 32],
    op_mgmt: &[u8; 32],
    nvs: &mut EspNvs<NvsDefault>,
    masters: &mut [LoadedMaster],
    display: &mut Display<'_>,
) -> bool {
    if hex_decode(&ev.pubkey).ok().and_then(|v| v.try_into().ok())
        != Some(*op_mgmt)
    {
        log::warn!("[relay] vault delivery from non-operator {}; ignoring", &ev.pubkey[..16.min(ev.pubkey.len())]);
        return false;
    }
    if !delivery_fits(ev) {
        return false;
    }
    let conversation_key = match nip44::get_conversation_key(unlock_sk, op_mgmt) {
        Ok(ck) => ck,
        Err(e) => {
            log::warn!("[relay] vault delivery conversation key failed: {e}");
            return false;
        }
    };
    let plaintext = match nip44::decrypt(&conversation_key, &ev.content) {
        Ok(p) => p,
        Err(e) => {
            log::warn!("[relay] vault delivery decrypt failed: {e}");
            return false;
        }
    };
    let key = Some(plaintext.as_str()).filter(|text| text.len() == 64);
    let mut vault_key: [u8; 32] = match key.and_then(|k| hex_decode(k).ok()).and_then(|v| v.try_into().ok()) {
        Some(k) => k,
        None => {
            log::warn!("[relay] vault delivery payload not 64-char hex");
            return false;
        }
    };
    // The unseal is the slow part of a WiFi unlock too, and this path has an
    // OLED in front of the owner just like the cabled one.
    let ok = crate::pin::try_unlock(nvs, masters, &vault_key, &mut |p| {
        crate::pin::show_unlock_progress(display, p, false)
    });
    if ok {
        log::info!("[relay] vault key accepted — device unlocked");
        // `try_unlock` already cleared the PIN-attempt counter, before its
        // own optional writes (migration, marker self-repair).
        // The note key rides the same secret (see the locked-phase USB
        // unlock arms) — sync before the key is scrubbed.
        crate::notes::sync_sealed(&vault_key);
    } else {
        log::warn!("[relay] vault key rejected (AEAD check failed)");
    }
    vault_key.iter_mut().for_each(|b| *b = 0);
    ok
}

