# Heartwood security model

What the device protects, against whom, and where the current limits are. This
is deliberately honest: a signer is only as trustworthy as the threats it
actually resists, so the gaps are stated as plainly as the strengths.

Status: 2026-07-12. Applies to the firmware in this repo and the Sapwood web
manager.

## Assets

| Asset | What it is | If stolen |
|-------|-----------|-----------|
| **Master seed** | 32-byte root (the 12-word phrase) | Full impersonation — the attacker *is* the identity |
| **Operator key** | kind-24134 management authority (Sapwood) | Can manage clients, scoped signing policy, and WiFi configuration (see below) |
| **Bridge secret** | USB management session auth | Can manage clients over USB |
| **Slot secrets** | per-client bunker connection credentials | Bearer credential — first connect binds the presenter's pubkey with no confirmation (TOFU); a rebind on a signing-capable or full slot needs the physical hold. See "Slot-secret custody" below |
| **Bearer notes** | LUD-25 (LNURLcash) note secrets held by the note locker | Spendable cash — whoever reads the secrets can redeem the notes first |

The master seed is the crown jewel. For an identity **generated on-device**
(frame 0x57), the seed comes from hardware entropy and **is never transmitted
off the device by any code path** — not over USB, not over the relay, not in a
backup; the only place it is ever displayed is the OLED, once, at creation.
Restored or imported identities are the exception: a mnemonic or nsec pushed
over USB provisioning, or a seed derived browser-side in a Sapwood restore
flow, necessarily transits the host, which must then be trusted with it. Where
the threat model requires that no host ever sees the seed, prefer on-device
generation.

Bearer notes ride the seeds' at-rest posture: **plaintext in NVS when no PIN
or vault key is set** — the same physical-custody model — and they are
deliberately **excluded from backups as spendable secrets**: a note restored
onto two boards is a double-spend, so bearer value is unrecoverable by design
(see `docs/plans/2026-08-18-note-locker-goal.md`).

That is sound, and its consequence has to be said out loud rather than left
for an owner to discover: **a board that dies takes its notes with it, and no
seed, share set or export brings them back.** Every other secret here is
recoverable, so this is the one an owner will wrongly assume is handled. The
locker is a till, not a vault. Collect promptly (since #129 a whole batch
costs one hold) and keep little on it.

What a backup does carry (#86) is the INVENTORY, so the loss is at least
legible: an optional top-level `note_inventory` array, at most sixteen
entries, each holding one note's `id`, `commitment`, `state`, `amount_msat`,
`host`, `key_index`, `created_at` and `updated_at`. The commitment is the
identifier the issuing mint already files the note under: `sha256(k1)` for a
note behind a hash, the note's own x-only public key for one paid to a device
key, which is what the mint recovers from a `ck1`. It carries no spending
authority and is something an owner can actually show a mint. It is
deliberately not called `secret_hash`, because for half the notes here it is
not a hash of anything and a name that says otherwise invites a reader to
check it the wrong way; `key_index` being non-null is what tells the two
apart. Nothing derived from a preimage or a note key ever enters the file, a
log line, the display or an error string. The approval card names what leaves
(`+amt/mint`): the inventory carries amounts and mint hosts, not only
commitments.

A second optional top-level field, `note_inventory_unreadable`, counts the
notes the exporting board held but could NOT read: records still sealed under
an at-rest key that boot was never given, records it could not read for any
other reason (a newer record format, a sealed blob that would not open, a
failed read), or a locker whose index would not load. It travels in the file and not only in a log, because otherwise an
export taken on a locked board carries an empty inventory that is
byte-identical to one taken on an empty locker. "I cannot see four of them" is
a different statement from "there were none", and a backup that quietly
rounds the first down to the second is the precise false comfort this feature
exists to remove. Zero is omitted, so the ordinary case costs nothing.

The restore side is the other half, and it is a refusal: `BACKUP_IMPORT`
shape-checks a carried inventory, logs what it saw and drops it
(`common/src/backup.rs::inspect_imported_inventory`, which is handed no store,
no storage and no secret). No code path from an import reaches the note
locker, so a backup cannot create, resurrect or alter a note, which is the
point, because the alternative is a second board believing in money the first
one already spent.

The inventory is also the one part of a backup that is read LENIENTLY. A
record of money that is already gone must never be able to stop an owner
getting their identities and pairings back, so `note_inventory` deserialises
as `Entries` or, for any shape this firmware does not understand, as
`Unreadable`: the field is reported as ignored and the restore carries on.
Masters and connection slots keep exactly the strictness they had, including
`sanitise_imported_slot`. The field is optional in both directions, so pre-#86
backups import unchanged and new backups import on pre-#86 firmware.

Notes can also move as **NIP-59 gift wraps** (`common/src/note_wrap.rs`).
Sending seals the secret to the recipient's pubkey inside the signing
boundary: the client that asked gets an opaque kind-1059 back and never sees
the plaintext, which no other path out of the locker (export, QR, browser)
can say. Two consequences are deliberate. A wrap is a permanent copy of the
secret under the recipient's key on every relay that carried it, so a
received note is held only until a wallet rotates it (the device has no mint
client and cannot), under a low cap (`MAX_RECEIVED`), and is never forwarded
by wrap again. And sending does not burn: the note stays CONFIRMED with
`sent_to` recorded so the owner can rotate it back if unclaimed, but it can
never be sealed a second time.

### Slot-secret custody

A slot secret is a **bearer credential**, and it is deliberately widely held:
served to any heartwoodd API-token holder, carried in `BACKUP_EXPORT`, and
stored in every paired client app. Treat any copy as compromised together:

- **First bind is trust-on-first-use.** The first connect presenting a valid
  secret binds that pubkey with no device confirmation — a captured bunker URI
  lets an attacker pair *first* and become the slot's client. Mitigation is
  procedural: pair over a channel you control, and treat a "slot already
  bound" surprise as a leak.
- **A rebind on a signing-capable slot needs the physical hold.** If the
  slot's current policy includes `sign_event`, swapping to a different client
  pubkey stops for the same button approval as any other authority grant — a
  stolen secret no longer silently inherits signing authority. (Non-signing
  slots — encrypt/decrypt only — still swap with just an OLED flash while they
  have room: there is no signing authority to inherit, the new pubkey's first
  use as an identity still asks, and the flash keeps the event visible.)
- **On a board, pushing a device out needs the hold too, whether or not the
  slot can sign.** A slot remembers eight client pubkeys, and a ninth makes it
  forget the oldest, along with what the owner had approved for that device. So
  a new pubkey on a full slot waits for the button, and its card reads
  `ADD DEVICE` / `replaces oldest`. Firmware 0.18.0-beta.53 and earlier asks
  only when the slot can sign. A stolen secret can still use up a non-signing
  slot's free places without a hold, and the next device the owner adds then
  replaces a real one. Revoke and recreate a slot whose secret has leaked.
- **In Soft mode every new device after the first waits for the owner.**
  `heartwoodd` without a board has no button, and once a pubkey is on a slot
  nothing asks about that device again. So a pubkey that the slot does not know
  waits in the approval queue (`/api/approvals`, which Sapwood shows), whatever
  the slot may do. The entry says which slot, which pubkey, and whether
  approving it pushes the oldest one out. A `heartwoodd` built before
  2026-12-27 bound it at once: a stolen secret could read messages, and sign
  where the slot may sign. **A pubkey that got in that way is still on the
  slot**, so revoke and recreate any slot whose secret may have leaked.
- **There is no rotation frame.** The leak response is revoke + recreate the
  slot (fresh secret) — either operator can do it remotely. A backup restore
  never re-imports signing: grants are stripped on import and each slot
  re-earns them physically (legacy) or from operator policy (strict v2).

## Components and trust boundaries

```
[ Nostr app ] --bunker--> [ relay (untrusted) ] <--wss--> [ ESP32 signer ]
                                                  ^
[ browser: Sapwood ] --kind 24134 (operator) ----+   (holds the master seed)
[ browser: Sapwood ] --USB frames (bridge auth) ----------> (USB only)
```

- **ESP32 firmware** — trusted; holds the seed. Its integrity is the root of the
  whole system.
- **Relay / network** — untrusted. Sees only NIP-44 ciphertext.
- **Browser / Sapwood** — semi-trusted. Holds the *operator* key, not the seed.
- **heartwoodd (bridge daemon)** — semi-trusted host courier. Holds the bridge
  secret and, when the vault is enabled, the vault key — never the seeds. Its
  management API is cleartext HTTP and binds to **loopback only** by default;
  `--bind 0.0.0.0` is an explicit opt-in (with a loud startup warning) that
  exposes the API token, unlock passphrase, vault key and connect secrets to
  every host on the LAN. TLS is not implemented — treat any non-loopback bind
  as a trusted-network decision, not a safe default.
- **ESP8266 tethered signer** (`esp8266-firmware/`) — the second, bare-metal
  signer tier: USB-tethered only (no radio), with NIP-46 couriered by the
  bridge daemon, which never sees plaintext or keys. Seeds are host-supplied
  at provisioning behind a button hold (no OLED phrase flow exists on that
  hardware), signing is OLED-plus-hold approved, and a boot self-test halts a
  silently corrupting chip. Its flash key store is unsealed — no PIN/vault
  path — so physical possession equals key recovery, the same posture as an
  unsealed ESP32.
- **Physical device** — see "Physical access" below; this is the weak boundary.

### Authority boundary

The operator is intentionally powerful enough to run an unattended signer, but
it is not the device trust root:

| Authority | May do remotely | May not do remotely |
|-----------|-----------------|---------------------|
| **Operator key** | List/create/update/revoke clients; install exact v2 method/kind policy; approve legacy signing; read redacted network state; stage/activate/commit/abort WiFi changes; list and revoke unlock phones; ask to add one (a press on the board's card) | Read/replace the seed; change the operator key or other trust roots; switch to USB-only mode; change the boot PIN; invoke OTA |
| **Client slot** | Use only its NIP-46 methods and event kinds, under that slot's approval mode | Manage the device or widen its own policy |
| **USB + physical approval** | Seed lifecycle, trust-root changes, PIN, USB-only mode, signed OTA | Nothing remotely merely because the operator key is present |

There is deliberately **no remote OTA implementation**. Firmware updates remain
USB-only, release-signed, and physically approved.

**Board caveat: the physical-approval anchor is only as strong as the USB
wiring.** On the UART-transport boards (Heltec V3, T-Display) the approval
button is GPIO0, which sits behind the CP2102/CH9102 auto-download circuit — a
host with serial control can hold that line low and satisfy a button hold
remotely, collapsing the "USB + physical approval" tier into plain "USB". The
native-USB boards (V4, C6) have no such bridge and are unaffected; prefer them
for high-value keys.

### USB frame authority

The USB host is untrusted; what a frame may do depends on session state, not
on the cable. Two independent gates apply:

- **Session gate (bridge auth).** Once a bridge secret is provisioned, an
  authenticated `SESSION_AUTH` session is required for: connection-slot
  management (`CONNSLOT_*`), backup export **and** import, identity-meta
  writes (0x5B), vault unlock delivery (0x63), and the plaintext-USB NIP-46
  decrypt methods and persona-registry mutations (frames 0x02/0x03 with no
  bound client). With **no** bridge secret provisioned the device is in the
  open tier: a cabled host is the whole trust anchor and those paths stay
  open — the tethered first-run flows (provisioning, avatar sync before
  pairing) rely on it. A failed `SESSION_AUTH` never drops an established
  session, and repeated failures are refused under a short cooldown.
- **Physical hold (independent of session).** Every frame that creates,
  destroys, or re-roots authority stops for the button: PROVISION / GENERATE /
  RESTORE / DERIVE / REMOVE (0x01/0x57/0x58/0x60/0x04), SET_BRIDGE_SECRET
  (0x23 — also refused while a session is authenticated, so replacement is a
  deliberate physical act), SET_PIN, VAULT_SET (0x62 — also bridge-auth),
  SET/PATCH_NET_CONFIG, SET_OPERATOR (also revision-bound), backup import,
  and OTA (additionally release-signed). A relay-side client rebind on a
  signing-capable or full slot takes the same hold via the deferred-approval
  machinery.

**Moving USB management (usb_move_v1).** By default `SET_BRIDGE_SECRET`
replaces an existing secret after the hold alone, so anyone holding an
*unlocked* board can take USB management over. A board locked after a power
cut NACKs every frame but the unlock path, so the PIN and phone-unlock modes
already stop a thief there; an unsealed board does not. An owner who wants the
move itself bound to them turns on **require the operator key**
(`USB_MOVE_SETTING` 0x75, NVS `usb_move_op`). Once on, a `SET_BRIDGE_SECRET`
that would replace an existing secret NACKs `operator approval required`, a
backup restore keeps the current secret, and a move needs `USB_MOVE` (0x74):
the new secret plus a BIP-340 signature by the board's operator (`op_mgmt`)
over `sha256("heartwood/usb-move/v1\0" || challenge || sha256(secret))`, then
the hold. The challenge is the device-scope management challenge (0x72 reads
it), consumed before the card goes up, so a captured signature never earns a
second card. A verified move also ends any authenticated bridge session: the
operator outranks it. Changing the setting needs the operator signature
(domain `heartwood/usb-move-setting/v1\0`) and the hold in both directions,
so a thief cannot switch it off first, and nobody without the operator phrase
can switch it on and strand the owner. Setting the *first* secret on a board
with none stays hold-only, and a factory reset (hold-only, wipes every key)
clears the setting with everything else. The key is never erased to make room
(`nvs_budget::fallback_for`), so a failed write cannot read back as off.
While the setting is on, a USB frame that would change the operator
(`SET_OPERATOR`, or a `SET_NET_CONFIG` whose `op_mgmt` replaces, adds or
removes one) NACKs `operator change locked`, since otherwise a holder could
install their own operator with a hold and sign a move with it; an owner
rotating the operator turns the setting off with the old key first.

**Limits (accepted).** The setting binds the app's frame loop, not the chip.
On an unsealed board a holder with `esptool` can rewrite the firmware or read
the flash, and a release-signed *older* image (OTA is not rollback-protected)
does not know the setting; either way an unsealed board is already fully
compromised by possession (see "physical access" below). What the setting adds
is a stop for someone using only Sapwood or the cable protocol, and for a
sealed board taken while still unlocked and powered, where the lock after a
power cut has not yet happened. Sealing at rest remains the real protection.

Read-only probes (firmware info, identity list, redacted network state) are
open on every tier: they disclose nothing secret-bearing. There is no frame
that exports a seed, on any tier.

## Threat: remote / network attacker — **resisted**

An attacker on the network (or running a malicious relay) can observe and inject
relay traffic. They cannot:

- **Read messages** — NIP-44 encrypted master⇄counterparty; the relay sees only
  ciphertext.
- **Forge or replay management** — kind-24134 commands are accepted only if
  authored by the operator key authorised for the addressed identity — the
  baked **device operator**, or that identity's per-identity **delegate**
  (`mgmt::is_authorised_operator`). Every mutation
  must also carry the current device-issued 256-bit challenge. Firmware persists
  and reads back a fresh challenge before dispatch, so a captured command stays
  stale across reboot and after its id leaves the bounded duplicate-delivery
  set. Challenge discovery and responses remain inside the authenticated NIP-44
  channel. (The full method catalogue, error codes and stale-retry semantics
  live in the dispatch code — `relay.rs` and the `mgmt` module; there is no
  standalone kind-24134 spec document, so this model states the
  security-relevant invariants.)
- **Reach the seed or firmware** — no relay method exposes or replaces the seed,
  and remote OTA is not implemented.
- **Get a signature for free or monopolise the approval loop** — `sign_event`
  is gated by per-client policy. An unbound relay peer is rejected before the
  30-second button wait; direct USB and a provisioned, slot-bound legacy client
  can use physical approval, or the operator can use `approve_signing`, while a strict v2 client
  gets signing only when the authenticated exact policy names `sign_event`.
  `ping`/`get_public_key` remain global protocol operations; `connect` must
  present a valid slot secret.

**Residual:** a malicious relay can drop or delay traffic (availability). Two
legitimate managers can race for the same one-time challenge; one succeeds and
the other receives an explicit stale-state error, refreshes, and asks the user
to retry instead of applying an index-sensitive change to newer state.

### Relay sign-in (NIP-42) — the one signature with no button

A relay may refuse to serve a connection until it signs in (NIP-42): it sends
`["AUTH", <challenge>]` and holds or closes subscriptions until the client
answers with a kind-22242 event per key. In WiFi-standalone mode the board
answers this itself, with no button and no card, because it is signing in its
own connection, not signing for anyone; nobody but the relay at the other end
of that connection can ask, and only for that connection.

What bounds it (`common/src/relay_auth.rs`, host-tested; `firmware/src/relay.rs`
`answer_auth` and `locked_relay_auth`):

- **Fixed shape.** Kind 22242, tags exactly `["relay", <url>]` and
  `["challenge", <challenge>]`, empty content. Nothing a relay sends can add a
  tag, change the kind or put content in it.
- **The board's own URL.** The `relay` tag is the URL the board dialled, from
  its own configured relay list (or a relay pinned at a pairing the owner
  approved), never anything the relay sent. A login challenge from some other
  service, passed off as a relay challenge, comes back bound to this relay's
  URL, which that service does not expect.
- **Only when asked.** Nothing is sent until the relay challenges; a relay that
  never asks sees exactly what it saw before. A challenge must be printable
  ASCII of at most 256 bytes, the same challenge is never answered twice, and
  at most two challenges are answered per connection, so a relay cannot make
  the board sign without end.
- **Which keys.** Unlocked: every master, and the per-boot delivery-probe key.
  A relay that allowlists the masters then serves every subscription, and on a
  relay that admits a filter only when every `authors`/`#p` key is signed in,
  a board with no personas is fully covered. Personas are deliberately not
  signed in: a persona's 22242 over the same challenge as its master would be a
  proof, checkable by anyone the relay shows it to, that the two are held
  together, and each costs a re-derivation and a signature on every connect.
  Locked: only the boot's one-time unlock key, the one key the `locked`
  subscription names, so a relay applying the `#p` rule lets the kind-24136
  delivery through; the masters are sealed and never sign anything while
  locked.
- **Not on publish-only connections.** The connections that carry phone relay
  updates and old-relay lock announcements exist so that nothing on them names
  the signer; a master's sign-in there would. They never answer a challenge.
- **No loop.** A subscription the relay closed `auth-required:` or
  `restricted:` while the sign-in was outstanding is re-sent once the relay's
  `OK`s arrive; one closed after sign-in is re-sent straight away; either
  way, once per sign-in. A second refusal, every
  key refused (or not answered within 10 s) with a subscription closed for it,
  or an `auth-required:` with no challenge within 5 s, drops the connection and
  leaves the relay alone for 10 minutes (`relay_cooldown::Refusal::AuthRefused`),
  as for a relay that rate-limits the board. Any other closure, and a
  `restricted:` from a relay that never challenged, is handled as before.

**Residual:** the relay learns which keys the connection holds, which it
already knew from the subscription's filters, and now holds a signature by
each over its own challenge, bound to its own URL. Those signatures are proof
to a third party that the keys signed in together (the reason personas are
left out), and are worth nothing to any other relay or service that checks
the `relay` tag and issues its own challenges, as NIP-42 requires.

### Exact v2 client policies

Authenticated `create_client_v2` and `nostrconnect_v2` install the requested
policy as one validated mutation. The method name is versioned so old firmware
rejects the request before creating a broader legacy slot. Heartwood derives
`signing_approved` from the presence of `sign_event`; a separate boolean cannot
drift out of sync with the method ceiling.

New v2 slots set `strict_permissions=true`:

- a method not in `allowed_methods` is denied;
- a `sign_event` kind outside a non-empty `allowed_kinds` list is denied;
- an empty `allowed_kinds` list with `sign_event` means all event kinds;
- `auto_approve=true` makes matching requests suitable for unattended signing;
  `false` still requires the device button;
- caller-supplied top-level `heartwood` identity context is rejected, so an
  allowed method cannot be redirected to an arbitrary derived child;
- protocol-wide `ping`/`get_public_key` behavior and operations that always
  require the button remain firmware invariants, not policy-expansion hooks.

The exact-policy method catalogue includes the normal legacy-safe operations
plus `heartwood_derive_persona`, `heartwood_remove_persona`, and
`heartwood_rename_persona`. This lets one authenticated, persona-addressed
manager pairing administer the personas of its owning master when the operator
has explicitly installed that narrow list. Those operations are not added to
the legacy TOFU catalogue, and a strict slot that omits any one of them still
denies it. Identity switching and caller-selected identity context remain
outside this grant.

This strict denial boundary matters: an out-of-policy request cannot be turned
into broader authority by pressing the button later. Existing legacy slots keep
`strict_permissions=false` for compatibility, so their historical out-of-policy
behavior remains a button prompt. Approving signing on a legacy slot adds
`sign_event` without silently broadening its existing encryption-method or
event-kind ceiling.

### Site links made with a hold (NOT YET BENCH-RUN)

`heartwood_link_create` lets a phone paired with full access (an owner
pairing: non-strict, not escalate, marked, no family flag) ask the board for a
site's sign-in link without holding the operator key, which manages
everything and can only be taken back over USB. It is answered over the relay
only, before any tier, policy or escalate routing, so an escalate slot can
never park it for a guardian verdict (and is refused as not an owner pairing
anyway). In WiFi mode a copy that heartwoodd bridges over the cable gets an
empty NACK, as a request that fails to decrypt does, so no cable reply is
published ahead of the relay card and heartwoodd's log does not say which
client used a site-link method. Every refusal comes before the card: the identity must be served by
an unlocked master, the asking key must already sign as it there, neither slot
may carry a family flag, Rule D real identities are refused, and the link may
not be wider than what the phone's own slot on that master does silently. One
LINK card at a time; a second ask refuses both and cools both phones, so
asking again cannot keep a card up. The new slot is written only
after a 2 s hold; nothing is written before it. An authority change on any
master's slots while the card waits (a new key, a revoke, a policy change; a
label rename, for one, is not) closes it at once,
queued or on screen, answering `approval_changed`, and the hold checks the
tables again before writing. A few writes withdraw approvals without checking
whether authority changed (the operator's identity revoke or clear, a FULL
ACCESS press), so they close it too; none is open to a phone without the
operator key or a hold. The site name on the card
comes from the phone and the card does not claim the board checked it. The
scope line is the board's own and leads with `DECRYPT` whenever the link may
read the identity's DMs.

What it adds: a stolen phone with its PIN can ask, but each link costs a hold
on the board, and any close of that phone's LINK card without a hold cools it
for 60 s: a decline, the card's window running out, a queued card's 90 s TTL
running out because other cards kept it off the screen, or a second link ask
refusing it. The one exception is the first card in a minute an authority
change overtook, whose phone is told to send the request again; a second
inside that minute cools it, so a phone that moves the epoch itself (by
binding fresh keys to a non-signing link it made) cannot re-ask at relay
speed. The close is counted when the card is marked, not when the loop later
takes it, so a re-ask in the same relay batch as the bind already meets it:
such a phone gets at most two cards a minute. Two authority changes inside a minute, even ones other clients caused,
can therefore cool a phone whose cards they overtook. The cooldown is per
phone and restarted, not stacked, so it never runs past 60 s from the last
close, and it starts only from that phone's own ask or its own card closing:
nothing another client sends can cool a phone with no LINK card waiting. For 60 s
after the hold the first key to bind the new slot also gets its identity
grant, so a secret read before the site binds gains the grant only inside
that minute, and the real site then sees `ADD DEVICE`. The window and the
cooldowns are RAM only, so a restart forgets them (the first signature then
asks, as before) and there is nothing on flash to downgrade. Status and revoke
take the slot index and the secret's fingerprint ("knowing the fingerprint is
the right to revoke"), or a label for a link this phone made inside the last
minute, and never reach an owner pairing or a family slot.

## Threat: compromised operator key or browser — **bounded, recoverable**

If the operator key leaks (or the browser is compromised), the attacker can do
what the operator can: create/revoke/relabel clients, install a strict method and
kind policy, approve legacy signing, and change the WiFi SSID/password/relay set.
They can therefore create a client they control and get master signatures inside
the policy they authorised, for as long as the operator key remains trusted.

They **cannot** extract or replace the master seed, rotate the management trust
root, disable the radio into USB-only mode, change the boot PIN, or push
firmware. They can list and revoke unlock phones, but adding one, which would
be a persistent way to release the data key after a restart, still takes the
owner's press on the board's card. The card leads with five words derived from
the enrolment key, and the owner compares them with the phone that made that
key, not with the browser: an attacker holding the operator key (or the
browser itself) can swap in a key of their own, and could show matching words
in the browser, but not on the owner's phone. Recovery: revoke the rogue client and restore a known-good network
configuration; if the attacker has removed every route the owner knows, that
recovery is necessarily over trusted USB. Rotating the operator key likewise
needs trusted USB and a physical hold on the signer (see *Local operator
recovery* below); no re-flash is needed.

Mitigations in place: the operator key lives in browser `localStorage` behind a
strict **Content-Security-Policy** (`script-src 'self'`, no `eval`, no
third-party origins — see `sapwood/vite.config.ts`), which closes the usual XSS
exfiltration routes. Sapwood renders no user-supplied HTML (the one `{@html}` is
a locally-generated QR SVG, not reflected input).

### Staged remote network management

Remote WiFi changes use an authenticated, revision-bound transaction rather
than overwriting the live configuration:

1. `get_network_config` returns the monotonic revision plus redacted active,
   pending-trial, and last-terminal state. It exposes only `password_set`, never
   the password.
2. Sapwood generates a fresh 32-hex transaction id and stages a patch against
   the exact base revision. The accepted candidate consumes revision `N+1` but
   remains inert; an identical retry is idempotent, and a conflicting or stale
   request is rejected.
3. A separate transaction-id + revision-bound activation schedules reboot only
   after its reply. Boot persists `attempted=1` *before* selecting candidate B,
   so B is a one-shot boot. A reset or power loss before commit returns to A.
4. Commit is accepted only on that attempted candidate boot and only through a
   configured candidate **primary** relay. An old relay or client-pinned relay
   is not proof that B is reachable.
5. Commit first persists `phase=committed` in the single transaction blob; that
   marker is the atomic decision after which every boot selects B. Promotion to
   the compact active/terminal records is retryable cleanup. Abort and automatic
   rollback leave their own durable terminal outcomes, so Sapwood can recover
   the truth after a lost reply instead of guessing which configuration won. A
   staged-but-never-activated change is safe on A and can be explicitly discarded.

Before activation, Sapwood durably reads back a password-free handoff journal
containing only device pubkey, transaction/revision, and the old + candidate
relay routes. If that journal cannot be saved, activation is refused. A killed
or reloaded mobile tab reconnects over both routes, reads authenticated terminal
state, persists the winning route, and only then clears the journal. SSID and
WiFi password are never journalled.

The remote patch may keep/set/clear the password and replace SSID/primary relays,
but accepts only WiFi mode and `wss://` relays. Changing SSID requires an explicit
password set or clear. The patch cannot carry `op_mgmt`, so it cannot rotate its
own authority, and it cannot switch the signer to USB-only mode.

Local operator recovery is a separate protocol boundary. USB exposes only
password-redacted network state (`password_set`, never the password). Replacing
`op_mgmt` requires the caller's exact observed network revision, a valid x-only
secp256k1 pubkey, and a physical hold on the signer. The device durably rotates
the management mutation challenge before writing and read-back verifying the
new operator, then reboots so no stale in-memory authority remains. Local
network patching has its own frame and cannot name `op_mgmt`.

The entire management request, including a newly supplied WiFi password, is
NIP-44 ciphertext in transit. That is a transport guarantee only: flash and NVS
encryption are disabled, so the active or staged WiFi password is stored as
plaintext in NVS. Sapwood does not read it back or persist it; physical flash
access can recover it.

## Threat: lost or stolen unlock phone (**bounded; revoke from Sapwood**)

An unlock phone holds one secret per board, its slot secret S. Cambium keeps S
sealed under an Android Keystore key that is released only after the owner
authenticates, for every single use: a strong biometric or the phone's own
PIN, pattern or password. Enrolling a new biometric invalidates that key. The
board never stores S; it stores the phone's record, the data key wrapped under
a key derived from S (`common/src/data_key.rs`).

What a thief holding the phone can do:

- **Without the phone's lock-screen credential or biometric:** nothing. The
  Keystore will not release S.
- **With it (a forced fingerprint, an observed PIN):** answer the board's
  unlock announcement after a restart and unlock it where it sits. That
  releases the data key into the board's RAM, not to the phone; the seeds never
  leave the board, and signing still goes through each client's policy and
  presses. A phone holds no operator key, so it cannot manage clients, change
  the network, add or revoke phones, or read anything back.

The response is to revoke the phone's record from Sapwood
(`revoke_unlock_phone {id}`). Only the device operator can, over the relay from
any browser that holds the operator key or over USB, and it needs no press on
the board, so it works from another country. Another unlock phone cannot
revoke: phones unlock, they do not manage. Once the record is gone, S opens
nothing and the board ignores that phone's unlock answers.

Procedure:

1. In Sapwood, open the board's unlock phones and revoke the lost phone's
   record. Each record shows its label and id.
2. If the board is locked (after a restart), it listens only for unlock
   messages, so a revoke cannot reach it yet. Unlock it first with the vault
   key or PIN, then revoke. If the stolen phone unlocks it first, the result
   is the same unlocked board; revoke as soon as it answers.
3. If the board is switched off or offline, the revoke waits until it is back.
   Leaving it off does not shut the phone out: the phone can unlock it after
   the next power-up.
4. If the stolen phone also held Sapwood's operator key, the thief can manage
   the board (see *compromised operator key* above). Revoke the phone and any
   clients you did not create, then replace the operator over USB with a hold
   on the board (Sapwood's operator panel). A thief with the operator key
   still cannot add a phone of their own without a press on the board.

Residual: revoking deletes the record and the NVS scrub zeroes the erased
entry straight afterwards (`complete: true` in the answer). Someone who holds
S (which means breaking the phone's Keystore) **and** either a dump taken
before the scrub or a later dump after a pass that reported `complete: false`
may still recover the data key from a leftover record, and with it the seeds;
re-keying does not replace the need for a complete scrub. See *Leftover bytes
in NVS* below. If phone and board are both lost, treat the identities on the
board as exposed.

## Threat: malicious firmware (OTA or the web flasher) — **signed USB OTA; flasher is trust-on-first-use**

USB OTA verifies **two things**: a SHA-256 of the image (*integrity* — the image
arrived intact) and an **ed25519 release signature** over that digest
(*authenticity* — the image was signed by our release key). The public key is
baked into the firmware at build time (`firmware/ota-release-pubkey.hex` →
`release_key.rs`); the signature is made in CI by `release.yml` and checked
on-device twice — at `OTA_BEGIN` over the claimed digest (an unsigned image is
refused before the owner is even asked to approve) and at `OTA_FINISH` over
the digest recomputed from the bytes actually written to flash. The signed
message is domain-separated by **board id** (see `common/src/ota_sign.rs`), so
one board's image cannot be replayed onto another. Older releases remain
verifiable deliberately: with no update health-check, an owner must be able to
roll back a bad release. OTA also stays **USB-only** and gated by a **physical
2-second button hold** — so a remote attacker cannot push firmware, a local one
needs the cable, the button *and* the release key. No eFuses involved; the
scheme is plain software and fully reversible. Key custody and rotation:
`docs/ota-signing.md`.

**Remote OTA is not implemented.** Operator management has no firmware-update
method; a remote manager cannot turn possession of `op_mgmt` into code execution.

The remaining exposure is the **first flash**: the web flasher writes to a
blank (or ROM-bootloader-accessible) device, where no baked-in key exists yet
to check against — trust-on-first-use, mitigated operationally (HTTPS + CSP on
the flasher, CI-built committed bins with SHA-256 verification at sync and
fetch time). Cryptographically closing *that* would require secure boot, which
is out of scope (below).

## Threat: physical access (device lost / seized) — **resisted only when sealed at rest**

This is the headline limitation of the default (unsealed) configuration. With
flash encryption, NVS encryption and secure boot **all disabled** (see
`sdkconfig.defaults`):

- The **master seed is stored in plaintext** in NVS — unless the PIN or vault
  key seal below is enabled, in which case flash yields only ciphertext.
  Anyone with an *unsealed* device and a USB cable can `esptool.py read_flash`
  and recover the 32-byte seed.
- The **WiFi password and network transaction candidate are plaintext** in NVS.
  NIP-44 protects remote delivery, not storage on the ESP32.
- **No secure boot** → arbitrary firmware can be flashed over the ROM bootloader,
  bypassing the OTA button approval entirely.
- The **boot PIN gates only the application's frame loop**, not the ROM
  bootloader or a raw flash read — it does not protect the seed at rest.

**So with an unsealed device, physical possession equals full
compromise of every key on it.** For a shelf/server signer behind physical
security this may be acceptable; otherwise enable the PIN or the vault key —
both below — so possession yields only ciphertext.

### Decision: eFuse-based hardening is out of scope

The ESP32-S3 *can* close this gap cryptographically with
`CONFIG_SECURE_BOOT=y` (Secure Boot v2) and
`CONFIG_FLASH_ENCRYPTION_ENABLED=y` + `CONFIG_NVS_ENCRYPTION=y` (seed encrypted at
rest with a per-device eFuse key). **We have deliberately decided not to do
this.** Burning those eFuses is **irreversible**, carries a real brick risk, and
would complicate the flash / OTA / recovery workflow this project depends on. The
physical-access gap is therefore an **accepted limitation**, mitigated
operationally (keep the device in your possession; treat a lost device as a
compromised key and rotate by re-flashing a new identity).

### PIN-derived seed encryption — the eFuse-free at-rest mitigation (P5, BUILT)

The one hardening lever that does **not** touch eFuses is **PIN-derived seed
encryption**, and it is now built (opt-in). When a PIN is set, each master seed
is stored as ciphertext — `PBKDF2-HMAC-SHA256(pin, salt)` derives the key,
ChaCha20 + HMAC-SHA256 encrypt-then-MAC it (`common/src/seed_cipher.rs`), and
the plaintext is removed. A raw `esptool read_flash` now yields ciphertext, not
the seed, once the plaintext copy that removal leaves on flash has been zeroed:
the scrub does that straight after sealing and at every boot (see *Leftover
bytes in NVS* below). On boot the device is locked until a PIN decrypts the seeds into RAM;
5 wrong attempts erase and verify both the flash-time `config` source and the
complete NVS partition, so old WiFi/operator state cannot re-seed itself after
the wipe. Physical factory reset uses the same complete path. See
[`PERSISTENT-STATE.md`](PERSISTENT-STATE.md) for the key inventory, failure
semantics, and power-safe per-master removal journal. There is **no stored PIN hash** — a fast hash
would let a flash-dump attacker brute-force the PIN cheaply and skip the slow
KDF, so the AEAD tag is the sole PIN check and every guess pays the PBKDF2 cost.

Encrypted-seed records made by current firmware also carry an authenticated
format/version and PBKDF2 round count. The original 92-byte records remain
valid and keep their original 100,000-round cost, so updating the firmware
never turns a previously sealed seed into an absent or undecryptable one. A
later cost retune must still be measured on the slowest supported board; the
stored count makes that a deliberate new-record policy rather than an unsafe
global constant change.

**Downgrade is one-way while sealed.** From `v0.18.0-beta.17`, seeds are sealed
under a random data key as 82-byte `HWDK` blobs (`common/src/data_key.rs`), and
the first unlock on that firmware migrates an older board's seeds in place.
Firmware up to `v0.18.0-beta.16` only recognises the 92- and 101-byte
`seed_cipher` records, so it cannot read the new ones. Before going back to
beta.16 or older on a board with a PIN or vault key, unlock the board and turn
at-rest encryption off: `SET_PIN` with an empty payload ("Remove PIN?") or
`VAULT_SET` with an empty payload ("Disable vault?"), each behind a button hold.
That stores every seed in plaintext and drops the phone records, so enrolled
phones must be enrolled again if encryption is turned back on. A WiFi-mode
board refuses the change while it holds bearer notes ("at-rest changes need USB
mode while notes are held"), so empty the note locker or switch to USB mode first.
A USB-mode board refuses it, before the card and before the seeds change,
while any note record cannot be read this boot ("at-rest stays on while notes
cannot be read"): such a record may be sealed under the note key, and turning
at-rest off forgets the data key that note key is wrapped under, taking the
note's value with it. There is
no way yet to remove such a record short of a factory reset. Turning it off
triggers the NVS scrub straight afterwards (`firmware/src/pin.rs`) to zero
the erased sealed entries on flash; an earlier dump or a pass reporting
`complete: false` can still leave residue (see *Leftover bytes in NVS*).

**Honest limitation:** with no secure element and no eFuses, the key is derived
**entirely from the PIN**. An attacker who owns the flash can brute-force the
PIN offline; the slow KDF raises the per-guess cost but a short PIN is an
enumerable space. So this is a real uplift — a stolen device is no longer
instant game-over — but it is **not** hardware-wallet-grade at-rest security.

Trade-offs: it costs unattended reboot. A PIN-protected signer needs the PIN
entered after every boot (over USB today), and operator relay management cannot
unlock it. Firmware rejects remote network activation when encrypted seed blobs
mean the following reboot would need that local unlock. A shelf signer expected
to recover unattended after a power cut is therefore incompatible with enabling
the boot PIN; the PIN mode suits a "carried, manually unlocked" device instead.
Losing the PIN means the on-device seed is
unrecoverable **by design** — the escape hatch is re-restoring the 12-word
phrase on a wiped device, so a verified phrase backup is the prerequisite for
enabling it. Full design + build notes:
`docs/2026-07-02-pin-seed-encryption-design.md`.

### Host-held vault key — encrypted at rest WITH unattended reboot (BUILT)

The PIN's availability cost — "the device reboots while I am in another
country and I cannot type the PIN" — is closed by splitting trust instead of
deriving from a human secret. A **vault key** (32 random bytes, 256 bits) is
generated and held by the host side — heartwoodd's data directory, or
Sapwood's browser storage — and **never stored on the device**. The seeds are
wrapped with exactly the same AEAD as the PIN path; only the wrapping secret
changes hands:

- **USB-bridged:** after bridge authentication, heartwoodd (or Sapwood over
  WebSerial) sends a `VAULT_UNLOCK` frame (0x63) with the vault key. The
  device unwraps into RAM and runs. A locked device answers `PROVISION_LIST`
  with `locked: true` so hosts can show the state. Reboots self-serve.
- **WiFi-standalone:** a locked device generates a **one-time unlock keypair
  in RAM**, announces it over its relays (ephemeral kind 24135, p-tagged to
  the operator) every 60 s, and Sapwood pushes the vault key back live
  (ephemeral kind 24136, NIP-44 operator→unlock pubkey). Ephemeral kinds are
  never stored by relays, so there is no standing ciphertext to scrape. A
  relay that asks for a NIP-42 sign-in is answered as the one-time unlock key
  only (see "Relay sign-in" above).
- `VAULT_SET` (0x62) enables/disables the wrapping; it requires bridge
  authentication **and** physical button confirmation, so a remote party can
  never change the at-rest posture.
- `FIRMWARE_INFO` and the relay `get_status` reply also carry `at_rest`
  (`none`/`pin`/`vault`/`encrypted`) and `unlock_phone_count`, so a manager
  stops inferring the mode from side effects it happened to witness. Resolved
  in one pure, host-tested function — `heartwood_common::at_rest_status::
  resolve` — behind a single firmware read (`pin::at_rest_status`) that all
  three call sites share, rather than each composing it separately.
  `FIRMWARE_INFO` answers this to any USB host, in any mode, including while
  locked (the same trust level as its other operational fields — uptime, RNG
  state, crash context, and since 2026-11-13 `crash_detail`: a panic's
  source `file:line` or a failed allocation's size, never a panic message,
  which can carry request data; since 2026-11-15 `nvs_blobs`, the stored
  byte length of the largest pairing table, phone record or persona chunk,
  never its contents. Only that one number goes to a host that has not
  passed bridge authentication (`SESSION_AUTH`), which includes every reply
  from the setup screen and the locked loop: which key it is (and so which
  identity's table) and the length of each identity's cached picture (and
  so which identities have one) go only to an authenticated
  `FIRMWARE_INFO` and to the device operator's `get_status`); `relay`
  `get_status` only once genuinely unlocked,
  and only to the device operator, never a per-identity delegate — including
  its low-heap `minimal_status_json` fallback, which used to leak
  `master_count`, `relay` and `crashed_during` to a delegate too (now fixed
  alongside this). Both delegate reply shapes (normal and low-heap fallback)
  are built from `at_rest_status::DELEGATE_STATUS_KEYS`/
  `DELEGATE_STATUS_FALLBACK_KEYS` in `relay.rs`, with a host test asserting
  the fallback's keys are a subset of the normal reply's (`truncated`
  excepted — a structural marker naming no device data), so the closed leak
  cannot silently return. Neither reply ever names a phone. `unlock_phone_count`
  is `null`, never `0`, over a damaged phone blob — an oversized blob, a
  length mismatch against what was actually read, and a zero-length blob are
  all treated as damage, host-tested — except once `at_rest` is `none`, which
  always reports `0` (a leftover `dk_ph` from removing the last identity, or
  from disabling encryption on older firmware, is moot once there is no data
  key left for it to wrap).
- The same two replies also carry `phone_relays` (`current`/`pending`/
  `unknown`), so a manager can show "phones not yet told" once a relay change
  leaves an enrolled phone stranded on relays this board has since left (see
  the relay-change record below). `current`: no phones enrolled, no live
  relay configured, or the recorded relay list matches what is in use. This
  includes once an old relay has accepted an update for the change still
  mid-update: an old relay has accepted an update, not proof every phone
  heard it, and later rounds still run regardless. `pending`: a live relay
  the phones were never told about, and no old relay has yet accepted a
  delivery for this change. If every old relay is dead or refuses the
  kind-24135 delivery, `pending` can persist indefinitely; the only way out
  is revoking and re-enrolling the phones. `unknown`: the record exists, or
  the enrolled-phone count could not be read, but this firmware cannot make
  sense of it, distinct from no record at all and genuinely zero phones,
  both of which are `current` (nothing is yet known to be wrong). Resolved by
  `heartwood_common::phone_relays::relay_status`, host-tested for every
  state, behind a pure firmware read (`pin::phone_relay_status`) that never
  writes (same idiom as `at_rest_status` above, for the same reason: the
  low-heap `get_status` fallback runs behind a shared reference it can never
  promote to a mutable one). Compares against the relay list the relay loop is
  actually running (not a fresh net-config read), the same list
  `relays_at_boot`/`record_round` compare against; a `reached` acceptance
  only counts when it belongs to that same relay change: a stale acceptance
  from an earlier, superseded change is never trusted. Device-only, like
  `at_rest` and `unlock_phone_count`: excluded from both delegate reply
  shapes by the same `DELEGATE_STATUS_KEYS`/`DELEGATE_STATUS_FALLBACK_KEYS`
  mechanism, host-tested.
- The wrapped data key (`dk_sec`) does not itself record which secret wrapped
  it — same shape for a PIN and a vault key — so telling `pin` from `vault`
  needed a marker (`common/src/data_key.rs`: kind byte + the first 8 bytes of
  SHA-256(dk_sec), read/written over `BlobStore` so the module's own
  power-cut model tests cover it). The digest binds the marker to the
  wrapper it describes: a marker that no longer matches — a cut between the
  wrap write and the marker write, a failed marker write, a secret changed on
  firmware that predates this marker, or any other re-wrap the marker missed
  — reports `encrypted` (sealed, kind unknown) rather than a guess.
  Deliberately never a `pin` fallback: only a `PIN_UNLOCK` guess counts
  towards the 5-failure wipe, so mislabelling an unattended vault board as
  PIN-protected would invite typed guesses into a counter it was never meant
  to arm. The board's own next successful unlock self-repairs a missing or
  wrong marker via `data_key::repair_secret_kind`: `PIN_UNLOCK`, `VAULT_UNLOCK`
  and the relay's 24136 operator vault delivery all resolve through
  `pin::try_unlock`, and the secret's length settles which kind it is (4-8
  digits vs 32 bytes) — at most one write, since an already-correct marker is
  left alone. `repair_secret_kind` takes the `Unlocked` proof only a
  successful unlock produces, so it cannot run ahead of one; a phone-slot
  unlock produces no such proof from a secret and never touches the marker.
  `try_unlock` also clears the PIN wipe counter as soon as the secret is
  proven correct, before migration or the marker repair (the two writes that
  can follow): a power cut during either can no longer catch the counter
  mid-way stale and leave an owner who just typed the right PIN one guess
  from a wipe. A guess is counted on flash before it is checked, so the one
  case left is the last guess allowed: the count already reads 5 while the
  PIN is stretched, and a power cut before that clear wipes the board at the
  next boot even when the PIN was right. The unlock screen's header reads
  LAST ATTEMPT for exactly that guess, above "Keep power on".

Security properties and honest residuals:

- Flash dump alone: ciphertext under a 256-bit key, unbruteforceable, unlike
  a short PIN. That holds for what NVS has deleted too once the scrub has
  run; a dump taken before it may still hold the plaintext written before
  sealing (see *Leftover bytes in NVS* below).
- Pi/browser compromise alone: a vault key that decrypts nothing the host
  possesses.
- A wrong vault key is a plain NACK and deliberately does **not** feed the
  PIN wipe counter (a buggy host must not be able to wipe the device).
- The relay announcement is **not** device-authenticated (every attesting key
  is locked). A fake announcement could phish a vault key from an inattentive
  operator — but exploiting it still requires the physical flash. Sapwood
  therefore never auto-sends; the operator taps, and only for a signer they
  know rebooted.
- Theft of device **and** host together is full compromise, and the host side
  is weaker than the design spec intended: heartwoodd stores the vault key as
  **plaintext hex** in `<data-dir>/vault.key` (mode 0600) and delivers it
  automatically at boot — the spec's Argon2id-encrypted keyfile with a
  Sapwood-typed passphrase is **not implemented**. So a Pi compromise alone
  already hands over one of the two halves; with flash access as well, the
  seeds collapse to nothing. The other host store is Sapwood's browser
  storage — same plaintext-at-rest posture. Until the keyfile design is
  built, protect the Pi's filesystem accordingly.
- Host RAM hygiene is best-effort, not guaranteed: heartwoodd scrubs master
  secrets and keystore buffers on drop/lock (`Zeroizing`), but vault-key
  handling is documented as callers' duty and one residual (`ConnectSlot.secret`,
  a plain `String` whose type is shared with the firmware in `common/`) is not
  scrubbed.
- Escrow: Sapwood offers the vault key for export at setup (password manager,
  safe), the analogue of writing down the recovery phrase. Losing every copy
  of the vault key with no PIN set means the seeds are unrecoverable by
  design — restore from the phrase.

Design spec: `docs/specs/2026-08-08-encrypted-at-rest-unlock-design.md`.

### Power cuts and NVS writes

A power cut during a write should leave each NVS key with its old value or
its new one. ESP-IDF v5.3.2's `nvs_set_blob` provides that by itself: it
writes the new copy in full, blob index last, and only then erases the old
one, and the next boot discards whichever copy is incomplete or superseded
(`components/nvs_flash/src/nvs_storage.cpp:269-452`,
`nvs_pagemanager.cpp:57-90`). esp-idf-svc 0.52.1's `EspNvs::set_blob`, which
every firmware blob write used to go through, erases the key first, so a cut
between the two left no value at all: a sealed board with no `dk_sec` (only
an enrolled phone or the phrase opens it), a seed gone from flash part-way
through migration, sealed notes stranded behind a freshly minted note key.
The firmware now writes every blob through `ReplaceBlob`
(`firmware/src/nvs.rs`), which calls `nvs_set_blob` with no erase in front
of it whenever there is room. The host store in `common/src/data_key.rs`
models both orders: its cut-point sweeps hold at every cut with the direct
replace and fail with the erase-first one.

The price is room: the new copy is written while the old one still holds its
entries, so a replace needs space for both, and asking ESP-IDF anyway is not
safe. When a v5.3.2 blob write over an existing key runs out of room part-way,
its cleanup erases chunk `ii` of each page it used rather than chunk
`chunkStart + ii` (`nvs_storage.cpp:363-368`, unchanged in the 6.0.1 tree);
every second replace of a key is written at the version-1 offset, so the
cleanup can erase a chunk of the old copy and leave the new chunks live to
spoil a later retry at boot. So `ReplaceBlob` reads `available_entries` (free
entries less the page NVS keeps back for garbage collection) and plans each
write first (`common/src/nvs_budget.rs`), counting an upper bound on the
entries the new copy needs. A first write, or a replace that fits, goes
straight to `nvs_set_blob`. A replace that does not fit follows the key:

| Key | Replace with no room for a second copy |
|-----|----------------------------------------|
| `dk_sec`, `mN_seed_enc`, `master_N_secret`, `at_rest_kind`, `root_secret` | Refused before ESP-IDF is asked; the old value stays and the caller reports storage full. All are at most 101 bytes (13 entries). A refusal fails a PIN or vault change or a migration step (retried at the next unlock); nothing loops at boot |
| `bridge_secret` | Refused the same way (32 bytes). Without it the USB paths gated on bridge authentication (NIP-44/04 decrypt, derive, persona removal and rename, recovery, identity metadata) would run with no `SESSION_AUTH` |
| `rzrec_N` (rendezvous-provision receipts) | Refused the same way. A lost receipt reopens its nonce; a refused one refuses the provision |
| `net_config`, `net_trial` | Refused the same way. Boot re-seeds `net_config` from the flash-time config partition only when that partition's CRC changes, and `ncfg_crc` survives, so a lost config brings a WiFi board up in USB mode and strands a remote one. A refused network change is safe: boot and the trial logic keep the active config |
| The note locker's namespace (`nk`, note records, `idx`, `cash`, `wraps`, `trust`) | Refused the same way. A note record is bearer money and the others find, open or de-duplicate it, so a locker storage error is better than a cut that loses one |
| `pin_fails` | Not a blob: a `u8` item. `nvs_set_u8` writes the new one-entry item before erasing the old (`nvs_storage.cpp:470-520`), so it needs a single free entry |
| Master-removal copies (seeds, tables and metadata shifted down a slot) | Erased first. The destination's old value is already copied or being removed, and the journal keeps the source until the copy lands, so a cut repeats the copy |
| Everything else: `connslots_N`, persona chunks and journals, `rm_journal`, `mgmt_nonce`, `mgmt_<operator>`, `net_last`, `dk_ph`, `ph_relays`, `pinned_rly`, avatars, labels | Erased first, then written, exactly as every write was before this change. With the key absent the write starts at version offset 0, where the cleanup is correct. An absent management challenge is minted afresh at the next request, and a replayed request still fails as stale |

A failed write is retried at once only for a value of at most 400 bytes,
which ESP-IDF always writes as one chunk. A larger value's failure cleanup
erases chunks through the page pointers it recorded as it wrote them
(`nvs_storage.cpp:326-333`, `:363-368`); garbage collection during the same
write can move such a page, leaving a chunk behind as a live stray that a
rewrite in the same boot would collide with, and boot would then drop the
key's index. So a key whose multi-chunk write failed is not written again
until a restart has run ESP-IDF's orphan cleanup (`nvs::write_blocked`).
For the same reason cached avatars are dropped before a pairing table or
network config is written, not after the write fails: when the write is
predicted, with them kept, to be refused or to lose the key after its
erase, or when dropping them lets it be rewritten in place instead of
erased first (`nvs_budget::evict_for_replace`). The prediction is a worst
case on both sides, so a write it calls refused or lost with the pictures
and without them is still tried with them gone: an erase that then needs
their room would otherwise lose the table. The exception is an
in-place-only rewrite of a stored key (the network config, the network
trial, a pairing table while a legacy credential is still to clear), which
`nvs::write_blob` refuses by the same bound before ESP-IDF is asked: it
drops them only when their room lets it go in place. A save predicted to land as it
is, in place or after its erase, keeps them, which is what #197 did not:
it dropped the avatar before every tight save, and a board with six
pairings lost its picture at the next change and could not take it back.
A rewrite that shrinks the table, such as a revocation, can still drop the
picture to go in place.

So the residuals are these:

- **Secrets are always power-safe**: a cut leaves the old or the new value.
  On a full board a change to them is refused rather than risked.
- **A large key on a full board is not**: a cut between the erase and the
  write loses that key, as it did before this change. For a pairing table
  that is every pairing of that identity; the pre-migration
  `master_N_conn` credential is removed before such an erase so absence
  cannot bring back a legacy pairing. For `dk_ph` it is every unlock phone.
  For a persona journal or `rm_journal` it is the transaction's record: a
  cut there after the shift has begun leaves a half-shifted identity or
  persona map with nothing for boot to resume.
- **Boot can still loop on a removal, as it could before.** The fallback
  removes the wedge where a journalled rewrite was refused for want of a
  second copy's room, but a shift whose new value is larger than the old
  one plus the free entries, or a first write in the shift that does not fit
  at all, still fails at every boot until the partition is erased.
- **A revocation is never rolled back.** Removing a pairing, a client key or
  an identity grant, or narrowing a slot's methods, kinds or auto-approval,
  is saved as a revocation. Live approve-once windows for a withdrawn
  identity are dropped before the save, and if the save fails every pending
  approval and window is withdrawn, as the old rollback did. RAM keeps the
  narrower table (written again by the next change to that identity, not in
  the same boot if a write failed part-way) instead of restoring the wider
  one, and the reply says what a restart would find: the old table (the
  revocation holds until then only), no table (every pairing of that
  identity gone), or, after a part-written table, either of those. When the
  old table is still on flash and was refused for lack of room (an in-place
  rewrite with no room for a second copy), the reply starts `storage_full:`
  and asks for room to be freed before the request is repeated. When the
  identity's pairings are quarantined, or its stored table cannot be read,
  nothing can save the revocation in that boot (a repeat would answer "not
  found"), so the reply asks for a restart first; a quarantined identity
  serves no pairing until then. Otherwise, with the old table still on
  flash, repeating the request saves it: a revocation
  that finds the pairing (or client key) already gone from RAM but still on
  flash writes the narrower table and answers as a revocation would, its
  credential fingerprint checked against the stored copy, instead of
  answering "not found" while the pairing returns at the next restart. A
  repeated identity withdrawal or narrowing saves the same way. Once a
  write has failed part-way the identity's pairings cannot change until a
  restart, so those replies, and any other slot-change reply for that
  identity, end by asking for one.
- **Growth is gated for hygiene.** A new pairing, a persona and an unlock
  phone are written only if afterwards the largest pairing table, phone
  record set or persona chunk can still be rewritten in place, plus a
  reserve for the small keys (`nvs::growth_allowed`). A pairing, persona
  or phone the gate would refuse drops the cached avatars first when that
  alone makes the room (`nvs::make_room_to_grow`), except a persona
  registered by a bundle press, whose pairing table was judged with the
  pictures counted and so may not spend them first. An avatar has its own
  gate (`nvs::avatar_allowed`), judged after its identity's name is
  written: it must leave room for a full-size network config rewrite
  (`nvs_budget::avatar_reserve`, 50 entries), every hot blob must still
  rewrite after its erase with that room to spare, and one that could be
  rewritten in place with no picture must still be with this one. The
  network config and trial never erase first and are not gated; a rewrite
  of either that would be refused drops the pictures first
  (`net_config_store`). Other writes are not
  gated, so this keeps boards off the fallback most of the time, not always.
  A refusal by the gate is reported as a full board, not a fault: the reply
  starts `storage_full:` for a pairing (USB NACK, management reply), a
  phone and an avatar (including the USB `SET_IDENTITY_META` NACK, which is
  otherwise empty), is the bare `storage_full` code from
  `heartwood_pair_wallet` (the wallet's other methods answer the same code),
  and `identity storage full` for a persona, as before. Freeing an unused pairing, persona or avatar helps; a
  `storage_unavailable:` reply is a write that failed.
- **The entry count is an upper bound derived from the v5.3.2 write path,
  not a proof.** If a direct write still runs out of room part-way, the
  cleanup defect above applies, and that key is blocked until a restart.
- **The PIN count is raised before a guess is checked**, so a cut once the
  board has judged a PIN cannot leave that guess uncounted. A cut during a
  right guess leaves it counted too: an owner who loses power mid-unlock on
  the fifth attempt finds the board wiped at the next boot. A count that
  cannot be raised, with the old one reading back intact, refuses the guess
  untried instead of wiping.
- **The PIN count moved key.** Earlier firmware kept it as a one-byte blob,
  `pin_attempts`; this firmware keeps a `u8`, `pin_fails`, and removes the
  blob once it has moved the count. For release notes: downgrading to
  earlier firmware shows a count of 0, since that firmware reads only the
  blob; upgrading again after a downgrade finds the `pin_fails` left behind
  (possibly 0) and prefers it, hiding any higher count the older firmware
  wrote to the blob meanwhile.
- **No write spans two keys.** A change spanning several keys relies on its
  own write order or journal, as each module documents.
- **The old bytes stay until the next scrub.** The superseded copy is
  marked erased, not overwritten. The scrub zeroes it at the next boot, or
  sooner after a revoke, an identity removal, a backup import or an at-rest
  change; until then it is readable in a raw flash dump (see *Leftover bytes
  in NVS*).

Splitting `connslots_N` into one key per pairing would shrink the largest
table rewrite from several KB to one pairing, so a full board would erase
far less on a fallback. It needs a migration and a new boot loader, and is
not built.

**Pairing tables are compact records.** `connslots_N` now holds a binary
record (`common/src/pairing_record.rs`) rather than JSON, about a sixth of
the size, under the same key. The decoder is strict: a bad CRC, a truncated
or extended record, a non-minimal varint, an unknown flag or method bit, a
repeated or out-of-range client-key index, a cap exceeded or any rule
`validate_slot_table` enforces refuses the whole table, which the loader then
treats as any unreadable table: the identity is quarantined and no default
pairing is made from `master_N_conn`. The first boot on this firmware
rewrites a JSON table as a record only in place, beside the JSON, after the
legacy credential is removed and the record has decoded back to the table in
RAM; it reads the record back and compares it again before it counts. A cut
at any point leaves the JSON or the record, never neither, and any failure
keeps serving the JSON and tries again at the next boot rather than
quarantining. A record that does not read back is replaced by the JSON
again; if that write also fails, the next boot reads whichever table is on
flash, and a record that is truly damaged quarantines the identity like any
unreadable table. No test covers that double failure. A table the boot
changes (the client-grants migration, or
removing an ambiguous client key) is still saved through the ordinary save
path, which quarantines if that save fails, as before.

No record is ever written while the pre-migration `master_N_conn`
credential is on flash. Beside a present table a save removes it first;
beside no table (the first save of a pairing rebuilt from it) the save keeps
it and writes JSON, as before the record, since removing it first would lose
both the pairing and the credential if the write failed; backup recovery
writes `[]` rather than the empty record while it stays, and writes it in
place only, never erased first: a power cut between an erase and the write
would leave no table beside the credential, and the next boot would rebuild
its auto-approving default pairing for a restore the owner was replacing.
With no room for the empty table beside the old one, recovery fails with the
old table untouched and the restore refuses, rolling back any identity
already restored (#316). The boot migration does not run while it cannot be
removed.

Downgrade to 0.18.0-beta.13 or later (`ce6bf30` on): that firmware reads a
record as a present table it cannot parse, so it quarantines that identity:
no pairing is served, and since only a proven-absent table lets it rebuild a
default pairing from `master_N_conn`, nothing is resurrected. This includes
the 7-byte empty record, which an emptied table or a backup recovery writes,
where that firmware's own `[]` loaded as no pairings: after a downgrade an
identity with no pairings is quarantined too. Being quarantined, the
identity's table is not rewritten either, so upgrading again brings every
pairing back. A backup file is unchanged (it is still JSON through
`slot_codec`) and restores on either firmware; after a downgrade, the backup
recovery path replaces the quarantined table (read from that code, not
bench-run).

Downgrade to 0.18.0-beta.12 or older: there is no quarantine. A table that
does not parse reads as absent, so the identity serves no pairings, and the
next pairing made there writes a new table over the record: the old pairings
are lost, and a backup is the way back. Absent also sends that firmware to
`master_N_conn` for a default, auto-approving pairing, but no record is ever
beside that credential (above), so nothing is rebuilt and no authority is
gained. OTA has no version floor, so nothing stops such a downgrade.

**The cap of 32 pairings per identity** (phase C, 2026-12-04). Every
release up to 0.18.0-beta.43 holds 16. What a downgrade does to an identity
holding more than 16 pairings, or any at index 16 or more, depends on the
release:

- A release that reads the compact record (up to beta.43) refuses such a
  table, the record's `TooManySlots` and `SlotIndex`, and for a table still
  stored as JSON, the extended reader's index check and
  `validate_slot_table`. It quarantines the identity: no pairing is served
  and nothing is rebuilt from `master_N_conn`. Pinned in
  `firmware_policy_host_tests.rs` against a hand copy of that rule.
- A release from beta.13 that predates the record reads it as a table it
  cannot parse and quarantines the identity the same way (above).
- beta.12 and older read it as no table (above): nothing is rebuilt, since
  no record is ever written beside the credential, but the next pairing made
  there writes a new table over it and the old pairings are lost.

A quarantined table is not rewritten, so the pairings return on re-upgrade,
unless a backup is restored on the old firmware first. Restoring a backup
that firmware can read empties the quarantined table after the hold
(`recover_pairings_for_backup_restore`) and writes the backup's pairings in
its place, so every pairing past the 16 is gone for good. A table of at most
16 slots at indices below 16 is the same version 1 record and reads on any
release that knows the record. Revoking down to 16 pairings is not enough
while one holds index 16 or more, since a new pairing takes the lowest free
index. A backup holding a pairing at index 16 or more is refused by a cap-16
release as unreadable (code 1), because every exported slot is in the
extended shape whose reader refuses the index (read from that import code;
the test pins the shape and the old rule, nothing runs the old parser); on
this firmware a backup past 32 for one identity is refused as code 3.
heartwoodd before the change fails a Soft-mode unlock whole on a keyfile
slot at index 16 or more. Not bench-run.

**Slot labels are capped at 64 bytes** (the same change), at a character
boundary, where a pairing is made or renamed: refused where the owner or the
operator typed it (`create_client`, `update_client`, the USB slot frames,
Soft mode), cut where an app named itself (`nostrconnect`, `connect`
metadata). A stored label of any length still loads, lists, exports and
imports and is never rewritten, so a list page may still be large on a board
that holds one.

Paging `list_clients` (the same change) widens nothing: a page is built from
the table of the identity the request is routed to, behind the same
operator gate as the whole list, and its only parameter, `from`, is a slot
index, not an identity.

### Leftover bytes in NVS

ESP-IDF NVS never wipes a deleted or replaced value in place. Deleting a key
flips two state bits per 32-byte entry in the page's state bitmap
(`components/nvs_flash/src/nvs_page.cpp:371-438`, `:788-834` in v5.3.2); the
entry's bytes stay until garbage collection erases the whole sector, which
happens only when free pages run low and cannot be steered. ESP-IDF provides
no scrub option or API. Without a scrub, a flash dump can hold:

- the plaintext seed written when each identity was added, since identities
  can only be added with encryption off and sealing then deletes the
  plaintext key (a restore onto an erased board writes it first as well);
- an unlock phone's record after it is revoked, which the stolen phone's
  slot secret opens, yielding the data key;
- a revoked pairing's slot secret, in the pairing table it was removed from;
- any earlier wrapper, note record or setting that was later replaced.

The firmware closes this with a scrub (`common/src/nvs_scrub.rs`, flash glue
in `firmware/src/nvs_scrub.rs`): one pass over the raw NVS partition that
programs to zero every entry the bitmap marks erased.

**When it runs.** At every boot, after the journal recoveries and boot-time
config reads and before any unlock or WiFi, so a locked board runs it too and a
pass a power cut stopped is finished. Straight after `revoke_unlock_phone`
(USB 0x64 and the relay), `revoke_client`, `heartwood_link_revoke` and
`remove_authorized_pubkey` (relay), and `CONNSLOT_REVOKE` (USB 0x46), after an identity is removed
(`PROVISION_REMOVE`), after a backup import completes, after a PIN or vault
key is set, changed or cleared, after a seed migration at unlock, and after
every note-locker sealing sync. Anything else deleted (a network change, a
rotated management challenge, a withdrawn identity approval, a removed persona)
is zeroed by the next of these, at the latest the next boot.

**What it removes.** The 32 data bytes of each erased entry, in every
namespace (ESP-IDF's own `phy` included), on every page NVS holds as ACTIVE
or FULL with a valid header CRC and the current format. Nothing else is
touched: not a page header, not the bitmap, not an unwritten or live entry.

**What it does not remove.**

- **A dump taken before the scrub ran.** It keeps whatever it caught. If the
  board's flash may have been read while a lost phone was enrolled, or before
  sealing, treat the identities on it as exposed.
- **The live values**, sealed or not. A board without a PIN or vault key
  still has its seeds in plaintext; the scrub removes old copies, not the
  current one.
- **Anything between a change and the next pass.** A value replaced by a
  change that does not trigger a pass (above) stays readable until the next
  one.
- **Pages it cannot fully parse**, skipped whole and counted in
  `pages_skipped`: CORRUPT pages (ESP-IDF keeps them "for diagnostics" until it
  needs a free page, `nvs_page.hpp:65-68`), a FREEING page (mid garbage
  collection; ESP-IDF finishes or restarts the copy at the next boot,
  `nvs_pagemanager.cpp:92-125`, and the pass after that sees the result), a
  bad header CRC, another format version, or an uninitialised header over
  bytes that are not blank. Their residue stays until ESP-IDF erases them.
- **A few erased entries it leaves on purpose**, counted and reported as
  incomplete: on an ACTIVE page, erased entries after the first never-written
  one (ESP-IDF's half-written-entry check at load reads those by position,
  `nvs_page.cpp:559-608`, and a zeroed first word would change how far it
  reads; a normally written page has none); erased entries inside the span of
  an item whose erase a power cut interrupted (ESP-IDF drops the item at the
  next boot, `:665-683`, and the next pass zeroes them); and ILLEGAL entries,
  which only an inconsistent flash shows.
- **Anything outside NVS**: the web flasher's `config` partition (the
  network config it was flashed with, WiFi password in plaintext, until a
  factory reset erases it), `phy_init`, `otadata`, the app image, and RAM.

**Why NVS cannot notice.** ESP-IDF never reads an erased entry's data. Load
skips erased entries on ACTIVE pages (`nvs_page.cpp:624-627`) and reads only
written ones on FULL and FREEING pages (`:712-719`); lookups skip anything
not written (`:898-906`); garbage collection copies only written entries
(`:481-490`). It keeps no copy of entry data in RAM, only the bitmap, hash
list and counters, none of which change. The one load step that reads by
position is the half-written check above, which is why those entries are
left. The scrub mirrors ESP-IDF's header checks (`nvs_types.cpp:43-150`) and
is tested against an image ESP-IDF's own `nvs_partition_gen.py` wrote.

**Power cuts.** Each write programs zeros into one entry NVS already ignores,
so a cut at any point, mid-write included, leaves NVS reading exactly what it
read before; the next pass finishes. An entry already zero costs no write, so
a pass over a clean partition only reads. The host tests cut the write
sequence at every point (nothing written, half the bytes, a scattered subset
of bits) and check that what ESP-IDF would load is unchanged and that the
next pass converges.

**Flash.** NOR programming only clears bits, which is all this needs. NVS
itself reprograms already-written words the same way: the bitmap word on
every state change (`nvs_page.cpp:788-834`) and the page state word
(`:836-846`). `esp_partition_write` on this unencrypted partition is
`esp_flash_write` (`esp_partition/partition_target.c:77-78`), a page program
with no erase; a 32-byte write at a 32-byte boundary is one program of those
bytes (`spi_flash/spi_flash_chip_generic.c:279-300`,
`memspi_host_driver.c:209-231`). The boards use quad SPI flash in DIO mode
(`CONFIG_ESPTOOLPY_FLASHMODE_DIO`, octal flash off); the S3's flash ECC mode
is an octal-flash eFuse option, off by default, and this project burns no
eFuses. Each pass reads the entry back and counts a write that does not read
as zero in `failed`.

**Other writers.** The scrub bypasses ESP-IDF's NVS lock, so nothing else may
write NVS during a pass. Every firmware NVS write and every pass run on the
main task; the only other thread, the button sampler, never touches NVS. WiFi
is created with no NVS partition (`EspWifi::new(.., None)`, which esp-idf-svc
0.52.1 turns into `nvs_enable = 0`, `src/wifi.rs:477`, `:566`). The one
ESP-IDF writer that would remain is PHY calibration, which by default stores
to the `phy` namespace inside the first `esp_phy_enable` of a boot whenever
the stored data is missing or bad (`esp_phy/src/phy_init.c:252-254`,
`:859-880`), from inside the closed WiFi driver while WiFi starts, so
possibly after `BlockingWifi::start` has returned. The firmware builds with
`CONFIG_ESP_PHY_CALIBRATION_AND_DATA_STORAGE=n` (`firmware/sdkconfig.defaults`,
under every board), which compiles that path out: the PHY runs a full
calibration once per boot (`:881-883`), about 100 ms longer than the partial
one it replaces, and never touches NVS. Boards that stored calibration under
earlier firmware keep those `phy` keys as live entries nothing reads any
more (about 2 KB); harmless, and a factory wipe clears them.

As a backstop, before each write the scrub re-reads the page's header and
bitmap and checks that the 32-byte header is byte-for-byte the one it
planned against and that the target entry is still ERASED
(`still_erased`); it does not compare the rest of the bitmap. That is
enough because ERASED is terminal (state bits only go from 1 to 0, so an
ERASED entry stays ERASED until its sector is erased), and a sector can only
be erased and reused by rewriting its header, with a strictly higher
sequence number (`nvs_pagemanager.cpp:198-215`, `nvs_page.cpp:767-786`). A
failed check stops that page for the pass. It is a check, not a lock: a
writer between the check and the write would not be seen, which is why no
other writer may run.

**On the wire.** `get_status.capabilities` carries `nvs_scrub_v1`. The
`revoke_unlock_phone` answer (USB and relay) gains
`"scrub": {"zeroed": n, "pages_skipped": n, "complete": bool}`; the relay
`revoke_client` answer gains the same, to the device operator only, since a
pass covers every identity's entries. `FIRMWARE_INFO` reports the last pass
this boot as `nvs_scrub` in the same shape (it answers any USB host, which
could read the flash anyway). `CONNSLOT_REVOKE` still answers `ok`. Counts
only: nothing names a key, a phone or an identity.

### Adding an unlock phone

An enrolled phone holds a slot secret that, with the board's flash, releases
the data key after any restart, so adding one adds a persistent unlocker. It
is always a press on the board, whichever way the request arrives:

- **Cable:** `PHONE_UNLOCK_CMD` (0x64) `{"op":"enrol"}`, bridge-authenticated,
  with a blocking card (45 s, like the relay's).
- **Relay:** `enrol_unlock_phone` on the kind-24134 management channel. Device
  operator only: a per-identity delegate is refused before anything else is
  looked at, and a NIP-46 client has no route to management at all. The
  request spends the durable one-time mutation challenge before the card goes
  up, so a replay (live, or after a restart) raises no card. The card is held
  on the deferred-approval queue (#64): 45 s on screen (every other card
  has 30 s; the words need time to be read and compared), at most 90 s
  waiting behind other cards, one enrolment at a time, RAM only. The relay
  card does not block the relay loop. The cable card does, for up to about
  55 s with its wait for the approving button to come up, which passes the
  loop's 50 s silence limit, so a cable frame that holds the loop credits
  every relay session's silence clock (`silence_from`) without pretending
  anything was heard: the liveness judged at a relay enrolment's press is
  still what was really heard.
- **What the owner checks:** both cards lead with the request code, five
  words of spoken-token's 2048-word list from the phone's one-off enrolment
  key P (`deriveToken(P, 'heartwood-unlock:enrol-request', 0, {format:
  'words', count: 5})`, 55 bits), and the owner holds only if the PHONE, which
  made P, shows the same five words (Cambium support pending). A browser may
  show them too, but only as a convenience: whoever relays the request can
  replace P, and the words in the browser with it. So that the comparison is
  actually made, the card shows the words large enough to read at arm's
  length on the 128x64 OLED: two a page with their place numbers and a
  "1-2 of 5" marker, stepping every 4 s on its own (bench, 2026-09-25: the
  old card's five words, two to a line in 6 px letters, could only be read
  from a photograph, by which time the card had gone). Paging brings its own
  risk, an owner holding after page 1 having seen two words, 22 bits, which a
  compromised browser grinds in moments. So neither card can be approved
  until every page has actually been on screen for its full 4 s dwell and
  12 s have passed: the pages turn on what the firmware drew, not on the
  clock, so a loop held up by a stalling relay (a redial, a rejoin) cannot
  let the gate open with words 3 to 5 never shown; the page on screen simply
  stays up longer. Time under another screen does not count either: every
  panel flush moves a draw counter on, and when the card finds it has been
  drawn over (a signing confirmation, an OTA chunk) it draws itself again at
  once and the page starts its dwell afresh, so a stream of overdraws only
  makes the card expire. What the counter cannot see is the panel itself:
  the dwell assumes the glass shows what was last flushed. Until then the hint reads "compare all 5 words" and no hold that
  STARTS then ever counts, however long it runs; a short press does
  nothing, so it cannot decline and spend the phone's code (B/NO on a
  T-Display still cancels). The cable and relay cards share the rule
  (`phone_unlock::EnrolGate`, host-tested). A card whose pages could not all
  be shown in its 45 s expires and adds nothing; the window is not extended,
  since expiry is the safe failure and the owner starts again.
- **One button, one decision:** in WiFi mode, while a relay card (or a result
  younger than 20 s) is up, every cable frame that may raise a card of its
  own is refused "approval on screen" (`phone_unlock::cable_frame_claim`,
  checked by ui-preview against every cable arm that can reach the button).
  Otherwise a compromised host could send one while the owner hesitates over
  a relay enrolment, and the hold that answers the cable card, latched by
  the button sampler with its full length, would then read as the relay
  card's approval. As a second line, a cable frame that held the loop 2 s or
  more disarms the front relay card and clears the latched press, and every
  card, relay or cable (the enrol card after its gate too), arms only once
  the button has been seen up with it on screen.
- **Recovery is never locked out:** anyone can keep a relay card up (a
  RECEIVE card returns for every wrap published to the board), so the
  owner's recovery commands over the cable, `PATCH_NET_CONFIG`,
  `OTA_BEGIN`, `FACTORY_RESET`, and `SET_NET_CONFIG` while it keeps the
  stored operator, take the screen over instead of being refused. Only a
  frame that will actually raise its card does so: the takeover runs
  straight before the card, after the handler's own checks (the config
  parses and validates, the patch's revision is current, the image's
  release signature verifies and it fits a spare slot), so a garbage or
  refused frame, however often a host sends one, cancels nothing. Every
  relay card is then answered Expired (with the reply an expiry always
  sends) and the latched press is cleared; a held result stays, and is
  drawn again after the recovery card, so a "revoke id N" is not lost to
  one. The cable card arms only after the button has been seen up, so a
  hold begun for a relay card cannot answer it. What remains: the checks
  stop garbage, not a host. Any USB host, with no bridge secret, can pass
  them with all four frames: `FACTORY_RESET` (checks nothing), an
  `OTA_BEGIN` carrying any published release's signature, and, since
  `GET_NET_CONFIG` answers any USB host in WiFi mode with the revision and
  `op_mgmt`, a `PATCH_NET_CONFIG` restating the config at the current
  `base_revision` and a `SET_NET_CONFIG` that copies `op_mgmt`. Each
  expires every relay card and raises a card the owner must deny or let
  run out; a hostile charger or hub re-sending one every 45 s blocks relay
  approvals for as long as it is plugged in. That is within the model: USB
  is physical access, the same access that can already factory-reset the
  board, and unplugging it ends it. It cannot approve anything. A
  `SET_NET_CONFIG` whose `op_mgmt` differs from the stored one hands relay
  management to another key (or to none), which is no recovery: it is an
  ordinary card, refused under a relay card, and its card says so in every
  mode ("Replace operator?" with the new key's first 8 hex digits, as the
  `SET_OPERATOR` card says it, "New operator?" where there was none, or
  "Remove operator?", where a plain network change reads "Set network
  config?"). With no relay card up, one whose `op_mgmt` is not empty and
  not a 64 hex digit x-only public key is refused "invalid config" before
  any card; under a relay card it reads as a removal and is refused
  "approval on screen". The other card-raising frames
  (identity, PIN, vault, operator, slots, backups, NIP-46) stay refused:
  none is needed to get a board back. And a relay card no longer outlives
  a WiFi outage: the loop's WiFi-down waits tick it with no session, so it
  still expires on time. An approval made then waits in the #82 outbox for
  only 60 s (`held_reply::HELD_REPLY_TTL_SECS`) and is dropped if no
  session takes it by then; a dependant persona's action is not done at
  all with no session (its C5 audit rail must leave down a live socket),
  and the card says "Offline / Nothing was done" rather than APPROVED. A
  card whose window has passed never keeps the cable refused.
- **The real bound:** a compromised browser holds P from the moment the owner
  pastes the phone's code, before it sends anything, so it can grind a key of
  its own whose five words match for as long as the owner is willing to wait
  for a card. Each try is a key generation and an HMAC: 55 bits is about
  3.6e16 tries, weeks on one GPU and hours on a large rented rack, against an
  owner who waits minutes. (Four words, 44 bits, was about half an hour on one
  GPU.) A table built in advance does not help, since P is fresh each time.
  The label is printable ASCII only, quoted, and drawn on a line of its own
  (`ADD "<label>"?`), never beside a word; every line of the card keeps clear
  of the button tags.
- **What the check code does, and does not do:** after the press the board
  shows PHONE ADDED with the check code (from its one-off hand-off key E) and
  "else revoke N", until a press (at most 5 minutes). For its first 20 s it
  holds the screen: a relay card waits behind it, and in WiFi mode a cable
  command that would put up its own card is refused "approval on screen"
  (refused, not queued; the host retries). The USB-bridged loop refuses
  nothing: its host waits on every frame, and the result is drawn again
  after each. After that a queued relay card takes over and
  the result is gone, while a cable command runs over the top of it and the
  result is drawn again afterwards. The phone and Sapwood show the same
  code. It confirms
  delivery and catches mix-ups (a stale or crossed hand-off, a phone that
  never received one); it does NOT prove the board sent the hand-off the
  phone holds. The hand-off is sealed from an unauthenticated one-off key, so
  whoever has already swapped P for a key of their own can grind 24 bits for
  an E' whose check code matches. The five words are the only defence
  against a swap. "Else revoke N" stays: a phone that never shows the check
  code never got its hand-off, and record N is revoked.
- **Parked follow-up (not built): an authenticated hand-off.** The board
  would sign (E, P) with its paired identity, so the phone could verify the
  hand-off came from the board it paired with, and a swap after the words
  would be caught on the phone too.
- **Only while unlocked:** a locked board serves no management at all, and
  the board is checked again at the press (the operator is still the device
  operator, a configured relay has been heard from within the ping interval
  plus 10 s, a data key, relays, fewer than 16 phones), and the record is
  written only
  once the answer carrying the hand-off is known to fit the heap. Nothing is
  written before the press, so a card that is declined, expires or is lost to
  a restart leaves no record; the phone's enrolment key is spent either way
  and the phone starts again.
- **Nothing new on the wire:** the request and answer are the existing
  operator ⇄ identity 24134 exchange (NIP-44, the label and P only inside
  it); the hand-off Sapwood passes to the phone is byte-for-byte the cable's.
  Residual: a relay that sees both the operator's traffic and the phone's
  one-off rendezvous subscription can link that enrolment to the phone's IP
  address at that moment, which is weaker than the stable link Cambium's own
  NIP-46 pairing already makes.
- **Rollout:** this firmware must ship only together with the Cambium
  release that shows the five words (and keeps its labels to printable ASCII,
  which the board now requires on the cable too) and the Sapwood release that
  tells the owner to compare the board with the phone. Shipped alone, owners
  have nothing trustworthy to compare the card with.
- **Residual: a lost answer.** The record is written before the answer is
  published (a phone is never handed a secret the board did not keep). The
  answer is offered to every configured relay session; if none that counted
  as live at the press (heard from within the ping interval plus 10 s) takes
  it, the board says "Not sent / revoke id N" instead of PHONE ADDED and logs
  the id.
  Such a record's secret left nowhere: it unlocks nothing and is removed with
  a revoke. A relay can still accept the answer and lose it, which only the
  phone never receiving a hand-off shows.

## What the design already gets right

- Seed generated on-device from a **guaranteed hardware entropy source**
  (`fill_random_strong` brackets the draw with `bootloader_random_enable`), never
  leaves the device, shown once on the OLED.
- Remote management is **operator-authenticated** with a **one-time mutation
  challenge rotated durably before dispatch** and a bounded RAM request-id set
  for duplicate delivery across live relays.
- Reusable client indices are bound to a non-secret credential fingerprint for
  every approve/update/revoke/URI action. Slot authority writes use exact
  read-back plus durable compensation of the complete prior snapshot, except
  that a revocation is never compensated back to the wider table. This
  recovery model relies on one NVS key being wholly old or wholly new after
  power loss; on a full board a pairing table can instead be absent after a
  cut. See "Power cuts and NVS writes".
- New v2 clients have an **atomic, strict method + event-kind ceiling**; legacy
  slots retain their button-fallback behavior for compatibility.
- Remote WiFi changes are **staged, revision-bound, one-shot, and rollback-safe**;
  commit must arrive through a candidate primary relay.
- Signing is **policy-gated**, with authority coming from physical presence or
  an explicit operator-installed policy.
- OTA is **USB-only + physical-button**; remote OTA is not implemented.
- The web manager makes **no third-party requests**, ships a strict **CSP**, and
  holds only the operator key — never the seed.

## Known limits (accepted)

- **One device operator; per-identity delegates:** the device-wide `op_mgmt`
  pubkey is the management root. Any identity can additionally be delegated to
  its own operator via `set_identity_operator` — device-operator only,
  challenge-protected like every mutation, applied at restart. A delegate is
  confined to its one identity: it manages that identity's clients, policies
  and metadata, but cannot add identities, delegate further, read device-wide
  state (network configuration, audit ring, relay topology, storage
  inventory), or even enumerate the owner's other identities. The delegation
  is stored per slot and travels/clears with the slot bundle on removal, so a
  slot shift can never bind a stale delegate to a different identity. Two
  residuals: Sapwood's phone handoff still copies the device-operator
  credential rather than enrolling an independently revocable delegate, and
  browsers may reuse one operator across several signers, increasing its
  compromise blast radius. Replacing the device operator itself remains a
  trusted-USB, physical-hold operation.
- **Bounded duplicate history; no freshness window:** the RAM-only request-id
  set is bounded (`SEEN_MAX = 64`) and resets on reboot. An old `mgmt_seen`
  NVS blob from earlier firmware is ignored. An evicted read may be processed
  again, but reads cannot consume or mutate authority. An evicted or
  post-reboot mutation still carries its already-used NVS challenge and is
  rejected. Keeping polled read ids out of NVS avoids roughly 43,200
  writes/day from a manager open at a four-second poll interval. NIP-46 client
  requests ride a separate 64-entry RAM ring with the same eviction/reset
  properties, and **no `created_at` freshness window is enforced on any
  inbound path** (firmware relay side, or heartwoodd, which likewise ignores
  `created_at` and will re-process a redelivered request). What a replayed,
  previously valid request can therefore achieve, per method class:
  **mutations** (slot, policy, network, operator writes) — nothing; they carry
  the durable one-time challenge and are rejected as stale after first use,
  across reboots and evictions. **`sign_event`** — a fresh signature on the
  identical, already-public event (relays dedupe the shared id); the owner
  authorised that exact event once already. **encrypt/decrypt** — the response
  re-seals to the original client's pubkey, so a replaying attacker without
  that client's key reads nothing new. **Button-gated methods** — one captured
  request can re-arm a 30 s prompt: an availability nuisance bounded by the
  physical button, never an approval. **Management reads** — redacted state
  only, and only inside the authenticated operator channel. This is accepted
  deliberately: a `created_at` window would break legitimate clients with
  skewed clocks, while the durable challenge already anchors every mutation.
- **No rate limiting:** the April design's 60 req/60 s per-client counter
  was never consulted in dispatch, and was removed on 2026-12-04 with its
  session fields (`policy.rs`), so a session holds only a switched persona
  and a recency stamp. Abuse is bounded instead by policy gating (unknown
  clients are button-only), the unbound-peer denial set, and the bounded
  approval machinery. A rate limit would be new work, documented here so
  the gap is honest.
- **PIN KDF cost scales per identity:** unlocking pays the PBKDF2-HMAC-SHA256
  cost (100k rounds) once per sealed master — about 26 s for three identities
  on current hardware (HARDWARE-TEST-CHECKLIST), so boot unlock allows 60 s.
  The per-guess cost is the point (every offline brute-force attempt pays it),
  but it bounds how many identities a PIN user will tolerate; the vault-key
  path pays no per-identity human-secret cost for the same at-rest protection.
- **Bridge-secret rotation is physical:** the USB pairing secret can only be
  set or replaced while no session is authenticated, under the physical hold
  (Sapwood surfaces this as "replace pairing"). There is no remote rotation —
  the bridge secret never transits the relay path — so a leaked pairing is
  revoked on the device, not over the wire.
- **Backups carry slot + bridge secrets (never seeds).** `BACKUP_EXPORT` and
  `BACKUP_IMPORT` both require an authenticated bridge session and a physical
  hold. Import never restores authority as-is: every slot is re-validated
  against the management policy validator, `signing_approved`/`sign_event` and
  kind ceilings are stripped (each slot re-earns signing physically or from
  operator policy), and a carried bridge secret installs only under its own
  distinct hold. The export file remains a plaintext secrets dump by design —
  protect it accordingly.
- **The board's backup is plaintext over USB; the file's encryption is the
  host's.** The board sends and receives the backup as plain JSON records,
  slot secrets and the bridge secret included, over the cable to a
  bridge-authenticated host after a hold, and never over a relay. Sapwood and
  heartwoodd seal it (Argon2id and XChaCha20-Poly1305, the v1 file) and open
  it; the board never holds the passphrase or the key, so it cannot
  authenticate the file itself. This is the "USB is physical" model, as for
  SESSION_AUTH, which sends the bridge secret itself. Sealing on the board is
  a separate design (`docs/2026-12-04-chunked-backup-design.md`, option S3).
- **The streamed backup (frames 0x68 to 0x6E) keeps every gate of the one
  frame.** Every frame needs the authenticated bridge session; the export
  card's hold, and the RESTORE card's at COMMIT, approve what the board
  measured before showing them. An export session serves a chunk only while
  the whole stream still counts and hashes to the manifest the card covered,
  under a random 8-byte session id that ends on completion, a new backup
  request, a restart, 30 s without progress (a further chunk served or
  staged; a chunk asked for or sent again, from the wrong place or empty, is
  answered but is not progress) or 3 minutes after it opened, however it is
  going: an open session holds off the WiFi loop's second relay and its
  return home, and anyone who can publish can keep a relay card up, so no
  one session outlives 3 minutes. A bridge-authenticated USB host can still
  open a fresh session, with no card, as often as it likes, and so keep the
  hold-off going: that is within "USB is physical" and not capped. A COMMIT
  the WiFi loop refuses because
  a relay card holds the screen keeps the staging for the host's next one,
  within those 3 minutes. An import is staged in RAM only: nothing is
  written before COMMIT and its hold, and a short, long, reordered, spliced,
  replayed or abandoned stream (the declared records, bytes and SHA-256 are
  checked at COMMIT, the record cursor is sequential and bound to the
  session) is refused with the board unchanged, as is a stream the heap
  cannot stage (code 11). Each record's parse is bounded as well as its heap
  check: a pairing's lists are read to at most four times their caps and the
  lenient inventory fields without building a JSON tree, so no record can
  cost the parse more than about twice its own size, and the board asks for
  one contiguous block of that before parsing it. A one-frame file keeps at
  most 32 pairings per identity and 32 identities while it is read. Staged pairings' secrets are
  wiped when the staging is dropped unused. The import then runs the one
  frame's own code (`backup::plan_restore` and the apply with rollback across
  identities): every slot through `sanitise_imported_slot` as it arrives, the
  32-slot cap per identity, grant migration, duplicate identities refused,
  signing stripped, the bridge secret under its own hold, the note inventory
  looked at and dropped. Note secrets are never in a backup, streamed or not.
- **No restore changes a pairing without the RESTORE card, on either path.**
  The card is shown whenever the restore writes a pairing or empties an
  identity, and says which: a matched identity the backup holds no pairings
  for is emptied when the board holds pairings for it or cannot read its
  table (quarantined; the restore's recovery erases it). A restore with no
  card writes no table at all. A `bridge_secret` that is not 64 hex digits is
  treated as none, so a file carrying only such a secret has nothing to
  restore; a good one still installs only under its own hold.
- **A backup carries the persona registry (stream version 2, from
  2026-12-04).** A board listing `backup_personas_v1` exports every
  identity's personas, each with its purpose, index, label and pubkey: a
  durable copy, under the file's passphrase, of which personas an identity
  holds, whether paired or not. That linkage is not new to anyone who
  sees the plaintext: PROVISION_LIST already answers any USB host, locked
  or not, with every persona's npub, owning identity and label, and the
  pairings already name bound personas' keys. The plaintext goes only where
  the slot secrets and the bridge secret already go (the host doing the
  backup, and the cable, under "USB is physical"); nothing is published,
  and the board still never signs a persona in to a relay. The file never
  holds a derived private key, nor the master secret the purposes need. A
  restore never trusts the file's keys, and the check is not a free
  oracle: before the card the board looks only at counts and at which keys
  it already serves (PROVISION_LIST's answer anyway), raises the RESTORE
  card on the declared additions, and only after the owner's hold
  re-derives every carried persona under its own identity, in that
  identity's mode (one tree root per identity, zeroised), refusing the
  whole restore (code 12) with nothing written if one does not match or
  the identity is locked. Run before the card, as first built, any USB
  host could have learnt with no press whether an arbitrary key was a
  persona of this board's identity, including a persona the registry no
  longer lists; moved after the hold on 2026-12-04. The board adds only
  the personas it does not already hold (its own labels stand). The
  additions are written past the registry count and committed by one
  count write before any pairing table; a failed table write puts the
  count back, unless the tables' own rollback also failed (code 9), when
  the personas stay so that a restored table on flash is not left deaf.
  A restore with no card adds nothing and derives nothing. A per-identity
  delegate's `get_status` does not list the backup capabilities. The
  one-frame paths carry no personas, as before.
- **Legacy NIP-04 is a decryption oracle for weak crypto.** Permitting the
  legacy `nip04_decrypt` method in a slot policy makes the device a decryption
  oracle for AES-256-CBC — unauthenticated legacy encryption — so prefer the
  NIP-44 methods in policies wherever the client supports them.
- **No Anti-Exfil-style nonce commitment.** A *weak or dead* RNG cannot weaken
  signatures: BIP-340 derives the nonce from the secret key and message, and
  `aux_rand` (drawn via `fill_random`, `firmware/src/sign.rs`) can only add
  entropy, never replace it. What synthetic nonces do NOT stop is *malicious
  signed firmware* grinding its `aux_rand` choice to leak seed bits through the
  signatures themselves — the covert channel Blockstream Jade closes with its
  sign-to-contract Anti-Exfil protocol. Closing it needs the host to commit
  randomness into the nonce, which NIP-46 has no method for; today the defence
  is the signed, CI-built release chain plus deliberate rollback capability.
  The protocol to close it is specified in
  [`docs/nip-nonce-commitment.md`](nip-nonce-commitment.md) (published as a
  draft community NIP, kind 30817, identifier `nip-nonce-commitment`);
  the firmware implementation is future work.
