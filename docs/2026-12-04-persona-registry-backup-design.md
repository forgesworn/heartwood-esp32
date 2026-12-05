# Persona registry in backups (design, 2026-12-04)

Status: BUILT 2026-12-04, NOT YET BENCH-RUN (checklist section 51). The
owner's decisions are under "Decisions (owner, 2026-12-04)" after section
4; what was built, and where it differs from sections 1 to 6, is section
7. Sections 1 to 6 are the design as reviewed and are left as written.
It follows the chunked backup
(`docs/2026-12-04-chunked-backup-design.md`, #325, beta.45), whose owner
decision 6 reads "the persona registry joins the backup as a follow-up, as
another record type in the same stream". The stream reserved the tag
(`backup_stream::TAG_PERSONAS_RESERVED`, `b'P'`). Figures marked "measured"
come from `common/tests/persona_backup_memory.rs`, which models the design
with the real registry codec, derivation and record framing; it is not a
measurement of built code. Everything marked "estimate" is reasoning.

## 1. What breaks today

The registry is what makes a persona a served identity. A backup restores a
master's pairings but not the registry, so after a restore onto a wiped and
re-provisioned board the personas are not lost as keys (they re-derive) but
are no longer served. From the code:

- **What an entry holds.** `persona_pack::PackedPersona`
  (`common/src/persona_pack.rs:40-47`): `master_slot` (a board-local slot
  number), `index` (u32), `pubkey` (32 bytes), `purpose` (the derivation
  input, 1 to 128 bytes) and an optional `name` (a label, at most 64 bytes).
  No secret. The key is `derive(root(master, mode), purpose, index)`
  (`firmware/src/nip46_handler.rs:773-800`). For `heartwood_derive_persona`
  the purpose is `nostr:persona:<name>`, so the persona's name is part of
  the derivation input; a rename changes only the label
  (`nip46_handler.rs:2433-2456`). `heartwood_derive` registers any purpose
  (`nip46_handler.rs:2191-2235`). One global list in shared chunks of 16
  (`pc0` to `pc3`, `pcnt`), not one per master; caps 32 (Heltec) and 64
  (T-Display) (`firmware/src/personas.rs:45-48`).
- **A persona-addressed pairing goes deaf.** The relay subscription's NIP-46
  `#p` list is the masters plus every registry entry (`firmware/src/relay.rs:2542`),
  so a request to a persona the registry lacks is never delivered. If one
  arrives anyway it is ignored (`relay.rs:8687`, "EVENT not addressed to a
  known identity"), and on the cable it is NACKed (`firmware/src/transport.rs:162`).
  This covers every pairing whose bunker URI names a persona, for example
  a D2 persona-addressed mint (`relay.rs:10430-10455`).
- **It cannot be re-minted either.** `create_client_v2` with
  `params.identity` refuses a persona the registry lacks, "identity not
  served by this master" (`relay.rs:9620`).
- **Guardian flows follow.** A guardian-denied park finds its persona
  through the registry to sign its reply (`relay.rs:6165-6178`), and the C5
  child wrap keys off `bound_identity` (`relay.rs:5907`), which survives;
  but neither runs when no request for the persona arrives.
- **A master-addressed client with an explicit context still works.** A
  request carrying `heartwood: {purpose, index}` derives on the fly
  (`nip46_handler.rs:2840-2853`) and is gated as today; only the card's
  label falls back from the persona's name to its purpose tail
  (`identity_label_for`, `nip46_handler.rs:2942`).
- **Identity grants do not survive a restore in any case.** Every imported
  slot passes `sanitise_imported_slot`, which clears approved identities and
  the grant snapshot's identity authority (`common/src/policy.rs:1151`,
  `common/src/client_grants/snapshot.rs:210-217`); the card says "Renew app
  consent" (`common/src/backup.rs:1183`). `bound_identity` is kept. So the
  registry's job after a restore is to make personas reachable and named,
  not to keep grants valid: each pairing still asks once.
- **`heartwood_switch` and `heartwood_list_identities` are not affected.**
  They read the identity cache, which starts empty on every boot
  (`firmware/src/main.rs:1027-1033`), restore or not.
- **Getting them back by hand needs the names.** A master-addressed client
  can call `heartwood_derive_persona(name, index)` again, which needs a
  press and re-registers (`nip46_handler.rs:2248` on). There is no scan:
  `heartwood_recover` tries four fixed purposes only
  (`firmware/src/identity_cache.rs:131`). Whoever restores must know every
  name (and index) exactly, and a persona-addressed client cannot do it
  itself because it cannot reach the board.

So the gap is the list of `(master, purpose, index)` and the labels. The
keys and the pairings are already covered.

## 2. Measurements

`common/tests/persona_backup_memory.rs`, run with
`cargo test --features nip46,std --test persona_backup_memory -- --nocapture`
(also passes under CI's `std` feature line). Host, 64-bit, bytes held at
once. Family: three identities, five personas each, derived for real
(`natural-person`, `persona`, two dependants, one other; labels on four).
Worst: 64 entries (the T-Display cap), every purpose 128 bytes and every
label 64 bytes of a byte JSON escapes six-fold, which the firmware can hold
(neither `heartwood_derive`'s purpose nor a rename's label is
character-checked: `common/src/validate.rs:29-46`, `nip46_handler.rs:2452`).

| Figure (measured, modelled design) | Family, 15 personas | Worst, 64 personas |
| --- | ---: | ---: |
| One `P` record, bytes | 131 to 145 | 1,274 |
| Stream bytes added (`P` records and `M` counts) | 2,154 | 81,640 |
| Export: a record through the scratch buffer, peak / largest | 322 / 172 | 3,136 / 2,048 |
| Import: staging peak / largest alloc | 1,938 / 440 | 18,112 / 5,632 |
| Import: staged personas held until the apply | 1,842 | 17,920 |
| Re-derive and compare every check value, peak (k256 host backend) | 197 | not run |
| Apply onto an empty registry, peak / largest | 3,346 / 1,456 | 13,824 / 6,208 |
| Apply onto 49 registered (crosses into chunk 3), peak / largest | 3,464 / 1,552 | not run |
| In-RAM registry growth (`loaded_personas`) | 1,770 | 17,920 |
| One identity's registry as ONE record instead, worst | | 81,413 (past `MAX_RECORD`, 32,756) |

What these mean against #325 (section 13.3 there):

- **Export:** no change to the peak. A `P` record is smaller than an `S`
  record and goes through the same reusable scratch buffer; the chunk budget
  is unchanged.
- **Import, family:** the staged personas (1.8 KB) sit beside the staged
  tables until the apply, and the apply's chunk rewrite (3.3 KB) runs while
  both are held. Additive bound: about 5.2 KB on top of #325's family
  import peaks on the host, 29,260 bytes (board pairings) and 31,210
  (persona pairings), so about 34.4 KB and 36.4 KB. Estimate on the board,
  32-bit: about 4 KB more (a `String` header is 12 bytes, not 24, plus the
  ESP-IDF block headers), against #325's estimated 21 KB.
- **Import, worst:** 18 KB of staging. 64 typical personas would be about
  7.9 KB (scaled from the family figure, estimate).
- **Re-derivation time** for 15 or 64 personas on the T-Display (one HMAC
  pair and one public-key multiplication each, libsecp256k1) is not
  benched.

## 3. Recommendations

### 3.1 Contents of an entry

`{"purpose": "...", "index": n, "name": "..."?, "pubkey": "<64 hex>"}`.

- **Carry** the derivation input (`purpose`, `index`), the label (`name`,
  omitted when none) and the pubkey as a check value.
- **Do not carry** `master_slot` (board-local: an entry lands on the device
  slot its identity matched, as pairings do), any private key, the npub
  (redundant with the hex key), or the entry's position.
- **The pubkey earns its place.** `derivation_secret` depends on the
  master's mode (tree modes derive from the stored secret, bunker mode from
  `nsec_to_tree_root(secret)`; `nip46_handler.rs:773-782`), while the master
  pubkey is the stored secret's key in every mode, so the same 32 bytes
  provisioned under another mode match by pubkey yet can derive different
  personas. Without a check value the board
  would register keys nobody ever paired with. The file already carries
  persona pubkeys in `bound_identity` anyway.
- **Labels go in.** They are what the owner recognises, and for
  `heartwood_derive_persona` the derivation name is already in `purpose`,
  so leaving labels out would protect little. See 3.8.

### 3.2 File format

Keep v1. Add an optional `personas` array inside each `BackupMaster`
(serde default, omitted when the backup was made without it), and an
optional top-level `persona_registry_unreadable` count (omitted when 0;
see 3.7). No version bump.

- **Nested, not top level.** A persona belongs to its identity, and
  containment says so without a key the file would otherwise need (the
  board-local `master_slot` must not travel). It also keeps D5's option (b)
  open: Sapwood rebuilds the top-level payload field by field but passes
  `masters` through uncast (`sapwood/src/lib/backup.ts:267`), so only a
  nested field would survive an old Sapwood if the one-frame export ever
  carried personas. Old heartwoodd parses into common's `BackupMaster` and
  drops the field, which is harmless (it cannot restore personas anyway).
- **Lenient on the file, strict on the wire.** Common's file reader treats
  a `personas` value it cannot read as unreadable (an untagged
  entries-or-unreadable enum, as `NoteInventory`), so a damaged field never
  blocks the pairings; the host then says personas were not restored. The
  board never sees the file: it sees `P` records, which must parse
  (anything else is Malformed).
- **Absent and empty mean the same** under merge (3.4): nothing to add.

### 3.3 Stream format

- **One `P` record per persona**, not one per identity. Worst case a `P`
  record is 1,274 bytes measured (escaped floor 1,223), under the 3,072-byte
  import budget and `MAX_RECORD`; one identity's registry as a single record
  is 81 KB at worst, past `MAX_RECORD`.
- **Order:** `H`, then per identity `M`, its `p` `P` records, its `n` `S`
  records, then `I`. `M` gains `"personas": p` beside `"slots": n`. Personas
  before slots mirrors the apply order (3.5) and keeps the cursor arithmetic
  (`export_item`) a per-identity sum. Records stay far below `MAX_RECORDS`:
  at most 2 + 8 + 64 + 256.
- **Bounds.** On export a record is checked against its escaped floor
  (`policy::json_string_len` over `purpose` and `name`) before it is
  written, as #323 and #325 do, though at these caps it can never exceed
  one chunk. On import the stager reads `purpose` and `name` with bounded
  readers (128 and 64 bytes after unescaping, else Malformed), `pubkey` as
  64 lowercase hex, and refuses a declared `personas` count above 64 (the
  largest board) as Malformed, for one identity or summed over the stream,
  so a header of many identities cannot reserve several registries. A pubkey seen twice in the stream, or equal
  to an identity's own key, is Malformed.
- **Version and capability.** A beta.45 board treats `P` as Malformed in
  both directions (`common/src/backup_stream.rs:720`, `:998`) and treats any
  export request other than `[0x01]` as a one-frame export
  (`firmware/src/backup.rs:68`). So: stream version 2 (export request
  `[0x02]`, BEGIN version byte 2, `H.v` 2), and a capability
  `backup_personas_v1` in FIRMWARE_INFO's `capabilities` and
  `get_status.capabilities`. A new board accepts version 1 streams as
  today. A host chooses by capability, never by trying.
- **Unreadable count.** `H` gains `"personas_unreadable": u` (omitted when
  0), see 3.7.

Compatibility (beta.45 board = stream v1, no personas):

| Host | Board | Export | Import |
| --- | --- | --- | --- |
| old (Sapwood one frame, heartwoodd v1 stream) | beta.45 | as today | as today |
| old | new | `0x50 []` or `[0x01]`: one frame or v1 stream, unchanged, no personas | 0x52 or v1 stream: registry untouched. An old Sapwood sends a new file's nested `personas` inside its masters on 0x52; the board ignores it (3.6, D5) |
| new | beta.45 | no capability: `[0x01]` as today; the file has no `personas`, and the host says so | no capability: v1 stream or one frame without personas; the host warns "N personas not restored: update the signer's firmware" |
| new | new | `[0x02]`: v2 stream with `P` | v2 stream with `P` |
| heartwoodd Soft mode | none | Soft mode has no personas (`heartwoodd/src/backend/soft.rs:300-313` serves the vanilla method set): no `personas` written | a file's `personas` is ignored; the host says so |

Files: an old file (no `personas`) restores as today on every board; a new
file restores its pairings everywhere and its registry only through a new
host to a new board.

### 3.4 Restore semantics: merge, add only

For each matched identity, register every backed-up persona the board does
not already serve (by pubkey), and change nothing else.

- **Merge, not replace.** The registry is one global list in shared
  chunks, so "replace this identity's registry" means removing entries from
  the middle of other identities' chunks: a new multi-chunk journal. A
  restore onto a wiped board, the case this exists for, has nothing to
  replace. Merge is idempotent (a restore run twice adds nothing the second
  time) and never removes a persona a board-side pairing may still use.
- **Conflicts.** There is no index conflict: an entry's key is a function
  of (identity, mode, purpose, index), so the same purpose and index is the
  same pubkey. The only conflict is a label: the same pubkey, a different
  name. The board's label wins (it is usually the newer); an owner who
  wants the old one renames. A persona on the board and absent from the
  backup stays. A slot that references such a persona keeps its reference.
- **Verify before the card.** For each staged persona of a matched
  identity, re-derive `(purpose, index)` under the matched master's secret
  and mode and compare with the record's pubkey. Any mismatch refuses the
  whole restore before the card (new code 12, `PersonaMismatch`): it means
  the master was re-provisioned differently or the file is wrong, and the
  pairings bound to those personas would be dead either way. The host may
  then offer "restore without personas" (a stream with no `P`).
- **Count what is added.** The card's count (3.5) is the personas that pass
  the check and are not already registered: what the hold writes.
- **Unmatched identities:** their `P` records are validated like their
  `S` records, then dropped.
- **Personas-only restores are restores.** `stage_one_frame_import` and
  `plan_restore` answer `NothingToRestore` on no slots and no bridge secret
  (`common/src/backup.rs:1089`, `:1129`), `NoMatchingIdentity` counts only
  slots (`:1152`), and `RestorePlan::prompt` gives no card and skips the
  apply when no pairing is written. All three must count personas to add.

### 3.5 The card

Yes, the RESTORE card must say it: the hold approves what is written, and
registering a persona makes the board answer for a new key. The narrowest
small-font span is 24 glyphs (128x64 with FONT_5X8, and 172x320 with
FONT_7X14: `firmware/src/layout.rs`, span `w - 2*s(2)`); the first line uses
the body font up to 17 glyphs on 128x64. Lines, with `n` slots, `m`
identities emptied and `k` personas added (`k` = 1 reads "persona"):

| n | m | k | Line 1 | Line 2 |
| --- | --- | --- | --- | --- |
| >0 | 0 | 0 | `Restore n slots?` | `Renew app consent` (today) |
| >0 | >0 | 0 | `Restore n slots?` | `and empty m identities` (today) |
| >0 | 0 | >0 | `Restore n slots?` | `and add k personas` |
| >0 | >0 | >0 | `Restore n slots?` | `+k personas, empty m` |
| 0 | >0 | 0 | `Empty m identities?` | `backup holds no slots` (today) |
| 0 | >0 | >0 | `Empty m identities?` | `and add k personas` |
| 0 | 0 | >0 | `Add k personas?` | `backup holds no slots` |

Widest: `+64 personas, empty 8` (21) and `backup holds no slots` (21).
`backup::restore_card` gains `k`; ui-preview's
`the_restore_card_fits_every_panel_at_its_widest` adds (256, 8, 64),
(256, 0, 64), (0, 8, 64), (0, 0, 64) and (1, 1, 1).

The export card's summary adds the count on a v2 export, `{p}p` in its
compact form (`3m 50sl 15p 4nt`), under its existing drop-the-softest rule
(`firmware/src/backup.rs:196-226`).

### 3.6 Atomicity and power cuts

The registry has one commit point already: `pcnt`. `load_all` reads only
the first `pcnt` entries (`personas.rs:297-327`) and `add` truncates
anything past the count before it appends (`personas.rs:452-454`), so
entries written past the count are invisible until the count moves.

The apply, after the hold:

1. Resume any pending persona removal (`resume_pending_removal`), as `add`
   does.
2. Write the tail chunk and any new chunks, each with the old entries below
   the count and the additions after them, ascending. Each write in place
   only (`replace_blob_in_place`, never erase-first: `nvs_budget::fallback_for`
   gives `pc*` EraseFirst, and an erase-first rewrite of a chunk holding old
   entries could lose them). Read back and verify, as `write_chunk` does.
   A write that fails or does not verify ends the restore here: trim (below),
   answer code 8. The count never moved, so nothing was changed.
3. Write `pcnt` once: the commit. On a wiped board there is no `pcnt` yet
   and this write creates it, as the first `add` does (`personas.rs:440-447`).
   Push the additions onto `loaded_personas`.
4. Apply the pairing tables per identity, as today
   (`PolicyEngine::apply_backup_restore`).
5. If step 4 fails, its tables roll back as today, then `pcnt` goes back to
   the old count (one write; 0 on a board that had none, which reads the
   same as no count), `loaded_personas` is truncated, and the chunks are
   trimmed. Code 8 then still means "nothing was changed"; a failed count
   write is code 9.

**Trim.** Entries past the count are invisible but not free: `add` rewrites
only the chunk at the count, so a chunk wholly past it stays until the
count grows into it, and `capacity_check` and `registrations_that_fit` size
the next add from the stored chunk's length, so a stale tail makes them
refuse sooner. The trim rewrites the chunk at the count cut back to it (in
place, or left if there is no room) and removes the chunk keys wholly past
it. It touches only entries past the count, so it is safe at any cut, and
the same trim runs at boot after `reconcile_count` (`main.rs:682-688`), so
a cut between step 2 and the commit is cleaned on the next start.

After a cut at any point:

| Cut | Registry | Pairings |
| --- | --- | --- |
| in step 2, or in a trim | old (stale entries past the count, ignored, trimmed at boot) | old |
| in step 3 (no `pcnt` before) | absent or new; absent reads as empty, as before | old |
| in step 4 | new | each identity old or new, as #325 (13.7's full-partition caveat unchanged) |
| in step 5 | new or old | rolled back or partly so |

The registry is always wholly old or wholly new, never a prefix. A
restored pairing whose persona the backup carries finds it registered,
because the registry commits before any table. A pairing whose persona the
backup does NOT carry (a v1 file, a non-zero unreadable count, a persona
the exporting board had already lost) is restored deaf, as today. The host
can say so: from the file and PROVISION_LIST it can count restored slots
whose `bound_identity` is neither a matched identity, a persona on the
board, nor one the restore adds, and name them. The one mixed case, a new registry with
old pairings, is safe: an extra registered persona grants nothing (a client
still needs a slot of that master and must pass the identity gate), and
`register_bundle_persona` already leaves a registration standing when the
slot step after it rolls back (`nip46_handler.rs:193-196`). No new journal
and no new NVS key.

**Headroom.** Before the card:

- the count: board count plus additions at most `MAX_PERSONAS`, else new
  code 13 (`PersonaRoom`). This covers a 64-persona T-Display backup onto a
  32-cap Heltec: refused, nothing changed, and the host offers "restore
  without personas";
- the flash: the chunk writes, at their exact lengths, through
  `nvs_budget::growth_run` (as `registrations_that_fit` does), with the
  hot-blob reserve raised to at least the largest pairing record the
  restore will write, so the personas cannot take the room the tables need
  next. The record lengths are counted one table at a time before the card.
  Refused as code 13 if not.

Since the pairing tables are hot keys and the persona chunks are too
(`nvs_budget::hot_keys`, `common/src/nvs_budget.rs:206`), the existing
reserve keeps one in-place rewrite of the largest after the restore, so a
restore does not leave the board unable to derive or pair (headroom
hygiene, not a guarantee, as `growth_allowed` says).

### 3.7 False completeness

`load_all` skips a chunk it cannot read with a log line
(`personas.rs:322`), and an export reads the in-RAM registry, so an export
from a board with a damaged chunk would look complete. As #86 did for notes:
`H` carries `personas_unreadable` = the stored count less the entries
exported, the file carries it as `persona_registry_unreadable`, and the
host says "N personas on the signer could not be read and are not in this
backup". Entries whose owning master is not loaded count the same way.

### 3.8 Privacy

- **The linkage is not new to anyone who sees the plaintext.** PROVISION_LIST
  answers any USB host, even in the locked loop, with every persona's npub,
  owning slot and label (`firmware/src/main.rs:979`,
  `firmware/src/provision.rs:1104-1114`); `list_identities` gives the same
  to the device operator over the relay (`relay.rs:11129` on); and the
  backup already carries bound personas' full pubkeys in `bound_identity`.
- **What is new:** a durable copy, at rest under the owner's passphrase, of
  every persona (paired or not), its label and its purpose. The purposes
  are derivation inputs: with the master secret they reproduce the keys,
  but the file never holds the master secret.
- **NIP-42's rule is about relays.** The board never signs personas in, so
  a relay cannot prove persona and master share a holder. A backup never
  touches a relay (#325 D11), and nothing here changes what is published.
- **Who sees plaintext:** the host doing the export or import (a Sapwood tab,
  heartwoodd on the Pi) and the cable, under "USB is physical", exactly as
  for the slot secrets and the bridge secret, which are more sensitive.
  A compromised Pi in Hard mode already reads PROVISION_LIST.

Recommendation: include, and say so in SECURITY-MODEL beside the plaintext
statement #325 added.

### 3.9 Hosts

- **heartwoodd Soft mode** has no personas and serves no extensions
  (`soft.rs:300-313`). Its backups carry no `personas`; a Hard-mode file
  imported into Soft mode ignores them, with a log line.
- **heartwoodd Hard mode** uses common's codec (`assemble_export`,
  `import_stream`), so most of the work lands in common. It sends `[0x02]`
  and a v2 stream when FIRMWARE_INFO lists `backup_personas_v1`, else as
  today with a warning. One gap: it subscribes, at startup, to the rows
  PROVISION_LIST returned, personas included
  (`heartwoodd/src/main.rs:796-846`), and never again, so a restored persona
  (like any newly derived one today) is not served through heartwoodd until
  it restarts. Smallest fix: re-read PROVISION_LIST after a successful
  import and subscribe the new keys (D13).
- **Sapwood** (its own repository; the stream itself is still a follow-up
  there): send `[0x02]` and stream v2 when capable; rebuild `P` records
  into each master's `personas`; send them on import; word codes 12 and 13
  and the "not restored" and "unreadable" cases; show a persona count per
  identity in the restore preview (`matchBackup`). Nothing changes on the
  one-frame path.
- **The board's WiFi loop** sets `resubscribe_needed` when a restore grew
  the registry, as a derive does (`relay.rs:4604-4612`), so the new `#p`
  values are subscribed at once. `restore_staged` therefore takes the
  in-RAM registry (and the secp context for the check).

### 3.10 What does not change

The one-frame export and import (0x51 never writes `personas`; 0x52
ignores a nested one), the file envelope and KDF, the slot sanitiser, the
bridge secret's own card, the note inventory, and the registry's on-flash
format (`chunk_format_is_frozen`).

## 4. Decisions for the owner

1. **Replace or merge?** Recommendation: merge, add only, by pubkey.
   Options: (a) merge, as 3.4: idempotent, removes nothing, no new journal;
   (b) replace each matched identity's registry: an exact copy, but a new
   journal across shared chunks, and it can remove a persona a board-side
   pairing still uses.
2. **Atomicity.** Recommendation: all additions committed by one `pcnt`
   write, rolled back by one `pcnt` write if the pairings fail (3.6).
   Options: (a) that; (b) `personas::add` per entry, which gives "old plus
   a prefix of new" after a cut and leaves additions behind on a failed
   restore; (c) a new restore journal, which only (1b) would need.
3. **A check value that does not re-derive.** Recommendation: refuse the
   whole restore before the card (code 12), and let the host offer
   "restore without personas". Options: (a) refuse; (b) skip those
   personas and restore the rest, the card counting only what is added.
4. **Not enough room** (registry cap or flash). Recommendation: refuse
   before the card (code 13), host offers "restore without personas".
   Options: (a) refuse; (b) add what fits, in backup order; (c) add those
   that restored pairings reference first.
5. **One-frame paths.** Recommendation: the registry travels only on the
   stream (v2); 0x51 and 0x52 stay exactly as beta.45. Options: (a) stream
   only: the family target is past one frame anyway, so Sapwood needs the
   stream regardless, and old hosts cannot word codes 12 and 13 nor offer
   "without personas"; (b) also in 0x51 and 0x52: an unmodified Sapwood
   would carry personas (it passes masters through), at the cost of about
   140 bytes a persona in a frame that may then no longer fit.
6. **Check value.** Recommendation: carry each persona's pubkey (3.1).
   Option: purpose and index only, and register whatever derives.
7. **Labels.** Recommendation: carry them (3.1, 3.8). Option: leave them
   out; restored personas then show their purpose tail until renamed.
8. **A label conflict** (same persona, different label). Recommendation:
   the board's label wins. Options: (a) board wins; (b) backup wins; (c)
   backup fills only where the board has none.
9. **The cards.** Recommendation: the RESTORE card names the personas it
   adds, in the strings of 3.5, and the export card's summary counts them.
   Option: leave both cards unchanged and report counts on the host only.
10. **Unreadable registry entries.** Recommendation: report them in `H` and
    in the file (3.7). Option: log only.
11. **File shape.** Recommendation: optional `personas` nested in each
    master in v1, read leniently by hosts (3.2): ownership by containment,
    no board-local slot in the file, and D5 (b) left open. Options: a
    top-level array keyed by master pubkey (an old Sapwood re-seal would
    drop it, which matters only under D5 (b)), or a v2 file (unreadable by
    every host in the field).
12. **Wire version.** Recommendation: stream version 2 and capability
    `backup_personas_v1`. Option: keep version 1 and gate `P` on the
    capability alone; rejected because beta.45 cannot tell a v2 export
    request from a one-frame one, so the version byte is what a new board
    keys on, and `H.v` then says which reader a stream needs.
13. **heartwoodd Hard mode subscription.** Recommendation: re-read
    PROVISION_LIST after a successful import and subscribe new keys (it
    also fixes the same gap after a derive). Option: document "restart
    heartwoodd after a restore".
14. **Heltec images.** #325 left the Heltec V4 out of scope; this code
    would compile into it. Recommendation: build it for every board and
    read CI's V4 size; if it does not fit, a `backup-personas` feature off
    on the Heltec, as #325's D9 proposed.

## Decisions (owner, 2026-12-04)

Each recommendation of section 4 was taken, with one addition:

1. Merge, add only: a restore adds the personas the board lacks.
2. One commit point: every addition lands in a single `pcnt` write; a
   failed slot apply puts the count back and trims, and boot trims too.
   After any cut each identity's registry is wholly old or wholly new, with
   no new journal.
3. A check value that does not re-derive refuses the whole restore,
   code 12; the host offers "restore without personas". Changed the same
   day (owner, 2026-12-04, after the PR #327 review): the check runs after
   the RESTORE card's hold and before any write, not before the card. Run
   before the card, any USB host could ask "is this key a persona of this
   board's identity?" and read the answer from code 12 with no press, an
   oracle linking a persona to its identity (3.8). The card is now raised
   on the declared additions; after the hold every carried persona is
   re-derived, and a mismatch or a locked identity writes nothing and
   answers 12.
4. A registry cap or flash that cannot take the additions refuses before
   the card, code 13 (it reveals only counts); the host offers "restore
   without personas" here too, so a larger board's backup still restores
   its pairings onto a smaller one.
5. Personas travel only on the stream; the one-frame export and import stay
   byte-identical to beta.45.
6. The pubkey is carried as the check value.
7. Labels are carried.
8. On a label conflict the board's label wins.
9. The RESTORE card names the personas it adds, in the strings of 3.5, and
   passes ui-preview on every panel and orientation; the export summary
   counts personas.
10. Unreadable registry entries are reported in `H` and in the file.
11. The file gains an optional `personas` list inside each identity and
    stays v1; hosts read it leniently.
12. Stream version 2 and capability `backup_personas_v1`; hosts choose by
    capability.
13. heartwoodd Hard mode re-reads the identity list, and so the relay
    subscription, after a successful import.
14. Build every board, and read the Heltec V4 size if it builds; a feature
    off on the Heltec if it does not fit. Heltec releases are paused, so
    report rather than spend effort.

Also: fix BEGIN's admission under-count (risk 3 of section 6), tested with
the counting allocator.

## 5. Work breakdown

**common:** `backup.rs`: `BackupMaster.personas` (lenient file read),
`persona_registry_unreadable`, codes 12 and 13 in the pinned-codes test,
`restore_card` with `k`, `NothingToRestore` / `NoMatchingIdentity` /
`prompt` counting personas, the pure plan (verify results in, additions
and the card count out). `backup_stream.rs`: version 2, `P` records
(writer with the escaped floor, bounded reader), `M.personas`, the stager's
`Personas(p)` phase, `assemble_export` and `import_stream` for v2.
`persona_pack.rs`: the pure batch-append plan (which chunks, at what
lengths) and its power-cut model beside the removal model. `nvs_budget.rs`:
`growth_run` with a raised hot-blob floor. Tests: v1 and v2 round trips,
every refusal, cuts after every write of the append and the rollback,
`persona_backup_memory.rs` pointed at the real codec.

**firmware:** `personas.rs` batch append and count rollback;
`backup.rs` export of `P`, the check before the card, the pre-card room
check, the apply order of 3.6; `main.rs` and `relay.rs`: the capability,
passing the registry to `restore_staged`, `resubscribe_needed`.
ui-preview: the card widths.

**heartwoodd:** capability-driven v2 export and import, warnings, the
subscription refresh (D13). **Sapwood:** as 3.9, in its repository.
**Docs:** SECURITY-MODEL (3.8), llms.txt, CLAUDE.md, checklist section for
the bench: a family restore onto a wiped T-Display, a cut in each step of
3.6, a mismatched mode, a 32-cap board, old and new hosts.

## 6. Risks and open questions

1. **Nothing is built or benched.** The figures are a model of the design;
   the board's are estimates from host figures.
2. **Re-derivation time** for up to 64 personas before the card is not
   measured on the T-Display.
3. **BEGIN's admission check** assumes staged tables are at most 0.49 of
   their JSON (#325 13.1). Staged personas are about 0.87 of their `P`
   records on the host (1,842 of 2,115 bytes), so BEGIN should count `P`
   bytes at about one to one, or the check under-asks for a registry-heavy
   restore.
4. **Code 12 blocks master pairings too** when one persona fails its check
   (D3). The host's "without personas" retry is the way out; without a
   new host there is none, but an old host never sends `P`.
5. **Image size** is not estimated: #325 came in at about twice its
   estimate. The T-Display has room; the Heltec V4 may not (D14).
6. **Label text is unchecked** on the board (rename and raw purposes take
   control bytes); the stream bounds them by length, and the cards already
   draw such labels elsewhere. Tightening rename is a separate change.

## 7. As built (2026-12-04)

Commits on `feat/persona-registry-backup` after the design: `b6d10f7`
(common codec, plan and cards), `179af5b` (the registry's one commit
point), `a078e77` (firmware export, check and restore; capability;
ui-preview), `8b3389e` (a heartwoodd Hard-mode matching fix found on the
way, 7.6), `0c4acc9` (heartwoodd), `8392bbb` (bench scripts), and this
documentation.

### 7.1 Deviations from the design

- **BEGIN declares the persona count.** A version 2 import BEGIN is 41
  bytes: `[2][records u16][bytes u32][sha256 32][personas u16]`. The board
  sizes its admission and the stager's reservations from it before any
  record arrives; an `M` that promises more than BEGIN declared is
  Malformed at once, and a stream whose `P` records do not number it is
  Malformed at COMMIT. The design sized admission from bytes alone.
- **The 64 cap is summed over the stream**, as 3.3 said, and also bounded
  by records minus two; a declared count above either is Malformed at
  BEGIN. The host refuses a file of more than 64 before asking the board
  (`backup holds more personas than one restore carries; restore without
  personas`).
- **A version 1 stream ignores `M.personas`** (beta.45 ignored unknown
  fields), and a `P` record in it is Malformed. In version 2 an absent
  `M.personas` reads as 0; the board's own writer always writes it.
- **Admission (risk 3 fixed).** `import_admission_bytes_for(bytes, p)` is
  `bytes / 2 + p * STAGED_PERSONA_EXTRA + 4096`, where
  `STAGED_PERSONA_EXTRA` is a staged persona's fixed heap
  (`size_of::<StagedPersona>()` plus two 16-byte block headers) plus half
  the bytes its largest strings can stage beyond the record's own minimum.
  Version 1 is unchanged (`p` = 0). Measured below.
- **The export card.** Version 2's summary is held to 24 glyphs, the
  128x64 span (ui-preview found 25 did not fit): `3m 50sl 15p`, the note
  count only when there are notes (`4nt`, with `+amt/mint` when it fits),
  and the unreadable count is notes and persona entries together, `99+`
  past 99, outranking the note count. Version 1 and the one-frame export
  draw exactly what they drew before (`backup::export_summary`, now pure
  and tested).
- **Unreadable count on export.** `H.personas_unreadable` is the stored
  `pcnt` less the entries exported, so entries in a chunk that does not
  load and entries whose master is not loaded both count.
- **Trim scope** (narrowed by the review, 7.9; a registry with data past
  its count is refused before the card, 7.9 item 12). A rolled-back restore,
  once its count is verified back, clears the chunks it wrote
  (`clear_restored`, up to the last one that holds what it wrote, none if
  it wrote none): the chunks wholly past the count highest first, each
  tried whatever became of the one before, then the count's own chunk cut
  back, which the boot trim also does; what is left is reported (7.9 item
  13). The boot trim (after the fail-closed recovery loop, best-effort,
  logged) cuts back only the chunk the count ends inside, does nothing
  with no `pcnt`, and nothing while a removal journal is pending or the
  registry is still in the legacy layout. A chunk wholly past the count
  may stay: it is never loaded, and while it holds an entry a persona
  restore is refused (7.9 item 12) until `add` grows the count into it,
  unless the restore would rewrite it identically (7.9 item 14: a retry of
  the backup whose cut try left it).
- **Heap before the card.** The list of additions, and their places in
  `loaded_personas`, are reserved fallibly before the card (code 11 if the
  heap cannot), so nothing proportional to the backup is allocated
  infallibly and nothing can fail for want of heap after the commit.
- **No `secp` context is passed**: re-derivation uses
  `derive::persona_root` (once per identity, zeroised when the check ends)
  and `derive::derives_to` (which also requires the derived index to be the
  requested one). A locked master answers "does not derive", so a restore
  carrying personas for a locked identity is refused code 12, not skipped.
  Since the review the check runs after the hold (decision 3).
- **heartwoodd** probes FIRMWARE_INFO before an export as well as an
  import (a beta.45 board answers `[0x02]` with its one-frame export), and
  reports what it left out rather than warning in a log only (7.4).

### 7.2 Wire as built

- FIRMWARE_INFO `capabilities` and the device operator's
  `get_status.capabilities`: `["backup_stream_v1","backup_personas_v1"]`.
  A per-identity delegate's `get_status.capabilities` carries no
  `backup_*` entry (`at_rest_status::delegate_capability`): the cable's
  backup is the owner's alone.
- Export: 0x50 `[0x02]` answers 0x68 with version byte 2 (still 49 bytes);
  `[0x01]` is version 1 exactly as beta.45; anything else is the one frame.
- Records, version 2: `H` gains `"personas_unreadable":u` (omitted when 0);
  `M` gains `"personas":p` before `"slots"`; `p` `P` records follow each
  `M`, before its `S` records: `{"purpose","index","name"?,"pubkey"}`,
  `pubkey` 64 lowercase hex, `name` 1 to 64 bytes, `purpose` at most 128
  bytes and valid for `validate_purpose`. A `P` record is 104 to 1,536
  bytes (`MIN_PERSONA_RECORD`, `MAX_PERSONA_RECORD`, checked before it is
  parsed); its strings are read by bounded visitors. Two `P` records with
  one pubkey, or a persona key equal to an identity's key, are Malformed.
- File: each master's optional `personas` array, top-level optional
  `persona_registry_unreadable`; v1 envelope unchanged. A `personas` value
  that is not an array of well-formed entries (at most 64) reads as
  unreadable, and `null` as absent.
- 0x53 codes: 12 `PersonaMismatch` (after the RESTORE card's hold, nothing
  written), 13 `PersonaRoom` (before the card). Code 8 or 9 for a registry
  write that fails, as for the tables.
- Export: an entry whose purpose or label a restore would refuse (one
  registered before purposes were validated, 2026-04-10) is not written
  but counted in `personas_unreadable` (`backup::exportable_persona`), so
  it cannot make the whole export refuse to import.
- One-frame import: the board parses 0x52 through a mirror of the payload
  that skips `personas` (`OneFramePayload`), so a nested list costs
  serde's skip and nothing else, and is never restored.

### 7.3 Measured (host, 64-bit, counting allocator)

From `common/tests/persona_backup_memory.rs` against the real codec;
staging peak, the version 2 admission, and what the version 1 formula
would have asked:

| Restore | Staging peak | Admission v2 | v1 formula |
| --- | ---: | ---: | ---: |
| family (43,638 B, 15 personas) | 25,190 | 28,390 | 25,915 |
| family personas only | 2,266 | 7,943 | 5,468 |
| 64 personas, minimal | 5,904 | 18,134 | 7,574 |
| 64 personas at the caps, plain | 18,128 | 24,854 | 14,294 (under) |
| 64 at the caps, escaped | 18,256 | 55,574 | 45,014 |
| 64 plain caps and 32 pairings | 33,566 | 37,949 | 27,389 (under) |
| 32 pairings, no personas | 15,646 | 17,340 | 17,340 |

The old formula under-asked in two cases; the new one covers every case
measured. The plan before the card and the re-derivation after the hold
(measured together) peak at
5,376 bytes for the family's 15 personas and 6,256 for 64 at the cap
lengths. The one-frame import of the family file peaks at 33,674 bytes
without personas, and 33,682 with 15 or with 192 escaped ones (serde's
skip scratch). The registry apply peaks at 3,464 bytes onto 49 registered
entries and 13,824 for 64 at the caps.

Power cuts (`common/src/firmware_policy_host_tests.rs`, running the real
`personas.rs` and `apply_backup_restore` over the NVS model): a cut after
every write of the combined registry and table apply, from four starting
registries (no count, empty, 3 entries, 14 so the additions cross a chunk),
leaves the registry wholly old or wholly new, compared entry by entry in
full, and the tables old or new together with it, and nothing past the
count in the count's chunk; injected
slot-apply and registry write failures put the count back; a restore of
personas alone writes no table; the room check counts the cap and the
tables' floor; the trim cuts back only the count's chunk. Two more
sweeps cut inside the rollback (a slot apply that fails, then a cut after
every later write, so inside the tables' rollback, the count's return and
its trim) and inside the boot trim (a restore cut before its count, then a
boot whose trim is cut after every write, then a second boot): the
registry stays wholly old or wholly new, the count's chunk is clean, and an
ordinary `add` afterwards lands after what the registry held. A double
fault (7.9 item 10) and the two trim chains (7.9 item 1) have their own
tests.

### 7.4 heartwoodd

- `board_backup` reads FIRMWARE_INFO once per export or import. With
  `backup_personas_v1`: export `[0x02]`, import a version 2 stream with the
  41-byte BEGIN. Otherwise: `[0x01]` and the file without persona lists, by
  stream or one frame as before.
- `POST /api/backup/import` answers, beside `ok` and `masters` (now with
  each identity's `persona_count`, `null` with `personas_unreadable: true`
  when its list could not be read), `personas_left_out` (readable personas
  of matched identities not restored: asked for, or a board or tier that
  cannot take them), `persona_lists_unreadable` (matched identities whose
  list could not be read) and `persona_registry_unreadable` (from the
  file).
  `?without_personas=true` restores without them.
- After a successful Hard-mode import that sent personas, at least one of
  them not among the keys PROVISION_LIST last named
  (`restore_may_add_keys`; the import route lists the board just before),
  the serial backend reads PROVISION_LIST again on the port it already
  holds and keeps every key in it; `signing_pubkeys` returns them and the relay loop's refresher, which
  polls it every 5 s, subscribes any it does not know. A failed read is a
  warning, not an error: the restore is done.
- Soft mode keeps no persona registry: its restore reports every persona
  as left out.

### 7.5 Compatibility as tested

| Host | Board | Export | Import |
| --- | --- | --- | --- |
| new heartwoodd | before the stream | one frame (probe, then `[0x01]`) | one frame, persona lists dropped, counted |
| new heartwoodd | beta.45 | `[0x01]`, version 1 | version 1 stream, persona lists dropped, counted |
| new heartwoodd | this firmware | `[0x02]`, version 2 | version 2: added, merged, refused 12 or 13 as the board decides |
| old host | this firmware | `[0x01]` or one frame, unchanged | version 1 or one frame; registry untouched |
| new heartwoodd, Soft | none | no personas | personas reported left out |

The heartwoodd rows run against a mock board built from common's real
stager, `plan_restore`, `plan_personas` and `verify_personas`, with the
card between them
(`heartwoodd/src/backend/backup_stream_tests.rs`); the old-host rows are
common's v1 tests and fixture, unchanged. The JavaScript codec is graded
byte for byte against `common/tests/fixtures/backup-stream-v2.json`.

### 7.6 Found on the way

`import_backup_file` matched each backup master on the `list_masters`
row's `pubkey`, which only Soft mode's rows carry: Hard mode's
PROVISION_LIST rows name an `npub` only, so, read from the code (never
seen on a bench), a heartwoodd Hard-mode restore matched no identity and
sent the board none, which then restored at most the bridge secret under
its own card, and otherwise refused. It now matches `pubkey` or the decoded `npub`, and never a persona row
(`8b3389e`). Whether Sapwood's own matching has the same gap was not
checked.

### 7.7 Sapwood contract

Sapwood follows heartwoodd (`heartwoodd/src/backend/backup_stream.rs`), on
top of the chunked backup's contract (chunked design 13.6):

1. Read FIRMWARE_INFO. `backup_personas_v1` (with `backup_stream_v1`)
   means version 2. Never send `[0x02]` or a 41-byte BEGIN to a board that
   does not list it.
2. Export: send 0x50 `[0x02]`; 0x68's version byte is 2; rebuild each
   master's `personas` from its `P` records (`assembleExport(stream,
   manifest, 2)` in `scripts/lib/backup-stream.mjs`) and keep
   `persona_registry_unreadable`. Seal as today: the file stays v1.
3. Say what is missing: "N personas on the signer could not be read and
   are not in this backup" when `persona_registry_unreadable` is non-zero.
4. Import: read `personas` leniently (not an array of well-formed entries:
   none). With the capability, send a version 2 stream
   (`importStream(payload, 2)`, `encodeImportBeginV2(manifest,
   personas)`); without it, drop every persona list first
   (`withoutPersonas`) and say "N personas not restored: update the
   signer's firmware". More than 64 in all: offer the restore without
   them.
5. Words for code 12, "backup holds a persona this board's identity does
   not derive; restore without personas", and code 13, "board has no room
   for the backup's personas, or its persona storage needs repair or a
   restart (follow the board's screen); restore without personas" (the
   restart part since beta.49, 7.9 item 15). A refusal whose
   words end in "restore without personas" is the cue to offer that
   restore: the same file with every persona list dropped. Code 12 now
   arrives after the owner has held the RESTORE card, code 13 before any
   card. Code 13 can also follow a restore that did not finish (the board
   lost power during it, or answered code 9): retrying the SAME file is
   then the first thing to offer, since the board accepts a retry whose
   personas land exactly where the cut try put them (7.9 item 14). Only if
   that is refused too, offer the restore without personas. After code 9,
   too, a retry of the same file is safe to offer: where entries were left
   past the count (the board shows "Retry the restore") it clears them at
   once, and where it shows "Restart board / then retry" (a key the retry
   writes is blocked this boot, 7.9 item 15) it clears them after a
   restart; code 8 shows the same words when such a key is blocked (7.9
   item 16), and the same file then restores after a restart;
   where the count stayed new the personas are already served and nothing
   is added; where the count could not be read the board refuses persona
   restores until it restarts (code 13 before the card, "Restart board /
   then restore" on the board).
8. Read persona entries exactly as the board does: `wellFormedPersona` in
   `scripts/lib/backup-stream.mjs` (the purpose rules of
   `validate::validate_purpose` within 128 bytes, `name: null` as no
   label), graded with the Rust reader against
   `common/tests/fixtures/persona-entry-cases.json`.
9. Report a persona list that cannot be read as unreadable, never as zero
   personas.
6. The restore preview (`matchBackup`) shows each identity's persona count.
7. Nothing changes on the one-frame path.

### 7.8 Open

- Nothing is bench-run (checklist section 51), including the time to
  re-derive 64 personas after the hold on a T-Display.
- Images (M4 release builds): T-Display, after the review fixes,
  2,375,984 bytes against 2,354,704 at 6569060 (+21,280), 769,744 spare of
  3,145,728 (before them 2,372,384, +17,680). Measured before the review
  fixes only, so a few hundred bytes low now: C6 2,311,792 bytes, 833,936
  spare of its 3 MB slot (no baseline built); Heltec V3 2,140,256 bytes,
  43,104 over its 2 MB slot (no baseline built).
- Heltec V4 (M4 builds only, which run about 30 KB above CI's figures,
  before the review fixes): 6569060 is already 2,126,704 bytes, 29,552
  over the 2 MB slot, and this branch was 2,141,872 (+15,168). A `backup-personas` feature off on the
  Heltec would not make it fit, so none was added; Heltec builds stay out
  of CI and releases as before.
- Sapwood support is a follow-up in its own repository (7.7).
- A restored pairing whose persona the file does not carry is restored
  deaf, as before (3.6); no host names those slots yet.
- Labels are still unchecked text on the board (risk 6).

### 7.9 Review fixes (PR #327, 2026-12-04)

1. **The boot trim no longer erases ordinary personas.** Erase-first
   rewrites of `pcnt` and `pc*` (the NVS budget's fallback), and
   `reconcile_count` over a damaged chunk, can leave `pcnt` missing or low
   over entries registered the ordinary way; the old trim then removed the
   intact chunks past it. Now a restore over a board with no count writes
   `pcnt` = 0 in place before its first chunk; the boot trim does nothing
   with no `pcnt` and cuts back only the chunk the count ends inside; only
   a rollback removes whole chunks, and only those it wrote
   (`chunk_index(base)` up to the last chunk that holds its write, none if
   the `pcnt` = 0 write or the first chunk failed). Host tests: both chains
   over repeated boots (`pcnt` removed; `pc0` damaged with later chunks
   intact) leave every chunk byte for byte as it was; a restore that fails
   at its first count write, its first chunk or its second leaves every
   chunk it did not write byte for byte; ordinary adds up to the cap, and a
   later restore, over a stale chunk past the count load exactly what they
   should. Like `add`, a restore over a missing `pcnt` starts chunk 0
   afresh, so what it overwrites is what the next `add` would overwrite.
2. **Code 13 offers the way on**: its words end "restore without personas"
   (common, heartwoodd, the bench library).
3. **No press-free oracle**: the re-derivation runs after the hold
   (decision 3, `RestorePlan::plan_personas` before the card,
   `verify_personas` after it). A restore with no card writes nothing and
   derives nothing.
4. **Delegate capabilities** drop `backup_*`.
5. **heartwoodd reads the identity list again only when a restore can have
   added a key** (personas sent, one not already listed).
6. **heartwoodd reports an unreadable persona list as unreadable**
   (`persona_count: null`, `personas_unreadable: true`,
   `persona_lists_unreadable`), not as zero.
7. **The JavaScript reader matches Rust's** (`validate_purpose`, `name:
   null`), graded against a fixture both suites read (values and shapes:
   wrong types, missing fields, extra keys, non-object entries; no
   key-shaped literal in it). One gap is inherent: `JSON.parse` reads
   `"index": 1.0` as 1, which serde refuses for a `u32`; no writer emits
   it.
8. **Export skips entries a restore would refuse**, counting them
   unreadable.
9. **One tree root per identity** during the check, in a list sized once
   (never reallocated, so no copy of a root is left behind) and zeroised
   when it drops.
10. **A double fault keeps the registry new.** When a table apply fails and
    its rollback fails too (`BackupApply::StorageFault`, code 9), a restored
    table may be the one on flash and bound to the restored personas, so
    the count is not put back (`personas::TableRollback`) and the personas
    join `loaded_personas`. An extra persona grants nothing; a pairing bound
    to a missing one is deaf. A verified rollback (code 8) still puts the
    registry back.
11. **Sweeps compare every entry in full** (identity, purpose, index,
    label, key), seed varied entries, and end each case with an ordinary
    `add` after the boots.
12. **A restore never starts afresh a chunk that holds data** (re-review of
    `8e802b4`). With `pcnt` lost (an erase-first rewrite cut or failed) or
    lowered by `reconcile_count` over a damaged chunk, the owner's personas
    can sit in chunks wholly past the count; the batch cursor starts such a
    chunk afresh without reading it, and a rollback removed it while
    answering code 8. A restore that adds personas is now refused before
    the card, code 13, when any chunk wholly past the count (every chunk,
    with no `pcnt`) holds data (`personas::data_past_count`, since
    replaced by `personas::past_count_check`, item 14;
    `RESTORE_NEEDS_REPAIR`), so the bytes stay for a raw-dump recovery;
    it reads only those chunks and derives nothing. `restore_with` refuses
    the same registry with nothing written, so `clear_restored` only ever
    removes chunks the restore itself created or that held no entry.
    Correction (beta.46, fixed on `fix/persona-empty-chunk`): as released,
    a chunk counted as data whenever its key existed, but an ordinary
    removal to a chunk boundary (17 to 16, or the only persona) leaves an
    empty chunk blob, so every persona restore on such a board was refused;
    now a chunk is data only if it decodes to at least one entry or does
    not decode at all. Leftovers come from a cut restore, a cut `add` at
    a chunk boundary (count 16, cut after it wrote pc1 and before `pcnt`:
    one entry past the count), or a rollback clear that failed (item 13).
    Code 13's words now read "board has
    no room for the backup's personas, or its persona storage needs repair;
    restore without personas". `add` is unchanged. The cost: a cut
    restore's chunk past the count looks the same, so persona restores are
    refused after such a cut until ordinary adds grow the count over it
    (the pairings still restore without personas); item 14 lifts this for
    a retry of the same backup. `restore_room` now also
    plans the `pcnt` = 0 write a board with no count gets first (it was
    planned as one count write).
13. **The rollback is truthful and complete** (post-merge review of #327).
    `clear_restored` stopped at its first failure (the count chunk's
    truncate, or a removal) and the chunks after it were never removed,
    while `put_count_back` still answered clean: code 8, "nothing was
    changed", over entries left past the count that then refused every
    later persona restore. Now the chunks wholly past the count go first,
    highest first, each tried whatever became of the one before, and the
    count's own chunk is cut back last. Every failure of `restore_with`
    after its first write carries what flash holds afterwards
    (`RegistryEnd`: the count re-read as base, total or neither, and
    whether entries remain wholly past a count at base; a refusal before
    any write carries `UNCHANGED`, which it is), and the pure
    `backup::restore_answer` maps that and how
    the tables ended to the answer and to whether the additions are
    served. Three end states: (a) count back, nothing past it: code 8,
    "board could not save the pairings; nothing was changed", not served;
    (b) count back, entries left past it: code 9, "board storage fault;
    the restore could not be undone", not served (a retry of the same
    backup goes through, item 14; any other persona restore is refused
    code 13 until adds grow over them); (c) count not back:
    code 9, served exactly when the count on flash is the new total, so a
    count that could not be put back no longer leaves the additions on
    flash and out of `loaded_personas`, where a retry before a reboot would
    have added them twice. No refusal words changed. Independent review of
    #331 (2026-12-05): the put-back is judged by what `pcnt` reads after it,
    not by what its write returned (a write that reports failure but lands,
    or whose read-back fails once, used to answer (b) over a clean board;
    now (a)); a count that reads as neither base nor total
    (`RegistryCount::Unknown`, in practice unreadable) holds every persona
    restore until a restart (`RegistryEnd::wait_for_restart`,
    `personas::RESTORE_RESTART_FIRST`, RAM only: code 13 before the card,
    the board showing "Restart board / then restore", pairings alone still
    restored), since flash may hold the new total unserved and a retry
    would add the personas twice (the reviewer's repro: 5, plus 3, plus the
    same 3 again, 11 after a boot); heartwoodd reads the identity list
    again after a code 9 when personas went
    (`backup_stream::reread_identities`), so a Hard-mode Pi subscribes for
    what ending (c) serves; the rollback calls `clear_blob` without a
    presence read first. Host tests: the
    review's repro, and a fault at each write of the rollback (the count's
    return, each removal, the truncate, writes that report failure but
    land) from three registries, each checked against flash read raw.
14. **A retry of the same backup clears what its cut try left** (follow-up
    to item 13). A restore cut by power after writing chunks and before its
    count, item 13's end state (b), and a cut `add` at a chunk boundary all
    leave entries wholly past the count, and item 12 refused every later
    persona restore until ordinary adds grew over them: 17 adds on a blank
    board restoring 20 cut after pc0 and pc1, 12 on five personas
    restoring 15. Now a chunk wholly past the count may be started afresh
    when its decoded entries are exactly a prefix of what this restore
    writes there, compared as whole entries (identity slot, index, key,
    purpose, label) position by position
    (`persona_pack::retry_rewrites_identically`): the write then rewrites
    them identically and adds to them. Fewer entries than planned is fine;
    any that differ, or any beyond the planned content, is refused as
    before, as is data in a chunk the batch does not start afresh (past the
    new total's chunk) and a chunk that cannot be read or decoded. The
    count's own chunk is unchanged (the boot trim and the cursor cut it
    back). The planned content comes from the writer's own layout:
    `persona_pack::batch_layout` (the count's chunk first, then whole
    chunks, from the base) drives `BatchCursor`,
    `persona_pack::fresh_batch_chunk` picks the chunk the batch starts
    afresh, and the entries go through the writer's `packed()`, so the
    check cannot drift from what is written. The check
    (`personas::past_count_check`) runs in `restore_room` before the card
    and again in `restore_with` before any write. Stateless: no new key, no
    boot-time clearing, nothing persisted.
    With no `pcnt` (base 0) the same rule applies from pc0, so a lost count
    over chunks holding exactly what the backup writes is repaired, and the
    registry ends byte for byte as it was before the count was lost. The
    limit: the backup lists personas identity by identity, so this holds
    only where the registry was made in that order (one identity, or
    identities created one after another); interleaved identities, and
    personas newer than the backup, are still refused.
    Since a chunk can now hold entries before the restore begins, the
    rollback records in RAM what each chunk wholly past the count held at
    the check and cuts it back to those entries in place instead of
    removing it (removing only a chunk that held none), and
    `RegistryEnd::left_behind` means more past the count than before. So
    code 8 still means every entry the board loads is as it was, nothing
    past the count is loaded, and every chunk that held an entry is byte
    for byte as it was; but an empty chunk blob past the count (which a
    removal to a chunk boundary leaves) may be removed, and entries past
    the count inside the count's own chunk stay until the boot trim (item
    15). One
    difference stays from item 1: a board that had no `pcnt` and rolls back
    keeps the `pcnt` = 0 the restore wrote first, which reads the same.
    Before the card, the only new signal is whether uncounted plaintext
    entries past the count equal what the host sent: those entries hold no
    secret, any USB host can already read them from flash ("USB is
    physical"), and the comparison derives nothing; the re-derivation that
    proves a key belongs to the master stays after the hold (item 3) for
    every addition, these included. Code 13's words are unchanged: "needs
    repair" is still true where this rule refuses. Code 9's are unchanged
    too, but the board's screen for item 13's ending (b) (count back,
    tables back or never written, entries left past the count) now reads
    "Restore failed / Retry the restore" in place of "Storage fault / Use
    USB recovery", which named no procedure (`backup::restore_failure_screen`,
    host-tested over every end), or "Restart board / then retry" when a
    key the retry writes is blocked until a restart (item 15; since item
    16, ending (a) too); the other code 9 endings keep it. Host tests: a blank
    board (no count, and `pcnt` = 0) cut after pc0 and after pc0 and pc1,
    five personas cut restoring 15 and fourteen restoring 17, each retried
    and loaded exactly; end state (b) retried; a different backup after a
    cut (each field, shifted, shorter, a plan short of pc1, an undecodable
    chunk, data past the new total's chunk) refused with every chunk and
    the count byte for byte; a lost count repaired by an identical backup
    and refused for newer personas and for interleaved identities; a cut
    `add` at a boundary allowed only when the restore plans that entry
    there; and a rolled-back retry under a fault at each rollback write,
    answering code 8 exactly when every chunk is as it was (none of those
    boards holds an empty chunk past the count). The layout
    across the count's chunk, the next whole chunk and the one after in
    part is tested on the pure function only, since the harness caps at 32
    personas.
15. **Follow-ups from the review of #331 and #332** (beta.49).
    - *"Retry the restore" could fail until a restart.* The rollback's
      in-place writes go through `nvs::write_blob`, which refuses for the
      rest of the boot any key whose failed write was over one NVS chunk
      (400 B, `nvs_budget::FailedWrites`). A retry over a 7-entry leftover
      (491 B) plans 12 entries (about 840 B); if its forward write lands
      with an error, or its cut-back fails, the end is item 14's (b) and
      every same-boot retry answered code 8 until a restart (the reviewer's
      R7). Ending (b)'s screen now depends on whether a key the retry
      writes, each chunk of its batch and `pcnt`, is blocked, or the
      registry is held (`personas::retry_needs_restart`, read before the
      additions move into RAM; an unreadable base counts as blocked):
      "Restart board / then retry" if so, "Restore failed / Retry the
      restore" otherwise (`backup::restore_failure_screen`, host-tested
      with both). A blocked key also dooms a same-boot retry after ending
      (a), which still answers code 8 after the hold; refusing such a
      restore before the card would turn code 8 into code 13 for hosts, so
      it is left as it is, and since item 16 its screen says to restart.
    - *The restart hold now stops derives.* After an Unknown end, flash can
      hold the new total while RAM lacks the additions, and a derive of
      one stored it a second time; the board's own export then carried the
      key twice and its import refused it (code 1). `capacity_check`
      refuses while the hold is set (`personas::REGISTRY_NEEDS_RESTART`;
      words made cause-neutral in item 16), so every `add` path does:
      NIP-46 derives over relay and USB (`heartwood_derive`,
      `heartwood_derive_persona`, the bundle press, which forwards the
      words), and the post-request sweep in `transport.rs`;
      `registrations_that_fit` fits none, so a bundle's pre-card check
      refused it as storage full (the restart words since item 16). A boot
      whose count read fails
      (`load_all`) now sets the same hold, since it loads nothing and the
      same duplicate would follow. Export carries each key once
      (`backup::export_selection`, one selection for the card, the header
      and the stream; a repeat is not counted unreadable), so a board that
      already holds a key twice, from any cause, can still back up and
      restore. Import stays strict: a file already written with a key twice
      still refuses.
    - *`add` read the count loosely.* `read_count_key` answered 0 on any
      error, so `add` with `pcnt` unreadable cut pc0 back to nothing and
      wrote one entry (the reviewer's R1: ten personas became one). Every
      read that places or sizes a write is strict now
      (`read_count_key_strict`): `add`, `capacity_check`,
      `registrations_that_fit` (an error fits none), `write_packed_count`'s
      read-back, and the legacy-count guards in `add` and the restore's
      base (a legacy count read as 0 would put `pcnt` over a legacy
      registry). Loose, and why: `read_count` for the export's unreadable
      figure and the pre-card room estimate (`restore_room` re-reads
      strictly), `migrate_if_needed` (a failed read migrates nothing and
      writes nothing; `add` then refuses), and `legacy_load_all` (loads
      only).
    - *Code 13's words* gain the board's screen: "board has no room for the
      backup's personas, or its persona storage needs repair or a restart
      (follow the board's screen); restore without personas" (heartwoodd
      and `scripts/lib/backup-stream.mjs`); the wire code is unchanged.
    - *Before the card.* The prefix check compares stored entries with what
      the host sent, not keys and counts only. The reviewer ruled this
      acceptable: a bridge-authenticated host learns at most whether
      plaintext entries past the count equal what it sent, which is less
      than an unauthenticated USB host can read from flash directly
      (docs/SECURITY-MODEL.md, physical access); nothing is derived.
    - *Code 8, precisely* (the reviewer's R2): every entry the board loads
      is as it was and nothing past the count is loaded; every chunk that
      held an entry is byte for byte as it was; an empty chunk blob past
      the count may be removed, and entries past the count inside the
      count's own chunk stay until the boot trim.
    Host tests: R7 as `ending_b_with_a_blocked_key_says_restart_then_retry`
    (both cases, then a restart), beside the unblocked
    `ending_b_is_cleared_by_a_retry_without_a_restart`; R6 and the boot
    case in `the_restart_hold_stops_a_derive_storing_a_key_twice`; R1 and
    the audit's cases in `an_unreadable_count_never_places_a_write`; R2 in
    `code_8_keeps_every_entry_but_may_drop_an_empty_chunk`;
    `backup::an_export_carries_each_key_once`.
16. **Follow-ups from the review of #333.**
    - *A one-off read error at boot lowered the count* (pre-existing, #74's
      reconcile). `reconcile_count` took any failed entry read for an
      absent entry and wrote the lower count, so one failed `blob_len` of
      pc0 under ten personas set `pcnt` to 0, the next `add` cut pc0 back to
      its own entry, and the board held one persona of ten after a restart
      (the reviewer's S6); lowered mid-chunk, the boot trim cut the chunk
      with no add at all. It now reads each chunk once and lowers the count
      only over what it read: a chunk NVS reports absent, or one that
      decodes to fewer entries than the count claims there. A read that
      fails is returned as an error. Once any boot journals have been
      resolved, a reconciliation error skips the trim and holds persona
      changes and master removal until restart. The board still starts
      USB and can serve the identities it could read. A persona-inclusive
      backup is refused if the count is unreadable. Pairing-only backups
      remain available. A chunk that is read whole but does not decode, or reports a
      length larger than any chunk, is read again: a second read that
      decodes is used, a subsequent absence is treated as a read error,
      and damage both reads see lowers the count to that
      chunk's start, as #74 intended. Kept, not stricter, because the
      alternative, refusing to boot past a damaged chunk, is #74's
      deadlock: every scan and removal fails and the owner reaches the
      wipe. Lowering over it loses nothing that was durable and writes
      nothing to the chunk: its bytes stay for a raw-dump recovery, the
      boot trim cuts nothing at a chunk boundary, `add` reads that chunk
      and refuses, and a restore refuses it as data past the count.
      Removal and rename of the personas before it work; derives fail, and
      readable chunks after it stay out of service, until it is repaired
      or erased, as before.
    - *Ending (a) with a blocked key looped.* A fresh pc1 over one NVS
      chunk that failed before commit answered code 8 with "Restore failed
      / Storage error", and every same-boot retry passed the pre-card
      check, took the card and failed the same way (the reviewer's S4).
      `restore_failure_screen` now shows "Restart board / then retry" for
      code 8 too when `retry_needs_restart` is true; the wire keeps code 8,
      and an unblocked code 8 still shows "Storage error". A restore that
      adds no persona never touches the registry, so `retry_needs_restart`
      is false for it and its code 8 keeps "Storage error" even while the
      registry is held.
    - *A key could still be stored twice* (pre-existing). An `add` whose
      `pcnt` write lands but reports an error returns an error, so RAM is
      not told and no hold is set, and a retried derive stored the key a
      second time; `heartwood_remove_persona` then removed one copy and the
      other loaded after a restart (S1). `add` now reads the registry under
      the count on flash (at most four chunks) and answers a key already
      there as stored, writing nothing; every caller then puts it in RAM,
      as for a new one, so the derive returns the identity. `load_all` now
      sets the restart hold on any read that fails after the count, the
      layout probe or a chunk read (S2, S3), not only the count read, since
      RAM then lacks personas flash holds. A derive at the cap of a key
      already on flash but not in RAM is still refused as storage full by
      the callers' own capacity check, which runs before `add`: no
      duplicate, but no adoption either.
    - *A held registry refused a bundle as storage full.* `BundleBoard`
      gains `registry_held` (`personas::registry_held`: the hold set, or
      the count unreadable), and a press that would register a name, the
      only press `registrations_that_fit`'s 0 refuses, is answered with the
      restart words (`BundleError::RegistryNeedsRestart`) at the storage
      full row, code -4 as before. A bundle that derives nothing is not
      affected, and the slot checks still come first. `capacity_check`
      answers an unreadable count with the same words.
    - *The restart words* no longer blame a restore, since the boot read
      sets the hold too: `REGISTRY_NEEDS_RESTART` is "persona storage could
      not be read; restart the board, then try again"
      (`persona_pack::REGISTRY_NEEDS_RESTART`, shared by the firmware and
      the bundle's refusal).
    Host tests: S6, both read ops on pc0 under 10 and on pc1 under 26, in
    `a_one_off_read_error_never_lowers_the_count`; a one-off corrupt read
    and a one-off absurd length, then damage read twice, in
    `reconcile_lowers_the_count_only_over_damage_read_twice`; S1 in
    `a_count_written_with_an_error_never_stores_a_key_twice`; S2 and S3 in
    `a_load_that_misses_entries_holds_derives_until_a_restart`; S4 and the
    unblocked code 8 in `ending_a_with_a_blocked_key_says_restart_then_retry`;
    the bundle's refusal in
    `owner_pairing::a_held_registry_refuses_a_derive_with_the_restart_words`;
    the code 8 and code 9 screens over every end with both values of
    `retry_blocked` in `backup::a_restore_answer_follows_what_is_on_flash`.
