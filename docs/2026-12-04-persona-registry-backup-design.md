# Persona registry in backups (design, 2026-12-04)

Status: design only, NOT BUILT. It follows the chunked backup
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
