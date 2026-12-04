# Chunked backup export and import (design, 2026-12-04)

Status: built on `feat/chunked-backup` (common, firmware, heartwoodd,
scripts), host-tested, NOT YET BENCH-RUN (checklist section 50). Section 13
records what was built where it differs from the design below, the measured
peaks of the real codec, and the contract Sapwood follows. It sits on phase C
(the cap of 32 pairings and paged slot lists,
`docs/2026-12-04-pairing-cap-32-and-paged-lists.md`), which is under review
and not merged. The numbers marked "measured" come from
`common/tests/backup_memory.rs`; everything marked "estimate" is reasoning,
not measurement.

The goal: a backup export and import that works for the family target on one
T-Display (classic ESP32, no PSRAM): three masters, about 15 identities
(personas), about 50 app pairings.

## 1. What the code does today

The brief for this design described the board as sending one encrypted file.
It does not. The facts, from the code:

- **The board sends and receives plaintext.** `firmware/src/backup.rs`
  writes a `BackupPayload` as plain JSON in one BACKUP_EXPORT_RESPONSE frame
  (0x51), slot secrets and the bridge secret included, and parses plain JSON
  from one BACKUP_IMPORT_REQUEST frame (0x52).
- **The host does all the cryptography.** Sapwood (`src/lib/backup.ts`,
  `encryptBackup` / `decryptBackup`) and heartwoodd (`heartwoodd/src/backup.rs`,
  `encrypt_backup` / `decrypt_backup`) seal the JSON as a v1 envelope:
  Argon2id (64 MiB, 3 passes, 1 lane) and XChaCha20-Poly1305 over the whole
  plaintext, base64 in a JSON file. Sapwood re-serialises the payload with
  `JSON.stringify` before sealing, so the file's plaintext is the host's
  bytes, not the board's.
- **A 64 MiB Argon2id cannot run on the board.** The T-Display has about
  80 KB free in total.
- **There is no relay path.** Backup is two cable frames. `relay.rs` serves
  them only in its cable arm (the WiFi loop serving USB), and the kind 24134
  management method set has no backup method. The bridge secret "never
  transits the relay path" (SECURITY-MODEL).
- **The cable already carries plaintext secrets.** SESSION_AUTH (0x21) sends
  the 32-byte bridge secret itself, and a bridge-authenticated host receives
  slot secrets in 0x51. The model is "USB is physical": bridge
  authentication plus a hold on the board.
- **Frames.** A frame's payload is at most 32,768 bytes (`MAX_PAYLOAD_SIZE`;
  the length field is 16 bits). The UART boards (T-Display, Heltec V3) run
  at 115,200 baud, about 11.5 KB/s, and the V4, V3 and T-Display each have a
  4,096-byte receive ring (`board.rs`). The WiFi loop reads a frame only when it polls USB.
- **Phase C's refusal.** An export over one frame is now NACKed `backup too
  large for one frame`, but only after `serde_json::to_vec` has built the
  whole JSON. Section 2 shows what that costs at the family target.

So for this design the file format and its AEAD are a host matter, and the
board's problem is a transport and RAM problem: produce and consume the
plaintext in pieces, never holding the whole of it.

## 2. Measurements

`common/tests/backup_memory.rs` (its own test binary, counting allocator, as
`pairing_heap.rs` and `list_clients_memory.rs`). Run with
`cargo test --features nip46,std --test backup_memory -- --nocapture`; CI's
`std` line runs it. Host figures, 64-bit. Peaks are bytes held at once above
the starting point; for an import the starting point already includes the
tables the board holds.

Fixtures:

- **board**: pairings as the board makes them (create, bind a key, grant
  signing on the first press, record one identity), as `pairing_heap.rs` and
  phase C's `add_typical_pairing_to`.
- **persona**: a family pairing: a strict policy of 7 methods and 12 kinds,
  bound to one of its master's five personas and approved for a second.
- **max-cap**: phase C's largest slot (8 client keys, 64 kinds, 16 grants, a
  64-byte label), with the 11 methods an import accepts.
- A four-note inventory on every export.

### Measured, host 64-bit

| Case | Apps | Tables held | Records on flash | v1 JSON |
| --- | ---: | ---: | ---: | ---: |
| board, 32 on one master | 32 | 14,475 | 4,442 | 29,603 |
| board, 17/17/16 (family count) | 50 | 22,626 | 6,925 | 45,802 |
| board, 32/32/32 | 96 | 43,425 | 13,326 | 86,519 |
| persona, 17/17/16 (family) | 50 | 30,658 | 9,825 | 53,002 |
| persona, 32/32/32 | 96 | 58,836 | 18,894 | 100,343 |
| max-cap, 32 on one master | 32 | 61,552 | 25,479 | 88,784 |

Today's code, modelled past the frame limit as if it were not there:

| Case | Export peak | Export largest alloc | Import peak | Import largest alloc |
| --- | ---: | ---: | ---: | ---: |
| board 32 on one | 78,025 | 32,768 | 60,306 | 28,648 |
| board 17/17/16 | 135,419 | 65,536 | 100,744 | 44,847 |
| board 32/32/32 | 262,471 | 131,072 | 173,062 | 85,564 |
| persona 17/17/16 | 149,369 | 65,536 | 113,702 | 52,047 |
| persona 32/32/32 | 289,255 | 131,072 | 197,990 | 99,388 |
| max-cap 32 on one | 273,795 | 131,072 | 177,535 | 87,829 |

The export holds a clone of every table, the JSON while `Vec` doubling
moves it, and `write_frame`'s copy. The import holds the frame payload, the
parsed payload, a rollback clone per master and a second clone of the new
table.

Phase C's refusal of an export past one frame branches off after
`serde_json::to_vec`, before the frame copy. Measured up to that point:

| Case | Peak to the refusal | Largest alloc |
| --- | ---: | ---: |
| board 32 on one (fits; no refusal) | 65,623 | 32,768 |
| board 17/17/16 | 123,191 | 65,536 |
| board 32/32/32 | 242,297 | 131,072 |
| persona 17/17/16 | 130,165 | 65,536 |
| persona 32/32/32 | 255,485 | 131,072 |
| max-cap 32 on one | 253,943 | 131,072 |

The peak is the moment the JSON vector doubles from 32 KB to 64 KB, holding
both blocks, beside the clone of every table.

The record stream (section 5), modelled in the same test:

| Case | Export peak, 4 KB chunks | Export peak, 8 KB chunks | Export chunks (8 KB) | Staged tables | Import peak, 3 KB chunks | Import peak, 8 KB chunks | Import largest alloc (8 KB) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| board 32 on one | 6,170 | 10,266 | 4 | 14,547 | 20,003 | 24,518 | 10,752 |
| board 17/17/16 | 6,170 | 10,266 | 6 | 22,650 | 28,330 | 32,815 | 8,143 |
| board 32/32/32 | 6,170 | 10,266 | 11 | 43,449 | 49,129 | 53,522 | 10,752 |
| persona 17/17/16 | 6,305 | 10,401 | 8 | 24,600 | 30,280 | 34,554 | 7,476 |
| persona 32/32/32 | 6,305 | 10,401 | 14 | 47,193 | 52,873 | 56,526 | 10,752 |
| max-cap 32 on one | 9,909 | 14,005 | 16 | 36,448 | 51,888 | 51,888 | 14,183 |

- The export's peak does not grow with the number of pairings: one chunk
  buffer and the record being written.
- The import's peak is the staged tables plus one chunk. Onto empty tables
  and over full ones it is the same, because the old tables move into the
  rollback list rather than being cloned. Staged tables are 0.41 to 0.49 of
  the JSON's size (signing and kind lists are stripped on import).
- The largest single import allocation is the staged `Vec` of a full master
  (32 x 336 = 10,752 B on the host), or for max-cap slots the record a save
  encodes (14,183 B).
- The test also checks that an export walked chunk by chunk rebuilds the same
  v1 JSON value as the one-frame export, that its manifest matches the bytes
  sent, and that a staged import leaves the same tables as today's import.

### Estimated, on the board

- `size_of::<ConnectSlot>()` is 336 B on the host and 224 B on a 32-bit
  target (measured on wasm32 as a stand-in, not on Xtensa);
  `GrantSnapshot` 112 B and 72 B. Text and key bytes are the same. So the
  board's tables and staging should be about 0.7 of the host figures, plus
  the ESP-IDF heap's per-block header (about 4 blocks a pairing). Estimate,
  not measured.
- Family target (persona 17/17/16): record-stream export about 10 KB;
  import about 21 KB above the tables already held (3 KB chunks). Today's
  code: the export reaches phase C's refusal only after holding about 85 KB
  (if the allocator can grow the JSON in place) to 117 KB (if it must move
  it), including one 64 KB block, since JSON bytes do not shrink on a 32-bit
  target; the import is over the frame limit, so impossible.
- Free heap at the family target: the owner's board has about 80 KB free and
  a 70 KB largest block with 6 apps. 44 more family pairings hold about
  19 KB more (estimate), leaving about 60 KB. A 21 KB staged import fits;
  today's export, even its refusal, does not. Bench before trusting either.
- 96 pairings (32 on each of three masters) is a RAM projection only: phase
  C's model has the T-Display's NVS reach `storage_full` at about 50 over
  three identities.

## 3. Decisions for the owner

| # | Decision | Recommendation |
| --- | --- | --- |
| D1 | "No plaintext secret crosses the wire." It does today on USB, and nothing in this design changes that. Keep the "USB is physical" model (bridge auth plus a hold, never over a relay), or seal on the board (section 9, option S3)? | Keep it for this change, and say so in SECURITY-MODEL. Sealing on the board is a separate design (S3), not needed for the family target. |
| D2 | File format: keep the v1 envelope, or move to a v2 with per-section or STREAM AEAD? | Keep v1, unchanged. The host seals, and a host has the RAM. Old backups restore, new backups stay readable by every Sapwood and heartwoodd. |
| D3 | Chunk unit: whole records (a header, one master, one slot) or bytes of the v1 JSON? | Records. Each parses alone on the board; byte chunks need a resumable JSON parser in firmware. |
| D4 | Export: host-pulled chunks after one hold (a read session that lives up to 30 s idle), or the board pushes every chunk in one burst? | Host-pulled, as phase C's pages and OTA's chunks are. The session is bounded (section 6.4), checked against a table generation counter, and the host verifies a digest before it seals. |
| D5 | Import: stage everything, then one hold, then apply with today's full rollback; or apply per master to save RAM and give up rollback across masters? | Stage everything. Measured staging is about 30 KB on the host at the family target, about 21 KB estimated on the board, and the guarantee stays as it is. Per-master apply only helps over a full board, not the usual restore onto an empty one. |
| D6 | Capability: where does a USB host learn the board streams? | A `capabilities` array in FIRMWARE_INFO, first entry `backup_stream_v1`, also listed in `get_status.capabilities`. The export can also be detected by reply shape. |
| D7 | Should new hosts still send the one-frame import to a board that streams, when it fits? | No. Always stream when the board advertises it: one path, and a staged import of a backup that fits one frame costs about a third of the one-frame import's heap (measured: 20.0 KB against 60.3 KB for 32 pairings). |
| D8 | Chunk budgets. | Export 8,192 B, as phase C's pages. Import 3,072 B, under the 4,096-byte receive ring, so a chunk that arrives while the WiFi loop is busy is not lost to an overrun. The board states both. |
| D9 | Heltec V4: it has about 2 KB spare on main and is paused. Build the stream for every board (the V4 then needs room first), or only for the T-Display behind a cargo feature? | Every board from one codebase, merged only once the V4 fits or is formally dropped. If the V4 must stay buildable meanwhile, a `backup-stream` feature off on the V4. |
| D10 | Phase C's refusal builds the whole JSON before refusing it (section 2: 130 KB peak on the host at the family target, with a 64 KB block). Fix it first, on its own? | Yes. Count the JSON before allocating (as `encode_list_clients_reply` does), so a board past one frame refuses without the allocation that could reset it. Small, independent of the rest. |
| D11 | A relay path for backup? | No. It would move the bridge secret over the relay, which the model rules out. |

## 4. File format

Keep the v1 envelope byte for byte: `{version: 1, kdf: "argon2id",
kdf_params, salt, nonce, ciphertext}`, XChaCha20-Poly1305 over the whole v1
`BackupPayload` JSON. The host reassembles the record stream into that JSON
and seals it as it does today. The KDF and its parameters are unchanged.

The board cannot authenticate the file: it never holds the passphrase or the
key. "Authenticate everything before applying anything" is therefore two
checks, in order: the host opens the whole envelope (the Poly1305 tag over
all of it) before it sends BEGIN, and the board checks the transfer's
manifest (section 6.2) before the hold. A bridge-authenticated host that
lies about the file's contents is outside the model, as it is today: the
board's defences against it are the per-slot sanitisation and the card.

The streamed-AEAD options, by where they would run:

- **The keystream and an incremental Poly1305 on export.** XChaCha20 is a
  stream cipher and Poly1305 can be fed piece by piece, so a sealer can
  produce exactly v1's ciphertext and tag a chunk at a time. This is the one
  way a sealer on the board could keep v1 byte-identical. Its cost is on the
  open side: the tag comes last, so a board opening such a file must either
  hold all the ciphertext or read it twice (verify, then decrypt and apply),
  and it would still need the key, which only Argon2id over the passphrase
  gives. Not needed while the host seals.
- **Per-section AEAD or STREAM** (a nonce prefix, a chunk counter and a
  last-chunk flag in each nonce, the header as associated data, so
  truncation, reordering and splicing fail chunk by chunk) and
  **per-identity sections**: what a board-side sealer would use (option S3,
  section 9). A new file version.

Why not a v2 now:

- A whole-message AEAD's tag comes last, which matters only to a sealer that
  cannot hold the message. Sapwood and heartwoodd can hold 100 KB.
- Per-section AEAD, STREAM (a nonce prefix, a chunk counter and a last-chunk
  flag in each nonce, so truncation, reordering and splicing fail) or
  per-identity sections would only matter if the board sealed (option S3 in
  section 9). They are written down there.
- A v2 file is unreadable by every Sapwood and heartwoodd in the field.

Truncation and splicing of the file are already covered: one tag over the
whole plaintext, under a key from a per-file salt.

## 5. The record stream

A record is `[tag u8][len u16 BE][len bytes of JSON]`. Tags:

| Tag | Body | Export | Import |
| --- | --- | --- | --- |
| `H` | `{"v":1,"created_at":0,"device_id":"<hex>","bridge_secret":"<hex or empty>","masters":N,"note_inventory_unreadable":U}` (U omitted when 0) | first | first; only `v`, `bridge_secret`, `masters` are read |
| `M` | `{"slot","label","mode","derivation_version","pubkey","slots":n}` | one per master | one per master |
| `S` | one `ConnectSlot`, exactly as v1 writes it (the exported form, owner names stripped) | `n` after their `M` | `n` after their `M` |
| `I` | the `note_inventory` array, at most 16 entries | last | optional, shape-checked and dropped |

Order: `H`, then for each master its `M` and its `n` `S` records, then `I`
on export. Record count = 2 + sum of (1 + n) on export. With 8 masters of 32
pairings that is at most 266, so a `u16` index addresses any record.

Rules:

- A record must fit one frame. A chunk is whole records, filled to the
  budget; a record bigger than the budget travels alone. A pairing's label
  has no length cap, so a label in the tens of KB could pass one frame: that
  pairing cannot be exported or imported (refused by name), as phase C's
  lists already refuse it.
- Unknown JSON fields in a record are tolerated, as today (no
  `deny_unknown_fields`). Unknown tags are not: Malformed.
- The host builds v1 from records: `H` gives `created_at`, `device_id`,
  `bridge_secret`, `note_inventory_unreadable`; each `M` becomes a master
  with `connection_slots` from its `S` records (`slots` dropped); `I` becomes
  `note_inventory`. The test checks this rebuilds the one-frame export's
  value exactly.
- On the board, the cursor is computed, not stored: record `k` is found by
  walking the table lengths. Counting and hashing serialise each record
  through one reusable scratch buffer and serde_json's `Vec<u8>` writer, the
  one the firmware already links, so no new serialiser is monomorphised
  (the image-size lesson of `encode_list_clients_reply`).

## 6. Wire

All new frames need an authenticated bridge session, as 0x50/0x52 do today
(NACK `bridge auth required`). Free numbers 0x68 to 0x6E are used.
Integers are big-endian.

### 6.1 Export

| Frame | Direction | Payload |
| --- | --- | --- |
| 0x50 BACKUP_EXPORT_REQUEST | host to board | empty: one frame, exactly as today. `[0x01]`: a record stream. |
| 0x68 BACKUP_STREAM_BEGIN | board to host | `[ver=1][session 8][records u16][bytes u32][sha256 32][budget u16]` (49 B) |
| 0x69 BACKUP_CHUNK_REQUEST | host to board | `[session 8][from u16]`; `from = 0xFFFF` ends the session |
| 0x6A BACKUP_CHUNK | board to host | `[session 8][from u16][next u16][records...]`; `next = 0xFFFF` after the last record |

Flow: the host sends `0x50 [0x01]`. The board reads the inventory before
the card, as today, so the card's note and `UNREAD` counts are what the
hold approves, and keeps it for the session (at most 16 entries), so the `I`
record sent is that same inventory. It puts up the same export card (counts,
`UNREAD`, `+amt/mint`) and waits for the hold. On approval it makes a
session id from the RNG, runs one pass over every record (count and SHA-256, no buffer), and
answers 0x68. The host walks `from = 0, next, ...` until `next = 0xFFFF`,
checks the records, bytes and digest, rebuilds the v1 JSON, sends `from =
0xFFFF`, and seals. The board shows "Backup exported" when the session ends.

A board that does not stream ignores the payload byte and answers 0x51 (or
phase C's NACK, or, before phase C, nothing past one frame). The host reads
the reply type: 0x51 is a complete one-frame backup, 0x68 a stream. Checked
against releases from v0.9.3 to v0.18.0-beta.43: neither the USB loop's nor
the WiFi loop's export arm ever passes the frame's payload to
`handle_export`. A locked board NACKs every backup frame with an empty
payload, and a board with no identity NACKs `no identity: provision first`,
as today.

Consistency (as built; see 13.1): before serving each chunk the board
counts and hashes the whole stream again through one scratch buffer and
compares it with the session's manifest. Any difference is NACKed `backup
changed; export again` and the session ends. The host's digest check is the
backstop.

### 6.2 Import

| Frame | Direction | Payload |
| --- | --- | --- |
| 0x6B BACKUP_IMPORT_BEGIN | host to board | `[ver=1][records u16][bytes u32][sha256 32]` (39 B); version 2, `[ver=2]...[personas u16]` (41 B), persona registry design 7.2 |
| 0x6C BACKUP_IMPORT_ACK | board to host | `[session 8][next u16][budget u16]` |
| 0x6D BACKUP_IMPORT_CHUNK | host to board | `[session 8][from u16][records...]` |
| 0x6E BACKUP_IMPORT_COMMIT | host to board | `[session 8]` |
| 0x53 BACKUP_IMPORT_RESPONSE | board to host | as today: `[0x01]`, or `[0x00, code]`; ends the session |

Flow: the host decrypts the file, matches masters (as today), builds records
(no `I`), and declares the stream in 0x6B. The board checks the version and
that the heap can take about half the declared bytes plus a reserve (the
measured staged-to-JSON ratio is at most 0.49), and answers 0x6C with `next =
0` and its budget. Each 0x6D's records are parsed one at a time and staged:

- `H` must come first; its `masters` is the number of `M` records to follow.
- `M`: more than 32 declared slots is refused at once (code 3), a pubkey seen
  before is refused (code 5). An unmatched master's slots are still
  validated, then dropped, so validation stays as strict as today.
- `S`: parsed and passed through `sanitise_imported_slot` as it arrives
  (code 4 on failure), then pushed onto its master's staged table, reserved
  fallibly at the declared count.
- The chunk's payload is scrubbed once parsed, as `frame.scrub_payload` does
  today. The bridge secret is held as `Zeroizing`.

Any refusal ends the session with a 0x53 refusal and drops the staging.
Nothing has been written.

At 0x6E the board requires the session to be complete: the record count,
byte count and SHA-256 of the records it accepted must equal what 0x6B
declared (else code 10, below). Then, exactly as today: remove ambiguous
keys, migrate grants, refuse duplicates, require a match (code 6), put up
the RESTORE card, and on the hold apply.

The one-frame 0x52 stays for old hosts. Its handler parses the payload into
the same staged form and runs the same commit, so both paths share one
validator, one card and one apply.

### 6.3 Resume and failure

- **Export.** A chunk request is a read addressed by record, so a lost or
  corrupted chunk (CRC failure on the host) is asked for again with the same
  `from`. Nothing on the board changes.
- **Import.** The board's `next` is the only cursor. `from == next`: parse
  and advance. Any other `from` (a retransmission after a lost ACK, or a
  host ahead of the board) is answered with a 0x6C carrying the current
  `next`, and nothing is parsed; the host resends from there. Records are
  whole within a chunk, so a resend never splits one.
- **Abandonment.** A session ends after 30 s with no frame for it, on a new
  0x50 or 0x6B (which replaces it), on any 0x53, and on restart. Staging is
  RAM only. One transfer at a time: an export and an import never coexist.
- **Nothing is applied before COMMIT and the hold.** A partial, refused,
  expired or corrupt transfer leaves the board exactly as it was.
- **One hold covers the restore.** The RESTORE card at COMMIT approves the
  whole staged set, which cannot change after the digest check. The bridge
  secret keeps its own separate card (FW-H2), as today.

### 6.4 The export's standing read

After the hold, the session lets the host read the approved backup for as
long as it lives. Bounds: the 8-byte session id (only the host that started
it has it), bridge authentication on every request, 30 s idle, the
generation check (it can only read what the card approved), and it ends on
completion, a new backup frame or a restart. Retrying a chunk therefore needs
no second hold. This is decision D4.

### 6.5 In the WiFi loop

- `cable_frame_card`: 0x50 is already `Always`. 0x6E (COMMIT) is `Always`.
  0x68 to 0x6D raise no card: `Never`. The ui-preview scan that pins which
  arms reach the button must include the COMMIT arm.
- A COMMIT refused `approval on screen` (a relay card up) keeps the staging;
  the host retries.
- A chunk frame takes milliseconds to serve, so no silence credit is due. The
  export card and the RESTORE card already hold the loop as today's cards do.
- Interleaving: frames that are not backup frames are served normally between
  chunks. Sapwood queues its round trips one at a time, so a status poll can
  fall between two chunks; heartwoodd takes the port per call and should hold
  it for the whole walk.
- Transfer time at 115,200 baud: about 5 s for the family target, about 9 s
  for 96 pairings (estimate, wire speed plus turnarounds).
- An abandoned import keeps its staging (about 21 KB, estimated) until the
  30 s expiry, beside the relay sessions. While an import session is open
  the loop does not dial a secondary relay or a home-return session, so the
  staging and a third TLS session never compete; a primary dial is not held
  off. Chunks arrive milliseconds apart, so 30 s is ample.

### 6.6 New refusal codes

`ImportRefusal` codes are wire format: add, never renumber.

- 10 `TransferIncomplete`: the stream did not arrive whole (count, bytes or
  digest differ, or a COMMIT before the last record). Nothing was changed.
- 11 `LowMemory`: the board could not stage the restore. Nothing was
  changed. (BEGIN refuses with it when the declared size will not fit.)
- 12 `PersonaMismatch` and 13 `PersonaRoom` (stream version 2, from the
  persona registry design, section 7): a carried persona that does not
  re-derive under the board's identity, and additions the registry or
  flash cannot take. Both before the card; nothing was changed.

New NACK reasons: `backup session unknown` (a stale or wrong session id),
`backup changed; export again`.

## 7. Restore semantics and RAM

Unchanged in effect:

- Every slot is sanitised and re-validated before the card; signing and kind
  ceilings are stripped; the inventory is looked at and dropped; the note
  locker is never touched.
- After the hold, per matched master in order:
  `recover_pairings_for_backup_restore` (#321's in-place recovery, after the
  hold), replace the table, persist. On a failure, the masters already
  restored are rolled back durably (`restore_slot_state_durably`), and the
  answer is code 8 or 9 as today.

Changed in how:

- The new table moves into the engine (`mem::replace`) instead of being
  cloned, and the old one moves into the rollback list instead of being
  snapshotted by clone. Measured: the import's peak is the staged tables plus
  one chunk, onto empty or full tables alike.

Single pass against two passes. A two-pass import (verify everything, then
send it again and apply master by master) holds one master at a time only if
it gives up rolling back across masters, because the old tables must stay for
rollback until the last save and the new ones are resident anyway. Onto an
empty board, the usual case after a wipe, there are no old tables to free. So
single pass, with the whole stream verified before the hold, gives the same
peak as two passes with rollback, half the transfer and a simpler protocol.

If the bench shows the family import does not fit, the next step is to keep
rollback copies as compact records (the measured records are 0.3 to 0.4 of
the tables they encode) rather than to drop rollback.

## 8. Compatibility

| Host | Board | Export | Import |
| --- | --- | --- | --- |
| old Sapwood or heartwoodd | new | 0x50 empty: one frame as today; over one frame, phase C's NACK. Unchanged for small backups. | 0x52: as today up to one frame (now through the shared commit, same codes). Larger: the host cannot send it. |
| new | old, phase C | 0x50 `[0x01]`: the payload is ignored, 0x51 or NACK `backup too large for one frame`. The host uses 0x51 as complete and names the NACK. | No `backup_stream_v1`: one frame if it fits, else "update the signer's firmware". |
| new | old, before phase C | as above, but past one frame the board sends nothing (a 35 s timeout). | as above. |
| new | new | stream | stream |
| heartwoodd Soft mode | none | unchanged (no board) | unchanged |

Files:

- **An old backup on new firmware**: the file is v1 and unchanged, so the
  host decrypts it and streams it. Missing `derivation_version` defaults to
  0 as today.
- **A backup taken by streaming, on older firmware**: it is the same v1
  file. It restores wherever its matched masters fit one frame and the old
  cap rules (16 per identity, indices below 16 on cap-16 firmware, refused
  there as code 1). Past one frame the host says the firmware must be
  updated.
- **New host, new file, any board**: no new file version exists, so nothing
  to downgrade.

Capability: `backup_stream_v1` in a new `capabilities` array in
FIRMWARE_INFO (answered to any USB host, locked or not; it discloses
nothing), and in `get_status.capabilities`. Without it, a host assumes one
frame. Sending 0x6B to a board without it is harmless: the USB loop NACKs an
unknown frame empty, the WiFi loop NACKs `unknown frame`.

## 9. Security

- **Plaintext over USB (D1).** As today: the plaintext crosses the cable to a
  bridge-authenticated host, after a hold, and never a relay. This design
  adds no new path for it and keeps the same gates on every new frame.
  SECURITY-MODEL should say plainly that the board's export is plaintext and
  the file's encryption is the host's.
- **Options considered for sealing on the board** (not recommended now):
  - S2: the host derives the Argon2id key and hands it to the board, which
    seals. The host then holds key and plaintext alike, so this defends only
    against someone reading the cable, who already sees SESSION_AUTH's
    secret. No gain.
  - S3: the board seals under a key derived from a master secret (for
    example HKDF over the master's secret with a fixed label), per master
    section, as STREAM chunks with XChaCha20-Poly1305, which the firmware
    already links (`allocation_journal.rs`). The host never sees slot
    secrets, and a restore needs the same master provisioned, which a
    restore already requires. Costs: Sapwood loses its preview of labels and
    counts unless a cleartext manifest is added; matching and the "keep my
    bridge secret" choice move to the board; Soft mode reads it only by
    deriving the same key; a new file version. A real improvement for a
    compromised Pi, and its own design.
- **KDF unchanged**, because the file is unchanged.
- **No splicing.** The file: one tag over everything. The transfer: a
  random session id per BEGIN, the stream's record count, byte count and
  SHA-256 committed before the first record, and a sequential record cursor.
  The host checks the export's manifest before sealing; the board checks the
  import's before the hold. Chunks from two transfers cannot be mixed
  without one of those failing.
- **Note secrets stay out.** The `I` record is built by
  `build_note_inventory`, which has no constructor taking a secret. On
  import an `I` record goes through `inspect_imported_inventory` and is
  dropped; no import path reaches the locker.
- **The inventory still travels**: `I` and `H`'s `note_inventory_unreadable`
  rebuild v1's two fields.
- **Fails closed.** Unknown version in BEGIN or 0x68: refused. Unknown tag:
  Malformed. Short, long, reordered or altered stream: code 10 on import, a
  host refusal on export. A host that asked for a stream and got 0x51 is
  talking to firmware without one, and 0x51 is complete or absent (one
  frame, one CRC). A host must not fall back to 0x52 when the board
  advertises streaming.
- **Authority.** Sanitisation, signing stripped, the slot cap at `M`, the
  duplicate check, the bridge secret's own card: all as today, all before
  any write.
- **State.** Sessions are RAM only: nothing new in PERSISTENT-STATE.
- **Metadata.** Nothing new identifies a phone or a board across boots. The
  session id is random per transfer; stream sizes reveal table sizes, as the
  one-frame export always has, over the same cable.

## 10. Image size

Measured as built (13.4): the T-Display release image grew by 22,896 bytes,
above the estimate below. The estimate, as written before the build: New code: the record writer and reader
(mostly existing serde code; two small new record types), the cursor, the
manifest pass, two session state machines, four new frame arms (0x69,
0x6B, 0x6D, 0x6E) and a changed 0x50 in each of `main.rs` and `relay.rs`, the generation counter, and a FIRMWARE_INFO field.
SHA-256 and serde_json are already linked. Estimate: 8 to 14 KB per image,
assuming one serde_json writer type throughout; with separate counting and
hashing writers it could be several KB more. The shared commit could save a
little in the legacy import.

- **T-Display**: CI's latest main build on 2026-12-04 reports 2,241,728 of
  3,145,728 bytes (71%), about 900 KB spare. Phase C's M4 release build was
  2,323,072 (CLAUDE.md; the M4's figures run above CI's). Room either way.
- **Heltec V4** (paused): main leaves about 2 KB spare, and the site-link
  branch is already over. This does not fit without making room (D9).

## 11. Work breakdown

**common**

- `backup_stream.rs` (new): tags and framing; `ExportCursor` (record at an
  index from table lengths); the manifest pass and chunk encoder (one buffer,
  `try_reserve_exact`, one writer type); `ImportStager` (the `H (M S{n})* [I]`
  state machine, caps, duplicates, per-record sanitise, fallible reserves);
  the commit plan shared with 0x52. Host tests: the v1 round trip value for
  value; truncation, reordering, duplication, splicing two streams, unknown
  tag and version; every refusal code; a record past the budget; a label past
  one frame; the inventory dropped on import.
- `backup.rs`: `ImportRefusal::TransferIncomplete = 10`, `LowMemory = 11`,
  added to the pinned-codes test; count-before-allocate for the legacy export
  (D10).
- `types.rs`: frames 0x68 to 0x6E, and `cable_frame_card` (0x6E `Always`,
  the rest `Never`) with its test.
- `tests/backup_memory.rs`: point it at the real codec; keep the ceilings.

**firmware**

- `backup.rs`: the streamed export (card, session, manifest, chunks, end),
  the streamed import (begin with heap admission, chunks, commit), the
  shared commit with move-based apply and rollback, the legacy paths on it.
- `policy.rs`: `tables_generation`.
- `main.rs` and `relay.rs`: frame arms, the 30 s session expiry, FIRMWARE_INFO
  `capabilities`, `get_status.capabilities`.
- ui-preview: the scan for card-raising arms includes COMMIT.
- Build every board's image and record the size deltas.

**heartwoodd**

- `backend/serial.rs`: `backup_export` sends `0x50 [0x01]`, walks a stream or
  takes 0x51; `backup_import` streams when FIRMWARE_INFO lists
  `backup_stream_v1`, else one frame if it fits. Hold the port for the walk.
  Tests against a fake serial: stream, one frame, a lost chunk, a changed
  table, a bad digest.

**Sapwood** (another session's checkout; a follow-up there)

- `backup.ts`: `exportBackup` walks the stream into the same `BackupPayload`;
  `importBackup` streams when capable; messages for codes 10 and 11 and the
  new NACKs; code 3's text says 32 on capable boards. Tests with the fake
  transport, including resume.

**scripts and docs**

- A bench driver for the stream, pure half in `scripts/lib`, node-tested.
- `docs/HARDWARE-TEST-CHECKLIST.md` section 50: fill a T-Display to the
  family target; free heap and largest block before, during and after an
  export and an import, in both modes; a restore onto a wiped board and over a
  full one; a pulled cable mid-transfer (board unchanged); an old Sapwood
  against the new firmware.
- SECURITY-MODEL (the plaintext-over-USB statement, the new frames), llms.txt,
  CLAUDE.md, and the contract copied from section 6.

## 12. Risks and open questions

1. **Phase C's refusal can itself fail** at the family target: it builds a
   45 to 53 KB JSON before refusing (measured on the host: 123 to 130 KB peak
   with a 64 KB block; estimated on the board: 85 to 117 KB). On a board with
   about 60 KB free that allocation is expected to fail, and a failed
   allocation aborts: a reset, not a NACK. Not bench-run. D10 fixes it.
2. **Staging competes with TLS.** About 21 KB estimated on the board, beside
   one or two relay sessions. Mitigated by the admission check and fallible
   reserves, but serde's own allocations while parsing a record are
   infallible: running out mid-record is an abort and a reset, with nothing
   applied. Bench it.
3. **The receive ring.** 4,096 bytes on the V4, V3 and T-Display; the 3,072-byte import
   budget keeps a chunk inside it. A record past that still travels, at the
   risk of a retry.
4. **The generation counter** must be bumped on every path that changes a
   table. A missed path costs a re-export (the host's digest check), never a
   mixed file.
5. **Interleaved host traffic.** Served normally between chunks; heartwoodd
   should hold its port lock for the walk.
6. **V4 image size** (D9).
7. **The persona registry is not in a backup.** `BackupPayload` carries
   masters and their pairings, not personas. Whether a family restore needs
   the 15 personas re-derived first, and whether the backup should carry the
   registry, is outside this design and worth deciding separately.
8. **Unbenched figures.** Every board figure above is an estimate from host
   measurements.

## Decisions (owner, 2026-12-04)

All recommendations accepted:

1. Plaintext over USB stays, under the "USB is physical" model; SECURITY-MODEL says so plainly. On-board encryption is a separate design.
2. The backup file format (v1) is kept byte for byte.
3. Export: one hold, then the host pulls whole records (header, master, pairing, note inventory), with a session id, a 30 s idle end, an abort on any table change, and a SHA-256 the host checks before sealing.
4. Import: declare count, bytes and SHA-256, send every record, board checks, then one hold, then apply with today's rollback across masters. New hosts always use the chunked import.
5. Heltec V4: out of scope while Heltec releases are paused.
6. The persona registry joins the backup as a follow-up, as another record type in the same stream.

## 13. As built (2026-12-04)

### 13.1 Deviations from the design

- **No generation counter.** An export session re-counts and re-hashes the
  stream before each chunk (`backup_stream::serve_export_chunk`) instead of
  recording `PolicyEngine::tables_generation`. It catches every change to
  what the card approved, whichever path made it (a saved pairing, a label,
  a new identity, the bridge secret, a master's label), needs nothing kept in
  step with the write paths, and does not end an export on a write that
  changed nothing (`record_identity` can take a table mutably without
  changing it). It costs a pass over every record per chunk; its time on the
  board is not bench-run. The
  manifest of the redacted view counted before the card must also have the
  same records and bytes as the real one counted after the hold.
- **A pairing too large to travel is refused before the card**, by name:
  `backup pairing too large: identity <m> slot <i>` (or `backup identity too
  large: identity <m>` for a master's label). Each record is bounded on
  phase C's escaped floor (`policy::slot_json_floor`, `json_string_len`)
  before it is written, so a stored label of control bytes is refused at a
  2.5 KB peak (measured) rather than serialised first.
- **Duplicate identities are refused at COMMIT, not at `M`**: in today's
  order (sanitise every slot, migrate grants, then duplicates, then match),
  so the stream and the one frame answer the same code for the same file.
- **The host's import stream carries `I`** when the payload has an
  inventory. The board shape-checks it for the log and drops it, as the one
  frame does; the restore never reads it.
- **Every staging step asks the heap first** (`backup_stream::HeapRoom`):
  BEGIN asks for half the declared bytes plus 4 KiB (one chunk and a
  parse), each identity's table
  is reserved fallibly at its declared count, and every record's parse asks
  for twice its JSON. The firmware's answer (`backup.rs` `BoardHeap`) wants
  12 KiB free beside the step and a largest block for it (capped at 16 KiB).
  At the family target (about 46 KB of records) BEGIN so wants about 39 KB
  free, against the roughly 60 KB section 2 estimates for the owner's
  T-Display at the family target; a live secondary session may take that
  below it, and the import is then refused code 11 with nothing changed.
  serde's own allocations inside a parse remain infallible. Figures not
  bench-run.
- **A record's parse is bounded, not only its heap check** (review,
  2026-12-04). A pairing's lists (`allowed_methods`, `allowed_kinds`,
  `authorized_pubkeys`, and the same two lists in its `g4` policy) are read
  to at most four times their caps (`slot_codec::bounded`): not the caps
  themselves, because the reader has always taken a legacy table the loader
  then refuses (the pairing golden corpus pins one with 40 methods), and an
  imported pairing over a cap is still refused as code 4, not as an
  unreadable file. The note inventory and the header's unreadable count are
  read by visitors that accept any well-formed JSON without building a
  `serde_json::Value`; an inventory of more than 16 entries is counted, not
  kept (`NoteInventory::OverCap`, which heartwoodd re-serialises as no
  inventory). `common/tests/backup_record_memory.rs` measures the review's
  hostile records (about 30 KB each, once 131 KB to 1 MB in one allocation)
  at 3 KB at most. A one-frame file's own lists are capped too: an
  identity's pairings at 32 kept (the rest read whole, wiped, and refused
  code 3 at the list's end, so the code is today's; a later part of the
  file that would have been malformed is not reached), identities at 32
  (`MAX_BACKUP_IDENTITIES`, four times a board's eight, past that code 1; a
  Soft-mode keystore with more could not round-trip), and a streamed header
  is held to the same identity cap. A file of 307 minimal pairings on one
  identity, once 172 KB in one allocation, now costs a full table's. One
  long string still costs its length (a 30 KB label is 30 KB, its escaped
  form a scratch buffer up to twice that), so before each record's parse
  the board asks for one block of twice the record
  (`HeapRoom::block_for`), not only for the total.
- **The RESTORE card is due whenever a restore changes a pairing** (review).
  `RestorePlan::prompt` counts the matched identities it empties: none of
  their pairings in the backup, and the board holds some or cannot read the
  table (`PolicyEngine::restore_replaces`: a quarantined table, which the
  restore's recovery erases). The card says so: `Restore N slots? / and
  empty M identities`, or `Empty M identities? / backup holds no slots`
  (`backup::restore_card`; ui-preview checks the widest on every panel). A
  restore with no card writes no table: every table in it is empty over an
  empty, readable one. A `bridge_secret` that is not 64 hex digits
  (`backup::bridge_secret_bytes`, which the firmware also decodes the secret
  it installs with) is treated as none on both paths, so a file carrying
  only such a secret is code 2.
- **A session lives on progress, and 3 minutes at most** (review). The 30 s
  idle end counts from the last progress: an export chunk served from
  further on than any before it, an import chunk that moved the cursor, or
  a COMMIT the WiFi loop refused for a relay card. A chunk asked for or sent
  again, from the wrong place or empty, is answered but is not progress. A
  session ends 3 minutes after the export's hold or the import's BEGIN
  whatever arrives (`SESSION_MAX_MS`): it holds off the WiFi loop's second
  relay and home return, and anyone who can publish can keep a relay card
  up. Three minutes is the family transfer several times over plus the 90 s
  a host offers COMMIT under a relay card. The cap is per session: a
  bridge-authenticated host that sends BEGIN again opens a fresh one, with
  no card, and so can keep the dials held off; that is within "USB is
  physical" and has no cooldown.
- **Staged pairings' secrets are wiped** when the staging is dropped unused
  (`backup::StagedSlots`: expiry, refusal, decline, a new transfer), as is
  a pairing the sanitiser refuses while it is staged. The one-frame path
  puts every identity's pairings and the bridge secret under wiping owners
  before its first check, so its early refusals wipe them too. Not covered: the copies serde makes while parsing (a slot's hex secret string,
  a one-frame file's `Vec` growth) and the slot codec's projection hash
  buffer, which predate this change and are dropped unwiped.
- **Both transfer kinds hold off the secondary and home-return dials** in
  the WiFi loop, not only an import: a chunk buffer and a third TLS session
  should not compete either.
- **The end of an export** (a chunk request from 0xFFFF) is answered ACK.
  A chunk that cannot be written for low memory is NACKed `low memory` and
  the session stays; a request past the last record is NACKed `bad backup
  cursor` and the session stays.
- **Under a relay card**, the stream's frames that raise no card (0x69, 0x6B,
  0x6D) are still served, and the export's closing screen is drawn only once
  the panel is free. COMMIT is refused `approval on screen` before the
  session is consumed, and a refusal that names the open import keeps its
  staging for the next COMMIT (`StreamSessions::commit_deferred`), within
  the 3-minute cap. The refusal is `poll_usb_frame`'s generic card gate,
  which runs before the COMMIT arm (0x6E is a card frame), so the deferral
  is there, for an authenticated bridge session only; ui-preview's
  `a_commit_refused_under_a_relay_card_keeps_its_staging` pins it. heartwoodd and the bench driver offer COMMIT every 2 s
  for 90 s: a 45 s enrolment card and its 20 s result hold fit, as does a
  card already queued (queue TTL 90 s).
- **heartwoodd's import answers** now keep the owner apart from the board,
  as phase C's NACK mapping does: code 7 is 409, every other refusal code is
  422 with its words; a bare answer from older firmware keeps its old 409.

### 13.2 Wire as built

As section 6, with these details:

- 0x50 with any payload other than `[0x01]` is the one-frame export, as every
  earlier firmware treats it.
- 0x68's `budget` is 8,192; 0x6C's is 3,072. A chunk holds whole records to
  the budget, a first record past it alone. The largest record is
  `MAX_PAYLOAD_SIZE - 12` (32,756 bytes).
- NACK reasons: `bridge auth required`, `backup session unknown`, `backup
  changed; export again`, `bad backup cursor`, `low memory`, `export failed
  on the board`, `backup too large`, `backup pairing too large: identity <m>
  slot <i>`, `backup identity too large: identity <m>`, `approval on screen`
  (WiFi loop, COMMIT), `declined on the board` (the export card).
- 0x53 codes 10 and 11 as 6.6. A BEGIN the heap cannot take answers 11; a
  record or byte past the declaration answers 10 at once. Hosts word code 8
  "board could not save the pairings; nothing was changed": a failed save
  with a verified rollback, not always a full partition.
- FIRMWARE_INFO: `"capabilities":["backup_stream_v1"]`, beside
  `max_client_slots`. `get_status.capabilities` lists it too.

### 13.3 Measured peaks (host, 64-bit, `common/tests/backup_memory.rs`)

| Case | Export today | Stream BEGIN | Stream chunk | Import today | Stream import | Refused (10) | Low memory (11) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 32 on one | 65,623 | 3,077 | 11,085 | 60,306 | 20,467 | 19,687 | 19,687 |
| family 17/17/16 | 123,191 | 3,077 | 11,085 | 100,744 | 29,260 | 28,439 | 28,439 |
| 32/32/32 | 242,297 | 3,077 | 11,085 | 173,062 | 50,059 | 49,092 | 49,345 |
| persona family | 130,165 | 4,375 | 11,181 | 113,702 | 31,210 | 29,904 | 30,040 |
| max-cap 32 on one | 253,943 | 10,861 | 15,429 | 177,535 | 53,504 | 45,342 | 45,342 |

Bytes held at once. The stream import is the same onto empty tables and over
full ones (the old tables move into the rollback list). The refused and
low-memory columns stage every chunk but the last and are then refused:
nothing is applied. A chunk's largest block is 9,153 to 10,949 bytes. The
staged tables alone at the family target are 22,978 bytes. Board figures
remain estimates.

### 13.4 Tests and image

- common: `backup_stream_tests.rs` (round trip against the one-frame value
  at budgets 1 to 8,192, splicing, truncation at every chunk, reordering,
  replay across sessions, over-declared streams, unknown and reserved tags,
  every refusal, low memory at every probe), `firmware_policy_host_tests.rs`
  (the apply: a cut after every write across three identities, a failed save
  on each, an unverifiable rollback, and #321's table quarantined beside its
  credential, cut anywhere, with and without room), `backup_memory.rs`.
- heartwoodd: the walk against a board built from common's codec
  (`backend/backup_stream_tests.rs`).
- scripts: `scripts/lib/backup-stream.test.mjs` against
  `common/tests/fixtures/backup-stream.json`, which a Rust test writes from the
  codec and checks is current.
- T-Display release image on the M4: 2,354,816 bytes, against 2,327,344 for
  main (6ccd921, the same size as 3ca3e20) built the same way (+27,472).
  The branch before the review fixes was 2,349,616 (+22,272); the first
  round (bounded readers, the lenient visitors, the card count, the session
  cap) added 4,224 and the second (the gate's deferral, the one-frame list
  caps, the block ask) 976. Heltec images not built (D9), though the stream code is
  compiled into them: CI's Heltec V4 size decides whether it still fits.
- `common/tests/backup_record_memory.rs`: the review's hostile records and
  the same shapes in a pairing's `g4` policy, its client keys and a one-frame
  file, each at most 3 KB in one allocation.

### 13.5 Compatibility as tested

| Host | Board | Tested in |
| --- | --- | --- |
| old host (0x50 empty, 0x52) | new | not host-tested end to end: the firmware's one-frame arms are compiled, not run. Their shared halves are: `stage_one_frame_import` and `plan_restore` (`backup_stream_tests.rs`, heartwoodd's fake board), the apply (`firmware_policy_host_tests.rs`). Bench: checklist section 50 step 4 |
| new heartwoodd | old (no capability) | export takes 0x51 as complete; import sends 0x52 when it fits and refuses by name when it does not, sending nothing (`backend/backup_stream_tests.rs`) |
| new heartwoodd | new | stream both ways, value-equal to the one frame (same) |
| bench driver | new | `scripts/backup-stream.mjs`, checklist section 50 |

### 13.6 Sapwood contract

Sapwood follows the same contract as heartwoodd (`heartwoodd/src/backend/backup_stream.rs` is the reference walk):

1. Read FIRMWARE_INFO. `capabilities` containing `backup_stream_v1` means
   the board streams. Never fall back to 0x52 on such a board.
2. Export: send 0x50 `[0x01]` and accept 0x68 or 0x51. On 0x51 the payload is
   the whole v1 JSON, as before. On 0x68, request chunks from `from = 0`,
   following `next` until 0xFFFF; check each chunk's session and `from`; keep
   the bytes to the declared total; send `from = 0xFFFF` to close; check
   records, bytes and SHA-256 over the raw bytes before parsing; rebuild v1
   (`assemble_export`, or `scripts/lib/backup-stream.mjs` `assembleExport`);
   seal as today. Ask a chunk again after `low memory`; start again after
   `backup changed; export again`.
3. Import: decrypt, match, build the stream (`H`, `M` and `S` per identity,
   `I` optional), send 0x6B, then 0x6D chunks of whole records within the
   board's budget, resuming from the `next` of each 0x6C, then 0x6E and wait
   for 0x53 as for 0x52 (two cards, 90 s). After `approval on screen`, send
   0x6E again every 2 s for up to 90 s: each one keeps the staging, within
   the board's 3-minute session cap.
4. Messages for codes 10 and 11 and the NACK reasons in 13.2; code 3's text
   says 32 on a board with `max_client_slots` 32.
5. A board without the capability and a backup past one frame: say the
   board's firmware must be updated; do not send part of it.

### 13.7 Open

- Nothing is bench-run (checklist section 50).
- The image grew 27.5 KB on the T-Display, above the 8 to 14 KB estimate.
- The heap thresholds (4 KiB admission reserve, 12 KiB floor) are unbenched.
- On a full partition, where a table is erased before it is rewritten, a
  power cut mid-restore can leave the identity being rewritten with no
  pairings (neither old nor new; never the legacy pairing), answered code 9.
  The host sweep allows exactly that and nothing else.
- Heltec V4 is out of scope (owner decision 5); its image is not built.
- Sapwood is a follow-up in its own repository.

