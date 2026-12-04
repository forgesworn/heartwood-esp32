# Pairing cap 32 and paged slot lists (2026-12-04)

Phase C of the compact pairing record, firmware and `common` half. Not yet
bench-run (checklist section 49). The capability `list_clients_paged_v1`
marks firmware with both changes:

- Each identity holds up to 32 pairings (`policy::MAX_CONNECT_SLOTS`), not 16.
  Slot indices run 0 to 31. The NVS growth gate is unchanged, so a board can
  still refuse with `storage_full` before 32.
- `list_clients` (relay, kind 24134) and the USB slot list (frame 0x42/0x43)
  can answer one page at a time. A full table of 32 does not fit in one
  reply. Over the relay, 32 typical pairings make a 32,940-byte reply whose
  NIP-44 pipeline peaks at about 96 KB, and a T-Display has about 80 KB free
  once it has been up a while. Over USB, the same table passes the
  32,768-byte frame payload limit.

The same change also:

- names the cap as `max_client_slots` (32) in FIRMWARE_INFO and in the
  device operator's full `get_status`;
- caps a new or renamed slot label at 64 bytes;
- refuses a backup export one frame cannot carry before its card;
- raises the device-wide session table from 32 to 64.

This file is the wire contract the managers (Sapwood, signet-app,
heartwoodd) implement from.

## Relay: `list_clients`

The request is unchanged unless the manager asks for a page.

| Request `params` | Answer |
| --- | --- |
| absent, `{}`, not an object, or an object with no `from` key | The whole list, exactly as before: `{"clients":[...]}`. Same bytes, same refusals. |
| `{"from": N}`, where N is an integer from 0 to 31 | One page: `{"clients":[...],"next":M}` or `{"clients":[...],"next":null}` |
| `{"from": X}`, where X is anything else (`null`, negative, 32 or more, a float, a string, a bool) | Error: `invalid params.from: expected a slot index from 0 to 31` |

Other keys beside `from` are ignored, as `list_clients` always ignored its
params. Nothing in the params names a master: the page comes from the
identity the event is routed to (its `#p`, Sapwood's `relayMgmtTarget()`).

The page lists, in `slot_index` order, the slots whose index is `from` or
more. Each entry is the same `client_summary` object the whole list carries,
byte for byte. The device fills the page until the whole reply (id,
envelope and `next`) would pass 8,192 bytes
(`mgmt::LIST_CLIENTS_PAGE_BUDGET`). Every page holds at least one slot,
except a page that starts past the last slot, which is empty with `next:
null`.

- `next` is the `from` of the following page: the index of the first slot
  not on this page.
- `null` means there are no more slots.
- To walk the list, start at `{"from": 0}` and repeat with `from = next`
  until `next` is `null`.
- A client should refuse a `next` that is not greater than the `from` it
  sent, or that is 32 or more. Firmware never sends one, and the check stops
  a confused board from looping the walk.

Sizes measured on the host (`common/tests/list_clients_memory.rs`):

| Case | Pages | Largest page | Peak heap through NIP-44 |
| --- | ---: | ---: | ---: |
| 32 typical pairings | 5 | 7,270 B | 19.3 KB |
| 32 typical pairings, the whole list (no `from`) | 1 | 32,940 B | 95.7 KB |
| One pairing at every cap (8 keys, 32 methods, 64 kinds, 16 grants, 64-byte label) | 1 | 6,609 B | 16.9 KB |
| 32 such pairings | 32 | 6,609 B | 16.9 KB |

A page never needs a contiguous block above the 16 KB floor that the
firmware's transport guard (`response_transportable`) asks of any reply.

New and renamed labels are capped at 64 bytes (below), so a page of slots
made on this firmware stays within the budget. A label stored before the
cap is kept as it is, at any length. If such a label is tens of KB long,
that slot makes a page of its own, larger than the budget. If its page is
more than NIP-44 can carry (65,535 bytes), it is refused as `client list too
large for one reply (at least <n> bytes; the limit is 65535)`, as the whole list
always was, and the walk cannot get past that slot until it is renamed.
Nothing Sapwood creates comes close.

Errors are the same strings as the whole list:

- `client list too large for one reply (at least <n> bytes; the limit is 65535)`
- `device low on memory; state unchanged, retry shortly` (no block for the
  page, or the transport guard). Retrying the same `from` is safe.
- the `invalid params.from` error above.

`list_clients` is a read: no mutation challenge, on a page or on the whole
list.

### Cursor semantics (what a manager sees when the table changes mid-walk)

The cursor is a slot index, not an offset, so a change between pages never
shifts the walk and never shows one slot twice. Exactly:

- **A slot not yet listed is revoked:** it does not appear. If it was the
  slot `next` named, the next page starts at the first higher index still
  present.
- **A slot already listed is revoked:** the manager still holds it from its
  earlier page (stale).
- **A pairing is added:** it takes the lowest free index
  (`policy::next_slot_index`). If that index is below the cursor, a hole
  left by an earlier revoke, the walk does not show it. If it is at or above
  the cursor, the walk shows it.
- **A slot is changed (label, policy, keys):** the manager sees the state at
  the moment its page was built.
- **A backup restore replaces the whole table mid-walk:** the pages before
  and after the restore are from different tables.

So a walk is not a snapshot. A manager that needs the current table walks
again after any change of its own. Sapwood already re-lists after every
mutation it makes. There is no table generation or epoch on the wire. One
could be added later if a manager needs to detect a change made elsewhere
mid-walk.

Pages are in index order. The whole list stays in table order (the order
pairings were stored, which differs from index order once a new pairing has
filled a hole), so its bytes are unchanged. A manager that switches to
pages sees the same entries, sorted by `slot_index`.

## USB: CONNSLOT_LIST (0x42) and CONNSLOT_LIST_RESP (0x43)

| Request payload | Answer |
| --- | --- |
| `[master]` | The whole list as before: a bare JSON array, each entry the summary plus `secret` (empty), `ids` and `wb`. A full table of 32 typical pairings is over the frame limit: NACK `slot list too large`. |
| `[master, from]`, `from` 0 to 31 | One page: the JSON object `{"clients":[...],"next":M or null}`, each entry exactly as in the whole list, filled to the same 8,192-byte budget. |
| `[master, from]`, `from` 32 or more | NACK `bad slot list cursor` |
| any other length | NACK `bad slot list request` (an empty payload is a bare NACK, as before) |

No bridge auth, as before. Other NACK reasons are unchanged: `slot list
too large`, `low memory`.

Firmware before this reads only `payload[0]`. It answers `[master, from]`
with its whole bare array. A host can therefore send `[master, 0]` to any
firmware and tell the two apart by shape:

- a JSON array is the whole list, and the walk ends;
- a JSON object is a page, and the walk follows `next`.

heartwoodd's Hard-mode `list_slots` does this (`heartwoodd/src/backend/serial.rs`,
`take_slot_page`). Over heartwoodd, the list is in index order on paging
firmware.

## Capability

`get_status.capabilities` includes `list_clients_paged_v1`
(`mgmt::LIST_CLIENTS_PAGED_CAPABILITY`). It means both of these:

- `from` paging on `list_clients` and on frame 0x42;
- a cap of 32 pairings per identity.

Without it, assume 16 and the whole list. A delegate (per-identity operator)
sees `capabilities` too.

### `max_client_slots`

FIRMWARE_INFO (frame 0x59/0x5A, any USB host, locked or not) and the device
operator's full `get_status` carry `"max_client_slots": 32`
(`mgmt::MAX_CLIENT_SLOTS_KEY`, written from `policy::MAX_CONNECT_SLOTS`).
It is the only cap signal over the cable, which has no `capabilities`.
Neither delegate status shape carries it (`DELEGATE_STATUS_KEYS`; nor does
the low-heap fallback), so a per-identity manager has the capability only.
A host reads, in this order:

1. `max_client_slots`, where the reply has it;
2. else `list_clients_paged_v1` in `capabilities`, meaning 32;
3. else 16.

Do not read a missing `max_client_slots` as 16 on its own: a delegate's
`get_status` never has it.

The capability is a hint, not a requirement. Sending `{"from": 0}` to older
firmware is harmless: it ignores params and answers `{"clients":[...]}` with
no `next`. A client can treat a missing `next` as the whole list.

## Other replies that name the cap

- Creating a pairing at the cap is refused. Over the relay it is `create_slot failed (slot table full)`
  (`create_client` / `nostrconnect` paths say `slot table full?`). Over USB
  CONNSLOT_CREATE it is NACK `slots full`. These are the same words as
  before, now at 32.
- A full NVS gives `storage_full: ...` (`policy::PAIRING_STORAGE_FULL`),
  unchanged. On the modelled T-Display (344 entries free for pairing tables),
  one identity reaches 32. Three identities hold about 50 between them
  before `storage_full`.
- Backup import refusal code 3 (`ImportRefusal::TooManySlots`) now means more
  than 32 pairings for one identity.
- Backup export (frame 0x50/0x51) is still one frame for every identity, and
  now leaves 64 bytes of it spare (`backup::EXPORT_IMPORT_MARGIN`). heartwoodd
  stamps a real `created_at` before it sends the file back, and an export
  that is sent can always be imported again. It carries 32 typical pairings
  on one identity, or about 36 typical (30 persona-bound family) pairings
  spread over three. A larger
  export is refused with NACK `backup too large for one frame` BEFORE its
  card, so nobody holds the button for nothing. Before this change the board
  sent nothing at all. A chunked backup is a wire change that has not been
  decided.

  The board learns the size by counting, never by building the export. At
  the family target (17/17/16 persona-bound apps, a 53,002-byte export), the
  count peaks at 5,564 B on the host, its largest block 2,976 B
  (`common/tests/backup_export_memory.rs`): the view with no tables, then one
  slot at a time in a scratch buffer (`backup::export_len`). It adds each
  slot's label before writing the slot and stops once the frame is passed,
  so a long label stored before the cap is never copied to be counted (one
  of 40,000 bytes: a 4.9 KB peak). Building the export whole, as
  the first phase C refusal did, peaked at 130 KB with one 64 KB block. That
  is more than a T-Display has free, and a failed allocation there resets
  the board. A fitting export is written once, into
  one buffer reserved fallibly at its length plus the frame, and framed in
  place. That buffer is its only large allocation: 30 family apps make a
  32,432-byte export written in one 32,441-byte block, peaking at 34.4 KB. If
  no block is free, the board refuses with NACK `low memory` instead of
  resetting.

## Slot labels

A label is at most 64 bytes of UTF-8 (`policy::MAX_SLOT_LABEL_LEN`), applied
where a pairing is made or renamed:

| Where | Over 64 bytes |
| --- | --- |
| relay `create_client`, `create_client_v2`, `update_client` (`params.label`) | error `label too long: at most 64 bytes`; nothing made or changed |
| USB CONNSLOT_CREATE (0x40), CONNSLOT_UPDATE (0x44) | NACK `label too long: at most 64 bytes`, before any card |
| heartwoodd Soft mode `POST /api/slots/<m>`, `PUT .../<i>` | HTTP 422 `{"error":"label too long: at most 64 bytes"}` |
| relay `nostrconnect`, `nostrconnect_v2` (the app's own name) | cut to 64 bytes at a character boundary; the pairing is made |
| NIP-46 `connect` metadata `name` (names a `default` slot) | cut the same way |
| `heartwood_link_create` | refused as before (printable ASCII, at most 64) |
| `heartwood_pair_wallet` | cleaned to 24 printable characters, as before |

A stored label of any length still loads, lists, exports and imports, and
nothing rewrites it. An `update_client` or CONNSLOT_UPDATE that names no
label leaves it alone. A backup carrying one restores it as it is.

## Managers: what needs changing

The firmware release waits for Sapwood and signet-app below. Each must walk
the pages before it ships, because past about 25 typical pairings every
unpaged relay read fails with `device low on memory`.

### signet-app (family-board manager; another agent owns it, not edited here)

- `src/lib/heartwood-mgmt.ts:537-538` `listClients` sends `list_clients`
  with `{}` (or no params) and reads `r.clients` once. Its callers depend on
  that reply:
  - the guardian policy push;
  - the child-ready check (`child-device-pairing.ts:155`, `:211`);
  - away approval (`away-approval.ts:89`).

  On the family board, past about 25 pairings, every such read gets `device
  low on memory`. With `strict` unset, `listClients` returns `[]` when there
  is no list. Note what each caller does with that: `child-device-pairing`
  reads a missing fingerprint as "slot gone".
- Change: walk `{from: 0}`, then `{from: next}` until `next` is `null`, when
  the capability `list_clients_paged_v1` is present. Concatenate `clients`.
  Treat a reply with no `next` as the whole list (older firmware). Keep the
  `strict` contract across pages: a page that fails fails the read.
- Labels: a `create_client` label it types is refused past 64 bytes. A
  nostrconnect app name it copies is cut by the board.

### Sapwood

Sapwood hard-codes the cap of 16 in two places:

- `src/lib/device.svelte.ts:3695`: `const MAX_CONNECT_SLOTS = 16`, used at
  3817 (decides whether a refused CONNSLOT_CREATE was a full table) and 3823
  (the "no free connection slot (16 of 16 in use)" message). It should be 32
  when the board advertises `list_clients_paged_v1`, else 16. The firmware's
  NACK reason `slots full` is the better signal: as a fallback, judge "full"
  by that reason rather than by the count.
- `src/lib/backup.ts:354`: refusal code 3's text "(16)". It should say 32 on
  new firmware, or name no number.

Where the slot list is read:

- **Relay:** `device.svelte.ts:1417` (`relayRefresh`) and `device.svelte.ts:4415`
  send `list_clients` with `{}`. Walk the pages with `{from}` when the
  capability is present. Concatenate `clients` and keep the same post-processing.
  `relayRefresh` already drops index-keyed caches on a fresh listing.
- **USB:** `frame.ts:437` `buildConnSlotList` sends `[master]`. Add a `from`
  byte. Then update the three readers of 0x43:
  - `device.svelte.ts:424` (`handleFrame`, which parses the payload as an
    array into `device.slots`);
  - `device.svelte.ts:3720` (`serialFetchSlots`);
  - `device.svelte.ts:4400`.

  Each must accept the object shape and follow `next`. `handleFrame`'s
  fire-and-forget path (`refreshSlots`) cannot walk pages as it stands.
  Either route it through `serialFetchSlots`, or keep it on `[master]` and
  accept the `slot list too large` NACK past about 30 typical pairings.
- `frame.ts:444` `slotListRefusal`: add the two new NACK reasons (`bad slot
  list cursor`, `bad slot list request`). Firmware only sends them for a
  malformed request.
- Backup export: show `backup too large for one frame` as its own message,
  and `low memory`. Both now arrive before the card or instead of a reset.
- Read the cap from `max_client_slots` (FIRMWARE_INFO over USB, `get_status`
  over the relay), then the capability, then 16 (above).
- Labels: refuse over 64 bytes before sending, or show the board's `label
  too long: at most 64 bytes`.
- In Hard mode, heartwoodd now passes a NACK's reason through as HTTP 422
  `{"error": "<reason>"}`. Before, it sent 500 `ESP32 sent NACK`. So
  `slot list too large`, `backup too large for one frame`, `bad slot list
  cursor`, `slots full` and `label too long: at most 64 bytes` reach Sapwood
  verbatim. A bare NACK keeps its old answer. The owner saying no is not a
  refusal: `denied` (provision, derive, network config) is HTTP 403
  `request denied`, and a backup export declined on the board is HTTP 409
  `user did not confirm the operation`, the answers a declined slot update
  and a declined import already gave (before, both were 500).

## Cross-version matrix

| Sapwood | Firmware | Relay `list_clients` | USB slot list | Cap shown |
| --- | --- | --- | --- | --- |
| old | old (cap 16) | as before | as before | 16, correct |
| old | new | Works while the whole list fits: same bytes. A large table fails with the low-memory error, not a reset: the transport guard wants the reply's buffer, about 1.4 times it again and 16 KB, so with about 80 KB free that is past roughly 25 typical pairings (an estimate). | Works up to about 30 typical pairings; past that, NACK `slot list too large`. | Says 16 of 16 when there may be room for 32; the create NACK `slots full` is still right. Backup code 3 text says 16. |
| new | old | Sends `{from: 0}`, gets the whole list with no `next`: treated as complete. | Sends `[master, 0]`, gets a bare array: treated as complete. | No capability, so 16. |
| new | new | Pages. | Pages. | 32 (`max_client_slots`, else capability). |

| Other manager | Firmware | What happens |
| --- | --- | --- |
| signet-app as it stands | new | Unpaged `list_clients` works while the whole list fits. Past about 25 pairings it gets `device low on memory` on every read, and the guardian policy push and child-ready check fail or read an empty list. The release waits for the paging change above. |
| signet-app with paging | old | Sends `{from: 0}`, gets the whole list with no `next`: complete. |
| heartwoodd before this change (Hard mode) | new | `list_slots` sends `[master]` and gets the whole array while it fits. Past about 30 pairings it gets NACK `slot list too large`, which it reports as 500 `ESP32 sent NACK`. `build_client_labels` then comes back empty without saying so, and clients log as bare hex. Upgrade heartwoodd with the firmware. |
| heartwoodd with this change | old | Sends `[master, 0]`, gets a bare array: complete. NACK reasons pass through as 422. A failed label read is logged. |

## Downgrade

- **Firmware.** Every release up to 0.18.0-beta.43 holds 16. Take an
  identity holding more than 16 pairings, or any at index 16 or more:
  - Releases that read the compact record (up to beta.43) refuse its table:
    the record's `TooManySlots` and `SlotIndex`, or for a table still stored
    as JSON, `validate_slot_table` and the JSON reader's index check. They
    quarantine the identity. No pairing is served, and nothing is rebuilt
    from `master_N_conn`. This is pinned in `firmware_policy_host_tests.rs`
    (`the_cap_16_firmware_quarantines_a_table_past_sixteen_and_the_pairings_return_on_upgrade`)
    against a hand copy of that rule.
  - Releases from beta.13 that predate the record read it as a table they
    cannot parse, and quarantine the identity too.
  - beta.12 and older read it as no table. Nothing is rebuilt, because no
    record is ever written beside the credential. But the next pairing made
    there writes a new table over it, and the old pairings are lost.

  A quarantined table is not rewritten, so the pairings return on
  re-upgrade, unless a backup is restored on the old firmware first.
  Restoring a backup that firmware can read runs
  `recover_pairings_for_backup_restore`, which empties the quarantined table
  after the hold. The backup's pairings go in its place, and every pairing
  past the 16 is gone for good (read from the beta.42/43 code, not
  bench-run). A table of at most 16 slots, all at indices below 16, is the
  same version 1 record beta.42 and beta.43 write, and it reads there.
  Revoking down to 16 is not enough while any pairing holds index 16 or
  more: a new pairing takes the lowest free index, so those indices clear
  only when those pairings are revoked.
- **Backups.** A backup with more than 32 pairings for one identity is
  refused on this firmware (code 3). On older firmware, a backup holding any
  pairing at index 16 or more is refused as code 1 (`Malformed`, which
  Sapwood shows as "could not read this backup, update its firmware"), not
  code 3. Every exported slot is written in the extended (`g4`) shape, and
  that reader refuses the index while it parses, before the count check
  runs. More than 16 pairings for one identity always means an index of 16
  or more, so in practice older firmware answers code 1, and nothing is
  written. That code comes from reading the old import code. The test
  (`a_backup_past_sixteen_is_unreadable_to_the_cap_16_firmware`) pins that
  every exported slot is extended and that the old rule refuses the table;
  nothing runs the old parser. Not bench-run.
- **heartwoodd Soft mode.** A Soft keyfile stores slots in the extended
  (`g4`) shape. heartwoodd before this change refuses an extended slot at
  index 16 or more, and that refusal fails the whole unlock: every master,
  not one identity. Upgrade heartwoodd again to unlock. Pinned from the
  writer's side in `soft_store.rs`
  (`a_full_table_of_32_round_trips_and_no_index_past_the_cap_is_written`).
