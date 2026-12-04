// scripts/lib/backup-stream.mjs
//
// The host half of the backup record stream (frames 0x68 to 0x6E), for the
// bench driver scripts/backup-stream.mjs. `common/src/backup_stream.rs` is
// the authority; this is its JavaScript twin, tested against that codec's
// own bytes (common/tests/fixtures/backup-stream.json, written by a Rust test).
//
// A stream is whole records, each `[tag u8][len u16 BE][JSON]`: H (header),
// then per identity M and its S pairings, then I (note inventory) if any.
// The SHA-256 in BEGIN covers every record's header and JSON in order, and
// is checked over the bytes as received, before any is parsed.
//
// Pure by design, like frame.mjs: nothing here opens a port.

import { createHash } from 'node:crypto'

export const FRAME = Object.freeze({
  FIRMWARE_INFO: 0x59,
  FIRMWARE_INFO_RESPONSE: 0x5a,
  EXPORT_REQUEST: 0x50,
  EXPORT_RESPONSE: 0x51,
  IMPORT_REQUEST: 0x52,
  IMPORT_RESPONSE: 0x53,
  STREAM_BEGIN: 0x68,
  CHUNK_REQUEST: 0x69,
  CHUNK: 0x6a,
  IMPORT_BEGIN: 0x6b,
  IMPORT_ACK: 0x6c,
  IMPORT_CHUNK: 0x6d,
  IMPORT_COMMIT: 0x6e,
})

export const CAPABILITY = 'backup_stream_v1'
export const STREAM_VERSION = 1
/** BACKUP_EXPORT_REQUEST's payload asking for the stream. */
export const EXPORT_STREAM_REQUEST = Buffer.from([STREAM_VERSION])
export const END_OF_STREAM = 0xffff
export const IMPORT_BUDGET = 3072
export const SESSION_LEN = 8
export const TAG = Object.freeze({ HEADER: 0x48, MASTER: 0x4d, SLOT: 0x53, INVENTORY: 0x49 })

const sha256 = (bytes) => createHash('sha256').update(bytes).digest()

/** Whether a FIRMWARE_INFO JSON reply lists the stream. */
export function boardStreams(infoJson) {
  try {
    const caps = JSON.parse(infoJson).capabilities
    return Array.isArray(caps) && caps.includes(CAPABILITY)
  } catch {
    return false
  }
}

/** BACKUP_STREAM_BEGIN (0x68), or null for a version or length this reader does not know. */
export function decodeExportBegin(p) {
  if (p.length !== 49 || p[0] !== STREAM_VERSION) return null
  const records = p.readUInt16BE(9)
  if (records === 0 || records === END_OF_STREAM) return null
  return {
    session: Buffer.from(p.subarray(1, 9)),
    manifest: { records, bytes: p.readUInt32BE(11), sha256: Buffer.from(p.subarray(15, 47)) },
    budget: p.readUInt16BE(47),
  }
}

export function encodeChunkRequest(session, from) {
  const out = Buffer.alloc(SESSION_LEN + 2)
  session.copy(out, 0)
  out.writeUInt16BE(from, SESSION_LEN)
  return out
}

/** BACKUP_CHUNK (0x6A): `{ session, from, next, records }`, or null. */
export function decodeExportChunk(p) {
  if (p.length < SESSION_LEN + 4) return null
  return {
    session: p.subarray(0, SESSION_LEN),
    from: p.readUInt16BE(SESSION_LEN),
    next: p.readUInt16BE(SESSION_LEN + 2),
    records: p.subarray(SESSION_LEN + 4),
  }
}

/** Every record in `bytes`, in order. Throws on a record that runs past the end. */
export function splitRecords(bytes) {
  const out = []
  let at = 0
  while (at < bytes.length) {
    if (at + 3 > bytes.length) throw new Error('a record header runs past the stream')
    const tag = bytes[at]
    const len = bytes.readUInt16BE(at + 1)
    if (at + 3 + len > bytes.length) throw new Error('a record runs past the stream')
    out.push({ tag, body: bytes.subarray(at + 3, at + 3 + len) })
    at += 3 + len
  }
  return out
}

/**
 * Check a whole export stream against its manifest, then rebuild the v1
 * payload. Throws on any mismatch; the digest is checked first.
 */
export function assembleExport(stream, manifest) {
  const records = splitRecords(stream)
  if (stream.length !== manifest.bytes || records.length !== manifest.records
    || !sha256(stream).equals(manifest.sha256)) {
    throw new Error('the stream does not match its manifest')
  }
  let payload = null
  let mastersLeft = 0
  let slotsLeft = 0
  let inventorySeen = false
  for (const { tag, body } of records) {
    if (inventorySeen) throw new Error('a record after the inventory')
    const json = JSON.parse(body.toString('utf8'))
    if (tag === TAG.HEADER) {
      if (payload) throw new Error('a second header')
      if (json.v !== STREAM_VERSION) throw new Error('header version')
      mastersLeft = json.masters
      payload = {
        created_at: json.created_at ?? 0,
        device_id: json.device_id ?? '',
        masters: [],
        bridge_secret: json.bridge_secret,
      }
      if (json.note_inventory_unreadable) payload.note_inventory_unreadable = json.note_inventory_unreadable
    } else if (tag === TAG.MASTER) {
      if (!payload || slotsLeft !== 0 || mastersLeft === 0) throw new Error('a master out of place')
      mastersLeft -= 1
      slotsLeft = json.slots
      payload.masters.push({
        slot: json.slot,
        label: json.label,
        mode: json.mode,
        derivation_version: json.derivation_version,
        pubkey: json.pubkey,
        connection_slots: [],
      })
    } else if (tag === TAG.SLOT) {
      if (!payload || slotsLeft === 0) throw new Error('a slot out of place')
      payload.masters.at(-1).connection_slots.push(json)
      slotsLeft -= 1
    } else if (tag === TAG.INVENTORY) {
      if (!payload || slotsLeft !== 0 || mastersLeft !== 0) throw new Error('an inventory before the last pairing')
      payload.note_inventory = json
      inventorySeen = true
    } else {
      throw new Error(`unknown record 0x${tag.toString(16)}`)
    }
  }
  if (!payload || slotsLeft !== 0 || mastersLeft !== 0) throw new Error('the stream ends before its last pairing')
  return payload
}

function record(tag, value) {
  const body = Buffer.from(JSON.stringify(value), 'utf8')
  const head = Buffer.from([tag, 0, 0])
  head.writeUInt16BE(body.length, 1)
  return Buffer.concat([head, body])
}

/**
 * The record stream a host sends to restore a v1 `payload`, and its
 * manifest. Field order follows the firmware's own writer, so the bytes
 * match `backup_stream::import_stream`'s.
 */
export function importStream(payload) {
  const header = {
    v: STREAM_VERSION,
    created_at: payload.created_at ?? 0,
    device_id: payload.device_id ?? '',
    bridge_secret: payload.bridge_secret ?? '',
    masters: payload.masters.length,
  }
  if (payload.note_inventory_unreadable) header.note_inventory_unreadable = payload.note_inventory_unreadable
  const parts = [record(TAG.HEADER, header)]
  for (const m of payload.masters) {
    parts.push(record(TAG.MASTER, {
      slot: m.slot,
      label: m.label,
      mode: m.mode,
      derivation_version: m.derivation_version,
      pubkey: m.pubkey,
      slots: m.connection_slots.length,
    }))
    for (const s of m.connection_slots) parts.push(record(TAG.SLOT, s))
  }
  if (payload.note_inventory !== undefined && payload.note_inventory !== null) {
    parts.push(record(TAG.INVENTORY, payload.note_inventory))
  }
  const stream = Buffer.concat(parts)
  return { stream, manifest: { records: parts.length, bytes: stream.length, sha256: sha256(stream) } }
}

/** `[ver][records u16][bytes u32][sha256 32]`, 39 bytes. */
export function encodeImportBegin(manifest) {
  const out = Buffer.alloc(39)
  out[0] = STREAM_VERSION
  out.writeUInt16BE(manifest.records, 1)
  out.writeUInt32BE(manifest.bytes, 3)
  manifest.sha256.copy(out, 7)
  return out
}

/** BACKUP_IMPORT_ACK (0x6C): `{ session, next, budget }`, or null. */
export function decodeImportAck(p) {
  if (p.length !== SESSION_LEN + 4) return null
  return { session: Buffer.from(p.subarray(0, SESSION_LEN)), next: p.readUInt16BE(SESSION_LEN), budget: p.readUInt16BE(SESSION_LEN + 2) }
}

export function encodeImportChunk(session, from, records) {
  const head = Buffer.alloc(SESSION_LEN + 2)
  session.copy(head, 0)
  head.writeUInt16BE(from, SESSION_LEN)
  return Buffer.concat([head, records])
}

/** The chunks a stream is sent in: `{ from, start, end }`, whole records filled to `budget`. */
export function chunkRanges(stream, budget) {
  const chunks = []
  let start = 0
  let first = 0
  let at = 0
  let n = 0
  for (const { body } of splitRecords(stream)) {
    const len = 3 + body.length
    if (at > start && at - start + len > budget) {
      chunks.push({ from: first, start, end: at })
      start = at
      first = n
    }
    at += len
    n += 1
  }
  if (at > start) chunks.push({ from: first, start, end: at })
  return chunks
}

const REFUSALS = {
  1: 'backup not readable by this firmware',
  2: 'backup holds nothing to restore',
  3: 'backup holds more pairings for one identity than the board does',
  4: 'backup holds a pairing that fails the board\'s policy checks',
  5: 'backup holds the same identity twice',
  6: 'no identity in the backup is on this board',
  7: 'declined on the board',
  8: 'board could not save the pairings; nothing was changed',
  9: 'board storage fault; the restore could not be undone',
  10: 'backup transfer incomplete; nothing was changed',
  11: 'board low on memory; nothing was changed',
}

/** BACKUP_IMPORT_RESPONSE (0x53): `{ ok: true }` or `{ ok: false, code, words }`. */
export function importAnswer(p) {
  if (p[0] === 0x01) return { ok: true }
  const code = p.length >= 2 ? p[1] : null
  return { ok: false, code, words: REFUSALS[code] ?? `restore refused (code ${code})` }
}
