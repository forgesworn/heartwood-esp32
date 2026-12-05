// scripts/lib/backup-stream.mjs
//
// The host half of the backup record stream (frames 0x68 to 0x6E), for the
// bench driver scripts/backup-stream.mjs. `common/src/backup_stream.rs` is
// the authority; this is its JavaScript twin, tested against that codec's
// own bytes (common/tests/fixtures/backup-stream.json and, for version 2,
// backup-stream-v2.json, both written by Rust tests).
//
// A stream is whole records, each `[tag u8][len u16 BE][JSON]`: H (header),
// then per identity M, its P personas (version 2 only) and its S pairings,
// then I (note inventory) if any. Version 2 is asked for, and sent, only to
// a board listing `backup_personas_v1`; any other board gets version 1 and
// a file with its persona lists dropped (`withoutPersonas`).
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
export const PERSONAS_CAPABILITY = 'backup_personas_v1'
export const STREAM_VERSION = 1
export const STREAM_VERSION_PERSONAS = 2
/** BACKUP_EXPORT_REQUEST's payload asking for the stream. */
export const EXPORT_STREAM_REQUEST = Buffer.from([STREAM_VERSION])
/** ... and for stream version 2, with the persona registry. */
export const EXPORT_PERSONAS_REQUEST = Buffer.from([STREAM_VERSION_PERSONAS])
/** Personas one restore carries, all identities together. */
export const MAX_BACKUP_PERSONAS = 64
export const END_OF_STREAM = 0xffff
export const IMPORT_BUDGET = 3072
export const SESSION_LEN = 8
export const TAG = Object.freeze({ HEADER: 0x48, MASTER: 0x4d, PERSONA: 0x50, SLOT: 0x53, INVENTORY: 0x49 })

const sha256 = (bytes) => createHash('sha256').update(bytes).digest()

/** Whether a FIRMWARE_INFO JSON reply lists the stream. */
export function boardStreams(infoJson) {
  return boardBackup(infoJson).streams
}

/** What a FIRMWARE_INFO JSON reply says the backup speaks: `{ streams, personas }`. */
export function boardBackup(infoJson) {
  try {
    const caps = JSON.parse(infoJson).capabilities
    const streams = Array.isArray(caps) && caps.includes(CAPABILITY)
    return { streams, personas: streams && caps.includes(PERSONAS_CAPABILITY) }
  } catch {
    return { streams: false, personas: false }
  }
}

const knownVersion = (v) => v === STREAM_VERSION || v === STREAM_VERSION_PERSONAS

/** BACKUP_STREAM_BEGIN (0x68), or null for a version or length this reader does not know. */
export function decodeExportBegin(p) {
  if (p.length !== 49 || !knownVersion(p[0])) return null
  const records = p.readUInt16BE(9)
  if (records === 0 || records === END_OF_STREAM) return null
  return {
    version: p[0],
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

// Rust's `str::trim` strips Unicode White_Space, exactly these.
const ONLY_WHITESPACE = /^[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]*$/u

/**
 * A purpose the board's `validate::validate_purpose` accepts, within the
 * registry's 128 bytes: not empty, no NUL, no `|`, not whitespace only.
 */
export function validPurpose(purpose) {
  return typeof purpose === 'string' && purpose.length > 0 && Buffer.byteLength(purpose) <= 128
    && !purpose.includes('\0') && !purpose.includes('|') && !ONLY_WHITESPACE.test(purpose)
}

/**
 * A persona entry as `backup::BackupPersona::well_formed` takes it;
 * anything else makes its list unreadable. A `name` of `null` is no label,
 * as serde reads it.
 */
export function wellFormedPersona(p) {
  return p !== null && typeof p === 'object' && !Array.isArray(p)
    && validPurpose(p.purpose)
    && Number.isInteger(p.index) && p.index >= 0 && p.index <= 0xffffffff
    && (p.name == null || (typeof p.name === 'string' && p.name.length > 0 && Buffer.byteLength(p.name) <= 64))
    && typeof p.pubkey === 'string' && /^[0-9a-f]{64}$/.test(p.pubkey)
}

/**
 * An identity's `personas` as a host reads a file: the list when every
 * entry is well formed (at most 64), else none. The firmware's reader
 * (`backup::PersonaList`) is lenient the same way, so a damaged list never
 * blocks the pairings beside it. The board re-checks every entry anyway.
 */
export function readablePersonas(master) {
  const list = master.personas
  if (!Array.isArray(list) || list.length > MAX_BACKUP_PERSONAS || !list.every(wellFormedPersona)) return []
  return list
}

/**
 * The file as a board without `backup_personas_v1` takes it: every persona
 * list and the unreadable count dropped. `{ payload, leftOut }`, the count
 * of readable personas left out.
 */
export function withoutPersonas(payload) {
  let leftOut = 0
  const masters = payload.masters.map(({ personas: _personas, ...rest }) => {
    leftOut += readablePersonas({ personas: _personas }).length
    return rest
  })
  const { persona_registry_unreadable: _unreadable, ...out } = payload
  return { payload: { ...out, masters }, leftOut }
}

/**
 * Check a whole export stream against its manifest, then rebuild the
 * payload. Throws on any mismatch; the digest is checked first. Version 2
 * gives every identity a `personas` list (empty included) and carries the
 * header's unreadable registry count as `persona_registry_unreadable`.
 */
export function assembleExport(stream, manifest, version = STREAM_VERSION) {
  if (!knownVersion(version)) throw new Error('stream version')
  const v2 = version === STREAM_VERSION_PERSONAS
  const records = splitRecords(stream)
  if (stream.length !== manifest.bytes || records.length !== manifest.records
    || !sha256(stream).equals(manifest.sha256)) {
    throw new Error('the stream does not match its manifest')
  }
  let payload = null
  let mastersLeft = 0
  let slotsLeft = 0
  let personasLeft = 0
  let personasTotal = 0
  let inventorySeen = false
  for (const { tag, body } of records) {
    if (inventorySeen) throw new Error('a record after the inventory')
    const json = JSON.parse(body.toString('utf8'))
    if (tag === TAG.HEADER) {
      if (payload) throw new Error('a second header')
      if (json.v !== version) throw new Error('header version')
      mastersLeft = json.masters
      payload = {
        created_at: json.created_at ?? 0,
        device_id: json.device_id ?? '',
        masters: [],
        bridge_secret: json.bridge_secret,
      }
      if (json.note_inventory_unreadable) payload.note_inventory_unreadable = json.note_inventory_unreadable
      if (v2 && json.personas_unreadable) payload.persona_registry_unreadable = json.personas_unreadable
    } else if (tag === TAG.MASTER) {
      if (!payload || slotsLeft !== 0 || personasLeft !== 0 || mastersLeft === 0) throw new Error('a master out of place')
      mastersLeft -= 1
      slotsLeft = json.slots
      personasLeft = v2 ? (json.personas ?? 0) : 0
      personasTotal += personasLeft
      if (personasTotal > MAX_BACKUP_PERSONAS) throw new Error('too many personas')
      const master = {
        slot: json.slot,
        label: json.label,
        mode: json.mode,
        derivation_version: json.derivation_version,
        pubkey: json.pubkey,
        connection_slots: [],
      }
      if (v2) master.personas = []
      payload.masters.push(master)
    } else if (tag === TAG.PERSONA && v2) {
      if (!payload || personasLeft === 0) throw new Error('a persona out of place')
      if (!wellFormedPersona(json)) throw new Error('persona')
      const { purpose, index, name, pubkey } = json
      payload.masters.at(-1).personas.push(name == null ? { purpose, index, pubkey } : { purpose, index, name, pubkey })
      personasLeft -= 1
    } else if (tag === TAG.SLOT) {
      if (!payload || slotsLeft === 0 || personasLeft !== 0) throw new Error('a slot out of place')
      payload.masters.at(-1).connection_slots.push(json)
      slotsLeft -= 1
    } else if (tag === TAG.INVENTORY) {
      if (!payload || slotsLeft !== 0 || personasLeft !== 0 || mastersLeft !== 0) throw new Error('an inventory before the last pairing')
      payload.note_inventory = json
      inventorySeen = true
    } else {
      throw new Error(`unknown record 0x${tag.toString(16)}`)
    }
  }
  if (!payload || slotsLeft !== 0 || personasLeft !== 0 || mastersLeft !== 0) throw new Error('the stream ends before its last pairing')
  return payload
}

function record(tag, value) {
  const body = Buffer.from(JSON.stringify(value), 'utf8')
  const head = Buffer.from([tag, 0, 0])
  head.writeUInt16BE(body.length, 1)
  return Buffer.concat([head, body])
}

/**
 * The record stream a host sends to restore `payload` in stream `version`,
 * its manifest and the number of `P` records (`personas`, which a version 2
 * BEGIN declares). Version 1 writes no persona; version 2 writes each
 * identity's readable personas after its M. Field order follows the
 * firmware's own writer, so the bytes match `backup_stream::import_stream_for`'s.
 * Throws past 64 personas: restore without them (`withoutPersonas`).
 */
export function importStream(payload, version = STREAM_VERSION) {
  if (!knownVersion(version)) throw new Error('stream version')
  const v2 = version === STREAM_VERSION_PERSONAS
  const carried = (m) => (v2 ? readablePersonas(m) : [])
  const personas = payload.masters.reduce((n, m) => n + carried(m).length, 0)
  if (personas > MAX_BACKUP_PERSONAS) throw new Error('backup holds more personas than one restore carries; restore without personas')
  const header = {
    v: version,
    created_at: payload.created_at ?? 0,
    device_id: payload.device_id ?? '',
    bridge_secret: payload.bridge_secret ?? '',
    masters: payload.masters.length,
  }
  if (payload.note_inventory_unreadable) header.note_inventory_unreadable = payload.note_inventory_unreadable
  if (v2 && payload.persona_registry_unreadable) header.personas_unreadable = payload.persona_registry_unreadable
  const parts = [record(TAG.HEADER, header)]
  for (const m of payload.masters) {
    const master = {
      slot: m.slot,
      label: m.label,
      mode: m.mode,
      derivation_version: m.derivation_version,
      pubkey: m.pubkey,
    }
    if (v2) master.personas = carried(m).length
    master.slots = m.connection_slots.length
    parts.push(record(TAG.MASTER, master))
    for (const { purpose, index, name, pubkey } of carried(m)) {
      parts.push(record(TAG.PERSONA, name == null ? { purpose, index, pubkey } : { purpose, index, name, pubkey }))
    }
    for (const s of m.connection_slots) parts.push(record(TAG.SLOT, s))
  }
  if (payload.note_inventory !== undefined && payload.note_inventory !== null) {
    parts.push(record(TAG.INVENTORY, payload.note_inventory))
  }
  const stream = Buffer.concat(parts)
  return { stream, manifest: { records: parts.length, bytes: stream.length, sha256: sha256(stream) }, personas }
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

/** Version 2: `[2][records u16][bytes u32][sha256 32][personas u16]`, 41 bytes. */
export function encodeImportBeginV2(manifest, personas) {
  const out = Buffer.alloc(41)
  encodeImportBegin(manifest).copy(out, 0)
  out[0] = STREAM_VERSION_PERSONAS
  out.writeUInt16BE(personas, 39)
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
  12: 'backup holds a persona this board\'s identity does not derive; restore without personas',
  13: 'board has no room for the backup\'s personas, or its persona storage needs repair or a restart (follow the board\'s screen); restore without personas',
}

/** BACKUP_IMPORT_RESPONSE (0x53): `{ ok: true }` or `{ ok: false, code, words }`. */
export function importAnswer(p) {
  if (p[0] === 0x01) return { ok: true }
  const code = p.length >= 2 ? p[1] : null
  return { ok: false, code, words: REFUSALS[code] ?? `restore refused (code ${code})` }
}
