import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import {
  assembleExport,
  boardBackup,
  boardStreams,
  chunkRanges,
  decodeExportBegin,
  decodeExportChunk,
  decodeImportAck,
  encodeChunkRequest,
  encodeImportBegin,
  encodeImportBeginV2,
  encodeImportChunk,
  END_OF_STREAM,
  importAnswer,
  importStream,
  IMPORT_BUDGET,
  splitRecords,
  STREAM_VERSION_PERSONAS,
  TAG,
  validPurpose,
  wellFormedPersona,
  withoutPersonas,
} from './backup-stream.mjs'

// Written by common/src/backup_stream_tests.rs from the firmware's codec.
const fixture = JSON.parse(readFileSync(new URL('../../common/tests/fixtures/backup-stream.json', import.meta.url), 'utf8'))
const hex = (h) => Buffer.from(h, 'hex')
const payload = JSON.parse(fixture.export.payload_json)
const manifestOf = (m) => ({ records: m.records, bytes: m.bytes, sha256: hex(m.sha256) })

function walkExport() {
  const begin = decodeExportBegin(hex(fixture.export.begin))
  const parts = []
  let from = 0
  for (const chunkHex of fixture.export.chunks) {
    const chunk = decodeExportChunk(hex(chunkHex))
    assert.ok(chunk.session.equals(begin.session))
    assert.equal(chunk.from, from)
    parts.push(chunk.records)
    from = chunk.next
  }
  assert.equal(from, END_OF_STREAM)
  return { begin, stream: Buffer.concat(parts) }
}

test('the firmware export stream rebuilds to the v1 payload it was made from', () => {
  const { begin, stream } = walkExport()
  assert.deepEqual(begin.manifest, manifestOf(fixture.export.manifest))
  assert.ok(fixture.export.chunks.length > 2, 'the fixture is walked in several chunks')
  assert.deepEqual(assembleExport(stream, begin.manifest), payload)
})

test('a changed, short or reordered stream is refused before it is parsed', () => {
  const { begin, stream } = walkExport()
  const flipped = Buffer.from(stream)
  flipped[flipped.length - 3] ^= 1
  assert.throws(() => assembleExport(flipped, begin.manifest), /manifest/)
  assert.throws(() => assembleExport(stream.subarray(0, stream.length - 1), begin.manifest))
  const records = splitRecords(stream)
  const swapped = [records[0], records[2], records[1], ...records.slice(3)]
    .map(({ tag, body }) => Buffer.concat([Buffer.from([tag, body.length >> 8, body.length & 0xff]), body]))
  assert.throws(() => assembleExport(Buffer.concat(swapped), begin.manifest), /manifest/)
})

test('the import stream is byte for byte the one the firmware codec makes', () => {
  const { stream, manifest } = importStream(payload)
  assert.ok(stream.equals(hex(fixture.import.stream)))
  assert.deepEqual(manifest, manifestOf(fixture.import.manifest))
  assert.ok(encodeImportBegin(manifest).equals(hex(fixture.import.begin)))
  const session = Buffer.alloc(8, 7)
  const sent = chunkRanges(stream, IMPORT_BUDGET).map(({ from, start, end }) => ({
    from,
    payload: encodeImportChunk(session, from, stream.subarray(start, end)).toString('hex'),
  }))
  assert.deepEqual(sent, fixture.import.chunks)
  assert.deepEqual(decodeImportAck(hex(fixture.import.ack)), { session, next: 2, budget: IMPORT_BUDGET })
})

test('chunks hold whole records to the budget, a record past it alone', () => {
  const { stream } = importStream(payload)
  for (const budget of [1, 200, 600, IMPORT_BUDGET]) {
    const chunks = chunkRanges(stream, budget)
    assert.equal(chunks[0].start, 0)
    assert.equal(chunks.at(-1).end, stream.length)
    for (const { start, end } of chunks) {
      const n = splitRecords(stream.subarray(start, end)).length
      assert.ok(n === 1 || end - start <= budget)
    }
  }
})

test('frames and answers', () => {
  const session = Buffer.alloc(8, 9)
  assert.deepEqual([...encodeChunkRequest(session, 0x0102).subarray(8)], [1, 2])
  assert.equal(decodeExportBegin(Buffer.alloc(48)), null)
  assert.equal(boardStreams('{"capabilities":["backup_stream_v1"]}'), true)
  assert.equal(boardStreams('{"version":"0.18.0-beta.43"}'), false)
  assert.equal(boardStreams('not json'), false)
  assert.deepEqual(importAnswer(Buffer.from([1])), { ok: true })
  assert.equal(importAnswer(Buffer.from([0, 10])).words, 'backup transfer incomplete; nothing was changed')
  assert.equal(importAnswer(Buffer.from([0, 99])).words, 'restore refused (code 99)')
})

// Version 2, written by the same Rust tests from the firmware's codec.
const v2 = JSON.parse(readFileSync(new URL('../../common/tests/fixtures/backup-stream-v2.json', import.meta.url), 'utf8'))
const v2Payload = JSON.parse(v2.export.payload_json)

test('a version 2 export walks to the payload with its personas', () => {
  const begin = decodeExportBegin(hex(v2.export.begin))
  assert.equal(begin.version, STREAM_VERSION_PERSONAS)
  assert.deepEqual(begin.manifest, manifestOf(v2.export.manifest))
  const parts = []
  let from = 0
  for (const chunkHex of v2.export.chunks) {
    const chunk = decodeExportChunk(hex(chunkHex))
    assert.equal(chunk.from, from)
    parts.push(chunk.records)
    from = chunk.next
  }
  const stream = Buffer.concat(parts)
  const assembled = assembleExport(stream, begin.manifest, begin.version)
  assert.deepEqual(assembled, v2Payload)
  assert.ok(assembled.masters.every((m) => Array.isArray(m.personas)))
  assert.equal(assembled.persona_registry_unreadable, v2Payload.persona_registry_unreadable)
  // Read as version 1 the P records are not allowed.
  assert.throws(() => assembleExport(stream, begin.manifest), /header version|unknown record/)
})

test('a version 2 import is byte for byte the firmware codec\'s, and version 1 drops the personas', () => {
  const { stream, manifest, personas } = importStream(v2Payload, STREAM_VERSION_PERSONAS)
  assert.equal(personas, v2.import.personas)
  assert.ok(stream.equals(hex(v2.import.stream)))
  assert.deepEqual(manifest, manifestOf(v2.import.manifest))
  assert.ok(encodeImportBeginV2(manifest, personas).equals(hex(v2.import.begin)))
  const session = Buffer.alloc(8, 7)
  const sent = chunkRanges(stream, IMPORT_BUDGET).map(({ from, start, end }) => ({
    from,
    payload: encodeImportChunk(session, from, stream.subarray(start, end)).toString('hex'),
  }))
  assert.deepEqual(sent, v2.import.chunks)
  // The file for a board without backup_personas_v1.
  const { payload: bare, leftOut } = withoutPersonas(v2Payload)
  assert.equal(leftOut, personas)
  assert.deepEqual(bare, JSON.parse(v2.import_v1.payload_json))
  const v1 = importStream(bare)
  assert.ok(v1.stream.equals(hex(v2.import_v1.stream)))
  assert.ok(encodeImportBegin(v1.manifest).equals(hex(v2.import_v1.begin)))
  assert.equal(v1.personas, 0)
  // Version 1 of the full file writes no P record either.
  assert.ok(importStream(v2Payload).stream.equals(v1.stream))
  assert.ok(splitRecords(v1.stream).every(({ tag }) => tag !== TAG.PERSONA))
})

test('a damaged persona list is read as none and never blocks the pairings', () => {
  const damaged = structuredClone(v2Payload)
  damaged.masters[0].personas[1].pubkey = damaged.masters[0].personas[1].pubkey.toUpperCase()
  damaged.masters[1].personas = null
  const { personas } = importStream(damaged, STREAM_VERSION_PERSONAS)
  assert.equal(personas, 0)
  assert.equal(withoutPersonas(damaged).leftOut, 0)
  const many = structuredClone(v2Payload)
  many.masters[0].personas = Array.from({ length: 40 }, (_, i) => ({ purpose: `nostr:persona:p${i}`, index: 0, pubkey: 'ab'.repeat(32) }))
  many.masters[1].personas = Array.from({ length: 25 }, (_, i) => ({ purpose: `nostr:persona:q${i}`, index: 0, pubkey: 'cd'.repeat(32) }))
  assert.throws(() => importStream(many, STREAM_VERSION_PERSONAS), /restore without personas$/)
  assert.doesNotThrow(() => importStream(withoutPersonas(many).payload))
})

test('the capability list chooses the version', () => {
  assert.deepEqual(boardBackup('{"capabilities":["backup_stream_v1","backup_personas_v1"]}'), { streams: true, personas: true })
  assert.deepEqual(boardBackup('{"capabilities":["backup_stream_v1"]}'), { streams: true, personas: false })
  assert.deepEqual(boardBackup('{"capabilities":["backup_personas_v1"]}'), { streams: false, personas: false })
  assert.deepEqual(boardBackup('nonsense'), { streams: false, personas: false })
  assert.match(importAnswer(Buffer.from([0, 12])).words, /restore without personas$/)
  assert.equal(importAnswer(Buffer.from([0, 13])).words, 'board has no room for the backup\'s personas, or its persona storage needs repair or a restart (follow the board\'s screen); restore without personas')
  assert.match(importAnswer(Buffer.from([0, 13])).words, /restore without personas$/)
})

// The same table the Rust reader is tested against (common/src/backup.rs
// `persona_entries_are_judged_as_the_shared_fixture_says`): Sapwood copies
// this reader, so it must take exactly what the board's does.
test('persona entries are judged as the shared fixture says', () => {
  const fixture = JSON.parse(readFileSync(new URL('../../common/tests/fixtures/persona-entry-cases.json', import.meta.url), 'utf8'))
  assert.ok(fixture.cases.length > 30)
  for (const { why, entry, ok, pubkey_fill: fill } of fixture.cases) {
    const e = fill ? { ...entry, pubkey: fill[0].repeat(fill[1]) } : entry
    assert.equal(wellFormedPersona(e), ok, why)
  }
  assert.equal(validPurpose('nostr:persona:work'), true)
  assert.equal(validPurpose(' \u3000 '), false)
})

test('a persona named null restores with no label', () => {
  const persona = { purpose: 'nostr:persona:work', index: 2, name: null, pubkey: 'cd'.repeat(32) }
  const master = { slot: 0, label: 'm', mode: 1, derivation_version: 1, pubkey: 'ab'.repeat(32), connection_slots: [], personas: [persona] }
  const payload = { version: 1, created_at: 0, device_id: 'd', masters: [master], bridge_secret: '' }
  const { stream } = importStream(payload, STREAM_VERSION_PERSONAS)
  const p = splitRecords(stream).find((r) => r.tag === TAG.PERSONA)
  assert.deepEqual(JSON.parse(p.body.toString()), { purpose: 'nostr:persona:work', index: 2, pubkey: 'cd'.repeat(32) })
})
