import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import {
  assembleExport,
  boardStreams,
  chunkRanges,
  decodeExportBegin,
  decodeExportChunk,
  decodeImportAck,
  encodeChunkRequest,
  encodeImportBegin,
  encodeImportChunk,
  END_OF_STREAM,
  importAnswer,
  importStream,
  IMPORT_BUDGET,
  splitRecords,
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
