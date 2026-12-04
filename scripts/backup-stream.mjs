#!/usr/bin/env node
// scripts/backup-stream.mjs
//
// Bench driver for the backup record stream (frames 0x68 to 0x6E): what
// heartwoodd and Sapwood do over the cable, standalone, for
// docs/HARDWARE-TEST-CHECKLIST.md section 50. The codec is
// scripts/lib/backup-stream.mjs, tested against the firmware's own bytes.
//
// Usage (the bridge secret is read from a file and never printed):
//   node scripts/backup-stream.mjs info   --port <port>
//   node scripts/backup-stream.mjs export --port <port> --secret-file <path>
//        [--compare]          also take the one-frame export and compare
//        [--out <file>]       write the plaintext v1 JSON (mode 0600)
//        [--stop-after <n>]   walk n chunks, then stop without closing
//   node scripts/backup-stream.mjs import --port <port> --secret-file <path> --in <file>
//        [--stop-after <n>]   send n chunks, then stop without COMMIT
//        [--corrupt]          flip one byte in the last chunk's records
//        [--without-personas] send the file with every persona list dropped
//
// A board listing backup_personas_v1 is asked for, and sent, stream version
// 2 with the persona registry; any other board version 1, and a file's
// personas are then left out and counted (checklist section 51).
//
// A plaintext backup carries every pairing's secret and the bridge secret.
// --out is for a bench board's dummy identities only; delete the file after.

import { argv, env } from 'node:process'
import { readFileSync, writeFileSync } from 'node:fs'
import { isDeepStrictEqual } from 'node:util'

import { ACK, NACK } from './lib/frame.mjs'
import { openFramedPort, readPortArg } from './lib/port.mjs'
import { authenticateSession } from './lib/session-auth.mjs'
import {
  assembleExport,
  boardBackup,
  chunkRanges,
  decodeExportBegin,
  decodeExportChunk,
  decodeImportAck,
  encodeChunkRequest,
  encodeImportBegin,
  encodeImportBeginV2,
  encodeImportChunk,
  END_OF_STREAM,
  EXPORT_PERSONAS_REQUEST,
  EXPORT_STREAM_REQUEST,
  FRAME,
  importAnswer,
  importStream,
  IMPORT_BUDGET,
  readablePersonas,
  STREAM_VERSION_PERSONAS,
  withoutPersonas,
} from './lib/backup-stream.mjs'

const SESSION_AUTH = 0x21
const SESSION_ACK = 0x22
const USAGE = 'usage: node scripts/backup-stream.mjs info|export|import --port <port> [--secret-file <path>] [--in <file>] [--out <file>] [--compare] [--stop-after <n>] [--corrupt] [--without-personas]'

const arg = (name) => {
  const i = argv.indexOf(name)
  return i === -1 ? undefined : argv[i + 1]
}
const fail = (message) => {
  console.error(message)
  process.exit(1)
}
const nackWords = (frame) => frame.payload.toString('utf8').trim() || '(bare NACK)'

const command = argv[2]
if (!['info', 'export', 'import'].includes(command)) fail(USAGE)
let PORT
try {
  PORT = readPortArg(argv, USAGE)
} catch (error) {
  fail(error.message)
}
const stopAfter = arg('--stop-after') === undefined ? Infinity : Number(arg('--stop-after'))

const session = await openFramedPort(PORT, { env }).catch((error) => fail(error.message))

async function capabilities() {
  const info = await session.request(FRAME.FIRMWARE_INFO, [FRAME.FIRMWARE_INFO_RESPONSE], { deadlineMs: 20_000 })
  if (!info || info.type !== FRAME.FIRMWARE_INFO_RESPONSE) fail('No FIRMWARE_INFO reply.')
  return boardBackup(info.payload.toString('utf8'))
}

async function authenticate() {
  const file = arg('--secret-file')
  if (!file) fail(USAGE)
  const hex = readFileSync(file, 'utf8').trim()
  if (!/^[0-9a-f]{64}$/.test(hex)) fail('bridge secret file must hold exactly 64 lowercase hex characters')
  const secret = Buffer.from(hex, 'hex')
  const result = await authenticateSession({
    sendAuth: () => session.send(SESSION_AUTH, secret),
    waitForAck: (timeoutMs) => session.waitFor([SESSION_ACK], timeoutMs),
  })
  secret.fill(0)
  if (!result || result.reply.payload[0] !== 0x00) fail('SESSION_AUTH failed.')
}

/** One request, one answer: the stream's frames raise no card. */
async function once(type, want, payload) {
  const reply = await session.request(type, want, { payload, deadlineMs: 0, intervalMs: 10_000 })
  if (!reply) fail(`No answer to frame 0x${type.toString(16)}.`)
  return reply
}

function summary(payload) {
  const slots = payload.masters.reduce((n, m) => n + m.connection_slots.length, 0)
  const notes = Array.isArray(payload.note_inventory) ? payload.note_inventory.length : 0
  const personas = payload.masters.reduce((n, m) => n + readablePersonas(m).length, 0)
  const unread = payload.persona_registry_unreadable ? `, ${payload.persona_registry_unreadable} unreadable` : ''
  return `${payload.masters.length} identities, ${slots} pairings, ${personas} personas${unread}, ${notes} inventory notes`
}

async function exportStream(board) {
  console.log('Export requested: hold the button on the board.')
  const first = await session.requestApproval(FRAME.EXPORT_REQUEST, [FRAME.STREAM_BEGIN, FRAME.EXPORT_RESPONSE], {
    payload: board.personas ? EXPORT_PERSONAS_REQUEST : EXPORT_STREAM_REQUEST,
    timeoutMs: 45_000,
  })
  if (!first) fail('No answer to the export request.')
  if (first.type === NACK) fail(`Refused: ${nackWords(first)}`)
  if (first.type === FRAME.EXPORT_RESPONSE) {
    console.log('The board answered with its one-frame export (firmware without the stream).')
    return { payload: JSON.parse(first.payload.toString('utf8')), streamed: false }
  }
  const begin = decodeExportBegin(first.payload)
  if (!begin) fail('Unreadable BEGIN.')
  console.log(`BEGIN: version ${begin.version}, ${begin.manifest.records} records, ${begin.manifest.bytes} bytes, budget ${begin.budget}.`)
  const parts = []
  let from = 0
  let chunks = 0
  const started = Date.now()
  while (from !== END_OF_STREAM) {
    if (chunks === stopAfter) {
      console.log(`Stopped after ${chunks} chunks without closing; the board ends the session 30 s later.`)
      return null
    }
    const reply = await once(FRAME.CHUNK_REQUEST, [FRAME.CHUNK], encodeChunkRequest(begin.session, from))
    if (reply.type === NACK) fail(`Chunk from record ${from} refused: ${nackWords(reply)}`)
    const chunk = decodeExportChunk(reply.payload)
    if (!chunk || !chunk.session.equals(begin.session) || chunk.from !== from) fail('A chunk for another session or record.')
    parts.push(Buffer.from(chunk.records))
    from = chunk.next
    chunks += 1
  }
  const closed = await once(FRAME.CHUNK_REQUEST, [ACK], encodeChunkRequest(begin.session, END_OF_STREAM))
  if (closed.type !== ACK) console.log(`Closing the session answered: ${nackWords(closed)}`)
  const payload = assembleExport(Buffer.concat(parts), begin.manifest, begin.version)
  console.log(`Stream checked against its SHA-256: ${chunks} chunks in ${Date.now() - started} ms; ${summary(payload)}.`)
  return { payload, streamed: true }
}

async function exportOneFrame() {
  console.log('One-frame export requested: hold the button again.')
  const reply = await session.requestApproval(FRAME.EXPORT_REQUEST, [FRAME.EXPORT_RESPONSE], { timeoutMs: 45_000 })
  if (!reply) fail('No answer to the one-frame export.')
  if (reply.type === NACK) {
    console.log(`One-frame export refused: ${nackWords(reply)}`)
    return null
  }
  return JSON.parse(reply.payload.toString('utf8'))
}

async function importFile(board) {
  const file = arg('--in')
  if (!file) fail(USAGE)
  let payload = JSON.parse(readFileSync(file, 'utf8'))
  if (!board.personas || argv.includes('--without-personas')) {
    const { payload: bare, leftOut } = withoutPersonas(payload)
    if (leftOut > 0) console.log(`${leftOut} personas left out (${board.personas ? '--without-personas' : 'the board does not list backup_personas_v1'}).`)
    payload = bare
  }
  const v2 = board.personas && !argv.includes('--without-personas')
  let built
  try {
    built = importStream(payload, v2 ? STREAM_VERSION_PERSONAS : undefined)
  } catch (error) {
    fail(error.message)
  }
  const { stream, manifest, personas } = built
  console.log(`Import: ${summary(payload)}; ${manifest.records} records, ${manifest.bytes} bytes${v2 ? `, ${personas} personas (version 2)` : ''}.`)
  const beginFrame = v2 ? encodeImportBeginV2(manifest, personas) : encodeImportBegin(manifest)
  const begun = await once(FRAME.IMPORT_BEGIN, [FRAME.IMPORT_ACK, FRAME.IMPORT_RESPONSE], beginFrame)
  if (begun.type === NACK) fail(`BEGIN refused: ${nackWords(begun)}`)
  if (begun.type === FRAME.IMPORT_RESPONSE) fail(`BEGIN refused: ${importAnswer(begun.payload).words}`)
  const ack = decodeImportAck(begun.payload)
  if (!ack) fail('Unreadable ACK.')
  const chunks = chunkRanges(stream, Math.min(ack.budget, IMPORT_BUDGET))
  let next = ack.next
  let sent = 0
  while (next < manifest.records) {
    if (sent === stopAfter) {
      console.log(`Stopped after ${sent} chunks without COMMIT; nothing should change, and the session ends 30 s later.`)
      return
    }
    const chunk = chunks.find((c) => c.from === next)
    if (!chunk) fail(`The board asked to resume inside a chunk (record ${next}).`)
    const records = Buffer.from(stream.subarray(chunk.start, chunk.end))
    if (argv.includes('--corrupt') && chunk === chunks.at(-1)) records[records.length - 2] ^= 1
    const reply = await once(FRAME.IMPORT_CHUNK, [FRAME.IMPORT_ACK, FRAME.IMPORT_RESPONSE], encodeImportChunk(ack.session, chunk.from, records))
    records.fill(0)
    if (reply.type === NACK) fail(`Chunk refused: ${nackWords(reply)}`)
    if (reply.type === FRAME.IMPORT_RESPONSE) fail(`Refused: ${importAnswer(reply.payload).words}`)
    next = decodeImportAck(reply.payload).next
    sent += 1
  }
  console.log(`${sent} chunks sent. COMMIT: hold the button on the RESTORE card (and the bridge-secret card, if shown).`)
  // A relay card on a WiFi board's screen refuses COMMIT "approval on
  // screen" and keeps the staging for the next one, as heartwoodd does:
  // offered again every 2 s for 90 s, within the session's 3-minute cap.
  let answer
  for (let tries = 0; ; tries += 1) {
    answer = await session.requestApproval(FRAME.IMPORT_COMMIT, [FRAME.IMPORT_RESPONSE], {
      payload: ack.session,
      timeoutMs: 95_000,
    })
    if (!(answer?.type === NACK && nackWords(answer) === 'approval on screen' && tries < 45)) break
    if (tries === 0) console.log('A relay card holds the screen; offering COMMIT again every 2 s.')
    await new Promise((resolve) => setTimeout(resolve, 2_000))
  }
  if (!answer) fail('No answer to COMMIT.')
  if (answer.type === NACK) fail(`COMMIT refused: ${nackWords(answer)}`)
  const result = importAnswer(answer.payload)
  console.log(result.ok ? 'Restored.' : `Refused (code ${result.code}): ${result.words}`)
}

const board = await capabilities()
console.log(board.streams ? 'The board streams (backup_stream_v1).' : 'The board does not list backup_stream_v1.')
if (board.personas) console.log('It carries personas (backup_personas_v1): stream version 2.')
const capable = board.streams
if (command === 'export') {
  await authenticate()
  const streamed = await exportStream(board)
  if (streamed && argv.includes('--compare')) {
    const whole = await exportOneFrame()
    if (whole) {
      // The one frame never carries personas: compare without them.
      const same = isDeepStrictEqual(withoutPersonas(streamed.payload).payload, whole)
      console.log(same ? 'The streamed export equals the one-frame export.' : 'MISMATCH: the two exports differ.')
      if (!same) process.exitCode = 1
    }
  }
  const out = arg('--out')
  if (streamed && out) {
    writeFileSync(out, JSON.stringify(streamed.payload), { mode: 0o600 })
    console.log(`Plaintext backup written to ${out} (mode 0600). It holds secrets: delete it after the bench.`)
  }
} else if (command === 'import') {
  if (!capable) fail('This board has no stream import; use Sapwood or heartwoodd.')
  await authenticate()
  await importFile(board)
}
session.close()
