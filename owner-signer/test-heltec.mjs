import assert from 'node:assert/strict'
import { openFramedPort, readPortArg } from '../scripts/lib/port.mjs'

const args = process.argv.slice(2)
const path = readPortArg(args, 'Usage: node owner-signer/test-heltec.mjs --port /dev/cu.usbmodem... [--approve]')
const approve = args.includes('--approve')
const noteLines = [
  'First line from USB.',
  'Second line is here.',
  'Read before signing.',
  'This is a test note.',
]
const note = { created_at: 1800000000, kind: 1, tags: [], content: noteLines.join('') }
const pubkey = '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'

function request(id, method, params) {
  return Buffer.from(JSON.stringify({ id, method, params }))
}

function assertDenied(reply, reason) {
  assert.equal(reply?.type, 0x15, `expected refusal: ${reason}`)
  assert.equal(reply.payload.toString(), reason)
}

const session = await openFramedPort(path)
const sendNote = (id, event, timeoutMs) => session.requestApproval(0x02, [0x03], {
  payload: request(id, 'sign_event', [JSON.stringify(event)]), timeoutMs,
})

try {
  const info = await session.request(0x59, [0x5a], { deadlineMs: 0, intervalMs: 3000 })
  assert.equal(info?.type, 0x5a)
  assert.deepEqual(JSON.parse(info.payload), { board: 'heltec-v4', fixture: 'owner-signer-note-v1' })

  if (approve) {
    const { getEventHash, verifyEvent } = await import('nostr-tools/pure').catch(() => import(new URL(
      `${process.env.SAPWOOD_DIR ?? '../sapwood'}/node_modules/nostr-tools/lib/esm/pure.js`,
      new URL('../', import.meta.url),
    )))
    console.log(`Review these four lines on the OLED, then hold PRG for two seconds:\n${noteLines.join('\n')}`)
    const reply = await sendNote('approved-note', note, 36_000)
    assert.equal(reply?.type, 0x03, reply?.payload.toString() ?? 'no signing reply')
    const response = JSON.parse(reply.payload)
    assert.equal(response.id, 'approved-note')
    assert.equal(response.error ?? null, null)
    const event = JSON.parse(response.result)
    const { id, sig, ...fields } = event
    assert.deepEqual(fields, { ...note, pubkey })
    assert.equal(id, getEventHash({ ...note, pubkey }))
    assert(verifyEvent(event), 'invalid BIP-340 signature')
    console.log(`Verified the exact note and BIP-340 signature for event ${id}`)
  } else {
    const hostApproval = await session.requestApproval(0x02, [0x03], {
      payload: request('host-approval', 'approve', []), timeoutMs: 3000,
    })
    assertDenied(hostApproval, 'invalid note')
    assertDenied(await sendNote('oversize', { ...note, content: `${note.content}!` }, 3000), 'invalid note')
    console.log('The fixture refused host approval and an 81-byte note.')

    console.log('Leave PRG untouched while the 80-byte note expires.')
    const start = performance.now()
    assertDenied(await sendNote('unanswered', note, 36_000), 'review timed out')
    const elapsed = (performance.now() - start) / 1000
    assert(elapsed >= 29, 'the physical consent window ended early')
    console.log(`The OLED driver reported a successful draw. The unanswered note expired after ${elapsed.toFixed(2)} seconds.`)
  }
} catch (error) {
  console.error(error)
  process.exitCode = 1
} finally {
  await new Promise((resolve, reject) => session.port.close((error) => error ? reject(error) : resolve()))
}
// The shared frame client leaves per-request timers alive after a reply.
process.exit(process.exitCode ?? 0)
