import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, readdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  CAP_REFUSAL_TEXT,
  FIRMWARE_INFO,
  FIRMWARE_INFO_RESPONSE,
  Ledger,
  MAX_PAIRINGS,
  OLD_PAIRING_CAP,
  pairingCap,
  PROVISION_LIST,
  PROVISION_LIST_RESPONSE,
  Report,
  SafetyRefusal,
  StopRun,
  STORAGE_FULL_PREFIX,
  adoptPending,
  buildReadArgs,
  readClientsPage,
  checkBenchMaster,
  checkImagePair,
  checkSignedEvent,
  childEnv,
  classifyChild,
  classifyCreateRefusal,
  confirmAnswer,
  createGuard,
  decodeNpub,
  defaultPairings,
  diffAllClients,
  diffClients,
  eventId,
  expectCompaction,
  isFreshBoot,
  newestRunDir,
  parseAppDescriptor,
  parseChildJson,
  parseCreateReply,
  parseFlags,
  parseMasters,
  redact,
  runDirName,
  summariseInfo,
  toIdentityHex,
} from './bench-pairing-record.mjs'

const hex = (c) => c.repeat(64)
const OWNER = hex('a')
const OTHER = hex('b')
const BENCH = hex('c')
const fp = (c) => c.repeat(64)

const rows = (extra = []) => [
  { slot: 0, label: 'owner', mode: 1, npub: 'x', locked: false, apps: 6 },
  { slot: 1, label: 'second', mode: 1, npub: 'x', locked: false, apps: 2 },
  { slot: 2, label: 'bench', mode: 1, npub: 'x', locked: false, apps: 0 },
  ...extra,
]
const masters = (patch = {}) => [
  { slot: 0, label: 'owner', hex: OWNER, apps: 6, locked: false },
  { slot: 1, label: 'second', hex: OTHER, apps: 2, locked: false },
  { slot: 2, label: 'bench', hex: BENCH, apps: 0, locked: false, ...patch },
]
const client = (slot_index, label, extra = {}) => ({
  slot_index,
  label,
  secret_fingerprint: fp(String(slot_index % 10)),
  allowed_methods: ['connect', 'get_public_key', 'sign_event'],
  allowed_kinds: [1],
  ...extra,
})

function guardFor(ledger = new Ledger(), opts = {}) {
  const check = checkBenchMaster({ masters: masters(), benchHex: BENCH, clients: [], ledger })
  assert.ok(check.ok, check.refusals.join('; '))
  return createGuard(check.verified, ledger, opts)
}

// ---------------------------------------------------------------------------
// Pins against the firmware's own source, so a reworded refusal or a renamed
// field fails here rather than turning into a misleading bench verdict.
// ---------------------------------------------------------------------------

const read = (p) => readFileSync(new URL(`../../${p}`, import.meta.url), 'utf8')

test('the cap and storage refusals are the firmware\'s words', () => {
  const relay = read('firmware/src/relay/mgmt.rs')
  assert.ok(relay.includes(`create_slot failed (${CAP_REFUSAL_TEXT}?)`), 'create_client cap text moved')
  const policy = read('firmware/src/policy.rs')
  assert.ok(policy.includes(`"${STORAGE_FULL_PREFIX} not enough storage left for another pairing`))
  assert.match(read('common/src/policy.rs'), new RegExp(`MAX_CONNECT_SLOTS: u8 = ${MAX_PAIRINGS};`))
})

test('the frame types and reply fields the runner reads still exist', () => {
  const types = read('common/src/types.rs')
  const frame = (n, v) => assert.match(types, new RegExp(`${n}: u8 = 0x${v.toString(16).padStart(2, '0')}`, 'i'), n)
  frame('FRAME_TYPE_FIRMWARE_INFO', FIRMWARE_INFO)
  frame('FRAME_TYPE_FIRMWARE_INFO_RESPONSE', FIRMWARE_INFO_RESPONSE)
  frame('FRAME_TYPE_PROVISION_LIST', PROVISION_LIST)
  frame('FRAME_TYPE_PROVISION_LIST_RESPONSE', PROVISION_LIST_RESPONSE)
  const main = read('firmware/src/main.rs')
  for (const key of ['uptime_s', 'nvs_used_entries', 'nvs_free_entries', 'at_rest']) {
    assert.ok(main.includes(`\\"${key}\\"`) || main.includes(`${key}\\"`), `FIRMWARE_INFO no longer carries ${key}`)
  }
  assert.ok(read('common/src/nvs_budget.rs').includes('\\"largest_hot\\"'))
  const provision = read('firmware/src/provision.rs')
  for (const key of ['"apps"', '"locked"', '"persona"', '"npub"', '"slot"']) {
    assert.ok(provision.includes(key), `PROVISION_LIST no longer carries ${key}`)
  }
  const relay = read('firmware/src/relay/mgmt.rs')
  for (const key of ['"secret_fingerprint": secret_fingerprint', '"signing_approved": auto_sign', '"slot_index": index']) {
    assert.ok(relay.includes(key), `create_client reply lost ${key}`)
  }
  assert.ok(read('common/src/mgmt.rs').includes('\\"result\\":{\\"clients\\":['), 'list_clients no longer answers result.clients')
})

test('the runner only ever builds the management calls it was written for', () => {
  const src = read('scripts/bench-pairing-record.mjs')
  // Every relay child goes through the guard; no other spawn of the two relay scripts.
  assert.equal([...src.matchAll(/new URL\('\.\/mgmt-request\.mjs'/g)].length, 1)
  assert.equal([...src.matchAll(/new URL\('\.\/nip46-client\.mjs'/g)].length, 1)
  assert.ok(!/--target/.test(src.replace(/\/\/.*$/gm, '')), 'the runner must never pass --target to mgmt-request')
})

// ---------------------------------------------------------------------------
// Identities
// ---------------------------------------------------------------------------

test('npubs decode to their key; a bad checksum or prefix does not', () => {
  const npub = 'npub1ejfdyya4anx3n6u9cykzeahaz68j0skvx379rf7ycc4vvau4l3jsa85qts'
  const key = 'cc92d213b5eccd19eb85c12c2cf6fd168f27c2cc347c51a7c4c62ac67795fc65'
  assert.equal(decodeNpub(npub), key)
  assert.equal(toIdentityHex(npub), key)
  assert.equal(toIdentityHex(key), key)
  assert.throws(() => decodeNpub(`${npub.slice(0, -1)}q`), /checksum/)
  assert.throws(() => decodeNpub(npub.replace('npub', 'nsec')), /npub/)
  assert.throws(() => toIdentityHex('abc'), /64 lowercase hex/)
  assert.throws(() => toIdentityHex(key.toUpperCase()), /64 lowercase hex/)
})

test('PROVISION_LIST parsing drops persona rows and refuses an undecodable one', () => {
  const key = 'cc92d213b5eccd19eb85c12c2cf6fd168f27c2cc347c51a7c4c62ac67795fc65'
  const npub = 'npub1ejfdyya4anx3n6u9cykzeahaz68j0skvx379rf7ycc4vvau4l3jsa85qts'
  const parsed = parseMasters([
    { slot: 1, label: 'm', npub, locked: false, apps: 3 },
    { slot: 1, label: 'p', npub, persona: true },
  ])
  assert.equal(parsed.masters.length, 1)
  assert.equal(parsed.masters[0].hex, key)
  assert.equal(parsed.masters[0].apps, 3)
  assert.equal(parsed.personas.length, 1)
  assert.throws(() => parseMasters([{ slot: 0, npub: 'npub1bad' }]), /npub/)
  assert.throws(() => parseMasters({}), /array/)
})

// ---------------------------------------------------------------------------
// The start gate: every refusal the brief names
// ---------------------------------------------------------------------------

test('a clean bench master passes the start gate', () => {
  const r = checkBenchMaster({ masters: masters(), benchHex: BENCH, clients: [], ledger: new Ledger() })
  assert.ok(r.ok)
  assert.equal(r.verified.slot, 2)
})

test('refuses a bench master that is not on the board', () => {
  const r = checkBenchMaster({ masters: masters().slice(0, 2), benchHex: BENCH, clients: [], ledger: new Ledger() })
  assert.ok(!r.ok)
  assert.match(r.refusals.join(), /not on the board/)
  assert.equal(r.verified, null)
})

test('refuses a persona row as a bench master', () => {
  const r = checkBenchMaster({
    masters: masters().slice(0, 2),
    personas: [{ slot: 1, hex: BENCH, label: 'p' }],
    benchHex: BENCH,
    clients: [],
    ledger: new Ledger(),
  })
  assert.ok(!r.ok)
  assert.match(r.refusals.join(), /persona/)
})

test('refuses slot 0, the owner\'s live account', () => {
  const r = checkBenchMaster({ masters: masters(), benchHex: OWNER, clients: [], ledger: new Ledger() })
  assert.ok(!r.ok)
  assert.match(r.refusals.join(), /slot 0/)
})

test('refuses a bench master that already has pairings the run did not create', () => {
  const r = checkBenchMaster({
    masters: masters({ apps: 1 }),
    benchHex: BENCH,
    clients: [client(0, 'someone-elses')],
    ledger: new Ledger(),
  })
  assert.ok(!r.ok)
  assert.match(r.refusals.join(), /did not create/)
})

test('a label match is not ownership: the ledger needs slot and fingerprint', () => {
  const ledger = new Ledger()
  ledger.add({ slot_index: 0, label: 'bench-sign', fingerprint: fp('9') })
  const r = checkBenchMaster({
    masters: masters({ apps: 1 }),
    benchHex: BENCH,
    clients: [client(0, 'bench-sign')], // same label and slot, other credential
    ledger,
  })
  assert.ok(!r.ok)
  assert.match(r.refusals.join(), /did not create/)
})

test('refuses a locked bench master, a disagreeing app count and an unreadable table', () => {
  assert.match(
    checkBenchMaster({ masters: masters({ locked: true }), benchHex: BENCH, clients: [], ledger: new Ledger() })
      .refusals.join(), /locked/)
  assert.match(
    checkBenchMaster({ masters: masters({ apps: 3 }), benchHex: BENCH, clients: [], ledger: new Ledger() })
      .refusals.join(), /counts 3 apps/)
  assert.match(
    checkBenchMaster({ masters: masters(), benchHex: BENCH, clients: null, ledger: new Ledger() })
      .refusals.join(), /could not read/)
  assert.ok(!checkBenchMaster({ masters: masters(), benchHex: 'nope', clients: [], ledger: new Ledger() }).ok)
})

test('refuses the same identity listed twice', () => {
  const dup = [...masters(), { slot: 3, label: 'again', hex: BENCH, apps: 0, locked: false }]
  const r = checkBenchMaster({ masters: dup, benchHex: BENCH, clients: [], ledger: new Ledger() })
  assert.match(r.refusals.join(), /more than once/)
})

test('a continued run accepts exactly the pairings it created', () => {
  const ledger = new Ledger()
  ledger.add({ slot_index: 3, label: 'bench-sign', fingerprint: fp('3') })
  const ok = checkBenchMaster({
    masters: masters({ apps: 1 }),
    benchHex: BENCH,
    clients: [client(3, 'bench-sign')],
    ledger,
  })
  assert.ok(ok.ok, ok.refusals.join())
})

// ---------------------------------------------------------------------------
// The guard
// ---------------------------------------------------------------------------

test('the guard cannot be built without a passing start check', () => {
  assert.throws(() => createGuard(null, new Ledger()), SafetyRefusal)
  assert.throws(() => createGuard({ benchHex: BENCH, slot: 2 }, new Ledger()), SafetyRefusal)
  const failed = checkBenchMaster({ masters: masters(), benchHex: OWNER, clients: [], ledger: new Ledger() })
  assert.throws(() => createGuard(failed.verified, new Ledger()), SafetyRefusal)
})

test('every mutating request is addressed to the bench master only', () => {
  const g = guardFor()
  const create = { method: 'create_client', params: { label: 'bench-sign', approve_signing: true }, challenge: true }
  assert.ok(g.mgmtArgs({ ...create, master: BENCH }).includes('--challenge'))
  for (const other of [OWNER, OTHER]) {
    assert.throws(() => g.mgmtArgs({ ...create, master: other }), /not the bench master/)
  }
  const ledger = new Ledger()
  ledger.add({ slot_index: 1, label: 'bench-sign', fingerprint: fp('1') })
  const g2 = guardFor(ledger)
  const revoke = { method: 'revoke_client', params: { slot_index: 1, expected_secret_fingerprint: fp('1') }, challenge: true }
  assert.ok(g2.mgmtArgs({ ...revoke, master: BENCH }).length)
  assert.throws(() => g2.mgmtArgs({ ...revoke, master: OWNER }), /not the bench master/)
})

test('a request never carries --target, so the route is always the master', () => {
  const g = guardFor()
  const args = g.mgmtArgs({ method: 'list_clients', master: OWNER })
  assert.ok(!args.includes('--target'))
  assert.equal(args[args.indexOf('--master') + 1], OWNER)
})

test('other identities are read only: list_clients and get_status, no challenge, no params', () => {
  const g = guardFor()
  assert.ok(g.mgmtArgs({ method: 'list_clients', master: OWNER }).length)
  assert.ok(g.mgmtArgs({ method: 'get_status', master: OTHER }).length)
  assert.throws(() => g.mgmtArgs({ method: 'list_clients', master: OWNER, challenge: true }), /read-only/)
  assert.throws(() => g.mgmtArgs({ method: 'list_clients', master: OWNER, params: { identity: BENCH } }), /unexpected/)
  // The page cursor, and only on list_clients.
  const paged = g.mgmtArgs({ method: 'list_clients', master: OWNER, params: { from: 7 } })
  assert.equal(paged[paged.indexOf('--params') + 1], '{"from":7}')
  for (const from of [-1, 32, 1.5, '3', null]) {
    assert.throws(() => g.mgmtArgs({ method: 'list_clients', master: OWNER, params: { from } }), /not a slot index/, String(from))
  }
  assert.throws(() => g.mgmtArgs({ method: 'get_status', master: OWNER, params: { from: 0 } }), /unexpected/)
  assert.throws(() => g.mgmtArgs({ method: 'list_clients', master: OWNER, params: { from: 0, identity: BENCH } }), /unexpected/)
})

test('list_clients pages are walked to next: null, and an older whole list ends the walk', () => {
  const c = (i) => ({ slot_index: i })
  assert.deepEqual(readClientsPage({ clients: [c(0), c(1)], next: 5 }, 0), { clients: [c(0), c(1)], next: 5 })
  assert.deepEqual(readClientsPage({ clients: [c(5)], next: null }, 5), { clients: [c(5)], next: null })
  assert.deepEqual(readClientsPage({ clients: [c(3), c(0)] }, 0), { clients: [c(3), c(0)], next: null }, 'older firmware')
  assert.throws(() => readClientsPage({ clients: [] }, 4), /without next/)
  for (const next of [4, 3, 32, '5', 5.5]) {
    assert.throws(() => readClientsPage({ clients: [], next }, 4), /does not move forwards/, String(next))
  }
  assert.throws(() => readClientsPage({ next: null }, 0), /no clients/)
  // The firmware answers this shape and advertises it.
  assert.ok(read('common/src/mgmt.rs').includes('sink.text(",\\"next\\":");'))
  assert.match(read('common/src/mgmt.rs'), /LIST_CLIENTS_PAGED_CAPABILITY: &str = "list_clients_paged_v1"/)
  assert.ok(read('firmware/src/relay/mgmt.rs').includes('mgmt::LIST_CLIENTS_PAGED_CAPABILITY'))
})

test('methods outside the four are refused on any identity', () => {
  const g = guardFor()
  for (const method of [
    'update_client', 'create_client_v2', 'nostrconnect', 'get_management_challenge', 'set_network_config',
    'provision_identity', 'remove_authorized_pubkey', 'revoke_client_identity', 'factory_reset', '',
  ]) {
    for (const master of [BENCH, OWNER]) {
      assert.throws(() => g.mgmtArgs({ method, master, challenge: true }), SafetyRefusal, method)
    }
  }
})

test('a write must carry the mutation challenge', () => {
  const g = guardFor()
  assert.throws(
    () => g.mgmtArgs({ method: 'create_client', master: BENCH, params: { label: 'bench-sign' } }),
    /challenge/,
  )
})

test('create_client takes bench labels and the two known parameters only', () => {
  const g = guardFor()
  const make = (params) => () => g.mgmtArgs({ method: 'create_client', master: BENCH, params, challenge: true })
  for (const label of ['bench-sign', 'bench-fill-01', 'bench-fill-15', 'bench-over']) {
    assert.ok(g.mgmtArgs({ method: 'create_client', master: BENCH, params: { label }, challenge: true }).length, label)
  }
  for (const label of ['default', 'relay-client', 'bench-fill-1', 'bench-sign2', undefined]) {
    assert.throws(make({ label }), /bench label/, String(label))
  }
  assert.throws(make({ label: 'bench-sign', identity: OWNER }), /unexpected parameter/)
  assert.throws(make({ label: 'bench-sign', allowed_methods: ['sign_event'] }), /unexpected parameter/)
  assert.throws(make({ label: 'bench-sign', approve_signing: 'yes' }), /boolean/)
})

test('revoke_client only touches a pairing in the ledger, with its own fingerprint', () => {
  const ledger = new Ledger()
  ledger.add({ slot_index: 4, label: 'bench-fill-01', fingerprint: fp('4') })
  const g = guardFor(ledger)
  const revoke = (slot_index, f) => () =>
    g.mgmtArgs({
      method: 'revoke_client', master: BENCH, challenge: true,
      params: { slot_index, expected_secret_fingerprint: f },
    })
  assert.ok(revoke(4, fp('4'))())
  assert.throws(revoke(5, fp('4')), /did not create/)
  assert.throws(revoke(4, fp('5')), /did not create/)
  assert.throws(
    () => g.mgmtArgs({ method: 'revoke_client', master: BENCH, challenge: true, params: { slot_index: 4, expected_secret_fingerprint: fp('4'), identity: OWNER } }),
    /unexpected parameter/,
  )
})

test('every NIP-46 request is addressed to the bench master and a client the run owns', () => {
  const ledger = new Ledger()
  ledger.add({ slot_index: 0, label: 'bench-sign', fingerprint: fp('0'), clientKeyFile: '/run/bench-sign.client.key' })
  const g = guardFor(ledger, { relays: ['wss://r.example'] })
  const sign = { method: 'sign_event', target: BENCH, clientKeyFile: '/run/bench-sign.client.key', paramsFile: '/run/t.json' }
  const args = g.nip46Args(sign)
  assert.equal(args[args.indexOf('--target') + 1], BENCH)
  assert.equal(args[args.indexOf('--press') + 1], 'never')
  assert.ok(args.includes('wss://r.example'))
  assert.throws(() => g.nip46Args({ ...sign, target: OWNER }), /not the bench master/)
  assert.throws(() => g.nip46Args({ ...sign, clientKeyFile: '/home/x/other.key' }), /client key this run created/)
  assert.throws(() => g.nip46Args({ ...sign, method: 'get_public_key' }), /not one the runner may send/)
  assert.throws(() => g.nip46Args({ ...sign, method: 'switch_relays' }), SafetyRefusal)
  assert.throws(() => g.nip46Args({ ...sign, paramsArrayFile: '/run/p' }), /--params-file only/)
  const connect = { method: 'connect', target: BENCH, clientKeyFile: '/run/bench-sign.client.key' }
  assert.throws(() => g.nip46Args(connect), /--params-array-file/)
  assert.ok(g.nip46Args({ ...connect, paramsArrayFile: '/run/c.tmp' }).includes('--params-array-file'))
})

test('the child environment drops HEARTWOOD_MASTER', () => {
  const env = childEnv({ HOME: '/h', HEARTWOOD_MASTER: OWNER, PATH: '/bin' })
  assert.deepEqual(Object.keys(env).sort(), ['HOME', 'PATH'])
})

test('relays and the key file pass through to every management call', () => {
  const g = guardFor(new Ledger(), { relays: ['wss://a.example', 'wss://b.example'], keyFile: '/k/op.key' })
  const args = g.mgmtArgs({ method: 'get_status', master: BENCH })
  assert.deepEqual(args.filter((a, i) => args[i - 1] === '--relay'), ['wss://a.example', 'wss://b.example'])
  assert.equal(args[args.indexOf('--key-file') + 1], '/k/op.key')
})

// ---------------------------------------------------------------------------
// Ledger and reconciliation
// ---------------------------------------------------------------------------

test('the ledger reports pairings it does not own and entries the board lacks', () => {
  const ledger = new Ledger()
  ledger.add({ slot_index: 0, label: 'bench-sign', fingerprint: fp('0') })
  ledger.add({ slot_index: 1, label: 'bench-fill-01', fingerprint: fp('1') })
  const board = [client(0, 'bench-sign'), client(2, 'stranger')]
  assert.deepEqual(ledger.unknown(board).map((c) => c.slot_index), [2])
  assert.deepEqual(ledger.missing(board).map((e) => e.slot_index), [1])
  assert.deepEqual(Ledger.fromJSON(JSON.parse(JSON.stringify(ledger))).entries(), ledger.entries())
  assert.throws(() => ledger.add({ slot_index: 32, label: 'x', fingerprint: fp('1') }), /slot_index/)
  ledger.add({ slot_index: 31, label: 'bench-fill-31', fingerprint: fp('3') })
  assert.throws(() => ledger.add({ slot_index: 3, label: 'x', fingerprint: 'short' }), /fingerprint/)
})

test('a create whose reply was lost is adopted only when exactly one pairing matches', () => {
  const ledger = new Ledger()
  const board = [client(0, 'bench-fill-02')]
  const one = adoptPending(ledger, 'bench-fill-02', board)
  assert.equal(one.adopted.slot_index, 0)
  assert.equal(one.adopted.noSecret, true)
  assert.ok(ledger.has(0, fp('0')))

  const two = new Ledger()
  const amb = adoptPending(two, 'bench-fill-02', [client(0, 'bench-fill-02'), client(1, 'bench-fill-02')])
  assert.equal(amb.adopted, null)
  assert.equal(amb.ambiguous, true)
  assert.equal(two.size, 0)

  assert.deepEqual(adoptPending(new Ledger(), null, board), { adopted: null, ambiguous: false })
  assert.equal(adoptPending(new Ledger(), 'bench-fill-09', board).adopted, null)
})

// ---------------------------------------------------------------------------
// Child output
// ---------------------------------------------------------------------------

test('nip46-client output with a press prompt ahead of the JSON still parses', () => {
  const stdout = '\n>>> DO NOT APPROVE ON THE DEVICE: the sign_event request - leave the card alone\n\n' +
    JSON.stringify({ elapsed_ms: 1234, id: 'x', result: 'abc' }, null, 2) + '\n'
  assert.deepEqual(parseChildJson(stdout), { elapsed_ms: 1234, id: 'x', result: 'abc' })
  assert.equal(parseChildJson('no json here'), null)
})

test('a child run is classified by exit code and message', () => {
  assert.equal(classifyChild({ code: 0, stdout: '{"a":1}', stderr: '' }).kind, 'ok')
  assert.equal(classifyChild({ code: 0, stdout: 'garbage', stderr: '' }).kind, 'unparsed')
  assert.equal(classifyChild({ code: 3, stdout: '', stderr: 'timeout: no response within 30000 ms' }).kind, 'timeout')
  assert.equal(classifyChild({ code: 1, stdout: '', stderr: 'timeout: no response within 30000 ms (tried x)' }).kind, 'timeout')
  assert.deepEqual(
    classifyChild({ code: 1, stdout: '', stderr: '(connected to 2/3 relays)\nerror: create_slot failed (slot table full?)' }),
    { kind: 'refused', message: 'create_slot failed (slot table full?)' },
  )
  assert.deepEqual(
    classifyChild({ code: 1, stdout: JSON.stringify({ id: 'x', error: 'denied' }, null, 2), stderr: '' }),
    { kind: 'refused', message: 'denied' },
  )
  assert.equal(classifyChild({ code: 'killed', stdout: '', stderr: '' }).kind, 'timeout')
  assert.equal(classifyChild({ code: 2, stdout: '', stderr: 'usage' }).kind, 'failed')
})

test('nothing secret survives redaction', () => {
  const secret = 'ab'.repeat(32)
  const text = redact(`bunker://${OWNER}?relay=wss%3A%2F%2Fr&secret=${secret} and ${secret} nsec1qqqqqqqqqqqq`)
  assert.ok(!text.includes(secret))
  assert.ok(!text.includes(OWNER))
  assert.ok(!/nsec1q/.test(text))
  assert.ok(!text.includes('bunker://a'))
})

test('the cap refusal is told from the storage gate, and a lost reply from both', () => {
  assert.equal(classifyCreateRefusal('create_slot failed (slot table full?)'), 'slot_cap')
  assert.equal(
    classifyCreateRefusal('storage_full: not enough storage left for another pairing; remove an unused pairing, persona or avatar first; client creation was not applied'),
    'storage_full',
  )
  assert.equal(
    classifyCreateRefusal('device low on memory; the change was applied but its reply could not be sent, read the state before retrying'),
    'reply_lost',
  )
  assert.equal(classifyCreateRefusal('fatal storage error: could not restore'), 'other')
})

test('a create_client reply is checked for the fields mgmt.rs promises', () => {
  const reply = {
    slot_index: 3, label: 'bench-sign', secret: 'a'.repeat(64), secret_fingerprint: 'b'.repeat(64),
    signing_approved: true,
  }
  assert.deepEqual(parseCreateReply(reply, { label: 'bench-sign', wantSigning: true }), {
    slot_index: 3, fingerprint: 'b'.repeat(64), secret: 'a'.repeat(64),
  })
  assert.throws(() => parseCreateReply({ ...reply, signing_approved: false }, { label: 'bench-sign', wantSigning: true }), /pre-approve/)
  assert.throws(() => parseCreateReply({ ...reply, label: 'other' }, { label: 'bench-sign' }), /different label/)
  assert.throws(() => parseCreateReply({ ...reply, secret: undefined }, { label: 'bench-sign' }), /secret/)
  assert.throws(() => parseCreateReply(null, { label: 'x' }), /not an object/)
})

// ---------------------------------------------------------------------------
// Signature check
// ---------------------------------------------------------------------------

function signedFixture(overrides = {}) {
  const base = { pubkey: BENCH, created_at: 1700000000, kind: 1, tags: [], content: 'heartwood bench, not for publishing' }
  const e = { ...base, ...overrides }
  e.id = overrides.id ?? eventId(e)
  e.sig = overrides.sig ?? 'f'.repeat(128)
  return e
}
const template = { kind: 1, tags: [], content: 'heartwood bench, not for publishing' }

test('a correct signature by the bench master passes', () => {
  const r = checkSignedEvent(JSON.stringify(signedFixture()), { benchHex: BENCH, template, verify: () => true })
  assert.deepEqual(r, { ok: true, problems: [] })
})

test('wrong author, kind, content, tags, id or signature each fail', () => {
  const run = (patch, verify = () => true) =>
    checkSignedEvent(signedFixture(patch), { benchHex: BENCH, template, verify })
  assert.match(run({ pubkey: OWNER }).problems.join(), /different key/)
  assert.match(run({ kind: 3 }).problems.join(), /kind/)
  assert.match(run({ content: 'x' }).problems.join(), /content/)
  assert.match(run({ tags: [['t', 'x']] }).problems.join(), /tags/)
  assert.match(run({ id: '0'.repeat(64) }).problems.join(), /id does not match/)
  assert.match(run({ sig: 'zz' }).problems.join(), /64-byte signature/)
  assert.match(run({}, () => false).problems.join(), /does not verify/)
  assert.deepEqual(checkSignedEvent('nope', { benchHex: BENCH, template, verify: () => true }).ok, false)
})

// ---------------------------------------------------------------------------
// Comparisons
// ---------------------------------------------------------------------------

test('identical tables compare clean; method order, kinds and labels are checked', () => {
  const a = [client(0, 'one'), client(1, 'two')]
  assert.deepEqual(diffClients(a, JSON.parse(JSON.stringify(a)).reverse()), [])
  const reordered = JSON.parse(JSON.stringify(a))
  reordered[0].allowed_methods = ['sign_event', 'connect', 'get_public_key']
  assert.match(diffClients(a, reordered).join(), /allowed_methods/)
  const kinds = JSON.parse(JSON.stringify(a))
  kinds[1].allowed_kinds = [1, 7]
  assert.match(diffClients(a, kinds).join(), /allowed_kinds/)
  const relabelled = JSON.parse(JSON.stringify(a))
  relabelled[0].label = 'default'
  assert.match(diffClients(a, relabelled).join(), /label/)
  assert.match(diffClients(a, a.slice(1)).join(), /gone/)
  assert.match(diffClients(a.slice(1), a).join(), /new/)
})

test('a diff names a changed credential without printing it', () => {
  const a = [client(0, 'one')]
  const b = [client(0, 'one', { secret_fingerprint: fp('f'), current_pubkey: OTHER })]
  const text = diffClients(a, b).join('\n')
  assert.match(text, /secret_fingerprint changed/)
  assert.match(text, /current_pubkey changed/)
  assert.ok(!text.includes(fp('f')) && !text.includes(OTHER))
})

test('comparing every identity can leave the bench master out', () => {
  const before = { [OWNER]: [client(0, 'a')], [BENCH]: [] }
  const after = { [OWNER]: [client(0, 'a')], [BENCH]: [client(0, 'bench-sign')] }
  assert.deepEqual(diffAllClients(before, after, { except: [BENCH] }), [])
  assert.match(diffAllClients(before, after).join(), /is new/)
  assert.match(diffAllClients(before, { [OWNER]: [] }, { except: [BENCH] }).join(), /gone/)
  assert.match(diffAllClients(before, { [BENCH]: [] }, { except: [BENCH] }).join(), /one capture only/)
})

test('a pairing labelled default is found on any identity', () => {
  assert.deepEqual(defaultPairings({ [OWNER]: [client(0, 'a')], [OTHER]: [client(0, 'default')] }), [OTHER])
  assert.deepEqual(defaultPairings({ [OWNER]: [], [OTHER]: null }), [])
})

// ---------------------------------------------------------------------------
// Board expectations
// ---------------------------------------------------------------------------

test('a fresh boot has an uptime no larger than the time since the action', () => {
  assert.ok(isFreshBoot({ uptimeS: 12, elapsedS: 40, previousUptimeS: 3000 }))
  assert.ok(!isFreshBoot({ uptimeS: 3040, elapsedS: 40, previousUptimeS: 3000 }))
  assert.ok(!isFreshBoot({ uptimeS: 100, elapsedS: 40 }))
  assert.ok(isFreshBoot({ uptimeS: 30, elapsedS: 30 }))
  assert.ok(!isFreshBoot({ uptimeS: NaN, elapsedS: 30 }))
})

test('step 2 expects the largest hot blob to shrink', () => {
  assert.ok(expectCompaction(7746, 1592).ok)
  assert.ok(!expectCompaction(7746, 7746).ok)
  assert.ok(!expectCompaction(1000, 1200).ok)
  assert.ok(!expectCompaction(7746, 5000).ok)
  assert.ok(expectCompaction(300, 300).ok)
})

test('FIRMWARE_INFO is summarised, and refused when the gauge is missing', () => {
  const info = {
    version: 'v', board: 'b', uptime_s: 5, last_reset: 'power', at_rest: 'none',
    nvs_used_entries: 100, nvs_free_entries: 50, nvs_total_entries: 150, nvs_blobs: { largest_hot: 1592 },
  }
  assert.equal(summariseInfo(info).largest_hot, 1592)
  assert.throws(() => summariseInfo({ ...info, nvs_blobs: {} }), /largest_hot/)
  assert.throws(() => summariseInfo({ ...info, nvs_free_entries: undefined }), /nvs_free_entries/)
})

// ---------------------------------------------------------------------------
// Images, flags, directories, report
// ---------------------------------------------------------------------------

function fakeImage({ version = '0.18.0-beta.41', elf = 1, extra = 0 } = {}) {
  const buf = Buffer.alloc(32 + 176 + 16 + extra)
  buf[0] = 0xe9
  buf.writeUInt32LE(0xabcd5432, 32)
  buf.write(version, 32 + 16, 'latin1')
  buf.write('heartwood', 32 + 48, 'latin1')
  buf.write('08:24:58', 32 + 80, 'latin1')
  buf.write('Dec  4 2026', 32 + 96, 'latin1')
  buf.fill(elf, 32 + 144, 32 + 176)
  return buf
}

test('an app descriptor is read, and a non-image refused', () => {
  const d = parseAppDescriptor(fakeImage())
  assert.equal(d.version, '0.18.0-beta.41')
  assert.equal(d.project, 'heartwood')
  assert.equal(d.time, '08:24:58')
  assert.equal(d.elfSha256, '01'.repeat(32))
  assert.throws(() => parseAppDescriptor(Buffer.alloc(300)), /0xE9/)
  const noDesc = fakeImage()
  noDesc.writeUInt32LE(0, 32)
  assert.throws(() => parseAppDescriptor(noDesc), /descriptor/)
  assert.throws(() => parseAppDescriptor('text'), /ESP application image/)
})

test('two images of the same build are refused even though FIRMWARE_INFO cannot tell them apart', () => {
  const a = parseAppDescriptor(fakeImage({ elf: 1 }))
  const b = parseAppDescriptor(fakeImage({ elf: 2, extra: 4 }))
  assert.deepEqual(checkImagePair(a, b), [])
  assert.ok(checkImagePair(a, a).length === 2)
  assert.deepEqual(checkImagePair(a, parseAppDescriptor(fakeImage({ elf: 1, extra: 4 }))), ['the old and new images are the same build'])
})

test('only a typed yes confirms a flash', () => {
  assert.ok(confirmAnswer('yes'))
  assert.ok(confirmAnswer(' YES\n'))
  for (const no of ['', 'y', 'ok', 'no', undefined, 'yes please']) assert.ok(!confirmAnswer(no), String(no))
})

test('flags parse; unknown ones and missing values are usage errors', () => {
  const o = parseFlags([
    'fill', '--port', '/dev/cu.usbserial-1', '--bench-master', 'npub1x', '--relay', 'wss://a', '--relay', 'wss://b',
    '--key-file', '/k', '--old-image', '/o', '--new-image', '/n', '--run-dir', '/r', '--yes',
  ])
  assert.equal(o.sub, 'fill')
  assert.equal(o.port, '/dev/cu.usbserial-1')
  assert.equal(o.benchMaster, 'npub1x')
  assert.deepEqual(o.relays, ['wss://a', 'wss://b'])
  assert.equal(o.keyFile, '/k')
  assert.equal(o.oldImage, '/o')
  assert.equal(o.newImage, '/n')
  assert.equal(o.runDir, '/r')
  assert.ok(o.yes)
  assert.ok(parseFlags(['upgrade', '--no-flash']).noFlash)
  assert.ok(parseFlags(['all', '--with-upgrade']).withUpgrade)
  assert.ok(!parseFlags(['all']).withUpgrade)
  assert.ok(parseFlags(['fill', '--keep-fills']).keepFills)
  assert.ok(!parseFlags(['fill']).keepFills)
  assert.equal(parseFlags([]).sub, 'help')
  assert.throws(() => parseFlags(['fill', '--bogus']), /unknown flag/)
  assert.throws(() => parseFlags(['frobnicate']), /unknown subcommand/)
  assert.throws(() => parseFlags(['fill', '--port']), /needs a value/)
  assert.throws(() => parseFlags(['fill', '--port', '--yes']), /needs a value/)
})

test('run directories sort by time and the newest is chosen', () => {
  assert.equal(runDirName(new Date(Date.UTC(2026, 11, 4, 9, 5, 7))), 'run-20261204T090507Z')
  assert.equal(
    newestRunDir(['run-20261204T090507Z', 'run-20261203T235959Z', 'notes', 'run-bad']),
    'run-20261204T090507Z',
  )
  assert.equal(newestRunDir(['x']), null)
})

// ---------------------------------------------------------------------------
// The two scripts the runner leans on, and the runner's own front door
// ---------------------------------------------------------------------------

test('nip46-client only ever sends its request, never the signed event', () => {
  const src = read('scripts/nip46-client.mjs')
  const sends = [...src.matchAll(/ws\.send\(([^)]*)\)/g)].map((m) => m[1])
  assert.deepEqual(sends, ["['EVENT', ev]"], 'nip46-client must publish only the request event it built')
  assert.match(src, /kind: 24133/)
  assert.ok(!/kind: 1\b/.test(src), 'nip46-client must not build a kind-1 event')
  assert.match(src, /--params-array-file/, 'connect takes its params from a file, keeping the secret off argv')
  assert.match(read('scripts/relay-deps.mjs'), /verifyEvent/)
})

test('buildReadArgs can only build reads', () => {
  const ok = buildReadArgs({ method: 'list_clients', master: OWNER })
  assert.ok(!ok.includes('--challenge') && !ok.includes('--target'))
  for (const method of ['create_client', 'revoke_client', 'get_management_challenge', 'provision_identity']) {
    assert.throws(() => buildReadArgs({ method, master: OWNER }), SafetyRefusal, method)
  }
  assert.throws(() => buildReadArgs({ method: 'get_status', master: 'npub1x' }), SafetyRefusal)
})

const RUNNER = fileURLToPath(new URL('../bench-pairing-record.mjs', import.meta.url))
const TEST_PORT = ['', 'dev', 'cu.usbserial-TEST'].join('/')

function runner(args) {
  const home = mkdtempSync(join(tmpdir(), 'bench-pr-'))
  const r = spawnSync(process.execPath, [RUNNER, ...args], {
    env: { PATH: process.env.PATH, HOME: home }, encoding: 'utf8', timeout: 20000,
  })
  return { ...r, home }
}

test('the runner refuses bad invocations before touching a port, a relay or the disk', () => {
  const cases = [
    ['frobnicate'],
    ['fill'],
    ['fill', '--port', '/etc/hosts', '--bench-master', BENCH],
    ['fill', '--port', TEST_PORT],
    ['fill', '--port', TEST_PORT, '--bench-master', 'nonsense'],
    ['fill', '--port', TEST_PORT, '--bench-master', BENCH.toUpperCase()],
    ['fill', '--port', TEST_PORT, '--bench-master', BENCH, '--bogus'],
  ]
  for (const args of cases) {
    const r = runner(args)
    assert.equal(r.status, 2, `${args.join(' ')} -> ${r.status} ${r.stderr}`)
    assert.deepEqual(readdirSync(r.home), [], `${args.join(' ')} created files`)
  }
})

test('the runner prints its usage and exits 0 for help', () => {
  const r = runner(['--help'])
  assert.equal(r.status, 0)
  assert.match(r.stdout, /subcommands: snapshot upgrade sign-check fill reboot downgrade-cycle cleanup all/)
})

test('a subcommand other than snapshot has no run to continue on a fresh home', () => {
  const r = runner(['fill', '--port', TEST_PORT, '--bench-master', BENCH])
  assert.equal(r.status, 2)
  assert.match(r.stderr, /run snapshot first/)
})

test('the report stops at the first failure and prints a table', () => {
  const r = new Report()
  r.check('first', true, 'fine')
  r.note('measured', '12 B')
  assert.throws(() => r.check('second', false, 'wrong'), StopRun)
  assert.ok(r.failed)
  const table = r.table()
  assert.match(table, /PASS\s+first\s+fine/)
  assert.match(table, /INFO\s+measured/)
  assert.match(table, /FAIL\s+second\s+wrong/)
})

test('the cap a board names: max_client_slots, else the old 16', () => {
  assert.equal(pairingCap({ max_client_slots: 32 }), 32)
  assert.equal(pairingCap({ max_client_slots: 16 }), 16)
  for (const info of [{}, null, undefined, { max_client_slots: 0 }, { max_client_slots: 33 }, { max_client_slots: '32' }, { max_client_slots: 31.5 }]) {
    assert.equal(pairingCap(info), OLD_PAIRING_CAP, JSON.stringify(info))
  }
  // The firmware writes the key from the one constant, beside the cap.
  assert.match(read('firmware/src/main.rs'), /heartwood_common::mgmt::MAX_CLIENT_SLOTS_KEY,\s*heartwood_common::policy::MAX_CONNECT_SLOTS,/)
  assert.match(read('common/src/mgmt.rs'), /MAX_CLIENT_SLOTS_KEY: &str = "max_client_slots"/)
})

test('a cap-16 board answering from: 0 with its whole list ends the walk', () => {
  // Firmware before paging ignores params and answers {"clients":[...]} with
  // no next: the whole list, taken as complete.
  const whole = { clients: Array.from({ length: 16 }, (_, i) => ({ slot_index: i, label: `l${i}` })) }
  const page = readClientsPage(whole, 0)
  assert.equal(page.clients.length, 16)
  assert.equal(page.next, null)
})

