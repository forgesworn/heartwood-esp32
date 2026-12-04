// scripts/lib/bench-pairing-record.mjs
//
// The pure half of scripts/bench-pairing-record.mjs (checklist section 48,
// the compact pairing record). Nothing here touches a serial port, a relay,
// a file or a child process, and nothing imports node-serialport, ws or
// nostr-tools, so CI's script-tests job (no node_modules) can run its tests.
//
// The part that matters most is the safety rule. The board's identity in
// slot 0 is the owner's live account, so a bench run may change pairings on
// ONE throwaway identity and nothing else. That rule lives in `createGuard`:
// every child command line the runner executes is built there, and it throws
// unless a mutating or NIP-46 request is addressed to the bench master and
// only touches pairings this run created (the `Ledger`). The runner has no
// other way to build such a command line.

import { createHash } from 'node:crypto'

// ---------------------------------------------------------------------------
// Wire constants (device-status.mjs carries the same two frame pairs)
// ---------------------------------------------------------------------------

export const FIRMWARE_INFO = 0x59
export const FIRMWARE_INFO_RESPONSE = 0x5a
export const PROVISION_LIST = 0x05
export const PROVISION_LIST_RESPONSE = 0x07

/** `policy::MAX_CONNECT_SLOTS`: pairings per identity (16 before phase C).
 *  The most any firmware holds, so the bound on cursors and fills; what a
 *  given board holds is `pairingCap`. */
export const MAX_PAIRINGS = 32

/** The cap before phase C, and what a board that does not name one holds. */
export const OLD_PAIRING_CAP = 16

/** The pairing cap a board names in FIRMWARE_INFO (`max_client_slots`, from
 *  phase C), else the old 16. Anything that is not a whole number from 1 to
 *  MAX_PAIRINGS is read as not named. */
export function pairingCap(info) {
  const n = info?.max_client_slots
  return Number.isInteger(n) && n >= 1 && n <= MAX_PAIRINGS ? n : OLD_PAIRING_CAP
}

/** The refusal `create_client` gives when the table already holds the cap
 *  (relay.rs, `create_slot` returning None), and the prefix of the NVS growth
 *  gate's refusal (`policy::PAIRING_STORAGE_FULL`). A test pins both against
 *  the firmware source. */
export const CAP_REFUSAL_TEXT = 'slot table full'
export const STORAGE_FULL_PREFIX = 'storage_full:'

export const SIGN_LABEL = 'bench-sign'
export const FILL_PREFIX = 'bench-fill-'
export const OVERFLOW_LABEL = 'bench-over'
export const TEST_CONTENT = 'heartwood bench, not for publishing'

/** The only management methods the runner can issue. */
export const MGMT_READ = new Set(['list_clients', 'get_status'])
export const MGMT_WRITE = new Set(['create_client', 'revoke_client'])
export const NIP46_METHODS = new Set(['connect', 'sign_event'])

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/** The safety rule refused something. Never caught and retried. */
export class SafetyRefusal extends Error {
  constructor(message) {
    super(message)
    this.name = 'SafetyRefusal'
  }
}

/** An expectation failed: stop, leave the board as it is, report. */
export class StopRun extends Error {
  constructor(message) {
    super(message)
    this.name = 'StopRun'
  }
}

// ---------------------------------------------------------------------------
// Identities
// ---------------------------------------------------------------------------

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'

function bech32Polymod(values) {
  const gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
  let chk = 1
  for (const v of values) {
    const top = chk >>> 25
    chk = ((chk & 0x1ffffff) << 5) ^ v
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= gen[i]
  }
  return chk >>> 0
}

/** Decode a bech32 `npub1...` to 64 lowercase hex chars; throws if it is
 *  anything else or its checksum is wrong. */
export function decodeNpub(text) {
  if (typeof text !== 'string' || text !== text.toLowerCase() || !text.startsWith('npub1')) {
    throw new Error('not an npub')
  }
  const body = text.slice('npub1'.length)
  const digits = [...body].map((c) => BECH32_CHARSET.indexOf(c))
  if (digits.length < 7 || digits.includes(-1)) throw new Error('not an npub (bad characters)')
  const hrpExpanded = [...'npub'].map((c) => c.charCodeAt(0) >> 5)
    .concat([0], [...'npub'].map((c) => c.charCodeAt(0) & 31))
  if (bech32Polymod([...hrpExpanded, ...digits]) !== 1) throw new Error('not an npub (bad checksum)')
  const data = digits.slice(0, -6)
  let acc = 0
  let bits = 0
  const out = []
  for (const d of data) {
    acc = (acc << 5) | d
    bits += 5
    if (bits >= 8) {
      bits -= 8
      out.push((acc >> bits) & 0xff)
      acc &= (1 << bits) - 1
    }
  }
  if (out.length !== 32 || bits >= 5 || acc !== 0) throw new Error('not an npub (bad length)')
  return Buffer.from(out).toString('hex')
}

/** 64 lowercase hex chars, or an npub, to 64 lowercase hex chars. */
export function toIdentityHex(value, what = 'identity') {
  const text = String(value ?? '').trim()
  if (/^[0-9a-f]{64}$/.test(text)) return text
  try {
    return decodeNpub(text)
  } catch {
    throw new Error(`${what} must be 64 lowercase hex chars or an npub`)
  }
}

/** First eight hex chars: enough to tell identities apart on a terminal
 *  without printing a whole key. */
export const shortHex = (hex) => `${String(hex).slice(0, 8)}...`

// ---------------------------------------------------------------------------
// The board's side: FIRMWARE_INFO and PROVISION_LIST
// ---------------------------------------------------------------------------

/** The fields the runner reads out of FIRMWARE_INFO's JSON. */
export function summariseInfo(info) {
  const largest = info?.nvs_blobs?.largest_hot
  if (!Number.isInteger(largest)) {
    throw new Error('FIRMWARE_INFO has no nvs_blobs.largest_hot (is this a build with the blob gauge?)')
  }
  for (const key of ['uptime_s', 'nvs_used_entries', 'nvs_free_entries']) {
    if (!Number.isInteger(info[key])) throw new Error(`FIRMWARE_INFO has no integer ${key}`)
  }
  return {
    version: String(info.version ?? ''),
    board: String(info.board ?? ''),
    uptime_s: info.uptime_s,
    last_reset: String(info.last_reset ?? ''),
    at_rest: String(info.at_rest ?? ''),
    nvs_used_entries: info.nvs_used_entries,
    nvs_free_entries: info.nvs_free_entries,
    nvs_total_entries: info.nvs_total_entries ?? null,
    nvs_blobs: info.nvs_blobs,
    largest_hot: largest,
    max_client_slots: pairingCap(info),
  }
}

/** Master rows of PROVISION_LIST. Persona rows (`persona: true`) share their
 *  owning master's `slot` and are not masters, so they are dropped here: a
 *  bench master is never matched against one. Throws on an undecodable npub,
 *  because an identity that cannot be compared must not be guessed at. */
export function parseMasters(rows) {
  if (!Array.isArray(rows)) throw new Error('PROVISION_LIST did not answer an array')
  const masters = []
  const personas = []
  for (const row of rows) {
    const hex = toIdentityHex(row?.npub, 'PROVISION_LIST npub')
    if (row.persona === true) {
      personas.push({ slot: row.slot, label: String(row.label ?? ''), hex })
      continue
    }
    if (!Number.isInteger(row.slot)) throw new Error('PROVISION_LIST row without a slot')
    masters.push({
      slot: row.slot,
      label: String(row.label ?? ''),
      hex,
      apps: Number.isInteger(row.apps) ? row.apps : null,
      locked: row.locked === true,
    })
  }
  return { masters, personas }
}

// ---------------------------------------------------------------------------
// The ledger: pairings this run created
// ---------------------------------------------------------------------------

/**
 * Pairings the runner created, by `slot_index` plus `secret_fingerprint`
 * (never by label: a label is whatever someone typed, and the owner's apps
 * have labels too). It is the only authority for what may be revoked and for
 * the start check "no pairing the runner did not create".
 */
export class Ledger {
  constructor(entries = []) {
    this.map = new Map()
    for (const e of entries) this.add(e)
  }

  add({ slot_index, label, fingerprint, clientKeyFile = null, noSecret = false, connected = false }) {
    if (!Number.isInteger(slot_index) || slot_index < 0 || slot_index >= MAX_PAIRINGS) {
      throw new Error(`ledger: bad slot_index ${slot_index}`)
    }
    if (!/^[0-9a-f]{64}$/.test(String(fingerprint))) throw new Error('ledger: bad secret_fingerprint')
    this.map.set(slot_index, { slot_index, label, fingerprint, clientKeyFile, noSecret, connected })
  }

  get(slot_index) {
    return this.map.get(slot_index) ?? null
  }

  has(slot_index, fingerprint) {
    return this.map.get(slot_index)?.fingerprint === fingerprint
  }

  remove(slot_index) {
    return this.map.delete(slot_index)
  }

  byLabel(label) {
    return [...this.map.values()].find((e) => e.label === label) ?? null
  }

  entries() {
    return [...this.map.values()].sort((a, b) => a.slot_index - b.slot_index)
  }

  get size() {
    return this.map.size
  }

  /** Client summaries (list_clients) the ledger does not own. */
  unknown(clients) {
    return clients.filter((c) => !this.has(c.slot_index, c.secret_fingerprint))
  }

  /** Ledger entries the board does not show. */
  missing(clients) {
    return this.entries().filter(
      (e) => !clients.some((c) => c.slot_index === e.slot_index && c.secret_fingerprint === e.fingerprint),
    )
  }

  toJSON() {
    return this.entries()
  }

  static fromJSON(list) {
    return new Ledger(Array.isArray(list) ? list : [])
  }
}

/**
 * A create whose reply never arrived: did the pairing land? The label was
 * written to run state before the request, so exactly one unowned pairing
 * with that label is ours (its secret is lost, so it can be revoked but never
 * connected). Several is ambiguous and is left alone.
 */
export function adoptPending(ledger, pendingLabel, clients) {
  if (!pendingLabel) return { adopted: null, ambiguous: false }
  const candidates = ledger.unknown(clients).filter((c) => c.label === pendingLabel)
  if (candidates.length !== 1) return { adopted: null, ambiguous: candidates.length > 1 }
  const c = candidates[0]
  ledger.add({ slot_index: c.slot_index, label: c.label, fingerprint: c.secret_fingerprint, noSecret: true })
  return { adopted: ledger.get(c.slot_index), ambiguous: false }
}

// ---------------------------------------------------------------------------
// The start gate
// ---------------------------------------------------------------------------

const VERIFIED = new WeakSet()

/**
 * Is `benchHex` a safe place to change pairings? Returns `{ok, refusals,
 * verified}`; `verified` is the only thing `createGuard` accepts.
 *
 * Refuses: a malformed identity; one not on the board as a MASTER (a persona
 * row does not count); a duplicate; slot 0; a locked one; a pairing count
 * that disagrees with the board's own `apps` count; and any pairing the
 * ledger did not create (so a fresh run needs a bench master with none).
 */
export function checkBenchMaster({ masters, benchHex, clients, ledger, personas = [] }) {
  const refusals = []
  if (!/^[0-9a-f]{64}$/.test(String(benchHex))) {
    return { ok: false, refusals: ['the bench master is not a 64-hex identity'], verified: null }
  }
  const rows = masters.filter((m) => m.hex === benchHex)
  if (rows.length === 0) {
    refusals.push(
      personas.some((p) => p.hex === benchHex)
        ? 'the bench master is a persona, not a master; add a throwaway identity'
        : 'the bench master is not on the board (PROVISION_LIST); add the throwaway identity first',
    )
  } else if (rows.length > 1) {
    refusals.push('the bench master appears more than once in PROVISION_LIST')
  } else {
    const [row] = rows
    if (row.slot === 0) refusals.push('the bench master is in slot 0, which is the owner\'s live account')
    if (row.locked) refusals.push('the bench master is locked; unlock the board first')
    if (row.apps !== null && clients && row.apps !== clients.length) {
      refusals.push(`the board counts ${row.apps} apps but list_clients shows ${clients.length}`)
    }
  }
  if (!clients) {
    refusals.push('could not read the bench master\'s pairings')
  } else {
    const strangers = ledger.unknown(clients)
    if (strangers.length) {
      refusals.push(
        `the bench master has ${strangers.length} pairing(s) this run did not create (${strangers
          .map((c) => `#${c.slot_index} ${JSON.stringify(c.label)}`)
          .join(', ')}); it must start with none`,
      )
    }
  }
  if (refusals.length) return { ok: false, refusals, verified: null }
  const verified = Object.freeze({ benchHex, slot: rows[0].slot })
  VERIFIED.add(verified)
  return { ok: true, refusals: [], verified }
}

// ---------------------------------------------------------------------------
// The guard: the only builder of relay child command lines
// ---------------------------------------------------------------------------

const LABEL_OK = new RegExp(`^(${SIGN_LABEL}|${FILL_PREFIX}\\d{2}|${OVERFLOW_LABEL})$`)
const HEX64 = /^[0-9a-f]{64}$/

function sameKeys(obj, allowed, what) {
  const extra = Object.keys(obj ?? {}).filter((k) => !allowed.includes(k))
  if (extra.length) throw new SafetyRefusal(`${what}: unexpected parameter(s) ${extra.join(', ')}`)
}

/** A read's parameters: none, except a page cursor (`from`, a slot index)
 *  on `list_clients`, which names nothing but where the page starts. */
function readParams(method, params) {
  sameKeys(params, method === 'list_clients' ? ['from'] : [], method)
  if ('from' in (params ?? {})) {
    const from = params.from
    if (!Number.isInteger(from) || from < 0 || from >= MAX_PAIRINGS) {
      throw new SafetyRefusal(`list_clients from ${JSON.stringify(from)} is not a slot index`)
    }
    return { from }
  }
  return {}
}

/** One `list_clients` reply to a request for the page at `from`: its
 *  clients, and the next page's `from` (`null` at the end). A firmware
 *  before paging ignores `from` and answers every slot with no `next`: that
 *  is the whole list, accepted only for the first page. `next` must move
 *  forwards and stay under the cap, so the walk cannot loop. */
export function readClientsPage(json, from) {
  if (!Array.isArray(json?.clients)) throw new Error('list_clients: no clients array')
  if (!('next' in json)) {
    if (from !== 0) throw new Error('list_clients: a page without next after the first')
    return { clients: json.clients, next: null }
  }
  if (json.next === null) return { clients: json.clients, next: null }
  if (!Number.isInteger(json.next) || json.next <= from || json.next >= MAX_PAIRINGS) {
    throw new Error(`list_clients: next ${JSON.stringify(json.next)} does not move forwards from ${from}`)
  }
  return { clients: json.clients, next: json.next }
}

/** The environment a child may see: `HEARTWOOD_MASTER` is mgmt-request's
 *  fallback for `--master`, and it may name the live account. */
export function childEnv(env) {
  const out = { ...env }
  delete out.HEARTWOOD_MASTER
  return out
}

function relayFlags(relays) {
  return (relays ?? []).flatMap((r) => ['--relay', r])
}

/**
 * Flags for a read-only management call. Needs no verified bench master: it
 * can only build `list_clients` and `get_status`, with no parameters, no
 * challenge and no `--target`, so it cannot change anything on any identity.
 * The start check uses it (it has to read before it can verify).
 */
export function buildReadArgs({ method, master, params = {}, relays = [], keyFile = null, timeoutMs = 30000 }) {
  if (!MGMT_READ.has(method)) throw new SafetyRefusal(`${method} is not a read-only method`)
  if (!HEX64.test(String(master))) throw new SafetyRefusal('management request without a 64-hex master')
  return [
    '--method', method,
    '--master', master,
    '--params', JSON.stringify(readParams(method, params)),
    '--timeout', String(timeoutMs),
    ...relayFlags(relays),
    ...(keyFile ? ['--key-file', keyFile] : []),
  ]
}

/**
 * `verified` must come from a passing `checkBenchMaster`. Returns the two
 * builders; each returns the flags for scripts/mgmt-request.mjs or
 * scripts/nip46-client.mjs and throws `SafetyRefusal` for anything outside
 * the rule:
 *
 * - reads (`list_clients`, `get_status`) may name any identity, take no
 *   parameters but `list_clients`'s page cursor `from`, and never carry a
 *   challenge;
 * - writes (`create_client`, `revoke_client`) name the bench master only,
 *   always carry a challenge, never carry `--target`, and take only the
 *   parameters this runner uses: a bench label with `approve_signing`, or a
 *   slot the ledger created, with the fingerprint the ledger holds;
 * - NIP-46 (`connect`, `sign_event`) addresses the bench master only, signs
 *   with a client key file the ledger owns, and always says `--press never`.
 */
export function createGuard(verified, ledger, { relays = [], keyFile = null, timeoutMs = 30000 } = {}) {
  if (!verified || !VERIFIED.has(verified)) {
    throw new SafetyRefusal('no verified bench master: run the start check first')
  }
  const bench = verified.benchHex
  const common = () => [...relayFlags(relays), ...(keyFile ? ['--key-file', keyFile] : [])]

  return {
    benchHex: bench,

    mgmtArgs({ method, master, params = {}, challenge = false, timeout = timeoutMs }) {
      if (!HEX64.test(String(master))) throw new SafetyRefusal('management request without a 64-hex master')
      const write = MGMT_WRITE.has(method)
      if (!write && !MGMT_READ.has(method)) {
        throw new SafetyRefusal(`management method ${JSON.stringify(method)} is not one the runner may send`)
      }
      if (!write) {
        if (challenge) throw new SafetyRefusal(`${method} is read-only and must not carry a challenge`)
        return buildReadArgs({ method, master, params, relays, keyFile, timeoutMs: timeout })
      } else {
        if (master !== bench) {
          throw new SafetyRefusal(`${method} addressed to ${shortHex(master)}, which is not the bench master`)
        }
        if (!challenge) throw new SafetyRefusal(`${method} must carry the mutation challenge`)
        if (method === 'create_client') {
          sameKeys(params, ['label', 'approve_signing'], method)
          if (!LABEL_OK.test(String(params.label))) {
            throw new SafetyRefusal(`create_client label ${JSON.stringify(params.label)} is not a bench label`)
          }
          if (params.approve_signing !== undefined && typeof params.approve_signing !== 'boolean') {
            throw new SafetyRefusal('create_client approve_signing must be a boolean')
          }
        } else {
          sameKeys(params, ['slot_index', 'expected_secret_fingerprint'], method)
          if (!ledger.has(params.slot_index, params.expected_secret_fingerprint)) {
            throw new SafetyRefusal(
              `revoke_client for slot ${params.slot_index}: this run did not create that pairing`,
            )
          }
        }
      }
      return [
        '--method', method,
        '--master', master,
        '--params', JSON.stringify(params),
        ...(challenge ? ['--challenge'] : []),
        '--timeout', String(timeout),
        ...common(),
      ]
    },

    nip46Args({ method, target, clientKeyFile, paramsFile, paramsArrayFile, timeout = timeoutMs }) {
      if (!NIP46_METHODS.has(method)) throw new SafetyRefusal(`NIP-46 method ${JSON.stringify(method)} is not one the runner may send`)
      if (target !== bench) {
        throw new SafetyRefusal(`NIP-46 ${method} addressed to ${shortHex(target)}, which is not the bench master`)
      }
      if (!ledger.entries().some((e) => e.clientKeyFile && e.clientKeyFile === clientKeyFile)) {
        throw new SafetyRefusal('NIP-46 requests sign only with a client key this run created')
      }
      if (method === 'connect' && (!paramsArrayFile || paramsFile)) {
        throw new SafetyRefusal('connect takes its parameters from --params-array-file only')
      }
      if (method === 'sign_event' && (!paramsFile || paramsArrayFile)) {
        throw new SafetyRefusal('sign_event takes its template from --params-file only')
      }
      return [
        '--target', target,
        '--client-key-file', clientKeyFile,
        '--method', method,
        ...(paramsFile ? ['--params-file', paramsFile] : []),
        ...(paramsArrayFile ? ['--params-array-file', paramsArrayFile] : []),
        '--press', 'never',
        '--timeout', String(timeout),
        ...relayFlags(relays),
      ]
    },
  }
}

// ---------------------------------------------------------------------------
// Child output
// ---------------------------------------------------------------------------

/** nip46-client prints its press prompt on stdout before the JSON, so a plain
 *  JSON.parse(stdout) fails. The result is the last block that starts with a
 *  line holding just `{`. */
export function parseChildJson(stdout) {
  const lines = String(stdout).split('\n')
  for (let i = lines.length - 1; i >= 0; i--) {
    if (lines[i] === '{' || lines[i].startsWith('{')) {
      try {
        return JSON.parse(lines.slice(i).join('\n'))
      } catch {
        // keep looking further up
      }
    }
  }
  return null
}

/** What a finished mgmt-request or nip46-client run amounts to. */
export function classifyChild({ code, stdout, stderr }) {
  const err = String(stderr ?? '')
  if (code === 0) {
    const json = parseChildJson(stdout)
    return json === null ? { kind: 'unparsed' } : { kind: 'ok', json }
  }
  if (/(^|\n)timeout: /.test(err) || code === 3 || code === 'killed') return { kind: 'timeout' }
  const parsed = parseChildJson(stdout)
  if (parsed && parsed.error !== undefined) return { kind: 'refused', message: String(parsed.error) }
  const m = err.match(/(?:^|\n)error: (.*)/)
  if (m) return { kind: 'refused', message: m[1].trim() }
  return { kind: 'failed', code }
}

/** Anything printed from a child passes through this: no bunker URIs, no
 *  nsec, no 64-hex run (secrets, fingerprints and keys all look like that). */
export function redact(text) {
  return String(text)
    .replace(/bunker:\/\/\S+/g, 'bunker://<redacted>')
    .replace(/nostrconnect:\/\/\S+/g, 'nostrconnect://<redacted>')
    .replace(/nsec1[02-9ac-hj-np-z]+/g, 'nsec1<redacted>')
    .replace(/\b[0-9a-fA-F]{64}\b/g, '<hex64>')
}

/** A create_client refusal: the slot cap, or the storage gate, or other. */
export function classifyCreateRefusal(message) {
  const text = String(message)
  if (text.startsWith(STORAGE_FULL_PREFIX) || text.includes('storage_full')) return 'storage_full'
  if (text.includes(CAP_REFUSAL_TEXT)) return 'slot_cap'
  if (/the change was applied|device low on memory/.test(text)) return 'reply_lost'
  return 'other'
}

/** The fields of a create_client reply the runner needs; throws if it is not
 *  the shape mgmt.rs promises (never echoes the reply). */
export function parseCreateReply(reply, { label, wantSigning }) {
  if (!reply || typeof reply !== 'object') throw new Error('create_client reply is not an object')
  if (!Number.isInteger(reply.slot_index)) throw new Error('create_client reply has no slot_index')
  if (!HEX64.test(String(reply.secret_fingerprint))) throw new Error('create_client reply has no secret_fingerprint')
  if (!HEX64.test(String(reply.secret))) throw new Error('create_client reply has no secret')
  if (reply.label !== label) throw new Error('create_client reply carries a different label')
  if (wantSigning && reply.signing_approved !== true) throw new Error('create_client did not pre-approve signing')
  return { slot_index: reply.slot_index, fingerprint: reply.secret_fingerprint, secret: reply.secret }
}

// ---------------------------------------------------------------------------
// Signature check
// ---------------------------------------------------------------------------

export function eventId(e) {
  return createHash('sha256')
    .update(JSON.stringify([0, e.pubkey, e.created_at, e.kind, e.tags, e.content]))
    .digest('hex')
}

/**
 * A signed event from `sign_event`: right id, right author, the template's
 * kind, tags and content, and a valid signature (`verify` is nostr-tools'
 * `verifyEvent`, injected so this file stays dependency-free). The reply is a
 * JSON string of the event; the caller passes it through.
 */
export function checkSignedEvent(result, { benchHex, template, verify }) {
  const problems = []
  let e = result
  if (typeof result === 'string') {
    try {
      e = JSON.parse(result)
    } catch {
      return { ok: false, problems: ['the reply is not JSON'] }
    }
  }
  if (!e || typeof e !== 'object') return { ok: false, problems: ['the reply is not an event'] }
  if (e.pubkey !== benchHex) problems.push('signed by a different key than the bench master')
  if (e.kind !== template.kind) problems.push('kind differs from the template')
  if (e.content !== template.content) problems.push('content differs from the template')
  if (JSON.stringify(e.tags) !== JSON.stringify(template.tags)) problems.push('tags differ from the template')
  if (e.id !== eventId(e)) problems.push('id does not match the event')
  if (!/^[0-9a-f]{128}$/.test(String(e.sig))) problems.push('no 64-byte signature')
  else if (!problems.length && verify(e) !== true) problems.push('signature does not verify')
  return { ok: problems.length === 0, problems }
}

// ---------------------------------------------------------------------------
// Comparing what list_clients said
// ---------------------------------------------------------------------------

// Fields whose VALUES stay out of a printed diff: they identify a credential
// or a client. The field name still shows.
const QUIET_FIELDS = new Set([
  'secret_fingerprint', 'current_pubkey', 'authorized_pubkeys', 'client_approvals',
  'approved_identities', 'bound_identity',
])

const sorted = (clients) => [...clients].sort((a, b) => a.slot_index - b.slot_index)

/** Differences between two `list_clients` answers, field for field: labels,
 *  method order, kinds, grants. Empty when identical. */
export function diffClients(before, after) {
  const out = []
  const a = new Map(sorted(before).map((c) => [c.slot_index, c]))
  const b = new Map(sorted(after).map((c) => [c.slot_index, c]))
  for (const [slot, c] of a) {
    const d = b.get(slot)
    if (!d) {
      out.push(`slot ${slot} (${JSON.stringify(c.label)}) is gone`)
      continue
    }
    const fields = new Set([...Object.keys(c), ...Object.keys(d)])
    for (const f of [...fields].sort()) {
      if (JSON.stringify(c[f]) !== JSON.stringify(d[f])) {
        out.push(
          QUIET_FIELDS.has(f)
            ? `slot ${slot} ${f} changed`
            : `slot ${slot} ${f}: ${JSON.stringify(c[f])} -> ${JSON.stringify(d[f])}`,
        )
      }
    }
  }
  for (const [slot, d] of b) {
    if (!a.has(slot)) out.push(`slot ${slot} (${JSON.stringify(d.label)}) is new`)
  }
  return out
}

/** Differences between two maps of `master hex -> clients`, optionally
 *  leaving some masters out (the bench master's own table changes on
 *  purpose). Prefixes each line with the identity's short hex. */
export function diffAllClients(before, after, { except = [] } = {}) {
  const out = []
  const keys = new Set([...Object.keys(before), ...Object.keys(after)])
  for (const hex of [...keys].sort()) {
    if (except.includes(hex)) continue
    if (!(hex in before) || !(hex in after)) {
      out.push(`${shortHex(hex)}: pairings were read in one capture only`)
      continue
    }
    for (const line of diffClients(before[hex], after[hex])) out.push(`${shortHex(hex)}: ${line}`)
  }
  return out
}

/** Masters with a pairing labelled `default` (what an older image invents
 *  from a legacy credential when it finds no table). */
export function defaultPairings(clientsByMaster) {
  return Object.entries(clientsByMaster)
    .filter(([, clients]) => (clients ?? []).some((c) => c.label === 'default'))
    .map(([hex]) => hex)
}

// ---------------------------------------------------------------------------
// Expectations about the board
// ---------------------------------------------------------------------------

/**
 * Has the board rebooted since `elapsedS` seconds ago? A board that reset at
 * or after the start has an uptime no larger than the time since; one that
 * never reset has its old uptime plus the elapsed time.
 */
export function isFreshBoot({ uptimeS, elapsedS, previousUptimeS = null }) {
  if (!Number.isFinite(uptimeS)) return false
  if (uptimeS > elapsedS + 2) return false
  return previousUptimeS === null || previousUptimeS < 10 || uptimeS < previousUptimeS
}

/** Step 2: the table became a record, so the largest hot blob shrank (about
 *  a sixth on the model board). A board whose blob was small to begin with
 *  can only be asked not to grow. */
export function expectCompaction(before, after) {
  if (after > before) return { ok: false, detail: `largest_hot grew, ${before} -> ${after}` }
  if (before >= 1000 && after * 2 >= before) {
    return { ok: false, detail: `largest_hot did not roughly halve at least, ${before} -> ${after}` }
  }
  return { ok: true, detail: `largest_hot ${before} -> ${after}` }
}

/** nvs entries after a step, as a short string for the step table. */
export const nvsLine = (s) =>
  `largest_hot ${s.largest_hot} B, used ${s.nvs_used_entries}, free ${s.nvs_free_entries}`

// ---------------------------------------------------------------------------
// Images
// ---------------------------------------------------------------------------

/** The ESP application descriptor: magic at 32, then (offsets from there)
 *  version at 16, project at 48, time at 80, date at 96, ELF sha256 at 144. */
export function parseAppDescriptor(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 32 + 176 || buf[0] !== 0xe9) {
    throw new Error('not an ESP application image (no 0xE9 header)')
  }
  if (buf.readUInt32LE(32) !== 0xabcd5432) throw new Error('image has no application descriptor')
  const text = (from, len) => buf.subarray(32 + from, 32 + from + len).toString('latin1').replace(/\0.*$/s, '')
  return {
    version: text(16, 32),
    project: text(48, 32),
    time: text(80, 16),
    date: text(96, 16),
    elfSha256: buf.subarray(32 + 144, 32 + 176).toString('hex'),
    fileSha256: createHash('sha256').update(buf).digest('hex'),
  }
}

/** A flash needs two different, well-formed images. FIRMWARE_INFO's version
 *  cannot tell them apart (both builds say the same), so the descriptor's
 *  ELF hash is the check that "old" and "new" are not the same build. */
export function checkImagePair(oldDesc, newDesc) {
  const problems = []
  if (oldDesc.elfSha256 === newDesc.elfSha256) problems.push('the old and new images are the same build')
  if (oldDesc.fileSha256 === newDesc.fileSha256) problems.push('the old and new image files are identical')
  return problems
}

/** The one confirmation before a flash. Anything but `yes` declines. */
export const confirmAnswer = (line) => String(line ?? '').trim().toLowerCase() === 'yes'

// ---------------------------------------------------------------------------
// Run directory and flags
// ---------------------------------------------------------------------------

const pad2 = (n) => String(n).padStart(2, '0')

export function runDirName(date) {
  const d = date
  return `run-${d.getUTCFullYear()}${pad2(d.getUTCMonth() + 1)}${pad2(d.getUTCDate())}T${pad2(d.getUTCHours())}${pad2(d.getUTCMinutes())}${pad2(d.getUTCSeconds())}Z`
}

/** The newest `run-*` among directory names (they sort by time). */
export function newestRunDir(names) {
  const ok = names.filter((n) => /^run-\d{8}T\d{6}Z$/.test(n)).sort()
  return ok.length ? ok[ok.length - 1] : null
}

export const SUBCOMMANDS = [
  'snapshot', 'upgrade', 'sign-check', 'fill', 'reboot', 'downgrade-cycle', 'cleanup', 'all',
]

const VALUE_FLAGS = new Set([
  '--port', '--bench-master', '--key-file', '--old-image', '--new-image', '--run-dir', '--relay',
])
const BOOL_FLAGS = new Set(['--yes', '--no-flash', '--with-upgrade', '--keep-fills', '--help'])

/** `[subcommand, ...flags]` to an options object, or throws a usage error. */
export function parseFlags(args) {
  const [sub, ...rest] = args
  if (sub === '--help' || sub === undefined) return { sub: 'help', relays: [] }
  if (!SUBCOMMANDS.includes(sub)) throw new Error(`unknown subcommand ${JSON.stringify(sub)}`)
  const o = { sub, relays: [], yes: false, noFlash: false, withUpgrade: false, keepFills: false }
  for (let i = 0; i < rest.length; i++) {
    const flag = rest[i]
    if (BOOL_FLAGS.has(flag)) {
      if (flag === '--yes') o.yes = true
      else if (flag === '--no-flash') o.noFlash = true
      else if (flag === '--with-upgrade') o.withUpgrade = true
      else if (flag === '--keep-fills') o.keepFills = true
      else return { sub: 'help', relays: [] }
      continue
    }
    if (!VALUE_FLAGS.has(flag)) throw new Error(`unknown flag ${flag}`)
    const value = rest[++i]
    if (value === undefined || value.startsWith('--')) throw new Error(`${flag} needs a value`)
    if (flag === '--relay') o.relays.push(value)
    else o[flag.slice(2).replace(/-([a-z])/g, (_, c) => c.toUpperCase())] = value
  }
  return o
}

// ---------------------------------------------------------------------------
// The PASS/FAIL table
// ---------------------------------------------------------------------------

export class Report {
  constructor() {
    this.rows = []
  }

  /** Record one expectation; a failure throws `StopRun` so nothing after it
   *  touches the board. */
  check(name, ok, detail = '') {
    this.rows.push({ name, status: ok ? 'PASS' : 'FAIL', detail })
    if (!ok) throw new StopRun(`${name}${detail ? `: ${detail}` : ''}`)
  }

  note(name, detail) {
    this.rows.push({ name, status: 'INFO', detail })
  }

  get failed() {
    return this.rows.some((r) => r.status === 'FAIL')
  }

  table() {
    const width = Math.max(4, ...this.rows.map((r) => r.name.length))
    return this.rows
      .map((r) => `${r.status.padEnd(4)}  ${r.name.padEnd(width)}${r.detail ? `  ${r.detail}` : ''}`)
      .join('\n')
  }
}
