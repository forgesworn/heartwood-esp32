#!/usr/bin/env node
// scripts/bench-pairing-record.mjs
//
// Bench runner for docs/HARDWARE-TEST-CHECKLIST.md section 48 (compact
// pairing record) on a T-Display: steps 1, 2, 3, 5 and 6. Steps 4 (power cut)
// and 7 (backup restore) need a scratch board and stay manual.
//
// SAFETY. The board's identity in slot 0 is the owner's LIVE account. This
// runner changes pairings on ONE throwaway identity, `--bench-master`, and
// nothing else. Every other identity is read (list_clients, get_status) and
// compared before and after. The rule is enforced in code
// (scripts/lib/bench-pairing-record.mjs, `checkBenchMaster` and
// `createGuard`, pinned by scripts/lib/bench-pairing-record.test.mjs): it
// refuses to start unless the bench master is a master on the board (not a
// persona), not in slot 0, unlocked, and holds no pairing this run did not
// create; and every mutating or NIP-46 request is built by the guard, which
// throws unless it names the bench master and a pairing the run's ledger
// recorded. The signed test event is never published: nip46-client.mjs only
// sends the request and prints the reply.
//
// PREREQUISITES
//
// 1. The operator key (default ~/heartwood-bench/operator.key, or --key-file)
//    must be the board's `op_mgmt` (scripts/set-operator.mjs), and the board
//    must be in WiFi-standalone mode, on a relay this host can reach, and
//    unlocked (a PIN or vault-locked board comes up locked after every reset;
//    this runner then prints that and waits for scripts/vault-unlock.mjs).
//    Relay deps resolve via scripts/relay-deps.mjs (SAPWOOD_DIR as usual);
//    USB goes through scripts/lib/port.mjs.
//
// 2. Add a throwaway identity. It takes one button hold on the board. The
//    provision CLI has no file argument: it reads secrets from an interactive
//    prompt only, and `generate` makes a FRESH key, which is what a throwaway
//    wants (nothing to pass, nothing on argv). Run it OFFLINE-minded, write
//    nothing down, and type `yes` at the words prompt:
//
//      cargo run --manifest-path provision/Cargo.toml -- \
//        --port /dev/cu.usbserial-XXXX generate --label bench-pr317 --words 12
//
//    The CLI's closing read-back compares the new key with row 0 of
//    PROVISION_LIST, so on a multi-master board it prints a "mismatch"
//    warning; that is cosmetic. The board reboots to serve the new identity.
//    Then read its key with `node scripts/device-status.mjs --port ...` (the
//    new row's npub; it is not slot 0) and pass it as --bench-master.
//
// USAGE
//
//   node scripts/bench-pairing-record.mjs <subcommand> --port <port> \
//     [--bench-master <npub|hex>] [--relay wss://...]... [--key-file <path>] \
//     [--old-image <bin>] [--new-image <bin>] [--run-dir <dir>] [--yes]
//
//   snapshot         step 1: FIRMWARE_INFO, PROVISION_LIST and every
//                    identity's list_clients, into a new run directory. Run
//                    it on the board as it is NOW (before `upgrade`, if the
//                    board is still on the old image).
//   upgrade          step 2, for a board still on the OLD image: flash
//                    --new-image (app only, 0x10000), wait for boot, and
//                    compare with the snapshot: every pairing as listed
//                    before, largest_hot down, entries up. `--no-flash` only
//                    checks, for an image you flashed yourself after the
//                    snapshot. Not part of `all` unless --with-upgrade: a
//                    board already on the new image has nothing to compact.
//   sign-check       mint `bench-sign` on the bench master (approve_signing),
//                    connect, sign a kind-1 template with --press never. PASS
//                    only for a valid signature by the bench master, no card.
//   fill             step 3: mint `bench-fill-NN` up to the cap of 32 with
//                    bench-sign, expect the next refused for the slot cap
//                    (or, on a board with less room, record where
//                    storage_full refused first), read NVS after the last,
//                    revoke the fills. Lists are read a page at a time.
//                    --keep-fills leaves them for `cleanup` (section 49).
//   reboot           espflash reset, wait, everything unchanged, bench-sign
//                    still signs with no card.
//   downgrade-cycle  steps 5 and 6: flash --old-image, expect the bench-sign
//                    pairing unanswered, largest_hot unchanged, no `default`
//                    pairing; flash --new-image, expect everything back.
//   cleanup          revoke the run's pairings, delete its secret files.
//   all              snapshot, sign-check, fill, reboot, downgrade-cycle,
//                    cleanup, in that order (with --with-upgrade: upgrade
//                    after snapshot). The board must already be on the new
//                    image; snapshot is taken on whatever is running.
//
// Subcommands other than snapshot and all continue the NEWEST run-* under
// ~/heartwood-bench/pr317/ unless --run-dir names one. The run directory
// (0700, files 0600) holds state.json (the ledger), snapshot.json and the
// bench-sign client key and secret. Nothing secret is printed.
//
// --old-image defaults to ~/heartwood-bench/pr317/beta41/app-tdisplay.bin and
// --new-image to ~/heartwood-bench/pr317/beta42/app-tdisplay.bin (the release
// assets of v0.18.0-beta.41 and v0.18.0-beta.42, `gh release download`). Both
// are app-only images written at 0x10000. A PR build of the record reports
// beta.41 too, so FIRMWARE_INFO cannot always say which one booted; the runner compares the
// images' build hashes before flashing and relies on espflash's own verify,
// a fresh uptime, and the behavioural contrast the test is about.
//
// Every flash asks once, unless --yes: the owner's apps on other identities
// are offline while the old image runs.
//
// ON A FAIL the run stops at once and touches nothing more: no restore, no
// flash, no revoke. Record what it prints (nvs, nvs_blobs, list_clients are
// saved to failure.json in the run directory) and see the checklist's "On
// failure". A raw NVS dump holds slot secrets: only from a scratch board.
//
// Needs a button press: none, apart from adding the throwaway identity.
// `--press never` makes nip46-client speak "do not approve" while it waits.

import { execFile } from 'node:child_process'
import {
  chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { argv, env, exit, stdin, stdout } from 'node:process'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'

import {
  FIRMWARE_INFO, FIRMWARE_INFO_RESPONSE, Ledger, PROVISION_LIST, PROVISION_LIST_RESPONSE,
  MAX_PAIRINGS, OVERFLOW_LABEL, FILL_PREFIX, SIGN_LABEL, TEST_CONTENT,
  Report, SafetyRefusal, StopRun,
  adoptPending, buildReadArgs, checkBenchMaster, checkImagePair, checkSignedEvent, childEnv,
  classifyChild, classifyCreateRefusal, confirmAnswer, createGuard, defaultPairings, diffAllClients,
  diffClients, expectCompaction, isFreshBoot, newestRunDir, nvsLine, parseAppDescriptor,
  parseCreateReply, parseFlags, parseMasters, readClientsPage, redact, runDirName, shortHex, summariseInfo,
  toIdentityHex,
} from './lib/bench-pairing-record.mjs'
import { NACK } from './lib/frame.mjs'
import { checkSerialDevicePath, openFramedPort } from './lib/port.mjs'

const MGMT_SCRIPT = fileURLToPath(new URL('./mgmt-request.mjs', import.meta.url))
const NIP46_SCRIPT = fileURLToPath(new URL('./nip46-client.mjs', import.meta.url))

const BASE_DIR = join(homedir(), 'heartwood-bench', 'pr317')
const DEFAULT_OLD = join(BASE_DIR, 'beta41', 'app-tdisplay.bin')
const DEFAULT_NEW = join(BASE_DIR, 'beta42', 'app-tdisplay.bin')
const APP_OFFSET = '0x10000'

const BOOT_WAIT_MS = 10 * 60 * 1000
const SIGN_TIMEOUT_MS = 25_000
const SILENCE_TIMEOUT_MS = 20_000
const NO_CARD_MS = 20_000 // a card holds a request for its 30 s window

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const log = (line) => console.log(line)

const USAGE = `usage: node scripts/bench-pairing-record.mjs <subcommand> --port <port> [flags]
subcommands: snapshot upgrade sign-check fill reboot downgrade-cycle cleanup all
flags: --port P  --bench-master <npub|hex>  --relay URL (repeatable)  --key-file F
       --old-image F  --new-image F  --run-dir D  --yes  --no-flash  --with-upgrade
       --keep-fills
see the header of scripts/bench-pairing-record.mjs`

// ---------------------------------------------------------------------------
// Files in the run directory (0700 / 0600)
// ---------------------------------------------------------------------------

function writeFile600(path, data) {
  const tmp = `${path}.tmp-${process.pid}`
  writeFileSync(tmp, data, { mode: 0o600 })
  chmodSync(tmp, 0o600)
  renameSync(tmp, path)
}

const writeJson = (ctx, name, value) => writeFile600(join(ctx.runDir, name), `${JSON.stringify(value, null, 2)}\n`)
const readJson = (ctx, name) => JSON.parse(readFileSync(join(ctx.runDir, name), 'utf8'))
const hasFile = (ctx, name) => existsSync(join(ctx.runDir, name))

function saveState(ctx) {
  writeJson(ctx, 'state.json', {
    version: 1,
    bench: ctx.benchHex,
    ledger: ctx.ledger.toJSON(),
    pending: ctx.state.pending ?? null,
  })
}

/** Run directories this invocation made, so a refusal at the start check does
 *  not leave an empty one behind. */
const created = []

function chooseRunDir(opts) {
  const fresh = opts.sub === 'snapshot' || opts.sub === 'all'
  if (opts.runDir) {
    const dir = resolve(opts.runDir)
    if (fresh && existsSync(join(dir, 'state.json'))) {
      throw new Error(`${dir} already holds a run; snapshot starts a new one`)
    }
    if (!fresh && !existsSync(join(dir, 'state.json'))) throw new Error(`${dir} holds no run (no state.json)`)
    if (!existsSync(dir)) created.push(dir)
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    chmodSync(dir, 0o700)
    return dir
  }
  if (fresh) {
    mkdirSync(BASE_DIR, { recursive: true, mode: 0o700 })
    const dir = join(BASE_DIR, runDirName(new Date()))
    if (existsSync(dir)) throw new Error(`${dir} already exists; wait a second and try again`)
    mkdirSync(dir, { mode: 0o700 })
    created.push(dir)
    return dir
  }
  const newest = existsSync(BASE_DIR) ? newestRunDir(readdirSync(BASE_DIR)) : null
  if (!newest) throw new Error(`no run-* directory under ${BASE_DIR}; run snapshot first or pass --run-dir`)
  return join(BASE_DIR, newest)
}

// ---------------------------------------------------------------------------
// Children
// ---------------------------------------------------------------------------

function runChild(file, args, { killMs }) {
  return new Promise((done) => {
    execFile(
      file, args,
      { env: childEnv(env), maxBuffer: 32 << 20, timeout: killMs },
      (err, so, se) => {
        let code = 0
        if (err) code = typeof err.code === 'number' ? err.code : err.killed ? 'killed' : 1
        done({ code, stdout: so ?? '', stderr: se ?? '' })
      },
    )
  })
}

/** One management request through scripts/mgmt-request.mjs. Reads before the
 *  start check use `buildReadArgs`, which cannot build a write. */
async function mgmt(ctx, spec, { attempts = 1 } = {}) {
  const common = { relays: ctx.opts.relays, keyFile: ctx.opts.keyFile ?? null, timeoutMs: 30_000 }
  const args = ctx.guard
    ? ctx.guard.mgmtArgs(spec)
    : buildReadArgs({ method: spec.method, master: spec.master, params: spec.params, ...common })
  let last
  for (let i = 0; i < attempts; i++) {
    const r = await runChild(process.execPath, [MGMT_SCRIPT, ...args], { killMs: 50_000 })
    last = classifyChild(r)
    if (last.kind === 'ok' || last.kind === 'refused') break
    if (i + 1 < attempts) await sleep(3000)
  }
  return last
}

/** Every pairing on `hex`, a page at a time (`from`); an older firmware
 *  answers the first request with the whole list and no `next`. */
async function listClients(ctx, hex, attempts = 2) {
  const clients = []
  let from = 0
  for (let pages = 0; from !== null; pages++) {
    if (pages > MAX_PAIRINGS) throw new Error(`list_clients for ${shortHex(hex)}: too many pages`)
    const r = await mgmt(ctx, { method: 'list_clients', master: hex, params: { from } }, { attempts })
    if (r.kind !== 'ok') {
      throw new Error(`list_clients for ${shortHex(hex)}: ${r.kind}${r.message ? ` (${redact(r.message)})` : ''}`)
    }
    const page = readClientsPage(r.json, from)
    clients.push(...page.clients)
    from = page.next
  }
  return clients
}

/** Like listClients, but a failure is a value (the old image may refuse). */
async function tryListClients(ctx, hex) {
  try {
    return { ok: true, clients: await listClients(ctx, hex, 1) }
  } catch (e) {
    return { ok: false, error: redact(e.message) }
  }
}

// ---------------------------------------------------------------------------
// USB: FIRMWARE_INFO and PROVISION_LIST
// ---------------------------------------------------------------------------

async function ensureUsb(ctx) {
  if (!ctx.usb) ctx.usb = await openFramedPort(ctx.opts.port)
  return ctx.usb
}

function closeUsb(ctx) {
  if (ctx.usb) {
    try {
      ctx.usb.close()
    } catch {
      /* already gone */
    }
    ctx.usb = null
  }
}

async function usbJson(ctx, type, want, what) {
  const usb = await ensureUsb(ctx)
  const frame = await usb.request(type, [want], { deadlineMs: 30_000, intervalMs: 2000 })
  if (!frame) throw new Error(`${what}: no reply`)
  if (frame.type === NACK) throw new Error(`${what}: NACK`)
  return JSON.parse(frame.payload.toString('utf8'))
}

async function readBoard(ctx) {
  const info = await usbJson(ctx, FIRMWARE_INFO, FIRMWARE_INFO_RESPONSE, 'FIRMWARE_INFO')
  const list = await usbJson(ctx, PROVISION_LIST, PROVISION_LIST_RESPONSE, 'PROVISION_LIST')
  return { firmware: summariseInfo(info), ...parseMasters(list) }
}

/** A read of everything the comparisons use: the board and every unlocked
 *  identity's pairings. Locked identities are listed as such. */
async function capture(ctx) {
  const board = await readBoard(ctx)
  const clients = {}
  const unreadable = []
  for (const m of board.masters) {
    if (m.locked) continue
    try {
      clients[m.hex] = await listClients(ctx, m.hex)
    } catch (e) {
      unreadable.push({ hex: m.hex, error: redact(e.message) })
    }
  }
  if (unreadable.length) {
    throw new Error(`could not read pairings for ${unreadable.map((u) => `${shortHex(u.hex)} (${u.error})`).join(', ')}`)
  }
  return { taken_at: new Date().toISOString(), ...board, clients }
}

function printBoard(board) {
  const f = board.firmware
  log(`firmware ${f.version} on ${f.board}, up ${f.uptime_s} s, at rest: ${f.at_rest}, last reset: ${f.last_reset}`)
  log(`nvs: ${nvsLine(f)}`)
  for (const m of board.masters) {
    log(`  slot ${m.slot} ${JSON.stringify(m.label)} ${shortHex(m.hex)} apps ${m.apps ?? '?'}${m.locked ? ' LOCKED' : ''}`)
  }
}

// ---------------------------------------------------------------------------
// espflash, waits and the flash prompt
// ---------------------------------------------------------------------------

async function espflash(ctx, args) {
  closeUsb(ctx) // the port must be free, and a held-open port is a held reset line
  const bin = env.ESPFLASH ?? 'espflash'
  log(`running ${bin} ${args[0]} ...`)
  const r = await runChild(bin, args, { killMs: 15 * 60 * 1000 })
  if (r.code !== 0) {
    const tail = redact(`${r.stdout}\n${r.stderr}`).trim().split('\n').slice(-6).join('\n')
    throw new StopRun(`${bin} ${args[0]} failed (${r.code}):\n${tail}`)
  }
}

async function confirmFlash(ctx, what) {
  // One question per invocation: `all` asks once, up front, for every flash.
  if (ctx.confirmed || ctx.opts.yes) return
  if (!stdin.isTTY) throw new SafetyRefusal('a flash needs a typed yes, and there is no terminal; pass --yes to skip it')
  log('')
  log(`About to flash ${what}.`)
  log('While the old image runs, the owner\'s apps on every identity are offline: it quarantines')
  log('each identity whose pairing table is a record and serves none of them.')
  const rl = createInterface({ input: stdin, output: stdout })
  const answer = await new Promise((r) => rl.question('Type yes to go on: ', r))
  rl.close()
  if (!confirmAnswer(answer)) throw new SafetyRefusal('flash not confirmed')
  ctx.confirmed = true
}

/** Wait for a board that has just been reset or flashed: fresh uptime on
 *  USB, unlocked, and the relay answering `get_status` (the positive control
 *  that makes "no answer" mean something later). */
async function waitForBoot(ctx, { sinceMs, previousUptimeS = null, label }) {
  const deadline = Date.now() + BOOT_WAIT_MS
  let told = false
  let board = null
  log(`waiting for the board (${label}) ...`)
  while (Date.now() < deadline) {
    try {
      board = await readBoard(ctx)
    } catch {
      closeUsb(ctx)
      await sleep(3000)
      continue
    }
    const elapsedS = (Date.now() - sinceMs) / 1000
    if (!isFreshBoot({ uptimeS: board.firmware.uptime_s, elapsedS, previousUptimeS })) {
      await sleep(2000)
      continue
    }
    const locked = board.masters.filter((m) => m.locked)
    if (locked.length) {
      if (!told) {
        log(`the board is up but ${locked.length} identity(ies) are locked (at rest: ${board.firmware.at_rest}).`)
        log('unlock it (scripts/vault-unlock.mjs) and this run carries on; waiting ...')
        told = true
      }
      await sleep(5000)
      continue
    }
    // get_status is not storage-gated, so a quarantined identity still
    // answers it; try the bench master first, then any other (read-only).
    const order = [ctx.benchHex, ...board.masters.map((m) => m.hex)].filter(Boolean)
    for (const hex of [...new Set(order)]) {
      const r = await mgmt(ctx, { method: 'get_status', master: hex })
      if (r.kind === 'ok') {
        log(`board is back: uptime ${board.firmware.uptime_s} s, relay answers get_status`)
        return board
      }
    }
    await sleep(5000)
  }
  throw new StopRun(`the board did not come back unlocked and answering the relay within ${BOOT_WAIT_MS / 60000} min (${label})`)
}

// ---------------------------------------------------------------------------
// Start check
// ---------------------------------------------------------------------------

/** Read the board, reconcile any create left pending, and build the guard.
 *  Throws SafetyRefusal (exit 2) with every reason. */
async function startCheck(ctx, { requireBench = true } = {}) {
  let board = await readBoard(ctx)
  // Opening the port can reset a bridged board, and a PIN or vault board then
  // comes up locked: wait for the unlock rather than refuse.
  if (board.masters.some((m) => m.locked) && ctx.benchHex) {
    log('an identity is locked (at rest: ' + board.firmware.at_rest + '); unlock it (scripts/vault-unlock.mjs), waiting up to 5 min ...')
    for (let i = 0; i < 60 && board.masters.some((m) => m.locked); i++) {
      await sleep(5000)
      board = await readBoard(ctx)
    }
  }
  ctx.board = board
  if (!ctx.benchHex) {
    if (requireBench) throw new SafetyRefusal('--bench-master is required for this subcommand')
    return board
  }
  let clients = null
  const row = board.masters.find((m) => m.hex === ctx.benchHex)
  if (row && !row.locked) {
    try {
      clients = await listClients(ctx, ctx.benchHex)
    } catch (e) {
      log(`could not read the bench master's pairings: ${redact(e.message)}`)
    }
  }
  if (clients && ctx.state.pending) {
    const { adopted, ambiguous } = adoptPending(ctx.ledger, ctx.state.pending.label, clients)
    if (adopted) log(`adopted ${JSON.stringify(adopted.label)} (slot ${adopted.slot_index}) left by an interrupted create`)
    if (ambiguous) log('an interrupted create matches more than one pairing; leaving them for the check below')
    ctx.state.pending = null
  }
  const check = checkBenchMaster({
    masters: board.masters, personas: board.personas, benchHex: ctx.benchHex, clients, ledger: ctx.ledger,
  })
  if (!check.ok) {
    throw new SafetyRefusal(`refusing to start:\n  - ${check.refusals.join('\n  - ')}`)
  }
  ctx.guard = createGuard(check.verified, ctx.ledger, {
    relays: ctx.opts.relays, keyFile: ctx.opts.keyFile ?? null,
  })
  ctx.benchClients = clients
  saveState(ctx)
  log(`bench master ${shortHex(ctx.benchHex)} is slot ${check.verified.slot}, ${clients.length} pairing(s), all this run's`)
  return board
}

// ---------------------------------------------------------------------------
// Pairings on the bench master
// ---------------------------------------------------------------------------

/** Mint one pairing. Returns {entry, secret} or {refused: kind, message} or
 *  {lost: true}; never replays. The label is written to state first, so an
 *  interrupted run can find what it made. */
async function createPairing(ctx, label, { approveSigning = false } = {}) {
  ctx.state.pending = { label }
  saveState(ctx)
  const params = approveSigning ? { label, approve_signing: true } : { label }
  const r = await mgmt(ctx, { method: 'create_client', master: ctx.benchHex, params, challenge: true })
  if (r.kind === 'ok') {
    const parsed = parseCreateReply(r.json, { label, wantSigning: approveSigning })
    ctx.ledger.add({ slot_index: parsed.slot_index, label, fingerprint: parsed.fingerprint })
    ctx.state.pending = null
    saveState(ctx)
    return { entry: ctx.ledger.get(parsed.slot_index), secret: parsed.secret }
  }
  const kind = r.kind === 'refused' ? classifyCreateRefusal(r.message) : 'lost'
  if (kind === 'lost' || kind === 'reply_lost') {
    // The pairing may exist with its reply lost: look, adopt, never replay.
    const seen = await tryListClients(ctx, ctx.benchHex)
    let adopted = null
    if (seen.ok) adopted = adoptPending(ctx.ledger, label, seen.clients).adopted
    ctx.state.pending = null
    saveState(ctx)
    return { lost: true, adopted, message: r.message ? redact(r.message) : r.kind }
  }
  ctx.state.pending = null
  saveState(ctx)
  return { refused: kind, message: redact(r.message ?? '') }
}

async function revokePairing(ctx, entry) {
  const r = await mgmt(ctx, {
    method: 'revoke_client', master: ctx.benchHex, challenge: true,
    params: { slot_index: entry.slot_index, expected_secret_fingerprint: entry.fingerprint },
  })
  if (r.kind !== 'ok' || r.json?.revoked !== true) {
    throw new StopRun(`revoke of ${JSON.stringify(entry.label)} (slot ${entry.slot_index}) did not confirm: ${r.kind}${r.message ? ` (${redact(r.message)})` : ''}`)
  }
  ctx.ledger.remove(entry.slot_index)
  saveState(ctx)
}

// ---------------------------------------------------------------------------
// NIP-46 on the bench pairing
// ---------------------------------------------------------------------------

const secretPath = (ctx, entry) => join(ctx.runDir, `${entry.label}.secret`)
const keyPath = (ctx, label) => join(ctx.runDir, `${label}.client.key`)

async function nip46(ctx, spec, killMs) {
  const args = ctx.guard.nip46Args(spec)
  return classifyChild(await runChild(process.execPath, [NIP46_SCRIPT, ...args], { killMs }))
}

async function connectPairing(ctx, entry, secret) {
  const paramsFile = join(ctx.runDir, `${entry.label}.connect.params.tmp`)
  writeFile600(paramsFile, JSON.stringify([ctx.benchHex, secret]))
  try {
    const r = await nip46(ctx, {
      method: 'connect', target: ctx.benchHex, clientKeyFile: entry.clientKeyFile, paramsArrayFile: paramsFile,
    }, 50_000)
    return r
  } finally {
    rmSync(paramsFile, { force: true })
  }
}

let verifyEventFn = null
async function verifier() {
  if (!verifyEventFn) ({ verifyEvent: verifyEventFn } = await import('./relay-deps.mjs'))
  return verifyEventFn
}

/** Ask the bench-sign pairing to sign the test template. Returns
 *  {kind: 'signed', elapsed_ms, check} | {kind: 'timeout'} | {kind: 'refused', message}
 *  | {kind: 'failed'}. A signature is never published anywhere. */
async function signWith(ctx, entry, timeoutMs = SIGN_TIMEOUT_MS) {
  const template = { kind: 1, created_at: Math.floor(Date.now() / 1000), tags: [], content: TEST_CONTENT }
  const templateFile = join(ctx.runDir, 'bench-sign.template.json')
  writeFile600(templateFile, JSON.stringify(template))
  const r = await nip46(ctx, {
    method: 'sign_event', target: ctx.benchHex, clientKeyFile: entry.clientKeyFile, paramsFile: templateFile,
    timeout: timeoutMs,
  }, timeoutMs + 20_000)
  if (r.kind === 'refused') return { kind: 'refused', message: redact(r.message) }
  if (r.kind !== 'ok') return { kind: r.kind }
  if (r.json.error !== undefined) return { kind: 'refused', message: redact(String(r.json.error)) }
  const verify = await verifier()
  const check = checkSignedEvent(r.json.result, { benchHex: ctx.benchHex, template, verify })
  return { kind: 'signed', elapsed_ms: r.json.elapsed_ms ?? null, check }
}

const signEntry = (ctx) => {
  const entry = ctx.ledger.byLabel(SIGN_LABEL)
  if (!entry || !entry.clientKeyFile) throw new SafetyRefusal('no bench-sign pairing in this run; run sign-check first')
  return entry
}

function expectSigned(ctx, what, s) {
  ctx.report.check(
    `${what}: valid signature by the bench master`,
    s.kind === 'signed' && s.check.ok,
    s.kind === 'signed' ? s.check.problems.join('; ') : `no signature (${s.kind}${s.message ? `: ${s.message}` : ''})`,
  )
  ctx.report.check(
    `${what}: no card`,
    s.elapsed_ms !== null && s.elapsed_ms < NO_CARD_MS,
    `${s.elapsed_ms} ms with --press never`,
  )
}

// ---------------------------------------------------------------------------
// Comparisons shared by several subcommands
// ---------------------------------------------------------------------------

/** Other identities against `baseline`; the bench master against the ledger. */
function expectUnchanged(ctx, what, baseline, now) {
  const diff = diffAllClients(baseline.clients, now.clients, { except: [ctx.benchHex] })
  ctx.report.check(`${what}: other identities' pairings unchanged`, diff.length === 0, diff.slice(0, 6).join('; '))
  const benchNow = now.clients[ctx.benchHex] ?? []
  const stray = ctx.ledger.unknown(benchNow)
  const gone = ctx.ledger.missing(benchNow)
  ctx.report.check(
    `${what}: bench master holds exactly this run's pairings`,
    stray.length === 0 && gone.length === 0,
    `unknown ${stray.length}, missing ${gone.length}`,
  )
}

function expectNoDefault(ctx, what, clients) {
  const bad = defaultPairings(clients)
  ctx.report.check(`${what}: no pairing labelled default`, bad.length === 0, bad.map(shortHex).join(', '))
}

// ---------------------------------------------------------------------------
// Subcommands
// ---------------------------------------------------------------------------

async function cmdSnapshot(ctx) {
  if (hasFile(ctx, 'snapshot.json')) throw new Error('this run already has a snapshot.json')
  await startCheck(ctx, { requireBench: false })
  const snap = await capture(ctx)
  printBoard(snap)
  writeJson(ctx, 'snapshot.json', snap)
  const f = snap.firmware
  ctx.report.check('snapshot: FIRMWARE_INFO read', true, `version ${f.version}, ${nvsLine(f)}`)
  ctx.report.check('snapshot: PROVISION_LIST read', snap.masters.length > 0, `${snap.masters.length} master(s)`)
  const locked = snap.masters.filter((m) => m.locked)
  ctx.report.check('snapshot: no identity locked', locked.length === 0, `${locked.length} locked`)
  for (const m of snap.masters) {
    ctx.report.note(`snapshot: slot ${m.slot} ${shortHex(m.hex)}`, `${(snap.clients[m.hex] ?? []).length} pairing(s)`)
  }
  if (f.at_rest !== 'none') ctx.report.note('snapshot: at rest', `${f.at_rest}; every reset needs an unlock`)
  if (!ctx.benchHex) ctx.report.note('snapshot: bench master', 'not given; later subcommands need --bench-master')
}

async function loadImages(ctx) {
  const oldPath = resolve(ctx.opts.oldImage ?? DEFAULT_OLD)
  const newPath = resolve(ctx.opts.newImage ?? DEFAULT_NEW)
  return { oldPath, newPath }
}

function describeImage(path) {
  const d = parseAppDescriptor(readFileSync(path))
  return { path, ...d }
}

async function cmdUpgrade(ctx) {
  if (!hasFile(ctx, 'snapshot.json')) throw new SafetyRefusal('no snapshot.json in this run; run snapshot on the board before the new image')
  const snap = readJson(ctx, 'snapshot.json')
  await startCheck(ctx)
  let board
  if (!ctx.opts.noFlash) {
    const { newPath } = await loadImages(ctx)
    const img = describeImage(newPath)
    log(`new image: build ${img.elfSha256.slice(0, 12)}, built ${img.date} ${img.time}`)
    await confirmFlash(ctx, `the new image at ${APP_OFFSET}`)
    const since = Date.now()
    await espflash(ctx, ['write-bin', APP_OFFSET, newPath, '--port', ctx.opts.port])
    board = await waitForBoot(ctx, { sinceMs: since, label: 'new image' })
  } else {
    board = await readBoard(ctx)
  }
  const now = await capture(ctx)
  printBoard(now)
  const compaction = expectCompaction(snap.firmware.largest_hot, now.firmware.largest_hot)
  ctx.report.check('upgrade: largest_hot fell (the table became a record)', compaction.ok, compaction.detail)
  ctx.report.check(
    'upgrade: nvs entries free did not fall',
    now.firmware.nvs_free_entries >= snap.firmware.nvs_free_entries,
    `${snap.firmware.nvs_free_entries} -> ${now.firmware.nvs_free_entries}`,
  )
  expectUnchanged(ctx, 'upgrade', snap, now)
  expectNoDefault(ctx, 'upgrade', now.clients)
  ctx.report.note('upgrade: manual', 'each owner app still signs without a new card: try one by hand')
  writeJson(ctx, 'after-upgrade.json', now)
  return board
}

async function cmdSignCheck(ctx) {
  await startCheck(ctx)
  const base = await baseline(ctx)
  let entry = ctx.ledger.byLabel(SIGN_LABEL)
  if (!entry) {
    const made = await createPairing(ctx, SIGN_LABEL, { approveSigning: true })
    ctx.report.check('sign-check: bench-sign minted', !made.refused && !made.lost, made.message ?? '')
    entry = made.entry
    entry.clientKeyFile = keyPath(ctx, SIGN_LABEL)
    ctx.ledger.add(entry)
    writeFile600(secretPath(ctx, entry), made.secret)
    saveState(ctx)
    const c = await connectPairing(ctx, entry, made.secret)
    ctx.report.check('sign-check: connect with the slot secret', c.kind === 'ok', c.kind === 'refused' ? c.message : c.kind)
    entry.connected = true
    ctx.ledger.add(entry)
    saveState(ctx)
  } else {
    ctx.report.note('sign-check: bench-sign', 'already minted in this run')
    if (!entry.connected) {
      if (!hasFile(ctx, `${entry.label}.secret`)) throw new SafetyRefusal('bench-sign was never connected and its secret is gone; run cleanup and start again')
      const secret = readFileSync(secretPath(ctx, entry), 'utf8').trim()
      const c = await connectPairing(ctx, entry, secret)
      ctx.report.check('sign-check: connect with the slot secret', c.kind === 'ok', c.kind)
      entry.connected = true
      ctx.ledger.add(entry)
      saveState(ctx)
    }
  }
  const s = await signWith(ctx, entry)
  expectSigned(ctx, 'sign-check', s)
  const clients = await listClients(ctx, ctx.benchHex)
  const row = clients.find((c) => c.slot_index === entry.slot_index)
  ctx.report.check('sign-check: pairing bound to the connecting client', Boolean(row?.current_pubkey), 'current_pubkey set')
  await expectOthers(ctx, 'sign-check', base)
}

async function stepRecord(ctx, steps, step, label) {
  const board = await readBoard(ctx)
  steps.push({ step, label, ...board.firmware, nvs_blobs: undefined })
  log(`  ${String(step).padStart(2)} ${label.padEnd(14)} ${nvsLine(board.firmware)}`)
  return board.firmware
}

async function cmdFill(ctx) {
  await startCheck(ctx)
  signEntry(ctx) // the table must already hold bench-sign
  const base = await baseline(ctx)
  const steps = []
  log('step table: bytes and entries after each step')
  await stepRecord(ctx, steps, 0, 'start')
  // Up to the board's cap (FIRMWARE_INFO `max_client_slots`: 32, or 16 on
  // firmware that does not name one), or until the storage gate refuses
  // first, which on a board with other identities' pairings it may: that is
  // a finding to record (how many fitted, and NVS), not a failure of the
  // record. A refusal for the slot cap ends the fill wherever it comes; the
  // check below says whether it came at the cap the board names.
  const cap = ctx.board.firmware.max_client_slots
  log(`the board names a cap of ${cap} pairings per identity`)
  let n = 0
  let storageFull = null
  let capRefusal = null
  while (ctx.ledger.size < MAX_PAIRINGS) {
    n += 1
    const label = `${FILL_PREFIX}${String(n).padStart(2, '0')}`
    if (ctx.ledger.byLabel(label)) continue
    const made = await createPairing(ctx, label)
    if (made.refused === 'storage_full') {
      storageFull = made
      break
    }
    if (made.refused === 'slot_cap') {
      capRefusal = made
      break
    }
    ctx.report.check(`fill: ${label} saved`, !made.refused && !made.lost, made.message ?? '')
    await stepRecord(ctx, steps, ctx.ledger.size, label)
  }
  const atFull = steps[steps.length - 1]
  const held = ctx.ledger.size
  const listed = await listClients(ctx, ctx.benchHex)
  ctx.report.check(`fill: the bench master lists all ${held}`, listed.length === held, `${listed.length} listed`)
  ctx.report.note(`fill: nvs after pairing ${held}`, nvsLine(atFull))
  writeJson(ctx, `fill-after-${held}.json`, atFull)

  if (storageFull) {
    ctx.report.note('fill: storage_full before the cap', `${held} of ${cap} held: ${storageFull.message}`)
  } else {
    ctx.report.check(`fill: the cap is the ${cap} the board names`, held === cap, `${held} held when the slot cap refused`)
    const over = capRefusal ?? (await createPairing(ctx, OVERFLOW_LABEL))
    if (over.entry) ctx.report.check('fill: the one past the cap is refused', false, 'it was saved; cleanup will revoke it')
    ctx.report.check('fill: the one past the cap got an answer', !over.lost, over.message ?? '')
    ctx.report.check('fill: the one past the cap is refused for the slot cap', over.refused === 'slot_cap', over.refused ? `refused as ${over.refused}: ${over.message}` : 'no refusal')
  }
  const after = await listClients(ctx, ctx.benchHex)
  ctx.report.check(`fill: still ${held} after the refusal`, after.length === held, `${after.length} listed`)

  if (ctx.opts.keepFills) {
    // Left for checklist section 49's reads, downgrade-cycle and backup;
    // `cleanup` revokes them (they are in the ledger).
    ctx.report.note('fill: fills kept (--keep-fills)', `${held} pairings on the bench master; run cleanup to revoke them`)
    writeJson(ctx, 'fill-steps.json', steps)
    await expectOthers(ctx, 'fill', base)
    return
  }
  for (const entry of ctx.ledger.entries().filter((e) => e.label.startsWith(FILL_PREFIX))) {
    await revokePairing(ctx, entry)
    await stepRecord(ctx, steps, ctx.ledger.size, `revoke ${entry.label.slice(FILL_PREFIX.length)}`)
  }
  const rest = await listClients(ctx, ctx.benchHex)
  ctx.report.check(
    'fill: only bench-sign remains',
    rest.length === 1 && rest[0].label === SIGN_LABEL,
    rest.map((c) => c.label).join(', '),
  )
  writeJson(ctx, 'fill-steps.json', steps)
  await expectOthers(ctx, 'fill', base)
}

/** What other identities are compared with: the run's snapshot, or, with
 *  none, a read taken at the start of the subcommand. */
async function baseline(ctx) {
  if (hasFile(ctx, 'snapshot.json')) return readJson(ctx, 'snapshot.json')
  return capture(ctx)
}

/** The closing check of every subcommand that changes the bench master:
 *  nothing on any other identity moved. */
async function expectOthers(ctx, what, base) {
  expectUnchanged(ctx, what, base, await capture(ctx))
}

async function cmdReboot(ctx) {
  await startCheck(ctx)
  const entry = signEntry(ctx)
  const before = await capture(ctx)
  const since = Date.now()
  await espflash(ctx, ['reset', '--port', ctx.opts.port])
  await waitForBoot(ctx, { sinceMs: since, previousUptimeS: before.firmware.uptime_s, label: 'after reset' })
  const after = await capture(ctx)
  printBoard(after)
  ctx.report.check(
    'reboot: largest_hot as before',
    after.firmware.largest_hot === before.firmware.largest_hot,
    `${before.firmware.largest_hot} -> ${after.firmware.largest_hot}`,
  )
  const diff = diffAllClients(before.clients, after.clients)
  ctx.report.check('reboot: every identity\'s pairings match field for field', diff.length === 0, diff.slice(0, 6).join('; '))
  expectNoDefault(ctx, 'reboot', after.clients)
  expectSigned(ctx, 'reboot: bench-sign', await signWith(ctx, entry))
}

async function cmdDowngrade(ctx) {
  const { oldPath, newPath } = await loadImages(ctx)
  const oldImg = describeImage(oldPath)
  const newImg = describeImage(newPath)
  const problems = checkImagePair(oldImg, newImg)
  if (problems.length) throw new SafetyRefusal(problems.join('; '))
  log(`old image: build ${oldImg.elfSha256.slice(0, 12)}, built ${oldImg.date} ${oldImg.time}`)
  log(`new image: build ${newImg.elfSha256.slice(0, 12)}, built ${newImg.date} ${newImg.time}`)
  log('(FIRMWARE_INFO reports the same version for both; the build hash is what differs)')
  await startCheck(ctx)
  const entry = signEntry(ctx)
  await confirmFlash(ctx, 'the OLD image, then the new one')

  const before = await capture(ctx)
  expectSigned(ctx, 'downgrade: before, bench-sign', await signWith(ctx, entry))
  expectNoDefault(ctx, 'downgrade: before', before.clients)
  writeJson(ctx, 'downgrade-before.json', before)

  // Step 5: the old image.
  let since = Date.now()
  await espflash(ctx, ['write-bin', APP_OFFSET, oldPath, '--port', ctx.opts.port])
  await waitForBoot(ctx, { sinceMs: since, label: 'old image' })
  const oldBoard = await readBoard(ctx)
  ctx.report.check('old image: relay answers get_status (control)', true, 'the board is online')
  const record = { taken_at: new Date().toISOString(), largest_hot: oldBoard.firmware.largest_hot, identities: {} }
  for (const m of oldBoard.masters) {
    const r = await tryListClients(ctx, m.hex)
    record.identities[m.hex] = r.ok ? { labels: r.clients.map((c) => c.label), count: r.clients.length } : { error: r.error }
    log(`  old image, slot ${m.slot} ${shortHex(m.hex)}: ${r.ok ? `${r.clients.length} pairing(s)` : `list_clients failed (${r.error})`}`)
  }
  const st = await mgmt(ctx, { method: 'get_status', master: ctx.benchHex })
  if (st.kind === 'ok') {
    record.bench_status = { slots: st.json.slots ?? null, client_storage_ready: st.json.client_storage_ready ?? null }
  }
  writeJson(ctx, 'downgrade-old-image.json', record)
  ctx.report.check(
    'old image: largest_hot unchanged',
    oldBoard.firmware.largest_hot === before.firmware.largest_hot,
    `${before.firmware.largest_hot} -> ${oldBoard.firmware.largest_hot}`,
  )
  const oldLists = Object.fromEntries(
    Object.entries(record.identities).filter(([, v]) => v.labels).map(([hex, v]) => [hex, v.labels.map((label) => ({ label }))]),
  )
  if (Object.keys(oldLists).length) expectNoDefault(ctx, 'old image', oldLists)
  else ctx.report.note('old image: no pairing labelled default', 'not judged: no identity answered list_clients')
  const silent = await signWith(ctx, entry, SILENCE_TIMEOUT_MS)
  ctx.report.check(
    'old image: bench-sign gets no signature',
    silent.kind !== 'signed',
    silent.kind === 'signed' ? 'it signed: the old image is not the one running, or it served the record' : '',
  )
  if (silent.kind === 'timeout') {
    ctx.report.check('old image: bench-sign gets no answer', true, `none within ${SILENCE_TIMEOUT_MS / 1000} s`)
  } else {
    // Not served, but not the silence the checklist describes. Not a stop:
    // the owner's apps are offline and the host decides what it means.
    ctx.report.note(
      'old image: bench-sign got an answer, not silence',
      `${silent.kind}${silent.message ? `: ${silent.message}` : ''}; no signature, so it was not served`,
    )
  }

  // Step 6: back to the new image.
  since = Date.now()
  await espflash(ctx, ['write-bin', APP_OFFSET, newPath, '--port', ctx.opts.port])
  await waitForBoot(ctx, { sinceMs: since, label: 'new image again' })
  const after = await capture(ctx)
  printBoard(after)
  ctx.report.check(
    'new image again: largest_hot as before the downgrade',
    after.firmware.largest_hot === before.firmware.largest_hot,
    `${before.firmware.largest_hot} -> ${after.firmware.largest_hot}`,
  )
  const diff = diffAllClients(before.clients, after.clients)
  ctx.report.check('new image again: every pairing back, field for field', diff.length === 0, diff.slice(0, 6).join('; '))
  expectNoDefault(ctx, 'new image again', after.clients)
  expectSigned(ctx, 'new image again: bench-sign', await signWith(ctx, entry))
  writeJson(ctx, 'downgrade-after.json', after)
}

async function cmdCleanup(ctx) {
  await startCheck(ctx)
  const base = await baseline(ctx)
  for (const entry of ctx.ledger.entries()) await revokePairing(ctx, entry)
  const left = await listClients(ctx, ctx.benchHex)
  ctx.report.check('cleanup: the bench master holds no pairing', left.length === 0, `${left.length} left`)
  await expectOthers(ctx, 'cleanup', base)
  for (const name of readdirSync(ctx.runDir)) {
    if (/\.(key|secret)$/.test(name) || /\.tmp(-\d+)?$/.test(name) || name === 'bench-sign.template.json') {
      rmSync(join(ctx.runDir, name), { force: true })
    }
  }
  ctx.report.note('cleanup: secrets', 'client keys, slot secrets and temporary files deleted from the run directory')
  const row = ctx.board.masters.find((m) => m.hex === ctx.benchHex)
  log('')
  log(`The bench identity (slot ${row.slot}) is left for the owner to remove. There is no script for it:`)
  log('use Sapwood\'s identity panel, or the PROVISION_REMOVE frame (0x04, payload = the slot byte, one')
  log('button hold on the board). Removal shifts every higher slot down, so remove it only while it is the')
  log('highest slot, and check the slot against PROVISION_LIST first.')
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

const ORDER = ['snapshot', 'sign-check', 'fill', 'reboot', 'downgrade-cycle', 'cleanup']
const COMMANDS = {
  snapshot: cmdSnapshot,
  upgrade: cmdUpgrade,
  'sign-check': cmdSignCheck,
  fill: cmdFill,
  reboot: cmdReboot,
  'downgrade-cycle': cmdDowngrade,
  cleanup: cmdCleanup,
}

async function failureRecord(ctx) {
  try {
    const board = await readBoard(ctx)
    const clients = {}
    for (const m of board.masters.filter((x) => !x.locked)) clients[m.hex] = await tryListClients(ctx, m.hex)
    writeJson(ctx, 'failure.json', { taken_at: new Date().toISOString(), ...board, clients })
    log(`read-only state saved to ${join(ctx.runDir, 'failure.json')}`)
  } catch (e) {
    log(`could not read the board for failure.json: ${redact(e.message)}`)
  }
}

async function main() {
  let opts
  try {
    opts = parseFlags(argv.slice(2))
  } catch (e) {
    console.error(`${e.message}\n${USAGE}`)
    exit(2)
  }
  if (opts.sub === 'help') {
    console.log(USAGE)
    exit(0)
  }
  const bad = opts.port ? checkSerialDevicePath(opts.port) : '--port is required'
  if (bad) {
    console.error(`${bad}\n${USAGE}`)
    exit(2)
  }
  let benchHex = null
  try {
    if (opts.benchMaster) benchHex = toIdentityHex(opts.benchMaster, '--bench-master')
    if (!benchHex && opts.sub !== 'snapshot') throw new Error('--bench-master is required for this subcommand')
  } catch (e) {
    console.error(`${e.message}\n${USAGE}`)
    exit(2)
  }

  const ctx = { opts, benchHex, report: new Report(), usb: null, guard: null, confirmed: false, state: {}, ledger: new Ledger() }
  try {
    ctx.runDir = chooseRunDir(opts)
    if (hasFile(ctx, 'state.json')) {
      const state = readJson(ctx, 'state.json')
      ctx.ledger = Ledger.fromJSON(state.ledger)
      ctx.state = { pending: state.pending ?? null }
      if (state.bench && benchHex && state.bench !== benchHex) {
        throw new SafetyRefusal('this run directory belongs to a different bench master')
      }
      ctx.benchHex = benchHex ?? state.bench
      if (!ctx.benchHex && opts.sub !== 'snapshot') throw new SafetyRefusal('--bench-master is required for this subcommand')
    }
    log(`run directory: ${ctx.runDir}`)
  } catch (e) {
    console.error(redact(e.message))
    exit(2)
  }
  process.on('SIGINT', () => {
    console.error('\ninterrupted; the board is left as it is, and any create in flight is reconciled at the next start')
    exit(130)
  })

  const queue = opts.sub !== 'all' ? [opts.sub]
    : opts.withUpgrade ? ['snapshot', 'upgrade', ...ORDER.slice(1)] : ORDER
  let status = 0
  try {
    if (opts.sub === 'all') {
      await confirmFlash(ctx, opts.withUpgrade
        ? 'the new image, then the OLD image, then the new image again'
        : 'the OLD image, then the new image again')
    }
    for (const name of queue) {
      log(`\n== ${name} ==`)
      if (!hasFile(ctx, 'state.json')) saveState(ctx)
      ctx.guard = null
      await COMMANDS[name](ctx)
      saveState(ctx)
    }
  } catch (e) {
    if (e instanceof SafetyRefusal) {
      console.error(`\nREFUSED: ${redact(e.message)}\nNothing was changed by this refusal.`)
      closeUsb(ctx)
      for (const dir of created) {
        if (!hasFile({ runDir: dir }, 'snapshot.json')) rmSync(dir, { recursive: true, force: true })
      }
      if (ctx.report.rows.length) log(`\n${ctx.report.table()}\n\nRESULT: STOPPED by a refusal after the rows above`)
      exit(2)
    }
    status = 1
    const why = redact(e.message)
    if (!(e instanceof StopRun) || !ctx.report.failed) ctx.report.rows.push({ name: e instanceof StopRun ? 'stopped' : 'error', status: 'FAIL', detail: why })
    log(`\nSTOPPED: ${why}`)
    log('The board is left exactly as it is: no restore, no flash, no revoke.')
    log('Record nvs, nvs_blobs and list_clients for each identity (below), and the step that failed.')
    log('Checklist section 48, "On failure": a raw NVS dump holds slot secrets; take one only from a scratch board.')
    log('If an old image is running, the owner\'s apps stay offline until the new image is flashed (the host\'s call).')
    await failureRecord(ctx)
  }
  closeUsb(ctx)
  log(`\n${ctx.report.table()}`)
  log(ctx.report.failed || status ? '\nRESULT: FAIL' : '\nRESULT: PASS')
  exit(ctx.report.failed || status ? 1 : 0)
}

await main()
