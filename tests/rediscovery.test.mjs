import test, { mock } from 'node:test'
import assert from 'node:assert/strict'
import { recover } from '../src/recover.mjs'
import { b64, digest, enc, parse } from '../src/direct.mjs'

// Two paired public clients run discover() at the same time. The disk and the
// mailbox are in memory. The mailbox answers like ai/wave_mail.rs: a different
// packet in a taken slot is a conflict, and files leave after 1,200 seconds.
const algo = { name: 'ECDSA', namedCurve: 'P-256' }
const { subtle } = crypto
let disk, mail, skipped, linked, putLog, ackLog
const clock = [performance, Date].map((x) => [x, x.now.bind(x)])
for (const [x, now] of clock) mock.method(x, 'now', () => now() + skipped)
const skip = (seconds) => (skipped += seconds * 1000)

globalThis.fetch = async (_, { body }) => {
  const { op, box, packet } = parse(body)
  for (const [k, x] of mail) if (Date.now() - x.at >= 1200000) mail.delete(k)
  const old = mail.get(box)
  const same = old && JSON.stringify(old.packet) === JSON.stringify(packet)
  if (op === 'get') return Response.json(old?.packet ?? null)
  if (op === 'ack') {
    if (same) {
      mail.delete(box)
      if (ackLog) ackLog.push({ box, at: Date.now() })
    }
    return Response.json(same ? 'removed' : 'denied')
  }
  const status = !old ? 'stored' : same ? 'duplicate' : 'conflict'
  if (putLog) putLog.push({ box, at: Date.now(), status })
  if (!old) mail.set(box, { at: Date.now(), packet })
  return Response.json(status)
}
function database(id) {
  const reply = (result) => {
    const r = { result }
    queueMicrotask(() => r.onsuccess({ target: r }))
    return r
  }
  return {
    close() {},
    transaction() {
      const tx = { objectStore: () => store }
      const store = {
        get: () => reply(disk[id]),
        put(value) {
          disk[id] = value
          queueMicrotask(() => tx.oncomplete())
        },
      }
      return tx
    },
  }
}
// A link opens only if the leader gets the answer to its own current offer.
let made = 0
globalThis.RTCPeerConnection = class {
  id = String(++made)
  iceGatheringState = 'complete'
  connectionState = 'new'
  channel(label) {
    const pc = this
    return {
      label,
      ordered: true,
      maxRetransmits: null,
      maxPacketLifeTime: null,
      addEventListener() {},
      close() {},
      get readyState() {
        return linked.has(pc.offer) ? 'open' : 'connecting'
      },
    }
  }
  createDataChannel(label) {
    this.offer = this.id
    return this.channel(label)
  }
  async setLocalDescription() {
    const type = this.offer === this.id ? 'offer' : 'answer'
    const sdp = `s=${this.offer}\r\nm=application 9\r\na=fingerprint:sha-256 AA`
    this.localDescription = { toJSON: () => ({ type, sdp }) }
  }
  async setRemoteDescription({ type, sdp }) {
    const offer = sdp.match(/^s=(\d+)/)[1]
    if (type === 'answer') return offer === this.id && linked.add(offer)
    this.offer = offer
    this.ondatachannel({ channel: this.channel('wave-direct-v1/public') })
  }
  async getStats() {
    const candidate = { candidateType: 'host', protocol: 'udp' }
    const pair = { state: 'succeeded', nominated: true }
    return new Map([
      [
        't',
        {
          type: 'transport',
          selectedCandidatePairId: 'p',
          dtlsState: 'connected',
        },
      ],
      ['p', { ...pair, localCandidateId: 'c', remoteCandidateId: 'c' }],
      ['c', candidate],
    ])
  }
  close() {}
}
async function open(id) {
  globalThis.indexedDB = {
    open() {
      const r = { result: database(id) }
      queueMicrotask(() => r.onsuccess())
      return r
    },
  }
  return recover('public', id, true)
}
// Both clients have exchanged one message and restarted. Nothing is pending.
async function start() {
  disk = []
  mail = new Map()
  skipped = 0
  linked = new Set()
  putLog = null
  ackLog = null
  const pairs = await Promise.all(
    [0, 1].map(() => subtle.generateKey(algo, false, ['sign', 'verify'])),
  )
  const cards = await Promise.all(
    pairs.map(async (p) => b64(await subtle.exportKey('raw', p.publicKey))),
  )
  const tip = await digest(['pair', cards])
  for (const id of [0, 1]) {
    const usage = ['encrypt', 'decrypt']
    const aes = { name: 'AES-GCM', length: 256 }
    const key = await subtle.generateKey(aes, false, usage)
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const additionalData = enc(['wave-lab-public-' + id, 'offline-v1'])
    const [own, remote] = [cards[id], cards[1 - id]]
    const state = { g: '0x' + tip, own, remote, seq: 1, tip, pending: null }
    const cipher = await subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData },
      key,
      enc([state, null, null]),
    )
    disk[id] = { version: 1, key, signing: pairs[id].privateKey, iv, cipher }
  }
  return [await open(0), await open(1)]
}
async function waitFor(condition, label, maxSteps = 200) {
  for (let i = 0; i < maxSteps; i++) {
    if (condition()) return
    await new Promise((r) => setTimeout(r, 5))
  }
  assert.fail(`timed out waiting for ${label}`)
}
const deposited = () => waitFor(() => mail.size > 0, 'mailbox deposit')
async function meet(peers) {
  await Promise.all(peers.map((p) => p.replace()))
  const results = await Promise.allSettled(peers.map((p) => p.discover()))
  assert.deepEqual(
    results.map((r) => r.reason?.message ?? r.value.found),
    [true, true],
  )
  assert.equal(mail.size, 0)
}
// Device 0 deposits an offer and waits the whole 45 seconds for an answer.
async function alone(leader) {
  const attempt = assert.rejects(leader.discover(), /discovery-missing/)
  await deposited()
  skip(45)
  await attempt
  assert.equal(mail.size, 1)
}

test('Two paired clients find each other at the first attempt', async () => {
  await meet(await start())
})

test('Rediscovery works after device 1 waited alone', async () => {
  const peers = await start()
  const attempt = assert.rejects(peers[1].discover(), /discovery-missing/)
  await new Promise((r) => setTimeout(r, 50))
  skip(45)
  await attempt
  skip(60)
  await meet(peers)
})

test('Rediscovery works once an unanswered offer has expired', async () => {
  const peers = await start()
  await alone(peers[0])
  skip(1200)
  await meet(peers)
})

test('Rediscovery works a minute after an unanswered offer', async () => {
  const peers = await start()
  await alone(peers[0])
  skip(60)
  await meet(peers)
})

test('Rediscovery works a minute after an unread answer', async () => {
  const peers = await start()
  const attempt = assert.rejects(
    peers[0].discover(),
    /closed|discovery-missing/,
  )
  await deposited()
  peers[0].close()
  await attempt
  const [offer] = mail.keys()
  const answer = assert.rejects(peers[1].discover(), /^Error: open$/)
  await waitFor(
    () => mail.size > 0 && !mail.has(offer),
    'answer deposit after offer ack',
  )
  skip(60)
  await answer
  peers[0] = await open(0)
  await meet(peers)
})

test('Conflict retry checks validity before each put and makes no late write after expiry', async () => {
  const peers = await start()
  // Leave an initial offer in device 0's slot, then advance past 45 s.
  await alone(peers[0])
  skip(60)
  await peers[0].replace()
  const t0 = Date.now()
  putLog = []
  // Advance to 44.5 s right before the first conflict wait completes so the
  // 1-second sleep crosses the 45 s discovery deadline.
  const attempt = assert.rejects(peers[0].discover(), /expired|discovery-put/)
  await waitFor(() => putLog.length === 1, 'first conflicting put')
  assert.equal(putLog[0].status, 'conflict')
  skip(45)
  await attempt
  assert.equal(
    putLog.length,
    1,
    `expected no put after expiry (elapsed ${Date.now() - t0} ms), got ${putLog.length}`,
  )
})

test('Quick restart within 45 s recovers when answerer retries alone while offerer waits', async () => {
  const peers = await start()
  const firstOffer = assert.rejects(
    peers[0].discover(),
    /closed|discovery-missing/,
  )
  await deposited()
  peers[0].close()
  await firstOffer
  // Reopen device 0 quickly (still under 45 s, so its old offer is still fresh).
  skip(10)
  const [oldOffer] = mail.keys()
  putLog = []
  ackLog = []
  peers[0] = await open(0)
  await Promise.all(peers.map((p) => p.replace()))
  const leader = peers[0].discover()
  const firstAnswer = assert.rejects(peers[1].discover(), /^Error: open$/)
  // Wait for device 1 to remove the old offer and deposit its answer before advancing time.
  await waitFor(
    () =>
      ackLog.some((a) => a.box === oldOffer) &&
      putLog.some((p) => p.box !== oldOffer && p.status === 'stored'),
    'answerer removes old offer and deposits answer',
  )
  skip(15)
  await firstAnswer
  // Device 1 retries alone while device 0's discover() is still running.
  await peers[1].replace()
  const secondAnswer = peers[1].discover()
  const results = await Promise.allSettled([leader, secondAnswer])
  assert.deepEqual(
    results.map((r) => r.reason?.message ?? r.value.found),
    [true, true],
  )
  assert.equal(mail.size, 0)
})

test('Quick restart within 45 s recovers when first attempt times out and both retry', async () => {
  const peers = await start()
  const firstOffer = assert.rejects(
    peers[0].discover(),
    /closed|discovery-missing/,
  )
  await deposited()
  peers[0].close()
  await firstOffer
  skip(10)
  const [oldOffer] = mail.keys()
  putLog = []
  ackLog = []
  peers[0] = await open(0)
  await Promise.all(peers.map((p) => p.replace()))
  const leader = assert.rejects(peers[0].discover(), /^Error: challenge$/)
  const answerer = assert.rejects(peers[1].discover(), /^Error: open$/)
  // Wait for device 0 to deposit a new offer on the original key and acknowledge
  // device 1's mismatched answer before advancing time past the 45 s deadline.
  await waitFor(
    () =>
      putLog.some((p) => p.box === oldOffer && p.status === 'stored') &&
      ackLog.some((a) => a.box !== oldOffer),
    'new offer on original key and ack of mismatched answer',
  )
  skip(50)
  await Promise.all([leader, answerer])
  // Both retry together and end connected with an empty mailbox.
  await meet(peers)
})
