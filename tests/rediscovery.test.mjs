import test, { mock } from 'node:test'
import assert from 'node:assert/strict'
import { recover } from '../src/recover.mjs'
import { b64, digest, enc, parse } from '../src/direct.mjs'

// Two paired public clients run discover() at the same time. The disk and the
// mailbox are in memory. The mailbox answers like ai/wave_mail.rs: a different
// packet in a taken slot is a conflict, and files leave after 1,200 seconds.
const algo = { name: 'ECDSA', namedCurve: 'P-256' }
const { subtle } = crypto
let disk, mail, skipped, linked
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
    if (same) mail.delete(box)
    return Response.json(same ? 'removed' : 'denied')
  }
  if (!old) mail.set(box, { at: Date.now(), packet })
  return Response.json(!old ? 'stored' : same ? 'duplicate' : 'conflict')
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
const deposited = async () => {
  while (!mail.size) await new Promise((r) => setTimeout(r, 5))
}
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
  while (!mail.size || mail.has(offer))
    await new Promise((r) => setTimeout(r, 5))
  skip(60)
  await answer
  peers[0] = await open(0)
  await meet(peers)
})
