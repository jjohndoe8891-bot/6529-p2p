import { keyPackageInfo } from './glue.mjs'
import { device, bytes, kp, meta, checked, wrap, unwrap } from './client.mjs'
import {
  suite,
  newSigner,
  releaseSigner,
  createIssuer,
  issue,
  verifyGrant,
  prove,
  authenticate,
} from './pq.mjs'
import {
  endpoint,
  loadEngine,
  b64,
  json,
  parse,
  ok,
  random,
  enc,
  digest,
  wait,
} from './direct.mjs'
// Paired offline mailbox lab. Invitations are authenticated out of band.
import { MlsDevice } from './glue.mjs'
const request = (r) =>
  new Promise((resolve, reject) => {
    r.onsuccess = () => resolve(r.result)
    r.onerror = () => reject(r.error)
  })
const large = (b) => {
  let s = ''
  for (let i = 0; i < b.length; i += 8192)
    s += String.fromCharCode(...b.subarray(i, i + 8192))
  return btoa(s)
}
export async function recover(mode, id, resume, across = false) {
  ok([0, 1].includes(id) && ['public', 'private'].includes(mode), 'role')
  if (mode === 'private') await loadEngine()
  const other = 1 - id,
    name = 'wave-lab-' + mode + '-' + id,
    priv = mode === 'private'
  const open = indexedDB.open(name, 1)
  open.onupgradeneeded = () => open.result.createObjectStore('vault')
  const db = await request(open)
  const old = await request(
    db.transaction('vault').objectStore('vault').get('current'),
  )
  ok(!!old === resume, 'unexpected-state')
  const cryptoBox = crypto.subtle,
    algo = { name: 'ECDSA', namedCurve: 'P-256' },
    sig = { name: 'ECDSA', hash: 'SHA-256' }
  let state,
    card,
    peer,
    grant,
    signer,
    d,
    edge,
    link,
    key,
    signing,
    otherKey,
    active = true,
    version = 0
  const aad = enc([name, 'offline-v1'])
  const authorize = async () => {
    if (priv) {
      grant = verifyGrant(Object.freeze(state.own.root), state.own.grant)
      peer = verifyGrant(Object.freeze(state.remote.root), state.remote.grant)
      ok(
        grant.publicKey === signer.publicKey &&
          grant.device === d.deviceKey() &&
          peer.device !== grant.device,
        'device',
      )
    } else
      otherKey = await cryptoBox.importKey(
        'raw',
        bytes(state.remote),
        algo,
        false,
        ['verify'],
      )
  }
  const sign = async (f) =>
    priv
      ? prove(signer, grant, 'possession', f)
      : b64(await cryptoBox.sign(sig, signing, enc(f)))
  const check = async (f, s) =>
    priv
      ? authenticate(peer, 'possession', f, s)
      : ok(await cryptoBox.verify(sig, otherKey, bytes(s), enc(f)), 'signature')
  const commit = async () => {
    ok(active, 'closed')
    const raw = priv ? d.exportState() : null
    const value = enc([
      state,
      priv ? large(raw) : null,
      priv ? large(signer.seed) : null,
    ])
    raw?.fill(0)
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const cipher = await cryptoBox.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      key,
      value,
    )
    value.fill(0)
    const tx = db.transaction('vault', 'readwrite', { durability: 'strict' }),
      store = tx.objectStore('vault')
    const done = new Promise((res, rej) => {
      tx.oncomplete = res
      tx.onabort = () => rej(Error('state-conflict'))
    })
    store.get('current').onsuccess = (e) => {
      if ((e.target.result?.version ?? 0) !== version || !active)
        return tx.abort()
      store.put({ version: version + 1, key, signing, iv, cipher }, 'current')
    }
    await done
    version++
  }
  // After a failed save, memory is ahead of the saved record. Stop here, so
  // that no packet or receipt leaves for a change that a restart would undo.
  const save = async () => {
    try {
      await commit()
    } catch (e) {
      active = false
      throw e
    }
  }
  if (resume) {
    key = old.key
    version = old.version
    signing = old.signing
    ok(!key.extractable && (priv || !signing.extractable), 'key-export')
    const clear = new Uint8Array(
      await cryptoBox.decrypt(
        { name: 'AES-GCM', iv: old.iv, additionalData: aad },
        key,
        old.cipher,
      ),
    )
    const [saved, raw, seed] = parse(new TextDecoder().decode(clear))
    clear.fill(0)
    state = saved
    card = state.own
    if (priv) {
      const blob = bytes(raw)
      d = MlsDevice.load(blob)
      blob.fill(0)
      signer = newSigner(bytes(seed))
    }
    await authorize()
    if (priv)
      checked(parse(d.groupSummary(state.g)), state.g, 'wave', [
        grant.device,
        peer.device,
      ])
  } else {
    key = await cryptoBox.generateKey({ name: 'AES-GCM', length: 256 }, false, [
      'encrypt',
      'decrypt',
    ])
    if (priv) {
      signer = newSigner()
      d = device()
      const issuer = createIssuer('direct')
      grant = issue(issuer, d.deviceKey(), signer.publicKey)
      issuer.approval.fill(0)
      issuer.replacement.fill(0)
      card = { root: issuer.root, grant }
    } else {
      const keys = await cryptoBox.generateKey(algo, false, ['sign', 'verify'])
      signing = keys.privateKey
      card = b64(await cryptoBox.exportKey('raw', keys.publicKey))
    }
  }
  const pin = await digest([mode, id, card])
  const connect = async () => {
    link?.close()
    link = await endpoint('public', id === 0, undefined, across)
    return true
  }
  await connect()
  const status = () => ({
    resume,
    mode,
    id,
    version,
    next: state?.seq || 0,
    tip: state?.tip || null,
    queued: !!state?.pending,
    cleanup: !!state?.cleanup,
  })
  const mail = async (op, box, packet) => {
    ok(active, 'closed')
    const r = await fetch('/wave-mail', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: json({ op, box, packet }),
      credentials: 'omit',
    })
    ok(r.ok, 'bridge')
    return r.json()
  }
  const slot = (seq, kind) => digest(['wave-mail-v1', state.g, kind, seq])
  const receipt = async (frame) => [frame, await sign(frame)]
  // Finish exactly the mailbox work saved with the last state transition.
  // A missing body after expiry does not invalidate an already verified read.
  const reconcile = async () => {
    const work = state.cleanup
    if (!work) return true
    ok(work.seq + 1 === state.seq && !state.pending, 'mail-state')
    if (work.kind === 'body' && !work.sent) {
      const r = await mail(
        'put',
        await slot(work.seq, 'receipt'),
        state.received.ack,
      )
      if (['unavailable', 'full'].includes(r)) return false
      ok(['stored', 'duplicate'].includes(r), 'no-receipt')
      work.sent = true
      await save()
    }
    const box = await slot(work.seq, work.kind),
      packet = await mail('get', box)
    if (packet === 'unavailable') return false
    if (packet !== null) {
      ok(
        Array.isArray(packet) && (await digest(packet)) === work.hash,
        'substitution',
      )
      const result = await mail('ack', box, packet)
      if (result === 'unavailable') return false
      ok(result === 'removed', 'remove')
    }
    state.cleanup = null
    await save()
    return true
  }
  // The other device can lose our receipt after we have queued a reply. Its
  // repeated body needs the saved receipt again. Nothing else changes.
  const repeat = async () => {
    const at = state.seq - 1
    ok(state.received?.ack[0][3] === at, 'pending')
    const box = await slot(at, 'body'),
      packet = await mail('get', box)
    if (!Array.isArray(packet)) return
    ok((await digest(packet)) === state.received.hash, 'substitution')
    const r = await mail('put', await slot(at, 'receipt'), state.received.ack)
    if (['stored', 'duplicate'].includes(r)) await mail('ack', box, packet)
  }
  const setup = async (pins) => {
    ok(
      !resume && pins[id] === pin && pins[0] !== pins[1] && pins.length === 2,
      'pin',
    )
    const g = await digest(['mail-v1', mode, pins])
    edge = await link.edge()
    edge.send('identity', card)
    const remote = await edge.receive('identity')
    ok((await digest([mode, other, remote])) === pins[other], 'identity')
    state = {
      g: '0x' + g,
      own: card,
      remote,
      seq: 0,
      tip: g,
      pending: null,
      received: null,
    }
    await authorize()
    if (priv) {
      const g = state.g
      if (id === 0) {
        const [data, proof] = await edge.receive('kp')
        authenticate(peer, 'key-package', [g, data], proof)
        const info = parse(keyPackageInfo(bytes(data)))
        ok(info.device === peer.device && info.ciphersuite === suite, 'kp')
        d.createGroup(g, meta(g, 'wave'), suite)
        const c = parse(d.createCommit(g, json({ add_key_packages: [data] })))
        d.mergePending(g)
        edge.send('welcome', [
          c.welcome,
          prove(signer, grant, 'membership', [g, c.welcome]),
        ])
      } else {
        const k = kp(d)
        edge.send('kp', [k, prove(signer, grant, 'key-package', [g, k])])
        const [welcome, s] = await edge.receive('welcome')
        authenticate(peer, 'membership', [g, welcome], s)
        d.joinWelcome(g, bytes(welcome))
        d.acceptWelcome(g)
      }
      checked(parse(d.groupSummary(g)), g, 'wave', [grant.device, peer.device])
    }
    await save()
    return probe()
  }
  async function probe() {
    ok(active, 'closed')
    ok(!state.pending && !state.cleanup, 'pending')
    if (!edge) edge = await link.edge()
    const code = await link.code()
    const f = ['resume', state.g, state.tip, state.seq, id, code, random()]
    const packet = priv
      ? wrap(d, state.g, json(f), signer, grant)
      : await receipt(f)
    edge.send('direct-probe', packet)
    const incoming = await edge.receive('direct-probe')
    if (!priv) await check(...incoming)
    const x = priv
      ? parse(unwrap(d, state.g, incoming, peer.device, peer))
      : incoming[0]
    ok(
      json(x.slice(0, 6)) ===
        json(['resume', state.g, state.tip, state.seq, other, code]),
      'wrong-peer',
    )
    edge.send('read', await digest(x))
    ok((await edge.receive('read')) === (await digest(f)), 'ack')
    let p = await edge.stats()
    const end = performance.now() + 2200
    while (p.tx <= edge.initial.tx || p.rx <= edge.initial.rx) {
      ok(performance.now() < end, 'empty')
      await wait(50)
      p = await edge.stats()
    }
    await save()
    return p
  }
  // Both devices retained their paired identity across restart. Their AI peers
  // carry the new WebRTC descriptions. The runner only gets a route verdict.
  const discover = async () => {
    const { g, seq, tip } = state
    ok(resume && !state.pending && !state.cleanup && seq > 0, 'discovery-state')
    const started = performance.now(),
      valid = () => active && performance.now() - started < 45000
    const key = (role) => digest(['discovery-1', mode, g, tip, seq, role])
    async function tell(desc, nonce) {
      // Keep the signed bytes stable through peers that sort JSON object keys.
      const f = [
        'discovery-1',
        mode,
        g,
        tip,
        seq,
        id,
        nonce,
        Date.now(),
        json(desc),
      ]
      const x = priv ? [wrap(d, g, json(f), signer, grant)] : await receipt(f)
      if (priv) ok(!json(x).includes('candidate:'), 'metadata-exposed')
      ok(valid(), 'expired')
      await save()
      // Our packet from an earlier attempt can still be there. Only the other
      // device can remove it. Check validity before every put attempt.
      const box = await key(id)
      let result
      while (valid()) {
        result = await mail('put', box, x)
        if (result !== 'conflict') break
        await wait(1000)
      }
      ok(valid(), 'expired')
      ok(result === 'stored', 'discovery-put')
    }
    async function get(expected) {
      const box = await key(other)
      let reason = 'discovery-missing'
      while (valid()) {
        const packet = await mail('get', box)
        if (packet === null) {
          await wait(75)
          continue
        }
        ok(valid() && Array.isArray(packet), 'discovery-missing')
        if (!priv) await check(...packet)
        const f = priv
          ? parse(unwrap(d, g, packet[0], peer.device, peer))
          : packet[0]
        ok(
          Array.isArray(f) &&
            f.length === 9 &&
            json(f.slice(0, 6)) ===
              json(['discovery-1', mode, g, tip, seq, other]),
          'discovery-binding',
        )
        const [, , , , , , nonce, issued, desc] = f
        const matches =
          /^[a-f0-9]{64}$/.test(nonce) && (!expected || nonce === expected)
        const fresh =
          Number.isSafeInteger(issued) && Math.abs(Date.now() - issued) < 45000
        await save()
        ok((await mail('ack', box, packet)) === 'removed', 'discovery-delete')
        if (matches && fresh) {
          ok(valid(), 'stale')
          ok(typeof desc === 'string' && desc.length <= 30000, 'description')
          return { desc: parse(desc), nonce }
        }
        // Left from an earlier attempt. Its slot is free now, so keep waiting.
        reason = matches ? 'stale' : 'challenge'
      }
      throw Error(reason)
    }
    if (id === 0) {
      const challenge = random()
      await tell(await link.offer(), challenge)
      await link.confirm((await get(challenge)).desc)
    } else {
      const offer = await get()
      await tell(await link.answer(offer.desc), offer.nonce)
    }
    await link.ready(12000)
    ok(valid(), 'discovery-expired')
    return { found: true, encrypted: priv }
  }
  return {
    discover,
    async sustain(seconds, interval, leaderPaces = false) {
      ok(
        seconds > 0 && seconds <= 85 && interval >= 50 && interval <= 2000,
        'rate',
      )
      let count = 0,
        latencies = [],
        start = performance.now(),
        path
      for (;;) {
        const began = performance.now()
        path = await probe()
        count++
        latencies.push(Math.round(performance.now() - began))
        edge.send('pace', count)
        ok((await edge.receive('pace')) === count, 'counter')
        // Both endpoints use the same leader decision, independent of clock skew.
        const stop = performance.now() - start >= seconds * 1000
        if (!id) edge.send('stop', stop)
        if (id ? await edge.receive('stop') : stop) break
        if (!leaderPaces || id === 0)
          await wait(Math.max(1, interval - (performance.now() - began)))
        // A single cadence keeps one client's timer drift out of the other's
        // latency measurements. Include every subsequent signature and save.
        if (leaderPaces) {
          if (!id) edge.send('tick', count)
          else ok((await edge.receive('tick')) === count, 'tick')
        }
      }
      return { count, latencies, path }
    },
    status,
    setup,
    probe,
    reconcile,
    commitment: () => pin,
    replace: connect,
    offer: () => link.offer(),
    answer: (s) => link.answer(s),
    confirm: (s) => link.confirm(s),
    async prepare(timeout) {
      try {
        await link.ready(timeout)
        return 'connected'
      } catch (e) {
        if (['open', 'channel-closed', 'stats-pending'].includes(e.message))
          return e.message
        throw e
      }
    },
    disconnect() {
      link.close()
      edge = null
      return true
    },
    async enqueue() {
      const { seq, g, tip } = state
      ok(!state.pending && !state.cleanup && id === seq % 2, 'turn')
      const f = ['item', mode, g, id, seq, tip, random()]
      const packet = priv
        ? [wrap(d, g, json(f), signer, grant)]
        : await receipt(f)
      if (priv) ok(!json(packet).includes(f.at(-1)), 'clear')
      state.pending = { packet, tip: await digest(f) }
      await save()
      return status()
    },
    async flush() {
      return mail('put', await slot(state.seq, 'body'), state.pending.packet)
    },
    async receive() {
      if (state.pending) {
        await repeat()
        return status()
      }
      if (state.cleanup) {
        await reconcile()
        return status()
      }
      const { seq } = state
      // Infer resubmission from the durable sequence. Never decrypt twice.
      const repeated = other !== seq % 2
      const at = repeated ? seq - 1 : seq
      ok(at >= 0, 'order')
      const packet = await mail('get', await slot(at, 'body'))
      if (repeated && packet === null) return status()
      ok(Array.isArray(packet), 'missing')
      const hash = await digest(packet)
      if (repeated) {
        ok(
          state.received?.hash === hash && state.received.ack[0][3] === at,
          'substitution',
        )
      } else {
        if (!priv) await check(...packet)
        const f = priv
          ? parse(unwrap(d, state.g, packet[0], peer.device, peer))
          : packet[0]
        ok(
          f.length === 7 &&
            json(f.slice(0, 6)) ===
              json(['item', mode, state.g, other, seq, state.tip]),
          'wrong-item',
        )
        state.tip = await digest(f)
        state.seq++
        state.received = {
          hash,
          ack: await receipt(['delivered', state.g, id, seq, state.tip]),
        }
      }
      state.cleanup = { seq: at, kind: 'body', hash, sent: false }
      await save()
      await reconcile()
      return status()
    },
    async confirmRead() {
      if (state.cleanup) {
        await reconcile()
        return status()
      }
      const { seq, g, pending } = state
      ok(pending, 'missing-outbox')
      const box = await slot(seq, 'receipt'),
        ack = await mail('get', box)
      if (ack === null) return false
      ok(
        Array.isArray(ack) &&
          json(ack[0]) === json(['delivered', g, other, seq, pending.tip]),
        'receipt',
      )
      await check(...ack)
      state.seq++
      state.tip = pending.tip
      state.pending = null
      state.cleanup = { seq, kind: 'receipt', hash: await digest(ack) }
      await save()
      await reconcile()
      return status()
    },
    close() {
      active = false
      link?.close()
      db.close()
      d?.free()
      releaseSigner(signer)
      return true
    },
  }
}
