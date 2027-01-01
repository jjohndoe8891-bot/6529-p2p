// Each row records one browser's observations. The selected pair and
// authenticated application data are checked live, not reconstructed here.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { measuredLock } from './measured-lock.mjs'

const digest = (x) => createHash('sha256').update(x).digest('hex')
const file = (name) => readFileSync(new URL('../' + name, import.meta.url))
const integer = (x) => assert(Number.isSafeInteger(x) && x > 0)
function pct(a, p) {
  assert(a.length)
  return [...a].sort((x, y) => x - y)[Math.ceil((a.length * p) / 100) - 1]
}
function distribution(a) {
  return { count: a.length, p50: pct(a, 50), p95: pct(a, 95), max: pct(a, 100) }
}
export function measure(record) {
  const { n, results } = record
  assert([24, 48].includes(n))
  assert.equal(record.version, 1)
  assert.equal(record.remote, true)
  assert.equal(record.blocked, 0)
  const auto = record.autonomous === true
  if (auto) assert.equal(n, 48)
  assert.equal(record.rounds, auto ? 1 : 5)
  assert.equal(record.kind, 'both')
  assert.equal(record.phase, 'passed')
  assert(!record.problem && !record.failure)
  assert.equal(results.length, record.rounds * 2)
  const seen = new Set()
  const ids = Array.from({ length: n }, (_, i) => i)
  let prior = Date.parse(record.started)
  const summary = {}
  for (const [k, run] of results.entries()) {
    const { mode, round } = run
    assert.equal(mode, k % 2 ? 'private' : 'public')
    assert.equal(round, 1 + Math.floor(k / 2))
    assert(
      Date.parse(run.started) >= prior &&
        Date.parse(run.done) > Date.parse(run.started),
    )
    prior = Date.parse(run.done)
    const group = (summary[mode] ??= {
      connect: [],
      enroll: [],
      links: 0,
      retries: 0,
      after: 0,
      crossRegion: 0,
      sends: 0,
      reads: 0,
      tx: 0,
      rx: 0,
      full: [],
      single: [],
      batch: [],
      batchTx: [],
      surviving: [],
      same: [],
      far: [],
    })
    integer(run.connectMs)
    integer(run.joinMs)
    group.connect.push(run.connectMs)
    group.enroll.push(run.joinMs)
    let total = 0,
      pending = 0,
      level = 0
    for (const attempt of run.attempts) {
      integer(attempt.count)
      integer(attempt.ms)
      if (!pending) {
        level = 0
        total += attempt.count
      } else {
        assert.equal(attempt.count, pending)
        group.retries += pending
        level++
      }
      assert.equal(attempt.retry, level)
      assert(level <= 2)
      pending = attempt.failed.length
      assert(pending <= attempt.count)
      for (const [i, j, a, b] of attempt.failed) {
        assert(ids.includes(i) && ids.includes(j) && i < j)
        assert(a !== 'ok' || b !== 'ok')
      }
    }
    assert.equal(total, (n * (n - 1)) / 2)
    assert.equal(pending, 0)
    group.links += total
    assert.deepEqual(
      run.gone,
      ids.filter((i) => i % 4 === (round - 1) % 4),
    )
    const survivors = ids.filter((i) => !run.gone.includes(i))
    if (auto)
      assert.deepEqual(
        run.observed,
        ids.map((i) => (run.gone.includes(i) ? null : run.gone)),
      )
    assert.deepEqual(
      run.bursts.map((b) => b.width),
      auto ? [1, 4, 8, 8, 4, 8, 4, 8, 4, 8] : [1, 4, 8, 8, 4, 8],
    )
    for (const [phase, { width, rows }] of run.bursts.entries()) {
      const active = phase < 4 ? ids : survivors
      assert.deepEqual(
        rows.map((r) => r.id),
        active,
      )
      const head = rows[0].head
      assert.match(head, /^[0-9a-f]{64}$/)
      assert(!seen.has(head))
      seen.add(head)
      for (const r of rows) {
        assert.equal(r.head, head)
        assert.equal(r.verified, width * (active.length - 1))
        integer(r.tx)
        integer(r.rx)
        integer(r.elapsedMs)
        const destinations = active.filter((i) => i !== r.id)
        assert.equal(r.ackMs.length, destinations.length)
        group.sends += width
        group.reads += r.verified
        group.tx += r.tx
        group.rx += r.rx
        if (phase >= 4) group.after += r.verified
        for (const [index, t] of r.ackMs.entries()) {
          integer(t)
          assert(t <= r.elapsedMs)
          if (destinations[index] % 4 !== r.id % 4) group.crossRegion += width
          if (phase === 0)
            (destinations[index] % 4 === r.id % 4
              ? group.same
              : group.far
            ).push(t)
        }
        if (phase === 0) group.single.push(r.elapsedMs)
        if (width === 8)
          (phase < 4 ? group.batch : group.surviving).push(r.elapsedMs)
        if (phase < 4 && width === 8) group.batchTx.push(r.tx)
        if (phase < 4) group.full.push(r.elapsedMs)
      }
    }
  }
  assert(Date.parse(record.finished) >= prior)
  for (const group of Object.values(summary)) {
    for (const [key, x] of Object.entries(group))
      if (Array.isArray(x)) group[key] = distribution(x)
  }
  return summary
}
// The original controllers are retained in commits 7541df3 and 771f86e.
// The autonomous controller is the current checkout.
const historic = {
  24: {
    'lab/regional.cjs':
      'c4d45475ff8db6fe7ed63655266e229e52ba5373e2362872940bdd4366edb32e',
    'lab/regional.mjs':
      '50d995f49f9907fd5b19696a8ea362961a9c94dd34ebda77a7931b2db5ca02c9',
  },
  48: {
    'lab/regional.cjs':
      'fe60636e353d0e575e6df89a49ac8998b059c09200e168ebf1648371da5a1e0f',
    'lab/regional.mjs':
      '3f018fb4e31e034a773f321585979f216151e685782b2a2ee8ad268baac2fabe',
  },
}
export function auditRegional(lock = measuredLock()) {
  const dir = 'results/regional/'
  const summaries = JSON.parse(file(dir + 'summary.json'))
  for (const series of [24, 48, 'autonomous']) {
    const raw = file(dir + series + '.json')
    const record = JSON.parse(raw)
    const expected = summaries[series]
    assert.equal(digest(raw), expected.sha256)
    const { rawSHA256, ...original } = record
    assert.equal(digest(JSON.stringify(original, null, 2) + '\n'), rawSHA256)
    assert.equal(record.n, series === 'autonomous' ? 48 : series)
    assert.equal(record.autonomous === true, series === 'autonomous')
    assert.equal(Object.keys(record.sources).length, 8)
    for (const [path, sha] of Object.entries(record.sources)) {
      assert(
        /^(lab\/regional\.(mjs|cjs)|src\/(direct\.mjs|client\.mjs|pq\.mjs|glue\.mjs|engine\.wasm)|package-lock\.json)$/.test(
          path,
        ),
      )
      const used =
        path === 'package-lock.json' ? lock : historic[series]?.[path]
      assert.equal(used ?? digest(file(path)), sha, path)
    }
    const stats = measure(record)
    assert.deepEqual(stats, expected.metrics)
    console.log(
      series,
      'validated public/private deliveries',
      stats.public.reads,
      stats.private.reads,
    )
  }
}
