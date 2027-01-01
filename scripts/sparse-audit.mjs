// Compute metrics from per-recipient observations, including forwarded bytes.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { size, neighbors, host } from '../lab/grid.mjs'
import { measuredLock } from './measured-lock.mjs'
const file = (p) => readFileSync(new URL('../' + p, import.meta.url))
const sha = (data) => createHash('sha256').update(data).digest('hex')
const sum = (xs) => xs.reduce((a, b) => a + b, 0)
const stats = (xs) => {
  const a = xs.slice().sort((a, b) => a - b)
  const quantile = (p) => a[Math.ceil(p * a.length) - 1]
  return {
    samples: a.length,
    p50: quantile(0.5),
    p95: quantile(0.95),
    max: quantile(1),
  }
}
const hash = (x) => assert.match(x, /^[0-9a-f]{64}$/)
const positive = (x) => assert(Number.isSafeInteger(x) && x > 0)

export function summarize(records) {
  const ids = Array.from({ length: size }, (_, i) => i)
  assert.equal(new Set(ids.map(host)).size, 60)
  const links = new Set(
    ids.flatMap((i) =>
      neighbors(i)
        .filter((j) => j > i)
        .map((j) => {
          assert.notEqual(host(i), host(j))
          return i + '-' + j
        }),
    ),
  )
  assert.equal(links.size, 1200)
  const rosters = new Set(),
    heads = new Set()
  const summary = {}
  for (const mode of ['public', 'private']) {
    const runs = records.flatMap((d) =>
      d.results.filter((r) => r.mode === mode),
    )
    assert.deepEqual(
      runs.map((x) => x.round),
      [1, 2, 3, 4, 5],
    )
    let delivered = 0,
      copies = 0,
      sent = 0,
      retries = 0
    const series = {}
    for (const r of runs) {
      hash(r.roster)
      assert(!rosters.has(r.roster))
      rosters.add(r.roster)
      assert(Date.parse(r.started) < Date.parse(r.done))
      positive(r.connectMs)
      positive(r.joinMs)
      let passed = 0,
        retry = 0,
        expected = 120
      const failures = new Set()

      for (const a of r.attempts) {
        positive(a.ms)
        positive(a.count)
        assert([0, 1, 2].includes(a.retry))
        assert.equal(a.retry, retry)
        assert.equal(a.count, expected)
        const next = new Set()

        for (const [i, j, left, right] of a.failed) {
          const link = i + '-' + j
          assert(links.has(link))
          if (retry) assert(failures.has(link))
          assert(!next.has(link))
          next.add(link)
          assert(left !== 'ok' || right !== 'ok')
        }
        failures.clear()
        for (const x of next) failures.add(x)
        retry = next.size ? retry + 1 : 0
        expected = next.size || 120
        passed += a.count - a.failed.length
        retries += a.failed.length
      }
      assert.equal(retry, 0)
      assert.equal(passed, 1200)
      assert.deepEqual(
        r.bursts.map((b) => [b.count, b.width]),
        r.round === 1
          ? [
              [1, 1],
              [1, 8],
              [8, 1],
            ]
          : [
              [1, 1],
              [1, 8],
            ],
      )
      for (const b of r.bursts) {
        hash(b.head)
        assert(!heads.has(b.head))
        heads.add(b.head)
        assert.equal(b.rows.length, 300)
        const key = b.count + 'x' + b.width
        const group = (series[key] ??= [])
        sent += 300 * b.count * b.width
        for (const x of b.rows) {
          for (const k of [
            'applied',
            'repeats',
            'tx',
            'rx',
            'ms',
            'networkMs',
            'packetBytes',
          ])
            positive(x[k])
          assert(x.networkMs <= x.ms)
          assert.equal(x.applied, 299 * b.count * b.width)
          assert.equal(x.repeats, 9 * b.count)
          delivered += x.applied
          copies += x.repeats
          group.push(x)
        }
      }
    }
    const metrics = {}
    for (const [key, rows] of Object.entries(series)) {
      metrics[key] = {}
      for (const k of ['ms', 'networkMs', 'tx', 'rx', 'packetBytes'])
        metrics[key][k] = stats(rows.map((x) => x[k]))
    }
    const total = (k, field) =>
      sum(series[k].slice(0, 300).map((x) => x[field]))
    const reduction = {}
    for (const field of ['tx', 'rx', 'packetBytes'])
      reduction[field] = Number(
        ((1 - total('1x8', field) / total('8x1', field)) * 100).toFixed(2),
      )
    summary[mode] = {
      sent,
      delivered,
      copies,
      retries,
      connect: stats(runs.map((r) => r.connectMs)),
      membership: stats(runs.map((r) => r.joinMs)),
      metrics,
      reduction,
    }
  }
  return summary
}
// Only run-1 used the kept lockfile. New runs use the current one.
export const sourceDigest = (run, path, lock) =>
  run === 'run-1.json' && path === 'package-lock.json' ? lock : sha(file(path))
export function auditSparse(lock = measuredLock()) {
  const root = 'results/sparse/'
  const summary = JSON.parse(file(root + 'summary.json'))
  const incomplete = file(root + 'incomplete.json')
  assert.equal(sha(incomplete), summary.incomplete)
  const stopped = JSON.parse(incomplete)
  assert.equal(stopped.phase, 'failed')
  assert.equal(stopped.failure.phase, 'links')
  assert.equal(stopped.results.length, 2)
  assert.equal(stopped.results[1].bursts.length, 0)
  const setup = file(root + 'setup-stop.json')
  assert.equal(sha(setup), summary.setupStop)
  const partial = JSON.parse(setup)
  assert.equal(partial.phase, 'failed')
  assert.equal(partial.failure.phase, 'links')
  assert.equal(partial.results.length, 9)
  assert.equal(partial.results[8].bursts.length, 0)
  for (const r of partial.results.slice(0, 8)) assert(r.done)
  for (const d of [stopped, partial])
    assert.equal(
      lock,
      d.sources['package-lock.json'],
      'package-lock.json of a stopped run',
    )
  const records = summary.files.map(({ name, digest }) => {
    assert.match(name, /^run-[0-9]+\.json$/)
    const raw = file(root + name)
    assert.equal(sha(raw), digest)
    const d = JSON.parse(raw)
    assert.equal(d.version, 1)
    assert.equal(d.rounds, 5)
    assert.equal(d.kind, 'both')
    assert.equal(d.browser, '159.0.8154.6')
    hash(d.script)
    assert.equal(d.n, 300)
    assert.equal(d.machines, 60)
    assert.equal(d.remote, true)
    assert.equal(d.blocked, 0)
    assert.equal(d.phase, 'passed')
    assert.equal(d.failure, undefined)
    assert.equal(d.problem, undefined)
    assert(Date.parse(d.finished) > Date.parse(d.started))
    assert.equal(d.results.length, d.rounds * (d.kind === 'both' ? 2 : 1))
    assert.deepEqual(
      Object.keys(d.sources).sort(),
      [
        'lab/grid.mjs',
        'lab/sparse.cjs',
        'lab/sparse.mjs',
        'src/wave-batch.mjs',
        'src/direct.mjs',
        'src/client.mjs',
        'src/pq.mjs',
        'src/glue.mjs',
        'src/engine.wasm',
        'package-lock.json',
      ].sort(),
    )
    for (const [path, hash] of Object.entries(d.sources))
      assert.equal(sourceDigest(name, path, lock), hash, path)
    return d
  })
  const metrics = summarize(records)
  assert.deepEqual(metrics, summary.metrics)
  assert(metrics.private.reduction.tx > 0)
  console.log(
    'Verified 300-peer rounds, public and private deliveries:',
    metrics.public.delivered,
    metrics.private.delivered,
  )
}
