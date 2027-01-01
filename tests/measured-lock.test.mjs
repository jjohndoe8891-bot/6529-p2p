import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { measuredLock } from '../scripts/measured-lock.mjs'
import { auditRegional } from '../scripts/regional-audit.mjs'
import { auditSparse, sourceDigest } from '../scripts/sparse-audit.mjs'

const kept = new URL('../results/measured-package-lock.json', import.meta.url)
const records = [
  'regional/24.json',
  'regional/48.json',
  'regional/autonomous.json',
  'sparse/run-1.json',
  'sparse/incomplete.json',
  'sparse/setup-stop.json',
]

test('The kept lockfile is the one all six recorded runs used', () => {
  for (const name of records) {
    const url = new URL('../results/' + name, import.meta.url)
    const { sources } = JSON.parse(readFileSync(url))
    assert.equal(measuredLock(), sources['package-lock.json'], name)
  }
  auditRegional()
  auditSparse()
})

test('A missing or altered historical lockfile fails both audits', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'measured-lock-'))
  t.after(() => rmSync(dir, { recursive: true }))
  const root = pathToFileURL(dir + '/')
  const copy = join(dir, 'results', 'measured-package-lock.json')
  mkdirSync(join(dir, 'results'))
  for (const audit of [auditRegional, auditSparse])
    assert.throws(() => audit(measuredLock(root)), { code: 'ENOENT' })

  copyFileSync(kept, copy)
  for (const audit of [auditRegional, auditSparse]) audit(measuredLock(root))

  writeFileSync(copy, readFileSync(kept, 'utf8').replace('3.8.3', '3.8.4'))
  assert.throws(() => auditRegional(measuredLock(root)), {
    code: 'ERR_ASSERTION',
    message: /^package-lock\.json(?! of)/,
  })
  // The sparse audit checks the two stopped runs before run-1.
  assert.throws(() => auditSparse(measuredLock(root)), {
    code: 'ERR_ASSERTION',
    message: /^package-lock\.json of a stopped run/,
  })
})

test('Only run-1 is held to the kept lockfile, later runs to the current one', () => {
  const current = createHash('sha256')
    .update(readFileSync(new URL('../package-lock.json', import.meta.url)))
    .digest('hex')
  const digest = (run, path) => sourceDigest(run, path, 'kept')
  assert.equal(digest('run-1.json', 'package-lock.json'), 'kept')
  assert.equal(digest('run-2.json', 'package-lock.json'), current)
  assert.notEqual(digest('run-1.json', 'lab/grid.mjs'), 'kept')
})
