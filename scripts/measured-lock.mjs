// The package-lock.json used for the recorded runs in results/regional and
// results/sparse, kept byte for byte from commit eb2e8a0. Dependency updates
// change the current lockfile, not what these runs measured.
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'

export const measuredLock = (root = new URL('../', import.meta.url)) =>
  createHash('sha256')
    .update(readFileSync(new URL('results/measured-package-lock.json', root)))
    .digest('hex')
