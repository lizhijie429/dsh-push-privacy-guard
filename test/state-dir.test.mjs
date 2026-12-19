import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { STATE_DIR_NAME, resolveStateDir } from '../lib/state-dir.mjs'

function tempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'push-privacy-guard-state-'))
}

test('the default state directory lives under the DSH home, not the package', () => {
  const dir = resolveStateDir({})
  assert.equal(path.basename(dir), STATE_DIR_NAME)
  assert.equal(path.dirname(dir), path.join(os.homedir(), '.dsh'))
})

test('$DSH_HOME overrides the home and tilde expands', () => {
  const home = tempDir()
  try {
    assert.equal(resolveStateDir({ DSH_HOME: home }), path.join(home, STATE_DIR_NAME))
    assert.equal(resolveStateDir({ DSH_HOME: `~${path.sep}custom-home` }), path.join(os.homedir(), 'custom-home', STATE_DIR_NAME))
    assert.equal(resolveStateDir({ DSH_HOME: '~' }), path.join(os.homedir(), STATE_DIR_NAME))
  } finally {
    fs.rmSync(home, { recursive: true, force: true })
  }
})

test('a blank $DSH_HOME counts as unset and never resolves to the cwd', () => {
  const fallback = path.join(os.homedir(), '.dsh', STATE_DIR_NAME)
  assert.equal(resolveStateDir({ DSH_HOME: '' }), fallback)
  assert.equal(resolveStateDir({ DSH_HOME: '   ' }), fallback)
  assert.equal(resolveStateDir({ DSH_HOME: undefined }), fallback)
})
