import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { apply, Config, inject, name } from '../index.mjs'

test('the module exports the Cordis metadata and a schema', () => {
  assert.equal(name, 'push-privacy-guard')
  assert.deepEqual(inject, ['tools'])
  assert.equal(Config['~standard'].vendor, 'schemastery')
})

test('a volatile config update refreshes the running snapshot without remounting', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'privacy-guard-index-'))
  const listeners = new Map()
  const effects = []
  const ctx = {
    on(event, listener) {
      const list = listeners.get(event) ?? []
      list.push(listener)
      listeners.set(event, list)
      return () => {}
    },
    effect(callback) {
      const disposer = callback()
      effects.push(disposer)
      return () => {}
    },
    get() {
      return undefined
    },
    logger: { warn() {} },
  }

  const enabled = {
    value: true,
    get() {
      return this.value
    },
  }
  const logFile = path.join(dir, 'guard.log')
  apply(ctx, {
    enabled,
    logFile,
    whitelistFile: path.join(dir, 'whitelist.json'),
    repoStateFile: path.join(dir, 'repos.json'),
    disableRules: [],
    extraRules: [],
    ignorePaths: [],
  })

  assert.ok(listeners.has('tools/pre-execute'), 'pre-execute handler registered')
  assert.ok(listeners.has('tools/post-execute'), 'post-execute cwd observer registered')
  assert.ok(listeners.has('loader/volatile-update'), 'volatile config listener registered')

  enabled.value = false
  for (const listener of listeners.get('loader/volatile-update')) listener({ paths: ['enabled'] })
  const log = fs.readFileSync(logFile, 'utf8')
  assert.match(log, /plugin\.mounted/)
  assert.match(log, /config\.volatile-update enabled=false/)

  for (const disposer of effects) {
    if (typeof disposer === 'function') disposer()
  }
  fs.rmSync(dir, { recursive: true, force: true })
})

/**
 * Compare two semantic versions, including prerelease ordering.
 *
 * The plugin declares no runtime dependency, so this keeps the manifest check
 * self-contained instead of importing a semver implementation.
 *
 * @param {string} left - version to compare.
 * @param {string} right - version to compare against.
 * @returns {number} negative, zero, or positive as left sorts before, with, or after right.
 */
function compareVersions(left, right) {
  const parse = value => {
    const [core, prerelease = ''] = String(value).trim().split('-')
    return {
      parts: core.split('.').map(part => Number.parseInt(part, 10)),
      identifiers: prerelease === '' ? [] : prerelease.split('.'),
    }
  }
  const a = parse(left)
  const b = parse(right)
  for (let index = 0; index < 3; index += 1) {
    const difference = (a.parts[index] ?? 0) - (b.parts[index] ?? 0)
    if (difference !== 0) return difference > 0 ? 1 : -1
  }
  // A release outranks any prerelease of the same core version.
  if (a.identifiers.length === 0 && b.identifiers.length > 0) return 1
  if (b.identifiers.length === 0 && a.identifiers.length > 0) return -1
  for (let index = 0; index < Math.max(a.identifiers.length, b.identifiers.length); index += 1) {
    const leftId = a.identifiers[index]
    const rightId = b.identifiers[index]
    if (leftId === undefined) return -1
    if (rightId === undefined) return 1
    const leftIsNumber = /^\d+$/.test(leftId)
    const rightIsNumber = /^\d+$/.test(rightId)
    if (leftIsNumber && rightIsNumber) {
      const difference = Number(leftId) - Number(rightId)
      if (difference !== 0) return difference > 0 ? 1 : -1
      continue
    }
    if (leftIsNumber !== rightIsNumber) return leftIsNumber ? -1 : 1
    if (leftId !== rightId) return leftId > rightId ? 1 : -1
  }
  return 0
}

/** Expand the caret form the way npm does: `^0.3.0-rc.5` = `>=0.3.0-rc.5 <0.4.0-0`. */
function expandComparator(comparator) {
  const match = /^\^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/.exec(comparator)
  if (match === null) return [comparator]
  const major = Number(match[1])
  const minor = Number(match[2])
  const patch = Number(match[3])
  const lower = `${major}.${minor}.${patch}${match[4] === undefined ? '' : `-${match[4]}`}`
  if (major > 0) return [`>=${lower}`, `<${major + 1}.0.0-0`]
  if (minor > 0) return [`>=${lower}`, `<0.${minor + 1}.0-0`]
  return [`>=${lower}`, `<0.0.${patch + 1}-0`]
}

/** Evaluate the `^` / `>=lower <upper` range shape `engines.dsh` declares. */
function satisfiesRange(range, version) {
  return String(range)
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .flatMap(expandComparator)
    .every(comparator => {
      const match = /^(>=|<=|>|<|=)?(.+)$/.exec(comparator)
      const bound = compareVersions(version, match[2])
      switch (match[1] ?? '=') {
        case '>=':
          return bound >= 0
        case '>':
          return bound > 0
        case '<=':
          return bound <= 0
        case '<':
          return bound < 0
        default:
          return bound === 0
      }
    })
}

test('engines.dsh covers the verified DSH 0.3 and 0.4 baselines only', () => {
  const manifest = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
  const range = manifest.engines.dsh
  assert.equal(range, '^0.3.0-rc.5 || ^0.4.0-rc.1')
  assert.equal(manifest.engines.node, '>=24.9')
  // DSH evaluates this range with semver's `includePrerelease`, so a prerelease
  // inside the range is a genuinely supported version.
  const satisfiesUnion = version => range.split('||').some(part => satisfiesRange(part.trim(), version))
  for (const supported of ['0.3.0-rc.5', '0.3.0', '0.3.1-rc.1', '0.3.9', '0.4.0-rc.1', '0.4.0', '0.4.9']) {
    assert.equal(satisfiesUnion(supported), true, `${supported} must be a supported DSH version`)
  }
  for (const refused of ['0.2.2', '0.2.2-rc.1', '0.3.0-rc.3', '0.3.0-rc.4', '0.5.0-rc.1', '0.5.0']) {
    assert.equal(satisfiesUnion(refused), false, `${refused} must be refused until it is verified`)
  }
})


test('a volatile logFile update switches the live logger without remounting', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'privacy-live-log-'))
  const first = path.join(dir, 'first.log')
  const second = path.join(dir, 'nested', 'second.log')
  const listeners = new Map()
  const effects = []
  const ctx = {
    on(event, listener) {
      const list = listeners.get(event) ?? []
      list.push(listener)
      listeners.set(event, list)
      return () => {}
    },
    effect(callback) {
      effects.push(callback())
      return () => {}
    },
    get() {
      return undefined
    },
    logger: { warn() {} },
  }
  const logFile = { value: first, get() { return this.value } }
  apply(ctx, {
    enabled: true,
    logFile,
    whitelistFile: path.join(dir, 'whitelist.json'),
    repoStateFile: path.join(dir, 'repos.json'),
    disableRules: [],
    extraRules: [],
    ignorePaths: [],
  })
  assert.match(fs.readFileSync(first, 'utf8'), /plugin\.mounted/)

  logFile.value = second
  for (const listener of listeners.get('loader/volatile-update')) listener({ paths: ['logFile'] })
  assert.equal(fs.existsSync(second), true, 'the new log destination is created immediately')
  assert.match(fs.readFileSync(second, 'utf8'), /config\.volatile-update/)
  assert.equal(fs.readFileSync(first, 'utf8').includes('config.volatile-update'), false)

  for (const disposer of effects) if (typeof disposer === 'function') disposer()
  fs.rmSync(dir, { recursive: true, force: true })
})
