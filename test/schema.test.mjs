import { test } from 'node:test'
import assert from 'node:assert/strict'
import { Config } from '../lib/schema.mjs'
import { DEFAULTS, normalizeConfig } from '../lib/config.mjs'

const PLUGIN_DIR = 'C:/Users/tester/.dsh/plugins/dsh-push-privacy-guard'

/** Loader-side fields the plugin keeps live through `.volatile()`. */
const VOLATILE_FIELDS = [
  'enabled',
  'showInSettings',
  'interceptCommit',
  'interceptPush',
  'fullScanOnFirstPush',
  'unresolvedRepo',
  'persistentShellCommits',
  'approvalScope',
  'projectWhitelistFile',
  'projectWhitelistEnabled',
  'trustProjectWhitelist',
  'whitelistOnApprove',
  'requireApprovalOnIncompleteScan',
  'disableRules',
  'extraRules',
  'ignorePaths',
  'whitelistFile',
  'repoStateFile',
  'logFile',
  'maxTotalBytes',
  'maxFileBytes',
  'maxFiles',
  'maxCommits',
  'maxFindings',
  'maxApprovalItems',
  'gitTimeoutMs',
]

/** Plain (remount-on-save) fields. */
const PLAIN_FIELDS = []

test('Config exposes a Schemastery standard schema and validates defaults', () => {
  assert.equal(Config['~standard'].vendor, 'schemastery')
  const result = Config['~standard'].validate({})
  assert.equal(result.issues, undefined)
  const value = key => (result.value[key]?.get ? result.value[key].get() : result.value[key])
  assert.equal(value('enabled'), true)
  assert.equal(value('showInSettings'), false)
  assert.equal(value('fullScanOnFirstPush'), 'ask')
  assert.equal(value('persistentShellCommits'), 'deny')
})

test('Config defaults match the documented DEFAULTS table', () => {
  const parsed = Config({})
  for (const [key, expected] of Object.entries(DEFAULTS)) {
    const actual = parsed[key] && typeof parsed[key].get === 'function' ? parsed[key].get() : parsed[key]
    if (Array.isArray(expected)) {
      assert.deepEqual(actual, expected, `default for ${key}`)
    } else {
      assert.equal(actual, expected, `default for ${key}`)
    }
  }
})

test('the loose schema accepts values the plugin then normalizes', () => {
  // A strict loader schema refused the whole plugin row on one typo, which
  // leaves the profile without a privacy guard. The loader must accept the row
  // and `normalizeConfig` must fall back with a warning instead.
  for (const raw of [{ persistentShellCommits: 'maybe' }, { maxFiles: 0 }, { enabled: 'yes' }]) {
    const checked = Config['~standard'].validate(raw)
    assert.equal(checked.issues, undefined, `the loader must accept ${JSON.stringify(raw)}`)
    const config = normalizeConfig(checked.value, PLUGIN_DIR)
    assert.ok(config.warnings.length > 0, `${JSON.stringify(raw)} must produce a warning`)
  }

  const config = normalizeConfig(Config({ persistentShellCommits: 'maybe', maxFiles: 0, enabled: 'yes' }), PLUGIN_DIR)
  assert.equal(config.persistentShellCommits, DEFAULTS.persistentShellCommits)
  assert.equal(config.maxFiles, DEFAULTS.maxFiles)
  assert.equal(config.enabled, true)
  assert.ok(config.warnings.some(message => message.includes('persistentShellCommits')))
  assert.ok(config.warnings.some(message => message.includes('maxFiles')))
})

test('the schema projection still marks exactly the live fields volatile', () => {
  // The settings/config-form projection is built from `JSON.stringify(Config)`;
  // loose `Schema.any()` fields must keep their `.volatile()` marker.
  const projection = JSON.parse(JSON.stringify(Config))
  const root = projection.refs[projection.uid]
  const isVolatile = key => projection.refs[root.dict[key]]?.meta?.volatile === true
  const fields = Object.keys(root.dict)
  assert.equal(fields.length, 26)
  assert.deepEqual(fields.filter(isVolatile), VOLATILE_FIELDS)
  assert.deepEqual(fields.filter(key => !isVolatile(key)), PLAIN_FIELDS)
  for (const key of [...VOLATILE_FIELDS, ...PLAIN_FIELDS]) {
    assert.equal(typeof projection.refs[root.dict[key]].meta.description, 'string', `${key} keeps its description`)
  }
})

test('volatile fields are live references and normalizeConfig unwraps them', () => {
  const parsed = Config({ enabled: false, maxFiles: 7 })
  assert.equal(typeof parsed.enabled?.get, 'function')
  assert.equal(parsed.enabled.get(), false)
  assert.equal(parsed.maxFiles.get(), 7)

  const config = normalizeConfig(parsed, PLUGIN_DIR)
  assert.equal(config.enabled, false)
  assert.equal(config.maxFiles, 7)
  assert.equal(config.interceptCommit, true)
})
