import { test, after } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { DEFAULTS, normalizeConfig } from '../lib/config.mjs'
import { addApproved, loadWhitelist } from '../lib/whitelist.mjs'
import { rememberPending } from '../lib/scopes.mjs'
import {
  CONFIG_FIELDS,
  buildStatus,
  createApiHandler,
} from '../lib/settings-api.mjs'

const ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'privacy-settings-'))
after(() => {
  try {
    fs.rmSync(ROOT, { recursive: true, force: true })
  } catch {
    /* best effort */
  }
})

/** Header the in-app settings page sends with every request. */
const CLIENT = { 'x-privacy-guard': '1' }
const finding = (identity = 'abcabcabcabcabca') => ({
  identity,
  ruleId: 'openai-key',
  label: 'OpenAI API Key',
  masked: 'sk-a****4',
  file: 'src/config.ts',
})

function makeConfig() {
  const dir = fs.mkdtempSync(path.join(ROOT, 'case-'))
  return normalizeConfig(
    {
      whitelistFile: path.join(dir, 'state', 'whitelist.json'),
      repoStateFile: path.join(dir, 'state', 'repos.json'),
      logFile: path.join(dir, 'state', 'guard.log'),
    },
    path.join(dir, 'plugin'),
  )
}

function makeCtx(edits = [], { authenticated = true, inherited = {}, current = {} } = {}) {
  const ctx = {
    get(name) {
      if (name === 'configEditor') {
        return {
          edit: async (entry, change) => {
            const next = change(ctx.current, ctx.inherited)
            ctx.current = next
            edits.push({ entry, next })
          },
        }
      }
      if (name === 'webServer') return { protocol: 'http:' }
      if (name === 'connection') {
        return {
          admit: () => (authenticated ? { peer: { id: 'test-peer' } } : { rejection: 401 }),
        }
      }
      return undefined
    },
    fiber: { entry: { id: 'push-privacy-guard' } },
    current,
    inherited: { ...inherited },
  }
  return ctx
}

function invoke(handler, { method = 'GET', url = '/privacy-guard/api', headers = CLIENT, body = undefined } = {}, peer = undefined) {
  return new Promise((resolve, reject) => {
    const req = new EventEmitter()
    req.method = method
    req.url = url
    req.headers = { ...headers }
    let status = 0
    const responseHeaders = {}
    let payload = ''
    const res = {
      writeHead(code, values) {
        status = code
        Object.assign(responseHeaders, values)
      },
      end(data) {
        if (data !== undefined) payload += Buffer.isBuffer(data) ? data.toString('utf8') : String(data)
        let parsed
        try {
          parsed = JSON.parse(payload)
        } catch {
          parsed = undefined
        }
        resolve({ status, headers: responseHeaders, body: payload, json: parsed })
      },
    }
    Promise.resolve(handler(req, res, peer)).catch(reject)
    setImmediate(() => {
      if (body !== undefined) req.emit('data', Buffer.from(JSON.stringify(body)))
      req.emit('end')
    })
  })
}

test('the settings API returns masked status, config fields and pending items only with the client header', async () => {
  const config = makeConfig()
  await addApproved(config.whitelistFile, [finding()])
  rememberPending('settings-session', [finding('defdefdefdefdefd')])
  const ctx = makeCtx()
  const handler = createApiHandler({ ctx, config, rules: [] })

  const denied = await invoke(handler, { headers: {} })
  assert.equal(denied.status, 403)
  assert.equal(denied.json.error, 'missing client header')

  const crossOrigin = await invoke(handler, {
    headers: { ...CLIENT, origin: 'https://evil.example', host: '127.0.0.1:1234' },
  })
  assert.equal(crossOrigin.status, 403)

  const ok = await invoke(handler)
  assert.equal(ok.status, 200)
  assert.equal(ok.json.ok, true)
  assert.equal(ok.json.global.entries.length, 1)
  assert.equal(ok.json.pending.length, 1)
  assert.ok(ok.json.fields.some(field => field.key === 'approvalScope'))
  assert.equal(ok.json.fields.length, CONFIG_FIELDS.length)
  const fieldKeys = ok.json.fields.map(field => field.key).sort()
  assert.equal(new Set(fieldKeys).size, Object.keys(DEFAULTS).length)
  assert.deepEqual(fieldKeys, Object.keys(DEFAULTS).sort(), 'every runtime config field is editable')
  assert.match(ok.json.version, /^\d+\.\d+\.\d+/)
})

test('the settings API saves declared live fields, including advanced lists and JSON', async () => {
  const config = makeConfig()
  const edits = []
  const ctx = makeCtx(edits, { inherited: { ...config } })
  const handler = createApiHandler({ ctx, config, rules: [] })
  const saved = await invoke(handler, {
    method: 'POST',
    body: {
      action: 'save-config',
      base: { ...config },
      values: {
        enabled: false,
        approvalScope: 'project',
        maxApprovalItems: 25,
        disableRules: ['email'],
        ignorePaths: ['**/dist/**'],
        extraRules: [{ id: 'custom-x', label: 'Custom X', pattern: 'XYZ' }],
        whitelistFile: '',
        logFile: '',
        maxTotalBytes: 4096,
      },
    },
  })
  assert.equal(saved.status, 200)
  assert.equal(saved.json.ok, true)
  assert.deepEqual(edits[0].next, {
    enabled: false,
    approvalScope: 'project',
    maxApprovalItems: 25,
    disableRules: ['email'],
    ignorePaths: ['**/dist/**'],
    extraRules: [{
      id: 'custom-x',
      label: 'Custom X',
      pattern: 'XYZ',
      flags: '',
      severity: 'high',
      mask: 'secret',
      capture: undefined,
      custom: true,
    }],
    whitelistFile: '',
    logFile: '',
    maxTotalBytes: 4096,
  })
  const invalid = await invoke(handler, {
    method: 'POST',
    body: { action: 'save-config', values: { approvalScope: 'nope' } },
  })
  assert.equal(invalid.status, 400)

  const unknown = await invoke(handler, {
    method: 'POST',
    body: { action: 'save-config', values: { unknownField: true } },
  })
  assert.equal(unknown.status, 400)
})

test('advanced config validation rejects malformed JSON, non-arrays and bad numbers', async () => {
  const handler = createApiHandler({ ctx: makeCtx(), config: makeConfig(), rules: [] })
  for (const values of [
    { extraRules: '{' },
    { extraRules: {} },
    { extraRules: [{ id: 'x' }] },
    { ignorePaths: [42] },
    { maxFiles: 0 },
  ]) {
    const result = await invoke(handler, { method: 'POST', body: { action: 'save-config', values } })
    assert.equal(result.status, 400, JSON.stringify(values))
    assert.equal(result.json.ok, false)
  }
})
test('the settings API refuses a save built on a stale revision', async () => {
  const config = makeConfig()
  const edits = []
  const ctx = makeCtx(edits, { inherited: { ...config } })
  const handler = createApiHandler({ ctx, config, rules: [] })

  // The page reads a revision, then saves based on exactly that revision.
  const status = await invoke(handler)
  const base = {}
  for (const field of status.json.fields) base[field.key] = field.value
  const saved = await invoke(handler, {
    method: 'POST',
    body: { action: 'save-config', values: { enabled: false }, base },
  })
  assert.equal(saved.status, 200)
  assert.equal(edits.length, 1)

  // Another writer changed the profile between the read and the save.
  config.approvalScope = 'project'
  ctx.current.approvalScope = 'project'
  const refreshedBase = { ...base, enabled: false }
  const stale = await invoke(handler, {
    method: 'POST',
    body: { action: 'save-config', values: { enabled: true }, base: refreshedBase },
  })
  assert.equal(stale.status, 409)
  assert.equal(stale.json.ok, false)
  assert.equal(stale.json.error, 'conflict')
  assert.deepEqual(stale.json.fields, ['approvalScope'])
  assert.equal(stale.json.values.approvalScope, 'project')
  assert.equal(edits.length, 1, 'a conflicting save must not write anything')
})

test('conflicts compare numbers and booleans across form and config types', async () => {
  const { findConfigConflicts, liveConfigValues } = await import('../lib/settings-api.mjs')
  const config = makeConfig()
  const base = liveConfigValues(config)
  // The page posts inputs as strings; that is not a conflict.
  base.maxApprovalItems = String(base.maxApprovalItems)
  base.gitTimeoutMs = String(base.gitTimeoutMs)
  assert.deepEqual(findConfigConflicts(config, base), [])
  base.enabled = false
  assert.deepEqual(findConfigConflicts(config, base).map(field => field.key), ['enabled'])
  assert.deepEqual(findConfigConflicts(config, undefined), [], 'an old client without base keeps working')
})

test('reset-config writes the inherited config back through the editor', async () => {
  const config = makeConfig()
  const edits = []
  const inherited = { enabled: false, approvalScope: 'project' }
  const handler = createApiHandler({ ctx: makeCtx(edits, { inherited }), config, rules: [] })
  const result = await invoke(handler, { method: 'POST', body: { action: 'reset-config' } })
  assert.equal(result.status, 200)
  assert.equal(result.json.ok, true)
  assert.deepEqual(edits[0].next, inherited)
  assert.equal(edits[0].entry.id, 'push-privacy-guard')

  // A host whose profile exposes no ConfigEditor: the page must say so instead
  // of pretending the reset worked.
  const unsupported = createApiHandler({
    ctx: {
      get(name) {
        if (name === 'webServer') return { protocol: 'http:' }
        if (name === 'connection') return { admit: () => ({ peer: { id: 'test-peer' } }) }
        return undefined
      },
    },
    config,
    rules: [],
  })
  const failed = await invoke(unsupported, { method: 'POST', body: { action: 'reset-config' } })
  assert.equal(failed.status, 501)
})

test('the settings API allows only pending items and projects must resolve to a real repository', async () => {
  const config = makeConfig()
  rememberPending('settings-session', [finding('aaaabbbbccccdddd')])
  const handler = createApiHandler({ ctx: makeCtx(), config, rules: [] })

  const unknown = await invoke(handler, {
    method: 'POST',
    body: { action: 'allow', scope: 'global', target: 'ffffffffffffffff' },
  })
  assert.equal(unknown.status, 400)

  const allowed = await invoke(handler, {
    method: 'POST',
    body: { action: 'allow', scope: 'global', target: 'aaaabbbbccccdddd' },
  })
  assert.equal(allowed.status, 200)
  assert.equal(loadWhitelist(config.whitelistFile).entries.length, 1)

  const repo = path.join(ROOT, 'repo-api')
  fs.mkdirSync(repo, { recursive: true })
  execFileSync('git', ['init'], { cwd: repo, stdio: 'ignore' })
  fs.mkdirSync(path.join(repo, '.dsh'), { recursive: true })
  fs.writeFileSync(
    path.join(repo, '.dsh/privacy-guard-whitelist.json'),
    JSON.stringify({ version: 1, entries: [{ id: '1234123412341234', rule: 'email', masked: 'a***@b.c', allowed: true }] }),
  )
  const status = await invoke(handler, {
    url: `/privacy-guard/api?cwd=${encodeURIComponent(repo)}`,
  })
  assert.equal(status.status, 200)
  assert.equal(status.json.project.entries.length, 1)

  const clear = await invoke(handler, {
    method: 'POST',
    body: { action: 'clear', scope: 'project', cwd: repo },
  })
  assert.equal(clear.status, 200)
  assert.equal(JSON.parse(fs.readFileSync(path.join(repo, '.dsh/privacy-guard-whitelist.json'), 'utf8')).entries.length, 0)

  const bad = await invoke(handler, {
    method: 'POST',
    body: { action: 'allow', scope: 'project', target: 'aaaabbbbccccdddd', cwd: path.join(ROOT, 'missing') },
  })
  assert.equal(bad.status, 400)
})

test('buildStatus does not require a repository and reports config warnings', async () => {
  const config = makeConfig()
  const status = await buildStatus({ ctx: makeCtx(), config, rules: [], cwd: '' })
  assert.equal(status.project, null)
  assert.equal(status.repoState.error, '未填写仓库路径')
  assert.equal(status.config.approvalScope, 'global')
})

test('the package ships display metadata and falls back to its packaged README', async () => {
  const root = new URL('../', import.meta.url)
  const manifest = JSON.parse(fs.readFileSync(new URL('package.json', root), 'utf8'))
  assert.ok(manifest.files.includes('README.md'), 'README.md must be packaged for the plugin detail fallback')
  for (const name of ['en', 'zh']) {
    const locale = JSON.parse(fs.readFileSync(new URL(`locale/${name}.json`, root), 'utf8'))
    assert.equal(typeof locale.meta.title, 'string')
    assert.equal(typeof locale.meta.description, 'string')
    assert.equal(locale.meta.detail, undefined, `${name} must omit meta.detail so DSH renders README.md`)
  }
  const readme = fs.readFileSync(new URL('README.md', root), 'utf8')
  for (const [title, repo] of [
    ['DSH 任务通知', 'dsh-task-notifier'],
    ['临时文件', 'dsh-root-temp-guard'],
    ['运行时门禁', 'dsh-plugin-runtime-gate'],
  ]) {
    assert.ok(readme.includes(`- [${title}](https://github.com/lizhijie429/${repo})`), `README.md must link ${title}`)
  }
})

test('the package ships an in-app React settings section, not a host-served page', async () => {
  const manifest = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
  assert.equal(manifest.exports['./client'], './client.js')
  assert.ok(manifest.files.includes('client.js'))
  assert.equal(manifest.dsh.client.platform, 'web')
  assert.equal(manifest.dsh.client.immediately, true)
  assert.ok(manifest.dsh.client.inject.includes('@deepseek-ai/dsh-client-ui-settings'))
  assert.ok(manifest.dsh.client.inject.includes('@deepseek-ai/dsh-client-ui-primitives'))
  // The page calls ctx.locale.bind/register; the client module table must order
  // the locale package before this entry.
  assert.ok(manifest.dsh.client.inject.includes('@deepseek-ai/dsh-client-locale'))
  const client = fs.readFileSync(new URL('../client.js', import.meta.url), 'utf8')
  assert.match(client, /__ModuleLoader__\.load/)
  assert.match(client, /settings\.section/)
  assert.match(client, /privacy-guard\/api/)
  // The DSH UI guidelines require a slot component: an iframe would not inherit
  // the host theme, light/dark switching or the client locale.
  assert.doesNotMatch(client, /<iframe/)
  assert.doesNotMatch(client, /'iframe'/)
  assert.doesNotMatch(client, /privacy-guard\/settings/)
  assert.equal(fs.existsSync(new URL('../lib/settings-page.mjs', import.meta.url)), false)
})

test('loopback classification accepts 127/8, ::1 and IPv4-mapped forms', async () => {
  const { isLoopbackHost } = await import('../lib/settings-api.mjs')
  const loopback = [
    '127.0.0.1',
    '127.1.2.3',
    '127.0.0.1%lo',
    '[::1]',
    '::1',
    '0:0:0:0:0:0:0:1',
    '::1%lo',
    '::ffff:127.0.0.1',
    '::FFFF:7F00:1',
    '::0.0.0.1',
    'localhost',
  ]
  for (const host of loopback) assert.equal(isLoopbackHost(host), true, `${host} must classify as loopback`)
  const remote = [
    '',
    '0.0.0.0',
    '::',
    '::2',
    '::127.0.0.1',
    '::ffff:192.168.1.1',
    '192.168.1.10',
    '10.0.0.1',
    'example.com',
    'fe80::1%eth0',
  ]
  for (const host of remote) assert.equal(isLoopbackHost(host), false, `${host} must not classify as loopback`)
})

test('routes register only on a loopback web server', async () => {
  const routes = []
  const makeRouteCtx = (host) => ({
    get: () => undefined,
    inject(_names, callback) {
      callback({
        webServer: {
          host,
          register(route) {
            routes.push(route)
            return () => {}
          },
        },
        connection: { admit: () => ({ peer: { id: 'route-test' } }) },
        effect(fn) { fn() },
      })
    },
  })
  const { registerSettingsWeb } = await import('../lib/settings-api.mjs')
  registerSettingsWeb(makeRouteCtx('127.0.0.1'), { config: makeConfig(), rules: [], log: () => {} })
  assert.deepEqual(routes.map(route => route.path), ['/privacy-guard/api'])
  assert.ok(routes.every(route => route.auth === 'required'), 'settings routes must require Host authentication')
  routes.length = 0
  registerSettingsWeb(makeRouteCtx('::ffff:127.0.0.1'), { config: makeConfig(), rules: [], log: () => {} })
  assert.deepEqual(routes.map(route => route.path), ['/privacy-guard/api'])
  routes.length = 0
  registerSettingsWeb(makeRouteCtx('0.0.0.0'), { config: makeConfig(), rules: [], log: () => {} })
  assert.equal(routes.length, 0)
})

test('the settings API rejects requests that lack Host connection authentication', async () => {
  const config = makeConfig()
  const unauthenticated = makeCtx([], { authenticated: false })
  const handler = createApiHandler({ ctx: unauthenticated, config, rules: [] })
  const api = await invoke(handler)
  assert.equal(api.status, 401)

  const noConnection = makeCtx([], { authenticated: true })
  noConnection.get = name => (name === 'webServer' ? { protocol: 'http:' } : undefined)
  const noConnectionApi = createApiHandler({ ctx: noConnection, config, rules: [] })
  assert.equal((await invoke(noConnectionApi)).status, 401)
})

test('the settings API trusts the Peer the web server already admitted', async () => {
  const config = makeConfig()
  const peer = { principal: { kind: 'owner' } }
  // A host that passes a Peer needs no connection service: DSH 0.3 verified the
  // credential before invoking the route handler.
  const ctx = { get: () => undefined }
  const api = createApiHandler({ ctx, config, rules: [] })

  const missingHeader = await invoke(api, { headers: {} }, peer)
  assert.equal(missingHeader.status, 403, 'the in-app client header still gates reads')

  const crossOrigin = await invoke(
    api,
    { headers: { ...CLIENT, origin: 'https://evil.example', host: '127.0.0.1:1234' } },
    peer,
  )
  assert.equal(crossOrigin.status, 403, 'a cross-origin caller is still refused')

  const ok = await invoke(api, {}, peer)
  assert.equal(ok.status, 200)
  assert.equal(ok.json.ok, true)

  // A trailing argument that is not a Peer must not authorize anything.
  const notAPeer = await invoke(api, {}, () => {})
  assert.equal(notAPeer.status, 401)
})
