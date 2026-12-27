import { after, test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { normalizeConfig } from '../lib/config.mjs'
import { createFallbackGuard, createGuard, isPersistentShellCall } from '../lib/guard.mjs'
import { identityOf } from '../lib/rules.mjs'
import { compileRules } from '../lib/rules.mjs'
import { addApproved, loadWhitelist } from '../lib/whitelist.mjs'
import { isInitialized, loadRepoState } from '../lib/repo-state.mjs'

/** Mode (`full` / `diff`) recorded for one repository root. */
function recordedMode(file, root) {
  const state = loadRepoState(file)
  const record = Object.values(state.repos).find(item => item.root === path.resolve(root))
  return record?.mode
}

const ROOT = fs.mkdtempSync(path.join(import.meta.dirname, '.test-tmp-guard-'))
after(() => {
  try {
    fs.rmSync(ROOT, { recursive: true, force: true })
  } catch {
    /* best effort */
  }
})
const PLUGIN_DIR = path.join(ROOT, 'plugin')
const SECRET = 'sk-' + 'A1b2C3d4E5f6G7h8I9j0K1l2'.slice(0, 24)
const HEAD = 'a'.repeat(40)
const PARENT = 'b'.repeat(40)

function makeConfig(overrides = {}) {
  const caseDir = fs.mkdtempSync(path.join(ROOT, 'case-'))
  return normalizeConfig(
    {
      whitelistFile: path.join(caseDir, 'state', 'whitelist.json'),
      repoStateFile: path.join(caseDir, 'state', 'repos.json'),
      logFile: path.join(caseDir, 'state', 'guard.log'),
      ...overrides,
    },
    path.join(caseDir, 'plugin'),
  )
}

const rules = compileRules(makeConfig())

function fakeGit(handlers) {
  const calls = []
  const run = async args => {
    calls.push(args)
    for (const { match, result } of handlers) {
      if (match(args)) return typeof result === 'function' ? result(args) : result
    }
    return { ok: false, code: 1, stdout: '', stderr: `unmocked: git ${args.join(' ')}` }
  }
  run.calls = calls
  return run
}
const ok = (stdout = '') => ({ ok: true, code: 0, stdout, stderr: '' })
const contains = (...parts) => args => parts.every(part => args.includes(part))

function patchFor(file, newLine, lines) {
  return [
    `diff --git a/${file} b/${file}`,
    `--- a/${file}`,
    `+++ b/${file}`,
    `@@ -1,0 +${newLine},${lines.length} @@`,
    ...lines.map(line => `+${line}`),
    '',
  ].join('\n')
}

function commitRunner({ diff = '' } = {}) {
  return fakeGit([
    { match: contains('rev-parse', '--show-toplevel'), result: ok('D:/repo\n') },
    { match: args => args[0] === 'rev-parse' && args.includes('--verify'), result: ok(`${HEAD}\n`) },
    { match: args => args[0] === 'diff', result: ok(diff) },
  ])
}

function pushRunner({ diff = '', messages = '', lsTree = '', blobs = {}, revList = `${HEAD}\n` } = {}) {
  return fakeGit([
    { match: contains('rev-parse', '--show-toplevel'), result: ok('D:/repo\n') },
    { match: args => args[0] === 'remote', result: ok('origin\n') },
    { match: args => args[0] === 'rev-parse' && args.includes('--abbrev-ref') && args.includes('HEAD'), result: ok('main\n') },
    { match: contains('--symbolic-full-name'), result: ok('origin/main\n') },
    {
      match: args => args[0] === 'rev-parse' && args.includes('--verify'),
      result: args => (args[args.length - 1].endsWith('^') ? ok(`${PARENT}\n`) : ok(`${HEAD}\n`)),
    },
    { match: args => args[0] === 'rev-list', result: ok(revList) },
    { match: args => args[0] === 'log' && args.includes('--no-walk'), result: ok(messages) },
    { match: args => args[0] === 'log', result: ok(diff) },
    { match: args => args[0] === 'diff', result: ok(diff) },
    { match: args => args[0] === 'ls-tree', result: ok(lsTree) },
    { match: args => args[0] === 'cat-file', result: args => ok(blobs[args[2]] ?? '') },
  ])
}

function makeCtx({
  outcomes = ['allowed-once'],
  withApproval = true,
  sessionCwd = 'D:/repo',
  policy,
  override,
} = {}) {
  const requests = []
  const ctx = {
    get(name) {
      if (name === 'approval') {
        if (!withApproval) return undefined
        const service = {
          request: async request => {
            requests.push(request)
            return outcomes.length > 1 ? outcomes.shift() : outcomes[0]
          },
        }
        if (policy !== undefined) service.config = { policy }
        if (override !== undefined) service.overrideOf = () => override
        return service
      }
      if (name === 'workingDirectory') return { get: () => sessionCwd }
      return undefined
    },
    on() {
      return () => {}
    },
    effect() {},
    inject() {},
    logger: { warn() {} },
  }
  return { ctx, requests }
}

function makeGuard({ ctx, config, runner, readTextFile, readWorkingFile, onRunner, shellTracking }) {
  const logLines = []
  const guard = createGuard({
    ctx,
    config,
    rules,
    log: line => logLines.push(line),
    runGitFactory: options => {
      onRunner?.(options)
      return runner
    },
    readTextFile,
    readWorkingFile,
    now: () => new Date('2026-11-03T00:00:00.000Z'),
    shellTracking,
  })
  return { guard, logLines }
}

const allowNext = async () => ({ kind: 'allow' })
const acceptNext = async () => ({ kind: 'accept' })
const okResult = text => ({ isError: false, content: [{ type: 'text', text }] })
const PERSISTENT_DESCRIPTION =
  'Run commands in a persistent shell. State, including the current directory and exported environment variables, persists across calls for this agent.'

function persistentExec(name, command, extra = {}) {
  return {
    ...execFor(command),
    name,
    definition: { description: PERSISTENT_DESCRIPTION },
    ...extra,
  }
}

async function runShellCall(guard, exec, result = okResult('')) {
  const decision = await guard.handler(exec, allowNext)
  if (decision.kind !== 'allow') return decision
  await guard.postHandler(exec, result, acceptNext)
  return decision
}

function execFor(command) {
  return {
    name: 'pwsh',
    callId: 'call-1',
    agent: { session: { id: 'guard-session', header: { cwd: 'D:/repo' } } },
    signal: new AbortController().signal,
    arguments: { command },
  }
}

test('ignores commands that are not git commit/push', async () => {
  const { ctx, requests } = makeCtx()
  const { guard } = makeGuard({ ctx, config: makeConfig(), runner: commitRunner() })
  let nextCalled = 0
  const decision = await guard.handler(execFor('git status'), async () => {
    nextCalled += 1
    return { kind: 'allow' }
  })
  assert.equal(decision.kind, 'allow')
  assert.equal(nextCalled, 1)
  assert.equal(requests.length, 0)
})

test('approved commit is allowed and the finding is whitelisted', async () => {
  const config = makeConfig()
  const { ctx, requests } = makeCtx({ outcomes: ['allowed-once'] })
  const { guard, logLines } = makeGuard({
    ctx,
    config,
    runner: commitRunner({ diff: patchFor('src/config.ts', 2, [`const key = "${SECRET}"`]) }),
  })
  let nextCalled = 0
  const decision = await guard.handler(execFor('git commit -m "chore: config"'), async () => {
    nextCalled += 1
    return { kind: 'allow' }
  })
  assert.equal(decision.kind, 'allow')
  assert.equal(nextCalled, 1)
  assert.equal(requests.length, 1)
  assert.equal(requests[0].toolName, 'pwsh')
  assert.equal(requests[0].callId, 'call-1')
  assert.match(requests[0].displayReason.zh, /隐私检查发现 1 处/)
  assert.ok(!requests[0].displayReason.zh.includes(SECRET))
  assert.ok(!requests[0].reason.includes(SECRET))

  const whitelist = loadWhitelist(config.whitelistFile)
  assert.equal(whitelist.entries.length, 1)
  assert.equal(whitelist.entries[0].id, identityOf('openai-key', SECRET))
  assert.ok(logLines.some(line => line.includes('allow op=commit')))
})

test('rejected commit is denied and nothing is whitelisted', async () => {
  const config = makeConfig()
  const { ctx } = makeCtx({ outcomes: ['rejected'] })
  const { guard } = makeGuard({
    ctx,
    config,
    runner: commitRunner({ diff: patchFor('a.ts', 1, [`token = "${SECRET}"`]) }),
  })
  let nextCalled = 0
  const decision = await guard.handler(execFor('git commit -m "x"'), async () => {
    nextCalled += 1
    return { kind: 'allow' }
  })
  assert.equal(nextCalled, 0)
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /did not authorize/)
  assert.equal(loadWhitelist(config.whitelistFile).entries.length, 0)
})

test('every denial carries the structured privacy error identity', async () => {
  const expected = { name: 'PrivacyGuardError', code: 'PRIVACY_GUARD_BLOCKED' }
  const config = makeConfig()

  const rejected = makeCtx({ outcomes: ['rejected'] })
  const commit = makeGuard({
    ctx: rejected.ctx,
    config,
    runner: commitRunner({ diff: patchFor('a.ts', 1, [`token = "${SECRET}"`]) }),
  }).guard
  const denied = await commit.handler(execFor('git commit -m "x"'), async () => ({ kind: 'allow' }))
  assert.equal(denied.kind, 'deny')
  assert.deepEqual(denied.info, expected, 'an unapproved finding must be a PrivacyGuardError')

  const terminal = makeGuard({ ctx: makeCtx().ctx, config, runner: pushRunner({ diff: '' }) }).guard
  const shellDenied = await terminal.handler(
    {
      name: 'terminal_send',
      callId: 'call-2',
      agent: { session: { id: 'guard-session', header: { cwd: 'D:/repo' } } },
      signal: new AbortController().signal,
      arguments: { text: 'git push origin main' },
    },
    async () => ({ kind: 'allow' }),
  )
  assert.equal(shellDenied.kind, 'deny')
  assert.deepEqual(shellDenied.info, expected, 'a persistent-terminal push must be a PrivacyGuardError')

  const fallback = createFallbackGuard({ ctx: makeCtx().ctx })
  const fallbackDenied = await fallback(execFor('git push origin main'), async () => ({ kind: 'allow' }))
  assert.equal(fallbackDenied.kind, 'deny')
  assert.deepEqual(fallbackDenied.info, expected, 'the fail-closed fallback must use the same identity')
})

test('already-whitelisted content does not trigger an approval', async () => {
  const config = makeConfig()
  await addApproved(config.whitelistFile, [
    { identity: identityOf('openai-key', SECRET), ruleId: 'openai-key', label: 'OpenAI API Key', masked: 'sk-a…34', file: 'a.ts' },
  ])
  const { ctx, requests } = makeCtx()
  const { guard } = makeGuard({
    ctx,
    config,
    runner: commitRunner({ diff: patchFor('a.ts', 1, [`const key = "${SECRET}"`]) }),
  })
  let nextCalled = 0
  const decision = await guard.handler(execFor('git commit -m "x"'), async () => {
    nextCalled += 1
    return { kind: 'allow' }
  })
  assert.equal(decision.kind, 'allow')
  assert.equal(nextCalled, 1)
  assert.equal(requests.length, 0)
})

test('first push asks once for a full scan and remembers the repository', async () => {
  const config = makeConfig()
  const { ctx, requests } = makeCtx({ outcomes: ['rejected'] })
  const { guard } = makeGuard({ ctx, config, runner: pushRunner({ diff: '' }) })
  let nextCalled = 0
  const exec = execFor('git push origin main')

  const first = await guard.handler(exec, async () => {
    nextCalled += 1
    return { kind: 'allow' }
  })
  assert.equal(first.kind, 'allow')
  assert.equal(nextCalled, 1)
  assert.equal(requests.length, 1)
  assert.match(requests[0].displayReason.zh, /首次通过 DSH 推送/)
  assert.equal(isInitialized(loadRepoState(config.repoStateFile), 'D:/repo'), true)

  const second = await guard.handler(exec, async () => {
    nextCalled += 1
    return { kind: 'allow' }
  })
  assert.equal(second.kind, 'allow')
  assert.equal(requests.length, 1) // no repeating question
  assert.equal(nextCalled, 2)
})

test('push with unapproved content asks for findings approval after the first-push question', async () => {
  const config = makeConfig()
  const { ctx, requests } = makeCtx({ outcomes: ['rejected', 'allowed-once'] })
  const { guard } = makeGuard({
    ctx,
    config,
    runner: pushRunner({ diff: patchFor('src/config.ts', 2, [`const key = "${SECRET}"`]) }),
  })
  let nextCalled = 0
  const decision = await guard.handler(execFor('git push origin main'), async () => {
    nextCalled += 1
    return { kind: 'allow' }
  })
  assert.equal(decision.kind, 'allow')
  assert.equal(nextCalled, 1)
  assert.equal(requests.length, 2)
  assert.match(requests[0].displayReason.zh, /首次通过 DSH 推送/)
  assert.match(requests[1].displayReason.zh, /隐私检查发现 1 处/)
  assert.equal(loadWhitelist(config.whitelistFile).entries.length, 1)
})

test('push is denied when the user rejects the findings approval', async () => {
  const config = makeConfig()
  const { ctx } = makeCtx({ outcomes: ['rejected', 'rejected'] })
  const { guard } = makeGuard({
    ctx,
    config,
    runner: pushRunner({ diff: patchFor('a.ts', 1, [`token = "${SECRET}"`]) }),
  })
  const decision = await guard.handler(execFor('git push'), async () => ({ kind: 'allow' }))
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /did not authorize/)
  assert.equal(loadWhitelist(config.whitelistFile).entries.length, 0)
})

test('missing approval channel denies recognised operations', async () => {
  const config = makeConfig()
  const { ctx } = makeCtx({ withApproval: false })
  const { guard } = makeGuard({ ctx, config, runner: commitRunner({ diff: patchFor('a.ts', 1, [`token = "${SECRET}"`]) }) })
  const decision = await guard.handler(execFor('git commit -m x'), async () => ({ kind: 'allow' }))
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /no user approval channel/)
})

test('scan failures block the command instead of allowing it', async () => {
  const config = makeConfig()
  const { ctx } = makeCtx()
  const failing = fakeGit([
    { match: contains('rev-parse', '--show-toplevel'), result: ok('D:/repo\n') },
    { match: args => args[0] === 'remote', result: ok('origin\n') },
    { match: args => args[0] === 'rev-parse' && args.includes('--abbrev-ref'), result: ok('main\n') },
    { match: contains('--symbolic-full-name'), result: ok('origin/main\n') },
    { match: args => args[0] === 'rev-parse' && args.includes('--verify'), result: ok(`${HEAD}\n`) },
    { match: args => args[0] === 'rev-list', result: ok(`${HEAD}\n`) },
    { match: args => args[0] === 'diff', result: { ok: false, code: 1, stdout: '', stderr: 'boom' } },
  ])
  const { guard } = makeGuard({ ctx, config, runner: failing })
  const decision = await guard.handler(execFor('git push origin main'), async () => ({ kind: 'allow' }))
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /could not complete/)
})

test('disabled guard passes everything through', async () => {
  const config = makeConfig({ enabled: false })
  const { ctx, requests } = makeCtx()
  const { guard } = makeGuard({ ctx, config, runner: commitRunner() })
  let nextCalled = 0
  await guard.handler(execFor('git commit -m x'), async () => {
    nextCalled += 1
    return { kind: 'allow' }
  })
  assert.equal(nextCalled, 1)
  assert.equal(requests.length, 0)
})

test('agentless calls are denied for recognised operations', async () => {
  const config = makeConfig()
  const { ctx } = makeCtx()
  const { guard } = makeGuard({ ctx, config, runner: commitRunner() })
  const exec = execFor('git commit -m x')
  delete exec.agent
  const decision = await guard.handler(exec, async () => ({ kind: 'allow' }))
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /no user approval channel/)
})

test('always-full-scan mode scans tracked files even when the diff is clean', async () => {
  const config = makeConfig({ fullScanOnFirstPush: 'always' })
  const lsTree = `100644 blob ${'1'.repeat(40)} 30\tsrc/old.ts\u0000`
  const { ctx, requests } = makeCtx({ outcomes: ['allowed-once'] })
  const { guard } = makeGuard({
    ctx,
    config,
    runner: pushRunner({
      diff: '',
      lsTree,
      blobs: { ['1'.repeat(40)]: `const key = "${SECRET}"\n` },
    }),
  })
  let nextCalled = 0
  const decision = await guard.handler(execFor('git push origin main'), async () => {
    nextCalled += 1
    return { kind: 'allow' }
  })
  assert.equal(decision.kind, 'allow')
  assert.equal(nextCalled, 1)
  assert.equal(requests.length, 1)
  assert.match(requests[0].displayReason.zh, /隐私检查发现 1 处/)
  assert.equal(loadWhitelist(config.whitelistFile).entries.length, 1)
})

test('nothing-to-push passes without asking anything', async () => {
  const config = makeConfig()
  const { ctx, requests } = makeCtx()
  const { guard } = makeGuard({ ctx, config, runner: pushRunner({ revList: '' }) })
  let nextCalled = 0
  const decision = await guard.handler(execFor('git push origin main'), async () => {
    nextCalled += 1
    return { kind: 'allow' }
  })
  assert.equal(decision.kind, 'allow')
  assert.equal(nextCalled, 1)
  assert.equal(requests.length, 0)
})

test('dry-run pushes are not scanned or approved', async () => {
  const config = makeConfig()
  const { ctx, requests } = makeCtx({ outcomes: ['rejected'] })
  const { guard, logLines } = makeGuard({ ctx, config, runner: commitRunner() })
  let nextCalled = 0
  const decision = await guard.handler(execFor('git push --dry-run origin main'), async () => {
    nextCalled += 1
    return { kind: 'allow' }
  })
  assert.equal(decision.kind, 'allow')
  assert.equal(nextCalled, 1)
  assert.equal(requests.length, 0)
  assert.ok(logLines.some(line => line.includes('reason=dry-run')))
})

test('commit after an in-command git add is still scanned and denied', async () => {
  const config = makeConfig()
  const { ctx, requests } = makeCtx({ outcomes: ['rejected'] })
  const secret = 'sk-' + 'E5f6G7h8I9j0K1l2M3n4O5p6'.slice(0, 24)
  const run = fakeGit([
    { match: contains('rev-parse', '--show-toplevel'), result: ok('D:/repo\n') },
    { match: args => args[0] === 'rev-parse' && args.includes('--verify'), result: ok(`${HEAD}\n`) },
    { match: args => args[0] === 'diff', result: ok('') },
    { match: args => args[0] === 'ls-files', result: ok('new.ts\u0000') },
  ])
  const { guard } = makeGuard({
    ctx,
    config,
    runner: run,
    readWorkingFile: async () => Buffer.from(`const key = "${secret}"\n`),
  })
  let nextCalled = 0
  const decision = await guard.handler(execFor('git add .; git commit -m "x"'), async () => {
    nextCalled += 1
    return { kind: 'allow' }
  })
  assert.equal(nextCalled, 0)
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /did not authorize/)
  assert.equal(requests.length, 1)
})

test('a commit preceded by a file writer in the same call asks instead of allowing', async () => {
  // Regression: the guard scans before the shell runs, so content created by an
  // earlier segment is absent from disk — a clean scan must not be trusted.
  const config = makeConfig()
  const { ctx, requests } = makeCtx({ outcomes: ['rejected'] })
  const { guard, logLines } = makeGuard({
    ctx,
    config,
    runner: commitRunner({ diff: '' }),
  })
  let nextCalled = 0
  const command = [
    "Set-Content -LiteralPath 'D:/repo/config.ts' -Value 'sk-A1b2C3d4E5f6G7h8I9j0K1l2'",
    'git add config.ts',
    'git commit -m "feat: config"',
  ].join('\n')
  const decision = await guard.handler(execFor(command), async () => {
    nextCalled += 1
    return { kind: 'allow' }
  })
  assert.equal(nextCalled, 0)
  assert.equal(decision.kind, 'deny')
  assert.equal(requests.length, 1)
  assert.match(requests[0].displayReason.en, /incomplete/i)
  assert.match(requests[0].displayReason.zh, /不完整/)
  assert.ok(logLines.some(line => line.includes('incomplete=true')))
})

test('recognised commit/push in an unresolved repository is denied by default', async () => {
  const config = makeConfig()
  const { ctx } = makeCtx()
  const notRepo = fakeGit([
    { match: contains('rev-parse', '--show-toplevel'), result: { ok: false, code: 128, stdout: '', stderr: 'not a repo' } },
  ])
  const { guard, logLines } = makeGuard({ ctx, config, runner: notRepo })
  let nextCalled = 0
  const decision = await guard.handler(execFor('cd $repo; git commit -m x'), async () => {
    nextCalled += 1
    return { kind: 'allow' }
  })
  assert.equal(nextCalled, 0)
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /repository could not be located/)
  assert.match(decision.reason, /unresolved/)
  assert.ok(logLines.some(line => line.includes('reason=repo-unresolved')))
})

test('unresolvedRepo=allow restores the old pass-through behaviour', async () => {
  const config = makeConfig({ unresolvedRepo: 'allow' })
  const { ctx } = makeCtx()
  const notRepo = fakeGit([
    { match: contains('rev-parse', '--show-toplevel'), result: { ok: false, code: 128, stdout: '', stderr: 'not a repo' } },
  ])
  const { guard } = makeGuard({ ctx, config, runner: notRepo })
  let nextCalled = 0
  const decision = await guard.handler(execFor('git commit -m x'), async () => {
    nextCalled += 1
    return { kind: 'allow' }
  })
  assert.equal(decision.kind, 'allow')
  assert.equal(nextCalled, 1)
})

test('a literal non-repository cwd is denied by default too', async () => {
  const config = makeConfig()
  const { ctx } = makeCtx()
  const notRepo = fakeGit([
    { match: contains('rev-parse', '--show-toplevel'), result: { ok: false, code: 128, stdout: '', stderr: 'not a repo' } },
  ])
  const { guard } = makeGuard({ ctx, config, runner: notRepo })
  const decision = await guard.handler(execFor('git push origin main'), async () => ({ kind: 'allow' }))
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /repository could not be located/)
})

test('commit options with values do not disable the staged-index scan', async () => {
  const config = makeConfig()
  const secret = 'sk-' + 'K1l2M3n4O5p6Q7r8S9t0U1v2'.slice(0, 24)
  for (const command of [
    'git commit -C HEAD',
    'git commit -c HEAD',
    'git commit --fixup HEAD',
    'git commit -m "msg" --trailer "Co-authored-by: 13812345678 <ops@' + 'corp.local>"',
    'git commit --only -m "msg"',
  ]) {
    const { ctx, requests } = makeCtx({ outcomes: ['rejected'] })
    const { guard } = makeGuard({
      ctx,
      config,
      runner: commitRunner({ diff: patchFor('a.ts', 1, [`const key = "${secret}"`]) }),
    })
    const decision = await guard.handler(execFor(command), async () => ({ kind: 'allow' }))
    assert.equal(decision.kind, 'deny', `expected deny for: ${command}`)
    assert.equal(requests.length >= 1, true, `expected approval ask for: ${command}`)
  }
})

test('commits sent to a persistent terminal are denied by default', async () => {  const config = makeConfig()
  const { ctx, requests } = makeCtx()
  const { guard, logLines } = makeGuard({ ctx, config, runner: commitRunner() })
  const exec = { ...execFor('git commit -m x'), name: 'terminal_send', arguments: { text: 'git commit -m x' } }
  const decision = await guard.handler(exec, async () => ({ kind: 'allow' }))
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /persistent session/)
  assert.equal(requests.length, 0)
  assert.ok(logLines.some(line => line.includes('reason=persistent-shell')))
})

test('DSH 0.3 persistent shells are scanned on a fresh session and denied once cwd is unknown', async () => {
  const config = makeConfig()
  const { ctx, requests } = makeCtx({ outcomes: ['rejected'] })
  const { guard, logLines } = makeGuard({
    ctx,
    config,
    runner: commitRunner({ diff: patchFor('a.ts', 1, ['token = "' + SECRET + '"']) }),
  })

  // A fresh PTY spawns at the session working directory, so the first commit
  // is scanned through the normal approval path rather than refused outright.
  const fresh = persistentExec('bash', 'git commit -m x')
  const first = await guard.handler(fresh, allowNext)
  assert.equal(first.kind, 'deny')
  assert.equal(requests.length, 1, 'the fresh persistent shell was scanned')
  assert.doesNotMatch(first.reason, /persistent session/)

  // A later call whose cwd cannot be proven (variable target) leaves the
  // repository unknown: commits must fail closed until an explicit path is used.
  const unknownCwd = makeGuard({ ctx: makeCtx().ctx, config, runner: commitRunner() })
  const move = persistentExec('bash', 'Set-Location $repo')
  assert.equal((await runShellCall(unknownCwd.guard, move)).kind, 'allow')
  const commit = persistentExec('bash', 'git commit -m x')
  commit.agent = move.agent
  const decision = await unknownCwd.guard.handler(commit, allowNext)
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /persistent session/)
  assert.match(decision.reason, /persistentShellCommits=allow/)
  assert.match(decision.reason, /git -C <absolute path>/)
  assert.ok(unknownCwd.logLines.some(line => line.includes('reason=persistent-shell') && line.includes('tool=bash')))
})

test('tracked persistent-shell cwd resolves relative paths on later calls', async () => {
  const config = makeConfig()
  const repoA = path.join(ROOT, 'repoA')
  const repoB = path.join(ROOT, 'repoB')
  const ctx = makeCtx({ sessionCwd: repoA }).ctx
  const seen = []
  const { guard } = makeGuard({ ctx, config, runner: commitRunner(), onRunner: options => seen.push(options.cwd) })
  const move = persistentExec('pwsh', `Set-Location '${repoB}'`)
  assert.equal((await runShellCall(guard, move)).kind, 'allow')
  seen.length = 0

  const commit = persistentExec('pwsh', 'git -C . commit -m x')
  commit.agent = move.agent
  assert.equal((await guard.handler(commit, allowNext)).kind, 'allow')
  assert.equal(seen.length, 1)
  assert.equal(seen[0], path.resolve(repoB))
})

test('an explicit absolute git -C is scanned even while the tracked cwd is unknown', async () => {
  const config = makeConfig()
  const repoB = path.join(ROOT, 'repoB')
  const { ctx } = makeCtx()
  const seen = []
  const { guard } = makeGuard({ ctx, config, runner: commitRunner(), onRunner: options => seen.push(options.cwd) })

  const move = persistentExec('pwsh', 'Set-Location $repo')
  assert.equal((await runShellCall(guard, move)).kind, 'allow')
  seen.length = 0
  const commit = persistentExec('pwsh', `git -C '${repoB}' commit -m x`)
  commit.agent = move.agent
  assert.equal((await guard.handler(commit, allowNext)).kind, 'allow')
  assert.equal(seen.length, 1)
  assert.equal(seen[0], path.resolve(repoB))
})

test('an unresolved variable in git -C is denied with the variable detail', async () => {
  const config = makeConfig()
  const { ctx } = makeCtx()
  const { guard } = makeGuard({ ctx, config, runner: commitRunner() })
  const decision = await guard.handler(persistentExec('pwsh', 'git -C $repo commit -m x'), allowNext)
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /persistent session/)
  assert.match(decision.reason, /unresolved shell variable or expansion/)
})

test('a shell reset discards the tracked directory until the next call', async () => {
  const config = makeConfig()
  const sessionCwd = path.join(ROOT, 'workspace')
  const movedCwd = path.join(ROOT, 'repoB')
  const { ctx } = makeCtx({ sessionCwd })
  const seen = []
  const { guard } = makeGuard({ ctx, config, runner: commitRunner(), onRunner: options => seen.push(options.cwd) })

  const first = persistentExec('pwsh', `Set-Location '${movedCwd}'`)
  assert.equal((await runShellCall(guard, first)).kind, 'allow')
  const move = persistentExec('pwsh', 'Set-Location $other')
  move.agent = first.agent
  const resetText =
    'The persistent pwsh shell was reset; the next pwsh call starts from the workspace with a fresh current directory and environment.'
  assert.equal((await runShellCall(guard, move, okResult(resetText))).kind, 'allow')

  // After the reset, the next call spawns at the session working directory.
  const commit = persistentExec('pwsh', 'git commit -m x')
  commit.agent = first.agent
  seen.length = 0
  assert.equal((await guard.handler(commit, allowNext)).kind, 'allow')
  assert.equal(seen[0], path.resolve(sessionCwd))
})

test('a persistent id with tracking unavailable fails closed for relative paths', async () => {
  const config = makeConfig()
  const { ctx } = makeCtx()
  const { guard } = makeGuard({ ctx, config, runner: commitRunner(), shellTracking: { active: false } })
  const decision = await guard.handler(persistentExec('pwsh', 'git commit -m x'), allowNext)
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /persistent session/)
})

test('a shell tool defined without a persistent session is still scanned', async () => {
  const config = makeConfig()
  const { ctx, requests } = makeCtx({ outcomes: ['rejected'] })
  const { guard } = makeGuard({
    ctx,
    config,
    runner: commitRunner({ diff: patchFor('a.ts', 1, [`const key = "${SECRET}"`]) }),
  })
  const exec = { ...execFor('git commit -m x'), name: 'bash', definition: { description: 'Run one bash command.' } }
  const decision = await guard.handler(exec, async () => ({ kind: 'allow' }))
  assert.equal(decision.kind, 'deny')
  assert.equal(requests.length, 1, 'the guard scanned instead of refusing the tool outright')
  assert.doesNotMatch(decision.reason, /persistent session/)
})

test('commits that target a remote execution host are denied', async () => {
  const config = makeConfig()
  const { ctx, requests } = makeCtx()
  const { guard, logLines } = makeGuard({ ctx, config, runner: commitRunner() })
  const exec = { ...execFor('git commit -m x'), host: { id: 'build-box' } }
  const decision = await guard.handler(exec, async () => ({ kind: 'allow' }))
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /non-local execution host/)
  assert.equal(requests.length, 0)
  assert.ok(logLines.some(line => line.includes('reason=remote-host')))
})

test('a terminal_send call is still denied by default even with an absolute git -C', async () => {
  const config = makeConfig()
  const { ctx } = makeCtx()
  const { guard } = makeGuard({ ctx, config, runner: commitRunner() })
  const exec = {
    ...execFor('git -C . commit -m x'),
    name: 'terminal_send',
    arguments: { sessionId: 'pty-9', text: 'git -C . commit -m x' },
  }
  const decision = await guard.handler(exec, allowNext)
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /persistent session/)
})

test('persistentShellCommits=allow keeps the previous best-effort scanning', async () => {
  const config = makeConfig({ persistentShellCommits: 'allow' })
  const { ctx } = makeCtx()
  const { guard } = makeGuard({ ctx, config, runner: commitRunner({ diff: patchFor('a.ts', 1, ['clean line']) }) })
  const exec = { ...execFor('git commit -m x'), name: 'terminal_send', arguments: { text: 'git commit -m x' } }
  let nextCalled = 0
  const decision = await guard.handler(exec, async () => {
    nextCalled += 1
    return { kind: 'allow' }
  })
  assert.equal(decision.kind, 'allow')
  assert.equal(nextCalled, 1)
})

test('a first push without an approval channel fails closed and is not remembered as initialised', async () => {
  const config = makeConfig()
  const { ctx, requests } = makeCtx({ outcomes: ['unavailable'] })
  const { guard } = makeGuard({ ctx, config, runner: pushRunner() })
  const exec = execFor('git push origin main')
  const first = await guard.handler(exec, async () => ({ kind: 'allow' }))
  assert.equal(first.kind, 'deny')
  assert.match(first.reason, /first push requires a full-repository scan decision/)
  assert.equal(isInitialized(loadRepoState(config.repoStateFile), 'D:/repo'), false)
  const second = await guard.handler(exec, async () => ({ kind: 'allow' }))
  assert.equal(second.kind, 'deny')
  assert.equal(requests.length, 2)
})

test('approval: never does not permanently downgrade the first-push question', async () => {
  const config = makeConfig()
  // `approval: never` is the deployment default here; DSH rejects every ask
  // before an answerer sees it, so the guard must not record a choice.
  const { ctx, requests } = makeCtx({ policy: 'never', outcomes: ['rejected'] })
  const { guard, logLines } = makeGuard({ ctx, config, runner: pushRunner({ diff: '' }) })
  const exec = execFor('git push origin main')

  const first = await guard.handler(exec, async () => ({ kind: 'allow' }))
  assert.equal(first.kind, 'allow')
  assert.equal(requests.length, 0, 'no prompt is possible under approval: never')
  assert.equal(isInitialized(loadRepoState(config.repoStateFile), 'D:/repo'), false)
  assert.ok(
    logLines.some(line => line.includes('first-push') && line.includes('policy=never')),
    'the log must record why the full scan was skipped',
  )

  // A later session that can prompt asks the question again instead of silently
  // staying in diff-only mode.
  const interactive = makeCtx({ override: 'ask', outcomes: ['rejected'] })
  const second = makeGuard({ ctx: interactive.ctx, config, runner: pushRunner({ diff: '' }) }).guard
  const asked = await second.handler(exec, async () => ({ kind: 'allow' }))
  assert.equal(asked.kind, 'allow')
  assert.equal(interactive.requests.length, 1)
  assert.match(interactive.requests[0].displayReason.zh, /首次通过 DSH 推送/)
})

test('a session override of never wins over the deployment default', async () => {
  const config = makeConfig()
  const { ctx, requests } = makeCtx({ policy: 'ask', override: 'never' })
  const { guard } = makeGuard({ ctx, config, runner: pushRunner({ diff: '' }) })
  const decision = await guard.handler(execFor('git push origin main'), async () => ({ kind: 'allow' }))
  assert.equal(decision.kind, 'allow')
  assert.equal(requests.length, 0)
  assert.equal(isInitialized(loadRepoState(config.repoStateFile), 'D:/repo'), false)
})

test('approval: never still scans the push diff and explains the disabled panel', async () => {
  const config = makeConfig()
  const { ctx } = makeCtx({ policy: 'never', outcomes: ['rejected'] })
  const { guard } = makeGuard({
    ctx,
    config,
    runner: pushRunner({ diff: patchFor('src/config.ts', 2, [`const key = "${SECRET}"`]) }),
  })
  const decision = await guard.handler(execFor('git push origin main'), async () => ({ kind: 'allow' }))
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /approval: never/)
  assert.match(decision.reason, /cannot be lifted in the approval panel/)
  assert.equal(loadWhitelist(config.whitelistFile).entries.length, 0)
})

test('approval: ask remembers a rejected full-scan answer as diff-only', async () => {
  const config = makeConfig()
  const { ctx, requests } = makeCtx({ override: 'ask', outcomes: ['rejected'] })
  const { guard } = makeGuard({ ctx, config, runner: pushRunner({ diff: '' }) })
  const decision = await guard.handler(execFor('git push origin main'), async () => ({ kind: 'allow' }))
  assert.equal(decision.kind, 'allow')
  assert.equal(requests.length, 1)
  assert.equal(recordedMode(config.repoStateFile, 'D:/repo'), 'diff')
})

test('gh repo sync outside a repository fails closed', async () => {
  const config = makeConfig()
  const { ctx } = makeCtx()
  const notRepo = fakeGit([
    { match: contains('rev-parse', '--show-toplevel'), result: { ok: false, code: 128, stdout: '', stderr: 'not a repo' } },
  ])
  const { guard, logLines } = makeGuard({ ctx, config, runner: notRepo })
  let nextCalled = 0
  const decision = await guard.handler(execFor('gh repo sync owner/fork'), async () => {
    nextCalled += 1
    return { kind: 'allow' }
  })
  assert.equal(decision.kind, 'deny')
  assert.equal(nextCalled, 0)
  assert.match(decision.reason, /no local checkout/)
  assert.ok(logLines.some(line => line.includes('reason=sync-unverified')))
})

test('approvalScope=project writes the repository whitelist and reuses it', async () => {
  const root = fs.mkdtempSync(path.join(ROOT, 'project-repo-'))
  const secret = 'sk-' + 'Q1w2E3r4T5y6U7i8O9p0A1s2'.slice(0, 24)
  const config = makeConfig({ approvalScope: 'project' })
  const { ctx, requests } = makeCtx({ outcomes: ['allowed-once'] })
  const runner = fakeGit([
    { match: contains('rev-parse', '--show-toplevel'), result: ok(`${root}\n`) },
    { match: args => args[0] === 'rev-parse' && args.includes('--verify'), result: ok(`${HEAD}\n`) },
    { match: args => args[0] === 'diff', result: ok(patchFor('a.ts', 1, [`const key = "${secret}"`])) },
  ])
  const { guard } = makeGuard({ ctx, config, runner })
  const first = await guard.handler(execFor('git commit -m x'), async () => ({ kind: 'allow' }))
  assert.equal(first.kind, 'allow')
  const projectFile = path.join(root, '.dsh', 'privacy-guard-whitelist.json')
  assert.equal(fs.existsSync(projectFile), true)
  const document = JSON.parse(fs.readFileSync(projectFile, 'utf8'))
  assert.equal(document.entries.length, 1)
  assert.equal(document.entries[0].source, 'project')

  const second = await guard.handler(execFor('git commit -m x'), async () => ({ kind: 'allow' }))
  assert.equal(second.kind, 'allow')
  assert.equal(requests.length, 1)
})

test('approvalScope=session remembers only inside the session', async () => {
  const config = makeConfig({ approvalScope: 'session' })
  const secret = 'sk-' + 'R1e2W3q4A5s6D7f8G9h0J1k2'.slice(0, 24)
  const { ctx, requests } = makeCtx({ outcomes: ['allowed-once'] })
  const { guard } = makeGuard({ ctx, config, runner: commitRunner({ diff: patchFor('a.ts', 1, [`const key = "${secret}"`]) }) })
  const first = await guard.handler(execFor('git commit -m x'), async () => ({ kind: 'allow' }))
  assert.equal(first.kind, 'allow')
  const second = await guard.handler(execFor('git commit -m x'), async () => ({ kind: 'allow' }))
  assert.equal(second.kind, 'allow')
  assert.equal(requests.length, 1)
  // Nothing was written to the global whitelist.
  assert.equal(loadWhitelist(config.whitelistFile).entries.length, 0)
})

test('a project revoke entry overrides a globally approved identity', async () => {
  const root = fs.mkdtempSync(path.join(ROOT, 'project-deny-'))
  const secret = 'sk-' + 'S1d2F3g4H5j6K7l8Z9x0C1v2'.slice(0, 24)
  const config = makeConfig()
  const identity = identityOf('openai-key', secret)
  await addApproved(config.whitelistFile, [
    { identity, ruleId: 'openai-key', label: 'OpenAI API Key', masked: 'sk-S…12', file: 'a.ts' },
  ])
  fs.mkdirSync(path.join(root, '.dsh'), { recursive: true })
  fs.writeFileSync(
    path.join(root, '.dsh', 'privacy-guard-whitelist.json'),
    JSON.stringify({
      version: 1,
      entries: [{ id: identity, rule: 'openai-key', label: 'OpenAI API Key', masked: 'sk-S…12', allowed: false }],
    }),
  )
  const runner = fakeGit([
    { match: contains('rev-parse', '--show-toplevel'), result: ok(`${root}\n`) },
    { match: args => args[0] === 'rev-parse' && args.includes('--verify'), result: ok(`${HEAD}\n`) },
    { match: args => args[0] === 'diff', result: ok(patchFor('a.ts', 1, [`const key = "${secret}"`])) },
  ])
  const { ctx } = makeCtx({ outcomes: ['rejected'] })
  const { guard } = makeGuard({ ctx, config, runner })
  const decision = await guard.handler(execFor('git commit -m x'), async () => ({ kind: 'allow' }))
  assert.equal(decision.kind, 'deny')
})

test('the approval prompt names the approval scope and project file', async () => {
  const root = fs.mkdtempSync(path.join(ROOT, 'scope-prompt-'))
  const secret = 'sk-' + 'H1j2K3l4M5n6O7p8Q9r0S1t2'.slice(0, 24)
  const config = makeConfig({ approvalScope: 'project' })
  const { ctx, requests } = makeCtx({ outcomes: ['rejected'] })
  const runner = fakeGit([
    { match: contains('rev-parse', '--show-toplevel'), result: ok(`${root}\n`) },
    { match: args => args[0] === 'rev-parse' && args.includes('--verify'), result: ok(`${HEAD}\n`) },
    { match: args => args[0] === 'diff', result: ok(patchFor('a.ts', 1, [`const key = "${secret}"`])) },
  ])
  const { guard } = makeGuard({ ctx, config, runner })
  await guard.handler(execFor('git commit -m x'), async () => ({ kind: 'allow' }))
  const request = requests[0]
  assert.match(request.displayReason.zh, /项目级白名单/)
  assert.match(request.displayReason.en, /project whitelist/)
  assert.match(request.displayReason.en, /privacy-guard-whitelist\.json/)
})

test('session approvals fail closed when the host exposes no session id', async () => {
  const config = makeConfig({ approvalScope: 'session' })
  const secret = 'sk-' + 'T1u2V3w4X5y6Z7a8B9c0D1e2'.slice(0, 24)
  const { ctx, requests } = makeCtx({ outcomes: ['allowed-once'] })
  const { guard } = makeGuard({ ctx, config, runner: commitRunner({ diff: patchFor('a.ts', 1, [`const key = "${secret}"`]) }) })
  const noSession = { ...execFor('git commit -m x'), agent: { session: { header: { cwd: 'D:/repo' } } } }
  assert.equal((await guard.handler(noSession, async () => ({ kind: 'allow' }))).kind, 'allow')
  assert.equal((await guard.handler(noSession, async () => ({ kind: 'allow' }))).kind, 'allow')
  assert.equal(requests.length, 2)
})

test('fallback guard denies recognised operations when initialization fails', async () => {
  const logs = []
  const guard = createFallbackGuard({ ctx: { get: () => undefined }, log: line => logs.push(line) })
  let nextCalls = 0
  const denied = await guard({ name: 'pwsh', arguments: { command: 'git commit -m x' } }, () => {
    nextCalls += 1
    return 'next'
  })
  assert.equal(denied.kind, 'deny')
  assert.match(denied.reason, /failed to initialize/)
  assert.equal(nextCalls, 0)

  const passed = await guard({ name: 'read', arguments: { file_path: 'x' } }, () => {
    nextCalls += 1
    return 'next'
  })
  assert.equal(passed, 'next')
  assert.equal(nextCalls, 1)
  assert.ok(logs.some(line => line.includes('reason=init-failed')))
})

test('a pre-existing terminal session does not make the first persistent commit unresolved', async () => {
  const config = makeConfig()
  const sessionCwd = path.join(ROOT, 'workspace')
  const { ctx } = makeCtx({ sessionCwd })
  const originalGet = ctx.get.bind(ctx)
  ctx.get = name => (name === 'terminals' ? { list: () => [{ type: 'shell', name: 'main' }] } : originalGet(name))
  const seen = []
  const { guard } = makeGuard({ ctx, config, runner: commitRunner(), onRunner: options => seen.push(options.cwd) })
  const decision = await guard.handler(persistentExec('pwsh', 'git commit -m x'), allowNext)
  assert.equal(decision.kind, 'allow')
  assert.equal(seen[0], path.resolve(sessionCwd))
})

test('an error result invalidates the tracked persistent-shell cwd', async () => {
  const config = makeConfig()
  const repoB = path.join(ROOT, 'repoB')
  const { ctx } = makeCtx({ sessionCwd: path.join(ROOT, 'workspace') })
  const { guard } = makeGuard({ ctx, config, runner: commitRunner() })
  const move = persistentExec('pwsh', `Set-Location '${repoB}'`)
  assert.equal((await runShellCall(guard, move)).kind, 'allow')
  const failed = persistentExec('pwsh', 'Write-Output boom')
  failed.agent = move.agent
  assert.equal((await guard.handler(failed, allowNext)).kind, 'allow')
  await guard.postHandler(failed, { isError: true, content: [{ type: 'text', text: 'boom' }] }, acceptNext)
  const commit = persistentExec('pwsh', 'git commit -m x')
  commit.agent = move.agent
  const decision = await guard.handler(commit, allowNext)
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /persistent session/)
})
test('a privacy denial does not move the tracked persistent-shell cwd', async () => {
  const config = makeConfig()
  const repoA = path.join(ROOT, 'repoA')
  const repoB = path.join(ROOT, 'repoB')
  const { ctx } = makeCtx({ sessionCwd: repoA, outcomes: ['rejected'] })
  const seen = []
  const { guard } = makeGuard({
    ctx,
    config,
    runner: commitRunner({ diff: patchFor('a.ts', 1, ['token = "' + SECRET + '"']) }),
    onRunner: options => seen.push(options.cwd),
  })
  const move = persistentExec('pwsh', `Set-Location '${repoB}'`)
  assert.equal((await runShellCall(guard, move)).kind, 'allow')
  seen.length = 0
  const commit = persistentExec('pwsh', 'git -C . commit -m x')
  commit.agent = move.agent
  const denied = await guard.handler(commit, allowNext)
  assert.equal(denied.kind, 'deny')
  assert.match(denied.reason, /did not authorize/)
  await guard.postHandler(
    commit,
    {
      isError: true,
      error: { message: denied.reason, info: { name: 'PrivacyGuardError', code: 'PRIVACY_GUARD_BLOCKED' } },
      content: [{ type: 'text', text: 'Error: ' + denied.reason }],
    },
    acceptNext,
  )
  const retry = persistentExec('pwsh', 'git -C . commit -m x')
  retry.agent = move.agent
  seen.length = 0
  const again = await guard.handler(retry, allowNext)
  assert.equal(again.kind, 'deny')
  assert.doesNotMatch(again.reason, /persistent session/)
  assert.equal(seen.length, 1)
  assert.equal(seen[0], path.resolve(repoB))
})
const PGGIT = 'gi' + 't'
const PGCOMMIT = 'com' + 'mit'
const PGCD = 'c' + 'd'
const PGGITENV = 'GIT_' + 'DIR'
const PGCMD = (rest = '') => `${PGGIT} ${PGCOMMIT}${rest ? ' ' + rest : ''}`

test('rc.5: command-only schema still identifies a persistent shell with custom description', async () => {
  const config = makeConfig()
  const sessionCwd = path.join(ROOT, 'workspace')
  const repoB = path.join(ROOT, 'repoB')
  const { ctx } = makeCtx({ sessionCwd })
  const seen = []
  const { guard } = makeGuard({ ctx, config, runner: commitRunner(), onRunner: options => seen.push(options.cwd) })
  const customDefinition = {
    description: 'Run one command in the session shell.',
    parameters: { type: 'object', properties: { command: { type: 'string' } }, required: ['command'] },
  }
  const move = persistentExec('pwsh', `Set-Location '${repoB}'`, { definition: customDefinition })
  assert.equal(isPersistentShellCall(move), true, 'parameter shape must identify the rc.5 persistent tool')
  assert.equal((await runShellCall(guard, move)).kind, 'allow')
  const commit = persistentExec('pwsh', `${PGCMD('-m x')}`, { definition: customDefinition })
  commit.agent = move.agent
  const decision = await guard.handler(commit, allowNext)
  assert.equal(decision.kind, 'allow')
  assert.equal(seen[0], path.resolve(repoB), 'the relocated persistent cwd must be scanned, not the session cwd')
})

test('rc.5: non-persistent repository redirection is denied instead of scanning the wrong repo', async () => {
  const config = makeConfig()
  const { ctx } = makeCtx({ sessionCwd: path.join(ROOT, 'repoA') })
  const seen = []
  const { guard } = makeGuard({ ctx, config, runner: commitRunner(), onRunner: options => seen.push(options.cwd) })
  const commands = [
    `${PGGIT} --git-dir D:/repoB/.git ${PGCOMMIT} -m x`,
    `$env:${PGGITENV}='D:/repoB'; ${PGCMD('-m x')}`,
    `export ${PGGITENV}=/repoB; ${PGCMD('-m x')}`,
    `(${PGCD} /repoB); ${PGCMD('-m x')}`,
    `${PGCD} /repoB || ${PGCMD('-m x')}`,
  ]
  for (const command of commands) {
    const decision = await guard.handler(execFor(command), allowNext)
    assert.equal(decision.kind, 'deny', command)
    assert.match(decision.reason, /unresolvedRepo=allow/, command)
  }
  assert.equal(seen.length, 0, 'no repository scan may run against the wrong directory')
})

test('rc.5: clustered and encoded shell wrappers still trigger the scan', async () => {
  const config = makeConfig()
  const { ctx, requests } = makeCtx({ sessionCwd: path.join(ROOT, 'repoA'), outcomes: ['rejected'] })
  const runner = commitRunner({ diff: patchFor('a.ts', 1, [`const key = "${SECRET}"`]) })
  const { guard } = makeGuard({ ctx, config, runner })
  const commands = [
    `bash -lc '${PGCMD('-m x')}'`,
    `bash -euc '${PGCMD('-m x')}'`,
  ]
  const encoded = Buffer.from(PGCMD('-m x'), 'utf16le').toString('base64')
  commands.push(`powershell -EncodedCommand ${encoded}`)
  for (const command of commands) {
    const decision = await guard.handler(execFor(command), allowNext)
    assert.equal(decision.kind, 'deny', command)
  }
  assert.equal(requests.length, commands.length, 'each wrapped command reached the approval scan')
})

test('rc.5: persistent Git environment assignments stay unresolved across calls', async () => {
  const config = makeConfig({ persistentShellCommits: 'deny' })
  const { ctx } = makeCtx({ sessionCwd: path.join(ROOT, 'repoA') })
  const seen = []
  const { guard } = makeGuard({ ctx, config, runner: commitRunner(), onRunner: options => seen.push(options.cwd) })
  const envCall = persistentExec('pwsh', `$env:${PGGITENV}='D:/repoB'; Write-Output ok`)
  assert.equal((await runShellCall(guard, envCall)).kind, 'allow')
  const commit = persistentExec('pwsh', `${PGGIT} -C 'D:/repoB' ${PGCOMMIT} -m x`)
  commit.agent = envCall.agent
  const decision = await guard.handler(commit, allowNext)
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /environment|persistent/i)
  assert.equal(seen.length, 0, 'an explicit -C cannot override a poisoned Git environment')
})

test('configured git aliases are resolved before deciding whether to scan', async () => {
  const config = makeConfig({ fullScanOnFirstPush: 'never' })
  const { ctx, requests } = makeCtx({ outcomes: ['rejected'] })
  const base = pushRunner({ diff: patchFor('leak.ts', 1, [`const key = "${SECRET}"`]) })
  const runner = async (args, options) => {
    if (args[0] === 'config' && args[1] === '--get' && args[2] === 'alias.p') return ok('push\n')
    return base(args, options)
  }
  const { guard } = makeGuard({ ctx, config, runner })
  const decision = await guard.handler(execFor('git p origin main'), allowNext)
  assert.equal(decision.kind, 'deny')
  assert.equal(requests.length, 1)
})

test('configured shell-alias chains and inline shell aliases deny fail-closed', async () => {
  const config = makeConfig()
  const { ctx, requests } = makeCtx({ outcomes: ['rejected'] })
  const calls = []
  const runner = async (args, options) => {
    calls.push(args)
    if (args[0] === 'config' && args[1] === '--get' && args[2] === 'alias.up') return ok('!git p\n')
    if (args[0] === 'config' && args[1] === '--get' && args[2] === 'alias.p') return ok('push\n')
    return { ok: false, code: 1, stdout: '', stderr: 'unmocked' }
  }
  const { guard } = makeGuard({ ctx, config, runner })
  for (const command of ['git up origin main', "git -c alias.x='!echo ok' x"]) {
    const decision = await guard.handler(execFor(command), allowNext)
    assert.equal(decision.kind, 'deny', command)
    assert.match(decision.reason, /shell \(!\) alias/, command)
  }
  assert.equal(requests.length, 0)
  assert.equal(calls.some(args => args[0] === 'diff'), false)
})

test('a configured alias whose lookup fails is denied instead of treated as a no-op', async () => {
  const config = makeConfig()
  const { ctx, requests } = makeCtx()
  const runner = async args => {
    if (args[0] === 'config') return { ok: false, code: 128, stdout: '', stderr: 'fatal: bad config' }
    return { ok: false, code: 1, stdout: '', stderr: 'unmocked' }
  }
  const { guard } = makeGuard({ ctx, config, runner })
  const decision = await guard.handler(execFor('git mystery origin main'), allowNext)
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /configured Git alias could not be resolved safely/)
  assert.equal(requests.length, 0)
})

test('approval: never first-push notice reaches the model through post-execute', async () => {
  const config = makeConfig()
  const { ctx } = makeCtx({ policy: 'never', outcomes: ['rejected'] })
  const { guard } = makeGuard({ ctx, config, runner: pushRunner({ diff: '' }) })
  const exec = execFor('git push origin main')
  const decision = await guard.handler(exec, allowNext)
  assert.equal(decision.kind, 'allow')
  const post = await guard.postHandler(exec, okResult(''), acceptNext)
  assert.equal(post.kind, 'accept')
  assert.equal(post.additionalContexts.length, 1)
  assert.equal(post.additionalContexts[0].role, 'user')
  assert.equal(post.additionalContexts[0].source.kind, 'push-privacy-guard')
  assert.match(post.additionalContexts[0].content[0].text, /full-repository scan was skipped/)
  assert.match(post.additionalContexts[0].content[0].text, /approval policy is "never"/)
})

test('an unanswered first-push question fails closed on cancellation', async () => {
  const config = makeConfig()
  const { ctx, requests } = makeCtx({ override: 'ask', outcomes: ['cancelled'] })
  const { guard } = makeGuard({ ctx, config, runner: pushRunner({ diff: '' }) })
  const decision = await guard.handler(execFor('git push origin main'), allowNext)
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /first push requires a full-repository scan decision/)
  assert.match(decision.reason, /cancelled/)
  assert.equal(requests.length, 1)
  assert.equal(isInitialized(loadRepoState(config.repoStateFile), 'D:/repo'), false)
})

test('disabling the guard invalidates tracked persistent-shell cwd until re-established', async () => {
  const config = makeConfig()
  const { ctx } = makeCtx()
  const { guard, logLines } = makeGuard({ ctx, config, runner: commitRunner() })
  const first = persistentExec('pwsh', 'cd sub')
  assert.equal((await runShellCall(guard, first)).kind, 'allow')

  config.enabled = false
  const hidden = persistentExec('pwsh', 'cd other')
  hidden.agent = first.agent
  assert.equal((await runShellCall(guard, hidden)).kind, 'allow')

  config.enabled = true
  const next = persistentExec('pwsh', 'git push origin main')
  next.agent = first.agent
  const decision = await guard.handler(next, allowNext)
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /persistent session/)
  assert.ok(logLines.some(line => line.includes('reason=guard-disabled')))
})

test('disabling during an in-flight persistent command invalidates its cwd on post-execute', async () => {
  const config = makeConfig()
  const { ctx } = makeCtx()
  const { guard, logLines } = makeGuard({ ctx, config, runner: commitRunner() })
  const first = persistentExec('pwsh', 'cd sub')
  assert.equal((await guard.handler(first, allowNext)).kind, 'allow')

  config.enabled = false
  const post = await guard.postHandler(first, okResult(''), acceptNext)
  assert.equal(post.kind, 'accept')

  config.enabled = true
  const next = persistentExec('pwsh', 'git push origin main')
  next.agent = first.agent
  const decision = await guard.handler(next, allowNext)
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /persistent session/)
  assert.ok(logLines.some(line => line.includes('reason=guard-disabled-post')))
})

test('a command-detection exception fails closed for Git-related shell calls', async () => {
  const config = makeConfig()
  const { ctx } = makeCtx()
  const { guard } = makeGuard({ ctx, config, runner: pushRunner() })
  let reads = 0
  const args = new Proxy({ command: 'git push origin main' }, {
    get(target, property, receiver) {
      if (property === 'command') {
        reads += 1
        if (reads === 1) throw new Error('synthetic detection failure')
      }
      return Reflect.get(target, property, receiver)
    },
  })
  const exec = { ...execFor('git push origin main'), arguments: args }
  const decision = await guard.handler(exec, allowNext)
  assert.equal(decision.kind, 'deny')
  assert.match(decision.reason, /command detection failed/)
})

test('an already-aborted call returns cancel without invoking downstream policy', async () => {
  const config = makeConfig()
  const { ctx } = makeCtx()
  const { guard } = makeGuard({ ctx, config, runner: pushRunner() })
  const controller = new AbortController()
  controller.abort()
  let downstream = 0
  const decision = await guard.handler(
    { ...execFor('git push origin main'), signal: controller.signal },
    async () => {
      downstream += 1
      return { kind: 'allow' }
    },
  )
  assert.equal(decision.kind, 'cancel')
  assert.equal(downstream, 0)
})

test('gh repo sync inside a repository always asks because remote state is unverified', async () => {
  const config = makeConfig()
  const { ctx, requests } = makeCtx({ outcomes: ['allowed-once'] })
  const { guard } = makeGuard({ ctx, config, runner: pushRunner({ diff: '' }) })
  const decision = await guard.handler(execFor('gh repo sync'), allowNext)
  assert.equal(decision.kind, 'allow')
  assert.equal(requests.length, 1)
  assert.match(requests[0].reason, /incomplete/)
})

test('a configured alias that stages files keeps its mutation attached to a later commit', async () => {
  const config = makeConfig()
  const { ctx, requests } = makeCtx({ outcomes: ['rejected'] })
  const runner = fakeGit([
    { match: args => args[0] === 'config' && args[1] === '--get' && args[2] === 'alias.s', result: ok('add .\n') },
    { match: contains('rev-parse', '--show-toplevel'), result: ok('D:/repo\n') },
    { match: args => args[0] === 'rev-parse' && args.includes('--verify'), result: ok(`${HEAD}\n`) },
    { match: args => args[0] === 'diff', result: ok('') },
    { match: args => args[0] === 'ls-files', result: ok('new.ts\u0000') },
  ])
  const { guard } = makeGuard({
    ctx,
    config,
    runner,
    readWorkingFile: async () => Buffer.from(`const key = "${SECRET}"\n`),
  })
  const decision = await guard.handler(execFor('git s; git commit -m x'), allowNext)
  assert.equal(decision.kind, 'deny')
  assert.equal(requests.length, 1)
})

test('an inline alias cannot hide a staging built-in before a later commit', async () => {
  const config = makeConfig()
  const { ctx, requests } = makeCtx({ outcomes: ['rejected'] })
  const runner = fakeGit([
    { match: contains('rev-parse', '--show-toplevel'), result: ok('D:/repo\n') },
    { match: args => args[0] === 'rev-parse' && args.includes('--verify'), result: ok(`${HEAD}\n`) },
    { match: args => args[0] === 'diff', result: ok('') },
    { match: args => args[0] === 'ls-files', result: ok('secret.txt\u0000') },
  ])
  const { guard } = makeGuard({
    ctx,
    config,
    runner,
    readWorkingFile: async () => Buffer.from(`const key = "${SECRET}"\n`),
  })
  const decision = await guard.handler(
    execFor('git -c alias.add=status add secret.txt; git commit -m x'),
    allowNext,
  )
  assert.equal(decision.kind, 'deny')
  assert.equal(requests.length, 1)
})
