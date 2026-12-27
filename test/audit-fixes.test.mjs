import { after, test } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import {
  UNRESOLVED_SHELL,
  detectConfiguredGitAlias,
  detectOperations,
} from '../lib/detect.mjs'
import {
  compileRules,
  matchLine,
} from '../lib/rules.mjs'
import {
  extraRulePatternProblem,
  normalizeConfig,
  normalizeExtraRules,
} from '../lib/config.mjs'
import { buildFindingsApproval, buildFullScanQuestion } from '../lib/messages.mjs'
import { dedupeFindings, planPush, scanCommit, scanText } from '../lib/scan.mjs'
import { createGitRunner } from '../lib/git.mjs'
import { CONFIG_FIELDS, createApiHandler } from '../lib/settings-api.mjs'

const ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'privacy-audit-fixes-'))
after(() => {
  try {
    fs.rmSync(ROOT, { recursive: true, force: true })
  } catch {
    /* best effort */
  }
})

const HEAD = 'a'.repeat(40)
const SECRET = 'sk-' + 'Z1y2X3w4V5u6T7s8R9q0P1o2'.slice(0, 24)
const CLIENT = { 'x-privacy-guard': '1' }
const ok = (stdout = '') => ({ ok: true, code: 0, stdout, stderr: '' })
const contains = (...parts) => args => parts.every(part => args.includes(part))

function makeConfig(name, overrides = {}) {
  const caseDir = path.join(ROOT, name)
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

function fakeGit(handlers = []) {
  const calls = []
  const run = async (args, options) => {
    calls.push(args)
    for (const { match, result } of handlers) {
      if (match(args)) return typeof result === 'function' ? result(args, options) : result
    }
    return { ok: false, code: 1, stdout: '', stderr: 'unmocked' }
  }
  run.calls = calls
  return run
}

function detect(tool, command, extra = {}) {
  return detectOperations({
    tool,
    args: { command },
    sessionCwd: tool === 'pwsh' ? 'C:/repo' : '/repo',
    platform: tool === 'pwsh' ? 'win32' : 'linux',
    ...extra,
  })
}

function kinds(ops) {
  return ops.map(op => op.kind)
}

function invoke(handler, { method = 'GET', url = '/privacy-guard/api', headers = CLIENT, body, peer = { principal: { kind: 'owner' } } } = {}) {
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
        let json
        try { json = JSON.parse(payload) } catch { json = undefined }
        resolve({ status, headers: responseHeaders, json })
      },
    }
    Promise.resolve(handler(req, res, peer)).catch(reject)
    setImmediate(() => {
      if (body !== undefined) req.emit('data', Buffer.from(JSON.stringify(body)))
      req.emit('end')
    })
  })
}

test('shell lexing: quotes and line continuations cannot hide commit/push', () => {
  const psCases = [
    "Write-Output 'a\\' ; git push origin main",
    'Write-Output "a\\" ; git push origin main',
    'git `\npush origin main',
  ]
  for (const command of psCases) {
    assert.deepEqual(kinds(detect('pwsh', command)), ['push'], command)
  }
  const posixCases = [
    "echo 'a\\' ; git push origin main",
    'git \\\npush origin main',
    'echo hi; git commit -m "x\\y"',
  ]
  for (const command of posixCases) {
    assert.equal(detect('bash', command).length, 1, command)
  }
  // PowerShell single quotes do not expand command substitutions.
  assert.deepEqual(detect('pwsh', "echo '$(git push origin main)'").length, 0)
  // PowerShell double-quoted backtick is an escape, not a command substitution.
  assert.deepEqual(kinds(detect('pwsh', 'Write-Output "`$(git push origin main)" ; git push')), ['push'])
})

test('grouped flags expose reuse, no-edit and template message uncertainty', () => {
  assert.equal(detect('pwsh', 'git commit -C HEAD')[0].flags.reuseMessage, true)
  assert.equal(detect('pwsh', 'git commit --amend --no-edit')[0].flags.noEdit, true)
  assert.equal(detect('pwsh', 'git commit --template msg.txt')[0].flags.template, true)
  assert.equal(detect('pwsh', 'git commit -t msg.txt')[0].flags.template, true)
})

test('Windows equivalent paths keep same-command git add mutation attached', () => {
  const [commit] = detect(
    'pwsh',
    'git -C C:\\Repo add secret.txt; git -C c:\\repo commit -m x',
  )
  assert.equal(commit.kind, 'commit')
  assert.equal(commit.mutation?.indexMutated, true)
  assert.deepEqual(commit.mutation?.addPaths, ['secret.txt'])
})

test('gh repo sync keeps target, branch and source arguments', () => {
  const [op] = detect(
    'pwsh',
    'gh -R owner/repo repo sync fork --branch dev --source upstream/repo',
  )
  assert.equal(op.kind, 'sync')
  assert.equal(op.target, 'fork')
  assert.equal(op.options['--branch'], 'dev')
  assert.equal(op.options['--source'], 'upstream/repo')
})

test('configured git aliases expand push/commit and shell aliases stay unresolved', () => {
  const push = detectConfiguredGitAlias({
    expansion: 'push',
    args: ['origin', 'main'],
    cwd: 'C:/repo',
    platform: 'win32',
  })
  assert.equal(push.kind, 'push')
  assert.deepEqual(push.positional, ['origin', 'main'])
  assert.equal(push.cwdUnresolved, false)

  const shell = detectConfiguredGitAlias({
    expansion: '!git push origin main',
    args: [],
    cwd: 'C:/repo',
    platform: 'win32',
  })
  assert.equal(shell.kind, 'push')
  assert.equal(shell.cwdUnresolved, true)

  const unknown = detect('pwsh', 'git frobnicate')[0]
  assert.equal(unknown.kind, 'git-unknown')
  assert.equal(unknown.subcommand, 'frobnicate')
})

test('POSIX absolute path rule covers /root and /opt and approval masks paths', () => {
  const config = makeConfig('paths')
  const rules = compileRules(config)
  for (const text of [
    'open /root/project/secret.yml',
    'open /opt/data/checkout/file.txt',
    'open /etc/app/config.yml',
    'open /home/alice/project/file.txt',
  ]) {
    assert.ok(matchLine(rules, text).some(finding => finding.ruleId === 'local-home-path-posix'), text)
  }
  assert.equal(matchLine(rules, 'GET /api/users').some(finding => finding.ruleId === 'local-home-path-posix'), false)
  for (const text of [
    'https://example.com/home/alice/file.txt',
    'https://example.com/var/log/app.log',
    'https://example.com/root/project',
    'https://example.com/opt/app',
    'https://example.com/path?q=/home/alice',
    'src/home/alice/file.txt',
  ]) {
    assert.equal(
      matchLine(rules, text).some(finding => finding.ruleId === 'local-home-path-posix'),
      false,
      text,
    )
  }
  for (const text of [
    '"/home/alice/secret.txt"',
    'file:///home/alice/secret.txt',
    'PATH=/home/alice/bin',
    'cd /opt/app',
  ]) {
    assert.ok(
      matchLine(rules, text).some(finding => finding.ruleId === 'local-home-path-posix'),
      text,
    )
  }

  const finding = matchLine(rules, 'open C:\\Users\\alice\\company\\secret-notes.txt')
    .find(item => item.ruleId === 'local-abs-path-win')
  assert.ok(finding)
  assert.equal(finding.preview, finding.masked)
  assert.doesNotMatch(finding.preview, /alice/i)
  const deduped = dedupeFindings([finding])
  const approval = buildFindingsApproval({
    action: 'commit',
    repo: 'C:/repo',
    findings: deduped,
    maxItems: 20,
  })
  assert.doesNotMatch(approval.reason, /alice/i)
  assert.doesNotMatch(approval.displayReason.en, /alice/i)
  assert.doesNotMatch(approval.displayReason.zh, /alice/i)
})

test('extraRules rejects nested, ambiguous and oversized regex shapes', () => {
  for (const pattern of [
    '(a+)+$',
    '(a|aa)+$',
    'a{2,}{3}',
    '(?:x|y)*',
    'a{2000}',
    '(a)\\1',
    '(?<x>a+)\\k<x>+$',
    'a{0,800}a{0,800}a{0,800}b',
  ]) {
    assert.ok(extraRulePatternProblem(pattern), pattern)
  }
  assert.equal(extraRulePatternProblem('(?:ghp|github)_[A-Za-z0-9]{36}'), undefined)
  assert.equal(extraRulePatternProblem('(?:a)(?:b)(?:c)(?:d)(?:e)(?:f)(?:g)(?:h)(?:i)'), undefined)
  const warnings = []
  const rules = normalizeExtraRules([
    { id: 'evil', pattern: '(a+)+$' },
    { id: 'fine', pattern: 'tenant-[0-9]{4}' },
  ], warnings)
  assert.deepEqual(rules.map(rule => rule.id), ['fine'])
  assert.ok(warnings.some(message => message.includes('evil')))
})

test('custom regex rules run in a timeout-isolated worker and fail closed', () => {
  const config = makeConfig('redos-worker', {
    extraRules: [{ id: 'slow', pattern: 'a+a+a+b$' }],
  })
  const rules = compileRules(config)
  const started = Date.now()
  assert.throws(
    () => matchLine(rules, 'a'.repeat(300)),
    /custom privacy rule evaluation timed out/,
  )
  assert.ok(Date.now() - started < 2500, 'a pathological custom rule must not block the main thread')
})

test('commit messages with reuse, editor, template or shell variables are incomplete', async () => {
  const config = makeConfig('messages')
  const rules = compileRules(config)
  const run = fakeGit([
    { match: args => args[0] === 'rev-parse', result: ok(`${HEAD}\n`) },
    { match: args => args[0] === 'diff', result: ok('') },
  ])
  const cases = [
    ['message-reused', { flags: { reuseMessage: true }, messages: [] }],
    ['message-amend-no-edit', { flags: { amend: true, noEdit: true }, messages: [] }],
    ['message-editor', { flags: {}, messages: [] }],
    ['message-template', { flags: { template: true }, messages: [] }],
    ['message-dynamic', { flags: {}, messages: [UNRESOLVED_SHELL] }],
  ]
  for (const [note, shape] of cases) {
    const result = await scanCommit(run, {
      op: {
        kind: 'commit',
        cwd: 'C:/repo',
        ...shape,
      },
      rules,
      config,
    })
    assert.equal(result.incomplete, true, note)
    assert.ok(result.notes.includes(note), `${note}: ${result.notes.join(',')}`)
  }
  const known = await scanCommit(run, {
    op: { kind: 'commit', cwd: 'C:/repo', flags: {}, messages: ['fix: explicit message'] },
    rules,
    config,
  })
  assert.equal(known.incomplete, false)
})

test('settings save requires base and rejects a concurrent writer inside the editor callback', async () => {
  const config = makeConfig('settings')
  let live = { enabled: true }
  const edits = []
  const ctx = {
    fiber: { entry: { id: 'push-privacy-guard' } },
    get(name) {
      if (name === 'configEditor') {
        return {
          edit: async (entry, change) => {
            live = { enabled: false }
            edits.push({ entry, next: change(live, { ...config }) })
          },
        }
      }
      return undefined
    },
  }
  const handler = createApiHandler({ ctx, config, rules: [] })
  const base = Object.fromEntries(CONFIG_FIELDS.map(field => [field.key, config[field.key]]))

  const missing = await invoke(handler, {
    method: 'POST',
    body: { action: 'save-config', values: { enabled: true } },
  })
  assert.equal(missing.status, 400)
  assert.equal(missing.json.error, 'base-required')
  const incomplete = await invoke(handler, {
    method: 'POST',
    body: { action: 'save-config', values: { enabled: true }, base: { enabled: true } },
  })
  assert.equal(incomplete.status, 400)
  assert.equal(incomplete.json.error, 'base-incomplete')

  const conflict = await invoke(handler, {
    method: 'POST',
    body: { action: 'save-config', values: { enabled: true }, base },
  })
  assert.equal(conflict.status, 409)
  assert.equal(conflict.json.error, 'conflict')
  assert.ok(conflict.json.fields.includes('enabled'))
  assert.equal(edits.length, 0)
})

test('settings save refuses ReDoS-shaped extraRules before writing', async () => {
  const config = makeConfig('settings-redos')
  const edits = []
  const ctx = {
    fiber: { entry: { id: 'push-privacy-guard' } },
    get(name) {
      if (name === 'configEditor') {
        return {
          edit: async (entry, change) => {
            edits.push({ entry, next: change({}, { ...config }) })
          },
        }
      }
      return undefined
    },
  }
  const handler = createApiHandler({ ctx, config, rules: [] })
  const base = Object.fromEntries(CONFIG_FIELDS.map(field => [field.key, config[field.key]]))
  const result = await invoke(handler, {
    method: 'POST',
    body: {
      action: 'save-config',
      base,
      values: { extraRules: [{ id: 'evil', pattern: '(a+)+$' }] },
    },
  })
  assert.equal(result.status, 400)
  assert.equal(edits.length, 0)
})

test('unresolved variable remotes and refspecs are never treated as nothing-to-push', async () => {
  const run = fakeGit([
    { match: args => args[0] === 'remote', result: ok('origin\n') },
  ])
  for (const positional of [['origin', '$BRANCH'], ['$REMOTE', 'main']]) {
    const plan = await planPush(run, {
      op: { kind: 'push', flags: {}, positional },
      config: makeConfig('unresolved-vars'),
    })
    assert.ok(typeof plan.error === 'string', JSON.stringify(positional))
    assert.match(plan.error, /unresolved shell expansion/)
    assert.notEqual(plan.empty, true)
  }
})

test('git runner observes the abort signal and reports cancellation', async () => {
  const controller = new AbortController()
  let seenSignal
  const runner = createGitRunner({
    cwd: ROOT,
    signal: controller.signal,
    exec: async (_command, _args, options) => {
      seenSignal = options.signal
      return await new Promise((_resolve, reject) => {
        options.signal.addEventListener('abort', () => {
          const error = new Error('aborted')
          error.name = 'AbortError'
          reject(error)
        })
      })
    },
  })
  const pending = runner(['status'])
  controller.abort()
  const result = await pending
  assert.equal(seenSignal, controller.signal)
  assert.equal(result.ok, false)
  assert.equal(result.aborted, true)
  assert.equal(result.error, 'aborted')
})

test('grouped, array and process substitutions are walked recursively', () => {
  assert.deepEqual(kinds(detect('pwsh', 'Write-Output (git push origin main)')), ['push'])
  assert.deepEqual(kinds(detect('pwsh', '@(git push origin main)')), ['push'])
  assert.deepEqual(kinds(detect('pwsh', 'Write-Output (git commit -m "x")')), ['commit'])
  assert.deepEqual(kinds(detect('bash', 'cat <(git push origin main)')), ['push'])
  assert.deepEqual(kinds(detect('bash', 'cat >(git commit -m x)')), ['commit'])
  assert.deepEqual(kinds(detect('bash', '(git push origin main)')), ['push'])
})

test('unquoted command substitutions stay unresolved and cannot split commit or push tokens', async () => {
  const commitOp = detect('pwsh', 'git commit -m $(cat /tmp/msg.txt)')[0]
  assert.deepEqual(commitOp.messages, [UNRESOLVED_SHELL])
  assert.deepEqual(commitOp.pathspecs, [])
  const config = makeConfig('substitution-markers')
  const rules = compileRules(config)
  const run = fakeGit([
    { match: args => args[0] === 'rev-parse', result: ok(`${HEAD}\n`) },
    { match: args => args[0] === 'diff', result: ok('') },
  ])
  const commitScan = await scanCommit(run, { op: commitOp, rules, config })
  assert.equal(commitScan.incomplete, true)
  assert.ok(commitScan.notes.includes('message-dynamic'))

  for (const [tool, command] of [
    ['pwsh', 'git push origin $(cat /tmp/ref)'],
    ['bash', 'git push origin $(cat /tmp/ref)'],
    ['bash', 'git push origin `echo refs/tags/leak`'],
  ]) {
    const pushOp = detect(tool, command)[0]
    assert.deepEqual(pushOp.positional, ['origin', UNRESOLVED_SHELL], command)
    const plan = await planPush(
      fakeGit([{ match: args => args[0] === 'remote', result: ok('origin\n') }]),
      { op: pushOp, config },
    )
    assert.match(plan.error, /unresolved shell expansion/, command)
    assert.notEqual(plan.empty, true, command)
  }
})

test('push --repo selects the repository and keeps every positional as a refspec', async () => {
  for (const command of [
    'git push --repo=origin feature',
    'git push feature --repo=origin',
    'git push --repo origin feature main',
  ]) {
    const op = detect('pwsh', command)[0]
    assert.equal(op.kind, 'push', command)
    assert.equal(op.remote, 'origin', command)
    assert.equal(op.repoOption, 'origin', command)
    assert.deepEqual(op.positional, command.includes('main') ? ['feature', 'main'] : ['feature'], command)
  }
  const dynamic = detect('pwsh', 'git push --repo=$REMOTE feature')[0]
  assert.equal(dynamic.repoOption, UNRESOLVED_SHELL)
  const plan = await planPush(
    fakeGit([{ match: args => args[0] === 'remote', result: ok('origin\n') }]),
    { op: dynamic, config: makeConfig('repo-option') },
  )
  assert.match(plan.error, /unresolved shell expansion/)
  assert.notEqual(plan.empty, true)
})

test('built-in push and commit win over inline aliases; shell aliases fail closed', () => {
  assert.equal(detect('pwsh', 'git -c alias.push=status push origin main')[0].kind, 'push')
  assert.equal(detect('pwsh', 'git -c alias.commit=status commit -m x')[0].kind, 'commit')
  const shell = detect('pwsh', "git -c alias.s='!echo ok' s")[0]
  assert.equal(shell.kind, 'shell-alias')
  assert.equal(shell.shellAlias, true)
  const chain = detectConfiguredGitAlias({
    expansion: '!git p',
    args: [],
    cwd: 'C:/repo',
    platform: 'win32',
  })
  assert.equal(chain.kind, 'shell-alias')
  assert.equal(chain.shellAlias, true)
})

test('PowerShell abbreviations and Start-Process or env -S wrappers are resolved or fail closed', () => {
  const encoded = Buffer.from('git push origin main', 'utf16le').toString('base64')
  for (const command of [
    'powershell -NoProfile -Co "git push origin main"',
    `powershell -NoProfile -ec ${encoded}`,
    "Start-Process -FilePath git -ArgumentList 'push origin main'",
    "Start-Process -FilePath git -ArgumentList 'push','origin','main'",
  ]) {
    assert.deepEqual(kinds(detect('pwsh', command)), ['push'], command)
  }
  assert.deepEqual(kinds(detect('bash', "env -S 'git push origin main'")), ['push'])

  for (const [tool, command] of [
    ['pwsh', "Start-Process -FilePath $exe -ArgumentList 'push origin main'"],
    ['pwsh', "Start-Process -FilePath git -ArgumentList $args"],
    ['bash', 'env -S $SCRIPT'],
  ]) {
    const operation = detect(tool, command)[0]
    assert.equal(operation.kind, 'shell-alias', command)
    assert.equal(operation.shellAlias, true, command)
  }
})

test('PowerShell assignment statements keep their right-hand command inspectable', () => {
  assert.deepEqual(kinds(detect('pwsh', '$x = git push origin main')), ['push'])
  assert.deepEqual(kinds(detect('pwsh', '$x=git push origin main')), ['push'])
  assert.deepEqual(kinds(detect('pwsh', '$msg = git commit -m x')), ['commit'])
})

test('quoted or escaped variable-looking commit text stays literal', async () => {
  const config = makeConfig('quoted-variables')
  const rules = compileRules(config)
  const run = fakeGit([
    { match: args => args[0] === 'rev-parse', result: ok(`${HEAD}\n`) },
    { match: args => args[0] === 'diff', result: ok('') },
  ])
  for (const [tool, command] of [
    ['pwsh', "git commit -m '$HOME'"],
    ['pwsh', 'git commit -m "`$HOME"'],
    ['bash', "git commit -m '$HOME'"],
    ['bash', 'git commit -m "\\$HOME"'],
  ]) {
    const op = detect(tool, command)[0]
    assert.deepEqual(op.messages, ['$HOME'], command)
    const result = await scanCommit(run, { op, rules, config })
    assert.equal(result.incomplete, false, command)
    assert.equal(result.notes.includes('message-dynamic'), false, command)
  }
  for (const [tool, command] of [
    ['pwsh', 'git commit -m $HOME'],
    ['bash', 'git commit -m $HOME'],
  ]) {
    const op = detect(tool, command)[0]
    assert.deepEqual(op.messages, [UNRESOLVED_SHELL], command)
    const result = await scanCommit(run, { op, rules, config })
    assert.equal(result.incomplete, true, command)
    assert.ok(result.notes.includes('message-dynamic'), command)
  }
})

test('approval and first-push texts hide user names in repository paths', () => {
  const config = makeConfig('mask-repo')
  const rules = compileRules(config)
  const finding = matchLine(rules, `const key = "${SECRET}"`)[0]
  const findings = dedupeFindings([finding])
  for (const repo of [
    'C:/Users/alice/company/repo',
    'C:\\Users\\alice\\company\\repo',
    '/home/alice/company/repo',
  ]) {
    const approval = buildFindingsApproval({ action: 'push', repo, findings })
    assert.doesNotMatch(approval.reason, /alice/i, repo)
    assert.doesNotMatch(approval.displayReason.en, /alice/i, repo)
    assert.doesNotMatch(approval.displayReason.zh, /alice/i, repo)
    const question = buildFullScanQuestion(repo)
    assert.doesNotMatch(question.reason, /alice/i, repo)
    assert.doesNotMatch(question.displayReason.en, /alice/i, repo)
    assert.doesNotMatch(question.displayReason.zh, /alice/i, repo)
  }
  const rootQuestion = buildFullScanQuestion('/root/company/repo')
  assert.doesNotMatch(rootQuestion.reason, /\/root\//)
  assert.doesNotMatch(rootQuestion.displayReason.en, /\/root\//)
  assert.doesNotMatch(rootQuestion.displayReason.zh, /\/root\//)
})

test('inline aliases cannot replace any built-in Git command', () => {
  assert.deepEqual(kinds(detect('pwsh', 'git -c alias.add=status add --dry-run README.md')), [])
  assert.deepEqual(kinds(detect('pwsh', 'git -c alias.add=push add --dry-run README.md')), [])
  assert.deepEqual(kinds(detect('pwsh', 'git -c alias.rebase=push rebase main')), [])
  assert.deepEqual(kinds(detect('pwsh', 'git -c alias.tag=push tag v1')), [])
  const addCommit = detect('pwsh', 'git -c alias.add=status add secret.txt; git commit -m x')[0]
  assert.equal(addCommit.kind, 'commit')
  assert.equal(addCommit.mutation.indexMutated, true)
  assert.equal(addCommit.mutation.mayAddUntracked, true)
  assert.deepEqual(addCommit.mutation.addPaths, ['secret.txt'])

  for (const command of [
    'git -c alias.rebase=status rebase main; git commit -m x',
    'git -c alias.checkout=status checkout other; git commit -m x',
    'git -c alias.revert=status revert HEAD; git commit -m x',
  ]) {
    const operation = detect('pwsh', command)[0]
    assert.equal(operation.kind, 'commit', command)
    assert.equal(operation.worktreeMutated, true, command)
  }
  const stageCommit = detect('pwsh', 'git -c alias.stage=status stage secret.txt; git commit -m x')[0]
  assert.equal(stageCommit.mutation.indexMutated, true)
  assert.equal(stageCommit.mutation.mayAddUntracked, true)
  assert.deepEqual(kinds(detect('pwsh', 'git -c alias.tag=status tag v1')), [])
  assert.deepEqual(kinds(detect('pwsh', 'git -c alias.s=status s')), [])
})

test('Bash ANSI-C quoting decodes static command names, subcommands, refspecs and messages', async () => {
  const ansiHex = value =>
    [...value].map(char => `\\x${char.charCodeAt(0).toString(16).padStart(2, '0')}`).join('')

  assert.deepEqual(kinds(detect('bash', "$'\\x67\\x69\\x74' push origin main")), ['push'])
  assert.deepEqual(kinds(detect('bash', "git $'\\x70'ush origin main")), ['push'])
  const push = detect('bash', "git push origin $'\\x6d\\x61\\x69\\x6e'")[0]
  assert.deepEqual(push.positional, ['origin', 'main'])

  const config = makeConfig('ansi-c-secret')
  const rules = compileRules(config)
  const command = `git commit -m $'${ansiHex(SECRET)}'`
  const op = detect('bash', command)[0]
  assert.deepEqual(op.messages, [SECRET])
  const run = fakeGit([
    { match: args => args[0] === 'rev-parse', result: ok(`${HEAD}\n`) },
    { match: args => args[0] === 'diff', result: ok('') },
  ])
  const scan = await scanCommit(run, { op, rules, config })
  assert.equal(scan.incomplete, false)
  assert.ok(
    scan.findings.some(finding => finding.file === '<commit message>' && finding.ruleId === 'openai-key'),
  )

  const invalid = detect('bash', "git $'\\q'ush origin main")[0]
  assert.equal(invalid.kind, 'shell-alias')
  assert.equal(invalid.shellAlias, true)
})

test('POSIX shells reading scripts from here-strings, pipelines or process substitution are inspected', () => {
  for (const command of [
    "bash <<< 'git push origin main'",
    "bash<<<'git push origin main'",
    "printf '%s\\n' 'git push origin main' | bash",
    "echo 'git push origin main' | sh",
    "bash <(printf 'git push origin main')",
    "echo 'git push origin main' |& bash",
    "bash <<< $'\\x67\\x69\\x74 push origin main'",
  ]) {
    assert.deepEqual(kinds(detect('bash', command)), ['push'], command)
  }

  for (const command of [
    "echo 'git push origin main'",
    "printf '%s\\n' 'git push origin main'",
    "bash <<< 'git status'",
    "printf '%s\\n' 'git status' | bash",
    "bash <(printf 'git status')",
    "bash -c 'git status'",
    'bash --version',
    "bash -n -c 'git push origin main'",
  ]) {
    assert.deepEqual(kinds(detect('bash', command)), [], command)
  }

  for (const command of [
    'bash <<< $SCRIPT',
    'cat script.sh | bash',
    'bash script.sh',
    'bash < script.sh',
  ]) {
    const operation = detect('bash', command)[0]
    assert.equal(operation.kind, 'shell-alias', command)
    assert.equal(operation.shellAlias, true, command)
  }
})

test('custom-rule workers are reused across consecutive matchLine and scanText calls', () => {
  const config = makeConfig('worker-reuse', {
    extraRules: [{ id: 'tenant', pattern: 'tenant-[0-9]{4}' }],
  })
  const rules = compileRules(config)
  const started = Date.now()
  for (let index = 0; index < 100; index += 1) {
    const findings = matchLine(rules, `line ${index} tenant-${String(index).padStart(4, '0')}`)
    assert.ok(findings.some(finding => finding.ruleId === 'tenant'))
  }
  const lineElapsed = Date.now() - started
  assert.ok(lineElapsed < 2500, `100 custom-rule lines took ${lineElapsed}ms`)

  const scanStarted = Date.now()
  const text = Array.from(
    { length: 100 },
    (_, index) => `line ${index} tenant-${String(index).padStart(4, '0')}`,
  ).join('\n')
  const result = scanText(text, { file: 'a.txt', rules, config })
  const scanElapsed = Date.now() - scanStarted
  assert.equal(result.findings.length, 100)
  assert.ok(scanElapsed < 2500, `100-line scanText took ${scanElapsed}ms`)
})

test('PowerShell splatting is only recognized at token start', () => {
  const email = detect('pwsh', 'git commit -m user@example.com')[0]
  assert.deepEqual(email.messages, ['user@example.com'])
  assert.equal(email.cwdUnresolved, false)

  const ssh = detect('pwsh', 'git push git@github.com:owner/repo.git main')[0]
  assert.deepEqual(ssh.positional, ['git@github.com:owner/repo.git', 'main'])
  assert.equal(ssh.cwdUnresolved, false)

  const https = detect('pwsh', 'git push https://user@example.com/owner/repo.git main')[0]
  assert.deepEqual(https.positional, ['https://user@example.com/owner/repo.git', 'main'])
  assert.equal(https.cwdUnresolved, false)

  const pushSplat = detect('pwsh', 'git push @args')[0]
  assert.deepEqual(pushSplat.positional, [UNRESOLVED_SHELL])
  const commitSplat = detect('pwsh', 'git commit -m @args')[0]
  assert.deepEqual(commitSplat.messages, [UNRESOLVED_SHELL])
  const quoted = detect('pwsh', 'git commit -m "@args"')[0]
  assert.deepEqual(quoted.messages, ['@args'])
})
