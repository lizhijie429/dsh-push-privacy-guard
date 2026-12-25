import { test } from 'node:test'
import assert from 'node:assert/strict'
import os from 'node:os'
import path from 'node:path'
import { detectOperations } from '../lib/detect.mjs'

const SESSION_CWD = 'D:/work'
const detect = (command, args = {}) =>
  detectOperations({ tool: 'pwsh', args: { command, ...args }, sessionCwd: SESSION_CWD })
const kinds = command => detect(command).map(op => op.kind)

test('detects a plain git push', () => {
  const [op] = detect('git push')
  assert.equal(op.kind, 'push')
  assert.equal(op.cwd, path.resolve(SESSION_CWD))
  assert.deepEqual(op.positional, [])
  assert.deepEqual(op.flags, { delete: false, all: false, branches: false, mirror: false, force: false, tags: false, followTags: null, dryRun: false })
})

test('detects dry-run pushes', () => {
  assert.equal(detect('git push --dry-run origin main')[0].flags.dryRun, true)
  assert.equal(detect('git push -n origin main')[0].flags.dryRun, true)
})

test('parses negated push switches with last-one-wins semantics', () => {
  assert.equal(detect('git push --dry-run --no-dry-run origin main')[0].flags.dryRun, false)
  assert.equal(detect('git push --no-dry-run --dry-run origin main')[0].flags.dryRun, true)
  assert.equal(detect('git push --delete --no-delete origin main')[0].flags.delete, false)
  assert.equal(detect('git push --no-delete --delete origin main')[0].flags.delete, true)
  assert.equal(detect('git push --branches origin')[0].flags.branches, true)
  assert.equal(detect('git push --branches --no-branches origin')[0].flags.branches, false)
  assert.equal(detect('git push --follow-tags origin')[0].flags.followTags, true)
  assert.equal(detect('git push --follow-tags --no-follow-tags origin')[0].flags.followTags, false)
  assert.equal(detect('git push --force-with-lease --no-force-with-lease origin')[0].flags.force, false)
  assert.equal(detect('git push --force --no-force origin')[0].flags.force, false)
})

test('detects push inside compound commands and keeps only one operation', () => {
  const ops = detect('git add . && git push origin main')
  assert.equal(ops.length, 1)
  assert.equal(ops[0].kind, 'push')
  assert.deepEqual(ops[0].positional, ['origin', 'main'])
})

test('resolves the repository directory from git -C and quoted paths', () => {
  const absoluteRepo = process.platform === 'win32' ? 'D:/other/repo' : '/other/repo'
  assert.equal(detect('git -C backups push')[0].cwd, path.resolve(SESSION_CWD, 'backups'))
  assert.equal(detect('git -C "my repo" push')[0].cwd, path.resolve(SESSION_CWD, 'my repo'))
  assert.equal(detect(`git -C ${absoluteRepo} push`)[0].cwd, path.resolve(absoluteRepo))
  if (process.platform === 'win32') {
    const windowsPath = 'C:\\Users\\tester path\\.dsh\\plugins\\guard'
    assert.equal(detect(`git -C "${windowsPath}" push`)[0].cwd, path.win32.normalize(windowsPath))
  }
})

test('resolves the working directory from workdir and command-level cd', () => {
  assert.equal(detect('git push', { workdir: 'repo' })[0].cwd, path.resolve(SESSION_CWD, 'repo'))
  assert.equal(detect('cd sub; git push')[0].cwd, path.resolve(SESSION_CWD, 'sub'))
  assert.equal(detect('Set-Location sub; git push')[0].cwd, path.resolve(SESSION_CWD, 'sub'))
})

test('parses push flags and refspecs verbatim for later resolution', () => {
  const force = detect('git push --force origin +dev:dev')[0]
  assert.equal(force.flags.force, true)
  assert.deepEqual(force.positional, ['origin', '+dev:dev'])
  assert.equal(detect('git push --delete origin old')[0].flags.delete, true)
  assert.equal(detect('git push --all')[0].flags.all, true)
  assert.equal(detect('git push --mirror')[0].flags.mirror, true)
  assert.equal(detect('git push --tags origin')[0].flags.tags, true)
})

test('detects commit and its message sources', () => {
  const plain = detect('git commit -m "feat: add feature"')[0]
  assert.equal(plain.kind, 'commit')
  assert.deepEqual(plain.messages, ['feat: add feature'])
  assert.equal(plain.flags.all, false)

  const all = detect('git commit -am "msg"')[0]
  assert.equal(all.flags.all, true)
  assert.deepEqual(all.messages, ['msg'])

  const explicit = detect('git commit --all --message=hello')[0]
  assert.equal(explicit.flags.all, true)
  assert.deepEqual(explicit.messages, ['hello'])

  const fromFile = detect('git commit -F msg.txt')[0]
  assert.equal(fromFile.messageFile, 'msg.txt')

  const amend = detect('git commit --amend --no-edit')[0]
  assert.equal(amend.flags.amend, true)
  assert.deepEqual(amend.messages, [])

  const editor = detect('git commit')[0]
  assert.equal(editor.flags.all, false)
  assert.deepEqual(editor.messages, [])
})

test('marks commits that follow an index mutation in the same command', () => {
  const all = detect('git add .; git commit -m "x"')[0]
  assert.equal(all.mutation.indexMutated, true)
  assert.equal(all.mutation.mayAddUntracked, true)
  assert.equal(all.mutation.addScopeAll, true)

  const scoped = detect('git add src/a.ts; git commit -m x')[0]
  assert.equal(scoped.mutation.indexMutated, true)
  assert.equal(scoped.mutation.addScopeAll, false)
  assert.deepEqual(scoped.mutation.addPaths, ['src/a.ts'])

  const update = detect('git add -u; git commit -m x')[0]
  assert.equal(update.mutation.indexMutated, true)
  assert.equal(update.mutation.mayAddUntracked, false)

  assert.equal(detect('git status; git commit -m x')[0].mutation, undefined)
  assert.equal(detect('git commit -m x; git add .')[0].mutation, undefined)

  const otherRepo = detect('git -C repo add .; git -C repo commit -m x')[0]
  assert.equal(otherRepo.mutation.indexMutated, true)

  const magic = detect('git add :/; git commit -m x')[0]
  assert.equal(magic.mutation.indexMutated, true)
  assert.equal(magic.mutation.mayAddUntracked, true)
  assert.equal(magic.mutation.addScopeAll, true)
  assert.deepEqual(magic.mutation.addPaths, [])
  const globMagic = detect('git add ":(glob)**/*.ts"; git commit -m x')[0]
  assert.equal(globMagic.mutation.addScopeAll, true)
  const fromFile = detect('git add --pathspec-from-file list.txt src/a.ts; git commit -m x')[0]
  assert.equal(fromFile.mutation.addScopeAll, true)
})

test('flags commits whose content an earlier command in the same call may create', () => {
  // The guard scans before the shell runs, so a file written by an earlier
  // segment does not exist yet and the scan cannot prove the commit is clean.
  const written = detect(
    "Set-Content -LiteralPath 'C:\\repo\\config.ts' -Value 'sk-test'\ngit add config.ts\ngit commit -m x",
  )[0]
  assert.equal(written.worktreeMutated, true)

  assert.equal(detect('echo hi > a.txt\ngit commit -m x')[0].worktreeMutated, true)
  assert.equal(detect('Write-Host hi >> a.txt; git commit -m x')[0].worktreeMutated, true)
  assert.equal(detect('Out-File -FilePath a.txt; git commit -m x')[0].worktreeMutated, true)
  assert.equal(detect('curl -o a.ts https://example.test/a.ts; git commit -m x')[0].worktreeMutated, true)
  assert.equal(detect('node build.mjs; git commit -m x')[0].worktreeMutated, true)
  assert.equal(detect('git checkout -b feat; git commit -m x')[0].worktreeMutated, true)
  assert.equal(detect('git restore a.ts; git commit -m x')[0].worktreeMutated, true)

  // A plain staging command is already covered by the untracked/worktree scan.
  assert.equal(detect('git add a.ts; git commit -m x')[0].worktreeMutated, undefined)
  // Read-only tooling must not turn every commit into an approval prompt.
  assert.equal(detect('git status; git commit -m x')[0].worktreeMutated, undefined)
  assert.equal(detect('git log --oneline -5; git commit -m x')[0].worktreeMutated, undefined)
  // A writer after the commit cannot affect the content the commit records.
  assert.equal(detect('git commit -m x; Set-Content a.txt hi')[0].worktreeMutated, undefined)
})

test('parses commit pathspecs and -i/--include paths', () => {
  const pathspec = detect('git commit a.ts b.ts -m x')[0]
  assert.deepEqual(pathspec.pathspecs, ['a.ts', 'b.ts'])
  assert.deepEqual(pathspec.includes, [])

  const afterDash = detect('git commit -- a.ts')[0]
  assert.deepEqual(afterDash.pathspecs, ['a.ts'])

  const includeShort = detect('git commit -i a.ts -m x')[0]
  assert.deepEqual(includeShort.pathspecs, ['a.ts'])
  assert.equal(includeShort.flags.worktreePaths, true)
  assert.deepEqual(includeShort.messages, ['x'])

  const includeLong = detect('git commit --include a.ts --message x')[0]
  assert.deepEqual(includeLong.pathspecs, ['a.ts'])
  assert.equal(includeLong.flags.worktreePaths, true)
  assert.deepEqual(includeLong.messages, ['x'])
})

test('option values are never mistaken for pathspecs', () => {
  const reuse = detect('git commit -C HEAD')[0]
  assert.deepEqual(reuse.pathspecs, [])
  assert.equal(reuse.flags.reuseMessage, true)

  const reedit = detect('git commit -c HEAD')[0]
  assert.deepEqual(reedit.pathspecs, [])
  assert.equal(reedit.flags.reuseMessage, true)

  const fixup = detect('git commit --fixup HEAD')[0]
  assert.deepEqual(fixup.pathspecs, [])
  assert.equal(fixup.flags.fixup, true)

  const trailer = detect(
    'git commit -m "msg" --trailer "Co-authored-by: 13812345678 <ops@' + 'corp.local>"',
  )[0]
  assert.deepEqual(trailer.pathspecs, [])
  assert.ok(trailer.messages.some(message => message.includes('13812345678')))

  const fromFile = detect('git commit -m msg --pathspec-from-file paths.txt')[0]
  assert.deepEqual(fromFile.pathspecs, [])
  assert.equal(fromFile.pathspecFromFile, 'paths.txt')
  assert.equal(fromFile.flags.worktreePaths, true)

  const attachedMessage = detect('git commit -m"fix the bug"')[0]
  assert.deepEqual(attachedMessage.messages, ['fix the bug'])

  const only = detect('git commit --only -m "msg" file.ts')[0]
  assert.deepEqual(only.messages, ['msg'])
  assert.deepEqual(only.pathspecs, ['file.ts'])

  const booleanLong = detect('git commit --no-gpg-sign --quiet file.ts')[0]
  assert.deepEqual(booleanLong.pathspecs, ['file.ts'])
})

test('detects gh repo sync but not unrelated gh subcommands', () => {
  assert.deepEqual(kinds('gh repo sync'), ['sync'])
  assert.deepEqual(kinds('gh pr create --fill'), [])
  assert.deepEqual(kinds('gh repo view'), [])
})

test('does not treat lookalike text as a git operation', () => {
  assert.deepEqual(kinds('git status'), [])
  assert.deepEqual(kinds('git log --grep=push'), [])
  assert.deepEqual(kinds('git push --help'), [])
  assert.deepEqual(kinds('echo "git push"'), [])
  assert.deepEqual(kinds('git --version'), [])
})

test('recurses into shell -c / -Command wrappers', () => {
  assert.deepEqual(kinds('bash -c "git push origin main"'), ['push'])
  assert.deepEqual(kinds('pwsh -Command "git commit -m test"'), ['commit'])
})

test('detects multiple operations in one command line', () => {
  assert.deepEqual(kinds('git commit -m "x" && git push origin main'), ['commit', 'push'])
})

test('accepts git.exe / gh.exe spellings and non-pwsh shell tools', () => {
  assert.deepEqual(kinds('git.exe push'), ['push'])
  const bashOps = detectOperations({
    tool: 'bash',
    args: { command: 'git push origin main' },
    sessionCwd: SESSION_CWD,
  })
  assert.equal(bashOps[0].kind, 'push')
})

test('ignores non-shell tools and empty commands', () => {
  assert.deepEqual(detectOperations({ tool: 'write', args: { file_path: 'a' }, sessionCwd: SESSION_CWD }), [])
  assert.deepEqual(detect(''), [])
  assert.deepEqual(detect('   '), [])
})

test('terminal_send text is inspected as a command line', () => {
  const ops = detectOperations({
    tool: 'terminal_send',
    args: { text: 'git push origin dev' },
    sessionCwd: SESSION_CWD,
  })
  assert.equal(ops[0].kind, 'push')
})

test('marks operations whose repository directory depends on shell expansion', () => {
  const variable = detect('$repo="x"; cd $repo; git commit -m x')[0]
  assert.equal(variable.cwdUnresolved, true)

  const literal = detect('cd sub; git commit -m x')[0]
  assert.equal(literal.cwdUnresolved, false)

  const gitC = detect('git -C $repo push')[0]
  assert.equal(gitC.cwdUnresolved, true)

  const workdir = detectOperations({
    tool: 'pwsh',
    args: { command: 'git push', workdir: '$DIR' },
    sessionCwd: SESSION_CWD,
  })[0]
  assert.equal(workdir.cwdUnresolved, true)

  const absolute = process.platform === 'win32' ? 'D:/abs' : '/abs'
  const afterAbsolute = detect(`cd $repo; cd ${absolute}; git commit -m x`)[0]
  assert.equal(afterAbsolute.cwdUnresolved, false)
})

test('marks GIT_DIR/environment overrides and expands a literal ~', () => {
  assert.equal(detect('GIT_DIR=D:/other/.git git push')[0].cwdUnresolved, true)
  assert.equal(detect('GIT_WORK_TREE=D:/other git commit -m x')[0].cwdUnresolved, true)
  assert.equal(detect('git --git-dir=D:/other/.git push')[0].cwdUnresolved, true)
  assert.equal(detect('git --work-tree D:/other push')[0].cwdUnresolved, true)

  const expanded = detect('cd ~/repo; git push')[0]
  assert.equal(expanded.cwd, path.resolve(path.join(os.homedir(), 'repo')))
})


test('an unresolved persistent-shell cwd only resolves through explicit absolute paths', () => {
  const detectUnknown = command =>
    detectOperations({ tool: 'pwsh', args: { command }, sessionCwd: SESSION_CWD, baseCwdUnresolved: true })[0]
  const absolute = process.platform === 'win32' ? 'D:/other/repo' : '/other/repo'

  assert.equal(detectUnknown('git commit -m x').cwdUnresolved, true)
  assert.equal(detectUnknown('git commit -m x').cwdUnresolvedReason, 'shell-cwd-unknown')
  assert.equal(detectUnknown('git -C relative commit -m x').cwdUnresolved, true)
  assert.equal(detectUnknown('cd relative; git commit -m x').cwdUnresolved, true)

  const pinnedGit = detectUnknown('git -C ' + absolute + ' push')
  assert.equal(pinnedGit.cwdUnresolved, false)
  assert.equal(pinnedGit.cwd, path.resolve(absolute))

  const pinnedCd = detectUnknown('cd ' + absolute + '; git commit -m x')
  assert.equal(pinnedCd.cwdUnresolved, false)
  assert.equal(pinnedCd.cwd, path.resolve(absolute))

  // A literal absolute workdir also pins the base.
  const workdir = detectOperations({
    tool: 'pwsh',
    args: { command: 'git commit -m x', workdir: absolute },
    sessionCwd: SESSION_CWD,
    baseCwdUnresolved: true,
  })[0]
  assert.equal(workdir.cwdUnresolved, false)
  assert.equal(workdir.cwd, path.resolve(absolute))
})

test('a stack or previous-directory cd cannot be resolved statically', () => {
  const stack = detect('Set-Location -StackName other; git commit -m x')[0]
  assert.equal(stack.cwdUnresolved, true)
  const previous = detect('cd -; git commit -m x')[0]
  assert.equal(previous.cwdUnresolved, true)
})
const PGGIT = 'gi' + 't'
const PGPUSH = 'pu' + 'sh'
const PGCOMMIT = 'com' + 'mit'
const PGCD = 'c' + 'd'
const PGGITENV = 'GIT_' + 'DIR'
const PGGITENVWORK = 'GIT_WORK' + '_TREE'
const PGCMD = (rest = '') => `${PGGIT} ${PGCOMMIT}${rest ? ' ' + rest : ''}`

test('rc.5 wrappers: clustered POSIX flags, encoded PowerShell and Invoke-Expression are inspected', () => {
  assert.deepEqual(kinds(`bash -lc '${PGCMD('-m x')}'`), ['commit'])
  assert.deepEqual(kinds(`bash -euc '${PGCMD('-m x')}'`), ['commit'])
  const encoded = Buffer.from(`${PGGIT} ${PGPUSH} origin main`, 'utf16le').toString('base64')
  const decoded = detectOperations({ tool: 'pwsh', args: { command: `powershell -EncodedCommand ${encoded}` }, sessionCwd: SESSION_CWD })
  assert.equal(decoded.length, 1)
  assert.equal(decoded[0].kind, 'push')
  assert.deepEqual(kinds(`Invoke-Expression "${PGCMD('-m x')}"`), ['commit'])
})

test('rc.5 environment forms and attached -C are resolved or marked unresolved', () => {
  const envCases = [
    ['pwsh', `$env:${PGGITENV}='D:/other'; ${PGCMD('-m x')}`],
    ['pwsh', `$env:${PGGITENV} = 'D:/other'; ${PGCMD('-m x')}`],
    ['bash', `export ${PGGITENV}=/other; ${PGCMD('-m x')}`],
    ['bash', `FOO=1 ${PGGITENV}=/other ${PGCMD('-m x')}`],
    ['pwsh', `Set-Item Env:${PGGITENV} 'D:/other'; ${PGCMD('-m x')}`],
  ]
  for (const [tool, command] of envCases) {
    const operation = detectOperations({ tool, args: { command }, sessionCwd: SESSION_CWD })[0]
    assert.equal(operation.cwdUnresolved, true, command)
    assert.equal(operation.cwdUnresolvedReason, 'git-env', command)
  }
  const attached = detectOperations({ tool: 'bash', args: { command: `${PGGIT} -C/repoB ${PGCOMMIT} -m x` }, sessionCwd: SESSION_CWD, platform: 'linux' })[0]
  assert.equal(attached.cwd, path.resolve('/repoB'))
  assert.equal(attached.cwdUnresolved, false)
})

test('rc.5 control flow: nested operations are detected and conditional relocations are unresolved', () => {
  assert.deepEqual(kinds(`if true; then ${PGCMD('-m x')}; fi`), ['commit'])
  assert.deepEqual(kinds(`if ($true) { ${PGCMD('-m x')} }`), ['commit'])
  assert.deepEqual(kinds(`Start-Job { ${PGCMD('-m x')} }`), ['commit'])
  for (const command of [
    `(${PGCD} /repoB); ${PGCMD('-m x')}`,
    `${PGCD} /repoB || ${PGCMD('-m x')}`,
    `true || ${PGCD} /repoB; ${PGCMD('-m x')}`,
    `${PGCD} /repoB | ${PGCMD('-m x')}`,
    `if true; then ${PGCD} /repoB; ${PGCMD('-m x')}; fi`,
  ]) {
    const operation = detectOperations({ tool: 'bash', args: { command }, sessionCwd: SESSION_CWD, platform: 'linux' })[0]
    assert.equal(operation.cwdUnresolved, true, command)
    assert.equal(operation.cwdUnresolvedReason, 'shell-control-flow', command)
  }
  assert.deepEqual(kinds(`echo hi # ; ${PGCMD('-m x')}`), [])
})
test('rc.5: a simple cd && git chain is resolved instead of rejected', () => {
  const command = `${PGCD} /repoB && ${PGCMD('-m x')}`
  const operation = detectOperations({ tool: 'bash', args: { command }, sessionCwd: SESSION_CWD, platform: 'linux' })[0]
  assert.equal(operation.cwd, path.resolve('/repoB'))
  assert.equal(operation.cwdUnresolved, false)
  const ambiguous = detectOperations({ tool: 'bash', args: { command: `${PGCD} /repoB && false; ${PGCMD('-m x')}` }, sessionCwd: SESSION_CWD, platform: 'linux' })[0]
  assert.equal(ambiguous.cwdUnresolved, true)
  assert.equal(ambiguous.cwdUnresolvedReason, 'shell-control-flow')
})

test('parses command-position prefix options instead of dropping the wrapped git command', () => {
  const linux = command => detectOperations({ tool: 'bash', args: { command }, sessionCwd: '/work', platform: 'linux' })
  for (const command of [
    'sudo -u root git commit -m x',
    'sudo -uroot git commit -m x',
    'sudo --user=root git commit -m x',
    'time -p git commit -m x',
    'env -i git commit -m x',
    'env -u FOO git push origin main',
    'nice -n 5 git commit -m x',
    'nice -5 git commit -m x',
    'timeout 10 git commit -m x',
    'timeout -s KILL 10s git push origin main',
    'command -- git commit -m x',
    'exec -a git git commit -m x',
  ]) {
    assert.equal(linux(command).length, 1, command)
    assert.ok(['commit', 'push'].includes(linux(command)[0].kind), command)
  }
})

test('inspects command substitutions, eval, xargs and find -exec', () => {
  const linux = command => detectOperations({ tool: 'bash', args: { command }, sessionCwd: '/work', platform: 'linux' })
  for (const command of [
    'echo $(git commit -m x)',
    'echo "$(git commit -m x)"',
    'echo `git commit -m x`',
    'eval \'git commit -m x\'',
    'if true; then eval "git push origin main"; fi',
    'echo ok | xargs -n 1 git commit -m x',
    'xargs -I {} git commit -m x',
    'find . -exec git push origin main \\;',
    'find . -name "*.ts" -execdir git commit -m x {} +',
  ]) {
    assert.equal(linux(command).length, 1, command)
  }
  assert.deepEqual(linux('echo "git push"'), [])
  assert.deepEqual(linux("echo '$(git commit -m x)'"), [])
  assert.deepEqual(linux('echo $(echo "git push")'), [])
  assert.deepEqual(linux('find . -exec echo "git push" \\;'), [])
})

test('deduplicates a substitution observed at both command positions', () => {
  const ops = detectOperations({ tool: 'bash', args: { command: '$(git commit -m x)' }, sessionCwd: '/work', platform: 'linux' })
  assert.equal(ops.length, 1)
  assert.equal(ops[0].kind, 'commit')
})

test('expands inline git -c aliases and fails closed for shell aliases', () => {
  const commit = detect('git -c alias.c=commit c -m x')[0]
  assert.equal(commit.kind, 'commit')
  assert.equal(commit.cwdUnresolved, false)
  const push = detect('git -c alias.p=push p origin main')[0]
  assert.equal(push.kind, 'push')
  assert.deepEqual(push.positional, ['origin', 'main'])
  const shellAlias = detect("git -c alias.c='!git commit -m x' c")[0]
  assert.equal(shellAlias.kind, 'commit')
  assert.equal(shellAlias.cwdUnresolved, true)
  assert.equal(shellAlias.cwdUnresolvedReason, 'shell-expansion')
  const nonGit = detect('git -c alias.s=status s')[0]
  assert.equal(nonGit, undefined)
})
