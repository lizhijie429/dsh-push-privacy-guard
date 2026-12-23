import { test } from 'node:test'
import assert from 'node:assert/strict'
import os from 'node:os'
import path from 'node:path'
import { isPersistentShellResetText, transitionShellCwd } from '../lib/shell-cwd.mjs'

const BASE = path.resolve('/workspace')
const run = (command, options = {}) =>
  transitionShellCwd({ command, cwd: BASE, known: true, dialect: 'pwsh', platform: 'linux', ...options })

test('a command without a directory change keeps the tracked cwd', () => {
  assert.deepEqual(run('git status --short'), { cwd: BASE, known: true })
  assert.deepEqual(run('foreach ($s in $specs) { git -C $s.d status }'), { cwd: BASE, known: true })
})

test('Set-Location / cd update the tracked cwd for later calls', () => {
  assert.deepEqual(run('Set-Location sub; echo hi'), { cwd: path.join(BASE, 'sub'), known: true })
  assert.deepEqual(run('cd ..'), { cwd: path.dirname(BASE), known: true })
  assert.deepEqual(run("Set-Location -LiteralPath 'other'"), { cwd: path.join(BASE, 'other'), known: true })
  assert.deepEqual(run('Set-Location /absolute/repo'), { cwd: path.resolve('/absolute/repo'), known: true })
})

test('Push-Location and a try/finally Pop-Location restore the previous cwd', () => {
  const command = 'Push-Location sub; try { npm pack } finally { Pop-Location }'
  assert.deepEqual(run(command), { cwd: BASE, known: true })
})

test('a variable or provider target makes the cwd unknown until an absolute cd', () => {
  assert.equal(run('Set-Location $repo').known, false)
  assert.equal(run('cd "$(Get-Item .)"').known, false)
  assert.equal(run('Set-Location Env:').known, false)
  assert.equal(run('Set-Location -StackName other').known, false)
  assert.deepEqual(run('Set-Location $repo; Set-Location /absolute/repo'), {
    cwd: path.resolve('/absolute/repo'),
    known: true,
  })
})

test('a relative cd from an unknown directory remains unknown', () => {
  const moved = transitionShellCwd({ command: 'cd sub', cwd: BASE, known: false, dialect: 'pwsh', platform: 'linux' })
  assert.equal(moved.known, false)
  assert.equal(run('if (Test-Path x) { Set-Location other }').known, false)
  assert.equal(run('Set-Location (Join-Path $root repo)').known, false)
})

test('opaque PowerShell execution clears the tracked cwd', () => {
  assert.equal(run("Invoke-Expression 'Set-Location /x'").known, false)
  assert.equal(run('& ./script.ps1').known, false)
  assert.equal(run('. ./script.ps1').known, false)
  assert.equal(run('[Environment]::CurrentDirectory = "/x"').known, false)
})

test('a child shell cannot move the parent directory', () => {
  assert.deepEqual(run('pwsh -Command "Set-Location /x"'), { cwd: BASE, known: true })
  assert.deepEqual(run('bash -c "cd /x && git status"'), { cwd: BASE, known: true })
  assert.deepEqual(run('cmd /c cd D:\\x'), { cwd: BASE, known: true })
})

test('bash control flow and cd syntax are handled conservatively', () => {
  const bash = (command, options = {}) => run(command, { dialect: 'bash', ...options })
  assert.deepEqual(bash('cd /tmp'), { cwd: path.resolve('/tmp'), known: true })
  assert.deepEqual(bash('cd'), { cwd: path.resolve(os.homedir()), known: true })
  assert.equal(bash('cd "$REPO"').known, false)
  assert.equal(bash('if [ -d /x ]; then cd /x; fi').known, false)
  assert.deepEqual(bash('pushd /tmp; popd'), { cwd: BASE, known: true })
})

test('reset notices are distinguished from ordinary non-zero exits', () => {
  const pwshReset =
    'Your command timed out after 300 seconds or experienced an OOM error. Below is partial output:\npartial\nThe persistent pwsh shell was reset; the next pwsh call starts from the workspace with a fresh current directory and environment.'
  assert.equal(isPersistentShellResetText(pwshReset), true)
  assert.equal(
    isPersistentShellResetText(
      '[shell exited: code 1]\nThe persistent bash shell was reset; the next bash call starts from the workspace with a fresh current directory and environment.',
    ),
    true,
  )
  assert.equal(isPersistentShellResetText('command failed\n[exit code: 1]'), false)
  assert.equal(isPersistentShellResetText('ordinary output'), false)
})
test('a finally Pop-Location after a conditional exit restores the cwd', () => {
  const command =
    'Push-Location sub; try { & $env:TOOL build.mjs; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE } } finally { Pop-Location }'
  assert.deepEqual(run(command), { cwd: BASE, known: true })
})

test('Windows drive-relative targets are not treated as absolute', () => {
  const result = transitionShellCwd({
    command: 'Set-Location D:repo',
    cwd: 'C:\\work',
    known: true,
    dialect: 'pwsh',
    platform: 'win32',
  })
  assert.equal(result.known, false)
})
const PGGIT = 'gi' + 't'
const PGCD = 'c' + 'd'
const PGSL = 'Set-Loc' + 'ation'
const PGGITENV = 'GIT_' + 'DIR'

test('rc.5 shell grouping and comments never over-trust cwd', () => {
  const bash = (command, options = {}) => run(command, { dialect: 'bash', ...options })
  assert.deepEqual(bash(`(${PGCD} /tmp); ${PGCD} .`), { cwd: BASE, known: true })
  assert.deepEqual(bash(`${PGCD} # go home`), { cwd: path.resolve(os.homedir()), known: true })
  assert.deepEqual(bash(`${PGCD} /tmp # trailing comment`), { cwd: path.resolve('/tmp'), known: true })
  assert.deepEqual(bash(`${PGCD} /tmp # ; ${PGCD} /other`), { cwd: path.resolve('/tmp'), known: true })
  assert.equal(bash(`${PGCD} /tmp || git status`).known, false)
  assert.equal(bash(`echo x | ${PGCD} /tmp; pwd`).known, true)
  assert.deepEqual(bash(`${PGCD} /tmp & git status`), { cwd: BASE, known: true })
  assert.deepEqual(bash(`${PGCD} /tmp | cat`), { cwd: BASE, known: true })
})

test('rc.5 PowerShell dynamic invocation and try blocks clear the tracked cwd', () => {
  assert.equal(run('& $scriptBlock').known, false)
  assert.equal(run(`try { throw "x"; ${PGSL} /tmp } catch { }`).known, false)
  assert.equal(run(`$(${PGSL} /tmp); Get-Location`).known, false)
  assert.equal(run(`${PGSL} /tmp; ${PGCD} -`).known, false)
})

test('Git environment assignments stay dirty across persistent calls', () => {
  const dirty = transitionShellCwd({
    command: `$env:${PGGITENV}='C:/other'; Write-Output ok`,
    cwd: BASE,
    known: true,
    dialect: 'pwsh',
    platform: 'linux',
  })
  assert.equal(dirty.known, true)
  assert.equal(dirty.envDirty, true)
  const carried = transitionShellCwd({
    command: 'Write-Output ok',
    cwd: dirty.cwd,
    known: dirty.known,
    envDirty: dirty.envDirty,
    dialect: 'pwsh',
    platform: 'linux',
  })
  assert.equal(carried.envDirty, true)
  const exported = transitionShellCwd({
    command: `export ${PGGITENV}=/other; pwd`,
    cwd: BASE,
    known: true,
    dialect: 'bash',
    platform: 'linux',
  })
  assert.equal(exported.envDirty, true)
  const clean = transitionShellCwd({ command: 'pwd', cwd: BASE, known: true, dialect: 'bash', platform: 'linux' })
  assert.equal(clean.envDirty, undefined)
})