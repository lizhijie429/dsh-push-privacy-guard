/**
 * Conservative working-directory tracking for DSH 0.3 persistent shells.
 *
 * `@deepseek-ai/dsh-tool-pwsh-persistent` / `...-bash-persistent` keep one PTY
 * per owning Agent and start it at the session working directory. Subsequent
 * calls can move that PTY's directory (`Set-Location`, `cd`, `Push-Location`,
 * ...) without changing the session header, and DSH does not expose the PTY's
 * live cwd to tool observers. This module derives the resulting directory from
 * the command text seen on every call. Anything it cannot prove (a variable
 * target, a conditional block, script execution, `Push-Location -StackName`,
 * ...) clears `known` so the guard fails closed instead of scanning another
 * repository.
 *
 * Pure module: no I/O, no Cordis.
 *
 * @module dsh-push-privacy-guard/shell-cwd
 */

import os from 'node:os'
import path from 'node:path'
import { commandHasGitEnvOverride, containsShellExpansion, tokenizeShellCommand } from './detect.mjs'

/** DSH 0.3 persistent shell tools this tracker understands. */
export const TRACKED_SHELL_TOOLS = new Set(['bash', 'pwsh'])

const CD_COMMANDS = new Set(['cd', 'chdir', 'set-location', 'sl'])
const PUSH_COMMANDS = new Set(['pushd', 'push-location'])
const POP_COMMANDS = new Set(['popd', 'pop-location'])
const COMMAND_PREFIXES = new Set(['sudo', 'env', 'command', 'exec', 'time', 'nohup', 'start-process'])

/** PowerShell `Set-Location` flags that consume the following token. */
const LOCATION_VALUE_FLAGS = new Set([
  '-erroraction',
  '-ea',
  '-warningaction',
  '-wa',
  '-informationaction',
  '-infa',
  '-errorvariable',
  '-ev',
  '-outvariable',
  '-ov',
  '-outbuffer',
  '-ob',
])

/** PowerShell block kinds that run zero or one time, or only on failure. */
const CONDITIONAL_BLOCKS = new Set(['if', 'elseif', 'else', 'foreach', 'for', 'while', 'switch', 'catch', 'try', 'block'])

const BASH_CONTROL = new Set(['if', 'elif', 'else', 'for', 'while', 'until', 'case', 'select', 'then', 'do', 'fi', 'done', 'esac', 'function'])

/** The dialect a tracked tool runs, or undefined for any other tool. */
export function trackedShellKind(exec) {
  const toolName = String(exec?.name ?? '').toLowerCase()
  return TRACKED_SHELL_TOOLS.has(toolName) ? toolName : undefined
}

/**
 * Compute the persistent shell's directory after one command text runs.
 *
 * @param {{command?:string,cwd?:string,known?:boolean,dialect?:'bash'|'pwsh',platform?:string,envDirty?:boolean}} input
 * @returns {{cwd:string|undefined,known:boolean,envDirty?:boolean}} tracked directory and whether it is proven.
 */
export function transitionShellCwd({ command, cwd, known = true, dialect = 'pwsh', platform = process.platform, envDirty = false }) {
  const startCwd = typeof cwd === 'string' && cwd.length > 0 ? cwd : undefined
  let currentCwd = startCwd
  let currentKnown = known === true && startCwd !== undefined
  let envPoisoned = envDirty === true
  const finish = () => {
    const out = { cwd: currentCwd, known: currentKnown }
    if (envPoisoned) out.envDirty = true
    return out
  }
  if (typeof command !== 'string' || command.trim().length === 0) return finish()
  if (commandHasGitEnvOverride(command)) envPoisoned = true

  const stack = []
  const blocks = []
  let pendingBlock
  let bashConditionalDepth = 0
  let parenDepth = 0
  const parenScopes = []
  let previousMutated = false
  let conditionalMutation = false

  const segments = tokenizeShellCommand(command, {
    keepParens: true,
    comments: true,
    dialect: dialect === 'bash' ? 'posix' : 'pwsh',
  })
  for (let segmentIndex = 0; segmentIndex < segments.length; segmentIndex += 1) {
    const { tokens, before } = segments[segmentIndex]
    const nextBefore = segments[segmentIndex + 1]?.before
    // Bash pipelines and background lists run in subshells: their cwd changes
    // never reach the parent. PowerShell pipelines stay in one runspace.
    const isolated = dialect === 'bash' && (before === '|' || nextBefore === '|' || nextBefore === '&')
    const stageStart = {
      cwd: currentCwd,
      known: currentKnown,
      stack: stack.map(item => ({ ...item })),
      blocks: blocks.slice(),
      pendingBlock,
      bashConditionalDepth,
    }
    if (before === '||' && (previousMutated || conditionalMutation)) currentKnown = false
    if (before === ';' && conditionalMutation) {
      currentKnown = false
      conditionalMutation = false
    }
    let commandPos = true
    for (let index = 0; index < tokens.length; index += 1) {
      const token = tokens[index]
      const lower = token.toLowerCase()

      if (token === '{') {
        blocks.push(pendingBlock ?? 'block')
        pendingBlock = undefined
        commandPos = true
        continue
      }
      if (token === '}') {
        blocks.pop()
        pendingBlock = undefined
        commandPos = true
        continue
      }
      if (token === '(') {
        if (dialect === 'bash') {
          // Grouping runs in a subshell; save/restore so `(cd x)` cannot
          // masquerade as a persistent parent-shell relocation. Preserve
          // commandPos: `foreach (...)` must not turn `$x` into a command.
          parenScopes.push({ cwd: currentCwd, known: currentKnown, stack: stack.map(item => ({ ...item })), commandPos })
          parenDepth += 1
        } else {
          parenDepth += 1
        }
        continue
      }
      if (token === ')') {
        if (dialect === 'bash') {
          if (parenScopes.length > 0) {
            const saved = parenScopes.pop()
            currentCwd = saved.cwd
            currentKnown = saved.known
            stack.splice(0, stack.length, ...saved.stack)
            commandPos = saved.commandPos === true
          } else {
            currentKnown = false
            commandPos = false
          }
          parenDepth = Math.max(0, parenDepth - 1)
        } else {
          parenDepth = Math.max(0, parenDepth - 1)
        }
        continue
      }

      if (!commandPos) {
        // A subexpression `$(...)` / `(...)` or an argument can still invoke a
        // command that relocates the shell. Treat cwd-changing tokens there as
        // unprovable rather than silently ignoring them.
        if (parenDepth > 0 && tokenMovesCwdInExpression(token, dialect)) {
          currentKnown = false
          stack.length = 0
        }
        continue
      }

      if (blocks.includes('function')) {
        commandPos = false
        continue
      }

      // Bash command-position keywords: `then`/`do` introduce the next command
      // in the same segment; `if`/`for`/... open a conditional region.
      if (dialect === 'bash' && BASH_CONTROL.has(lower)) {
        if (lower === 'then' || lower === 'do') {
          commandPos = true
          continue
        }
        if (lower === 'fi' || lower === 'done' || lower === 'esac') {
          bashConditionalDepth = Math.max(0, bashConditionalDepth - 1)
          commandPos = false
          continue
        }
        if (lower === 'if' || lower === 'for' || lower === 'while' || lower === 'until' || lower === 'case' || lower === 'select') {
          bashConditionalDepth += 1
        } else if (lower === 'elif' || lower === 'else') {
          bashConditionalDepth = Math.max(1, bashConditionalDepth)
        } else if (lower === 'function') {
          pendingBlock = 'function'
          currentKnown = false
          stack.length = 0
        }
        commandPos = false
        continue
      }

      // PowerShell control keywords: the following `{` opens a block whose
      // execution may be conditional or repeated.
      if (lower === 'foreach' || lower === 'for' || lower === 'while' || lower === 'switch' || lower === 'if' || lower === 'elseif' || lower === 'catch') {
        pendingBlock = lower
        commandPos = false
        continue
      }
      if (lower === 'else' || lower === 'do' || lower === 'try' || lower === 'finally' || lower === 'function' || lower === 'filter' || lower === 'trap') {
        pendingBlock = lower
        if (lower === 'function' || lower === 'filter') {
          currentKnown = false
          stack.length = 0
        }
        commandPos = false
        continue
      }
      if (lower === 'begin' || lower === 'process' || lower === 'end') {
        pendingBlock = lower
        commandPos = false
        continue
      }

      if (COMMAND_PREFIXES.has(lower)) continue

      // Variable / environment assignments keep the next token at command
      // position (`$raw = npm pack ...`) and never relocate the shell.
      if (token === '=') continue
      if (token.startsWith('$') && tokens[index + 1] === '=') {
        index += 1
        continue
      }
      if (/^(?:\$env:)?[A-Za-z_][\w:]*=/.test(token) || /^[A-Za-z_][\w]*=/.test(token)) continue

      // A scriptblock/command held in a variable (`& $sb`, `$cmd`) can relocate
      // the shell; dynamic invocation is never provable. The one exception is
      // PowerShell `& $env:TOOL ...`, whose target is an external executable
      // (environment variables cannot hold a scriptblock).
      if (token.startsWith('$')) {
        if (dialect === 'pwsh' && before === '&' && /^\$env:[A-Za-z_][\w]*$/i.test(token)) {
          commandPos = false
          continue
        }
        currentKnown = false
        stack.length = 0
        commandPos = false
        continue
      }

      // .NET directory mutations bypass `Set-Location`.
      if (lower.includes('setcurrentdirectory') || (lower.includes('currentdirectory') && (token.includes('=') || tokens[index + 1] === '='))) {
        currentKnown = false
        stack.length = 0
        commandPos = false
        continue
      }

      if (token === '.' || lower === 'source') {
        // Dot-sourcing executes in this shell and may relocate it.
        currentKnown = false
        stack.length = 0
        commandPos = false
        continue
      }

      const name = commandName(token)
      if (POP_COMMANDS.has(name)) {
        if (conditionalContext(blocks, bashConditionalDepth)) {
          currentKnown = false
          stack.length = 0
        } else if (stack.length > 0) {
          const restored = stack.pop()
          currentCwd = restored.cwd
          currentKnown = restored.known
        } else {
          currentKnown = false
        }
        commandPos = false
        continue
      }

      if (CD_COMMANDS.has(name) || PUSH_COMMANDS.has(name)) {
        const isPush = PUSH_COMMANDS.has(name)
        if (conditionalContext(blocks, bashConditionalDepth)) {
          currentKnown = false
          stack.length = 0
          commandPos = false
          continue
        }
        if (isPush) stack.push({ cwd: currentCwd, known: currentKnown })
        const parsed = parseLocationTarget(tokens, index, name, dialect)
        if (parsed.dynamic) {
          currentKnown = false
          stack.length = 0
        } else if (parsed.noopPush) {
          // `Push-Location` without a path only records the current state.
        } else if (parsed.target !== undefined) {
          const target = stripOuterQuotes(parsed.target)
          if (target === '-' || isTildeUserPath(target) || containsShellExpansion(target) || isDriveRelative(target, platform) || isPowerShellProviderPath(target, dialect)) {
            currentKnown = false
            stack.length = 0
          } else if (isAbsoluteOrHome(target, platform)) {
            currentCwd = resolvePath(currentCwd, target, platform)
            currentKnown = true
          } else if (currentKnown && currentCwd !== undefined) {
            currentCwd = resolvePath(currentCwd, target, platform)
          } else {
            currentKnown = false
            if (currentCwd !== undefined) currentCwd = resolvePath(currentCwd, target, platform)
          }
        }
        commandPos = false
        continue
      }

      if (name === 'iex' || name === 'invoke-expression' || name === 'eval' || name === 'import-module' || name === 'ipmo') {
        currentKnown = false
        stack.length = 0
        commandPos = false
        continue
      }

      if (dialect === 'pwsh' && /\.(?:ps1|psm1|psd1)$/i.test(token)) {
        // PowerShell runs scripts in this session; they may call Set-Location.
        currentKnown = false
        stack.length = 0
        commandPos = false
        continue
      }

      commandPos = false
    }

    if (isolated) {
      currentCwd = stageStart.cwd
      currentKnown = stageStart.known
      stack.splice(0, stack.length, ...stageStart.stack)
      blocks.splice(0, blocks.length, ...stageStart.blocks)
      pendingBlock = stageStart.pendingBlock
      bashConditionalDepth = stageStart.bashConditionalDepth
    }
    const mutated = currentCwd !== stageStart.cwd || currentKnown !== stageStart.known
    if (nextBefore === '&&' && mutated) conditionalMutation = true
    if (nextBefore === ';' && conditionalMutation) currentKnown = false
    if (nextBefore === '||' && (mutated || conditionalMutation)) currentKnown = false
    if (nextBefore !== '&&') conditionalMutation = false
    previousMutated = mutated
  }
  if (parenScopes.length > 0 || parenDepth > 0 || blocks.length > 0) currentKnown = false
  return finish()
}

/**
 * Whether a tool result reports that DSH reset/exited the persistent shell.
 * Such a reset makes the next call start fresh at the session working
 * directory, so a tracked location must be discarded.
 *
 * @param {string} text - tool result text.
 * @returns {boolean}
 */
export function isPersistentShellResetText(text) {
  if (typeof text !== 'string' || text.length === 0) return false
  const trimmed = text.replace(/\s+$/, '')
  if (/(?:^|\n)The persistent (?:pwsh|bash) shell was reset; the next (?:pwsh|bash) call starts from the workspace with a fresh current directory and environment\.$/.test(trimmed)) {
    return true
  }
  return /(?:^|\n)\[shell (?:exited(?:: code \d+)?|killed by signal: [A-Z0-9]+)\](?:\nThe persistent (?:pwsh|bash) shell was reset;[^\n]*)?$/.test(trimmed)
}

/** Whether a cwd-changing command sits in a branch/loop that may not run. */
function conditionalContext(blocks, bashConditionalDepth) {
  return bashConditionalDepth > 0 || blocks.some(kind => CONDITIONAL_BLOCKS.has(kind))
}

/** Token-level hint for commands inside a parenthesized expression. */
function tokenMovesCwdInExpression(token, dialect) {
  if (CD_COMMANDS.has(commandName(token)) || PUSH_COMMANDS.has(commandName(token)) || POP_COMMANDS.has(commandName(token))) return true
  if (token.toLowerCase().includes('setcurrentdirectory')) return true
  if (token.toLowerCase().includes('currentdirectory') && token.includes('=')) return true
  const lower = token.toLowerCase()
  if (lower === 'iex' || lower === 'invoke-expression' || lower === 'eval') return true
  return dialect === 'pwsh' && /\.(?:ps1|psm1|psd1)$/i.test(token)
}

/** Basename of a command token without a Windows executable suffix. */
function commandName(token) {
  const trimmed = stripOuterQuotes(token)
  const base = trimmed.split(/[\\/]+/).pop() ?? trimmed
  return base.toLowerCase().replace(/\.(?:exe|cmd|bat)$/, '')
}

/** Extract the operand of `cd` / `Set-Location` / `Push-Location`. */
function parseLocationTarget(tokens, start, commandNameLower, dialect) {
  const isPush = PUSH_COMMANDS.has(commandNameLower)
  let target
  let endOfOptions = false
  for (let index = start + 1; index < tokens.length; index += 1) {
    const token = tokens[index]
    const lower = token.toLowerCase()
    if (token === '(' || token === ')' || token === '{' || token === '}') return { dynamic: true }
    if (token === '$' && tokens[index + 1] === '(') return { dynamic: true }
    if (!endOfOptions && token === '--') {
      endOfOptions = true
      continue
    }
    if (!endOfOptions && token === '-') return { dynamic: true }
    if (!endOfOptions && token.startsWith('-') && token.length > 1) {
      if (dialect === 'bash') {
        if (/^-[LP]+$/.test(token)) continue
        // Unrecognized bash cd option: conservatively unresolved.
        return { dynamic: true }
      }
      const separator = lower.search(/[:=]/)
      const option = separator < 0 ? lower : lower.slice(0, separator)
      if (option === '-stackname' || option === '-stack') return { dynamic: true }
      if (option === '-path' || option === '-literalpath' || option === '-lp') {
        if (separator >= 0) {
          target = token.slice(separator + 1)
          break
        }
        if (index + 1 < tokens.length) {
          target = tokens[index + 1]
          break
        }
        return { dynamic: true }
      }
      if (LOCATION_VALUE_FLAGS.has(option)) {
        if (separator < 0) index += 1
        continue
      }
      // Boolean switches: -PassThru, -Verbose, -WhatIf, ...
      continue
    }
    target = token
    break
  }

  if (target === undefined) {
    if (isPush) {
      // Bash `pushd` without an operand swaps the top of the directory stack;
      // PowerShell `Push-Location` without a path just pushes the current one.
      return dialect === 'bash' ? { dynamic: true } : { noopPush: true }
    }
    // PowerShell `Set-Location` without a path is a no-op; bash `cd` goes home.
    if (dialect === 'bash') return { target: '~' }
    return {}
  }
  return { target }
}

/** Strip one matching outer quote pair left by a tokenizer edge case. */
function stripOuterQuotes(value) {
  const trimmed = String(value ?? '').trim()
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) return trimmed.slice(1, -1)
  if (trimmed.length >= 2 && trimmed.startsWith("'") && trimmed.endsWith("'")) return trimmed.slice(1, -1)
  return trimmed
}

/** Expand a leading `~` the way the shell does before changing directory. */
function expandHome(value) {
  if (value === '~') return os.homedir()
  if (value.startsWith('~/') || value.startsWith('~\\')) return path.join(os.homedir(), value.slice(2))
  return value
}

/** Resolve a path against the current directory using the target platform. */
function resolvePath(base, value, platform) {
  const expanded = expandHome(stripOuterQuotes(value))
  const fallback = typeof base === 'string' && base.length > 0 ? base : process.cwd()
  return platform === 'win32' ? path.win32.resolve(fallback, expanded) : path.resolve(fallback, expanded)
}

/** Whether a path token is absolute after `~` expansion. */
function isAbsoluteOrHome(value, platform) {
  if (value === '~' || value.startsWith('~/') || value.startsWith('~\\')) return true
  return platform === 'win32' ? path.win32.isAbsolute(value) : path.isAbsolute(value)
}

/** Windows drive-relative paths (`D:repo`) depend on that drive's cwd. */
function isDriveRelative(value, platform) {
  return platform === 'win32' && /^[A-Za-z]:(?:[^\\/]|$)/.test(value)
}

/** A `~user` path is not expanded by our home-directory rule. */
function isTildeUserPath(value) {
  return value.startsWith('~') && value !== '~' && !value.startsWith('~/') && !value.startsWith('~\\')
}

/** PowerShell provider paths (`Env:`, `HKLM:\...`) are not filesystem repos. */
function isPowerShellProviderPath(value, dialect) {
  if (dialect !== 'pwsh') return false
  if (/^[A-Za-z]:[\\/]/.test(value)) return false
  if (value === '~' || value.startsWith('~/') || value.startsWith('~\\')) return false
  return /^[A-Za-z][\w-]*:/.test(value) || value.includes('::')
}
