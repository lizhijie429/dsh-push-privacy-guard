/**
 * Command detection for shell tool calls.
 *
 * Decides, without executing anything, whether a `pwsh` / `bash` /
 * `terminal_send` call commits or pushes git content (or runs `gh repo sync`),
 * and resolves the repository directory from `workdir`, in-command `cd`,
 * `git -C`, and simple shell `-c` wrappers.
 *
 * Pure module: no I/O, no child processes.
 *
 * @module dsh-push-privacy-guard/detect
 */

import os from 'node:os'
import path from 'node:path'

/** Tools whose command text is inspected. */
export const SHELL_TOOLS = new Set([
  'pwsh',
  'bash',
  'terminal_send',
  'bash_persistent',
  'pwsh_persistent',
])

/** Wrappers whose `-c` / `-Command` script is inspected recursively. */
const SHELL_WRAPPERS = new Set(['bash', 'sh', 'zsh', 'pwsh', 'powershell', 'cmd', 'iex', 'invoke-expression'])

/** Command position prefixes that only wrap the real command. */
const COMMAND_PREFIXES = new Set(['sudo', 'env', 'command', 'exec', 'time', 'nice', 'timeout', 'nohup', 'start-process'])

/** Options of command-position prefixes that consume a following value. */
const PREFIX_VALUE_OPTIONS = Object.freeze({
  sudo: { long: new Set(['--user', '--group', '--host', '--prompt', '--chroot', '--role', '--type', '--other-user', '--close-from', '--command-timeout', '--chdir']), short: new Set(['u', 'g', 'h', 'p', 'c', 'r', 't', 'U', 'D', 'R', 'T']) },
  env: { long: new Set(['--unset', '--chdir', '--split-string']), short: new Set(['u', 'C', 'S']) },
  time: { long: new Set(['--format', '--output']), short: new Set(['f', 'o']) },
  nice: { long: new Set(['--adjustment']), short: new Set(['n']) },
  timeout: { long: new Set(['--signal', '--kill-after']), short: new Set(['s', 'k']) },
  exec: { long: new Set(), short: new Set(['a']) },
  command: { long: new Set(), short: new Set() },
  nohup: { long: new Set(), short: new Set() },
  'start-process': { long: new Set(['-filepath', '-argumentlist', '-workingdirectory', '-verb', '-windowstyle', '-credential', '-redirectstandardoutput', '-redirectstandarderror', '-redirectstandardinput', '-environment']), short: new Set() },
})

/** Skip a prefix command and its own options; returns the index of the wrapped command. */
function skipCommandPrefixOptions(tokens, prefixIndex, name) {
  const spec = PREFIX_VALUE_OPTIONS[name]
  if (spec === undefined) return prefixIndex + 1
  let index = prefixIndex + 1
  while (index < tokens.length) {
    const token = tokens[index]
    if (token === '--') {
      index += 1
      break
    }
    if (name === 'env' && !token.startsWith('-') && /^[A-Za-z_][\w]*=/.test(token)) break
    if (!token.startsWith('-') || token === '-') break
    const lower = token.toLowerCase()
    const inline = /^(--?[a-z0-9-]+)[:=]/.exec(lower)
    if (inline !== null) {
      index += 1
      continue
    }
    if (!token.startsWith('--') && token.length > 2 && spec.short.has(token[1])) {
      // Attached short value: -uroot, -n5.
      index += 1
      continue
    }
    if (spec.long.has(lower) || (token.length === 2 && spec.short.has(lower[1]))) {
      index += Math.min(2, tokens.length - index)
      continue
    }
    index += 1
  }
  if (name === 'timeout' && index < tokens.length && !tokens[index].startsWith('-')) index += 1
  return index
}

/** Flags that consume a following value (so it is not a refspec/positional). */
const PUSH_VALUE_FLAGS = new Set(['-o', '--push-option', '--repo', '--receive-pack', '--exec'])
/** `git commit` long options that take a value (consumed so values never become pathspecs). */
const COMMIT_VALUE_FLAGS = new Set([
  '--author',
  '--date',
  '--template',
  '--cleanup',
  '--reuse-message',
  '--reedit-message',
  '--fixup',
  '--squash',
  '--trailer',
  '--pathspec-from-file',
])
/** `git commit` short letters that take an attached-or-following value. */
const COMMIT_VALUE_SHORT = new Set(['m', 'F', 'C', 'c', 't', 'S'])
/** `git commit` short options that take no value (only listed to document intent). */
const GH_GLOBAL_VALUE_FLAGS = new Set(['-R', '--repo', '--hostname'])

/** Maximum parser recursion for shell `-c` wrappers. */
const MAX_WRAPPER_DEPTH = 4

/** Shell keywords that can introduce a command in a conditional/repeated region. */
const SHELL_CONTROL_WORDS = new Set(['if', 'elif', 'else', 'for', 'foreach', 'while', 'until', 'case', 'switch', 'select', 'try', 'catch', 'finally', 'function', 'filter', 'trap', 'do', 'then', 'begin', 'process', 'end'])

/** Command-position prefixes skipped while looking for the real command name. */
const COMMAND_INTRODUCERS = new Set(['&', '.', '$', '(', ')', '{', '}', 'then', 'do', 'else', '!'])

/** Environment variables that redirect Git away from the tracked working directory. */
const GIT_ENV_NAMES = 'GIT_DIR|GIT_WORK_TREE|GIT_INDEX_FILE|GIT_COMMON_DIR'
const GIT_ENV_ASSIGN_RE = new RegExp('(?:^|[;\\r\\n{(|&])\\s*(?:(?:export|set|env)\\s+)?(?:[A-Za-z_][A-Za-z0-9_]*=[^\\s;|&]*\\s+)*(?:' + GIT_ENV_NAMES + ')\\s*=', 'i')
const PS_GIT_ENV_ASSIGN_RE = new RegExp('(?:^|[;\\r\\n{(|&])\\s*\\$env:(?:' + GIT_ENV_NAMES + ')\\s*=', 'i')
const DOTNET_GIT_ENV_RE = new RegExp('(?:SetEnvironmentVariable|Set-Item).*(?:' + GIT_ENV_NAMES + ')', 'i')

/**
 * Whether a command text assigns a Git repository/tree environment variable.
 * Covers PowerShell `$env:NAME=`, POSIX `NAME=value cmd` / `export` /
 * `set` / `env`, and .NET environment mutation.
 */
export function commandHasGitEnvOverride(value) {
  const text = String(value ?? '')
  return GIT_ENV_ASSIGN_RE.test(text) || PS_GIT_ENV_ASSIGN_RE.test(text) || DOTNET_GIT_ENV_RE.test(text)
}

/** Whether raw text names a command that can change the shell directory. */
function mentionsCwdCommand(text) {
  return /(?:^|[\s;|&({])(?:cd|chdir|set-location|sl|pushd|push-location|popd|pop-location)(?=$|[\s;|&)}])/i.test(String(text ?? ''))
}

/** Quote/comment-aware check for operators that make execution conditional or piped. */
function hasUnquotedControlOperator(text) {
  const source = String(text ?? '')
  let quote = null
  for (let index = 0; index < source.length; index += 1) {
    const char = source[index]
    const next = source[index + 1]
    const previous = index > 0 ? source[index - 1] : ''
    if (quote !== null) {
      if (char === quote) quote = null
      else if (char === '`' || char === '\\') index += 1
      continue
    }
    if (char === '"' || char === "'") { quote = char; continue }
    if (char === '#' && (index === 0 || /[\s;|&({]/.test(previous))) {
      while (index + 1 < source.length && source[index + 1] !== '\n' && source[index + 1] !== '\r') index += 1
      continue
    }
    if (char === '|') return true
    if (char === '&' && next !== '>' && previous !== '>' && next !== '&' && previous !== '&') return true
  }
  return false
}

/** True when two `&` characters form a conditional `&&` outside quotes/comments. */
function hasUnquotedAndSeparator(text) {
  const source = String(text ?? '').trim()
  let quote = null
  for (let index = 0; index < source.length; index += 1) {
    const char = source[index]
    const next = source[index + 1]
    const previous = index > 0 ? source[index - 1] : ''
    if (quote !== null) {
      if (char === quote) quote = null
      else if (char === '`' || char === '\\') index += 1
      continue
    }
    if (char === '"' || char === "'") { quote = char; continue }
    if (char === '#' && (index === 0 || /[\s;|&({]/.test(previous))) {
      while (index + 1 < source.length && source[index + 1] !== '\n' && source[index + 1] !== '\r') index += 1
      continue
    }
    if (char === '&' && next === '&') return true
  }
  return false
}

/** True when an unquoted semicolon or internal newline separates statements. */
function hasUnquotedStatementSeparator(text) {
  const source = String(text ?? '').trim()
  let quote = null
  for (let index = 0; index < source.length; index += 1) {
    const char = source[index]
    const previous = index > 0 ? source[index - 1] : ''
    if (quote !== null) {
      if (char === quote) quote = null
      else if (char === '`' || char === '\\') index += 1
      continue
    }
    if (char === '"' || char === "'") { quote = char; continue }
    if (char === '#' && (index === 0 || /[\s;|&({]/.test(previous))) {
      while (index + 1 < source.length && source[index + 1] !== '\n' && source[index + 1] !== '\r') index += 1
      continue
    }
    if (char === ';' || char === '\n' || char === '\r') return true
  }
  return false
}

/**
 * True when a cwd change appears inside grouping, control flow or a pipeline.
 * Linear cwd simulation cannot prove where later commands run in that case.
 * A bare `cd X && git commit` chain has no such ambiguity: if the operation
 * runs, every earlier command in the chain succeeded; a statement separator
 * after that chain can again leave the directory conditional.
 */
function hasUnsafeCwdContext(text) {
  if (!mentionsCwdCommand(text)) return false
  const flat = splitSegments(text, { keepParens: true }).flat()
  if (flat.some(token => token === '(' || token === ')' || token === '{' || token === '}')) return true
  if (flat.some(token => SHELL_CONTROL_WORDS.has(token.toLowerCase()))) return true
  if (hasUnquotedControlOperator(text)) return true
  if (hasUnquotedAndSeparator(text) && hasUnquotedStatementSeparator(text)) return true
  return false
}

/**
 * Detect git commit / push operations in one tool call.
 *
 * @param {{tool?:string,args?:Record<string,unknown>,sessionCwd?:string,baseCwdUnresolved?:boolean,platform?:string}} input
 * @returns {Array<object>} operations with `kind` (`commit` | `push` | `sync`).
 */
export function detectOperations({ tool, args, sessionCwd, baseCwdUnresolved = false, gitEnvUnresolved = false, platform = process.platform }) {
  const toolName = String(tool ?? '').toLowerCase()
  if (!SHELL_TOOLS.has(toolName)) return []
  if (args === null || typeof args !== 'object') return []

  const text = pickCommandText(args)
  if (typeof text !== 'string' || text.trim().length === 0) return []

  const base = resolveBaseCwd(args, sessionCwd, platform)
  // A persistent shell's current directory may be unobservable. An absolute
  // workdir still pins it, otherwise every relative path stays unresolved.
  const baseReason = base.unresolved
    ? 'shell-expansion'
    : baseCwdUnresolved === true && base.pinned !== true
      ? 'shell-cwd-unknown'
      : undefined
  const operations = []
  const state = { mutations: new Map(), worktreeMutated: false }
  walkCommandText(text, base.cwd, 0, operations, platform, state, baseReason, gitEnvUnresolved === true)
  // The same substitution can be observed by both the tokenized outer command
  // and the recursive substitution walk. Collapse byte-identical duplicates so
  // one shell call never triggers the same scan/approval twice.
  const unique = []
  const seen = new Set()
  for (const operation of operations) {
    const key = JSON.stringify(operation)
    if (seen.has(key)) continue
    seen.add(key)
    unique.push(operation)
  }
  return unique
}

/** The raw command text carried by one shell tool call, when present. */
export function commandTextFromArgs(args) {
  return pickCommandText(args)
}

/** First string-valued command argument. */
function pickCommandText(args) {
  for (const key of ['command', 'text', 'cmd']) {
    const value = args[key]
    if (typeof value === 'string' && value.trim().length > 0) return value
  }
  return undefined
}

/** The directory the shell call starts in: explicit workdir, else session cwd. */
function resolveBaseCwd(args, sessionCwd, platform) {
  const fallback = typeof sessionCwd === 'string' && sessionCwd.length > 0 ? sessionCwd : process.cwd()
  const workdir = typeof args.workdir === 'string' && args.workdir.trim().length > 0 ? args.workdir.trim() : undefined
  if (workdir === undefined) return { cwd: path.resolve(fallback), unresolved: false, pinned: false }
  return {
    cwd: resolvePath(fallback, workdir, platform),
    unresolved: containsShellExpansion(workdir),
    pinned: isAbsoluteTarget(workdir, platform),
  }
}

/** Whether a path token depends on shell expansion we cannot evaluate. */
export function containsShellExpansion(value) {
  return /(?:\$[A-Za-z_{(]|%[A-Za-z_][\w]*%|`|\{\{)/.test(String(value ?? ''))
}

/** Resolve one path against a base directory. */
function resolvePath(base, value, platform) {
  const normalized = expandHome(stripOuterQuotes(value))
  if (platform === 'win32') {
    // path.win32 keeps drive letters and backslashes deterministic in tests.
    return path.win32.resolve(base, normalized)
  }
  return path.resolve(base, normalized)
}

/** Whether a path token is absolute after shell `~` expansion. */
function isAbsoluteTarget(value, platform) {
  const bare = stripOuterQuotes(value)
  if (bare === '~' || bare.startsWith('~/') || bare.startsWith('~\\')) return true
  if (platform === 'win32') return path.win32.isAbsolute(bare)
  return path.isAbsolute(bare)
}

/** Windows drive-relative paths (`D:repo`) are not absolute and depend on the drive cwd. */
function isDriveRelative(value, platform) {
  if (platform !== 'win32') return false
  return /^[A-Za-z]:(?:[^\\/]|$)/.test(stripOuterQuotes(value))
}

/** Resolve the path operand of `cd` / `Set-Location` / `Push-Location`. */
function locationTarget(tokens, start) {
  let target
  for (let index = start + 1; index < tokens.length; index += 1) {
    const token = tokens[index]
    if (token === '--') continue
    if (token === '-') return null
    if (token.startsWith('-') && token.length > 1) {
      const lower = token.toLowerCase()
      const equals = lower.search(/[:=]/)
      const name = equals < 0 ? lower : lower.slice(0, equals)
      if (name === '-stackname' || name === '-stack') return null
      if (name === '-path' || name === '-literalpath') {
        if (equals >= 0) {
          target = token.slice(equals + 1)
          continue
        }
        if (index + 1 < tokens.length) {
          target = tokens[index + 1]
          index += 1
          continue
        }
        return null
      }
      if (locationFlagTakesValue.has(name)) index += 1
      continue
    }
    if (target === undefined) target = token
    break
  }
  return target
}

/** PowerShell `Set-Location` flags that consume the following token. */
const locationFlagTakesValue = new Set([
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

/** Expand a leading `~` (the shell would do this before git sees the path). */
function expandHome(value) {
  if (value === '~') return os.homedir()
  if (value.startsWith('~/') || value.startsWith('~\\')) return path.join(os.homedir(), value.slice(2))
  return value
}

/** Remove one matching pair of surrounding quotes. */
function stripOuterQuotes(value) {
  const trimmed = value.trim()
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) return trimmed.slice(1, -1)
  if (trimmed.length >= 2 && trimmed.startsWith("'") && trimmed.endsWith("'")) return trimmed.slice(1, -1)
  return trimmed
}

/**
 * Walk one command text: split into simple commands, update the tracked cwd for
 * `cd`, recurse into shell wrappers, and collect git/gh operations.
 */
/** Extract command substitutions from raw shell text without running it. */
function extractCommandSubstitutions(text) {
  const out = []
  let quote = null
  for (let index = 0; index < text.length; index += 1) {
    const ch = text[index]
    const next = text[index + 1]
    if (quote === "'") {
      if (ch === "'") quote = null
      continue
    }
    if (ch === '\\' && next !== undefined) {
      // Backslash escapes the next character in POSIX shells and in PowerShell
      // double-quoted strings; inside single quotes it is literal (handled above).
      index += 1
      continue
    }
    if (ch === '"') {
      quote = quote === '"' ? null : '"'
      continue
    }
    if (ch === "'" && quote === null) {
      quote = "'"
      continue
    }
    if (ch === '`') {
      let cursor = index + 1
      let inner = ''
      while (cursor < text.length) {
        if (text[cursor] === '\\' && cursor + 1 < text.length) {
          inner += text[cursor + 1]
          cursor += 2
          continue
        }
        if (text[cursor] === '`') break
        inner += text[cursor]
        cursor += 1
      }
      if (cursor < text.length) {
        if (inner.trim().length > 0) out.push(inner)
        index = cursor
      }
      continue
    }
    if (ch === '$' && next === '(') {
      let cursor = index + 2
      let depth = 1
      let inner = ''
      let innerQuote = null
      for (; cursor < text.length; cursor += 1) {
        const current = text[cursor]
        if (innerQuote !== null) {
          if (current === '\\' && innerQuote === '"' && cursor + 1 < text.length) {
            inner += current + text[cursor + 1]
            cursor += 1
            continue
          }
          if (current === innerQuote) innerQuote = null
          inner += current
          continue
        }
        if (current === "'" || current === '"') {
          innerQuote = current
          inner += current
          continue
        }
        if (current === '(') {
          depth += 1
          inner += current
          continue
        }
        if (current === ')') {
          depth -= 1
          if (depth === 0) break
          inner += current
          continue
        }
        inner += current
      }
      if (depth === 0) {
        if (inner.trim().length > 0) out.push(inner)
        index = cursor
      }
    }
  }
  return out
}

/** Re-serialize tokens for recursive inspection while preserving embedded spaces. */
function joinTokensForWalk(tokens) {
  return tokens.map(token => /^[A-Za-z0-9_@%+=:,./\\-]+$/.test(token)
    ? token
    : '"' + token.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\$/g, '\\$').replace(/`/g, '\\`') + '"').join(' ')
}

/** Tokens after xargs options, i.e. the fixed command xargs will execute. */
function xargsCommandTokens(tokens, start) {
  const valueFlags = new Set(['-a', '--arg-file', '-d', '--delimiter', '-E', '--eof', '-I', '--replace', '-L', '--max-lines', '-n', '--max-args', '-P', '--max-procs', '-s', '--max-chars'])
  let index = start
  while (index < tokens.length) {
    const token = tokens[index]
    if (token === '--') { index += 1; break }
    if (!token.startsWith('-') || token === '-') break
    index += valueFlags.has(token) ? 2 : 1
  }
  return tokens.slice(index)
}

/** Commands launched by find -exec / -execdir / -ok / -okdir. */
function findExecCommands(tokens, start) {
  const commands = []
  for (let index = start; index < tokens.length; index += 1) {
    if (!['-exec', '-execdir', '-ok', '-okdir'].includes(tokens[index].toLowerCase())) continue
    const command = []
    let cursor = index + 1
    while (cursor < tokens.length && tokens[cursor] !== ';' && tokens[cursor] !== '+' && tokens[cursor] !== '\\;') {
      command.push(tokens[cursor])
      cursor += 1
    }
    if (command.length > 0) commands.push(command)
    index = cursor
  }
  return commands
}

function walkCommandText(text, baseCwd, depth, operations, platform, state, baseReason, forcedGitEnv = false) {
  const operationsStart = operations.length
  const localUnsafeCwd = hasUnsafeCwdContext(text)
  const localGitEnv = forcedGitEnv || commandHasGitEnvOverride(text)
  if (depth < MAX_WRAPPER_DEPTH) {
    const cdInOuter = /(?:^|[;&|(]\s*|\s)(?:cd|chdir|set-location|sl|pushd|popd)(?:\s|$)/i.test(text)
    for (const script of extractCommandSubstitutions(text)) {
      walkCommandText(script, baseCwd, depth + 1, operations, platform, state, cdInOuter ? 'shell-control-flow' : baseReason, forcedGitEnv)
    }
  }
  let cwd = baseCwd
  let cwdUnresolvedReason = typeof baseReason === 'string' ? baseReason : undefined
  const cwdStack = []
  for (const tokens of splitSegments(text)) {
    if (tokens.length === 0) continue

    let envOverride = false
    let index = 0
    while (index < tokens.length) {
      const token = tokens[index]
      if (COMMAND_INTRODUCERS.has(token)) {
        index += 1
        continue
      }
      const introducer = commandName(token)
      if (introducer === 'then' || introducer === 'do' || introducer === 'else') {
        index += 1
        continue
      }
      if (/^\$?[A-Za-z_][\w]*=/.test(token)) {
        if (/^(?:GIT_DIR|GIT_WORK_TREE|GIT_INDEX_FILE|GIT_COMMON_DIR)=/i.test(token)) envOverride = true
        index += 1
        continue
      }
      const name = commandName(token)
      if (COMMAND_PREFIXES.has(name)) {
        index = skipCommandPrefixOptions(tokens, index, name)
        continue
      }
      break
    }
    if (index >= tokens.length) continue

    const name = commandName(tokens[index])
    if (name === 'popd' || name === 'pop-location') {
      if (cwdStack.length > 0) {
        const restored = cwdStack.pop()
        cwd = restored.cwd
        cwdUnresolvedReason = restored.reason
      } else {
        cwdUnresolvedReason = cwdUnresolvedReason ?? 'shell-cwd-unknown'
      }
      continue
    }
    if (name === 'cd' || name === 'chdir' || name === 'set-location' || name === 'sl' || name === 'pushd' || name === 'push-location') {
      if (name === 'pushd' || name === 'push-location') cwdStack.push({ cwd, reason: cwdUnresolvedReason })
      const target = locationTarget(tokens, index)
      if (target === null) {
        cwdUnresolvedReason = 'shell-cwd-unknown'
      } else if (typeof target === 'string' && target.length > 0) {
        cwd = resolvePath(cwd, target, platform)
        if (containsShellExpansion(target)) cwdUnresolvedReason = 'shell-expansion'
        else if (isDriveRelative(target, platform)) cwdUnresolvedReason = 'drive-relative'
        else if (isAbsoluteTarget(target, platform)) cwdUnresolvedReason = undefined
      } else if (name === 'cd' || name === 'chdir' || name === 'pushd' || name === 'push-location') {
        // A no-operand cd goes to HOME in bash and pushd swaps the stack; mark
        // the working directory unknown rather than guess across dialects.
        cwdUnresolvedReason = 'shell-cwd-unknown'
      }
      continue
    }

    if (SHELL_WRAPPERS.has(name)) {
      if (depth < MAX_WRAPPER_DEPTH) {
        const script = findWrapperScript(tokens, index + 1, name)
        if (script !== undefined) walkCommandText(script, cwd, depth + 1, operations, platform, state, cwdUnresolvedReason, localGitEnv)
      }
      continue
    }

    if (name === 'eval') {
      if (depth < MAX_WRAPPER_DEPTH) {
        let start = index + 1
        if (tokens[start] === '--') start += 1
        const script = tokens.slice(start).join(' ')
        if (script.trim().length > 0) walkCommandText(script, cwd, depth + 1, operations, platform, state, cwdUnresolvedReason, localGitEnv)
      }
      continue
    }
    if (name === 'xargs') {
      if (depth < MAX_WRAPPER_DEPTH) {
        const commandTokens = xargsCommandTokens(tokens, index + 1)
        if (commandTokens.length > 0) walkCommandText(joinTokensForWalk(commandTokens), cwd, depth + 1, operations, platform, state, cwdUnresolvedReason, localGitEnv)
      }
      continue
    }
    if (name === 'find') {
      if (depth < MAX_WRAPPER_DEPTH) {
        for (const commandTokens of findExecCommands(tokens, index + 1)) {
          walkCommandText(joinTokensForWalk(commandTokens), cwd, depth + 1, operations, platform, state, cwdUnresolvedReason, localGitEnv)
        }
      }
      continue
    }

    if (name === 'git') {
      const operation = parseGit(tokens, index, cwd, platform, cwdUnresolvedReason)
      if (operation === null) continue
      if (envOverride || localGitEnv) {
        operation.cwdUnresolved = true
        operation.cwdUnresolvedReason = operation.cwdUnresolvedReason === 'git-dir' ? 'git-dir' : 'git-env'
      }
      if (operation.kind === 'index-mutation') {
        recordIndexMutation(state, operation)
        if (WORKTREE_CHANGING_SUBCOMMANDS.has(operation.subcommand)) state.worktreeMutated = true
        continue
      }
      if (operation.kind === 'commit') {
        const mutation = state.mutations.get(operation.cwd)
        if (mutation !== undefined) operation.mutation = snapshotMutation(mutation)
        // A writer earlier in this command may create content that does not
        // exist yet while the guard scans, so the scan cannot be trusted.
        if (state.worktreeMutated === true) operation.worktreeMutated = true
      }
      operations.push(operation)
      continue
    }
    if (name === 'gh') {
      const operation = parseGh(tokens, index, cwd, cwdUnresolvedReason)
      if (operation !== null) operations.push(operation)
      continue
    }
    if (commandWritesWorktree(tokens, index)) state.worktreeMutated = true
  }
  if (localUnsafeCwd) {
    for (const operation of operations.slice(operationsStart)) {
      if (operation.kind === 'sync') continue
      operation.cwdUnresolved = true
      operation.cwdUnresolvedReason = operation.cwdUnresolvedReason === 'git-dir' ? 'git-dir' : 'shell-control-flow'
    }
  }
}

/** Whether one simple command can create or rewrite worktree files. */
function commandWritesWorktree(tokens, commandIndex) {
  // `>`, `>>`, `2>`, `*>`, and PowerShell `*>` all redirect into a file.
  if (tokens.some(token => /^(?:\d+|\*)?>>?$/.test(token))) return true
  return WORKTREE_WRITE_COMMANDS.has(commandName(tokens[commandIndex]))
}

/** Basename of a command token, lowercased, without a Windows executable suffix. */
function commandName(token) {
  const stripped = stripOuterQuotes(token)
  const base = stripped.split(/[\\/]+/).pop() ?? stripped
  return base.toLowerCase().replace(/\.(?:exe|cmd|bat|ps1)$/, '')
}

/** Decode a PowerShell `-EncodedCommand` Base64 UTF-16LE payload. */
function decodeEncodedPowerShell(token) {
  try {
    const buffer = Buffer.from(String(token ?? ''), 'base64')
    if (buffer.length === 0 || buffer.length % 2 !== 0) return undefined
    const decoded = buffer.toString('utf16le')
    if (decoded.length === 0 || /[\u0000-\u0008\u000e-\u001f]/.test(decoded)) return undefined
    return decoded
  } catch { return undefined }
}

/** All unambiguous prefixes PowerShell accepts for -EncodedCommand. */
const PWSH_ENCODED_FLAGS = new Set(Array.from({ length: 14 }, (_, offset) => '-encodedcommand'.slice(0, offset + 2)))

/** Script argument of a shell wrapper (`-c`, clustered `-lc`, `-Command`, `/c`, encoded). */
function findWrapperScript(tokens, start, wrapperName = '') {
  const shell = String(wrapperName ?? '').toLowerCase().replace(/\.(?:exe|cmd|bat)$/, '')
  if (shell === 'iex' || shell === 'invoke-expression') {
    for (let index = start; index < tokens.length; index += 1) {
      const token = tokens[index]
      if (token.toLowerCase() === '-command') continue
      if (!token.startsWith('-')) return tokens.slice(index).join(' ')
    }
    return undefined
  }
  for (let index = start; index < tokens.length; index += 1) {
    const token = tokens[index]
    const lower = token.toLowerCase()
    if (shell === 'cmd') {
      if (lower === '/c' || lower === '/k') {
        const rest = tokens.slice(index + 1)
        if (rest.length === 0) return undefined
        return rest.join(' ')
      }
      continue
    }
    if (shell === 'pwsh' || shell === 'powershell') {
      if (lower === '-c' || lower === '-command' || lower === '--command' || lower === '/c') {
        const rest = tokens.slice(index + 1)
        if (rest.length === 0) return undefined
        return rest.join(' ')
      }
      if (PWSH_ENCODED_FLAGS.has(lower)) {
        return decodeEncodedPowerShell(tokens[index + 1])
      }
      continue
    }
    // POSIX shells accept clustered short flags such as `bash -lc`, `sh -euc`.
    const clustered = /^-[A-Za-z]*c[A-Za-z]*$/.test(token)
    if (lower === '-c' || clustered) {
      const rest = tokens.slice(index + 1)
      if (rest.length === 0) return undefined
      return rest.join(' ')
    }
  }
  return undefined
}

/** Conservative operation for an alias whose expansion is a shell script. */
function aliasShellOperation(expansion, cwd, gitDirOverride, unresolvedReason) {
  const lower = String(expansion ?? '').toLowerCase()
  if (!/\b(?:commit|push|sync)\b/.test(lower)) return null
  const kind = /\bpush\b/.test(lower) ? 'push' : 'commit'
  const reason = gitDirOverride ? 'git-dir' : 'shell-expansion'
  const base = { cwd, cwdUnresolved: true, cwdUnresolvedReason: reason }
  if (kind === 'push') {
    return {
      kind,
      ...base,
      flags: { delete: false, all: false, branches: false, mirror: false, force: false, tags: false, followTags: null, dryRun: false },
      positional: [],
    }
  }
  return {
    kind: 'commit',
    ...base,
    flags: { all: false, amend: false, reuseMessage: false, fixup: false, worktreePaths: false },
    messages: [],
    pathspecs: [],
    includes: [],
  }
}

/** Parse `git ... <subcommand>` into an operation. */
function parseGit(tokens, gitIndex, baseCwd, platform, baseReason, aliasDepth = 0) {
  let index = gitIndex + 1
  let cwd = baseCwd
  let unresolvedReason = typeof baseReason === 'string' ? baseReason : undefined
  let gitDirOverride = false
  const inlineAliases = new Map()

  while (index < tokens.length) {
    const token = tokens[index]
    if (token === '-C' || (token.startsWith('-C') && token.length > 2)) {
      const target = token === '-C' ? tokens[index + 1] : token.slice(2)
      if (typeof target === 'string' && target.length > 0) {
        cwd = resolvePath(cwd, target, platform)
        if (containsShellExpansion(target)) unresolvedReason = 'shell-expansion'
        else if (isDriveRelative(target, platform)) unresolvedReason = 'drive-relative'
        else if (isAbsoluteTarget(target, platform)) unresolvedReason = undefined
      }
      index += token === '-C' ? 2 : 1
      continue
    }
    if (token === '--git-dir' || token === '--work-tree') {
      // The scan would target a different directory than the tracked cwd.
      gitDirOverride = true
      index += 2
      continue
    }
    if (token.startsWith('--git-dir=') || token.startsWith('--work-tree=') || token.startsWith('--namespace=')) {
      if (!token.startsWith('--namespace=')) gitDirOverride = true
      index += 1
      continue
    }
    if (token === '-c' || (token.startsWith('-c') && token.length > 2)) {
      const value = token === '-c' ? tokens[index + 1] : token.slice(2)
      if (typeof value === 'string') {
        const alias = /^alias\.([A-Za-z0-9._-]+)=(.*)$/is.exec(value)
        if (alias !== null) inlineAliases.set(alias[1].toLowerCase(), alias[2])
      }
      index += token === '-c' ? 2 : 1
      continue
    }
    if (token.startsWith('-')) {
      index += 1
      continue
    }
    break
  }

  let subcommand = index < tokens.length ? tokens[index].toLowerCase() : ''
  const finalReason = gitDirOverride ? 'git-dir' : unresolvedReason
  if (inlineAliases.has(subcommand)) {
    const expansion = inlineAliases.get(subcommand).trim()
    if (aliasDepth >= 4 || expansion.startsWith('!')) {
      return aliasShellOperation(expansion, cwd, gitDirOverride, unresolvedReason)
    }
    const expandedTokens = tokenizeShellCommand(expansion, { comments: false }).flatMap(segment => segment.tokens)
    if (expandedTokens.length === 0) return null
    const operation = parseGit(['git', ...expandedTokens, ...tokens.slice(index + 1)], 0, cwd, platform, unresolvedReason, aliasDepth + 1)
    if (operation !== null && gitDirOverride) {
      operation.cwdUnresolved = true
      operation.cwdUnresolvedReason = 'git-dir'
    }
    return operation
  }
  const cwdUnresolved = finalReason !== undefined
  const reasonField = cwdUnresolved ? { cwdUnresolvedReason: finalReason } : {}
  const rest = tokens.slice(index + 1)

  if (subcommand === 'push') {
    const parsed = parsePushArgs(rest)
    if (parsed === null) return null
    return { kind: 'push', cwd, cwdUnresolved, ...reasonField, ...parsed }
  }
  if (subcommand === 'commit') {
    const parsed = parseCommitArgs(rest)
    if (parsed === null) return null
    return { kind: 'commit', cwd, cwdUnresolved, ...reasonField, ...parsed }
  }
  if (MUTATING_SUBCOMMANDS.has(subcommand)) {
    return { kind: 'index-mutation', cwd, cwdUnresolved, ...reasonField, subcommand, args: rest }
  }
  return null
}

/** Subcommands that can change the index/worktree state a later commit commits. */
const MUTATING_SUBCOMMANDS = new Set([
  'add',
  'rm',
  'mv',
  'reset',
  'restore',
  'stash',
  'checkout',
  'switch',
  'apply',
  'am',
  'merge',
  'rebase',
  'cherry-pick',
  'pull',
])

/** Mutations that can put new content into the index a later commit records. */
const STAGING_SUBCOMMANDS = new Set(['add', 'rm', 'mv', 'stash', 'apply', 'am'])

/**
 * Mutations whose content the guard cannot see when it scans.
 *
 * The guard inspects the command text before the shell runs it, so files these
 * subcommands restore, check out, merge, or pop do not exist yet at scan time.
 * A later commit (or push) in the same command is therefore marked as an
 * incomplete scan and needs an explicit approval.
 */
const WORKTREE_CHANGING_SUBCOMMANDS = new Set([
  'checkout',
  'switch',
  'restore',
  'merge',
  'rebase',
  'cherry-pick',
  'revert',
  'pull',
  'reset',
  'clean',
  'stash',
  'apply',
  'am',
  'rm',
  'mv',
])

/**
 * Non-git commands that can create or rewrite worktree files.
 *
 * Covers PowerShell cmdlets and aliases, POSIX file/archive tools, downloaders,
 * and interpreters or build runners that execute arbitrary code. Any of them
 * earlier in the same shell call makes the commit/push scan incomplete.
 */
const WORKTREE_WRITE_COMMANDS = new Set([
  'set-content',
  'add-content',
  'out-file',
  'clear-content',
  'new-item',
  'ni',
  'sc',
  'ac',
  'tee-object',
  'copy-item',
  'cpi',
  'copy',
  'move-item',
  'mi',
  'move',
  'rename-item',
  'rni',
  'ren',
  'remove-item',
  'ri',
  'del',
  'erase',
  'rd',
  'rmdir',
  'expand-archive',
  'compress-archive',
  'invoke-webrequest',
  'iwr',
  'invoke-restmethod',
  'irm',
  'start-bitstransfer',
  'touch',
  'truncate',
  'dd',
  'install',
  'patch',
  'tee',
  'cp',
  'mv',
  'rm',
  'ln',
  'mklink',
  'rsync',
  'robocopy',
  'xcopy',
  'tar',
  'unzip',
  'gzip',
  'gunzip',
  'xz',
  '7z',
  'curl',
  'wget',
  'node',
  'nodejs',
  'deno',
  'bun',
  'python',
  'python3',
  'py',
  'perl',
  'ruby',
  'php',
  'npx',
  'npm',
  'pnpm',
  'yarn',
  'cargo',
  'dotnet',
  'go',
  'make',
  'cmake',
  'msbuild',
  'tsc',
  'webpack',
  'vite',
  'gradle',
  'gradlew',
  'mvn',
  'mvnw',
])

/** Mutation accumulator for one repository directory during one command text. */
function mutationFor(state, cwd) {
  let record = state.mutations.get(cwd)
  if (record === undefined) {
    record = { indexMutated: false, mayAddUntracked: false, addPaths: new Set(), scanIgnored: false, addScopeAll: false }
    state.mutations.set(cwd, record)
  }
  return record
}

/** Fold one mutation subcommand into the per-repo accumulator. */
function recordIndexMutation(state, operation) {
  if (!STAGING_SUBCOMMANDS.has(operation.subcommand)) return
  const record = mutationFor(state, operation.cwd)
  record.indexMutated = true
  if (operation.subcommand !== 'add') return

  const parsed = parseAddArgs(operation.args)
  if (parsed.updateOnly && !parsed.explicitAll) return // `git add -u` only refreshes tracked files
  record.mayAddUntracked = true
  if (parsed.all) {
    record.addScopeAll = true
    record.addPaths.clear()
  } else {
    for (const target of parsed.paths) {
      if (target === '.' || target === '*' || target.endsWith('/*')) {
        record.addScopeAll = true
        record.addPaths.clear()
        break
      }
      record.addPaths.add(target)
    }
  }
  if (parsed.force) record.scanIgnored = true
}

/** Parse `git add` arguments into the facts the commit scanner needs. */
function parseAddArgs(args) {
  let all = false
  let updateOnly = false
  let force = false
  let pathspecFromFile = false
  const paths = []
  for (let index = 0; index < args.length; index += 1) {
    const token = args[index]
    if (token === '--') {
      paths.push(...args.slice(index + 1))
      break
    }
    if (token.startsWith('--')) {
      const [name, value] = splitLongFlag(token)
      if (name === '--all' || name === '--no-ignore-removal') all = true
      else if (name === '--update') updateOnly = true
      else if (name === '--force') force = true
      else if (name === '--pathspec-from-file') {
        pathspecFromFile = true
        if (value === undefined) index += 1
      } else if (value === undefined && name === '--chmod') index += 1
      continue
    }
    if (token.startsWith('-') && token.length > 1) {
      const cluster = token.slice(1)
      if (cluster.includes('A')) all = true
      if (cluster.includes('u')) updateOnly = true
      if (cluster.includes('f')) force = true
      continue
    }
    paths.push(token)
  }
  // Git pathspec magic (:/, :(top), :(glob), :(icase), ...) and
  // --pathspec-from-file can address the whole repository. We cannot prove
  // those narrow the add, so treat them like an explicit '.': scan all
  // untracked files rather than silently filtering them out.
  const magicPathspec = paths.some(target => typeof target === 'string' && target.startsWith(':'))
  const scopeAllExplicit = all || pathspecFromFile || magicPathspec || paths.some(target => target === '.' || target === '*')
  const allScope = scopeAllExplicit || paths.length === 0
  return { all: allScope, explicitAll: scopeAllExplicit, updateOnly, force, paths }
}

/** Snapshot the mutable accumulator for attaching to a commit operation. */
function snapshotMutation(record) {
  return {
    indexMutated: record.indexMutated === true,
    mayAddUntracked: record.mayAddUntracked === true,
    addPaths: [...record.addPaths],
    addScopeAll: record.addScopeAll === true,
    scanIgnored: record.scanIgnored === true,
  }
}

/** Parse `git push` arguments (flags + positionals). */
function parsePushArgs(args) {
  // Git boolean options are last-one-wins: --dry-run --no-dry-run is a real
  // push, and --delete --no-delete is a normal push. Track each independent
  // switch so a negated alias never leaves the earlier positive value behind.
  const switches = {
    delete: false,
    all: false,
    branches: false,
    mirror: false,
    force: false,
    forceWithLease: false,
    forceIfIncludes: false,
    tags: false,
    followTags: null,
    dryRun: false,
  }
  const positional = []

  for (let index = 0; index < args.length; index += 1) {
    const token = args[index]
    if (token === '--') {
      positional.push(...args.slice(index + 1))
      break
    }
    if (token.startsWith('--')) {
      const [name, value] = splitLongFlag(token)
      if (name === '--help') return null
      else if (name === '--delete') switches.delete = true
      else if (name === '--no-delete') switches.delete = false
      else if (name === '--all') switches.all = true
      else if (name === '--no-all') switches.all = false
      else if (name === '--branches') switches.branches = true
      else if (name === '--no-branches') switches.branches = false
      else if (name === '--mirror') switches.mirror = true
      else if (name === '--no-mirror') switches.mirror = false
      else if (name === '--force') switches.force = true
      else if (name === '--no-force') switches.force = false
      else if (name === '--force-with-lease') switches.forceWithLease = true
      else if (name === '--no-force-with-lease') switches.forceWithLease = false
      else if (name === '--force-if-includes') switches.forceIfIncludes = true
      else if (name === '--no-force-if-includes') switches.forceIfIncludes = false
      else if (name === '--tags') switches.tags = true
      else if (name === '--no-tags') switches.tags = false
      else if (name === '--follow-tags') switches.followTags = true
      else if (name === '--no-follow-tags') switches.followTags = false
      else if (name === '--dry-run') switches.dryRun = true
      else if (name === '--no-dry-run') switches.dryRun = false
      else if (PUSH_VALUE_FLAGS.has(name) && value === undefined) index += 1
      continue
    }
    if (token.startsWith('-') && token.length > 1) {
      if (token === '-h') return null
      const cluster = token.slice(1)
      let consumesNext = false
      for (let position = 0; position < cluster.length; position += 1) {
        const letter = cluster[position]
        if (letter === 'o') {
          // -o takes a push option value; anything after it is attached.
          if (position === cluster.length - 1) consumesNext = true
          break
        }
        if (letter === 'd') switches.delete = true
        if (letter === 'f') switches.force = true
        if (letter === 'n') switches.dryRun = true
      }
      if (consumesNext || PUSH_VALUE_FLAGS.has(token)) index += 1
      continue
    }
    positional.push(token)
  }

  const flags = {
    delete: switches.delete,
    all: switches.all,
    branches: switches.branches,
    mirror: switches.mirror,
    force: switches.force || switches.forceWithLease || switches.forceIfIncludes,
    tags: switches.tags,
    followTags: switches.followTags,
    dryRun: switches.dryRun,
  }
  return { flags, positional, remote: positional.length > 0 ? positional[0] : undefined }
}

/** Parse `git commit` arguments (flags + message sources + pathspecs). */
function parseCommitArgs(args) {
  const flags = { all: false, amend: false, reuseMessage: false, fixup: false, worktreePaths: false }
  const messages = []
  const pathspecs = []
  const includes = []
  let messageFile
  let pathspecFromFile

  const addPathspec = value => {
    if (typeof value !== 'string') return
    const trimmed = value.trim()
    if (trimmed.length > 0) pathspecs.push(trimmed)
  }
  const consumeNext = index => (index + 1 < args.length ? args[index + 1] : undefined)

  for (let index = 0; index < args.length; index += 1) {
    const token = args[index]
    if (token === '--') {
      for (const rest of args.slice(index + 1)) addPathspec(rest)
      break
    }
    if (token.startsWith('--')) {
      const [name, value] = splitLongFlag(token)
      const takeValue = () => {
        if (value !== undefined) return value
        const next = consumeNext(index)
        if (next !== undefined) index += 1
        return next
      }
      if (name === '--all') flags.all = true
      else if (name === '--amend') flags.amend = true
      else if (name === '--help') return null
      else if (name === '--message') {
        const message = takeValue()
        if (message !== undefined) messages.push(message)
      } else if (name === '--file') {
        messageFile = takeValue()
      } else if (name === '--include' || name === '--only') {
        // Boolean switches that make positional pathspecs commit worktree content.
        flags.worktreePaths = true
      } else if (name === '--reuse-message' || name === '--reedit-message') {
        flags.reuseMessage = true
        takeValue()
      } else if (name === '--fixup' || name === '--squash') {
        flags.reuseMessage = true
        flags.fixup = true
        takeValue()
      } else if (name === '--trailer') {
        const trailer = takeValue()
        if (trailer !== undefined) messages.push(trailer)
      } else if (name === '--pathspec-from-file') {
        pathspecFromFile = takeValue()
        flags.worktreePaths = true
      } else if (COMMIT_VALUE_FLAGS.has(name)) {
        if (value === undefined) takeValue()
      }
      // Unknown long options are treated as boolean: never consume the next
      // token, so a real pathspec cannot be swallowed by an option value.
      continue
    }
    if (token.startsWith('-') && token.length > 1) {
      if (token === '-h') return null
      const cluster = token.slice(1)
      for (let position = 0; position < cluster.length; position += 1) {
        const letter = cluster[position]
        if (COMMIT_VALUE_SHORT.has(letter)) {
          const attached = cluster.slice(position + 1)
          const required = letter === 'm' || letter === 'F' || letter === 'C' || letter === 'c' || letter === 't'
          const value = attached.length > 0 ? attached : required ? consumeNext(index) : undefined
          if (attached.length === 0 && required && value !== undefined) index += 1
          if (letter === 'm' && value !== undefined) messages.push(value)
          else if (letter === 'F' && value !== undefined) messageFile = value
          else if (letter === 'C' || letter === 'c') flags.reuseMessage = true
          break
        }
        if (letter === 'S' || letter === 'u') {
          // Optional attached value only; never consume the next token.
          break
        }
        if (letter === 'a') flags.all = true
        if (letter === 'i' || letter === 'o') flags.worktreePaths = true
      }
      continue
    }
    addPathspec(token)
  }
  return { flags, messages, messageFile, pathspecs, includes, pathspecFromFile }
}

/** Split `--name=value` into its parts. */
function splitLongFlag(token) {
  const equals = token.indexOf('=')
  if (equals < 0) return [token, undefined]
  return [token.slice(0, equals), token.slice(equals + 1)]
}

/** Parse `gh ...` into a sync operation, if any. */
function parseGh(tokens, ghIndex, cwd, baseReason) {
  const rest = []
  for (let index = ghIndex + 1; index < tokens.length; index += 1) {
    const token = tokens[index]
    if (token.startsWith('-')) {
      const [, value] = splitLongFlag(token)
      if (GH_GLOBAL_VALUE_FLAGS.has(token) && value === undefined) index += 1
      else if (token === '-R' || token === '--repo' || token === '--hostname') index += 1
      continue
    }
    rest.push(token)
  }
  if (rest[0] === 'repo' && rest[1] === 'sync') {
    const cwdUnresolved = typeof baseReason === 'string'
    return { kind: 'sync', cwd, cwdUnresolved, ...(cwdUnresolved ? { cwdUnresolvedReason: baseReason } : {}) }
  }
  return null
}

/**
 * Tokenize shell command text into simple commands plus the operator that
 * preceded each one. Respects quotes, backslash/backtick escapes, comments
 * (`#` at a token boundary), redirections and standalone braces.
 *
 * @param {string} text
 * @param {{keepParens?:boolean, comments?:boolean}} [options]
 * @returns {Array<{tokens:string[], before:string}>}
 */
export function tokenizeShellCommand(text, { keepParens = false, comments = true } = {}) {
  const source = String(text ?? '')
  const segments = []
  let tokens = []
  let current = ''
  let started = false
  let quote = null
  let pendingBefore = 'start'

  const pushToken = () => {
    if (!started) return
    tokens.push(current)
    current = ''
    started = false
  }
  const pushSegment = () => {
    pushToken()
    if (tokens.length > 0) segments.push({ tokens, before: pendingBefore })
    tokens = []
  }
  const separator = operator => {
    pushSegment()
    pendingBefore = operator
  }

  for (let index = 0; index < source.length; index += 1) {
    const char = source[index]
    const next = source[index + 1]

    if (quote !== null) {
      if (char === quote) {
        quote = null
        continue
      }
      if (char === '`' && next !== undefined) {
        current += next
        index += 1
        continue
      }
      if (char === '\\' && next !== undefined) {
        if (process.platform === 'win32') {
          if (next === quote) {
            current += next
            index += 1
            continue
          }
          current += char
          continue
        }
        if (next === quote || next === '\\' || next === '$' || next === '`' || next === '\n') {
          current += next
          index += 1
          continue
        }
        current += char
        continue
      }
      current += char
      continue
    }

    if (comments && char === '#' && !started) {
      while (index + 1 < source.length && source[index + 1] !== '\n' && source[index + 1] !== '\r') index += 1
      continue
    }
    if (char === '"' || char === "'") {
      quote = char
      started = true
      continue
    }
    if (char === '`' && next !== undefined) {
      current += next
      index += 1
      started = true
      continue
    }
    if (char === '\\' && next !== undefined && ' \t;|&'.includes(next)) {
      current += next
      index += 1
      started = true
      continue
    }
    if (char === '{' || char === '}') {
      if (!started) {
        pushSegment()
        segments.push({ tokens: [char], before: pendingBefore })
        pendingBefore = char
        continue
      }
      current += char
      continue
    }
    if (char === '\n' || char === '\r' || char === ';') {
      separator(';')
      continue
    }
    if (char === '&') {
      if (next === '&') {
        separator('&&')
        index += 1
        continue
      }
      const previous = index > 0 ? source[index - 1] : ''
      if (next === '>' || previous === '>') {
        current += char
        started = true
        continue
      }
      separator('&')
      continue
    }
    if (char === '|') {
      if (next === '|') {
        separator('||')
        index += 1
      } else {
        separator('|')
      }
      continue
    }
    if (char === '(' || char === ')') {
      pushToken()
      if (keepParens) tokens.push(char)
      continue
    }
    if (char === ' ' || char === '\t') {
      pushToken()
      continue
    }
    current += char
    started = true
  }
  pushSegment()
  return segments
}

/**
 * Split shell command text into simple command token arrays.
 *
 * Respects single/double quotes, POSIX backslash escapes, PowerShell backtick
 * escapes, comments (at a token boundary) and does not split on redirection
 * `&>` / `>&`.
 */
export function splitSegments(text, { keepParens = false } = {}) {
  return tokenizeShellCommand(text, { keepParens }).map(segment => segment.tokens)
}
