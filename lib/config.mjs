/**
 * Configuration normalization for dsh-push-privacy-guard.
 *
 * Every tunable lives in the plugin's `config:` block so users change it in
 * their profile patch layer. Invalid values fall back to documented defaults
 * and are reported through `warnings` (logged once at mount) instead of
 * failing silently.
 *
 * Pure module: no I/O, no Cordis.
 *
 * @module dsh-push-privacy-guard/config
 */

import path from 'node:path'

/** Paths excluded from scanning by default (minified / generated / lock files). */
export const DEFAULT_IGNORE_PATHS = [
  '**/node_modules/**',
  '**/dist/**',
  '**/build/**',
  '**/.next/**',
  '**/coverage/**',
  '**/*.min.js',
  '**/*.map',
  '**/pnpm-lock.yaml',
  '**/package-lock.json',
  '**/yarn.lock',
]

/** Modes for the first push in an unseen repository. */
export const FULL_SCAN_MODES = new Set(['ask', 'always', 'never'])

/** Policies for a recognised commit/push whose repository cannot be located. */
export const UNRESOLVED_REPO_MODES = new Set(['deny', 'allow'])

/** Policies for commits/pushes typed into a persistent terminal session. */
export const PERSISTENT_SHELL_MODES = new Set(['deny', 'allow'])

/** Where an approved finding is remembered. Project entries override global. */
export const APPROVAL_SCOPES = new Set(['global', 'project', 'session'])

/** Conservative bounds for user-supplied regular expressions. */
export const MAX_EXTRA_RULE_PATTERN_LENGTH = 256
export const MAX_EXTRA_RULE_QUANTIFIERS = 8
export const MAX_EXTRA_RULE_UNBOUNDED_QUANTIFIERS = 3
export const MAX_EXTRA_RULE_COMBINED_REPETITION = 4096
const MAX_REGEX_REPETITION = 1000

/** Documented defaults, mirrored by the README table. */
export const DEFAULTS = {
  enabled: true,
  /** Show the plugin in the DSH Settings dialog navigation (off by default). */
  showInSettings: false,
  interceptCommit: true,
  interceptPush: true,
  fullScanOnFirstPush: 'ask',
  unresolvedRepo: 'deny',
  persistentShellCommits: 'deny',
  whitelistOnApprove: true,
  requireApprovalOnIncompleteScan: true,
  approvalScope: 'global',
  projectWhitelistFile: '.dsh/privacy-guard-whitelist.json',
  projectWhitelistEnabled: true,
  trustProjectWhitelist: true,
  disableRules: [],
  extraRules: [],
  ignorePaths: [],
  /** Global whitelist; empty keeps `<state dir>/whitelist.json`. */
  whitelistFile: '',
  /** Repository-initialization markers; empty keeps `<state dir>/repos.json`. */
  repoStateFile: '',
  /** Debug log; empty keeps `<state dir>/push-privacy-guard.log`. */
  logFile: '',
  maxTotalBytes: 20 * 1024 * 1024,
  maxFileBytes: 1 * 1024 * 1024,
  maxFiles: 5000,
  maxCommits: 100,
  maxFindings: 200,
  maxApprovalItems: 20,
  gitTimeoutMs: 20000,
}

const BOOLEAN_FIELDS = [
  'enabled',
  'showInSettings',
  'interceptCommit',
  'interceptPush',
  'whitelistOnApprove',
  'requireApprovalOnIncompleteScan',
]

const POSITIVE_INT_FIELDS = [
  'maxTotalBytes',
  'maxFileBytes',
  'maxFiles',
  'maxCommits',
  'maxFindings',
  'maxApprovalItems',
  'gitTimeoutMs',
]

const TRUE_STRINGS = new Set(['true', 'yes', 'on', '1'])
const FALSE_STRINGS = new Set(['false', 'no', 'off', '0'])

/**
 * Unwrap a Schemastery `.volatile()` reference (`{ get() }`) into its value.
 * Plain values pass through unchanged.
 */
export function unwrapVolatile(value) {
  return value !== null && typeof value === 'object' && typeof value.get === 'function' ? value.get() : value
}

/**
 * Normalize the loader entry's `config:` block.
 *
 * @param {unknown} raw - the `config:` block, possibly absent/invalid.
 * @param {string} stateDir - absolute user state directory (default state root).
 * @returns {object} compiled configuration plus a `warnings` string array.
 */
export function normalizeConfig(raw, stateDir) {
  const source = raw !== null && typeof raw === 'object' && !Array.isArray(raw) ? raw : {}
  const input = Object.fromEntries(
    Object.entries(source).map(([key, value]) => [key, unwrapVolatile(value)]),
  )
  const warnings = []
  const config = { ...DEFAULTS }
  // Internal anchor used to normalize the live profile config during the
  // settings API compare-and-set; it is not an editable form field.
  config.stateDir = stateDir

  for (const field of BOOLEAN_FIELDS) {
    config[field] = readBoolean(input, field, DEFAULTS[field], warnings)
  }

  config.fullScanOnFirstPush = readEnum(
    input,
    'fullScanOnFirstPush',
    FULL_SCAN_MODES,
    DEFAULTS.fullScanOnFirstPush,
    warnings,
  )
  config.unresolvedRepo = readEnum(
    input,
    'unresolvedRepo',
    UNRESOLVED_REPO_MODES,
    DEFAULTS.unresolvedRepo,
    warnings,
  )
  config.persistentShellCommits = readEnum(
    input,
    'persistentShellCommits',
    PERSISTENT_SHELL_MODES,
    DEFAULTS.persistentShellCommits,
    warnings,
  )
  config.approvalScope = readEnum(
    input,
    'approvalScope',
    APPROVAL_SCOPES,
    DEFAULTS.approvalScope,
    warnings,
  )
  let projectFileDisabled = false
  if (typeof input.projectWhitelistFile === 'string' && input.projectWhitelistFile.trim().length > 0) {
    config.projectWhitelistFile = input.projectWhitelistFile.trim()
  } else if (input.projectWhitelistFile === false) {
    projectFileDisabled = true
  } else if (input.projectWhitelistFile !== undefined && typeof input.projectWhitelistFile !== 'string') {
    warnings.push(`config.projectWhitelistFile must be a string; using ${JSON.stringify(DEFAULTS.projectWhitelistFile)}`)
  }
  config.projectWhitelistEnabled = readBoolean(
    input,
    'projectWhitelistEnabled',
    DEFAULTS.projectWhitelistEnabled,
    warnings,
  )
  if (projectFileDisabled) config.projectWhitelistEnabled = false
  config.trustProjectWhitelist = readBoolean(
    input,
    'trustProjectWhitelist',
    DEFAULTS.trustProjectWhitelist,
    warnings,
  )

  for (const field of POSITIVE_INT_FIELDS) {
    config[field] = readPositiveInt(input, field, DEFAULTS[field], warnings)
  }

  config.disableRules = readStringArray(input.disableRules, 'disableRules', warnings, { fresh: true })
  config.extraRules = readExtraRules(input.extraRules, warnings)
  config.ignorePaths = dedupe([
    ...DEFAULT_IGNORE_PATHS,
    ...readStringArray(input.ignorePaths, 'ignorePaths', warnings, { fresh: true }),
  ])

  config.whitelistFile = resolveStatePath(input.whitelistFile, path.join(stateDir, 'whitelist.json'), stateDir)
  config.repoStateFile = resolveStatePath(input.repoStateFile, path.join(stateDir, 'repos.json'), stateDir)
  config.logFile = resolveStatePath(input.logFile, path.join(stateDir, 'push-privacy-guard.log'), stateDir)

  config.warnings = warnings
  return config
}

/** Parse a boolean, accepting recognizable strings with a warning. */
function readBoolean(input, field, fallback, warnings) {
  const value = input[field]
  if (value === undefined) return fallback
  if (typeof value === 'boolean') return value
  if (typeof value === 'string') {
    const normalized = value.trim().toLowerCase()
    if (TRUE_STRINGS.has(normalized)) {
      warnings.push(`${field} should be a boolean, got ${JSON.stringify(value)}; interpreted as true`)
      return true
    }
    if (FALSE_STRINGS.has(normalized)) {
      warnings.push(`${field} should be a boolean, got ${JSON.stringify(value)}; interpreted as false`)
      return false
    }
  }
  warnings.push(`${field} should be a boolean, got ${JSON.stringify(value)}; falling back to ${fallback}`)
  return fallback
}

/** Parse one enum value, falling back on anything unknown. */
function readEnum(input, field, allowed, fallback, warnings) {
  const value = input[field]
  if (value === undefined) return fallback
  if (typeof value === 'string' && allowed.has(value.trim().toLowerCase())) {
    return value.trim().toLowerCase()
  }
  warnings.push(`${field} should be one of ${[...allowed].join('/')}, got ${JSON.stringify(value)}; falling back to ${fallback}`)
  return fallback
}

/** Parse a positive integer, falling back on non-numbers / non-positive values. */
function readPositiveInt(input, field, fallback, warnings) {
  const value = input[field]
  if (value === undefined) return fallback
  if (Number.isInteger(value) && value > 0) return value
  warnings.push(`${field} should be a positive integer, got ${JSON.stringify(value)}; falling back to ${fallback}`)
  return fallback
}

/** Read a flat string array, dropping non-strings with warnings. */
function readStringArray(raw, field, warnings, { fresh } = {}) {
  if (raw === undefined) return []
  if (!Array.isArray(raw)) {
    warnings.push(`${field} should be an array of strings; ignored`)
    return []
  }
  const out = []
  for (const entry of raw) {
    if (typeof entry !== 'string') {
      warnings.push(`${field} entry ${JSON.stringify(entry)} is not a string; ignored`)
      continue
    }
    const value = entry.trim()
    if (value.length > 0 && !out.includes(value)) out.push(value)
  }
  return out
}

/** Validate and normalize custom rules; invalid entries are dropped with warnings. */
export function normalizeExtraRules(raw, warnings = []) {
  return readExtraRules(raw, warnings)
}

function readExtraRules(raw, warnings) {
  if (raw === undefined) return []
  if (!Array.isArray(raw)) {
    warnings.push('extraRules should be an array; ignored')
    return []
  }
  const seen = new Set()
  const out = []
  for (const entry of raw) {
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
      warnings.push(`extraRules entry ${JSON.stringify(entry)} is not an object; ignored`)
      continue
    }
    const id = typeof entry.id === 'string' ? entry.id.trim() : ''
    if (id.length === 0) {
      warnings.push('extraRules entry has no id; ignored')
      continue
    }
    if (seen.has(id)) {
      warnings.push(`extraRules entry id ${JSON.stringify(id)} is duplicated; ignored`)
      continue
    }
    if (typeof entry.pattern !== 'string' || entry.pattern.length === 0) {
      warnings.push(`extraRules entry ${JSON.stringify(id)} has no pattern; ignored`)
      continue
    }
    const patternProblem = extraRulePatternProblem(entry.pattern)
    if (patternProblem !== undefined) {
      warnings.push(`extraRules entry ${JSON.stringify(id)} rejected: ${patternProblem}`)
      continue
    }
    try {
      new RegExp(entry.pattern, sanitizeFlags(entry.flags).replace('g', ''))
    } catch {
      warnings.push(`extraRules entry ${JSON.stringify(id)} has an invalid RegExp pattern; ignored`)
      continue
    }
    // A cheap literal pre-filter keeps a custom rule out of the hot path on
    // lines that cannot contain it; it is a plain substring, not a RegExp.
    let precheck
    if (entry.precheck !== undefined) {
      if (typeof entry.precheck === 'string') {
        const value = entry.precheck.trim()
        if (value.length > 0) precheck = value
      } else {
        warnings.push(`extraRules entry ${JSON.stringify(id)} precheck must be a string; ignored`)
      }
    }
    seen.add(id)
    out.push({
      id,
      label: typeof entry.label === 'string' && entry.label.trim().length > 0 ? entry.label.trim() : id,
      pattern: entry.pattern,
      flags: sanitizeFlags(entry.flags),
      severity: entry.severity === 'medium' ? 'medium' : 'high',
      mask: ['secret', 'full', 'path', 'email', 'phone', 'id'].includes(entry.mask) ? entry.mask : 'secret',
      capture: Number.isInteger(entry.capture) && entry.capture > 0 ? entry.capture : undefined,
      ...(precheck === undefined ? {} : { precheck }),
      custom: true,
    })
  }
  return out
}

/**
 * Reject user-supplied regex shapes that are commonly catastrophic. The guard
 * runs regular expressions synchronously on the Host, so a backtracking pattern
 * can otherwise freeze every browser/settings/tool call in the process.
 *
 * @param {unknown} pattern
 * @returns {string|undefined} a human-readable reason, or undefined when allowed.
 */
export function extraRulePatternProblem(pattern) {
  if (typeof pattern !== 'string' || pattern.length === 0) return 'pattern must be a non-empty string'
  if (pattern.length > MAX_EXTRA_RULE_PATTERN_LENGTH) {
    return `pattern is longer than ${MAX_EXTRA_RULE_PATTERN_LENGTH} characters`
  }
  if (/\\[1-9]|\\k<[^>]+>/i.test(pattern)) return 'backreferences are not allowed'

  const groups = []
  let index = 0
  let quantifiers = 0
  let unbounded = 0
  let lastWasQuantifier = false
  let lastAtomQuantified = false
  let combinedRepetition = 1

  const recordQuantifier = quantifier => {
    quantifiers += 1
    if (quantifier.unbounded) {
      unbounded += 1
      return undefined
    }
    combinedRepetition *= Math.max(1, quantifier.max)
    if (combinedRepetition > MAX_EXTRA_RULE_COMBINED_REPETITION) {
      return `combined repetition bound exceeds ${MAX_EXTRA_RULE_COMBINED_REPETITION}`
    }
    return undefined
  }

  const readQuantifier = start => {
    const char = pattern[start]
    if (char === '*' || char === '+' || char === '?') {
      return {
        end: start + 1,
        unbounded: char !== '?',
        max: char === '?' ? 1 : Number.POSITIVE_INFINITY,
        text: char,
      }
    }
    if (char !== '{') return undefined
    const match = /^\{(\d+)(?:,(\d*))?\}/.exec(pattern.slice(start))
    if (match === null) return undefined
    const min = Number(match[1])
    const max = match[2] === undefined ? min : match[2] === '' ? Number.POSITIVE_INFINITY : Number(match[2])
    if (!Number.isFinite(min) || min > MAX_REGEX_REPETITION || (Number.isFinite(max) && max > MAX_REGEX_REPETITION)) {
      return { error: `repetition count exceeds ${MAX_REGEX_REPETITION}` }
    }
    if (Number.isFinite(max) && max < min) return { error: 'invalid repetition range' }
    return {
      end: start + match[0].length,
      unbounded: max === Number.POSITIVE_INFINITY,
      max,
      text: match[0],
    }
  }

  while (index < pattern.length) {
    const char = pattern[index]
    if (char === '\\') {
      index += Math.min(2, pattern.length - index)
      lastWasQuantifier = false
      lastAtomQuantified = false
      continue
    }
    if (char === '[') {
      index += 1
      if (pattern[index] === '^') index += 1
      if (pattern[index] === ']') index += 1
      while (index < pattern.length) {
        if (pattern[index] === '\\') {
          index += 2
          continue
        }
        if (pattern[index] === ']') {
          index += 1
          break
        }
        index += 1
      }
      lastWasQuantifier = false
      lastAtomQuantified = false
      continue
    }
    if (char === '(') {
      index += 1
      if (pattern[index] === '?') {
        index += 1
        if (pattern[index] === ':' || pattern[index] === '=' || pattern[index] === '!') {
          index += 1
        } else if (pattern[index] === '<') {
          if (pattern[index + 1] === '=' || pattern[index + 1] === '!') {
            index += 2
          } else {
            const close = pattern.indexOf('>', index + 1)
            if (close < 0) return 'unterminated named group'
            index = close + 1
          }
        }
      }
      groups.push({ hasQuantifier: false, hasAlternation: false })
      lastWasQuantifier = false
      lastAtomQuantified = false
      continue
    }
    if (char === ')') {
      const group = groups.pop()
      index += 1
      const quantifier = readQuantifier(index)
      if (quantifier?.error !== undefined) return quantifier.error
      if (quantifier !== undefined && (group?.hasQuantifier === true || group?.hasAlternation === true)) {
        return 'quantified groups must not contain alternation or another quantifier'
      }
      if (quantifier !== undefined) {
        const problem = recordQuantifier(quantifier)
        if (problem !== undefined) return problem
        index = quantifier.end
      }
      const parent = groups[groups.length - 1]
      if (parent !== undefined) {
        if (group?.hasQuantifier === true || quantifier !== undefined) parent.hasQuantifier = true
        if (group?.hasAlternation === true) parent.hasAlternation = true
      }
      lastWasQuantifier = quantifier !== undefined
      lastAtomQuantified = quantifier !== undefined
      continue
    }
    if (char === '|') {
      if (groups.length > 0) groups[groups.length - 1].hasAlternation = true
      index += 1
      lastWasQuantifier = false
      lastAtomQuantified = false
      continue
    }
    const quantifier = readQuantifier(index)
    if (quantifier !== undefined) {
      if (quantifier.error !== undefined) return quantifier.error
      if (lastAtomQuantified) {
        if (lastWasQuantifier && quantifier.text === '?') {
          lastWasQuantifier = false
          index = quantifier.end
          continue
        }
        return 'adjacent quantifiers are not allowed'
      }
      const problem = recordQuantifier(quantifier)
      if (problem !== undefined) return problem
      if (groups.length > 0) groups[groups.length - 1].hasQuantifier = true
      lastWasQuantifier = true
      lastAtomQuantified = true
      index = quantifier.end
      continue
    }
    index += 1
    lastWasQuantifier = false
    lastAtomQuantified = false
  }

  if (quantifiers > MAX_EXTRA_RULE_QUANTIFIERS) {
    return `pattern has more than ${MAX_EXTRA_RULE_QUANTIFIERS} quantifiers`
  }
  if (unbounded > MAX_EXTRA_RULE_UNBOUNDED_QUANTIFIERS) {
    return `pattern has more than ${MAX_EXTRA_RULE_UNBOUNDED_QUANTIFIERS} unbounded quantifiers`
  }
  return undefined
}

/** Keep only safe RegExp flags; `g` is always added by the compiler. */
function sanitizeFlags(raw) {
  if (typeof raw !== 'string') return ''
  return raw.replace(/[^imsu]/g, '')
}

/** Resolve a state-file config value against the user state directory. */
function resolveStatePath(raw, fallback, stateDir) {
  if (typeof raw !== 'string' || raw.trim().length === 0) return fallback
  const value = raw.trim()
  return path.isAbsolute(value) ? value : path.join(stateDir, value)
}

/** De-duplicate while keeping first-seen order. */
function dedupe(values) {
  const seen = new Set()
  const out = []
  for (const value of values) {
    if (seen.has(value)) continue
    seen.add(value)
    out.push(value)
  }
  return out
}
