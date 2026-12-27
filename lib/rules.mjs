/**
 * Built-in privacy rules, placeholder filtering, masking and stable identities.
 *
 * A rule is `{ id, label, severity, mask, pattern, flags, capture? }`.
 * `compileRules()` turns them into objects with a global RegExp so `matchLine`
 * can report every occurrence on a line.
 *
 * Pure module: no I/O, no Cordis.
 *
 * @module dsh-push-privacy-guard/rules
 */

import { createHash } from 'node:crypto'
import { Worker } from 'node:worker_threads'

/** Cheap literal pre-filters: skip a rule when the line cannot contain it. */
const includesAny = (line, needles) => needles.some(needle => line.includes(needle))
const includesAnyCI = (line, needles) => {
  const lower = line.toLowerCase()
  return needles.some(needle => lower.includes(needle))
}
const ASSIGNED_KEYWORDS = [
  'password',
  'passwd',
  'pwd',
  'secret',
  'token',
  'api',
  'access',
  'private',
  'client',
  'auth',
  '密码',
  '密钥',
  '秘钥',
  '口令',
  '令牌',
]

/**
 * Rule ids whose pattern only says "some identifier named *secret* is
 * assigned"; they need a value-shape check and never duplicate a more specific
 * rule that found the same value on the same line.
 */
const ASSIGNED_SECRET_RULE_IDS = new Set(['assigned-secret', 'assigned-secret-zh'])

/** Type names that follow an assignment operator in a type declaration. */
const ASSIGNED_TYPE_WORDS = new Set([
  'string',
  'number',
  'boolean',
  'unknown',
  'any',
  'never',
  'void',
  'object',
  'bigint',
  'symbol',
])

/** Placeholder or reference words that follow an assignment operator in code. */
const ASSIGNED_REFERENCE_WORDS = new Set([
  'process',
  'env',
  'config',
  'undefined',
  'null',
  'true',
  'false',
])

/**
 * Whether the value captured after `password[:=]` / `密码：` is a literal
 * credential rather than a type, a reference, an expression or a placeholder.
 *
 * The rule cannot tell `token: string`, `const token = getToken()` and
 * `apiKey = config.apiKey` from a real secret by its identifier alone, so the
 * right-hand side decides:
 *
 *   - an explicitly quoted value (`'`, `"`, `` ` ``, `“`) is written by the
 *     author and always accepted (documentation-style dumps included);
 *   - otherwise the token must look like a self-contained literal: no member
 *     access, call or path separators, not a type name or a reference word, and
 *     either letters *and* digits or a long mixed-case token.
 *
 * @param {string} value - the captured value (quotes already excluded).
 * @param {string} line - the scanned line (unused; part of the rule contract).
 * @param {RegExpMatchArray|undefined} match - the raw match, for the quotes.
 * @returns {boolean} true when the finding should be reported.
 */
export function isAssignedSecretLiteral(value, line, match) {
  const text = typeof match?.[0] === 'string' ? match[0] : ''
  // An explicitly quoted right-hand side is a literal the author wrote.
  if (/[:：=]\s*["'`“]/.test(text)) return true
  const token = String(value ?? '').trim()
  if (token.length === 0) return false
  // Member access, calls, paths, object literals and shell expansions are code.
  if (/[.()/\\{}:]/.test(token)) return false
  const lower = token.toLowerCase()
  if (ASSIGNED_TYPE_WORDS.has(lower) || ASSIGNED_REFERENCE_WORDS.has(lower)) return false
  // A Chinese secret value has no case/digit signal; keep the pre-0.6 length rule.
  if (/[\u4e00-\u9fff]/.test(token)) return token.length >= 6
  // A literal token: letters plus digits, or a long mixed-case random string.
  if (/\d/.test(token) && /[A-Za-z]/.test(token)) return true
  return token.length >= 20 && /[a-z]/.test(token) && /[A-Z]/.test(token)
}

/** Built-in rules. Order is stable for tests and reports. */
export const DEFAULT_RULES = [
  {
    id: 'private-key-block',
    label: '私钥块 / private key block',
    severity: 'high',
    mask: 'full',
    pattern: '-----BEGIN(?: [A-Z0-9]+)? (?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----',
    flags: '',
    precheck: line => line.includes('PRIVATE KEY'),
  },
  {
    id: 'aws-access-key',
    label: 'AWS Access Key',
    severity: 'high',
    mask: 'secret',
    pattern: '(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])',
    flags: '',
    precheck: line => includesAny(line, ['AKIA', 'ASIA']),
  },
  {
    id: 'github-token',
    label: 'GitHub Token',
    severity: 'high',
    mask: 'secret',
    pattern: '\\bgh[pousr]_[A-Za-z0-9]{36,}',
    flags: '',
    precheck: line => line.includes('gh'),
  },
  {
    id: 'github-fine-grained-token',
    label: 'GitHub Fine-grained Token',
    severity: 'high',
    mask: 'secret',
    pattern: '\\bgithub_pat_[A-Za-z0-9_]{22,}',
    flags: '',
    precheck: line => line.includes('github_pat_'),
  },
  {
    id: 'gitlab-token',
    label: 'GitLab Token',
    severity: 'high',
    mask: 'secret',
    pattern: '\\bgl(?:pat|dt|rt)-[A-Za-z0-9_-]{20,}',
    flags: '',
    precheck: line => line.includes('gl'),
  },
  {
    id: 'npm-token',
    label: 'npm Token',
    severity: 'high',
    mask: 'secret',
    pattern: '\\bnpm_[A-Za-z0-9]{36}\\b',
    flags: '',
    precheck: line => line.includes('npm_'),
  },
  {
    id: 'openai-key',
    label: 'OpenAI API Key',
    severity: 'high',
    mask: 'secret',
    pattern: '\\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}',
    flags: '',
    precheck: line => line.includes('sk-'),
  },
  {
    id: 'slack-token',
    label: 'Slack Token',
    severity: 'high',
    mask: 'secret',
    pattern: '\\bxox[baprs]-[A-Za-z0-9-]{10,}',
    flags: '',
    precheck: line => line.includes('xox'),
  },
  {
    id: 'google-api-key',
    label: 'Google API Key',
    severity: 'high',
    mask: 'secret',
    pattern: '\\bAIza[0-9A-Za-z_-]{35}',
    flags: '',
    precheck: line => line.includes('AIza'),
  },
  {
    id: 'jwt',
    label: 'JWT',
    severity: 'high',
    mask: 'secret',
    pattern: 'eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}',
    flags: '',
    precheck: line => line.includes('eyJ'),
  },
  {
    id: 'bearer-token',
    label: 'Bearer Token',
    severity: 'high',
    mask: 'secret',
    pattern: '\\bBearer\\s+([A-Za-z0-9._~+/-]{16,}=*)',
    flags: 'i',
    capture: 1,
    precheck: line => line.toLowerCase().includes('bearer'),
  },
  {
    id: 'assigned-secret',
    label: '密码 / 密钥赋值',
    severity: 'high',
    mask: 'secret',
    pattern:
      '\\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?key)\\b\\s*[:=]\\s*["\'`]?([^\\s"\'`,;#]{6,})',
    flags: 'i',
    capture: 1,
    precheck: line => includesAnyCI(line, ASSIGNED_KEYWORDS),
    validate: isAssignedSecretLiteral,
  },
  {
    id: 'assigned-secret-zh',
    label: '中文密码 / 密钥赋值',
    severity: 'high',
    mask: 'secret',
    pattern: '(?:密码|口令|密钥|秘钥|令牌|凭证)\\s*[:：=]\\s*["\'“]?([^\\s"\'“”,;；#]{6,})',
    flags: '',
    precheck: line => includesAnyCI(line, ASSIGNED_KEYWORDS),
    validate: isAssignedSecretLiteral,
  },
  {
    id: 'connection-string',
    label: '数据库 / 中间件连接串',
    severity: 'high',
    mask: 'secret',
    pattern:
      '\\b(?:mongodb(?:\\+srv)?|mysql|mariadb|postgres(?:ql)?|redis|amqp|jdbc:[a-z0-9]+)://[^\\s"\'`]+',
    flags: 'i',
    precheck: line => line.includes('://'),
  },
  {
    id: 'local-abs-path-win',
    label: 'Windows 本地绝对路径',
    severity: 'medium',
    mask: 'path',
    pattern: '\\b[A-Za-z]:\\\\(?:[^\\\\\\s"\'`<>|*?\\r\\n]+\\\\)*[^\\\\\\s"\'`<>|*?\\r\\n]*',
    flags: '',
    precheck: line => /[A-Za-z]:\\/.test(line),
  },
  {
    id: 'local-home-path-posix',
    label: 'POSIX 绝对路径',
    severity: 'medium',
    mask: 'path',
    pattern: '(?<![A-Za-z0-9._~-])/(?:Users|home|root|opt|srv|mnt|var|etc|usr|data|private|Volumes)(?:/[^\\s"\'`<>|]*)?',
    flags: '',
    precheck: line => /\/(?:Users|home|root|opt|srv|mnt|var|etc|usr|data|private|Volumes)\//.test(line),
    validate: (value, line, match) => !isUrlPathFragment(line, match.index),
  },
  {
    id: 'local-abs-path-unc',
    label: 'UNC 共享路径',
    severity: 'medium',
    mask: 'path',
    pattern: '\\\\\\\\[A-Za-z0-9._$-]+\\\\[^\\\\\\s"\'`<>|*?\\r\\n]+(?:\\\\[^\\s"\'`<>|*?\\r\\n]+)*',
    flags: '',
    precheck: line => line.includes('\\\\'),
  },
  {
    id: 'ssh-home-path',
    label: '家目录 SSH 密钥路径',
    severity: 'medium',
    mask: 'path',
    pattern: '(?:~|\\$HOME|%USERPROFILE%)[\\\\/]\\.ssh[\\\\/][^\\s"\'`<>|]+',
    flags: '',
    precheck: line => line.includes('.ssh'),
  },
  {
    id: 'email',
    label: '邮箱地址',
    severity: 'medium',
    mask: 'email',
    pattern: '[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\\.[A-Za-z]{2,24}',
    flags: '',
    precheck: line => line.includes('@'),
  },
  {
    id: 'cn-mobile',
    label: '手机号',
    severity: 'medium',
    mask: 'phone',
    pattern: '(?<!\\d)1[3-9]\\d{9}(?!\\d)',
    flags: '',
    precheck: line => /\d{11}/.test(line),
  },
  {
    id: 'cn-id-card',
    label: '身份证号',
    severity: 'high',
    mask: 'id',
    pattern: '(?<!\\d)\\d{17}[\\dXx](?!\\d)',
    flags: '',
    precheck: line => /\d{17}/.test(line),
  },
  {
    id: 'internal-url',
    label: '内网地址',
    severity: 'medium',
    mask: 'secret',
    pattern:
      '\\bhttps?://(?:10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|192\\.168\\.\\d{1,3}\\.\\d{1,3}|172\\.(?:1[6-9]|2\\d|3[01])\\.\\d{1,3}\\.\\d{1,3}|[A-Za-z0-9-]+\\.(?:local|internal|corp))(?::\\d+)?[^\\s"\'`]*',
    flags: 'i',
    precheck: line => line.toLowerCase().includes('http'),
  },
]

/** Values that are obviously templates, env references or documentation. */
const PLACEHOLDER_RE =
  /^(?:\$\{[^}]*\}|\{\{[^}]*\}\}|<[^>]*>|\$[A-Za-z_][\w]*|%[A-Za-z_][\w]*%|os\.environ[^\s]*|process\.env[^\s]*|env\([^)]*\)|x{3,}|X{3,}|\*{3,}|\.{3,}|-+|_+|changeme|change[-_]?me|your[-_].*|example.*|placeholder.*|todo|fixme|null|none|true|false|undefined|0+)$/i

/** Placeholder mail domains / role addresses that must not flag. */
const PLACEHOLDER_MAIL_DOMAINS = new Set([
  'example.com',
  'example.org',
  'example.net',
  'test.com',
  'test.org',
  'localhost',
  'invalid',
])

/** Role addresses that are repository metadata, not personal information. */
const ROLE_ADDRESSES = new Set([
  'git@github.com',
  'git@gitlab.com',
  'git@bitbucket.org',
  'git@gitee.com',
])

/** Identity normalization only for values that are case-insensitive. */
const LOWERCASE_RULE_IDS = new Set(['email', 'local-abs-path-win', 'local-home-path-posix', 'internal-url'])

const ID_CARD_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
const ID_CARD_CHECK = '10X98765432'

/**
 * Compile built-in + custom rules into matchers with a global RegExp.
 *
 * @param {{disableRules?: string[], extraRules?: object[]}} config
 * @returns {object[]} compiled rules.
 */
/** True when a POSIX path match is a non-file URL path fragment. */
function isUrlPathFragment(line, index) {
  const before = String(line ?? '').slice(0, index)
  const url = /\b([A-Za-z][A-Za-z0-9+.-]*):\/\//g
  let last
  let match
  while ((match = url.exec(before)) !== null) last = match
  if (last === undefined) return false
  const between = before.slice(last.index + last[0].length)
  if (/[\s"'`<>]/.test(between)) return false
  return last[1].toLowerCase() !== 'file'
}

export function compileRules(config = {}) {
  const disabled = new Set(Array.isArray(config.disableRules) ? config.disableRules : [])
  const builtInIds = new Set(DEFAULT_RULES.map(rule => rule.id))
  const rules = []
  for (const rule of DEFAULT_RULES) {
    if (!disabled.has(rule.id)) rules.push(compileRule(rule))
  }
  for (const rule of Array.isArray(config.extraRules) ? config.extraRules : []) {
    if (!rule || typeof rule !== 'object') continue
    if (typeof rule.id !== 'string' || rule.id.length === 0) continue
    if (builtInIds.has(rule.id) || disabled.has(rule.id)) continue
    rules.push(compileRule(rule))
  }
  return rules
}

/** Compile one rule and validate its pattern. */
function compileRule(rule) {
  const flags = typeof rule.flags === 'string' ? rule.flags : ''
  const globalFlags = flags.includes('g') ? flags : `${flags}g`
  let precheck
  if (typeof rule.precheck === 'function') {
    precheck = rule.precheck
  } else if (typeof rule.precheck === 'string' && rule.precheck.length > 0) {
    const needle = rule.precheck.toLowerCase()
    precheck = line => line.toLowerCase().includes(needle)
  }
  return {
    id: rule.id,
    label: rule.label ?? rule.id,
    severity: rule.severity === 'medium' ? 'medium' : 'high',
    mask: rule.mask ?? 'secret',
    capture: Number.isInteger(rule.capture) && rule.capture > 0 ? rule.capture : undefined,
    custom: rule.custom === true,
    precheck,
    precheckText:
      typeof rule.precheck === 'string' && rule.precheck.trim().length > 0
        ? rule.precheck.trim().toLowerCase()
        : undefined,
    validate: typeof rule.validate === 'function' ? rule.validate : undefined,
    re: new RegExp(rule.pattern, globalFlags),
  }
}

/**
 * Find every rule match on one line.
 *
 * @param {object[]} rules - compiled rules.
 * @param {string} line
 * @returns {Array<{ruleId:string,label:string,severity:string,value:string,index:number,masked:string,preview:string}>}
 */
const rulePartitions = new WeakMap()

function rulePartition(rules) {
  let partition = rulePartitions.get(rules)
  if (partition !== undefined) return partition
  const customRules = rules.filter(rule => rule.custom === true)
  const builtInRules = customRules.length === 0 ? rules : rules.filter(rule => rule.custom !== true)
  partition = { customRules, builtInRules }
  rulePartitions.set(rules, partition)
  return partition
}

export function matchLine(rules, line) {
  if (typeof line !== 'string' || line.length === 0) return []
  const { customRules, builtInRules } = rulePartition(rules)
  const findings = matchRules(builtInRules, line)
  if (customRules.length > 0) findings.push(...matchCustomRules(rules, customRules, line))
  findings.sort((a, b) => a.index - b.index)
  return suppressAssignedDuplicates(findings)
}

/** Match rules whose expressions are trusted and execute on the main thread. */
function matchRules(rules, line) {
  const findings = []
  for (const rule of rules) {
    if (typeof rule.precheck === 'function' && rule.precheck(line) !== true) continue
    const re = rule.re
    re.lastIndex = 0
    const seenValues = new Set()
    let match
    while ((match = re.exec(line)) !== null) {
      const value = String(rule.capture !== undefined ? match[rule.capture] ?? '' : match[0]).trim()
      if (value.length === 0) {
        if (match.index === re.lastIndex) re.lastIndex += 1
        continue
      }
      if (value.length > 400) {
        if (match.index === re.lastIndex) re.lastIndex += 1
        continue
      }
      if (isPlaceholder(rule, value, line)) continue
      // A rule may veto a syntactically valid match it knows is not a value
      // (`token: string`, `const token = getToken()`).
      if (typeof rule.validate === 'function' && rule.validate(value, line, match) !== true) continue
      if (seenValues.has(value)) continue
      seenValues.add(value)
      const captured = rule.capture !== undefined ? match[0] : value
      const index = captured.indexOf(value) >= 0 ? match.index + Math.max(0, captured.indexOf(value)) : match.index
      findings.push({
        ruleId: rule.id,
        label: rule.label,
        severity: rule.severity,
        value,
        index,
        masked: maskValue(rule, value),
        preview: maskValue(rule, value),
      })
      if (match.index === re.lastIndex) re.lastIndex += 1
    }
  }
  return findings
}

const CUSTOM_RULE_TIMEOUT_MS = 500
const CUSTOM_RULE_BUFFER_BYTES = 4 * 1024 * 1024
const customRuleBridges = new WeakMap()

function getCustomRuleBridge(rules, customRules) {
  const cached = customRuleBridges.get(rules)
  if (cached !== undefined) return cached
  const control = new SharedArrayBuffer(16)
  const data = new SharedArrayBuffer(CUSTOM_RULE_BUFFER_BYTES)
  const worker = new Worker(new URL('./regex-worker.mjs', import.meta.url), {
    workerData: {
      control,
      data,
      rules: customRules.map(rule => ({
        id: rule.id,
        pattern: rule.re.source,
        flags: rule.re.flags,
        capture: rule.capture,
        precheck: rule.precheckText,
      })),
    },
  })
  // The cache keeps the thread available for subsequent lines without making
  // it keep a finished test or Host process alive.
  worker.unref()
  // Worker startup or transport errors are observed through the wait timeout;
  // attach a listener so they cannot become an uncaught EventEmitter error.
  worker.on('error', () => {})
  const bridge = { worker, control, data, header: new Int32Array(control), bytes: new Uint8Array(data) }
  customRuleBridges.set(rules, bridge)
  return bridge
}

function discardCustomRuleBridge(rules, bridge) {
  customRuleBridges.delete(rules)
  try {
    bridge.worker.terminate().catch(() => {})
  } catch {
    /* already terminated */
  }
}

function runCustomRules(rules, customRules, line) {
  const bridge = getCustomRuleBridge(rules, customRules)
  Atomics.store(bridge.header, 0, 0)
  Atomics.store(bridge.header, 1, 0)
  bridge.worker.postMessage({ line, active: customRules.map(rule => rule.id) })
  let waited
  try {
    waited = Atomics.wait(bridge.header, 0, 0, CUSTOM_RULE_TIMEOUT_MS)
  } catch (error) {
    discardCustomRuleBridge(rules, bridge)
    throw new Error(`custom privacy rule evaluation failed: ${error?.message ?? error}`)
  }
  if (waited === 'timed-out') {
    discardCustomRuleBridge(rules, bridge)
    throw new Error('custom privacy rule evaluation timed out')
  }
  const status = Atomics.load(bridge.header, 0)
  const length = Atomics.load(bridge.header, 1)
  if (status !== 1) {
    const detail = length > 0 ? new TextDecoder().decode(bridge.bytes.slice(0, length)) : 'worker failed'
    discardCustomRuleBridge(rules, bridge)
    throw new Error(`custom privacy rule evaluation failed: ${detail}`)
  }
  let raw
  try {
    raw = JSON.parse(new TextDecoder().decode(bridge.bytes.slice(0, length)))
  } catch (error) {
    discardCustomRuleBridge(rules, bridge)
    throw new Error(`custom privacy rule result was invalid: ${error?.message ?? error}`)
  }
  return Array.isArray(raw) ? raw : []
}

function matchCustomRules(rules, customRules, line) {
  const rawMatches = runCustomRules(rules, customRules, line)
  const rulesById = new Map(customRules.map(rule => [rule.id, rule]))
  const findings = []
  const seenByRule = new Map()
  for (const raw of rawMatches) {
    const rule = rulesById.get(raw?.ruleId)
    if (rule === undefined) continue
    const value = String(raw.value ?? '').trim()
    if (value.length === 0 || value.length > 400) continue
    if (isPlaceholder(rule, value, line)) continue
    const seen = seenByRule.get(rule.id) ?? new Set()
    if (seen.has(value)) continue
    seen.add(value)
    seenByRule.set(rule.id, seen)
    const captured = rule.capture !== undefined ? String(raw.full ?? '') : value
    const offset = captured.indexOf(value)
    const index = offset >= 0 ? Number(raw.index) + Math.max(0, offset) : Number(raw.index)
    findings.push({
      ruleId: rule.id,
      label: rule.label,
      severity: rule.severity,
      value,
      index,
      masked: maskValue(rule, value),
      preview: maskValue(rule, value),
    })
  }
  return findings
}

/**
 * Drop a generic `assigned-secret` finding when a more specific rule already
 * reported the same value on the same line: `access_key = 'AKIA…'` is an AWS
 * access key, not a second generic assignment finding.
 *
 * @param {object[]} findings - findings of one line, already sorted.
 * @returns {object[]} findings without the duplicates.
 */
function suppressAssignedDuplicates(findings) {
  if (findings.length < 2) return findings
  const maskedValues = new Set()
  const rawValues = new Set()
  let hasAssignedFinding = false
  for (const finding of findings) {
    if (ASSIGNED_SECRET_RULE_IDS.has(finding.ruleId)) {
      hasAssignedFinding = true
      continue
    }
    maskedValues.add(finding.masked)
    rawValues.add(finding.value)
  }
  if (!hasAssignedFinding || maskedValues.size === 0) return findings
  return findings.filter(
    finding =>
      !ASSIGNED_SECRET_RULE_IDS.has(finding.ruleId) ||
      (!maskedValues.has(finding.masked) && !rawValues.has(finding.value)),
  )
}

/**
 * Whether a matched value is a template/env reference/known example.
 *
 * @param {object} rule - rule (needs `id`).
 * @param {string} value
 * @param {string} [line]
 * @returns {boolean}
 */
export function isPlaceholder(rule, value, line = '') {
  const trimmed = value.trim()
  if (PLACEHOLDER_RE.test(trimmed)) return true
  if (/^[.\-_/*#\s]+$/.test(trimmed)) return true

  switch (rule.id) {
    case 'local-abs-path-win':
      return /^[A-Za-z]:\\?$/.test(trimmed) || trimmed.length < 5
    case 'local-home-path-posix':
      return trimmed === '/home' || trimmed === '/Users' || trimmed.length < 7
    case 'email': {
      const lower = trimmed.toLowerCase()
      if (ROLE_ADDRESSES.has(lower)) return true
      const at = lower.lastIndexOf('@')
      if (at < 1) return true
      const domain = lower.slice(at + 1)
      if (PLACEHOLDER_MAIL_DOMAINS.has(domain)) return true
      if (domain.endsWith('.invalid') || domain.endsWith('.test') || domain.endsWith('.example')) return true
      if (lower.endsWith('@users.noreply.github.com')) return true
      if (lower.includes('${') || lower.includes('{{')) return true
      return false
    }
    case 'cn-id-card':
      return !isValidIdCard(trimmed)
    case 'cn-mobile':
      // 11-digit numbers inside timestamps/ids are already excluded by lookarounds.
      return trimmed.length !== 11
    case 'assigned-secret':
      return isWeakAssignedValue(trimmed, line)
    case 'connection-string':
      return /(?:user|password|passwd|pwd)=?\{\{|\$\{/.test(trimmed)
    default:
      return false
  }
}

/** Weak assigned values such as `password = "example"` or `secret: test`. */
function isWeakAssignedValue(value, line) {
  if (value.length < 6) return true
  if (PLACEHOLDER_RE.test(value)) return true
  // Short dictionary placeholders only: a 12-character token that merely starts
  // with "abc" (`abcd1234efgh`) is a plausible literal, not a placeholder.
  if (value.length <= 10 && /^(?:test|demo|sample|dummy|fake|foo|bar|baz|abc|123)\w*$/i.test(value)) return true
  if (/^[^A-Za-z0-9]+$/.test(value)) return true
  // A value that only repeats one character is not a real credential.
  if (new Set(value).size <= 2) return true
  // `token`/`secret` identifiers in prose ("the secret: token") are not values.
  if (/(?:^|\s)(?:the|a|an|is|are|this|that|my|your)\s+(?:password|secret|token|key)$/i.test(line)) return true
  return false
}

/** Validate the PRC resident id checksum before reporting it. */
export function isValidIdCard(value) {
  if (!/^\d{17}[\dXx]$/.test(value)) return false
  let sum = 0
  for (let index = 0; index < 17; index += 1) {
    sum += Number(value[index]) * ID_CARD_WEIGHTS[index]
  }
  return ID_CARD_CHECK[sum % 11] === value[17].toUpperCase()
}

/**
 * Mask one matched value for whitelist storage and audit logs.
 *
 * @param {{mask?:string}} rule - rule with a mask kind.
 * @param {string} value
 * @returns {string}
 */
export function maskValue(rule, value) {
  const mask = rule?.mask ?? 'secret'
  switch (mask) {
    case 'full':
      return '[redacted]'
    case 'path':
      return maskPath(value)
    case 'email': {
      const at = value.lastIndexOf('@')
      if (at < 1) return truncate(value, 24)
      return `${value[0]}***@${value.slice(at + 1)}`
    }
    case 'phone':
      return value.length >= 11 ? `${value.slice(0, 3)}****${value.slice(-4)}` : truncateMiddle(value)
    case 'id':
      return value.length >= 18 ? `${value.slice(0, 4)}**********${value.slice(-4)}` : truncateMiddle(value)
    case 'secret':
    default:
      return truncateMiddle(value)
  }
}

/** Mask user-name / project segments of an absolute path. */
function maskPath(value) {
  const userMasked = value.replace(/([\\/])(?:Users|home)([\\/])[^\\/]+/i, (_all, slash1, slash2) => `${slash1}Users${slash2}***`)
  if (userMasked !== value) return truncate(userMasked, 160)
  const separator = value.includes('\\') ? '\\' : '/'
  const pieces = value.split(separator)
  const masked = pieces.map((piece, index) => {
    if (index === 0 && /^[A-Za-z]:$/.test(piece)) return piece
    if (index === pieces.length - 1) return piece
    if (piece.length === 0) return piece
    return '***'
  })
  const joined = masked.join(separator)
  if (joined !== value) return truncate(joined, 160)
  return truncate(value, 160)
}

/** `sk-ab…yz` style masking. */
function truncateMiddle(value) {
  if (value.length <= 8) return `${value.slice(0, 2)}…`
  return `${value.slice(0, 4)}…${value.slice(-2)}`
}

/** Truncate to a maximum length with an ellipsis. */
function truncate(value, max) {
  return value.length <= max ? value : `${value.slice(0, max - 1)}…`
}

/**
 * Stable whitelist identity for one rule + value pair.
 *
 * @param {string} ruleId
 * @param {string} value
 * @returns {string} 16 lowercase hex characters.
 */
export function identityOf(ruleId, value) {
  const normalized = normalizeIdentity(ruleId, value)
  return createHash('sha256').update(`${ruleId}\u0000${normalized}`, 'utf8').digest('hex').slice(0, 16)
}

/** Normalize a value before hashing (paths/identities are case-insensitive). */
function normalizeIdentity(ruleId, value) {
  const trimmed = String(value).trim().replace(/\s+/g, ' ')
  if (LOWERCASE_RULE_IDS.has(ruleId)) return trimmed.toLowerCase().replace(/\//g, '\\')
  return trimmed
}
