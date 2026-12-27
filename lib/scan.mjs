/**
 * Content scanning over read-only git output.
 *
 * Three scan modes share one rule engine:
 *   - commit: added lines of `git diff --cached` / `git diff HEAD`, plus the
 *     commit messages the caller is about to use;
 *   - push: added lines between the computed push base and the pushed head,
 *     plus the messages of the commits being pushed;
 *   - full: every blob of the tracked `HEAD` tree (ignored/untracked files are
 *     never part of a commit, so `.gitignore` is honoured by construction).
 *
 * All git access goes through an injected `runGit(args, options)` function so
 * the scanner can be unit-tested with canned output and integration-tested
 * against a real repository.
 *
 * @module dsh-push-privacy-guard/scan
 */

import path from 'node:path'
import { identityOf, matchLine } from './rules.mjs'
import { containsShellExpansion, containsUnresolvedShell } from './detect.mjs'

/** Well-known empty tree id: the base of the first commit in any repository. */
export const EMPTY_TREE = '4b825dc642cb6eb9a060e54bf8d69288fbee4904'

const HUNK_RE = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/

/* ------------------------------------------------------------------ */
/* Glob / ignore helpers                                              */
/* ------------------------------------------------------------------ */

/**
 * Convert a gitignore-ish glob (`**`, `*`, `?`) to a RegExp.
 *
 * @param {string} glob
 * @returns {RegExp}
 */
export function globToRegExp(glob) {
  let source = ''
  for (let index = 0; index < glob.length; index += 1) {
    const char = glob[index]
    if (char === '*') {
      const isDouble = glob[index + 1] === '*'
      if (isDouble) {
        if (glob[index + 2] === '/') {
          // `**/` matches zero or more leading directories, including none.
          source += '(?:.*/)?'
          index += 2
        } else {
          source += '.*'
          index += 1
        }
      } else {
        source += '[^/]*'
      }
      continue
    }
    if (char === '?') {
      source += '[^/]'
      continue
    }
    if ('\\^$.|+()[]{}'.includes(char)) {
      source += `\\${char}`
      continue
    }
    source += char
  }
  return new RegExp(`^${source}$`)
}

/**
 * Whether a repository-relative path matches one of the ignore globs.
 *
 * @param {string} file - repository-relative path (forward or back slashes).
 * @param {string[]} ignorePaths
 * @returns {boolean}
 */
export function isIgnoredPath(file, ignorePaths) {
  if (!Array.isArray(ignorePaths) || ignorePaths.length === 0) return false
  const normalized = file.replace(/\\/g, '/')
  for (const glob of ignorePaths) {
    if (typeof glob !== 'string' || glob.length === 0) continue
    try {
      if (globToRegExp(glob).test(normalized)) return true
    } catch {
      /* a broken user glob must never break scanning */
    }
  }
  return false
}

/* ------------------------------------------------------------------ */
/* Patch parsing                                                      */
/* ------------------------------------------------------------------ */

/**
 * Extract added lines from a unified diff with their new-file line numbers.
 *
 * @param {string} patchText
 * @returns {Array<{file:string,line:number,text:string}>}
 */
export function parsePatch(patchText) {
  const added = []
  if (typeof patchText !== 'string' || patchText.length === 0) return added
  let file = null
  let newLine = 0
  let oldRemaining = 0
  let newRemaining = 0

  // Unified hunk headers carry the exact number of old/new lines that follow.
  // Track those counts so an added line whose content starts with "++ " (and
  // therefore appears as "+++ ..." in the diff) is never mistaken for a file
  // header while a hunk is still open.
  const startHunk = line => {
    const match = HUNK_RE.exec(line)
    if (match === null) return
    newLine = Number(match[3])
    oldRemaining = match[2] === undefined ? 1 : Number(match[2])
    newRemaining = match[4] === undefined ? 1 : Number(match[4])
  }

  for (const line of patchText.split(/\r?\n/)) {
    if (line.startsWith('diff --git ')) {
      file = null
      oldRemaining = 0
      newRemaining = 0
      continue
    }
    if (oldRemaining === 0 && newRemaining === 0) {
      if (line.startsWith('+++ ')) {
        file = unquoteGitPath(line.slice(4))
        continue
      }
      if (line.startsWith('@@')) startHunk(line)
      continue
    }
    if (line.startsWith('\\')) continue
    if (newRemaining > 0 && line.startsWith('+')) {
      if (file !== null) added.push({ file, line: newLine, text: line.slice(1) })
      newLine += 1
      newRemaining -= 1
      continue
    }
    if (oldRemaining > 0 && line.startsWith('-')) {
      oldRemaining -= 1
      continue
    }
    if (oldRemaining > 0 && newRemaining > 0 && line.startsWith(' ')) {
      oldRemaining -= 1
      newRemaining -= 1
      newLine += 1
      continue
    }
    if (line.startsWith('@@')) {
      startHunk(line)
      continue
    }
    if (line.startsWith('+++ ')) {
      file = unquoteGitPath(line.slice(4))
      oldRemaining = 0
      newRemaining = 0
    }
  }
  return added
}

/** Strip `b/` and git's C-style quoting from a `+++` header path. */
function unquoteGitPath(raw) {
  const trimmed = raw.trim()
  if (trimmed === '/dev/null') return null
  let value = trimmed
  if (value.startsWith('"') && value.endsWith('"') && value.length >= 2) {
    value = value
      .slice(1, -1)
      .replace(/\\"/g, '"')
      .replace(/\\\\/g, '\\')
      .replace(/\\t/g, '\t')
      .replace(/\\n/g, '\n')
      .replace(/\\r/g, '\r')
      .replace(/\\([0-7]{1,3})/g, (_all, octal) => String.fromCharCode(Number.parseInt(octal, 8)))
  }
  if (value.startsWith('b/')) value = value.slice(2)
  return value
}

/* ------------------------------------------------------------------ */
/* Line scanning                                                      */
/* ------------------------------------------------------------------ */

/** Long lines are scanned in overlapping chunks so one huge line cannot stall the guard. */
const MAX_LINE_CHARS = 8192
const CHUNK_OVERLAP = 512

/**
 * Match one line, chunking very long lines to bound regex work per call.
 *
 * @param {object[]} rules
 * @param {string} line
 * @returns {object[]}
 */
function matchLineChunked(rules, line) {
  if (line.length <= MAX_LINE_CHARS) return matchLine(rules, line)
  const matches = []
  const seen = new Set()
  const step = MAX_LINE_CHARS - CHUNK_OVERLAP
  for (let start = 0; start < line.length; start += step) {
    const end = Math.min(line.length, start + MAX_LINE_CHARS)
    for (const match of matchLine(rules, line.slice(start, end))) {
      const key = `${match.ruleId}\u0000${match.value}`
      if (seen.has(key)) continue
      seen.add(key)
      matches.push({ ...match, index: start + match.index })
    }
    if (end >= line.length) break
  }
  return matches
}

/**
 * Scan text lines, returning raw findings with file/line/identity.
 *
 * @param {Array<{text:string,file:string,line:number}>} lines
 * @param {object[]} rules
 * @param {object} config
 * @returns {{findings:object[],truncated:boolean}}
 */
function scanLines(lines, rules, config) {
  const maxFindings = config.maxFindings
  const findings = []
  let truncated = false
  for (const entry of lines) {
    if (findings.length >= maxFindings) {
      truncated = true
      break
    }
    const matches = matchLineChunked(rules, entry.text)
    for (const match of matches) {
      if (findings.length >= maxFindings) {
        truncated = true
        break
      }
      findings.push({
        ruleId: match.ruleId,
        label: match.label,
        severity: match.severity,
        value: match.value,
        masked: match.masked,
        preview: match.preview,
        identity: identityOf(match.ruleId, match.value),
        file: entry.file,
        line: entry.line,
      })
    }
  }
  return { findings, truncated }
}

/**
 * Scan one text blob (used for commit messages and tests).
 *
 * @param {string} text
 * @param {{file?:string,rules:object[],config:object}} options
 * @returns {{findings:object[],truncated:boolean}}
 */
export function scanText(text, { file = '<text>', rules, config }) {
  const lines = String(text ?? '')
    .split(/\r?\n/)
    .map((line, index) => ({ text: line, file, line: index + 1 }))
  return scanLines(lines, rules, config)
}

/** Collapse findings that share an identity into one entry with locations. */
export function dedupeFindings(findings) {
  const byIdentity = new Map()
  for (const finding of findings) {
    const existing = byIdentity.get(finding.identity)
    if (existing === undefined) {
      byIdentity.set(finding.identity, {
        ...finding,
        locations: [{ file: finding.file, line: finding.line, preview: finding.preview }],
        count: 1,
      })
      continue
    }
    existing.count += 1
    if (existing.locations.length < 5) {
      existing.locations.push({ file: finding.file, line: finding.line, preview: finding.preview })
    }
  }
  return [...byIdentity.values()]
}

/**
 * Split deduped findings into still-blocked vs already-whitelisted.
 *
 * @param {object[]} findings - deduped findings.
 * @param {Set<string>} whitelistIds
 */
export function splitWhitelisted(findings, whitelistIds) {
  const blocked = []
  const whitelisted = []
  for (const finding of findings) {
    if (whitelistIds.has(finding.identity)) whitelisted.push(finding)
    else blocked.push(finding)
  }
  return { blocked, whitelisted }
}

/* ------------------------------------------------------------------ */
/* Git plumbing helpers                                               */
/* ------------------------------------------------------------------ */

/** Resolve the repository root containing `cwd`, or null when not a repo. */
export async function detectRepo(runGit, cwd) {
  if (typeof cwd !== 'string' || cwd.length === 0) return null
  try {
    const result = await runGit(['rev-parse', '--show-toplevel'], { cwd })
    if (result?.ok) {
      const root = result.stdout.trim()
      if (root.length > 0) return path.resolve(root)
    }
    // Bare repositories have no worktree, but `git push` from them still uploads
    // whatever the refs point at; use the git directory as the scan root.
    const bare = await runGit(['rev-parse', '--is-bare-repository'], { cwd })
    if (bare?.ok && bare.stdout.trim() === 'true') {
      const gitDir = await runGit(['rev-parse', '--absolute-git-dir'], { cwd })
      if (gitDir?.ok && gitDir.stdout.trim().length > 0) return path.resolve(gitDir.stdout.trim())
    }
    return null
  } catch {
    return null
  }
}

/** Resolve one revision to a commit sha, or null. */
export async function revParse(runGit, ref) {
  const result = await revParseStrict(runGit, ref)
  return result.ok ? result.sha : null
}

/**
 * Resolve one revision while distinguishing "the ref does not exist" from
 * "git failed". The former is a legitimate empty state; the latter must block
 * (or ask) instead of being treated as "nothing to upload".
 *
 * @returns {{ok:true,sha:string}|{ok:false,missing?:boolean,error?:string}}
 */
export async function revParseStrict(runGit, ref) {
  if (typeof ref !== 'string' || ref.length === 0 || ref.startsWith('-')) {
    return { ok: false, error: 'invalid revision' }
  }
  const result = await runGit(['rev-parse', '--verify', ref])
  if (result?.ok) {
    const sha = String(result.stdout ?? '').trim()
    return sha.length > 0 ? { ok: true, sha } : { ok: false, error: 'git rev-parse returned no revision' }
  }
  if (result?.timedOut === true || result?.truncated === true || result?.error === 'NO_CWD') {
    return { ok: false, error: result.error ?? 'git rev-parse failed' }
  }
  const stderr = String(result?.stderr ?? '')
  if (/needed a single revision|unknown revision|bad revision|ambiguous argument|does not exist/i.test(stderr)) {
    return { ok: false, missing: true }
  }
  return { ok: false, error: stderr.trim() || result?.error || 'git rev-parse failed' }
}

/** List configured remote names. */
export async function listRemotes(runGit) {
  const result = await runGit(['remote'])
  if (!result?.ok) return []
  return result.stdout
    .split(/\r?\n/)
    .map(line => line.trim())
    .filter(line => line.length > 0)
}

/** Current branch name, or null when detached. */
export async function currentBranch(runGit) {
  const result = await runGit(['rev-parse', '--abbrev-ref', 'HEAD'])
  if (!result?.ok) return null
  const name = result.stdout.trim()
  return name.length > 0 && name !== 'HEAD' ? name : null
}

/** Remote owning the branch's upstream, if configured. */
async function upstreamRemote(runGit, ref) {
  const result = await runGit(['rev-parse', '--abbrev-ref', '--symbolic-full-name', `${ref}@{upstream}`])
  if (!result?.ok) return null
  const upstream = result.stdout.trim()
  const slash = upstream.indexOf('/')
  return slash > 0 ? upstream.slice(0, slash) : null
}

/** Read one (or all) Git config values; an absent key is not an error. */
async function readGitConfig(runGit, key, { all = false } = {}) {
  const result = await runGit(['config', all ? '--get-all' : '--get', key])
  if (result?.ok) {
    const lines = String(result.stdout ?? '')
      .split(/\r?\n/)
      .map(line => line.trim())
      .filter(line => line.length > 0)
    return all ? { values: lines } : { value: lines[0] }
  }
  if (result?.timedOut === true || result?.truncated === true || result?.aborted === true) {
    return { error: result?.error || 'git config timed out or was truncated' }
  }
  if (result?.code === 1) return all ? { values: [] } : {}
  return { error: result?.stderr?.trim() || result?.error || 'git config failed' }
}

/** Read every Git config entry whose key matches a regular expression. */
async function readGitConfigMatches(runGit, pattern) {
  const result = await runGit(['config', '--get-regexp', pattern])
  if (result?.ok) {
    return {
      values: String(result.stdout ?? '')
        .split(/\r?\n/)
        .map(line => line.trim())
        .filter(line => line.length > 0),
    }
  }
  if (result?.timedOut === true || result?.truncated === true || result?.aborted === true) {
    return { error: result?.error || 'git config lookup timed out or was truncated' }
  }
  if (result?.code === 1) return { values: [] }
  return { error: result?.stderr?.trim() || result?.error || 'git config lookup failed' }
}

/** Commits reachable from `head` but not from the target remote's tracking refs. */
async function revListMissing(runGit, head, remote, directTarget = false) {
  const args = ['rev-list', head]
  if (!directTarget) {
    args.push('--not')
    if (remote !== null) args.push(`--remotes=${remote}`)
    else args.push('--remotes')
  }
  const result = await runGit(args)
  if (!result?.ok) return { ok: false, error: result?.stderr?.trim() || 'git rev-list failed' }
  const commits = result.stdout
    .split(/\r?\n/)
    .map(line => line.trim())
    .filter(line => /^[0-9a-f]{7,40}$/i.test(line))
  return { ok: true, commits }
}

/** Read commit messages for a bounded list of commits (single git call). */
async function readCommitMessages(runGit, commits) {
  if (!Array.isArray(commits) || commits.length === 0) return { messages: [] }
  const result = await runGit(['log', '--no-walk', '--format=%x1e%B%x1f', ...commits])
  if (!result?.ok) {
    return { messages: [], error: result?.stderr?.trim() || result?.error || 'git log failed' }
  }
  const messages = result.stdout
    .split('\u001e')
    .map(chunk => chunk.replace(/\u001f/g, '').trim())
    .filter(message => message.length > 0)
  return { messages }
}

/* ------------------------------------------------------------------ */
/* Push planning                                                      */
/* ------------------------------------------------------------------ */

/** Parse one push refspec into `{src,dst,deleted}`. */
export function parseRefspec(refspec) {
  const stripped = String(refspec).replace(/^\+/, '')
  const colon = stripped.indexOf(':')
  if (colon < 0) return { src: stripped, dst: stripped, deleted: stripped.length === 0 }
  const src = stripped.slice(0, colon)
  const dst = stripped.slice(colon + 1)
  return { src, dst, deleted: src.length === 0 }
}

/**
 * Resolve the actual push destination, effective refspecs, and push.default
 * semantics. Explicit URLs/paths are treated as direct targets and never
 * borrow another remote's tracking refs to prove content is already uploaded.
 */
async function resolvePushPlanTargets(runGit, { op, remotes }) {
  const positional = Array.isArray(op.positional) ? op.positional : []
  const flags = op.flags ?? {}
  for (const value of positional) {
    if (typeof value === 'string' && containsShellExpansion(value)) {
      return {
        error: 'push target or refspec contains an unresolved shell expansion',
        reason: 'unresolved-push-target',
      }
    }
  }

  let targetRaw
  let refspecs
  const repoOption = typeof op.repoOption === 'string' ? op.repoOption : undefined
  if (repoOption !== undefined) {
    if (repoOption.length === 0 || containsShellExpansion(repoOption)) {
      return {
        error: 'push --repo target is empty or contains an unresolved shell expansion',
        reason: 'unresolved-push-target',
      }
    }
    // With --repo Git takes the repository from the option and treats every
    // positional as a refspec (there is no positional repository argument).
    targetRaw = repoOption
    refspecs = positional
  } else if (positional.length > 0) {
    targetRaw = positional[0]
    refspecs = positional.slice(1)
    if (typeof targetRaw !== 'string' || targetRaw.length === 0) {
      return { error: 'push target is missing or malformed', reason: 'push-target-invalid' }
    }
  } else {
    refspecs = []
    const branch = await currentBranch(runGit)
    if (branch !== null) {
      const pushRemote = await readGitConfig(runGit, `branch.${branch}.pushRemote`)
      if (pushRemote.error !== undefined) return { error: pushRemote.error, reason: 'config-read-failed' }
      if (pushRemote.value) targetRaw = pushRemote.value
    }
    if (!targetRaw) {
      const pushDefault = await readGitConfig(runGit, 'remote.pushDefault')
      if (pushDefault.error !== undefined) return { error: pushDefault.error, reason: 'config-read-failed' }
      if (pushDefault.value) targetRaw = pushDefault.value
    }
    if (!targetRaw && branch !== null) {
      const branchRemote = await readGitConfig(runGit, `branch.${branch}.remote`)
      if (branchRemote.error !== undefined) return { error: branchRemote.error, reason: 'config-read-failed' }
      if (branchRemote.value) targetRaw = branchRemote.value
    }
    if (!targetRaw && remotes.length === 1) targetRaw = remotes[0]
    if (!targetRaw) {
      return {
        error: 'git push has no explicit destination and no branch.pushRemote, remote.pushDefault, branch.remote or single configured remote',
        reason: 'target-remote-unknown',
      }
    }
  }

  const remote = remotes.includes(targetRaw) ? targetRaw : null
  let directTarget = remote === null
  let pushTargetUnmapped = false
  if (remote !== null) {
    // A pushurl or url.*.pushInsteadOf can send a push somewhere other than
    // the fetch remote whose tracking refs we would otherwise trust.
    const pushurls = await readGitConfig(runGit, `remote.${remote}.pushurl`, { all: true })
    if (pushurls.error !== undefined) return { error: pushurls.error, reason: 'config-read-failed' }
    const insteadOf = await readGitConfigMatches(runGit, '^url\\..*\\.pushInsteadOf$')
    if (insteadOf.error !== undefined) return { error: insteadOf.error, reason: 'config-read-failed' }
    if ((pushurls.values?.length ?? 0) > 0 || (insteadOf.values?.length ?? 0) > 0) {
      pushTargetUnmapped = true
      directTarget = true
    }
  }
  const defaultConfig = await readGitConfig(runGit, 'push.default')
  if (defaultConfig.error !== undefined) return { error: defaultConfig.error, reason: 'config-read-failed' }
  const pushDefault = (defaultConfig.value ?? 'simple').toLowerCase()
  const notes = []
  let incomplete = false

  if (refspecs.length === 0 && remote !== null) {
    const configured = await readGitConfig(runGit, `remote.${remote}.push`, { all: true })
    if (configured.error !== undefined) return { error: configured.error, reason: 'config-read-failed' }
    if (Array.isArray(configured.values) && configured.values.length > 0) {
      refspecs = configured.values
    }
  }

  let matching = false
  if (refspecs.length === 0) {
    if (pushDefault === 'matching') matching = true
    else if (pushDefault === 'nothing' && !(flags.all || flags.branches || flags.mirror || flags.tags)) {
      return { empty: true, reason: 'push-default-nothing' }
    }
    else if (!['simple', 'current', 'upstream', 'tracking'].includes(pushDefault)) {
      incomplete = true
      notes.push('push-default-unknown')
    }
  }

  return {
    remote: pushTargetUnmapped ? null : remote,
    directTarget,
    targetRemoteName: remote,
    targetRaw,
    refspecs,
    pushDefault,
    matching,
    notes,
    incomplete,
  }
}

/**
 * Plan what a `git push` would upload without touching the network.
 *
 * @param {(args:string[], options?:object)=>Promise<object>} runGit
 * @param {{op:object,config:object}} options
 * @returns {Promise<object>} plan (`empty:true` when nothing is uploaded).
 */
export async function planPush(runGit, { op, config }) {
  const flags = op.flags ?? {}
  if (flags.delete && !flags.all && !flags.branches && !flags.mirror) return { empty: true, reason: 'delete' }

  const remotes = await listRemotes(runGit)
  const target = await resolvePushPlanTargets(runGit, { op, remotes })
  if (target.error !== undefined) {
    return { empty: false, error: target.error, reason: target.reason ?? 'push-target-unresolved' }
  }
  if (target.empty === true) return target
  const { remote, directTarget, refspecs, matching } = target
  let incomplete = target.incomplete === true
  const notes = [...(target.notes ?? [])]

  const tagScan = await collectTagRefs(runGit, { op, config, remotes, refspecs })
  if (tagScan.error !== undefined) {
    return { empty: false, error: tagScan.error, reason: 'tag-ref-list-failed' }
  }

  if (flags.all || flags.branches || flags.mirror || matching === true) {
    const broad = await planBroadPush(runGit, {
      config,
      remote,
      mirror: flags.mirror === true,
      directTarget,
    })
    if (broad.error !== undefined) return broad
    const tagPlan = await planTagRanges(runGit, {
      names: tagScan.names,
      targetRemote: remote,
      remaining: config.maxCommits,
      config,
      directTarget,
    })
    if (tagPlan.error !== undefined) return { empty: false, error: tagPlan.error, reason: 'tag-range-plan-failed' }
    const extraObjects = [...(broad.extraObjects ?? []), ...(tagPlan.objects ?? [])]
    const tagRefs = dedupeStrings([...tagScan.names, ...(broad.annotatedTagRefs ?? [])])
    if (broad.empty === true && tagRefs.length === 0 && extraObjects.length === 0) return broad
    const base = broad.empty === true
      ? { empty: false, mode: 'push', broad: true, sync: false, branches: [], commitCount: 0, incomplete: false, notes: [], targetRemote: remote, extraObjects: [] }
      : broad
    return {
      ...base,
      tagRanges: tagPlan.ranges,
      extraObjects,
      commitCount: (base.commitCount ?? 0) + tagPlan.commitCount,
      incomplete: incomplete || base.incomplete === true || tagScan.incomplete === true || tagPlan.incomplete === true,
      notes: dedupeStrings([...notes, ...(base.notes ?? []), ...tagScan.notes, ...tagPlan.notes]),
      tagRefs,
    }
  }

  const planRanges = []
  let remaining = config.maxCommits
  notes.push(...tagScan.notes)

  const addRange = async (srcName, targetRemote, isDirect = false) => {
    const headRef = typeof srcName === 'string' && srcName.length > 0 ? srcName : null
    const resolveRef = headRef ?? (await currentBranch(runGit)) ?? 'HEAD'
    let resolved = await revParseStrict(runGit, `${resolveRef}^{commit}`)
    if (resolved.ok !== true && resolved.missing !== true) {
      return { error: resolved.error ?? 'git rev-parse failed' }
    }
    if (resolved.ok !== true) {
      resolved = await revParseStrict(runGit, 'HEAD^{commit}')
      if (resolved.ok !== true && resolved.missing !== true) return { error: resolved.error ?? 'git rev-parse failed' }
      if (resolved.ok !== true) return { missing: true }
    }
    const headSha = resolved.sha
    const remoteForRef = isDirect
      ? null
      : targetRemote ?? (await upstreamRemote(runGit, resolveRef)) ?? (remotes.length === 1 ? remotes[0] : null)
    const missing = await revListMissing(runGit, headSha, remoteForRef, isDirect)
    if (missing.ok !== true) return { error: missing.error ?? 'git rev-list failed' }
    if (missing.commits.length === 0) return { empty: true, remoteForRef }

    const take = missing.commits.slice(0, remaining)
    let rangeIncomplete = false
    let base = EMPTY_TREE
    if (take.length < missing.commits.length) {
      rangeIncomplete = true
      notes.push('commit-count-limit')
    } else {
      const oldest = take[take.length - 1]
      base = (await revParse(runGit, `${oldest}^`)) ?? EMPTY_TREE
    }
    if (!isDirect && remoteForRef === null && !notes.includes('target-remote-unknown')) {
      rangeIncomplete = true
      notes.push('target-remote-unknown')
    }
    remaining -= take.length
    return {
      range: { headRef: resolveRef, headSha, base, commits: take, targetRemote: remoteForRef },
      incomplete: rangeIncomplete,
      remoteForRef,
      totalCommits: missing.commits.length,
    }
  }

  const sources = []
  if (refspecs.length === 0) {
    sources.push(null)
  } else {
    for (const value of refspecs) {
      const parsed = parseRefspec(value)
      if (parsed.deleted) continue
      if (parsed.src.includes('*')) {
        const pattern = parsed.src.startsWith('refs/') ? parsed.src : `refs/heads/${parsed.src}`
        const expanded = await runGit(['for-each-ref', '--format=%(refname)', pattern])
        if (!expanded?.ok) return { empty: false, error: expanded?.stderr?.trim() || 'git for-each-ref failed' }
        const matches = expanded.stdout
          .split(/\r?\n/)
          .map(line => line.trim())
          .filter(line => line.startsWith('refs/'))
        if (matches.length === 0) {
          notes.push('refspec-unmatched')
          continue
        }
        sources.push(...matches)
        continue
      }
      sources.push(parsed.src)
    }
  }

  for (const source of sources) {
    if (remaining <= 0) {
      incomplete = true
      notes.push('commit-count-limit')
      break
    }
    const added = await addRange(source, remote, directTarget)
    if (added.error !== undefined) return { empty: false, error: added.error, reason: 'rev-list-failed' }
    if (added.missing === true) {
      if (sources.length === 1 && source === null) return { empty: true, reason: 'no-head' }
      notes.push('refspec-missing')
      continue
    }
    if (added.empty === true) {
      if (!directTarget && added.remoteForRef === null && !notes.includes('target-remote-unknown')) {
        incomplete = true
        notes.push('target-remote-unknown')
      }
      continue
    }
    incomplete = incomplete || added.incomplete === true
    planRanges.push(added.range)
  }

  const tagPlan = await planTagRanges(runGit, {
    names: tagScan.names,
    targetRemote: remote,
    remaining,
    config,
    directTarget,
  })
  if (tagPlan.error !== undefined) return { empty: false, error: tagPlan.error, reason: 'tag-range-plan-failed' }
  incomplete = incomplete || tagPlan.incomplete === true
  notes.push(...tagPlan.notes)
  const tagRanges = tagPlan.ranges
  const extraObjects = tagPlan.objects ?? []

  if (planRanges.length === 0) {
    if (tagScan.names.length === 0 && extraObjects.length === 0) return { empty: true, reason: 'nothing-to-push' }
    return {
      empty: false,
      mode: 'push',
      broad: false,
      sync: op.kind === 'sync',
      headRef: null,
      headSha: null,
      base: EMPTY_TREE,
      commits: [],
      commitCount: tagPlan.commitCount,
      incomplete: incomplete || tagScan.incomplete === true,
      notes: dedupeStrings(notes),
      targetRemote: remote,
      tagRefs: tagScan.names,
      tagRanges,
      extraObjects,
    }
  }

  const pushSync = op.kind === 'sync'
  if (planRanges.length === 1) {
    const only = planRanges[0]
    return {
      empty: false,
      mode: 'push',
      broad: false,
      sync: pushSync,
      headRef: only.headRef,
      headSha: only.headSha,
      base: only.base,
      commits: only.commits,
      commitCount: only.commits.length + tagPlan.commitCount,
      incomplete: incomplete || tagScan.incomplete === true,
      notes: dedupeStrings(notes),
      targetRemote: only.targetRemote ?? remote,
      tagRefs: tagScan.names,
      tagRanges,
      extraObjects,
    }
  }
  return {
    empty: false,
    mode: 'push',
    broad: true,
    sync: pushSync,
    branches: planRanges,
    commitCount: planRanges.reduce((total, range) => total + range.commits.length, 0) + tagPlan.commitCount,
    incomplete: incomplete || tagScan.incomplete === true,
    notes: dedupeStrings(notes),
    targetRemote: planRanges[0].targetRemote ?? remote,
    tagRefs: tagScan.names,
    tagRanges,
    extraObjects,
  }
}

/**
 * List the tags a push would upload: all local tags for `--tags`/`--mirror`,
 * plus explicit tag refspecs. Their tag-object messages are scanned later.
 */
async function collectTagRefs(runGit, { op, config, refspecs = [] }) {
  const flags = op.flags ?? {}
  const notes = []
  let incomplete = false
  const names = new Set()

  // --follow-tags (and the push.followTags config it overrides) uploads
  // annotated tags reachable from the pushed refs. Enumerating all local tags
  // is a deliberate over-approximation: a tag that is not actually uploaded
  // costs an extra scan, while a missed tag could upload an unscanned message.
  let followTags = flags.followTags
  if (followTags === null || followTags === undefined) {
    if (flags.tags === true || flags.mirror === true) followTags = false
    else {
      const configured = await runGit(['config', '--type=bool', '--get', 'push.followTags'])
      if (configured?.timedOut === true || configured?.truncated === true) {
        incomplete = true
        notes.push('follow-tags-config-unreadable')
      } else if (configured?.ok === true) {
        followTags = /^(?:true|1|yes|on)$/i.test(String(configured.stdout ?? '').trim())
      }
    }
  }

  if (flags.tags === true || flags.mirror === true || followTags === true) {
    const result = await runGit(['for-each-ref', '--format=%(refname:short)', 'refs/tags'])
    if (!result?.ok) {
      return { names: [], incomplete: true, notes, error: result?.stderr?.trim() || 'git for-each-ref refs/tags failed' }
    }
    for (const name of result.stdout.split(/\r?\n/).map(line => line.trim()).filter(line => line.length > 0)) {
      if (names.size >= config.maxCommits) {
        incomplete = true
        notes.push('tag-limit')
        break
      }
      names.add(name)
    }
  }

  for (const value of refspecs) {
    const parsed = parseRefspec(value)
    const src = parsed.src
    if (src.length === 0) continue
    if (src === 'HEAD') continue
    if (src.includes('*')) {
      const pattern = src.startsWith('refs/') ? src : `refs/tags/${src}`
      const expanded = await runGit(['for-each-ref', '--format=%(refname)', pattern])
      if (!expanded?.ok) {
        return { names: [...names], incomplete: true, notes, error: expanded?.stderr?.trim() || 'git for-each-ref wildcard failed' }
      }
      for (const fullRef of expanded.stdout.split(/\r?\n/).map(line => line.trim()).filter(line => line.startsWith('refs/'))) {
        let refName
        if (fullRef.startsWith('refs/tags/')) {
          refName = fullRef.slice('refs/tags/'.length)
        } else {
          // A wildcard refspec can also match branches or remote-tracking refs.
          // Only annotated tag objects need the tag-message scan.
          const typeResult = await runGit(['cat-file', '-t', fullRef])
          if (!typeResult?.ok) {
            incomplete = true
            notes.push('ref-type-unreadable')
            continue
          }
          if (String(typeResult.stdout ?? '').trim() !== 'tag') continue
          refName = fullRef
        }
        if (names.size >= config.maxCommits) {
          incomplete = true
          notes.push('tag-limit')
          break
        }
        names.add(refName)
      }
      continue
    }
    if (src.startsWith('refs/tags/')) {
      if (names.size >= config.maxCommits) {
        incomplete = true
        notes.push('tag-limit')
        break
      }
      names.add(src.slice('refs/tags/'.length))
      continue
    }
    if (names.size >= config.maxCommits) {
      incomplete = true
      notes.push('tag-limit')
      break
    }
    let fullRef = src.startsWith('refs/') ? src : undefined
    if (fullRef === undefined) {
      const resolved = await runGit(['rev-parse', '--symbolic-full-name', src])
      if (resolved?.ok) {
        const value = String(resolved.stdout).trim()
        if (value.startsWith('refs/')) fullRef = value
      }
    }
    if (fullRef === undefined) continue
    if (fullRef.startsWith('refs/tags/')) {
      names.add(fullRef.slice('refs/tags/'.length))
      continue
    }
    const typeResult = await runGit(['cat-file', '-t', fullRef])
    if (!typeResult?.ok) {
      incomplete = true
      notes.push('ref-type-unreadable')
      continue
    }
    if (String(typeResult.stdout ?? '').trim() === 'tag') names.add(fullRef)
  }

  return { names: [...names], incomplete, notes }
}

/**
 * Plan commit ranges for tags that would be uploaded. A tag may point at a
 * commit that is not reachable from any pushed branch (orphan history, tags
 * created from a detached worktree); its file content must still be scanned.
 */
async function planTagRanges(runGit, { names, targetRemote, remaining, config, directTarget = false }) {
  const ranges = []
  const objects = []
  const notes = []
  let incomplete = false
  let used = 0
  for (let index = 0; index < names.length; index += 1) {
    if (used >= remaining) {
      incomplete = true
      if (!notes.includes('commit-count-limit')) notes.push('commit-count-limit')
      break
    }
    const name = names[index]
    const ref = name.startsWith('refs/') ? name : `refs/tags/${name}`
    const resolved = await revParseStrict(runGit, `${ref}^{commit}`)
    let headSha
    if (resolved.ok !== true) {
      // A tag may point at a blob or tree, or be an annotated tag whose target
      // is one. Peel it and scan that object directly instead of silently
      // treating it as empty commit history.
      const peeled = await revParseStrict(runGit, `${ref}^{}`)
      if (peeled.ok !== true) {
        return { error: peeled.error ?? resolved.error ?? `could not resolve tag ${name}` }
      }
      const typeResult = await runGit(['cat-file', '-t', peeled.sha])
      if (!typeResult?.ok) {
        return { error: typeResult?.stderr?.trim() || `could not read tag target type for ${name}` }
      }
      const type = String(typeResult.stdout ?? '').trim()
      if (type === 'blob' || type === 'tree') {
        objects.push({ name, ref, oid: peeled.sha, type })
        continue
      }
      if (type !== 'commit') {
        return { error: `unsupported tag target type ${JSON.stringify(type)} for ${name}` }
      }
      headSha = peeled.sha
    } else {
      headSha = resolved.sha
    }
    const missing = await revListMissing(runGit, headSha, targetRemote, directTarget)
    if (missing.ok !== true) return { error: missing.error ?? 'git rev-list failed' }
    if (missing.commits.length === 0) continue
    const take = missing.commits.slice(0, remaining - used)
    let rangeIncomplete = false
    let base = EMPTY_TREE
    if (take.length < missing.commits.length) {
      rangeIncomplete = true
      if (!notes.includes('commit-count-limit')) notes.push('commit-count-limit')
    } else {
      const oldest = take[take.length - 1]
      base = (await revParse(runGit, `${oldest}^`)) ?? EMPTY_TREE
    }
    if (!directTarget && targetRemote === null && !notes.includes('target-remote-unknown')) {
      rangeIncomplete = true
      notes.push('target-remote-unknown')
    }
    used += take.length
    ranges.push({ headRef: ref, headSha, base, commits: take, targetRemote })
    incomplete = incomplete || rangeIncomplete
  }
  return { ranges, objects, commitCount: used, incomplete, notes }
}

/** Plan a broad `--all` / matching / `--mirror` push by walking local refs. */
async function planBroadPush(runGit, { config, remote, mirror, directTarget = false }) {
  const refsResult = mirror
    ? await runGit(['for-each-ref', '--format=%(refname)'])
    : await runGit(['for-each-ref', '--format=%(refname)', 'refs/heads'])
  if (!refsResult?.ok) return { empty: false, error: refsResult?.stderr?.trim() || 'git for-each-ref failed' }
  const refs = refsResult.stdout
    .split(/\r?\n/)
    .map(line => line.trim())
    .filter(line => line.startsWith('refs/'))
    .filter(line => !mirror || !line.startsWith('refs/tags/'))

  const plans = []
  const extraObjects = []
  const annotatedTagRefs = []
  let remaining = config.maxCommits
  let incomplete = false
  const notes = []
  for (const branchRef of refs) {
    let headSha
    if (mirror) {
      const objectTypeResult = await runGit(['cat-file', '-t', branchRef])
      if (!objectTypeResult?.ok) {
        incomplete = true
        notes.push('mirror-ref-unresolved')
        continue
      }
      const objectType = String(objectTypeResult.stdout ?? '').trim()
      if (objectType === 'tag') {
        annotatedTagRefs.push(branchRef)
        const peeled = await revParseStrict(runGit, `${branchRef}^{}`)
        if (peeled.ok !== true) {
          incomplete = true
          notes.push('mirror-ref-unresolved')
          continue
        }
        const targetTypeResult = await runGit(['cat-file', '-t', peeled.sha])
        if (!targetTypeResult?.ok) {
          incomplete = true
          notes.push('mirror-ref-unresolved')
          continue
        }
        const targetType = String(targetTypeResult.stdout ?? '').trim()
        if (targetType === 'blob' || targetType === 'tree') {
          extraObjects.push({ name: branchRef, ref: branchRef, oid: peeled.sha, type: targetType })
          continue
        }
        if (targetType !== 'commit') {
          incomplete = true
          notes.push('mirror-ref-unresolved')
          continue
        }
        headSha = peeled.sha
      } else if (objectType === 'blob' || objectType === 'tree') {
        extraObjects.push({ name: branchRef, ref: branchRef, oid: await revParse(runGit, branchRef), type: objectType })
        continue
      } else if (objectType === 'commit') {
        headSha = await revParse(runGit, `${branchRef}^{commit}`)
      } else {
        incomplete = true
        notes.push('mirror-ref-unresolved')
        continue
      }
    } else {
      headSha = await revParse(runGit, `${branchRef}^{commit}`)
      if (headSha === null) {
        incomplete = true
        notes.push('branch-unresolved')
        continue
      }
    }
    const missing = await revListMissing(runGit, headSha, remote, directTarget)
    // A failed rev-list must not be mistaken for "this branch has nothing new".
    if (missing.ok !== true) return { empty: false, error: missing.error ?? 'git rev-list failed' }
    if (missing.commits.length === 0) continue
    const take = missing.commits.slice(0, remaining)
    if (take.length < missing.commits.length) {
      incomplete = true
      notes.push('commit-count-limit')
    }
    remaining -= take.length
    const oldest = take[take.length - 1]
    const base = (await revParse(runGit, `${oldest}^`)) ?? EMPTY_TREE
    plans.push({ headRef: branchRef, headSha, base, commits: take })
    if (remaining <= 0) {
      incomplete = true
      if (!notes.includes('branch-limit')) notes.push('branch-limit')
      break
    }
  }
  if (plans.length === 0 && extraObjects.length === 0 && annotatedTagRefs.length === 0) return { empty: true, reason: 'nothing-to-push' }
  return {
    empty: false,
    mode: 'push',
    broad: true,
    sync: false,
    branches: plans,
    commitCount: plans.reduce((total, plan) => total + plan.commits.length, 0),
    incomplete,
    notes,
    targetRemote: remote,
    extraObjects,
    annotatedTagRefs,
  }
}

/* ------------------------------------------------------------------ */
/* Commit scanning                                                    */
/* ------------------------------------------------------------------ */

/**
 * Scan the content a `git commit` would record.
 *
 * Three content sources are combined:
 *   - the index (`git diff --cached`) for a plain commit;
 *   - the worktree (`git diff HEAD`, optionally limited to pathspecs) when the
 *     same command line also mutates the index (`git add ...; git commit`) or
 *     the commit itself targets paths (`git commit <path>`, `-i/--include`);
 *   - untracked, non-ignored files when a preceding `git add` could stage them.
 *
 * The extra sources over-approximate what the commit will contain on purpose:
 * a privacy guard may ask once too often, but must not miss a staged secret.
 *
 * @param {(args:string[], options?:object)=>Promise<object>} runGit
 * @param {{op:object,rules:object[],config:object,
 *          readTextFile?:(file:string)=>Promise<string|null>,
 *          readWorkingFile?:(file:string,maxBytes:number)=>Promise<Buffer|null>}} options
 */
export async function scanCommit(runGit, { op, rules, config, readTextFile, readWorkingFile }) {
  const notes = []
  let incomplete = false
  const head = await revParse(runGit, 'HEAD^{commit}')
  const mutation = op.mutation ?? {}
  // The guard scans before the shell runs the command, so content a writer
  // earlier in the same command creates or restores is not on disk yet. The
  // remaining sources cannot prove the commit is clean.
  if (op.worktreeMutated === true) {
    incomplete = true
    notes.push('worktree-written-in-command')
  }
  // Any hint that the commit may record worktree content (pathspec, -a, -i,
  // an earlier git add in the same command, --pathspec-from-file) means we scan
  // the whole worktree diff. Narrowing to pathspecs is deliberately avoided:
  // a wrong/empty pathspec set would produce a silent empty diff and skip the
  // index entirely.
  const wantsWorktree =
    op.flags?.all === true ||
    op.flags?.worktreePaths === true ||
    mutation.indexMutated === true ||
    uniqueStrings(op.pathspecs).length > 0 ||
    (typeof op.pathspecFromFile === 'string' && op.pathspecFromFile.length > 0)

  const diffFlags = ['--no-color', '--no-ext-diff', '--no-textconv', '--unified=0']
  const diffArgs =
    wantsWorktree && head !== null ? ['diff', 'HEAD', ...diffFlags] : ['diff', '--cached', ...diffFlags]

  const diff = await runGit(diffArgs, { maxBuffer: config.maxTotalBytes + 1024 * 1024 })
  if (!diff?.ok) {
    if (diff?.truncated) {
      incomplete = true
      notes.push('diff-too-large')
    } else {
      return { error: diff?.stderr?.trim() || diff?.error || 'git diff failed', findings: [], incomplete: true, notes }
    }
  }

  const added = filterIgnoredPaths(parsePatch(diff?.stdout ?? ''), config)
  const content = scanLines(added, rules, config)
  if (content.truncated) {
    incomplete = true
    notes.push('finding-limit')
  }

  const findings = [...content.findings]
  let filesScanned = new Set(added.map(entry => entry.file)).size

  if (mutation.mayAddUntracked === true) {
    const untracked = await scanUntrackedFiles(runGit, {
      rules,
      config,
      mutation,
      cwd: op.cwd,
      readWorkingFile,
      remaining: Math.max(1, config.maxFindings - findings.length),
    })
    findings.push(...untracked.findings)
    filesScanned += untracked.filesScanned
    if (untracked.incomplete === true) incomplete = true
    notes.push(...untracked.notes)
  }

  const messages = Array.isArray(op.messages) ? [...op.messages] : []
  let messageUnresolved = false
  if (typeof op.messageFile === 'string' && op.messageFile.length > 0) {
    if (op.messageFile === '-') {
      // The message comes from stdin, which only git sees at execution time.
      messageUnresolved = true
      notes.push('message-from-stdin')
    } else if (typeof readTextFile === 'function') {
      const filePath = path.resolve(op.cwd ?? process.cwd(), op.messageFile)
      try {
        const text = await readTextFile(filePath)
        if (typeof text === 'string') messages.push(text)
      } catch {
        // Unreadable or oversized message files cannot be verified.
        messageUnresolved = true
        notes.push('message-file-unreadable')
      }
    }
  }
  if (messages.some(message => hasShellExpansion(message))) {
    messageUnresolved = true
    if (!notes.includes('message-dynamic')) notes.push('message-dynamic')
  }
  if (op.flags?.reuseMessage === true) {
    messageUnresolved = true
    if (!notes.includes('message-reused')) notes.push('message-reused')
  }
  if (op.flags?.template === true && messages.length === 0) {
    messageUnresolved = true
    if (!notes.includes('message-template')) notes.push('message-template')
  }
  if (messages.length === 0 && typeof op.messageFile !== 'string') {
    if (op.flags?.amend === true && op.flags?.noEdit === true) {
      messageUnresolved = true
      if (!notes.includes('message-amend-no-edit')) notes.push('message-amend-no-edit')
    } else if (op.flags?.reuseMessage !== true && op.flags?.template !== true) {
      // A plain `git commit` (or amend without -m/-F) opens an editor. The
      // final message does not exist yet when this pre-execute gate runs.
      messageUnresolved = true
      if (!notes.includes('message-editor')) notes.push('message-editor')
    }
  }
  if (messageUnresolved) incomplete = true

  const messageFindings = []
  for (const message of messages) {
    const result = scanText(message, {
      file: '<commit message>',
      rules,
      config: { ...config, maxFindings: Math.max(1, config.maxFindings - findings.length) },
    })
    messageFindings.push(...result.findings)
    if (result.truncated) {
      incomplete = true
      notes.push('finding-limit')
    }
  }

  return {
    findings: [...findings, ...messageFindings],
    incomplete,
    notes: dedupeStrings(notes),
    filesScanned,
    commitsScanned: 0,
  }
}

/** Drop added lines whose path the user configured to ignore. */
function filterIgnoredPaths(entries, config) {
  const ignorePaths = config?.ignorePaths
  if (!Array.isArray(ignorePaths) || ignorePaths.length === 0) return entries
  return entries.filter(entry => !isIgnoredPath(entry.file, ignorePaths))
}

/** De-duplicate an array of strings while keeping first-seen order. */
function uniqueStrings(value) {
  if (!Array.isArray(value)) return []
  return [...new Set(value.filter(item => typeof item === 'string' && item.length > 0))]
}

/**
 * Scan untracked files a preceding `git add` could stage.
 *
 * `git ls-files --others --exclude-standard` honours `.gitignore`; a forced add
 * (`git add -f`) falls back to the unfiltered listing. Files are read from the
 * worktree, capped by the same limits as the full-repository scan.
 */
async function scanUntrackedFiles(runGit, { rules, config, mutation, cwd, readWorkingFile, remaining }) {
  const notes = []
  const findings = []
  let filesScanned = 0
  let skipped = 0
  let totalBytes = 0
  let incomplete = false

  if (typeof readWorkingFile !== 'function') {
    return { findings, incomplete: true, notes: ['untracked-reader-missing'], filesScanned }
  }

  const listArgs = ['ls-files', '--others', '-z']
  if (mutation.scanIgnored !== true) listArgs.push('--exclude-standard')
  const list = await runGit(listArgs, { maxBuffer: config.maxTotalBytes + 1024 * 1024 })
  if (!list?.ok) {
    if (list?.truncated) return { findings, incomplete: true, notes: ['untracked-list-too-large'], filesScanned }
    return { findings, incomplete: true, notes: ['untracked-list-failed'], filesScanned }
  }

  let files = list.stdout
    .split('\u0000')
    .filter(file => file.length > 0)
    .map(file => file.replace(/\\/g, '/'))

  if (mutation.addScopeAll !== true) {
    const prefixes = uniqueStrings(mutation.addPaths).map(prefix =>
      prefix.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, ''),
    )
    if (prefixes.length > 0) {
      files = files.filter(file => prefixes.some(prefix => file === prefix || file.startsWith(`${prefix}/`)))
    }
  }
  // A forced add (`git add -f`) deliberately overrides .gitignore, so the
  // plugin's own ignorePaths must not silently drop those paths again.
  if (mutation.scanIgnored !== true) {
    files = files.filter(file => !isIgnoredPath(file, config.ignorePaths))
  }

  const base = typeof cwd === 'string' && cwd.length > 0 ? cwd : process.cwd()
  for (const file of files) {
    if (filesScanned + skipped >= config.maxFiles) {
      incomplete = true
      notes.push('file-limit')
      break
    }
    const buffer = await readWorkingFile(path.resolve(base, file), config.maxFileBytes).catch(() => null)
    if (buffer === null || buffer === undefined) {
      skipped += 1
      incomplete = true
      continue
    }
    if (totalBytes + buffer.length > config.maxTotalBytes) {
      incomplete = true
      notes.push('total-size-limit')
      break
    }
    totalBytes += buffer.length
    filesScanned += 1
    if (buffer.includes(0)) continue
    const lines = buffer
      .toString('utf8')
      .split(/\r?\n/)
      .map((text, index) => ({ text, file, line: index + 1 }))
    const result = scanLines(lines, rules, {
      ...config,
      maxFindings: Math.max(1, Math.min(remaining, config.maxFindings - findings.length)),
    })
    findings.push(...result.findings)
    if (result.truncated) {
      incomplete = true
      notes.push('finding-limit')
    }
  }

  if (skipped > 0) notes.push(`files-skipped:${skipped}`)
  return { findings, incomplete, notes: dedupeStrings(notes), filesScanned }
}

/* ------------------------------------------------------------------ */
/* Push scanning                                                      */
/* ------------------------------------------------------------------ */

/**
 * Scan the content a planned push would upload.
 *
 * @param {(args:string[], options?:object)=>Promise<object>} runGit
 * @param {{plan:object,rules:object[],config:object}} options
 */
export async function scanPush(runGit, { plan, rules, config }) {
  if (plan?.empty === true) return { findings: [], incomplete: false, notes: [], filesScanned: 0, commitsScanned: 0 }
  if (plan?.error !== undefined) return { error: plan.error, findings: [], incomplete: true, notes: [] }

  const notes = [...(plan.notes ?? [])]
  let incomplete = plan.incomplete === true
  const findings = []
  let filesScanned = 0

  const tagRanges = Array.isArray(plan.tagRanges) ? plan.tagRanges : []
  const ranges = [
    ...(plan.broad === true ? (plan.branches ?? []) : [{ headSha: plan.headSha, base: plan.base, commits: plan.commits }]),
    ...tagRanges,
  ]
  for (const range of ranges) {
    // A tag-only push has no commit range (headSha is null); its tag and
    // commit messages are still scanned below. Do not turn `null` into a
    // revision, which would fail the whole push scan.
    const headSha = typeof range.headSha === 'string' && range.headSha.length > 0 ? range.headSha : null
    if (headSha === null) continue
    // `git log -p` walks every commit in the uploaded range, not just the net
    // diff: a secret added in one commit and deleted in a later one is still
    // part of the pushed history and must be caught. `-m` makes merge commits
    // emit separate diffs against each parent, so conflict-resolution content
    // that exists only in the merge tree is scanned too.
    const diff = await runGit(
      ['log', '-p', '-m', '--format=', '--no-color', '--no-ext-diff', '--no-textconv', '--unified=0', `${range.base}..${headSha}`],
      { maxBuffer: config.maxTotalBytes + 1024 * 1024 },
    )
    if (!diff?.ok) {
      if (diff?.truncated) {
        incomplete = true
        notes.push('diff-too-large')
        continue
      }
      return { error: diff?.stderr?.trim() || diff?.error || 'git diff failed', findings: [], incomplete: true, notes }
    }
    const added = filterIgnoredPaths(parsePatch(diff.stdout), config)
    filesScanned += new Set(added.map(entry => entry.file)).size
    const result = scanLines(added, rules, { ...config, maxFindings: Math.max(1, config.maxFindings - findings.length) })
    findings.push(...result.findings)
    if (result.truncated) {
      incomplete = true
      notes.push('finding-limit')
    }
  }

  const commits = []
  const seenCommits = new Set()
  const addCommits = values => {
    for (const sha of values ?? []) {
      if (typeof sha !== 'string' || sha.length === 0 || seenCommits.has(sha)) continue
      seenCommits.add(sha)
      commits.push(sha)
    }
  }
  if (plan.broad === true) {
    for (const branch of plan.branches ?? []) addCommits(branch.commits)
  } else {
    addCommits(plan.commits)
  }
  for (const range of tagRanges) addCommits(range.commits)
  const messageResult = await readCommitMessages(runGit, commits.slice(0, config.maxCommits))
  if (messageResult.error !== undefined) {
    return { error: messageResult.error, findings: [], incomplete: true, notes }
  }
  for (const message of messageResult.messages) {
    const result = scanText(message, {
      file: '<commit message>',
      rules,
      config: { ...config, maxFindings: Math.max(1, config.maxFindings - findings.length) },
    })
    findings.push(...result.findings)
    if (result.truncated) {
      incomplete = true
      notes.push('finding-limit')
    }
  }

  // Tag objects are uploaded too (e.g. `git push --tags`): scan their messages.
  if (Array.isArray(plan.tagRefs) && plan.tagRefs.length > 0) {
    for (const name of plan.tagRefs) {
      const ref = String(name).startsWith('refs/') ? String(name) : `refs/tags/${name}`
      const result = await runGit(['for-each-ref', '--format=%(contents)', ref])
      if (!result?.ok) {
        incomplete = true
        notes.push('tag-read-failed')
        continue
      }
      const text = result.stdout
      if (typeof text !== 'string' || text.trim().length === 0) continue
      const messageResult = scanText(text, {
        file: `<tag message: ${name}>`,
        rules,
        config: { ...config, maxFindings: Math.max(1, config.maxFindings - findings.length) },
      })
      findings.push(...messageResult.findings)
      if (messageResult.truncated) {
        incomplete = true
        notes.push('finding-limit')
      }
    }
  }

  // Tags can point at blobs/trees, and `--mirror` can upload non-commit refs.
  // Those objects never appear in a commit diff, so read and scan them here.
  const extraObjects = Array.isArray(plan.extraObjects) ? plan.extraObjects : []
  const seenObjects = new Set()
  let objectBytes = 0
  const scanObjectText = (text, label) => {
    const result = scanText(text, {
      file: label,
      rules,
      config: { ...config, maxFindings: Math.max(1, config.maxFindings - findings.length) },
    })
    findings.push(...result.findings)
    if (result.truncated) {
      incomplete = true
      notes.push('finding-limit')
    }
  }
  const readObject = async (oid, label) => {
    const result = await runGit(['cat-file', '-p', oid], {
      maxBuffer: Math.min(config.maxFileBytes + 1024 * 1024, config.maxTotalBytes + 1024 * 1024),
    })
    if (!result?.ok || result?.truncated === true) {
      incomplete = true
      notes.push('object-scan-failed')
      return
    }
    const text = String(result.stdout ?? '')
    if (text.includes('\u0000')) return
    objectBytes += Buffer.byteLength(text)
    if (objectBytes > config.maxTotalBytes) {
      incomplete = true
      notes.push('total-size-limit')
      return
    }
    filesScanned += 1
    scanObjectText(text, label)
  }
  for (const object of extraObjects) {
    if (object === null || typeof object !== 'object' || typeof object.oid !== 'string') {
      incomplete = true
      notes.push('object-scan-failed')
      continue
    }
    const key = `${object.type}:${object.oid}`
    if (seenObjects.has(key)) continue
    seenObjects.add(key)
    const label = `<tag/mirror object: ${String(object.name ?? object.oid).slice(0, 120)}>`
    if (object.type === 'blob') {
      if (filesScanned >= config.maxFiles) {
        incomplete = true
        notes.push('file-limit')
        continue
      }
      await readObject(object.oid, label)
    } else if (object.type === 'tree') {
      const tree = await runGit(['ls-tree', '-r', '-z', '--long', object.oid], {
        maxBuffer: config.maxTotalBytes + 1024 * 1024,
      })
      if (!tree?.ok) {
        incomplete = true
        notes.push('object-scan-failed')
        continue
      }
      const entries = parseLsTree(tree.stdout)
      for (const entry of entries) {
        if (filesScanned >= config.maxFiles) {
          incomplete = true
          notes.push('file-limit')
          break
        }
        if (isIgnoredPath(entry.path, config.ignorePaths)) continue
        if (entry.size > config.maxFileBytes) {
          incomplete = true
          notes.push('file-limit')
          continue
        }
        if (objectBytes + entry.size > config.maxTotalBytes) {
          incomplete = true
          notes.push('total-size-limit')
          break
        }
        await readObject(entry.oid, `${label}/${entry.path}`)
      }
    } else {
      incomplete = true
      notes.push('object-scan-failed')
    }
  }

  return {
    findings,
    incomplete,
    notes,
    filesScanned,
    commitsScanned: commits.length,
    commitCount: plan.commitCount,
  }
}

/* ------------------------------------------------------------------ */
/* Full-repository scanning                                          */
/* ------------------------------------------------------------------ */

/**
 * Scan every tracked blob of `HEAD` (git-ignored files are untracked and thus
 * excluded by construction).
 *
 * @param {(args:string[], options?:object)=>Promise<object>} runGit
 * @param {{rules:object[],config:object}} options
 */
export async function scanFullRepo(runGit, { rules, config, readBlobs, cwd, signal }) {
  if (signal?.aborted === true) {
    return { error: 'aborted', findings: [], incomplete: true, notes: [], filesScanned: 0, skipped: 0 }
  }
  const head = await revParse(runGit, 'HEAD^{commit}')
  if (head === null) return { findings: [], incomplete: false, notes: ['no-head'], filesScanned: 0, skipped: 0 }

  // --full-tree ignores the process cwd, so a scan started from a subdirectory
  // still covers the whole repository.
  const tree = await runGit(['ls-tree', '-r', '-z', '--full-tree', '--long', 'HEAD'], {
    maxBuffer: config.maxTotalBytes + 1024 * 1024,
  })
  if (!tree?.ok) {
    return {
      error: tree?.stderr?.trim() || tree?.error || 'git ls-tree failed',
      findings: [],
      incomplete: true,
      notes: [],
      filesScanned: 0,
      skipped: 0,
    }
  }

  const entries = parseLsTree(tree.stdout)
  const notes = []
  const findings = []
  let filesScanned = 0
  let skipped = 0
  let totalBytes = 0
  let incomplete = false

  // Select the blobs to read first so a single `git cat-file --batch` process
  // can stream all of them, instead of one process per file.
  const selected = []
  for (const entry of entries) {
    if (filesScanned + selected.length >= config.maxFiles) {
      incomplete = true
      notes.push('file-limit')
      break
    }
    if (isIgnoredPath(entry.path, config.ignorePaths)) continue
    if (entry.size > config.maxFileBytes) {
      // The file is skipped, so the scan is not a complete picture of the repo.
      skipped += 1
      incomplete = true
      continue
    }
    if (totalBytes + entry.size > config.maxTotalBytes) {
      incomplete = true
      notes.push('total-size-limit')
      break
    }
    totalBytes += entry.size
    selected.push(entry)
  }

  let blobs
  if (typeof readBlobs === 'function' && selected.length > 0) {
    try {
      blobs = await readBlobs({ cwd, oids: selected.map(entry => entry.oid), signal })
    } catch (error) {
      return {
        error: error instanceof Error ? error.message : 'git cat-file --batch failed',
        findings: [],
        incomplete: true,
        notes: ['batch-read-failed'],
        filesScanned: 0,
        skipped,
      }
    }
  }

  for (const entry of selected) {
    let buffer
    if (blobs instanceof Map) {
      buffer = blobs.get(entry.oid)
      if (buffer === undefined) {
        skipped += 1
        incomplete = true
        continue
      }
    } else {
      const blob = await runGit(['cat-file', 'blob', entry.oid], { maxBuffer: config.maxFileBytes + 1024 * 1024 })
      if (!blob?.ok) {
        skipped += 1
        incomplete = true
        continue
      }
      buffer = Buffer.from(blob.stdout ?? '', 'utf8')
    }
    filesScanned += 1
    if (looksBinaryBuffer(buffer)) continue
    const lines = buffer.toString('utf8').split(/\r?\n/).map((text, index) => ({ text, file: entry.path, line: index + 1 }))
    const result = scanLines(lines, rules, { ...config, maxFindings: Math.max(1, config.maxFindings - findings.length) })
    findings.push(...result.findings)
    if (result.truncated) {
      incomplete = true
      notes.push('finding-limit')
    }
  }

  if (skipped > 0) notes.push(`files-skipped:${skipped}`)
  return { findings, incomplete, notes: dedupeStrings(notes), filesScanned, skipped }
}

/** Heuristic binary detection for a blob buffer. */
function looksBinaryBuffer(buffer) {
  if (!Buffer.isBuffer(buffer)) return true
  return buffer.subarray(0, 8192).includes(0)
}

/** Parse `git ls-tree -r -z --long` output into blob entries. */
export function parseLsTree(stdout) {
  const entries = []
  if (typeof stdout !== 'string' || stdout.length === 0) return entries
  for (const record of stdout.split('\u0000')) {
    if (record.length === 0) continue
    const tab = record.indexOf('\t')
    if (tab < 0) continue
    const meta = record.slice(0, tab).trim().split(/\s+/)
    const file = record.slice(tab + 1)
    if (meta.length < 4) continue
    const [mode, type, oid, rawSize] = meta
    if (type !== 'blob') continue
    const size = Number(rawSize)
    if (!Number.isFinite(size)) continue
    entries.push({ mode, type, oid, size, path: file })
  }
  return entries
}

/** Heuristic binary detection used to skip blobs without scanning garbage. */
function looksBinary(text) {
  if (typeof text !== 'string') return true
  const sample = text.slice(0, 8192)
  return sample.includes('\u0000')
}

/** Deduplicate note strings while preserving order. */
function dedupeStrings(values) {
  return [...new Set(values)]
}

/**
 * Whether a commit message contains shell expansions whose value is only known
 * when the shell runs the command (`$(...)`, `${VAR}`, `%VAR%`).
 */
function hasShellExpansion(text) {
  return containsUnresolvedShell(text)
}
