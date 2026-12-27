/**
 * The `tools/pre-execute` guard: detects commit/push commands, scans the
 * content that would enter git, and asks the user through the DSH approval seam
 * before anything unapproved is uploaded.
 *
 * The guard is intentionally fail-closed for anything it recognised as a
 * commit/push: a scan error blocks the command instead of leaking content.
 *
 * @module dsh-push-privacy-guard/guard
 */

import fs from 'node:fs/promises'
import { randomUUID } from 'node:crypto'
import { commandTextFromArgs, detectConfiguredGitAlias, detectOperations } from './detect.mjs'
import { isPersistentShellResetText, trackedShellKind, transitionShellCwd } from './shell-cwd.mjs'
import { createGitRunner, readBlobsBatch } from './git.mjs'
import { buildDenyReason, buildFindingsApproval, buildFullScanQuestion } from './messages.mjs'
import { isInitialized, loadRepoState, markInitialized } from './repo-state.mjs'
import {
  dedupeFindings,
  detectRepo,
  EMPTY_TREE,
  planPush,
  scanCommit,
  scanFullRepo,
  scanPush,
  splitWhitelisted,
} from './scan.mjs'
import { addApproved, loadWhitelist } from './whitelist.mjs'
import {
  addProjectApproved,
  addSessionEntries,
  effectiveApprovedIds,
  pruneSessions,
  rememberPending,
  sessionIdOf,
} from './scopes.mjs'

/** Commit message files larger than this are ignored (bounded read). */
const MAX_MESSAGE_FILE_BYTES = 512 * 1024

/** Explicit persistent-terminal tool names (DSH before 0.3 and legacy aliases). */
const PERSISTENT_SHELL_TOOLS = new Set(['terminal_send', 'bash_persistent', 'pwsh_persistent'])

/**
 * Shell tool names DSH 0.3 offers as *persistent* sessions.
 *
 * `@deepseek-ai/dsh-tool-bash-persistent` registers the tool `bash` and
 * `@deepseek-ai/dsh-tool-pwsh-persistent` registers `pwsh`; both keep their own
 * working directory, so `ctx.workingDirectory` no longer proves where a later
 * `git` runs. The definition description is what carries that fact to a plugin.
 */
const SHELL_TOOL_NAMES = new Set(['bash', 'pwsh'])

/**
 * Structured error identity DSH records beside the model-facing denial reason
 * (`PreToolDecision.deny.info`). The code stays stable so the session log, the
 * tool result, and any policy downstream can recognize a privacy denial without
 * parsing localized text. Hosts older than the field ignore it.
 */
const DENIAL_INFO = { name: 'PrivacyGuardError', code: 'PRIVACY_GUARD_BLOCKED' }

/**
 * Build the guard.
 *
 * @param {{ctx:any,config:object,rules:object[],log?:(line:string)=>void,
 *          runGitFactory?:(options:object)=>Function,readTextFile?:(file:string)=>Promise<string>,
 *          readWorkingFile?:Function,readBlobs?:Function,now?:()=>Date,
 *          shellTracking?:{active:boolean}}} deps
 * @returns {{handler:(exec:object,next:Function)=>Promise<any>,postHandler:(exec:object,result:object,next:Function)=>Promise<any>}}
 */
export function createGuard({ ctx, config, rules, log = () => {}, runGitFactory, readTextFile, readWorkingFile, readBlobs, now, shellTracking }) {
  const createRunner = runGitFactory ?? (options => createGitRunner(options))
  const readFile = readTextFile ?? defaultReadTextFile
  const readWorkFile = readWorkingFile ?? defaultReadWorkingFile
  const readBlobBatch =
    readBlobs ?? (runGitFactory !== undefined ? undefined : options => readBlobsBatch({ ...options, timeoutMs: config.gitTimeoutMs }))
  const clock = now ?? (() => new Date())
  // Tests that call the handlers directly without the plugin entry get live
  // tracking by default; index.mjs flips this on only after it successfully
  // registered the post-execute observer, so a host without that seam falls
  // back to the fail-closed behaviour (relative persistent paths stay denied).
  const tracking = shellTracking ?? { active: true }
  const shellStates = new WeakMap()
  const callBases = new WeakMap()
  const pendingNotices = new WeakMap()

  /**
   * Directory the call starts in. DSH 0.3 persistent `pwsh` / `bash` keep one
   * PTY per Agent; the tracked state proves its directory only while every
   * observed command since spawn was parseable. With no tracked state the next
   * call spawns a fresh shell at the session working directory; if the terminal
   * registry meanwhile proves this Agent has no PTY at all, any stale entry is
   * discarded as well.
   */
  function currentShellBase(exec, sessionCwd) {
    const kind = trackedShellKind(exec)
    const validSessionCwd = typeof sessionCwd === 'string' && sessionCwd.length > 0
    if (kind === undefined) return { cwd: sessionCwd, known: validSessionCwd }
    if (tracking.active !== true) return { cwd: sessionCwd, known: false }
    const states = shellStates.get(exec.agent)
    const state = states?.get(kind)
    const snapshot = terminalShellSnapshot(exec.agent)
    if (state !== undefined) {
      if (state.reset === true) {
        // A reset notice means the next call starts a fresh PTY at the
        // session working directory, even if the old registry row lingers.
        return { cwd: sessionCwd, known: validSessionCwd, envDirty: false }
      }
      if (snapshot !== undefined && snapshot.total === 0) {
        setShellState(exec.agent, kind, undefined)
        return { cwd: sessionCwd, known: validSessionCwd, envDirty: false }
      }
      return { cwd: state.cwd ?? sessionCwd, known: state.known === true, envDirty: state.envDirty === true }
    }
    // With no tracked baseline the first persistent call spawns a fresh shell
    // at the session working directory. `terminals.list(agent)` may also list
    // unrelated user terminals, so it is only used to discard a stale tracked
    // state when it proves no PTY remains.
    if (!validSessionCwd) return { cwd: undefined, known: false, envDirty: false }
    return { cwd: sessionCwd, known: true, envDirty: false }
  }

  /** Count the agent-owned PTY sessions when the terminal service is readable. */
  function terminalShellSnapshot(agent) {
    try {
      const terminals = typeof ctx?.get === 'function' ? ctx.get('terminals') : undefined
      if (terminals === undefined || terminals === null || typeof terminals.list !== 'function') return undefined
      const sessions = terminals.list(agent)
      return Array.isArray(sessions) ? { total: sessions.length } : undefined
    } catch {
      return undefined
    }
  }

  /** Restore or invalidate the tracked directory for one Agent/tool. */
  function setShellState(agent, kind, state) {
    let states = shellStates.get(agent)
    if (states === undefined) {
      states = new Map()
      shellStates.set(agent, states)
    }
    if (state === undefined) {
      states.delete(kind)
      if (states.size === 0) shellStates.delete(agent)
      return
    }
    states.set(kind, {
      cwd: state.cwd,
      known: state.known === true,
      envDirty: state.envDirty === true,
      ...(state.reset === true ? { reset: true } : {}),
    })
  }

  /**
   * `tools/pre-execute` listener.
   *
   * @param {object} exec - tool execution view (`name`, `arguments`, `agent`, `callId`, `signal`).
   * @param {Function} next - downstream waterfall continuation.
   */
  async function handler(exec, next) {
    if (exec?.signal?.aborted === true) return { kind: 'cancel' }
    if (config.enabled !== true) {
      const kind = trackedShellKind(exec)
      if (kind !== undefined && isPersistentShellCall(exec) && tracking.active === true && exec?.agent !== undefined) {
        // A command sent while the guard is off may have moved the persistent
        // shell. Never reuse the directory tracked before it was disabled.
        setShellState(exec.agent, kind, { cwd: undefined, known: false, envDirty: true })
        log(`shell-cwd.invalidate tool=${kind} reason=guard-disabled`)
      }
      return next()
    }

    const toolName = String(exec?.name ?? '').toLowerCase()
    const persistent = isPersistentShellCall(exec)
    const sessionCwd = resolveSessionCwd(ctx, exec?.agent?.session)
    const shellBase = persistent
      ? currentShellBase(exec, sessionCwd)
      : { cwd: sessionCwd, known: typeof sessionCwd === 'string' && sessionCwd.length > 0 }
    if (persistent && trackedShellKind(exec) !== undefined && tracking.active === true) {
      callBases.set(exec, shellBase)
    }

    let operations
    try {
      operations = detectOperations({
        tool: exec?.name,
        args: exec?.arguments,
        sessionCwd: shellBase.cwd ?? sessionCwd,
        baseCwdUnresolved: persistent && shellBase.known !== true,
        gitEnvUnresolved: persistent && shellBase.envDirty === true,
      })
    } catch (error) {
      log(`detect.error message=${guardMessage(error)}`)
      if (looksGitRelated(exec)) {
        const text = String(commandTextFromArgs(exec?.arguments) ?? '')
        const action = /\bpush\b/i.test(text) ? 'push' : /\bsync\b/i.test(text) ? 'sync' : 'commit'
        return denyDecision(
          buildDenyReason({
            action,
            outcome: 'scan-failed',
            detail: `command detection failed: ${guardMessage(error)}`,
          }),
        )
      }
      return next()
    }

    let aliases
    try {
      aliases = await resolveGitAliases(operations, exec)
    } catch (error) {
      if (exec?.signal?.aborted === true) return { kind: 'cancel' }
      log(`git-alias.error message=${guardMessage(error)}`)
      return denyDecision(
        buildDenyReason({
          action: 'push',
          outcome: 'scan-failed',
          detail: `configured Git alias resolution failed: ${guardMessage(error)}`,
        }),
      )
    }
    if (aliases.error !== undefined) {
      if (exec?.signal?.aborted === true) return { kind: 'cancel' }
      log(`git-alias.error message=${guardMessage(aliases.error)}`)
      return denyDecision(
        buildDenyReason({
          action: 'push',
          outcome: 'scan-failed',
          detail: `a configured Git alias could not be resolved safely: ${guardMessage(aliases.error)}`,
        }),
      )
    }
    operations = aliases.operations
    if (exec?.signal?.aborted === true) return { kind: 'cancel' }

    // A configured alias may resolve to a staging/rework subcommand. Carry the
    // uncertainty forward to a later commit in the same command instead of
    // misclassifying the index-mutation operation as a push.
    let aliasMutationPending = false
    for (const operation of operations) {
      if (operation.kind === 'index-mutation') {
        aliasMutationPending = true
        continue
      }
      if (aliasMutationPending && operation.kind === 'commit') {
        operation.mutation = {
          ...(operation.mutation ?? {}),
          indexMutated: true,
          mayAddUntracked: true,
          addPaths: [],
          addScopeAll: true,
          scanIgnored: true,
        }
        operation.worktreeMutated = true
      }
    }

    const selected = operations
      .filter(operation =>
        operation.kind === 'commit' ||
        operation.kind === 'push' ||
        operation.kind === 'sync' ||
        operation.kind === 'shell-alias')
      .filter(operation => {
        if (operation.kind === 'shell-alias') return true
        if (operation.kind === 'commit') return config.interceptCommit
        return config.interceptPush
      })
    if (selected.length === 0) return next()

    const shellAlias = selected.find(operation => operation.shellAlias === true || operation.kind === 'shell-alias')
    if (shellAlias !== undefined) {
      const action = shellAlias.kind === 'commit' ? 'commit' : shellAlias.kind === 'sync' ? 'sync' : 'push'
      log(`deny op=${action} reason=shell-alias tool=${toolName}`)
      return denyDecision(
        buildDenyReason({
          action,
          outcome: 'scan-failed',
          detail: 'a shell (!) alias runs an arbitrary command that cannot be verified statically',
        }),
      )
    }

    if (exec?.host !== undefined) {
      // A remote execution host runs the shell somewhere the guard cannot read
      // the repository, so a scan here would inspect the wrong machine.
      const action = selected[0].kind
      log(`deny op=${action} reason=remote-host tool=${toolName}`)
      return denyDecision(buildDenyReason({ action, outcome: 'remote-host' }))
    }
    if (persistent && config.persistentShellCommits !== 'allow') {
      const trackable = trackedShellKind(exec) !== undefined
      const unresolved = selected.filter(operation => operation.cwdUnresolved === true)
      if (!trackable || unresolved.length > 0) {
        const first = unresolved[0] ?? selected[0]
        const reason = first.cwdUnresolvedReason
        const detail = trackable && reason !== undefined ? unresolvedDetail(reason) : ''
        log(`deny op=${first.kind} reason=persistent-shell tool=${toolName}${reason === undefined ? '' : ` detail=${reason}`}`)
        return denyDecision(buildDenyReason({ action: first.kind, outcome: 'persistent-shell', detail }))
      }
    }

    // A Git operation whose repository cannot be located must not silently
    // fall back to scanning `operation.cwd`: GIT_DIR, --git-dir, `cd $var` and
    // conditional/subshell relocations all execute somewhere else. The
    // persistent-shell-unknown case is owned by persistentShellCommits above.
    const unresolvedPolicy = selected.filter(operation =>
      operation.kind !== 'sync' &&
      operation.cwdUnresolved === true &&
      operation.cwdUnresolvedReason !== 'shell-cwd-unknown',
    )
    if (unresolvedPolicy.length > 0 && config.unresolvedRepo !== 'allow') {
      const first = unresolvedPolicy[0]
      const detail = unresolvedDetail(first.cwdUnresolvedReason)
      log(`deny op=${first.kind} reason=repo-unresolved tool=${toolName} detail=${first.cwdUnresolvedReason ?? 'unknown'}`)
      return denyDecision(buildDenyReason({ action: first.kind, outcome: 'repo-unresolved', detail }))
    }

    for (const operation of selected) {
      if (exec?.signal?.aborted === true) return { kind: 'cancel' }
      const denial = await checkOperation(operation, exec)
      if (exec?.signal?.aborted === true) return { kind: 'cancel' }
      if (denial !== undefined) return denial
    }
    return next()
  }

  /**
   * Resolve unknown `git <subcommand>` calls through `git config --get
   * alias.<name>`. A missing alias means Git itself will reject the command; a
   * failed lookup or a still-unknown alias fails closed.
   */
  async function resolveGitAliases(operations, exec) {
    const resolved = []
    for (const original of operations) {
      if (original.kind !== 'git-unknown') {
        resolved.push(original)
        continue
      }
      let current = original
      for (let depth = 0; depth < 4 && current?.kind === 'git-unknown'; depth += 1) {
        const runner = createRunner({
          cwd: current.cwd,
          timeoutMs: config.gitTimeoutMs,
          signal: exec?.signal,
        })
        const result = await runner(['config', '--get', `alias.${current.subcommand}`])
        if (exec?.signal?.aborted === true) return { error: 'cancelled' }
        if (!result?.ok) {
          if (result?.code === 1 && result?.timedOut !== true && result?.truncated !== true) {
            current = null
            break
          }
          return {
            error: result?.stderr?.trim() || result?.error || 'git config alias lookup failed',
          }
        }
        const expansion = String(result.stdout ?? '').trim()
        if (expansion.length === 0) {
          current = null
          break
        }
        const expanded = detectConfiguredGitAlias({
          expansion,
          args: current.args,
          cwd: current.cwd,
          platform: current.platform ?? process.platform,
          cwdUnresolvedReason: current.cwdUnresolvedReason,
          gitDirOverride: current.cwdUnresolvedReason === 'git-dir',
          aliasDepth: depth + 1,
        })
        if (expanded === null) {
          current = null
          break
        }
        if (current.cwdUnresolved === true && expanded.cwdUnresolved !== true) {
          expanded.cwdUnresolved = true
          expanded.cwdUnresolvedReason = current.cwdUnresolvedReason
        }
        current = expanded
      }
      if (current === null) continue
      if (current.kind === 'git-unknown') {
        return { error: `configured git alias for ${JSON.stringify(original.subcommand)} is too deep or unresolved` }
      }
      resolved.push(current)
    }
    return { operations: resolved }
  }

  /**
   * `tools/post-execute` observer: after a tracked persistent-shell call,
   * record where the shell now is; after DSH's reset/exit notice, discard the
   * state so the next call starts fresh at the session working directory.
   * A denial produced by this guard means the body never ran, so it must not
   * move the tracked directory.
   */
  async function postHandler(exec, result, next) {
    if (config.enabled === true) {
      try {
        observeShellResult(exec, result)
      } catch (error) {
        log(`shell-cwd.observe-failed message=${guardMessage(error)}`)
      }
    } else {
      const kind = trackedShellKind(exec)
      if (kind !== undefined && isPersistentShellCall(exec) && tracking.active === true && exec?.agent !== undefined) {
        // The guard was disabled while this command was in flight; its result
        // may have moved the PTY, so discard the pre-command baseline.
        setShellState(exec.agent, kind, { cwd: undefined, known: false, envDirty: true })
        log(`shell-cwd.invalidate tool=${kind} reason=guard-disabled-post`)
      }
    }
    const decision = await next()
    const notices = pendingNotices.get(exec)
    if (notices === undefined) return decision
    pendingNotices.delete(exec)
    if (decision?.kind !== 'accept' || notices.length === 0) return decision
    return {
      ...decision,
      additionalContexts: [
        ...(Array.isArray(decision.additionalContexts) ? decision.additionalContexts : []),
        ...notices.map(privacyNoticeMessage),
      ],
    }
  }

  function observeShellResult(exec, result) {
    const kind = trackedShellKind(exec)
    if (kind === undefined || !isPersistentShellCall(exec) || tracking.active !== true || exec?.agent === undefined) return
    if (result?.isError === true && result?.error?.info?.code === DENIAL_INFO.code) return
    const text = resultText(result)
    if (result?.isError === true) {
      // Argument validation throws before the PTY is touched; every other
      // failure may have run part of the command or reset the shell.
      if (/command must be a non-empty string|requires an owning agent/.test(text)) return
      const previous = shellStates.get(exec.agent)?.get(kind)
      setShellState(exec.agent, kind, { cwd: previous?.cwd, known: false, envDirty: previous?.envDirty === true })
      log(`shell-cwd.invalidate tool=${kind} reason=result-error`)
      return
    }
    if (isPersistentShellResetText(text)) {
      // Mark the next call as fresh; keeping a reset marker avoids mistaking
      // a terminal-registry row that has not been reaped yet for an old PTY.
      setShellState(exec.agent, kind, { cwd: undefined, known: false, reset: true, envDirty: false })
      log(`shell-cwd.reset tool=${kind}`)
      return
    }
    const base = callBases.get(exec)
    callBases.delete(exec)
    if (base === undefined) {
      setShellState(exec.agent, kind, { cwd: undefined, known: false })
      log(`shell-cwd.invalidate tool=${kind} reason=no-baseline`)
      return
    }
    const nextState = transitionShellCwd({
      command: commandTextFromArgs(exec.arguments),
      cwd: base.cwd,
      known: base.known === true,
      dialect: kind,
      platform: process.platform,
      envDirty: base.envDirty === true,
    })
    setShellState(exec.agent, kind, nextState)
    log(`shell-cwd.update tool=${kind} known=${nextState.known} cwd=${nextState.cwd ?? 'unknown'}`)
  }

  /** Run one operation check; returns a deny decision or undefined to continue. */
  async function checkOperation(operation, exec) {
    const action = operation.kind
    pruneSessions()
    try {
      if (exec?.agent === undefined) {
        log(`deny op=${action} reason=no-agent`)
        return denyDecision(buildDenyReason({ action, outcome: 'unavailable' }))
      }

      const runner = createRunner({
        cwd: operation.cwd,
        timeoutMs: config.gitTimeoutMs,
        signal: exec?.signal,
      })
      const root = await detectRepo(runner, operation.cwd)
      if (root === null) {
        if (operation.kind === 'sync') {
          // gh repo sync changes a remote repository from its upstream. Without
          // a local checkout we cannot map or inspect that remote content.
          if (config.unresolvedRepo === 'allow') {
            log(`skip op=sync reason=no-local-repo explicit-allow cwd=${operation.cwd}`)
            return undefined
          }
          log(`deny op=sync reason=sync-unverified cwd=${operation.cwd}`)
          return denyDecision(buildDenyReason({ action: 'sync', outcome: 'sync-unverified' }))
        }
        if (config.unresolvedRepo === 'allow') {
          log(`skip op=${action} reason=not-a-repo cwd=${operation.cwd}`)
          return undefined
        }
        const detail =
          operation.cwdUnresolved === true
            ? unresolvedDetail(operation.cwdUnresolvedReason)
            : `the working directory is not inside a git repository (${operation.cwd})`
        log(`deny op=${action} reason=repo-unresolved detail=${detail}`)
        return denyDecision(buildDenyReason({ action, outcome: 'repo-unresolved', detail }))
      }

      const whitelist = loadWhitelist(config.whitelistFile)
      if (whitelist.warning !== undefined) log(`whitelist.warning ${whitelist.warning}`)
      const sessionId = sessionIdOf(exec.agent)
      const scoped = effectiveApprovedIds({ config, root, sessionId, globalDocument: whitelist })
      for (const warning of scoped.warnings) log(`project-whitelist.warning ${warning}`)
      const approvedIds = scoped.ids

      return action === 'commit'
        ? await checkCommit({ operation, exec, runner, root, approvedIds, sessionId })
        : await checkPush({ operation, exec, runner, root, approvedIds, sessionId })
    } catch (error) {
      const message = guardMessage(error)
      log(`check.error op=${action} message=${message}`)
      return denyDecision(buildDenyReason({ action, outcome: 'scan-failed', detail: message }))
    }
  }

  /** Commit path: staged content + the message the command carries. */
  async function checkCommit({ operation, exec, runner, root, approvedIds, sessionId }) {
    const result = await scanCommit(runner, {
      op: operation,
      rules,
      config,
      readTextFile: readFile,
      readWorkingFile: readWorkFile,
    })
    if (result.error !== undefined) {
      log(`scan.error op=commit repo=${root} message=${guardMessage(result.error)}`)
      return denyDecision(
        buildDenyReason({ action: 'commit', outcome: 'scan-failed', detail: guardMessage(result.error) }),
      )
    }

    const deduped = dedupeFindings(result.findings)
    const { blocked, whitelisted } = splitWhitelisted(deduped, approvedIds)
    log(
      `scan op=commit repo=${root} findings=${blocked.length} whitelisted=${whitelisted.length} incomplete=${result.incomplete === true}`,
    )

    if (!needsApproval(blocked, result.incomplete, config)) return undefined
    if (blocked.length > 0) rememberPending(sessionId, blocked)

    const request = buildFindingsApproval({
      action: 'commit',
      repo: root,
      findings: blocked,
      whitelistedCount: whitelisted.length,
      incomplete: result.incomplete === true,
      whitelistOnApprove: config.whitelistOnApprove !== false,
      approvalScope: config.approvalScope,
      projectWhitelistFile: config.projectWhitelistFile,
      notes: result.notes,
      maxItems: config.maxApprovalItems,
    })
    const outcome = await requestApproval(exec, request)
    if (outcome !== 'allowed-once') {
      log(`deny op=commit repo=${root} answer=${outcome} findings=${blocked.length} incomplete=${result.incomplete === true}`)
      return denyDecision(
        buildDenyReason({
          action: 'commit',
          outcome: denyOutcome(outcome),
          count: blocked.length,
          incomplete: result.incomplete === true,
          approvalsDisabled: approvalsDisabledFor(exec),
        }),
      )
    }
    await rememberApproved({ blocked, root, sessionId })
    log(`allow op=commit repo=${root} approved=${blocked.length} scope=${config.approvalScope}`)
    return undefined
  }

  /** Push path: push plan, optional first-push full scan, approval, whitelist. */
  async function checkPush({ operation, exec, runner, root, approvedIds, sessionId }) {
    // A dry run uploads nothing; checking it would be pure friction.
    if (operation.flags?.dryRun === true) {
      log(`skip op=${operation.kind} repo=${root} reason=dry-run`)
      return undefined
    }
    let plan = await planPush(runner, { op: operation, config })
    if (plan.empty === true) {
      if (operation.kind !== 'sync') {
        log(`skip op=${operation.kind} repo=${root} reason=${plan.reason ?? 'empty'}`)
        return undefined
      }
      // gh repo sync does not upload a local refspec; even when the local plan
      // has no commits, the remote-side sync still needs an explicit decision.
      plan = {
        empty: false,
        mode: 'push',
        sync: true,
        broad: false,
        headRef: null,
        headSha: null,
        base: EMPTY_TREE,
        commits: [],
        commitCount: 0,
        incomplete: true,
        notes: ['sync-remote-state-unverified'],
        targetRemote: null,
        tagRefs: [],
        tagRanges: [],
      }
    }
    if (plan.error !== undefined) {
      if (operation.kind === 'sync') {
        log(`scan.warn op=sync repo=${root} local-plan-failed message=${guardMessage(plan.error)}`)
        plan = {
          empty: false,
          mode: 'push',
          sync: true,
          broad: false,
          headRef: null,
          headSha: null,
          base: EMPTY_TREE,
          commits: [],
          commitCount: 0,
          incomplete: true,
          notes: ['sync-remote-state-unverified', 'sync-local-plan-failed'],
          targetRemote: null,
          tagRefs: [],
          tagRanges: [],
        }
      } else {
        log(`scan.error op=push repo=${root} message=${guardMessage(plan.error)}`)
        return denyDecision(
          buildDenyReason({ action: operation.kind, outcome: 'scan-failed', detail: guardMessage(plan.error) }),
        )
      }
    }
    if (operation.kind === 'sync' && plan.incomplete !== true) {
      plan = {
        ...plan,
        incomplete: true,
        notes: [...new Set([...(plan.notes ?? []), 'sync-remote-state-unverified'])],
      }
    }

    let fullScan = false
    const repoState = loadRepoState(config.repoStateFile)
    if (repoState.warning !== undefined) log(`repo-state.warning ${repoState.warning}`)
    if (operation.kind !== 'sync' && !isInitialized(repoState, root)) {
      const choice = await chooseFirstPushScan(exec, root)
      if (choice.blocked === true) {
        log(`deny op=${operation.kind} repo=${root} reason=first-push-unresolved answer=${choice.outcome}`)
        return denyDecision(
          buildDenyReason({
            action: operation.kind,
            outcome: 'first-push-unresolved',
            detail: choice.outcome,
            approvalsDisabled: approvalsDisabledFor(exec),
          }),
        )
      }
      fullScan = choice.fullScan
      if (typeof choice.notice === 'string' && choice.notice.length > 0) {
        const existing = pendingNotices.get(exec) ?? []
        existing.push(choice.notice)
        pendingNotices.set(exec, existing)
      }
      if (choice.answered === true) {
        try {
          await markInitialized(config.repoStateFile, {
            root,
            mode: fullScan ? 'full' : 'diff',
            now: clock().toISOString(),
          })
        } catch (error) {
          log(`repo-state.write-failed repo=${root} message=${guardMessage(error)}`)
        }
      }
    }

    const result = await scanPush(runner, { plan, rules, config })
    if (result.error !== undefined) {
      log(`scan.error op=push repo=${root} message=${guardMessage(result.error)}`)
      return denyDecision(
        buildDenyReason({ action: operation.kind, outcome: 'scan-failed', detail: guardMessage(result.error) }),
      )
    }

    let findings = result.findings
    let incomplete = result.incomplete === true
    const notes = [...(result.notes ?? [])]
    if (fullScan) {
      const full = await scanFullRepo(runner, {
        rules,
        config,
        cwd: root,
        readBlobs: readBlobBatch,
        signal: exec?.signal,
      })
      if (full.error !== undefined) {
        log(`scan.error op=full-scan repo=${root} message=${guardMessage(full.error)}`)
        return denyDecision(
          buildDenyReason({ action: operation.kind, outcome: 'scan-failed', detail: guardMessage(full.error) }),
        )
      }
      findings = [...findings, ...full.findings]
      incomplete = incomplete || full.incomplete === true
      notes.push(...(full.notes ?? []))
      log(`scan op=full-scan repo=${root} files=${full.filesScanned ?? 0} findings=${full.findings.length}`)
    }

    const deduped = dedupeFindings(findings)
    const { blocked, whitelisted } = splitWhitelisted(deduped, approvedIds)
    log(
      `scan op=push repo=${root} commits=${plan.commitCount ?? 0} findings=${blocked.length} whitelisted=${whitelisted.length} incomplete=${incomplete}`,
    )

    if (!needsApproval(blocked, incomplete, config)) return undefined
    if (blocked.length > 0) rememberPending(sessionId, blocked)

    const request = buildFindingsApproval({
      action: operation.kind,
      repo: root,
      findings: blocked,
      whitelistedCount: whitelisted.length,
      incomplete,
      whitelistOnApprove: config.whitelistOnApprove !== false,
      approvalScope: config.approvalScope,
      projectWhitelistFile: config.projectWhitelistFile,
      notes,
      maxItems: config.maxApprovalItems,
    })
    const outcome = await requestApproval(exec, request)
    if (outcome !== 'allowed-once') {
      log(`deny op=push repo=${root} answer=${outcome} findings=${blocked.length} incomplete=${incomplete}`)
      return denyDecision(
        buildDenyReason({
          action: operation.kind,
          outcome: denyOutcome(outcome),
          count: blocked.length,
          incomplete,
          approvalsDisabled: approvalsDisabledFor(exec),
        }),
      )
    }
    await rememberApproved({ blocked, root, sessionId })
    log(`allow op=push repo=${root} approved=${blocked.length} scope=${config.approvalScope}`)
    return undefined
  }

  /**
   * First push in a repository: ask whether to scan the whole tracked tree.
   *
   * `answered` is false when the approval channel could not deliver a decision
   * (unavailable / error / cancelled); such a repository is not remembered, so
   * the next push asks again instead of silently degrading to diff-only mode.
   */
  async function chooseFirstPushScan(exec, root) {
    if (config.fullScanOnFirstPush === 'always') {
      log(`first-push repo=${root} full-scan=true mode=always`)
      return { fullScan: true, answered: true }
    }
    if (config.fullScanOnFirstPush === 'never') {
      log(`first-push repo=${root} full-scan=false mode=never`)
      return { fullScan: false, answered: true }
    }
    // DSH rejects every ask under `approval: never` before an answerer sees it.
    // That is "no prompt is possible", not "the user declined the full scan", so
    // the guard must not persist a downgrade: it scans this push's diff and asks
    // again once the policy allows prompting.
    if (effectiveApprovalPolicy(ctx, exec?.agent?.session) === 'never') {
      log(`first-push repo=${root} full-scan=false answer=never policy=never`)
      return {
        fullScan: false,
        answered: false,
        notice:
          `Privacy guard first-push notice for ${root}: the full-repository scan was skipped because ` +
          'approval policy is "never". This push was checked against the pushed commits only; ' +
          'set fullScanOnFirstPush=always to scan every tracked file without prompting.',
      }
    }
    const outcome = await requestApproval(exec, buildFullScanQuestion(root))
    const fullScan = outcome === 'allowed-once'
    const answered = outcome === 'allowed-once' || outcome === 'rejected'
    if (!answered) {
      log(`first-push repo=${root} full-scan=false answer=${outcome} blocked=true`)
      return { fullScan: false, answered: false, blocked: true, outcome }
    }
    log(`first-push repo=${root} full-scan=${fullScan} answer=${outcome} answered=${answered}`)
    return { fullScan, answered }
  }

  /**
   * Whether this session cannot prompt at all (`approval: never`).
   *
   * Denials then explain that the panel cannot lift the block instead of
   * pointing the model at an approval that will never appear.
   */
  function approvalsDisabledFor(exec) {
    return effectiveApprovalPolicy(ctx, exec?.agent?.session) === 'never'
  }

  /** Ask the approval seam for one decision. */
  async function requestApproval(exec, request) {
    let approval
    try {
      approval = ctx.get?.('approval')
    } catch {
      approval = undefined
    }
    if (approval === undefined || typeof approval.request !== 'function') return 'unavailable'
    try {
      const outcome = await approval.request({
        agent: exec.agent,
        toolName: exec.name,
        callId: exec.callId,
        reason: request.reason,
        displayReason: request.displayReason,
        signal: exec.signal,
      })
      return typeof outcome === 'string' ? outcome : 'unavailable'
    } catch (error) {
      log(`approval.error message=${guardMessage(error)}`)
      return 'error'
    }
  }

  /** Remember approved findings in the configured scope; failures are logged, not fatal. */
  async function rememberApproved({ blocked, root, sessionId }) {
    if (config.whitelistOnApprove !== true || blocked.length === 0) return
    try {
      if (config.approvalScope === 'session') {
        if (sessionId === null) {
          log('session-whitelist.skip reason=no-session-id')
          return
        }
        const result = addSessionEntries(sessionId, blocked)
        log(`session-whitelist.add count=${result.added} total=${result.total}`)
        return
      }
      if (config.approvalScope === 'project') {
        const result = await addProjectApproved(root, config, blocked)
        if (result.error !== undefined) {
          log(`project-whitelist.skip reason=${result.error}`)
          return
        }
        log(`project-whitelist.add count=${result.added} updated=${result.updated} total=${result.total} file=${result.file}`)
        return
      }
      const result = await addApproved(config.whitelistFile, blocked)
      log(`whitelist.add count=${result.added} total=${result.total}`)
    } catch (error) {
      log(`whitelist.write-failed message=${guardMessage(error)}`)
    }
  }

  return { handler, postHandler }
}

/** Model-facing detail for an unresolved repository location. */
function unresolvedDetail(reason) {
  switch (reason) {
    case 'shell-cwd-unknown':
      return 'the persistent shell current directory is not known'
    case 'drive-relative':
      return 'the working directory is a drive-relative Windows path'
    case 'git-dir':
      return 'GIT_DIR / --git-dir / --work-tree overrides the repository location'
    case 'git-env':
      return 'GIT_DIR / GIT_WORK_TREE in the command environment overrides the repository location'
    case 'shell-control-flow':
      return 'the command changes directory inside grouping, control flow or a pipeline, so the repository location is conditional'
    default:
      return 'the working directory uses an unresolved shell variable or expansion'
  }
}

/** Flatten a tool result's model-facing text for reset detection only. */
function resultText(result) {
  const blocks = result?.content
  if (Array.isArray(blocks)) {
    const text = blocks
      .map(block => (block !== null && typeof block === 'object' && block.type === 'text' && typeof block.text === 'string' ? block.text : ''))
      .join('\n')
    if (text.length > 0) return text
  }
  return typeof result?.value === 'string' ? result.value : ''
}

/** Approval required when anything is blocked, or when an incomplete scan must be confirmed. */
function needsApproval(blocked, incomplete, config) {
  return blocked.length > 0 || (incomplete === true && config.requireApprovalOnIncompleteScan === true)
}

/**
 * Whether one call runs in a shell whose current directory the guard cannot
 * observe.
 *
 * DSH 0.3 registers `bash` and `pwsh` as persistent sessions (the PTY keeps its
 * own directory) and advertises that in the tool definition description; older
 * hosts exposed dedicated `*_persistent` / `terminal_send` tools instead. Both
 * spellings stay recognised so a plugin update does not weaken an older host.
 *
 * @param {{name?:string,definition?:{description?:string}}} exec - tool execution view.
 * @returns {boolean}
 */
export function isPersistentShellCall(exec) {
  const toolName = String(exec?.name ?? '').toLowerCase()
  if (PERSISTENT_SHELL_TOOLS.has(toolName)) return true
  if (!SHELL_TOOL_NAMES.has(toolName)) return false
  const definition = exec?.definition
  // DSH rc.5 makes the description user-configurable, so a parameter schema is
  // the stronger signal: persistent pwsh/bash expose only `command`, while the
  // one-shot tools also accept timeoutMs/workdir/etc. Only fall back to the
  // description when no usable schema is available (older hosts/tests).
  const properties = definition?.parameters?.properties
  if (properties !== null && typeof properties === 'object' && !Array.isArray(properties)) {
    const keys = Object.keys(properties)
    return keys.length === 1 && keys[0] === 'command'
  }
  const description = definition?.description
  return typeof description === 'string' && description.toLowerCase().includes('persistent')
}

/**
 * The session's effective approval policy.
 *
 * Reads the session override first, then the deployment default the approval
 * service advertises (`ApprovalService.config.policy`), and falls back to `ask`
 * — the DSH default — when the service is absent or unreadable. DSH only offers
 * `ask` and `never`; anything else is treated as `ask`.
 *
 * @param {any} ctx - plugin context.
 * @param {any} session - the Agent's session, when the call has one.
 * @returns {'ask'|'never'}
 */
export function effectiveApprovalPolicy(ctx, session) {
  try {
    const approval = typeof ctx?.get === 'function' ? ctx.get('approval') : undefined
    if (approval === undefined || approval === null) return 'ask'
    if (typeof approval.overrideOf === 'function') {
      const override = approval.overrideOf(session)
      if (override === 'never' || override === 'ask') return override
    }
    const configured = approval.config?.policy
    if (configured === 'never' || configured === 'ask') return configured
  } catch {
    /* an unreadable approval service keeps the interactive default */
  }
  return 'ask'
}

/**
 * One `tools/pre-execute` denial.
 *
 * `reason` is the model-facing text; `info` is the structured error identity the
 * tool registry records beside it. Keeping both means the model reads an
 * actionable sentence while the session log, the UI, and downstream policy see a
 * stable `PrivacyGuardError` / `PRIVACY_GUARD_BLOCKED`.
 *
 * @param {string} reason - model-facing denial text.
 * @returns {{kind:'deny',reason:string,info:{name:string,code:string}}}
 */
function denyDecision(reason) {
  return { kind: 'deny', reason, info: { ...DENIAL_INFO } }
}

/** Map an approval outcome to the denial vocabulary. */
function denyOutcome(outcome) {
  if (outcome === 'rejected') return 'rejected'
  if (outcome === 'cancelled') return 'cancelled'
  if (outcome === 'error') return 'scan-failed'
  return 'unavailable'
}

/**
 * Minimal fail-closed listener used when the full guard cannot initialize.
 * Recognised commit/push/sync calls are denied; everything else passes.
 *
 * @param {{ctx:any,log?:(line:string)=>void}} options
 * @returns {(exec:object,next:Function)=>Promise<any>}
 */
export function createFallbackGuard({ ctx, log = () => {} } = {}) {
  return async function fallbackHandler(exec, next) {
    let operations
    try {
      operations = detectOperations({
        tool: exec?.name,
        args: exec?.arguments,
        sessionCwd: resolveSessionCwd(ctx, exec?.agent?.session),
      })
    } catch (error) {
      if (looksGitRelated(exec)) {
        log(`deny reason=init-failed-detect-error message=${guardMessage(error)}`)
        return denyDecision(
          'push-privacy-guard failed to initialize and could not classify this Git command; commit/push denied for safety. Check the plugin log and configuration.',
        )
      }
      return next()
    }
    const selected = operations.filter(operation =>
      operation.kind === 'commit' ||
      operation.kind === 'push' ||
      operation.kind === 'sync' ||
      operation.kind === 'git-unknown' ||
      operation.kind === 'shell-alias',
    )
    if (selected.length === 0) return next()
    log(`deny op=${selected[0].kind} reason=init-failed`)
    return denyDecision(
      'push-privacy-guard failed to initialize; commit/push denied for safety. Check the plugin log and configuration.',
    )
  }
}

/** Whether a shell call's text mentions git or gh and needs fail-closed handling on errors. */
function looksGitRelated(exec) {
  try {
    const text = commandTextFromArgs(exec?.arguments)
    return typeof text === 'string' && /\b(?:git|gh)(?:\.exe)?\b/i.test(text)
  } catch {
    // A malformed arguments object is exactly when fail-closed matters most.
    return true
  }
}

/** A plugin-sourced user message for post-execute additional context. */
function privacyNoticeMessage(text) {
  return {
    id: randomUUID(),
    role: 'user',
    content: [{ type: 'text', text: String(text) }],
    source: { kind: 'push-privacy-guard' },
  }
}

/** Current session working directory (mutable cwd first, header fallback). */
export function resolveSessionCwd(ctx, session) {
  if (session === undefined || session === null) return undefined
  try {
    const workingDirectory = ctx.get?.('workingDirectory')
    if (workingDirectory !== undefined && typeof workingDirectory.get === 'function') {
      const cwd = workingDirectory.get(session)
      if (typeof cwd === 'string' && cwd.length > 0) return cwd
    }
  } catch {
    /* fall back to the session header */
  }
  const cwd = session.header?.cwd
  return typeof cwd === 'string' && cwd.length > 0 ? cwd : undefined
}

/** Default bounded commit-message file reader (over-sized files fail the scan). */
async function defaultReadTextFile(file) {
  const stat = await fs.stat(file)
  if (stat.size > MAX_MESSAGE_FILE_BYTES) throw new Error('commit message file too large to verify')
  return fs.readFile(file, 'utf8')
}

/** Default bounded untracked-file reader (used by the add+commit path). */
async function defaultReadWorkingFile(file, maxBytes) {
  const stat = await fs.stat(file)
  if (Number.isFinite(maxBytes) && stat.size > maxBytes) return null
  if (!stat.isFile()) return null
  return fs.readFile(file)
}

/** One-line log-safe rendering of an error message. */
function guardMessage(error) {
  const message = error instanceof Error ? error.message : String(error ?? '')
  return message.replace(/[\r\n\u0000-\u001f\u007f]+/g, ' ').slice(0, 300)
}
