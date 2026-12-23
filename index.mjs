/**
 * dsh-push-privacy-guard — a DSH Host plugin that privacy-checks `git commit`
 * and `git push` (plus `gh repo sync`) before anything leaves the machine.
 *
 * Extension points:
 *   - `tools/pre-execute` (async waterfall): detects the operation, scans the
 *     content that would enter git, and either continues or returns a denial;
 *   - `ctx.approval.request()`: shows a one-time approval in the Harness UI;
 *   - `ctx.commands.register()` (optional): `/privacy-guard` management, which
 *     is user-only and never becomes a model message.
 *
 * Design notes:
 *   - zero runtime dependencies (node built-ins only), installed as an npm
 *     bundle; mutable state lives in the user-level state directory so a
 *     package update never resets the whitelist;
 *   - fail-closed for recognised commit/push commands: a scan error blocks the
 *     command rather than risking an upload;
 *   - the raw matched value never reaches the model, the approval reason, the
 *     whitelist file, or the log.
 *
 * @module dsh-push-privacy-guard
 */

import { executePrivacyCommand } from './lib/commands.mjs'
import { normalizeConfig } from './lib/config.mjs'
import { createGitRunner } from './lib/git.mjs'
import { createFallbackGuard, createGuard, resolveSessionCwd } from './lib/guard.mjs'
import { createLog } from './lib/log.mjs'
import { compileRules } from './lib/rules.mjs'
import { sessionIdOf } from './lib/scopes.mjs'
import { resolveStateDir } from './lib/state-dir.mjs'
import { registerPrivacyTool } from './lib/tool.mjs'
import { registerSettingsWeb } from './lib/settings-api.mjs'

/** Cordis plugin name. */
export const name = 'push-privacy-guard'

/** Loader-enforced config schema; the DSH settings form derives its fields from it. */
export { Config } from './lib/schema.mjs'

/** The tool registry is required; `commands` is used opportunistically. */
export const inject = ['tools']

/**
 * Mount the guard and its management command.
 *
 * @param {any} ctx - Cordis context of the profile/host plugin tree.
 * @param {unknown} rawConfig - the `config:` block of the loader entry.
 */
export function apply(ctx, rawConfig) {
  let log = () => {}
  let guardReady = false
  let fallbackReady = false
  // The whitelist, repository markers and debug log are user data: keep them
  // under the DSH home so updating the package never resets them.
  const stateDir = resolveStateDir()
  try {
    const config = normalizeConfig(rawConfig, stateDir)
    log = createLog(config.logFile)
    const warn = message => {
      log(`config.warning ${message}`)
      try {
        ctx.logger?.warn?.(`[push-privacy-guard] ${message}`)
      } catch {
        /* host logger is optional */
      }
    }
    for (const message of config.warnings) warn(message)

    // Keep one mutable matcher array: disableRules/extraRules are live fields,
    // so the existing guard (which captured this array) must see rule updates
    // without a remount.
    const rules = []
    rules.push(...compileRules(config))
    // The guard and auxiliary services receive a stable forwarding logger. The
    // concrete sink is replaced when a volatile logFile update arrives.
    const logLine = line => log(line)
    // Tracking becomes active only after the post-execute observer is really
    // registered. Without it, the pre-execute guard must treat every persistent
    // shell directory as unknown rather than relying on stale state.
    const shellTracking = { active: false }
    const guard = createGuard({ ctx, config, rules, log: logLine, shellTracking })

    // The loader commits `.volatile()` config changes into the running entry
    // without remounting; refresh the normalized snapshot in place so the
    // running guard and commands see the new switches immediately.
    const reloadVolatileConfig = () => {
      try {
        const next = normalizeConfig(rawConfig, stateDir)
        const previousLogFile = config.logFile
        Object.assign(config, next)
        rules.splice(0, rules.length, ...compileRules(config))
        if (config.logFile !== previousLogFile) log = createLog(config.logFile)
        for (const message of next.warnings) warn(message)
        log(
          `config.volatile-update enabled=${config.enabled} commit=${config.interceptCommit} push=${config.interceptPush} fullScan=${config.fullScanOnFirstPush}`,
        )
      } catch (error) {
        log(`config.volatile-update-failed ${safeMessage(error)}`)
      }
    }
    if (typeof ctx.on === 'function') {
      const registerVolatileConfig = () => {
        const off = ctx.on('loader/volatile-update', reloadVolatileConfig)
        return () => {
          try {
            off?.()
          } catch {
            /* disposal is best effort */
          }
        }
      }
      if (typeof ctx.effect === 'function') {
        ctx.effect(registerVolatileConfig, 'push-privacy-guard: volatile config')
      } else {
        registerVolatileConfig()
      }
    }

    const registerGuard = () => {
      const offPre = ctx.on('tools/pre-execute', guard.handler, { prepend: true })
      let offPost
      try {
        offPost = ctx.on('tools/post-execute', guard.postHandler, { prepend: true })
        shellTracking.active = true
        log('post-execute.registered')
      } catch (error) {
        shellTracking.active = false
        log(`post-execute.register-failed ${safeMessage(error)}`)
      }
      guardReady = true
      log('pre-execute.registered')
      return () => {
        shellTracking.active = false
        try {
          offPre?.()
          offPost?.()
        } catch {
          /* disposal is best effort */
        }
      }
    }
    if (typeof ctx.effect === 'function') {
      ctx.effect(registerGuard, 'push-privacy-guard: pre-execute')
    } else {
      const off = registerGuard()
      if (typeof ctx.on === 'function') ctx.on('dispose', off)
    }

    registerCommands(ctx, config, logLine)

    const registerTool = () => {
      try {
        return registerPrivacyTool(ctx, { config, log: logLine })
      } catch (error) {
        log(`tool.register-failed ${safeMessage(error)}`)
        return () => {}
      }
    }
    if (typeof ctx.effect === 'function') {
      ctx.effect(registerTool, 'push-privacy-guard: privacy_guard tool')
    } else {
      registerTool()
    }

    registerSettingsWeb(ctx, { config, rules, log: logLine })

    if (typeof ctx.effect === 'function') {
      ctx.effect(() => () => log('plugin.disposed'), 'push-privacy-guard: lifecycle')
    }

    log(`plugin.mounted pid=${process.pid} rules=${rules.length}`)
  } catch (error) {
    log(`plugin.error ${safeMessage(error)}`)
    // If the core guard never registered, keep the privacy promise instead of
    // silently disabling it: deny recognised commit/push/sync calls. Optional
    // features failing after the guard is live do not trigger this fallback.
    if (guardReady !== true && ctx && typeof ctx.on === 'function' && configDisabled(rawConfig) !== true) {
      try {
        const fallback = createFallbackGuard({ ctx, log })
        const registerFallback = () => {
          const off = ctx.on('tools/pre-execute', fallback, { prepend: true })
          fallbackReady = true
          log('pre-execute.fallback.registered')
          return () => {
            try {
              off?.()
            } catch {
              /* disposal is best effort */
            }
          }
        }
        if (typeof ctx.effect === 'function') {
          ctx.effect(registerFallback, 'push-privacy-guard: fallback guard')
        } else {
          const off = registerFallback()
          if (typeof ctx.on === 'function') ctx.on('dispose', off)
        }
      } catch (fallbackError) {
        log(`fallback.register-failed ${safeMessage(fallbackError)}`)
      }
    }
    try {
      const state = guardReady ? 'core guard active; optional feature failed' : fallbackReady ? 'fallback guard active' : 'disabled'
      // Surface a mount failure instead of silently disabling the guard.
      ctx.logger?.warn?.(`push-privacy-guard failed to initialize (${state}): ${safeMessage(error)}`)
    } catch {
      /* host logger is optional */
    }
  }
}

/** Whether the raw loader config explicitly disables the plugin. */
function configDisabled(raw) {
  try {
    const enabled = raw?.enabled
    if (enabled === false) return true
    if (enabled !== null && typeof enabled === 'object' && typeof enabled.get === 'function') {
      return enabled.get() === false
    }
  } catch {
    /* invalid volatile value: fail closed */
  }
  return false
}

/** Register `/privacy-guard` when the profile composes the command runtime. */
function registerCommands(ctx, config, log) {
  if (typeof ctx.inject !== 'function') return
  try {
    ctx.inject(['commands'], commandCtx => {
      try {
        commandCtx.commands.register({
          name: 'privacy-guard',
          description: 'Inspect or manage the commit/push privacy whitelist',
          input: {
            hint: '[list|remove <id>|clear confirm|status|repos|reset <path|all>|scan|help]',
          },
          handler: ({ agent, rawInput }) =>
            executePrivacyCommand(rawInput, {
              config,
              cwd: resolveSessionCwd(ctx, agent?.session),
              sessionId: sessionIdOf(agent),
              createRunner: options => createGitRunner({ cwd: options?.cwd, timeoutMs: config.gitTimeoutMs }),
            }),
        })
        log('commands.registered name=privacy-guard')
      } catch (error) {
        log(`commands.register-failed ${safeMessage(error)}`)
      }
    })
  } catch (error) {
    log(`commands.inject-failed ${safeMessage(error)}`)
  }
}

/** One-line log-safe rendering. */
function safeMessage(error) {
  const message = error instanceof Error ? error.message : String(error ?? '')
  return message.replace(/[\r\n\u0000-\u001f\u007f]+/g, ' ').slice(0, 300)
}
