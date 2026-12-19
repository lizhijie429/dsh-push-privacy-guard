/**
 * Install-independent location for this plugin's mutable state.
 *
 * The whitelist, the repository-initialization markers and the debug log are
 * user data. An npm-installed bundle lives inside the profile's `node_modules`,
 * and the package manager replaces that directory on every update, so this
 * state must live outside the package: `$DSH_HOME/push-privacy-guard`, which
 * resolves to `~/.dsh/push-privacy-guard` by default, exactly like the rest of
 * DSH's per-user data.
 *
 * The plugin is published to npm as a zero-dependency package, so it mirrors
 * DSH's two documented rules here (`$DSH_HOME` wins over `~/.dsh`; a blank
 * override counts as unset) instead of importing `@deepseek-ai/dsh-home-paths`.
 *
 * @module dsh-push-privacy-guard/state-dir
 */

import { homedir } from 'node:os'
import { join, resolve } from 'node:path'

/** Directory this plugin owns under the DeepSeek Harness home. */
export const STATE_DIR_NAME = 'push-privacy-guard'

/** Expand the `~` prefixes DSH accepts for a configured home. */
function expandHome(value) {
  if (value === '~') return homedir()
  if (value.startsWith('~/') || value.startsWith('~\\')) return join(homedir(), value.slice(2))
  return value
}

/**
 * Resolve the directory that holds the whitelist, repository state and log.
 *
 * Precedence mirrors DSH: `$DSH_HOME` (non-blank) wins, then `~/.dsh`. The
 * result is absolute, so nothing resolves against the Host process's working
 * directory.
 *
 * @param {Record<string, string | undefined>} [env] - environment to read.
 * @returns {string} absolute state directory (not created here).
 */
export function resolveStateDir(env = process.env) {
  const configured = typeof env?.DSH_HOME === 'string' ? env.DSH_HOME.trim() : ''
  const home = configured !== '' ? resolve(expandHome(configured)) : join(homedir(), '.dsh')
  return join(home, STATE_DIR_NAME)
}
