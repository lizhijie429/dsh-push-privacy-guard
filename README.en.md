# dsh-push-privacy-guard

[![npm](https://img.shields.io/npm/v/dsh-push-privacy-guard.svg)](https://www.npmjs.com/package/dsh-push-privacy-guard)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![DSH](https://img.shields.io/badge/DSH-%E2%89%A50.2.2--rc.1-6f42c1)](https://github.com/deepseek-ai/deepseek-harness)
[![Plugin Market](https://img.shields.io/badge/DSH%20Plugin%20Market-index-brightgreen)](https://github.com/lizhijie429/dsh-push-privacy-guard/blob/main/market/index.json)

[简体中文](README.md) | English

## Introduction

A DSH (DeepSeek Harness) Host plugin that checks what is about to enter git **before** an Agent runs `git commit`, `git push` (or `gh repo sync`). When it finds local absolute paths, user information, API keys, private keys or connection strings, it asks for one-time user approval through the native DSH approval UI. A rejection blocks the command; an approval lets it through and records the decision in a **manageable whitelist**.

> Positioning: a **content-leak guard**, not a security boundary. It only covers the DSH tool layer (`pwsh` / `bash` one-shot commands and PTC-internal bash calls); commits/pushes sent to a persistent terminal (`terminal_send`) are denied by default; manual terminal pushes, pushes initiated inside scripts, and leak patterns outside the rule set are not covered.

Core capabilities:

- **Pre-commit check**: scans the index, `commit -a` / pathspec / `git add` combinations and untracked files, plus `-m` / `-F` / `--trailer` commit messages.
- **Pre-push check**: computes, read-only, what a push would upload (`git -C`, multiple/wildcard refspecs, `--force`, `--all`, `--mirror`, `--delete`, `gh repo sync`), scans commit by commit and also checks pushed messages and tag messages.
- **First-push full scan**: asks once whether to scan all tracked files in `HEAD`; content ignored by `.gitignore` is naturally excluded.
- **Three whitelist scopes**: global `~/.dsh/push-privacy-guard/whitelist.json`, repository project whitelist `.dsh/privacy-guard-whitelist.json` (project overrides global; `allowed:false` revokes), and in-memory session-only approvals. The whitelist stores masked values and identity hashes only, never plaintext.
- **Four management surfaces**: DSH approval panel, `/privacy-guard` slash command, conversation-facing `privacy_guard` tool, and the graphical Settings section in the Web/desktop client (a React component that follows DSH's light/dark theme and UI language).
- **Fail closed**: once a commit/push is recognised, scan errors, timeouts, failed git queries and unavailable approval all block the command; an unlocatable repository is denied by default, and a failed initialization installs a minimal fallback that denies commit/push (unless `enabled:false` is explicit).
- **Native DSH configuration**: exports a Cordis `Config` (Schemastery); switches, modes, limits and paths are `.volatile()` and apply live from the settings page. Zero runtime dependencies (Node `node:*` built-ins only; Schemastery is vendored under the MIT license).

How it works:

```text
tool call (pwsh / bash / terminal_send / PTC-internal bash)
  └─ tools/pre-execute (this plugin, async, prepend)
       ├─ lib/detect.mjs     parse the command: git commit / git push / gh repo sync; workdir, cd, git -C
       ├─ lib/scan.mjs       read-only git: index / push range / tracked files / commit messages
       ├─ lib/rules.mjs      rule matching, placeholder filtering, masking, stable identity
       ├─ lib/scopes.mjs     global/project/session whitelists and project-path safety
       ├─ lib/whitelist.mjs  global whitelist (masked values only)
       └─ ctx.approval.request() → user allows / rejects
  └─ allow → run the tool; deny → return {kind:'deny', reason}
```

Every git invocation is a read-only subcommand (`rev-parse` / `rev-list` / `diff` / `log` / `for-each-ref` / `ls-tree` / `cat-file` / `remote`); it never modifies the repository, index or remote. The full scan streams all blobs through one `git cat-file --batch` process.

Built-in rules (V1):

| Rule | Description | Severity |
| --- | --- | --- |
| `private-key-block` | `-----BEGIN … PRIVATE KEY-----` / PGP private key block | high |
| `aws-access-key` | `AKIA` / `ASIA` + 16 chars | high |
| `github-token` | `ghp_` / `gho_` / `ghu_` / `ghs_` / `ghr_` | high |
| `github-fine-grained-token` | `github_pat_…` | high |
| `gitlab-token` | `glpat-` / `gldt-` / `glrt-` | high |
| `npm-token` | `npm_…` | high |
| `openai-key` | `sk-` / `sk-proj-` long strings | high |
| `slack-token` | `xox[baprs]-…` | high |
| `google-api-key` | `AIza` + 35 chars | high |
| `jwt` | three-part JWT | high |
| `bearer-token` | `Bearer <token>` | high |
| `assigned-secret` | `password/secret/token/api_key/... = value` | high |
| `assigned-secret-zh` | Chinese `密码/密钥/令牌/凭证` labels | high |
| `connection-string` | mongodb/mysql/postgres/redis/amqp/jdbc URI | high |
| `local-abs-path-win` | Windows absolute path (`C:\Users\…`) | medium |
| `local-abs-path-unc` | UNC share path (leading double backslashes) | medium |
| `local-home-path-posix` | `/Users/…`, `/home/…` | medium |
| `ssh-home-path` | `~/.ssh/<file>`, `$HOME/.ssh/<file>`, `%USERPROFILE%\.ssh\<file>` | medium |
| `email` | email addresses (example / noreply / `git@github.com` placeholders filtered) | medium |
| `cn-mobile` | mainland-China mobile numbers | medium |
| `cn-id-card` | 18-digit Chinese ID card (checksum must pass) | high |
| `internal-url` | intranet IPs / `.local`, `.internal`, `.corp` addresses | medium |

Placeholders (`${…}`, `{{…}}`, `<…>`, `your_*`, `changeme`, `process.env.*`, example domains, …) are not reported. `ignorePaths` ignores lock files, `*.min.js`, `*.map`, `node_modules`, `dist`, `build` etc. by default.

## Installation

> **The npm package is the only supported source.** The package ships its own `dsh.bundle.patch` (`cordis.patch.yml`, row id `push-privacy-guard`), so no profile patch is needed. Do **not** `insert` the plugin directory by absolute path: once the npm bundle is installed too, the leftover row with the same id shadows the bundle row, and every update fails at the enable step (see “Migrating from the old install methods”).

### Plugins page / plugin market (recommended)

- **Desktop app**: **Plugins → Add plugin**, enter `dsh-push-privacy-guard`; use the row's **Update** button for later versions.
- **Plugin market**: **Plugins → Experimental plugins → More → enable “Custom plugin market”**, then add the unified index under **Plugins → Discover → Index sources** (recommended — one source lists all three plugins of this author):

  ```text
  https://lizhijie429.github.io/dsh-plugins/index.json
  ```

  To see only this plugin, the single-plugin index still works: `https://raw.githubusercontent.com/lizhijie429/dsh-push-privacy-guard/main/market/index.json`. Search for “Push Privacy Guard” and install.

### CLI (web / headless / custom profiles)

```powershell
dsh plugin --profile web add dsh-push-privacy-guard
```

Pin a version with `dsh-push-privacy-guard@<version>`. Then enable the `Push Privacy Guard` bundle on the Plugins page and restart DSH if the Host code or client bundle does not apply.

### Verify the install

The Plugins page should list `Push Privacy Guard`; after a restart, **Settings → Privacy check** opens the settings section. `plugin.mounted` and `settings-web.registered` in the log mean the Host loaded it. The default log lives in the user-level state directory: `~/.dsh/push-privacy-guard/push-privacy-guard.log` (`$DSH_HOME` moves the root).

### Migrating from the old install methods (read this if an update fails)

Versions up to 0.4.4 documented two additional install methods: **Git source** and **absolute path**. If either was used:

- the profile patch still carries an old `insert` row with `id: push-privacy-guard` (absolute path), composed after the bundle layer;
- once the local directory is moved or deleted, or an npm update replaces the package directory, the `index.mjs` that row names no longer exists, so the update fails at the enable step and the rollback reinstall fails too;
- a dependency installed from the Git source should be replaced by the npm package: `dsh plugin --profile <p> remove dsh-push-privacy-guard`, then `add dsh-push-privacy-guard`.

Fix: delete the whole absolute-path `- insert:` block (keep the configuration by converting it to a `- id: push-privacy-guard` + `config` override), then install or update from the Plugins page or npm. Self-check: the row's module name must be `dsh-push-privacy-guard`; if it shows `file:///...`, a stale row is still there.

**Data migration**: the old whitelist, repository markers and log live under `<plugin dir>/state/` and are **not** migrated automatically. If the files still exist, copy them to:

- `~/.dsh/push-privacy-guard/whitelist.json`
- `~/.dsh/push-privacy-guard/repos.json`
- `~/.dsh/push-privacy-guard/push-privacy-guard.log` (optional)

Otherwise the whitelist starts empty and sensitive items are asked about once more.

### Local development (debug only, never written into a profile)

Use a one-off `--patch` pointing at the repository checkout, or add a `file:` dependency to a throwaway test profile. **Never** save an absolute-path row into a real profile's `cordis.patch.yml`; production installs come from npm.

## DSH compatibility

| DSH version | Status | Notes |
| --- | --- | --- |
| `0.3.0-rc.4` | Verified | Current release; loaded in a real desktop profile (Electron's Node 24.22.3) with `tools/pre-execute`, the `/privacy-guard` command, the `privacy_guard` tool, the settings API and the `settings.section` client entry all active; full test suite passes. The 0.5.0 React settings section is covered by unit tests but has not been re-screenshotted in the real GUI |
| `0.3.0-rc.1` | Verified | Checked `tools/pre-execute`, `PreToolDecision`, `ToolExecution`, approval, commands, `WebRoute.handler`/`Peer`, `workingDirectory.get`, `loader/volatile-update` and `settings.section`; the four rc.1→rc.4 upgrade guides only cover CUA and the Chat preset, none of which this plugin touches |
| `0.2.2-rc.1` – `0.2.2-rc.5` | Verified | Current stable; loaded in a real desktop profile, full test suite passes |
| `0.2.3-alpha.3` / `0.2.3-alpha.4` | Static compatibility review | Checked against the 0.2.3 upgrade guides and the unpacked package sources (tool registration, `WebRoute.auth`, approval, commands, client manifest, settings slots); not run inside a real alpha process |

`engines.dsh` declares `>=0.2.2-rc.1 <0.4.0-0`: DSH evaluates it with `semver.satisfies(..., { includePrerelease: true })`, so the range accepts `0.2.2-rc.1` through the whole `0.3.x` line (`0.3.0-rc.1`, the `0.3.0` release and later patches) and refuses an unverified `0.4.0-rc.1`. The earlier `<0.3.0` cap also rejected the `0.3.0` release itself.

Compatibility notes:

- **Node**: DSH 0.2.3+ (0.3.0 included) requires `^24.22.3 || >=26.13.1`; the plugin code itself requires Node `>=20.11` and runs inside DSH's bundled runtime (measured `node 24.22.3` on Desktop).
- **Tool registry**: uses `ctx.tools.register(tool)`; does not use the removed `register(tool, { when })` API.
- **Bundle row**: the `cordis.patch.yml` row uses the package's own name and does not depend on the 0.2.3-alpha.2 profile package-override change.
- **Client**: React 19 compatible (only `React.createElement`); `useTheme`, responsive and document standard props are injected by the host, and the plugin never constructs them.
- **Denial decision**: a block returns `PreToolDecision` as `{ kind: 'deny', reason, info }`, where `info` is `PrivacyGuardError` / `PRIVACY_GUARD_BLOCKED`, so the host records a stable error identity in `tool/result` and the session log; older hosts read only `kind` and `reason` and ignore `info`.
- **Approval**: calls `ctx.approval.request({ agent, toolName, callId, reason, displayReason, signal })`; `displayReason` uses the host's `{ en, zh, ... }` localization shape while `reason` stays the audit text, and neither carries the raw matched value. Approvals are only requested during `tools/pre-execute`, where the session always has an open turn, satisfying the 0.3.0 open-turn requirement.
- **WebServer**: a 0.3.0 `WebRoute.handler` additionally receives the `Peer` WebServer already admitted; the settings API trusts that `Peer` instead of verifying credentials twice. 0.2.x passes no `Peer`, and there `connection.admit()` inside the handler performs the Host/Origin fence and browser-credential check. Both paths fail closed: with neither a `Peer` nor a connection service, no data is served.
- **Loopback classification**: the settings API registers only when `webServer.host` is loopback, using the same rule as the host's `isLoopbackHost()` — `127.0.0.0/8`, `::1` (including `0:0:0:0:0:0:0:1` and `::0.0.0.1` spellings) and IPv4-mapped forms such as `::ffff:127.0.0.1`, with an optional `%zone`. Non-loopback binds such as `0.0.0.0` and `::` are skipped.
- **Commands**: `ctx.commands.register({ name, description, input, handler })` returns `{ kind: 'success' | 'error', text }` from `handler`, matching the 0.3.0 `CommandResult`.
- **Schemastery**: the vendored `3.18.5` implements `~standard`, so 0.3.0's `Config.listConfigs` projects the schema into a complete form (`status: "schema"`, no `limitations`); volatile fields keep using `loader/volatile-update` for live edits.

## Blocking & approval scenarios

The plugin asks the DSH approval panel for a decision, or blocks the command, in these situations:

| Scenario | Behaviour |
| --- | --- |
| `git commit` | Scans the index; when the same command first runs `git add`, the commit has a pathspec / `-i` / `--include`, or `commit -a` is used, it also scans working-tree changes and untracked files; messages from `-m` / `-F` / `--trailer` are checked too. |
| Write-then-commit in one call | A commit that follows `Set-Content` / `echo >` / `Out-File` / `cp` / `npm` / `node` / `git checkout` — any step that creates or restores files — is treated as an incomplete scan and asks for approval, because that content does not exist on disk yet when the guard scans. |
| `git push` | Computes the actual range of commits/objects, scans per-commit diffs, messages and tag-object messages; supports remotes, multiple/wildcard refspecs, `--force`, `--all`, `--mirror`, `--delete`. |
| `gh repo sync` | Scans like a push when a local repository exists; without a local repository there is nothing to scan, so it passes. |
| First push | Asks once whether to scan the whole repository first; approving adds a `--full-tree` scan of all tracked files in `HEAD`. |
| `--dry-run` / `-n` | Uploads nothing, so it passes without friction. |
| Incomplete scan | Dynamic commit messages (`-F -`, command substitution), skipped large files or exceeded limits mark the scan incomplete; approval is required by default. |
| Unresolvable repository | `cd $repo`, `GIT_DIR`, a non-repository directory: denied by default; use `git -C` / `workdir`, or set `unresolvedRepo: allow`. |
| Persistent terminal | `terminal_send` has no observable cwd: commits/pushes are denied by default; use one-shot pwsh/bash with `workdir`, or set `persistentShellCommits: allow`. |
| No approval channel | With policy `never` or an unavailable approval channel the guard fails closed: matches block the command. |

Typical approval: unapproved findings → the approval panel lists rule/masked/file/identity → approve allows this command and records the findings in the whitelist named by `approvalScope`; reject/cancel blocks the command. End-to-end (requires approval policy `ask`):

1. In a temporary repository, `git add` a file containing a fake `sk-…`, then `git commit` → approval appears; approving commits and adds an entry to `whitelist.json`; committing the same content again does not ask.
2. Use a different fake key → reject → the command is blocked.
3. The first `git push` asks about the full scan; rejecting means only this push is checked and `~/.dsh/push-privacy-guard/repos.json` records the repository.

## Configuration reference

Configuration is edited in the profile's `cordis.patch.yml` `config:` block or the DSH plugin settings form. The schema in `lib/schema.mjs` validates enums/types at load time; invalid values fail instead of silently falling back.

### Whitelist scopes

| Scope | Storage | Applies to |
| --- | --- | --- |
| `global` | `~/.dsh/push-privacy-guard/whitelist.json` | every repository of the current user |
| `project` | `.dsh/privacy-guard-whitelist.json` (configurable via `projectWhitelistFile`) | this repository only; **project overrides global**: `allowed:false` revokes global/session approvals |
| `session` | process memory, keyed by session id | the current session only; cleared when DSH restarts or the plugin reloads |

Effective whitelist = global ∪ project allow ∪ session allow − project revoke. The project file must live inside the repository root; symlinks and `..` escapes are ignored with a warning. It contains hashes and masked previews only, so it can be committed and shared; add `.dsh/` to `.gitignore` to keep it local.

Example project whitelist:

```json
{
  "version": 1,
  "entries": [
    { "id": "a1b2c3d4e5f60718", "rule": "email", "label": "Email", "masked": "z***@x.cn", "source": "project", "allowed": true },
    { "id": "0123456789abcdef", "rule": "openai-key", "label": "OpenAI API Key", "masked": "sk-a…34", "allowed": false }
  ]
}
```

Identity = `sha256(rule id + matched value)` truncated to 16 hex chars: the same sensitive value only needs one approval across files and repositories. Whitelist files can be edited by hand and apply on the next check; a corrupt file is treated as empty and logged. Repository initialisation state lives in `~/.dsh/push-privacy-guard/repos.json`.

### Configuration fields

| Field | Default | Description |
| --- | --- | --- |
| `enabled` | `true` | Master switch |
| `interceptCommit` | `true` | Check `git commit` |
| `interceptPush` | `true` | Check `git push` / `gh repo sync` |
| `fullScanOnFirstPush` | `ask` | `ask` / `always` / `never` |
| `unresolvedRepo` | `deny` | Policy when a commit/push is recognised but the repo cannot be located: `deny` / `allow` |
| `persistentShellCommits` | `deny` | Commits/pushes in a persistent terminal: `deny` / `allow` |
| `whitelistOnApprove` | `true` | Add approved findings to the whitelist automatically |
| `requireApprovalOnIncompleteScan` | `true` | Require approval for incomplete scans |
| `approvalScope` | `global` | Where approvals are remembered: `global` / `project` / `session` |
| `projectWhitelistFile` | `.dsh/privacy-guard-whitelist.json` | Project whitelist file (repo-relative) |
| `projectWhitelistEnabled` | `true` | Enable project-scoped whitelists |
| `trustProjectWhitelist` | `true` | Trust repository-authored allow entries; when false only project revokes apply |
| `disableRules` | `[]` | Built-in rule ids to disable |
| `extraRules` | `[]` | Custom rules `{id,label,pattern,flags,severity,mask,capture}` |
| `ignorePaths` | lock files/build output | Additional ignore globs |
| `whitelistFile` | `<state dir>/whitelist.json` | Global whitelist (default `~/.dsh/push-privacy-guard/whitelist.json`; `$DSH_HOME` moves the root); relative paths resolve against the state dir, absolute paths stay |
| `repoStateFile` | `<state dir>/repos.json` | Repository initialisation state (default `~/.dsh/push-privacy-guard/repos.json`) |
| `logFile` | `<state dir>/push-privacy-guard.log` | Log file (default `~/.dsh/push-privacy-guard/push-privacy-guard.log`); rotated once at mount when >5 MB |
| `maxTotalBytes` | 20 MiB | Total byte cap per scan/diff |
| `maxFileBytes` | 1 MiB | Per-file cap for full/untracked scans; skipped files mark the scan incomplete (approval required by default) |
| `maxFiles` | 5000 | File-count cap for full scans |
| `maxCommits` | 100 | Commit/message cap for multi-branch/mirror pushes |
| `maxFindings` | 200 | Findings cap per scan |
| `maxApprovalItems` | 20 | Maximum findings shown in the approval panel |
| `gitTimeoutMs` | 20000 | Timeout for one git command (ms) |

### Management commands and tool

`/privacy-guard` (Web UI command palette, user-only, never becomes a model message):

```text
/privacy-guard list
/privacy-guard pending
/privacy-guard allow <id-prefix|last> [global|project|session]
/privacy-guard revoke <id-prefix> [global|project|session]
/privacy-guard session [list|allow <id|last>|revoke <id>|clear]
/privacy-guard project [list|allow <id|last>|revoke <id>|clear]
/privacy-guard remove <id-prefix>
/privacy-guard clear confirm
/privacy-guard status
/privacy-guard repos
/privacy-guard reset <path-substring|all>
/privacy-guard scan
/privacy-guard help
```

The conversation-facing `privacy_guard` tool supports `pending` / `list` / `status` / `allow` / `revoke`, with `scope: session|project|global` and `target: <id-prefix|last>`. `allow/revoke` only accept findings from the most recent `pending` set, and every write triggers a fresh DSH approval; when approval is unavailable or rejected the tool fails closed, so a model cannot silently widen its own permissions.

## Notification channels (approval & management surfaces)

The plugin talks to the user through these surfaces; all of them show masked values/hashes only:

1. **DSH approval panel** (primary): guard and the `privacy_guard` tool call `ctx.approval.request()`. The panel shows rule/masked/file/identity (or the guard's finding list); approve/reject/cancel decides whether the command runs. Policy `never` always fails closed.
2. **`/privacy-guard` command**: user-only surface for inspecting `pending`, allowing/revoking, clearing, scanning and repository resets; it never becomes a model message.
3. **`privacy_guard` tool**: lets the assistant perform allow/revoke from the conversation; writes require a second approval, which suits requests such as “allow the latest finding for this project”.
4. **Graphical Settings section**: DSH client (Web GUI or desktop client) **Settings → Privacy Guard**. It is a React component registered in `settings.section` (no iframe) that shows runtime status, live-editable plugin configuration (per-field validation, an unsaved-changes indicator and Discard changes), recent blocked findings with one-click allow-to-global/project, and global/project whitelist tables (remove/clear). The project area takes a repository path and manages its project file. Being part of the host UI, it follows DSH's light/dark theme and interface language.
5. **Manual file editing**: `~/.dsh/push-privacy-guard/whitelist.json` and project whitelist files may be edited by hand (masked/identity entries only) and apply immediately; project paths must stay inside the repository root.

The settings API first passes the host's connection authentication (on 0.3.0+ the WebServer admits the request and passes its `Peer`; on 0.2.x the handler calls `connection.admit()`, doing the Host/Origin fence plus the signed browser/API cookie check): unauthenticated requests get 401. The page is a same-origin React component and sends the custom `x-privacy-guard: 1` header with every request, which a cross-site form or navigation cannot forge; mutations additionally check `Origin`. The route is registered only when the Host `webServer` binds loopback, and the API never returns plaintext. Configuration saves go through the DSH `configEditor` into the profile and apply live for `volatile` fields. Session-scoped allow decisions still belong to a conversation because the settings section has no session context.

## Known limitations

- **Operations outside DSH are not covered**: manual terminal pushes, `git push` inside scripts, and pushes from other machines bypass the plugin.
- **Only content about to enter git is checked**: unstaged/untracked files that will not be committed are not scanned; the push range is estimated from local git data without network access.
- **Command parsing is shallow**: only one level of `bash -c` / `pwsh -Command` is parsed; variable concatenation, aliases, and indirect execution such as `node deploy.mjs` are not recognised.
- **A write followed by a commit in the same call can only fail closed**: the check runs before the shell does, so files created by `Set-Content`, `node build.mjs`, `git checkout`, and similar steps do not exist yet while the scan runs. The plugin therefore treats such a commit as an incomplete scan and asks for approval (`requireApprovalOnIncompleteScan: true`). To get a real scan, split it into two calls: write the files first, then commit in a separate call. Writers placed after the commit do not affect it.
- **Persistent terminals are denied by default**: the real cwd of `terminal_send` is not observable; set `persistentShellCommits: allow` if needed (at your own risk) or use one-shot tools with `workdir`.
- **Unresolvable repositories are denied by default**: `cd $repo`, `GIT_DIR`, non-repository directories; use `git -C <absolute path>` / `workdir`, or set `unresolvedRepo: allow`.
- **force push / mirror**: multiple and wildcard refspecs plus tag objects are covered; remote history overwritten by a force push and remote refs deleted by `--mirror` are not re-scanned.
- **The first full scan only sees tracked files in `HEAD`**: secrets deleted from older commits are not rediscovered; files above `maxFileBytes` are skipped and mark the scan incomplete (approval required by default).
- **Messages reused by `git commit -C/-c/--fixup`** are not re-scanned at commit time (the push scan usually covers them; with `interceptPush:false` this is residual risk).
- **The rule set is not omniscient**: high-entropy strings, custom internal formats and binary content may be missed; rules are configurable, and any regex approach can produce false positives and false negatives.
- **The whitelist files are the trust boundary**: any principal that can write the global/project whitelist or call the approval service directly (a full-access model, another plugin, a configuration that points state at the workspace) can pre-seed entries and “self-authorise”. Keep state in the user directory and restrict write permissions. Project allow entries authored by the repository are trusted by default; set `trustProjectWhitelist:false` to ignore them.
- **State file location**: `whitelistFile`, `repoStateFile` and `logFile` default to the user-level state directory `~/.dsh/push-privacy-guard/` (`$DSH_HOME` moves the root) instead of the plugin package, so upgrading or reinstalling the npm package no longer wipes the whitelist, first-push records or logs. All three can still point at another stable directory; never point state at the workspace or the package directory.
- **Session decisions are in-memory only**: they are lost when DSH restarts or the plugin reloads; when the host exposes no stable session id, session operations fail closed instead of sharing a bucket.
- **Concurrent multi-process writes** are only serialised inside one process; running several DSH processes at once can overwrite each other's whitelist changes.
- **The plugin does not clean repositories**: it only blocks/allows; it never deletes already-committed sensitive data or rewrites history.
- **Graphical settings section**: the settings API is registered only when Host `webServer` binds loopback (`127.0.0.0/8`, `::1`, and mapped forms such as `::ffff:127.0.0.1`; non-loopback binds are skipped to avoid LAN exposure). The API trusts the `Peer` WebServer already admitted on 0.3.0+ instead of verifying credentials twice, and falls back to host `connection.admit()` on older releases; unauthenticated requests get 401. If the client bundle is not loaded, restart DSH or use commands/conversation.
- **i18n and tests**: the settings section uses the DSH locale (Chinese/English); command/tool replies are still hard-coded Chinese. CI covers Node unit/integration tests but not automated approval-UI validation inside a real DSH process. Vendored Schemastery is 3.18.5 while the host is 3.19.0.

## Community & marketplaces

The plugin is listed on, or installable from, these community indexes:

- [DSH Plugin Hub](https://dsh-plugin.org/plugins/lizhijie429/dsh-push-privacy-guard)
- [Open Plugin Market](https://dshopen.org/zh/plugins/dsh-push-privacy-guard/)
- [dsh.so](https://www.dsh.so/artifact/dsh-push-privacy-guard/)
- [awesome-dsh-plugin](https://awesome-dsh-plugin.com/p/lizhijie429/dsh-push-privacy-guard/)
- [npm](https://www.npmjs.com/package/dsh-push-privacy-guard)

> This project authorizes [DSH Plugin](https://dsh-plugin.org/) to list this repository and display its plugin information.

## License

MIT, see [LICENSE](LICENSE).

`vendor/schemastery` and `vendor/cosmokit` are embedded from the DeepSeek Harness runtime's `@deepseek-ai/schemastery` / `@deepseek-ai/cosmokit` (MIT, license files kept alongside) so an externally mounted plugin (absolute path) can still declare a native DSH `Config` schema.
