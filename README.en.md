# dsh-push-privacy-guard

[![npm](https://img.shields.io/npm/v/dsh-push-privacy-guard.svg)](https://www.npmjs.com/package/dsh-push-privacy-guard)
[![release](https://img.shields.io/github/v/tag/lizhijie429/dsh-push-privacy-guard?label=release&logo=github)](https://github.com/lizhijie429/dsh-push-privacy-guard/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![DSH](https://img.shields.io/badge/DSH-%E2%89%A50.3.0--rc.5-6f42c1)](https://github.com/deepseek-ai/deepseek-harness)
[![Plugin Market](https://img.shields.io/badge/DSH%20Plugin%20Market-index-brightgreen)](https://github.com/lizhijie429/dsh-push-privacy-guard/blob/main/market/index.json)

[简体中文](README.md) | English | [Project page](https://lizhijie429.github.io/dsh-push-privacy-guard/)

## Introduction

A DSH (DeepSeek Harness) Host plugin that checks what is about to enter git **before** an Agent runs `git commit`, `git push` (or `gh repo sync`). When it finds local absolute paths, user information, API keys, private keys or connection strings, it asks for one-time user approval through the native DSH approval UI. A rejection blocks the command; an approval lets it through and records the decision in a **manageable whitelist**.

> Positioning: a **content-leak guard**, not a security boundary. It only covers the DSH tool layer (`pwsh` / `bash` and their PTC-internal calls). Since DSH 0.3 those two tools are themselves **persistent sessions** (the PTY keeps its own current directory). The guard tracks their directory across calls from observed `Set-Location` / `cd` / `Push-Location` / `Pop-Location` commands and resolves an explicit absolute `git -C` or `cd` without relying on that state; a persistent call whose repository it cannot prove (shell variables, conditional/scripted relocation, `terminal_send`, legacy aliases) is still denied by default under `persistentShellCommits` (`allow` accepts a best-effort scan of the session directory). Commits/pushes that target a remote execution host (`exec.host`) are always denied. Manual terminal pushes, pushes initiated inside scripts, and leak patterns outside the rule set are not covered.

Core capabilities:

- **Pre-commit check**: scans the index, `commit -a` / pathspec / `git add` combinations and untracked files, plus `-m` / `-F` / `--trailer` commit messages; reused, template, editor-driven and amend-no-edit messages that cannot be known before execution are marked incomplete.
- **Pre-push check**: computes, read-only, what a push would upload (`git -C`, all refspecs, effective `pushRemote` / `remote.pushDefault` / `push.default`, direct URL or path targets, `--force`, branches, tags, `--mirror`, `--delete`, `gh repo sync`), scans commit by commit, tag messages, non-commit tag objects and mirror-only refs.
- **First-push full scan**: asks once whether to scan all tracked files in `HEAD`; content ignored by `.gitignore` is naturally excluded.
- **Three whitelist scopes**: global `~/.dsh/push-privacy-guard/whitelist.json`, repository project whitelist `.dsh/privacy-guard-whitelist.json` (project overrides global; `allowed:false` revokes), and in-memory session-only approvals. The whitelist stores masked values and identity hashes only, never plaintext.
- **Four management surfaces**: DSH approval panel, `/privacy-guard` slash command, conversation-facing `privacy_guard` tool, and the graphical settings page in the package details **Settings** tab in the Web/desktop client (a React component that follows DSH's light/dark theme and UI language).
- **General Settings-aligned controls**: labels stay left-aligned while text inputs, checkboxes and content-sized selects share a right edge; multiline textareas (disabled rules, custom-rule JSON, extra ignored globs) use the same full-width stacked layout as the Task Notifier and Root Temp Guard pages, with the label above, the textarea spanning the row and validation messages below; selects use the shared DSH Menu primitive, so their rounded popup, selected check, hover treatment and keyboard navigation match General Settings; section cards use the same 0.5px settings-card stroke, fill, 20px radius and 16px padding, with 0.5px solid row separators. Fields with an explanation show a focusable ⓘ button after the label, revealed only on hover, focus or press in a fixed viewport-clamped bubble (for example the `showInSettings` entry hint) instead of a persistent line under the control; the same text remains linked through `aria-describedby`.
- **Fail closed**: once a commit/push is recognised, scan errors, timeouts, cancelled calls, command-detection failures, unresolved push targets/refspecs, failed git queries and unavailable approval all block the command; an unlocatable repository, a persistent shell whose cwd cannot be proven, and a call on a remote execution host (`exec.host`) are denied by default, and a failed initialization installs a minimal fallback. Turning the guard off invalidates any tracked persistent-shell cwd before it can be reused.
- **Approval-policy aware**: reads the session approval policy (`approval.overrideOf(session)` → deployment default `approval.config.policy` → `ask`). Under `never`, DSH rejects every ask before any answerer sees it; the plugin never treats that as “the user declined”: the first-push full-scan question is not persisted (the repository is asked again later), only this push's commits are scanned, and a model-visible post-execute notice explains that the full-repository scan was skipped. If the first-push question cannot be answered (`unavailable`, `cancelled`, or an approval error), the command fails closed instead of silently degrading.
- **Git configuration aliases**: unknown `git <name>` calls are resolved through `git config --get alias.<name>`; normal aliases expand to the same commit/push analysis, shell (`!`) aliases are treated as unresolved scripts, and a missing/failed alias lookup cannot turn a Git command into a silent pass.
- **Native DSH configuration**: exports a Cordis `Config` (Schemastery); all 26 fields are `.volatile()` and apply live, and the settings page exposes all 26 (including advanced rule/path/limit fields; `extraRules` uses a JSON textarea and list fields accept newline/comma-separated values). All fields are deliberately loose `Schema.any().default(...)`, so a typo or wrong type can never make the Loader refuse to mount the plugin (which would leave the profile with no privacy guard at all); value validation and fallback live in `lib/config.mjs`, which falls back to the documented default and logs `config.warning`. Zero runtime dependencies (Node `node:*` built-ins only; Schemastery is vendored under the MIT license).

How it works:

```text
tool call (pwsh / bash persistent session, terminal_send, PTC-internal bash)
  └─ tools/pre-execute (this plugin, async, prepend)
       ├─ lib/detect.mjs     parse the command: git commit / git push / gh repo sync; workdir, cd, git -C
       ├─ lib/scan.mjs       read-only git: index / push range / tracked files / commit messages
       ├─ lib/rules.mjs      rule matching, placeholder filtering, masking, stable identity
       ├─ lib/scopes.mjs     global/project/session whitelists and project-path safety
       ├─ lib/whitelist.mjs  global whitelist (masked values only)
       ├─ exec.host present  → deny (the remote repository cannot be inspected)
       └─ ctx.approval.request() → user allows / rejects (never asked under approval: never)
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
| `assigned-secret` | `password/secret/token/api_key/... = value`, only when the right side is a literal: quoted, or letters+digits, or a long mixed-case token; `token: string`, `const token = getToken()`, `apiKey = config.apiKey`, `password = hash(input)` and similar code are not reported | high |
| `assigned-secret-zh` | Chinese `密码/密钥/令牌/凭证` labels, same right-hand-side rule | high |
| `connection-string` | mongodb/mysql/postgres/redis/amqp/jdbc URI | high |
| `local-abs-path-win` | Windows absolute path (`C:\Users\…`) | medium |
| `local-abs-path-unc` | UNC share path (leading double backslashes) | medium |
| `local-home-path-posix` | `/Users/…`, `/home/…`, `/root/…`, `/opt/…`, `/var/…`, `/etc/…`, `/mnt/…`, `/srv/…`, `/usr/…`, `/data/…`, `/private/…`, `/Volumes/…` | medium |
| `ssh-home-path` | `~/.ssh/<file>`, `$HOME/.ssh/<file>`, `%USERPROFILE%\.ssh\<file>` | medium |
| `email` | email addresses (example / noreply / `git@github.com` placeholders filtered) | medium |
| `cn-mobile` | mainland-China mobile numbers | medium |
| `cn-id-card` | 18-digit Chinese ID card (checksum must pass) | high |
| `internal-url` | intranet IPs / `.local`, `.internal`, `.corp` addresses | medium |

Placeholders (`${…}`, `{{…}}`, `<…>`, `your_*`, `changeme`, `process.env.*`, example domains, …) are not reported. `ignorePaths` ignores lock files, `*.min.js`, `*.map`, `node_modules`, `dist`, `build` etc. by default. When another, more specific rule already reported the same masked value on the same line (`access_key = 'AKIA…'` also matches `aws-access-key`), the generic `assigned-secret` finding is suppressed.

## Installation

> **The npm package is the only supported source.** The package ships its own `dsh.bundle.patch` (`cordis.patch.yml`, row id `push-privacy-guard`), so no profile patch is needed. Do **not** `insert` the plugin directory by absolute path: once the npm bundle is installed too, the leftover row with the same id shadows the bundle row, and every update fails at the enable step (see “Migrating from the old install methods”).

### Plugins page / plugin market (recommended)

- **Desktop app**: **Plugins → Add plugin**, enter `dsh-push-privacy-guard`; use the row's **Update** button for later versions.
- **Plugin market**: **Plugins → Experimental plugins → More → enable “Custom plugin market”**, then add the unified index under **Plugins → Discover → Index sources** (recommended — one source lists all four plugins of this author):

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

The Plugins page should list `Push Privacy Guard`. Open the installed bundle details and switch to the **Settings** tab to open the settings page; the DSH Settings dialog entry is opt-in through `showInSettings` (default `false`). `plugin.mounted` and `settings-web.registered` in the log mean the Host loaded it. The default log lives in the user-level state directory: `~/.dsh/push-privacy-guard/push-privacy-guard.log` (`$DSH_HOME` moves the root).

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
| `0.4.0-rc.1` | Compatibility target (current) | Host/Client contracts were re-checked against the installed 0.4.0-rc.1 sources; an isolated profile mounted the Host plugin, served the settings API and rendered the React settings page. The shell lexer, push-target planner and real-git regressions are shared across 0.3/0.4; a final in-DSH 0.4 commit/push approval end-to-end run remains a release gate. |
| `0.3.0-rc.5` | Verified (previous baseline) | Loaded in a real DSH 0.3.0-rc.5 headless verification with the generic runtime gate (13 checks pass, 0 fail, optional L4 skipped). |
| `0.3.0-rc.4` | Verified (previous baseline, 0.6.8 and earlier) | Differences from rc.5 are documentation/metadata only for the packages this plugin consumes; rc.4 also passed real headless verification. |
| `0.3.0-rc.1` | Verified (static review) | Checked `tools/pre-execute`, `PreToolDecision`, `ToolExecution`, approval, commands, `WebRoute.handler`/`Peer`, `workingDirectory.get`, `loader/volatile-update` and `settings.section`; the four rc.1→rc.4 upgrade guides only cover CUA and the Chat preset, none of which this plugin touches. 0.6.0 behaviour was verified on rc.4, not re-run on rc.1–rc.3 |
| `0.2.2-rc.1` – `0.2.2-rc.5` | 0.5.x only | 0.6.0 declares `engines.dsh ^0.3.0-rc.4` and no longer supports 0.2.x; a 0.2.x profile should stay on 0.5.3 |
| `0.2.3-alpha.3` / `0.2.3-alpha.4` | 0.5.x only | Same; those releases were reviewed statically against the 0.2.3 upgrade guides and unpacked sources |

`engines.dsh` declares `^0.3.0-rc.5 || ^0.4.0-rc.1`: it accepts the 0.3.x line from `0.3.0-rc.5` and the 0.4.x line from `0.4.0-rc.1`, while keeping older 0.2.x/0.3 previews out of scope.

Compatibility notes:

- **Node**: `engines.node` is `>=24.9`; the plugin still uses `node:*` built-in modules only and runs inside DSH's bundled runtime (measured `node 24.22.3` on Desktop).
- **Tool registry**: uses `ctx.tools.register(tool)`; does not use the removed `register(tool, { when })` API.
- **Bundle row**: the `cordis.patch.yml` row uses the package's own name and does not depend on the 0.2.3-alpha.2 profile package-override change.
- **Client**: React 19 compatible (only `React.createElement`); `useTheme`, responsive and document standard props are injected by the host, and the plugin never constructs them.
- **Denial decision**: a block returns `PreToolDecision` as `{ kind: 'deny', reason, info }`, where `info` is `PrivacyGuardError` / `PRIVACY_GUARD_BLOCKED`, so the host records a stable error identity in `tool/result` and the session log; older hosts read only `kind` and `reason` and ignore `info`.
- **Approval**: calls `ctx.approval.request({ agent, toolName, callId, reason, displayReason, signal })`; `displayReason` uses the host's `{ en, zh, ... }` localization shape while `reason` stays the audit text, and neither carries the raw matched value. Approvals are only requested during `tools/pre-execute`, where the session always has an open turn, satisfying the 0.3.0 open-turn requirement.
- **WebServer**: a 0.3.0 `WebRoute.handler` additionally receives the `Peer` WebServer already admitted; the settings API trusts that `Peer` instead of verifying credentials twice. 0.2.x passes no `Peer`, and there `connection.admit()` inside the handler performs the Host/Origin fence and browser-credential check. Both paths fail closed: with neither a `Peer` nor a connection service, no data is served.
- **Loopback classification**: the settings API registers only when `webServer.host` is loopback, using the same rule as the host's `isLoopbackHost()` — `127.0.0.0/8`, `::1` (including `0:0:0:0:0:0:0:1` and `::0.0.0.1` spellings) and IPv4-mapped forms such as `::ffff:127.0.0.1`, with an optional `%zone`. Non-loopback binds such as `0.0.0.0` and `::` are skipped.
- **Commands**: `ctx.commands.register({ name, description, input, handler })` returns `{ kind: 'success' | 'error', text }` from `handler`, matching the 0.3.0 `CommandResult`.
- **Schemastery**: the vendored copy matches the host version (schemastery `3.20.1` / cosmokit `1.10.1`, implementing `~standard`), so 0.3.0's `Config.listConfigs` projects the schema into a complete form (`status: "schema"`, no `limitations`); volatile fields keep using `loader/volatile-update` for live edits.
- **Persistent shells**: in 0.3.0-rc.5 `bash` / `pwsh` keep one PTY per Agent. Because rc.5 lets users customise `definition.description`, the guard recognises a persistent tool from either the legacy "persistent" description or the stable schema shape (only a `command` property). It tracks cwd across calls through `tools/post-execute` (Set-Location / cd / Push-Location / Pop-Location, bash subshell scoping, comments, pipelines, conditionals, resets) and keeps Git environment poisoning (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_COMMON_DIR`) fail-closed across later calls. It resolves an explicit absolute `git -C` / Set-Location even without prior state, recurses into clustered POSIX flags (`bash -lc`), PowerShell `-EncodedCommand` and `Invoke-Expression`, and treats grouping/control-flow/dynamic relocations as unresolved. `terminal_send` and the legacy `bash_persistent` / `pwsh_persistent` aliases stay denied under `persistentShellCommits: deny`.
- **Execution hosts**: a non-empty `ToolExecution.host` means the call runs on another machine; the guard denies recognised commit/push calls (log `deny reason=remote-host`) instead of scanning the wrong repository.
- **Loose-schema projection**: all 26 fields are `Schema.any().default(...)` and keep `.volatile()`; `Config.listConfigs` therefore projects them as `any` (the settings page is the plugin's own React section and does not depend on that projection). Rule and logger updates are applied to the running guard through the live mutable rule set and a forwarding logger.

## Blocking & approval scenarios

The plugin asks the DSH approval panel for a decision, or blocks the command, in these situations:

| Scenario | Behaviour |
| --- | --- |
| `git commit` | Scans the index; when the same command first runs `git add`, the commit has a pathspec / `-i` / `--include`, or `commit -a` is used, it also scans working-tree changes and untracked files; messages from `-m` / `-F` / `--trailer` are checked too. |
| Write-then-commit in one call | A commit that follows `Set-Content` / `echo >` / `Out-File` / `cp` / `npm` / `node` / `git checkout` — any step that creates or restores files — is treated as an incomplete scan and asks for approval, because that content does not exist on disk yet when the guard scans. |
| `git push` | Computes the effective destination and all refspecs (including direct URL/path targets, `branch.<name>.pushRemote`, `remote.pushDefault`, `push.default`, and `remote.<name>.push`), never short-circuits because the first refspec is a delete, and treats variable target/refspec tokens as a blocking unresolved expansion. Scans every commit, tag message, non-commit tag object, and `--mirror` ref (including notes/remote-tracking/custom refs) within configured limits. |
| `gh repo sync` | Never silently passes: outside a repository it is denied (unless `unresolvedRepo: allow`); inside a repository the local plan is still insufficient to prove the remote GitHub result, so every sync requires approval and is marked incomplete. |
| First push | Asks once whether to scan the whole repository first; approving adds a `--full-tree` scan of all tracked files in `HEAD`. Under `approval: never` it neither asks nor records the repository, scans only this push, and returns a model-visible notice explaining the skipped full scan. If the question cannot be answered (`unavailable`/`cancelled`/error), the push fails closed. |
| `--dry-run` / `-n` | Uploads nothing, so it passes without friction. |
| Incomplete scan | Dynamic/reused/template/editor commit messages (`-F -`, `-C/-c/--fixup/--squash`, `--amend --no-edit`, `-m $VAR`), skipped large files or exceeded limits mark the scan incomplete; approval is required by default. |
| Unresolvable repository | `cd $repo`, `GIT_DIR` / `GIT_WORK_TREE` / `--git-dir` / `--work-tree`, grouping/conditional cwd changes, or a non-repository directory: denied by default before scanning `operation.cwd`; use `git -C <absolute path>` / `workdir`, or set `unresolvedRepo: allow`. |
| Persistent shell | DSH 0.3 `bash` / `pwsh` are persistent sessions (legacy description contains `persistent`, or the rc.5 command-only parameter schema). The guard tracks their cwd and Git environment across calls and scans whenever the repository is provable (explicit absolute path or tracked directory); an unknown cwd (shell variable, grouping/conditional/scripted relocation, poisoned environment) is denied by default; set `persistentShellCommits: allow` to accept a best-effort scan of the session directory. `terminal_send` remains denied by default. |
| Remote execution host | A call with `exec.host` (non-local) cannot inspect the repository on that machine: denied, with `deny reason=remote-host` in the log. |
| No approval channel | With an unavailable approval channel the guard fails closed: matches block the command. Under policy `never` the panel never shows the request, and the denial says approval is disabled (`approval: never`) and suggests switching the preset or maintaining the whitelist file by hand. |

Typical approval: unapproved findings → the approval panel lists rule/masked/file/identity → approve allows this command and records the findings in the whitelist named by `approvalScope`; reject/cancel blocks the command. End-to-end (requires approval policy `ask`):

1. In a temporary repository, `git add` a file containing a fake `sk-…`, then `git commit` → approval appears; approving commits and adds an entry to `whitelist.json`; committing the same content again does not ask.
2. Use a different fake key → reject → the command is blocked.
3. The first `git push` asks about the full scan; rejecting means only this push is checked and `~/.dsh/push-privacy-guard/repos.json` records the repository.

## Configuration reference

Configuration is edited in the profile's `cordis.patch.yml` `config:` block or the DSH plugin settings form. `lib/schema.mjs` performs **loose validation only** (every field is `Schema.any().default(...)`), so the Loader never refuses to mount the plugin because of a typo (that would otherwise leave the profile with no guard at all). Real value validation and fallback live in `lib/config.mjs`: invalid enums/types/numbers fall back to the documented default and write `config.warning <field> …` to the plugin log (also mirrored through `ctx.logger.warn`).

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
| `showInSettings` | `false` | Show the plugin in the DSH Settings dialog navigation; off by default, the settings page remains reachable from the package details **Settings** tab |
| `interceptCommit` | `true` | Check `git commit` |
| `interceptPush` | `true` | Check `git push` / `gh repo sync` |
| `fullScanOnFirstPush` | `ask` | `ask` / `always` / `never` |
| `unresolvedRepo` | `deny` | Policy when a commit/push is recognised but the repo cannot be located: `deny` / `allow` |
| `persistentShellCommits` | `deny` | Policy when a persistent shell (`bash`/`pwsh`, `terminal_send`) cannot prove the repository: `deny` / `allow` (best-effort session-directory scan) |
| `whitelistOnApprove` | `true` | Add approved findings to the whitelist automatically |
| `requireApprovalOnIncompleteScan` | `true` | Require approval for incomplete scans |
| `approvalScope` | `global` | Where approvals are remembered: `global` / `project` / `session` |
| `projectWhitelistFile` | `.dsh/privacy-guard-whitelist.json` | Project whitelist file (repo-relative) |
| `projectWhitelistEnabled` | `true` | Enable project-scoped whitelists |
| `trustProjectWhitelist` | `true` | Trust repository-authored allow entries; when false only project revokes apply |
| `disableRules` | `[]` | Built-in rule ids to disable |
| `extraRules` | `[]` | Custom rules `{id,label,pattern,flags,severity,mask,capture,precheck}`; `precheck` is a case-insensitive literal substring gate. Patterns are limited to 256 characters, 8 quantifiers, 3 unbounded quantifiers and a combined finite-repeat bound of 4096; numeric/named backreferences, adjacent/nested quantifiers and quantified groups containing alternation are rejected. Custom-rule matching runs in a separate worker with a 500 ms timeout and fails the scan closed on timeout or error; these structural checks are heuristic, not a linear-time proof |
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

## Settings entry

- **Package details Settings tab (always available)**: open **Plugins** → the installed bundle → **Settings**. The page registers `plugins.bundle.config` with key `dsh-push-privacy-guard`; the former component-row page (`plugins.row.config`) is no longer registered.
- **DSH Settings dialog entry** (`showInSettings`, default `false`): tick **Show entry in DSH Settings dialog** on the settings page and save to add **Push Privacy Guard** to the Settings dialog navigation; clear it and save to remove the entry. The change applies immediately.

## Notification channels (approval & management surfaces)

The plugin talks to the user through these surfaces; all of them show masked values/hashes only:

1. **DSH approval panel** (primary): guard and the `privacy_guard` tool call `ctx.approval.request()`. The panel shows rule/masked/file/identity (or the guard's finding list); approve/reject/cancel decides whether the command runs. Policy `never` always fails closed.
2. **`/privacy-guard` command**: user-only surface for inspecting `pending`, allowing/revoking, clearing, scanning and repository resets; it never becomes a model message.
3. **`privacy_guard` tool**: lets the assistant perform allow/revoke from the conversation; writes require a second approval, which suits requests such as “allow the latest finding for this project”.
4. **Graphical settings page**: DSH client (Web GUI or desktop client), reachable from the package details **Settings** tab and, when `showInSettings` is on, from **Settings → Push Privacy Guard**. It is a React component (`plugins.bundle.config` for the package details, plus `settings.section` when opted in; no iframe) that shows runtime status, live-editable plugin configuration (per-field validation, an unsaved-changes indicator, Discard changes and Reset to defaults), recent blocked findings with one-click allow-to-global/project, and global/project whitelist tables (remove/clear). The project area takes a repository path and manages its project file. Being part of the host UI, it follows DSH's light/dark theme and interface language.
5. **Manual file editing**: `~/.dsh/push-privacy-guard/whitelist.json` and project whitelist files may be edited by hand (masked/identity entries only) and apply immediately; project paths must stay inside the repository root.

The settings API first passes the host's connection authentication (on 0.3.0+ the WebServer admits the request and passes its `Peer`; on 0.2.x the handler calls `connection.admit()`, doing the Host/Origin fence plus the signed browser/API cookie check): unauthenticated requests get 401. The page is a same-origin React component and sends the custom `x-privacy-guard: 1` header with every request, which a cross-site form or navigation cannot forge; mutations additionally check `Origin`. The route is registered only when the Host `webServer` binds loopback, and the API never returns plaintext.

Configuration saves go through the DSH `configEditor` into the profile and apply live. The settings page exposes all 26 fields, including `disableRules`, `extraRules` (JSON textarea), `ignorePaths`, all path fields and all scan limits; rule and logger changes update the running guard without a remount:

- **Revision check**: a save must carry the complete field snapshot the page rendered (`base`); a missing/incomplete snapshot is rejected. The conflict comparison and write both run inside the serialized `configEditor.edit` callback. If any live field differs from `base` — another window, another process, or a hand-edited `cordis.patch.yml` — the API answers `409 {ok:false, error:'conflict', fields, values}` without writing. The page then re-reads the state, keeps the user's draft, and says “the configuration changed elsewhere; the page was refreshed — review it and confirm again”.
- **Reset to defaults**: the Reset to defaults button (with a confirm) calls `reset-config`, which runs `configEditor.edit(entry, (current, inherited) => ({ ...inherited }))`. `dsh-config-editor` deletes this profile's `config` override when the returned value is deep-equal to the inherited layer (see `replaceConfig`), so the effect is “inherit again”, not “write a copy of the defaults”.

Session-scoped allow decisions still belong to a conversation because the settings section has no session context.

## Known limitations

- **Operations outside DSH are not covered**: manual terminal pushes, `git push` inside scripts, and pushes from other machines bypass the plugin.
- **Only content about to enter git is checked**: unstaged/untracked files that will not be committed are not scanned; the push range is estimated from local git data without network access.
- **Command parsing is bounded**: shell wrappers are followed up to two levels (`bash -c` / clustered `-lc`, `pwsh -Command` and its abbreviations such as `-Co`, PowerShell `-EncodedCommand` / `-ec`, `Invoke-Expression`; `cmd /c`; `env -S`; `Start-Process -FilePath/-ArgumentList`), and Git environment assignments (`GIT_DIR` etc.) plus attached `git -C<path>` are recognised. Static Bash ANSI-C quotes are decoded, and scripts fed to `bash` / `sh` / `zsh` through here-strings, pipelines or process substitution are inspected; non-static stdin or script files fail closed. Indirect execution such as `node deploy.mjs`, dynamically built command strings or scripts that invoke Git internally are not inspected; configured `!` shell aliases (including alias chains) are treated as unresolved and denied; anything that makes the repository unprovable fails closed.
- **A write followed by a commit in the same call can only fail closed**: the check runs before the shell does, so files created by `Set-Content`, `node build.mjs`, `git checkout`, and similar steps do not exist yet while the scan runs. The plugin therefore treats such a commit as an incomplete scan and asks for approval (`requireApprovalOnIncompleteScan: true`). To get a real scan, split it into two calls: write the files first, then commit in a separate call. Writers placed after the commit do not affect it.
- **Persistent shells are fail-closed**: DSH 0.3 `bash` / `pwsh` are tracked across calls (directory changes, subshell scoping, conditional/pipeline ambiguity, environment poisoning) and scanned when the repository is provable; unknown cwd, `terminal_send` and legacy persistent aliases are denied by default. Set `persistentShellCommits: allow` to accept a best-effort scan of the `ctx.workingDirectory` session directory at your own risk.
- **Remote execution hosts are not inspected**: with `exec.host` set the plugin cannot read the repository on that machine and always denies; run the commit/push on the local host.
- **Unresolvable repositories are denied by default**: `GIT_DIR` / `GIT_WORK_TREE` / `--git-dir` / `--work-tree`, `cd $repo`, conditional/grouped cwd changes and non-repository directories are rejected before any fallback scan of `operation.cwd`; use `git -C <absolute path>` / `workdir`, or set `unresolvedRepo: allow`.
- **force push / mirror**: multiple and wildcard refspecs plus tag objects are covered; remote history overwritten by a force push and remote refs deleted by `--mirror` are not re-scanned.
- **The first full scan only sees tracked files in `HEAD`**: secrets deleted from older commits are not rediscovered; files above `maxFileBytes` are skipped and mark the scan incomplete (approval required by default).
- **Messages reused by `git commit -C/-c/--fixup`** are not re-scanned at commit time (the push scan usually covers them; with `interceptPush:false` this is residual risk).
- **The rule set is not omniscient**: high-entropy strings, custom internal formats and binary content may be missed; rules are configurable, and any regex approach can produce false positives and false negatives. User `extraRules` are matched in a separate worker with a timeout; a timeout or failure fails the scan closed. The structural checks are heuristic and are not a proof that every accepted pattern runs in linear time.
- **`assigned-secret` is a heuristic**: only a quoted right-hand side, or letters+digits, or a long mixed-case token counts as a literal; an unquoted, all-lowercase, digit-free low-entropy value such as `password: my-super-secret-value` can be missed (quoting it restores the finding). Keeping quoted literals reportable is preferred over flagging `token: string`, `getToken()` or `config.apiKey`.
- **The whitelist files are the trust boundary**: any principal that can write the global/project whitelist or call the approval service directly (a full-access model, another plugin, a configuration that points state at the workspace) can pre-seed entries and “self-authorise”. Keep state in the user directory and restrict write permissions. Project allow entries authored by the repository are trusted by default; set `trustProjectWhitelist:false` to ignore them.
- **The loose schema has a cost**: a misspelled or mistyped field no longer blocks the plugin from loading, it falls back to the default and logs `config.warning`; without watching the log, a configuration mistake is silently corrected.
- **State file location**: `whitelistFile`, `repoStateFile` and `logFile` default to the user-level state directory `~/.dsh/push-privacy-guard/` (`$DSH_HOME` moves the root) instead of the plugin package, so upgrading or reinstalling the npm package no longer wipes the whitelist, first-push records or logs. All three can still point at another stable directory; never point state at the workspace or the package directory.
- **Session decisions are in-memory only**: they are lost when DSH restarts or the plugin reloads; when the host exposes no stable session id, session operations fail closed instead of sharing a bucket.
- **Concurrent multi-process writes** are only serialised inside one process; running several DSH processes at once can overwrite each other's whitelist changes.
- **The plugin does not clean repositories**: it only blocks/allows; it never deletes already-committed sensitive data or rewrites history.
- **Graphical settings section**: the settings API is registered only when Host `webServer` binds loopback (`127.0.0.0/8`, `::1`, and mapped forms such as `::ffff:127.0.0.1`; non-loopback binds are skipped to avoid LAN exposure), and the page then says “this deployment does not expose the plugin settings API (loopback addresses only)” instead of a generic load error. The API trusts the `Peer` WebServer already admitted on 0.3.0+ instead of verifying credentials twice, and falls back to host `connection.admit()` on older releases; unauthenticated requests get 401. If the client bundle is not loaded, restart DSH or use commands/conversation.
- **i18n and tests**: the settings section uses the DSH locale (Chinese/English); command/tool replies are still hard-coded Chinese while the guard's model-facing denial text is English. CI covers Node unit/integration tests but not automated approval-UI validation inside a real DSH process. The vendored Schemastery/cosmokit match the host versions (`3.20.1` / `1.10.1`; only schemastery's cosmokit import is rewritten to `vendor/cosmokit`).

## Publishing and index maintenance

The plugin market index (`market/index.json`) is generated from the **npm registry** — it is registry-driven: the script reads the published-version packument and lists every published, non-deprecated version that declares `dsh.bundle`, together with its `engines.dsh`. The index itself installs from npm.

The order is fixed, and **never edit `market/index.json` by hand**:

```powershell
npm publish                 # publish to the registry first
npm run market:index        # then regenerate market/index.json from the registry
git add market && git commit -m "chore: refresh market index"
```

The reverse order is unsafe: the script refuses to advertise a `package.json` version the registry does not serve (unless `MARKET_INDEX_ALLOW_UNPUBLISHED=1` is set). `market/icon.svg` is copied by the same script; commit it too.

## Changelog

### 0.8.0 (2026-12-27)

- Moved the settings page entry from the package details component row (`plugins.row.config`) to the details **Settings** tab via `plugins.bundle.config` with key `dsh-push-privacy-guard`. The tab reuses the existing settings page directly with `showHeader: false` so it does not duplicate the package hero; the opt-in `settings.section` entry (`showInSettings`, order 80) and its icon still register and unregister dynamically from the API state. Whitelist, save, conflict, revoke and validation logic and the `/privacy-guard/api` routes are unchanged.
- Simplified the plugin description and settings copy with shorter, plain-language sentences about what is checked, approval, and where to find settings.
- Full test suite: 314 tests pass.

### 0.7.0 (2026-12-27)

- Compatibility now declares `^0.3.0-rc.5 || ^0.4.0-rc.1`; added `npm run verify`, and validated Host mounting, settings API and React settings page in an isolated real DSH 0.4.0-rc.1 profile.
- Rewrote bash/POSIX and PowerShell lexical handling for single/double-quote backslashes, PowerShell backtick continuations, POSIX backslash continuations, encoded commands and nested wrappers. Unquoted command substitutions, variables and backticks remain unresolved markers instead of being split into literal tokens; scripts inside `(...)`, `@(...)`, `<(...)` and `>(...)` are inspected recursively. Static Bash ANSI-C `$'...'` quotes are decoded for command names, subcommands, refspecs and commit messages (unparseable escapes fail closed). Scripts fed to `bash` / `sh` / `zsh` through here-strings, pipelines or process substitution are inspected or fail closed when they cannot be extracted statically. PowerShell abbreviations such as `-Co` / `-ec`, `Start-Process -FilePath/-ArgumentList`, `env -S`, PowerShell assignment statements and token-start-only `@name` splatting are covered so real commit/push calls cannot be swallowed by quote parsing.
- Fixed push planning: all refspecs are parsed (a leading delete no longer short-circuits later pushes); `--repo=<repo>`, direct URL/path targets, `branch.*.pushRemote`, `remote.pushDefault`, `push.default` (`matching`/`nothing`), `remote.<name>.push`, `remote.<name>.pushurl` and `url.*.pushInsteadOf` are honored; wildcard tag refspecs are expanded; unresolved variable targets fail closed; every built-in Git subcommand ignores a same-name `-c alias.*`, and mutating built-ins such as add/rebase/checkout propagate index/worktree changes to a later commit; configured Git aliases (including shell-alias chains) and `gh repo sync` arguments are inspected, and `gh repo sync` no longer passes silently.
- Expanded object coverage to blob/tree and annotated tags plus `--mirror` notes/remote-tracking/custom refs; a custom or mirror ref that points at an annotated tag is typed, and its tag message and target are scanned. Reused, template, editor-driven, amend-no-edit and variable commit messages are incomplete and require approval.
- Fixed Windows-equivalent `git add`→`commit` association, POSIX `/root` `/opt` path coverage (excluding non-`file://` URL path fragments while keeping `file://` and real absolute paths), and masked path/repository display in approvals. Under `approval: never`, first-push post-execute context tells the model the full-repository scan was skipped; an unanswered first-push question fails closed.
- Detection failures, alias lookup failures and cancellation now fail closed/cancel; Git subprocesses and blob batch reads honor `exec.signal`. Settings saves require a complete `base` snapshot and compare/write inside one serialized `configEditor.edit` callback; `extraRules` gained backreference/combined-repetition limits and custom-rule matching now runs in a separate worker with a 500 ms timeout (reused for the same compiled rule set), failing closed on timeout or error; disabling the guard invalidates tracked persistent-shell cwd, including when it is disabled while a persistent command is in flight.
- Full test suite: 313 tests pass.

### 0.6.12

- **Plugin details now render the packaged README**: removed `meta.detail` from both locale files so DSH falls back to `README.md` instead of rendering the image-only `docs/DETAIL*.md` preview.
- **Sibling plugin links**: the end of `README.md` / `README.en.md` now links the other DSH plugins by title to their GitHub repositories.
- Full test suite: 265 tests pass.

### 0.6.11

- **Field hints use label tooltips**: explanations on the settings page (such as the `showInSettings` entry hint) now appear in a viewport-clamped bubble opened from a focusable ⓘ button after the label on hover, focus or press, instead of a persistent line under the control; `aria-describedby` links controls to the hint and any error. No field defaults changed.
- Full test suite: 265 tests pass.

### 0.6.10

- **Opt-in DSH Settings dialog entry**: adds `showInSettings` (default `false`; the plugin-page entry always remains); the settings page now exposes all 26 fields.
- **Push-argument bypasses closed**: last-one-wins negated switches (`--no-dry-run`, `--no-delete`, `--no-force-with-lease`, ...), `--branches`, `--follow-tags`/`push.followTags`, and command-position prefix options (`sudo`, `time`, `env`, `nice`, `timeout`, ...).
- **Expanded command inspection**: recursively inspects `$()`, backticks, `eval`, `xargs` and `find -exec/-execdir`; expands inline `git -c alias.x=...` aliases and fails closed on shell aliases (`!`) as `shell-expansion`.
- **Complete push and commit scanning**: covers every branch, commits reachable only through a tag, merge-commit conflict-resolution content, `git add :/`, pathspec magic and `--pathspec-from-file`; fixes added lines beginning with `+++ ` being misread as patch headers and padded sizes from `git ls-tree --long`.
- **Persistent-shell detection**: prefers the command-only parameter schema over the user-configurable description. Full suite: 264 tests pass, including new real-Git regressions.

### 0.6.9

- **Persistent-shell cwd tracking**: `bash` / `pwsh` commit/push calls are scanned when the repository is provable (cross-call cwd tracking or an explicit absolute `git -C` / `cd`), while unknown cwd (variables, conditional/scripted relocation, `terminal_send`) stays denied; the denial text names the explicit-path workaround.
- **rc.5 persistent detection**: the persistent tool is now recognised from the command-only parameter schema as well as the description, because rc.5 lets the user customise `definition.description`.
- **Repository-redirection bypasses closed**: non-persistent calls using `GIT_DIR` / `GIT_WORK_TREE` / `--git-dir` / `--work-tree`, unresolved shell variables, grouping or conditional cwd changes are denied before scanning the wrong directory. `git -C<path>` attached values are resolved; shell environment assignments are tracked as poisoned for later persistent-shell calls.
- **Wrapper and cwd semantics**: clustered POSIX flags (`-lc`, `-euc`), PowerShell `-EncodedCommand`, `Invoke-Expression` and control-block Git invocations are inspected. Bash subshell parentheses no longer change tracked parent cwd; comments, pipelines/background, conditional operators, PowerShell `& $scriptBlock` and `try` blocks are handled conservatively; Git environment poisoning survives successful later calls until a shell reset.
- **Tests**: 252 tests pass; real DSH 0.3.0-rc.5 headless verification passes (13 checks, 0 fail, L4 skipped).
### 0.6.8

- **GitHub Pages landing page**: added a bilingual static landing page covering the privacy-risk workflow, core capabilities, installation, `/privacy-guard` usage, configuration and boundaries, with a DSH plugin family section linking the other three plugins; README adds the project-page link.

### 0.6.7

- **Wide textarea layout**: disabled-rule IDs, custom-rule JSON and extra ignored globs now render as full-width stacked rows with the label above, the textarea spanning the row and validation messages below, matching the Task Notifier and Root Temp Guard settings pages; textareas use the same monospace font, 18px line-height and vertical resize.
- **Regression coverage**: client tests assert the two wide textarea rows, the full-width textarea rule and the stacked label/control/message layout.

### 0.6.6

- **General Settings-aligned section cards**: all settings cards now use DSH General Settings' 0.5px `--dsw-alias-settings-card-stroke` border, `--dsw-alias-settings-card-fill` surface, `--dsw-radius-xl` (20px) corners and 16px padding; inner row rules use the same 0.5px `--dsw-alias-border-l2` hairline.
- **Regression coverage**: client tests assert the card border, fill, radius, padding and row-rule tokens.

### 0.6.5

- Fixed trustProjectWhitelist=false: only repository allow entries are ignored; explicit project revokes remain effective.
- Fixed volatile logFile updates: the live logger switches to the new destination immediately.
- Improved the settings page to expose all 25 fields with JSON/list validation, including advanced rule, path and limit fields.
- Improved disableRules, extraRules and ignorePaths as genuine volatile fields with live rule rebuilds.

### 0.6.4

- **Dropdown popups now use DSH's shared Menu primitive**: native `<select>` controls were replaced by a button trigger plus the host's shared `Menu`, so the open panel matches General Settings' rounded surface, selected check, hover treatment and keyboard navigation. The trigger keeps the filled-selector styling and right-edge alignment; the client dependency is declared in `dsh.client.inject`.

### 0.6.3

- **General Settings-aligned controls**: text inputs, checkboxes and content-sized native selects now share a right edge, while labels stay left-aligned; selects use DSH General Settings' filled-selector background, hover and radius tokens instead of the non-existent `--dsw-specific-selector` fallback.

### 0.6.2

- **Settings navigation artwork**: the Settings sidebar now uses the DSH outline shield SVG at 16×16 with `currentColor` and the DSH 1.3px stroke. Gradients, fills and the custom inactive opacity were removed so the shell owns active/inactive colour.
- **Plugin-row and marketplace artwork is unchanged**: the full-colour shield remains the marketplace/plugin identity.

### 0.6.0

- **Fixed** (P1) `assigned-secret` / `assigned-secret-zh` false positives: `token: string`, `const token = getToken()`, `apiKey = config.apiKey`, `password = hash(input)` and `clientSecret = req.headers.authorization` no longer produce findings, while real literals (quoted, letters+digits, long mixed-case tokens) still do; a masked value already reported by a more specific rule on the same line is no longer duplicated.
- **Fixed** (P1) the first-push “scan the whole repository?” question is no longer permanently downgraded under approval policy `never`: nothing is asked or persisted, this push is diff-scanned, and a later interactive session asks again.
- **Improved** (P2) all 25 `lib/schema.mjs` fields are loose `Schema.any().default(...)` (descriptions and `.volatile()` kept), so the Loader no longer refuses to mount the plugin over a configuration typo; fallback and warnings moved to `lib/config.mjs`.
- **Improved** (P2) DSH 0.3 persistent shells are recognised: when the `bash` / `pwsh` definition description contains `persistent`, the call follows `persistentShellCommits` (legacy `terminal_send` names still work).
- **Improved** (P2) `extraRules[].precheck` is no longer dropped (string literal gate works; invalid types are dropped with a warning).
- **Improved** (P2) settings page: saves carry a revision snapshot and a concurrent change answers `409 conflict` with a re-confirm prompt (the draft is kept); a new Reset to defaults button removes this profile's overrides through `configEditor.edit(entry, (current, inherited) => ({ ...inherited }))`.
- **Improved** (P2) a non-loopback deployment shows “this deployment does not expose the plugin settings API (loopback only)” in both languages instead of a generic error.
- **Improved** (P2) commit/push calls targeting a remote execution host (`exec.host`) fail closed with `deny reason=remote-host`.
- **Improved** (P2) under `approval: never` the denial text and the `privacy_guard` tool failure explain that approval is disabled and the panel cannot lift the block.
- **Compatibility**: `engines.dsh` is now `^0.3.0-rc.4` and `engines.node` is `>=24.9`; 0.2.x users should stay on 0.5.3.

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

## Other plugins

- [DSH Task Notifier](https://github.com/lizhijie429/dsh-task-notifier)
- [Temp file](https://github.com/lizhijie429/dsh-root-temp-guard)
- [Runtime Gate](https://github.com/lizhijie429/dsh-plugin-runtime-gate)
