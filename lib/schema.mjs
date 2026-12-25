/**
 * Cordis `Config` schema for the plugin.
 *
 * The DSH loader validates profile `config:` against this schema before
 * `apply()` runs, and the settings subsystem derives its form from the schema
 * metadata. Fields marked `.volatile()` become live references: the loader
 * commits a change without remounting the plugin and emits
 * `loader/volatile-update`, which the plugin handles by re-normalizing config.
 *
 * Every field is deliberately a *loose* `Schema.any()` with a default. A strict
 * loader schema turns one typo (`persistentShellCommits: alow`) into a refused
 * plugin mount, which means no privacy guard at all; a loose schema lets the
 * loader accept the row and leaves validation to `lib/config.mjs`, which falls
 * back to the documented default and reports a warning in the plugin log. The
 * settings form is the plugin's own React page, so it does not depend on the
 * schema's per-field types either.
 *
 * Schemastery is vendored under `vendor/schemastery` because an externally
 * mounted plugin cannot resolve the host's `@deepseek-ai/*` packages.
 *
 * @module dsh-push-privacy-guard/schema
 */

import Schema from '../vendor/schemastery/index.mjs'

/** Config schema shown by the DSH settings form and enforced by the loader. */
export const Config = Schema.object({
  enabled: Schema.any().default(true).description('总开关 / master switch').volatile(),
  showInSettings: Schema.any()
    .default(false)
    .description('在 DSH 设置弹窗中显示入口 / show an entry in the DSH Settings dialog')
    .volatile(),
  interceptCommit: Schema.any()
    .default(true)
    .description('检查 git commit / check git commit')
    .volatile(),
  interceptPush: Schema.any()
    .default(true)
    .description('检查 git push 与 gh repo sync / check git push and gh repo sync')
    .volatile(),
  fullScanOnFirstPush: Schema.any()
    .default('ask')
    .description('首次推送是否先做全仓扫描（ask/always/never）/ first-push full scan mode')
    .volatile(),
  unresolvedRepo: Schema.any()
    .default('deny')
    .description('仓库无法定位时的策略（deny/allow）/ policy when the repository cannot be located')
    .volatile(),
  persistentShellCommits: Schema.any()
    .default('deny')
    .description('持久 shell 无法确认仓库路径时的策略（deny/allow）/ policy when a persistent shell repository cannot be proven')
    .volatile(),
  approvalScope: Schema.any()
    .default('global')
    .description('授权后记住的范围（global/project/session，项目级覆盖全局级）/ where approvals are remembered')
    .volatile(),
  projectWhitelistFile: Schema.any()
    .default('.dsh/privacy-guard-whitelist.json')
    .description('项目级白名单文件（相对仓库根目录）/ project whitelist file relative to the repo root')
    .volatile(),
  projectWhitelistEnabled: Schema.any()
    .default(true)
    .description('启用项目级白名单 / enable project whitelists')
    .volatile(),
  trustProjectWhitelist: Schema.any()
    .default(true)
    .description('信任仓库内项目白名单的放行条目（关闭则只允许项目撤销）/ trust repository-owned project allow entries')
    .volatile(),
  whitelistOnApprove: Schema.any()
    .default(true)
    .description('授权后自动写白名单 / add approved items to the whitelist')
    .volatile(),
  requireApprovalOnIncompleteScan: Schema.any()
    .default(true)
    .description('扫描不完整时要求授权 / require approval when the scan is incomplete')
    .volatile(),
  disableRules: Schema.any().default([]).description('关闭的内置规则 id / disabled built-in rule ids').volatile(),
  extraRules: Schema.any()
    .default([])
    .description('自定义规则数组（id/label/pattern/flags/severity/mask/capture/precheck）/ custom rules')
    .volatile(),
  ignorePaths: Schema.any().default([]).description('追加忽略的 glob / additional ignored globs').volatile(),
  whitelistFile: Schema.any().default('').description('白名单文件路径 / whitelist file path').volatile(),
  repoStateFile: Schema.any().default('').description('仓库状态文件路径 / repo-state file path').volatile(),
  logFile: Schema.any().default('').description('日志文件路径 / log file path').volatile(),
  maxTotalBytes: Schema.any().default(20 * 1024 * 1024).description('单次扫描总字节上限 / total byte cap').volatile(),
  maxFileBytes: Schema.any().default(1024 * 1024).description('单文件字节上限 / per-file byte cap').volatile(),
  maxFiles: Schema.any().default(5000).description('文件数上限 / file count cap').volatile(),
  maxCommits: Schema.any().default(100).description('提交/ref 数上限 / commit and ref cap').volatile(),
  maxFindings: Schema.any().default(200).description('命中条数上限 / finding cap').volatile(),
  maxApprovalItems: Schema.any().default(20).description('审批列表最多展示条数 / approval list size').volatile(),
  gitTimeoutMs: Schema.any().default(20000).description('单条 git 命令超时 / git timeout in ms').volatile(),
})

export default Config
