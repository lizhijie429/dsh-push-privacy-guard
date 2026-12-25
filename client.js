/**
 * Browser half of dsh-push-privacy-guard: one React settings page. The page is
 * always registered under `plugins.row.config` (key
 * `dsh-push-privacy-guard#push-privacy-guard`); the `settings.section` slot and
 * its navigation icon are registered only while `showInSettings` is true
 * (default false), following the value reported by the settings API.
 *
 * The page is rendered by the DSH Web client itself — no host-served HTML and
 * no iframe — so it inherits the host theme (`--dsw-alias-*` tokens), light and
 * dark switching, and the active `ctx.locale`. It reads and writes the masked
 * status API (`/privacy-guard/api`), which already enforces the DSH connection
 * authentication, a same-origin Origin check and a custom request header for
 * mutations.
 *
 * The layout follows the plugin's former standalone page: a hero, a read-only
 * runtime card, grouped configuration rows, pending blocks, global and project
 * allowlists, and a notes card.
 */

window.__ModuleLoader__.load({
  id: 'dsh-push-privacy-guard',
  factory(require) {
    const React = require('react')
    const { Menu, IconChevronDownOutlineRegular } = require('@deepseek-ai/dsh-client-ui-primitives/client')
    const h = React.createElement

    /** Gap between a hint bubble and the info button it belongs to. */
    const TIP_GAP = 10
    /** Keep a hint bubble this far away from the viewport edges. */
    const TIP_MARGIN = 8
    /**
     * Scroll handlers installed while a hint bubble is open, keyed by the
     * button that opened it. The page is rendered inside the settings scroll
     * pane, so scrolling moves the button away from a fixed bubble; the bubble
     * closes instead of pointing at nothing.
     */
    const TIP_SCROLL_HIDERS = new WeakMap()

    /** Locale namespace of this page's copy. */
    const NS = 'settings.push-privacy-guard'

    /**
     * Settings-navigation artwork: the DSH outline shield. The market row keeps
     * the full-colour plugin icon; this monochrome glyph only paints the
     * settings rail and inherits the shell's current text colour.
     */
    const SECTION_ICON = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="100%" height="100%" fill="none" stroke-width="1.3" aria-hidden="true"><path vector-effect="non-scaling-stroke" d="M6.80132 2.14853C7.70663 1.80917 8.70422 1.80919 9.60952 2.14859L14.1296 3.84317V7.11961C14.1296 11.6089 10.7615 13.5975 8.20543 14.5779C5.64931 13.5975 2.28052 11.6089 2.28052 7.11961V3.84317L6.80132 2.14853Z" stroke="currentColor" stroke-linejoin="round"></path></svg>`;

    /** Masked status API served by the host plugin. */
    const API = '/privacy-guard/api'

    /** Loader row id / settings section id and the key suffix of `plugins.row.config`. */
    const ROW_ID = 'push-privacy-guard'
    /** Package name; plugin-manager row key is `<package>#<row id>`. */
    const PACKAGE_NAME = 'dsh-push-privacy-guard'

    /** Whether the opt-in DSH Settings dialog entry is currently installed. */
    let showInSettingsEntry = false
    /** Installed by apply() to reconcile the optional settings.section slot. */
    let syncSettingsEntry = () => {}

    /**
     * Adopt the `showInSettings` value reported by the status API. The plugin
     * page calls this after every load/save so the DSH Settings entry follows
     * the saved value without a page refresh.
     * @param {any} payload - `GET /privacy-guard/api` response
     */
    function publishSettingsEntryVisibility(payload) {
      const fields = Array.isArray(payload?.fields) ? payload.fields : []
      const field = fields.find(item => item?.key === 'showInSettings')
      const next = field !== undefined ? field.value === true : payload?.config?.showInSettings === true
      if (next === showInSettingsEntry) return
      showInSettingsEntry = next
      syncSettingsEntry()
    }

    /**
     * Remembered repository path for the project allowlist card. The key is
     * kept from the former standalone page so an existing path survives the
     * upgrade.
     */
    const CWD_KEY = 'pg.cwd'

    /** Configuration groups, in display order. */
    const GROUPS = ['basic', 'policy', 'project', 'rules', 'limits', 'advanced']

    const zh = {
      // Settings → navigation label and page heading. Both use the plugin's
      // display name so the two settings surfaces stay consistent with the
      // plugin card on the Plugins page.
      label: '推送隐私检查',
      title: '推送隐私检查',
      subtitle: 'Push Privacy Guard · 全局 / 项目 / 会话放行与插件配置',
      loading: '加载中…',
      loadFailed: '加载失败：',
      retry: '重试',
      refresh: '刷新',
      saveConfig: '保存配置',
      saving: '保存中…',
      savedConfig: '已保存配置并立即生效。',
      resetConfig: '恢复默认',
      confirmResetConfig: '确定把全部字段恢复为继承值/默认值？本 profile 的覆盖项会被删除。',
      resetDone: '已恢复默认配置。',
      configConflict: '配置已在别处修改，已刷新，请重新确认后再次保存。',
      apiUnavailable: '当前部署未开放本插件的设置接口（仅回环地址可用）：请通过 127.0.0.1 / localhost 打开界面，或直接编辑 profile 的 cordis.patch.yml。',
      discard: '放弃修改',
      discarded: '已放弃未保存的修改。',
      noChanges: '没有需要保存的修改。',
      unsaved: '有 {count} 项修改未保存。',
      invalid: '有字段格式不正确，请先修正标红的字段。',
      range: '数值超出允许范围。',
      required: '不能为空。',
      saveConfigHint: '保存后热生效',
      statusTitle: '运行状态',
      statusHint: '只读',
      statusPlugin: '插件',
      statusChecks: '检查项',
      statusChecksValue: 'commit / push / gh repo sync',
      statusApprovalScope: '授权作用域',
      statusGlobal: '全局白名单',
      statusProject: '项目状态',
      statusPending: '最近拦截',
      statusRuntime: '运行时',
      enabled: '已启用',
      disabled: '已禁用',
      itemCount: '{count} 条',
      noRepoSelected: '未选择仓库',
      configTitle: '插件配置',
      configHint: '保存后热生效',
      group_basic: '基础',
      group_policy: '审批与策略',
      group_project: '项目白名单',
      group_rules: '规则与忽略',
      group_limits: '限制',
      group_advanced: '高级路径',
      field_enabled: '启用插件',
      field_showInSettings: '在 DSH 设置弹窗中显示入口',
      field_showInSettings_hint: '开启后，DSH 设置弹窗的左侧导航会显示「推送隐私检查」；关闭后仍可从「插件」页点击插件行打开本页面。保存后立即生效。',
      fieldHelp: '字段说明',
      field_interceptCommit: '检查 git commit',
      field_interceptPush: '检查 git push / gh repo sync',
      field_fullScanOnFirstPush: '首次推送全仓扫描',
      field_unresolvedRepo: '无法定位仓库',
      field_persistentShellCommits: '持久 shell 无法定位仓库时的提交推送',
      field_whitelistOnApprove: '审批后记住到白名单',
      field_requireApprovalOnIncompleteScan: '扫描不完整时需审批',
      field_approvalScope: '审批后记住范围',
      field_projectWhitelistFile: '项目白名单文件（相对仓库根）',
      field_projectWhitelistEnabled: '启用项目白名单',
      field_trustProjectWhitelist: '信任仓库自带的放行条目',
      field_disableRules: '禁用的内置规则 ID',
      field_extraRules: '自定义规则（JSON 数组）',
      field_ignorePaths: '追加忽略 glob',
      field_whitelistFile: '全局白名单文件（留空用默认状态路径）',
      field_repoStateFile: '仓库状态文件（留空用默认状态路径）',
      field_logFile: '日志文件（留空用默认状态路径）',
      field_maxTotalBytes: '单次扫描总字节上限',
      field_maxFileBytes: '单文件字节上限',
      field_maxFiles: '文件数上限',
      field_maxCommits: '提交/ref 数上限',
      field_maxFindings: '命中条数上限',
      field_maxApprovalItems: '审批面板最多展示条数',
      field_gitTimeoutMs: '单次 git 超时（毫秒）',
      invalidJson: 'JSON 格式无效。',
      invalidArray: '必须是 JSON 数组。',
      invalidRule: '每条自定义规则都必须包含非空的 id 和 pattern。',
      invalidList: '列表条目必须是非空字符串。',
      option_ask: '询问',
      option_always: '总是',
      option_never: '从不',
      option_deny: '拒绝',
      option_allow: '允许',
      option_global: '全局',
      option_project: '项目',
      option_session: '会话',
      pendingTitle: '最近拦截',
      pendingHint: '可一键放行',
      pendingEmpty: '最近没有拦截记录。',
      colId: 'ID',
      colRule: '规则',
      colMasked: '掩码',
      colFile: '文件',
      colGrant: '放行',
      colType: '类型',
      allowGlobal: '→ 全局',
      allowProject: '→ 项目',
      globalTitle: '全局白名单',
      globalEmpty: '暂无条目。',
      typeAllowed: '允许',
      typeRevoked: '撤销',
      revoke: '删除',
      clearGlobal: '清空全局白名单',
      confirmClearGlobal: '确定清空全局白名单？',
      clearProject: '清空项目白名单',
      confirmClearProject: '确定清空项目白名单？',
      projectTitle: '项目白名单',
      projectPathLabel: '仓库根目录',
      projectPathPlaceholder: '仓库绝对路径，例如 D:\\Work\\repo',
      projectLoad: '加载',
      projectEmpty: '填写仓库路径后加载。',
      loadProjectFirst: '先填写并加载仓库路径。',
      noticeTitle: '说明',
      notice1:
        '会话级放行只在当前会话内存中有效，请在对话中让助手调用 privacy_guard 工具，或使用 /privacy-guard session 管理。',
      notice2: '项目白名单仅接受本仓库根目录内的文件；符号链接或越界路径会被忽略。',
      notice3:
        '放行操作只针对“最近拦截”里的条目，避免误放行未知内容；所有请求都先经过 DSH 连接认证并校验同源。',
      allowedGlobal: '已加入全局白名单。',
      allowedProject: '已加入项目白名单。',
      revoked: '已删除该条目。',
      clearedGlobal: '已清空全局白名单。',
      clearedProject: '已清空项目白名单。',
      noFields: '没有可编辑字段。',
      projectWarning: '项目白名单不可用：{warning}',
    }

    const en = {
      // Settings → navigation label and page heading; see the Chinese note.
      label: 'Push Privacy Guard',
      title: 'Push Privacy Guard',
      subtitle: 'Push Privacy Guard · global, project and session approvals plus plugin configuration',
      loading: 'Loading…',
      loadFailed: 'Failed to load: ',
      retry: 'Retry',
      refresh: 'Refresh',
      saveConfig: 'Save configuration',
      saving: 'Saving…',
      savedConfig: 'Configuration saved and applied immediately.',
      resetConfig: 'Reset to defaults',
      confirmResetConfig: 'Reset every field to its inherited/default value? This removes this profile’s overrides.',
      resetDone: 'Configuration reset to defaults.',
      configConflict: 'The configuration changed elsewhere; the page was refreshed — review it and confirm again.',
      apiUnavailable: 'This deployment does not expose the plugin settings API (loopback addresses only). Open the UI through 127.0.0.1 / localhost, or edit the profile cordis.patch.yml directly.',
      discard: 'Discard changes',
      discarded: 'Unsaved changes discarded.',
      noChanges: 'Nothing to save.',
      unsaved: '{count} unsaved change(s).',
      invalid: 'Some fields are invalid; fix the highlighted fields first.',
      range: 'The value is outside the allowed range.',
      required: 'This field is required.',
      saveConfigHint: 'Applies immediately',
      statusTitle: 'Runtime status',
      statusHint: 'Read-only',
      statusPlugin: 'Plugin',
      statusChecks: 'Checks',
      statusChecksValue: 'commit / push / gh repo sync',
      statusApprovalScope: 'Approval scope',
      statusGlobal: 'Global allowlist',
      statusProject: 'Project',
      statusPending: 'Recent blocks',
      statusRuntime: 'Runtime files',
      enabled: 'Enabled',
      disabled: 'Disabled',
      itemCount: '{count} item(s)',
      noRepoSelected: 'No repository selected',
      configTitle: 'Plugin configuration',
      configHint: 'Applies immediately',
      group_basic: 'Basics',
      group_policy: 'Approvals and policy',
      group_project: 'Project allowlist',
      group_rules: 'Rules and ignores',
      group_limits: 'Limits',
      group_advanced: 'Advanced paths',
      field_enabled: 'Enable plugin',
      field_showInSettings: 'Show entry in DSH Settings dialog',
      field_showInSettings_hint: 'When on, “Push Privacy Guard” appears in the DSH Settings dialog navigation. When off, open this page from the plugin row on the Plugins page. Applies after saving.',
      fieldHelp: 'Field help',
      field_interceptCommit: 'Check git commit',
      field_interceptPush: 'Check git push / gh repo sync',
      field_fullScanOnFirstPush: 'First-push full scan',
      field_unresolvedRepo: 'Unresolved repository',
      field_persistentShellCommits: 'Persistent-shell commits when cwd is unknown',
      field_whitelistOnApprove: 'Remember approvals',
      field_requireApprovalOnIncompleteScan: 'Approve incomplete scans',
      field_approvalScope: 'Approval scope',
      field_projectWhitelistFile: 'Project allowlist file (repo-relative)',
      field_projectWhitelistEnabled: 'Enable project allowlist',
      field_trustProjectWhitelist: 'Trust repository allow entries',
      field_disableRules: 'Disabled built-in rule IDs',
      field_extraRules: 'Custom rules (JSON array)',
      field_ignorePaths: 'Additional ignored globs',
      field_whitelistFile: 'Global whitelist file (empty uses the state default)',
      field_repoStateFile: 'Repository-state file (empty uses the state default)',
      field_logFile: 'Log file (empty uses the state default)',
      field_maxTotalBytes: 'Total scan byte cap',
      field_maxFileBytes: 'Per-file byte cap',
      field_maxFiles: 'File-count cap',
      field_maxCommits: 'Commit/ref cap',
      field_maxFindings: 'Finding cap',
      field_maxApprovalItems: 'Max findings shown in approval',
      field_gitTimeoutMs: 'Git command timeout (ms)',
      invalidJson: 'Invalid JSON.',
      invalidArray: 'Expected a JSON array.',
      invalidRule: 'Every custom rule needs a non-empty id and pattern.',
      invalidList: 'List entries must be non-empty strings.',
      option_ask: 'Ask',
      option_always: 'Always',
      option_never: 'Never',
      option_deny: 'Deny',
      option_allow: 'Allow',
      option_global: 'Global',
      option_project: 'Project',
      option_session: 'Session',
      pendingTitle: 'Recent blocks',
      pendingHint: 'Allow with one click',
      pendingEmpty: 'No recent blocks.',
      colId: 'ID',
      colRule: 'Rule',
      colMasked: 'Masked',
      colFile: 'File',
      colGrant: 'Allow',
      colType: 'Type',
      allowGlobal: '→ Global',
      allowProject: '→ Project',
      globalTitle: 'Global allowlist',
      globalEmpty: 'No entries.',
      typeAllowed: 'Allowed',
      typeRevoked: 'Revoked',
      revoke: 'Delete',
      clearGlobal: 'Clear global allowlist',
      confirmClearGlobal: 'Clear the global allowlist?',
      clearProject: 'Clear project allowlist',
      confirmClearProject: 'Clear the project allowlist?',
      projectTitle: 'Project allowlist',
      projectPathLabel: 'Repository root',
      projectPathPlaceholder: 'Absolute repository path, e.g. D:\\Work\\repo',
      projectLoad: 'Load',
      projectEmpty: 'Enter a repository path, then load it.',
      loadProjectFirst: 'Enter and load a repository path first.',
      noticeTitle: 'Notes',
      notice1:
        'Session approvals live only in the current session. Ask the assistant to call the privacy_guard tool, or manage them with /privacy-guard session.',
      notice2: 'The project allowlist only accepts files under the repository root; symlinks and out-of-tree paths are ignored.',
      notice3:
        'Allow actions apply only to recent blocks, so unknown content is never approved blindly. Every request passes DSH connection authentication and a same-origin check.',
      allowedGlobal: 'Added to the global allowlist.',
      allowedProject: 'Added to the project allowlist.',
      revoked: 'Entry removed.',
      clearedGlobal: 'Global allowlist cleared.',
      clearedProject: 'Project allowlist cleared.',
      noFields: 'No editable fields.',
      projectWarning: 'The project allowlist is unavailable: {warning}',
    }

    /**
     * Page CSS. Only `--dsw-alias-*` tokens are referenced, so the page follows
     * the host's light and dark themes instead of hard-coding a palette.
     */
    const CSS = `
.pg-page { display: grid; gap: 16px; width: 100%; max-width: 1080px; color: var(--dsw-alias-label-primary, inherit); font: inherit; }
.pg-hero { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; }
.pg-title { margin: 0 0 4px; font-size: 22px; line-height: 30px; font-weight: 600; }
.pg-subtitle { margin: 0; color: var(--dsw-alias-label-secondary, rgba(127, 127, 127, 0.95)); font-size: 13px; line-height: 20px; }
.pg-badge { flex: 0 0 auto; padding: 4px 10px; border-radius: 999px; background: var(--dsw-alias-bg-layer-2, rgba(127, 127, 127, 0.1)); color: var(--dsw-alias-brand-primary, #4c8dff); font-size: 12px; font-weight: 600; white-space: nowrap; }
.pg-grid { display: grid; grid-template-columns: minmax(0, 1fr); gap: 16px; align-items: start; }
.pg-card { display: grid; gap: 10px; min-width: 0; padding: 16px; border: 0.5px solid var(--dsw-alias-settings-card-stroke, var(--dsw-alias-border-l4, rgba(127, 127, 127, 0.38))); border-radius: var(--dsw-radius-xl, 20px); background: var(--dsw-alias-settings-card-fill, var(--dsw-alias-bg-layer-2, transparent)); }
.pg-card--wide { grid-column: 1 / -1; }
.pg-card-title { display: flex; align-items: baseline; justify-content: space-between; gap: 8px; }
.pg-card-heading { margin: 0; font-size: 15px; line-height: 22px; font-weight: 600; }
.pg-card-hint { color: var(--dsw-alias-label-secondary, rgba(127, 127, 127, 0.95)); font-size: 12px; font-weight: 400; }
.pg-group { display: grid; gap: 2px; }
.pg-group-fields { display: grid; grid-template-columns: minmax(0, 1fr); gap: 0; }
.pg-group-title { margin: 4px 0 0; color: var(--dsw-alias-label-secondary, rgba(127, 127, 127, 0.95)); font-size: 11px; line-height: 16px; font-weight: 600; letter-spacing: 0.04em; text-transform: uppercase; }
.pg-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 2px 12px; align-items: start; padding: 7px 0; border-bottom: 0.5px solid var(--dsw-alias-border-l2, rgba(127, 127, 127, 0.18)); }
.pg-row:last-child { border-bottom: 0; }
.pg-row-label { grid-column: 1; grid-row: 1; display: flex; align-items: center; gap: 6px; min-width: 0; padding-top: 6px; font-size: 13px; line-height: 18px; }
.pg-row-label-text { min-width: 0; cursor: default; }
.pg-info { position: relative; display: inline-flex; align-items: center; justify-content: center; width: 18px; height: 18px; margin: 0 -4px 0 -2px; padding: 0; border: 0; border-radius: 50%; background: transparent; color: var(--dsw-alias-label-secondary, rgba(127, 127, 127, 0.8)); font: inherit; cursor: help; }
.pg-info:hover, .pg-info:focus-visible { color: var(--dsw-alias-brand-primary, #4c8dff); }
.pg-info:focus-visible { outline: 2px solid var(--dsw-alias-brand-primary, #4c8dff); outline-offset: 1px; }
.pg-info svg { display: block; width: 14px; height: 14px; }
.pg-tip { position: fixed; left: 0; top: 0; z-index: 60; box-sizing: border-box; width: max-content; max-width: min(280px, calc(100vw - 16px)); padding: 8px 12px; border: 1px solid rgba(255, 255, 255, 0.12); border-radius: 6px; background: #303133; color: #fff; font-size: 12px; line-height: 18px; font-weight: 400; text-align: left; white-space: normal; overflow-wrap: anywhere; box-shadow: 0 8px 20px rgba(0, 0, 0, 0.18); opacity: 0; visibility: hidden; transform: translateY(4px); pointer-events: none; transition: opacity 0.18s ease, transform 0.18s ease, visibility 0.18s; }
.pg-tip[data-placement="below"] { transform: translateY(-4px); }
.pg-tip[data-open] { opacity: 1; visibility: visible; transform: translateY(0); }
.pg-tip::after { content: ""; position: absolute; left: var(--pg-tip-arrow, 50%); width: 8px; height: 8px; border-radius: 1px; background: #303133; }
.pg-tip:not([data-placement="below"])::after { top: 100%; transform: translate(-50%, -50%) rotate(45deg); }
.pg-tip[data-placement="below"]::after { top: 0; transform: translate(-50%, -50%) rotate(45deg); }
.pg-row-control { display: flex; grid-column: 2; grid-row: 1; align-items: center; justify-content: flex-end; gap: 8px; min-width: 0; }
.pg-row-message { display: grid; grid-column: 2; grid-row: 2; width: 220px; max-width: 100%; }
.pg-row--wide { grid-template-columns: minmax(0, 1fr); }
.pg-row--wide .pg-row-label { grid-column: 1; grid-row: 1; padding-top: 0; }
.pg-row--wide .pg-row-control { grid-column: 1; grid-row: 2; justify-content: flex-start; }
.pg-row--wide .pg-row-message { grid-column: 1; grid-row: 3; width: auto; }
.pg-error { margin: 0; color: var(--dsw-alias-state-error-primary, #d9534f); font-size: 11px; line-height: 16px; }
.pg-error-note { margin: 0; color: var(--dsw-alias-state-error-primary, #d9534f); font-size: 12px; line-height: 18px; }
.pg-input { width: 220px; max-width: 100%; box-sizing: border-box; height: 32px; padding: 0 10px; border: 0.5px solid var(--dsw-alias-border-l4, rgba(127, 127, 127, 0.38)); border-radius: 12px; background: var(--dsw-alias-bg-layer-1, transparent); color: var(--dsw-alias-label-primary, inherit); font: inherit; font-size: 14px; line-height: 22px; }
.pg-input:hover:not(:disabled) { border-color: var(--dsw-alias-border-l3, rgba(127, 127, 127, 0.48)); }
.pg-input:focus-visible { border-color: var(--dsw-alias-state-business-primary, #4176e6); outline: 2px solid var(--dsw-alias-state-business-primary, #4176e6); outline-offset: 1px; }
.pg-input[aria-invalid="true"] { border-color: var(--dsw-alias-state-error-primary, #d9534f); }
.pg-select { display: inline-flex; align-items: center; gap: 12px; height: 36px; padding: 0 14px; border: 0; border-radius: var(--dsw-radius-md, 12px); background: var(--dsw-alias-bg-module-platform, #f5f6f7); color: var(--dsw-alias-label-primary, inherit); font: inherit; font-size: 14px; line-height: 22px; white-space: nowrap; cursor: pointer; }
.pg-select:hover:not(:disabled) { background: var(--dsw-alias-interactive-bg-hover, var(--dsw-alias-bg-module-platform, #f5f6f7)); }
.pg-select:focus-visible { outline: 2px solid var(--dsw-alias-state-business-primary, #4176e6); outline-offset: 1px; }
.pg-select[aria-invalid="true"] { box-shadow: inset 0 0 0 1px var(--dsw-alias-state-error-primary, #d9534f); }
.pg-select-label { min-width: 0; overflow: hidden; text-overflow: ellipsis; }
.pg-select-chevron { flex: none; }
.pg-input:disabled { opacity: 0.6; cursor: not-allowed; }
.pg-input--number { width: 120px; }
.pg-textarea { height: auto; min-height: 72px; padding: 8px 10px; resize: vertical; font-family: ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", monospace; line-height: 18px; }
.pg-row--wide .pg-textarea { width: 100%; max-width: 100%; }
.pg-check { width: 34px; height: 18px; margin: 0; accent-color: var(--dsw-alias-brand-primary, #4c8dff); cursor: pointer; }
.pg-toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-top: 4px; }
.pg-button { padding: 6px 12px; border: 1px solid var(--dsw-alias-border-l1, rgba(127, 127, 127, 0.32)); border-radius: 8px; background: transparent; color: var(--dsw-alias-label-primary, inherit); font: inherit; font-size: 13px; line-height: 18px; white-space: nowrap; cursor: pointer; }
.pg-button:hover:not(:disabled) { border-color: var(--dsw-alias-brand-primary, #4c8dff); color: var(--dsw-alias-brand-primary, #4c8dff); }
.pg-button:focus-visible { outline: 2px solid var(--dsw-alias-brand-primary, #4c8dff); outline-offset: 2px; }
.pg-button:disabled { opacity: 0.55; cursor: not-allowed; }
.pg-button--primary { border-color: var(--dsw-alias-brand-primary, #4c8dff); background: var(--dsw-alias-brand-primary, #4c8dff); color: #fff; font-weight: 600; }
.pg-button--primary:hover:not(:disabled) { color: #fff; filter: brightness(1.06); }
.pg-button--link { padding: 2px 4px; border: 0; background: transparent; color: var(--dsw-alias-brand-primary, #4c8dff); }
.pg-button--danger { border-color: transparent; background: transparent; color: var(--dsw-alias-state-error-primary, #d9534f); }
.pg-button--danger:hover:not(:disabled) { border-color: transparent; color: var(--dsw-alias-state-error-primary, #d9534f); filter: brightness(1.08); }
.pg-note { margin: 0; color: var(--dsw-alias-label-secondary, rgba(127, 127, 127, 0.95)); font-size: 12px; line-height: 18px; }
.pg-empty { margin: 0; padding: 12px 0; color: var(--dsw-alias-label-secondary, rgba(127, 127, 127, 0.95)); font-size: 12px; line-height: 18px; }
.pg-kv { display: grid; grid-template-columns: 120px minmax(0, 1fr); gap: 6px 10px; margin: 0; font-size: 12px; line-height: 18px; }
.pg-kv dt { color: var(--dsw-alias-label-secondary, rgba(127, 127, 127, 0.95)); }
.pg-kv dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
.pg-pill { display: inline-block; padding: 1px 7px; border-radius: 999px; background: var(--dsw-alias-bg-layer-2, rgba(127, 127, 127, 0.1)); color: var(--dsw-alias-brand-primary, #4c8dff); font-size: 11px; line-height: 16px; white-space: nowrap; }
.pg-pill--danger { border: 1px solid var(--dsw-alias-state-error-primary, #d9534f); background: transparent; color: var(--dsw-alias-state-error-primary, #d9534f); }
.pg-dot { display: inline-block; width: 8px; height: 8px; margin-right: 6px; border-radius: 50%; background: var(--dsw-alias-state-success-primary, #3fa45b); }
.pg-dot--off { background: var(--dsw-alias-state-idle-primary, rgba(127, 127, 127, 0.6)); }
.pg-warn { color: var(--dsw-alias-state-warn-primary, #b7791f); }
.pg-table { width: 100%; border-collapse: collapse; font-size: 12px; }
.pg-table-wrap { width: 100%; overflow-x: auto; }
.pg-table th, .pg-table td { padding: 7px 6px; border-bottom: 1px solid var(--dsw-alias-border-l1, rgba(127, 127, 127, 0.28)); text-align: left; vertical-align: top; }
.pg-table th { color: var(--dsw-alias-label-secondary, rgba(127, 127, 127, 0.95)); font-size: 11px; font-weight: 600; letter-spacing: 0.02em; text-transform: uppercase; }
.pg-table tr:last-child td { border-bottom: 0; }
.pg-mono { font-family: ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", monospace; font-size: 11px; }
.pg-path { color: var(--dsw-alias-label-secondary, rgba(127, 127, 127, 0.95)); font-family: ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", monospace; font-size: 11px; overflow-wrap: anywhere; }
.pg-notice { display: grid; gap: 4px; padding: 10px 12px; border: 1px solid var(--dsw-alias-border-l1, rgba(127, 127, 127, 0.28)); border-radius: 10px; background: var(--dsw-alias-bg-layer-2, rgba(127, 127, 127, 0.06)); font-size: 12px; line-height: 18px; }
.pg-toast { position: fixed; right: 18px; bottom: 18px; z-index: 30; max-width: 420px; padding: 10px 14px; border: 1px solid var(--dsw-alias-border-l1, rgba(127, 127, 127, 0.28)); border-radius: 10px; background: var(--dsw-alias-bg-overlay, var(--dsw-alias-bg-layer-2, #fff)); color: var(--dsw-alias-label-primary, inherit); font-size: 13px; line-height: 19px; }
.pg-toast--error { border-color: var(--dsw-alias-state-error-primary, #d9534f); }
.pg-toast--success { border-color: var(--dsw-alias-state-success-primary, #3fa45b); }
@media (max-width: 860px) {
  .pg-kv { grid-template-columns: 100px minmax(0, 1fr); }
  .pg-row { grid-template-columns: minmax(0, 1fr); }
  .pg-row-label { grid-column: 1; grid-row: 1; padding-top: 0; }
  .pg-row-control { grid-column: 1; grid-row: 2; justify-content: flex-start; }
  .pg-row-message { grid-column: 1; grid-row: 3; width: auto; }
  .pg-input { width: 180px; }
}
`

    function translate(props) {
      return typeof props.t === 'function' ? props.t : key => key
    }

    function countText(t, count) {
      return t('itemCount').replace('{count}', String(count))
    }

    function readCwd() {
      try {
        return globalThis.localStorage?.getItem(CWD_KEY) ?? ''
      } catch {
        return ''
      }
    }

    function writeCwd(value) {
      try {
        globalThis.localStorage?.setItem(CWD_KEY, value)
      } catch {
        /* storage is optional */
      }
    }

    /**
     * Fetch the status API. Reads carry the custom header too, so a cross-site
     * document cannot even navigate to this response and read it cross-origin.
     */
    async function request(path, options) {
      const response = await fetch(path, {
        ...options,
        headers: {
          'Content-Type': 'application/json',
          'X-Privacy-Guard': '1',
          ...(options && options.headers),
        },
        cache: 'no-store',
      })
      let payload
      try {
        payload = await response.json()
      } catch {
        // A non-JSON body is what a deployment that does not serve these routes
        // answers (an HTML page or a bare 404), so keep the shape detectable.
        throw failureError(`HTTP ${response.status}`, response.status, undefined, true)
      }
      if (payload === null || typeof payload !== 'object' || payload.ok !== true) {
        throw failureError(payload?.error || `HTTP ${response.status}`, response.status, payload)
      }
      return payload
    }

    /** An API failure that keeps the HTTP status and JSON payload for classification. */
    function failureError(message, status, payload, invalid = false) {
      const error = new Error(message)
      error.status = status
      error.payload = payload
      error.invalid = invalid
      return error
    }

    /** Whether a failed save lost the race with another configuration writer. */
    function isConflictFailure(failure) {
      if (Number(failure?.status) === 409) return true
      return failure?.payload?.error === 'conflict'
    }

    /**
     * Whether this deployment simply does not serve the plugin's settings API.
     *
     * The routes only register on a loopback DSH web server, so a non-loopback
     * deployment answers 404 — or an HTML page this page cannot parse.
     */
    function isSettingsApiUnavailable(failure) {
      const status = Number(failure?.status)
      if (status === 404 || status === 405) return true
      if (failure?.invalid === true && (status === 200 || status === 204 || status === 0)) return true
      return /^HTTP (?:404|405)$/.test(String(failure?.message ?? ''))
    }

    function splitListDraft(raw) {
      if (Array.isArray(raw)) return raw.map(String).map(value => value.trim()).filter(Boolean)
      return String(raw ?? '')
        .split(/[\r\n,]+/)
        .map(value => value.trim())
        .filter(Boolean)
    }

    function parseJsonDraft(raw) {
      if (typeof raw !== 'string') return raw
      return JSON.parse(raw)
    }

    /** Turn API fields into editable draft values. */
    function readDraft(fields) {
      const draft = {}
      for (const field of fields || []) {
        if (field.type === 'boolean') draft[field.key] = field.value !== false
        else if (field.type === 'number') draft[field.key] = field.value == null ? String(field.min ?? 0) : String(field.value)
        else if (field.type === 'list') draft[field.key] = Array.isArray(field.value) ? field.value.join('\n') : ''
        else if (field.type === 'json') draft[field.key] = JSON.stringify(field.value ?? [], null, 2)
        else draft[field.key] = field.value == null ? '' : String(field.value)
      }
      return draft
    }

    /** Field values the Host reported: the revision this page edits. */
    function baseValues(fields) {
      const base = {}
      for (const field of fields || []) base[field.key] = field.value
      return base
    }

    /** Parse one draft field into the JSON-shaped value the Host expects. */
    function draftValue(field, raw) {
      if (field.type === 'boolean') return raw === true
      if (field.type === 'number') {
        const value = Number(raw)
        if (!Number.isFinite(value)) throw new TypeError('invalid number')
        return value
      }
      if (field.type === 'list') return splitListDraft(raw)
      if (field.type === 'json') return parseJsonDraft(raw)
      return String(raw ?? '').trim()
    }

    /** Every editable field's draft value, as the Host expects them. */
    function draftValues(fields, draft) {
      const values = {}
      for (const field of fields || []) values[field.key] = draftValue(field, draft[field.key])
      return values
    }

    /**
     * Merge fields the Host added since the page loaded into an existing draft
     * without touching edits. A preserved refresh otherwise leaves those keys
     * absent, and Save would post `undefined` for them.
     */
    function mergeMissingFields(draft, fields) {
      const fresh = readDraft(fields)
      let merged = null
      for (const key of Object.keys(fresh)) {
        if (!(key in draft)) {
          merged = merged ?? { ...draft }
          merged[key] = fresh[key]
        }
      }
      return merged ?? draft
    }

    /** Whether one draft value still matches the value the Host reported. */
    function sameDraftValue(left, right) {
      if (typeof left === 'boolean' || typeof right === 'boolean') return left === right
      return String(left ?? '') === String(right ?? '')
    }

    /** Count fields whose draft differs from the last loaded status. */
    function countDraftChanges(fields, draft, pristine) {
      let changed = 0
      for (const field of fields || []) {
        if (!sameDraftValue(draft[field.key], pristine[field.key])) changed += 1
      }
      return changed
    }

    /**
     * Validate draft values before hitting the Host. The API rejects the same
     * values, but surfacing errors next to the field keeps the message in the
     * page's language and points at the control that needs fixing.
     */
    function validateDraft(fields, draft, t) {
      const errors = {}
      for (const field of fields || []) {
        const value = draft[field.key]
        if (field.type === 'number') {
          const number = Number(value)
          const min = field.min ?? Number.NEGATIVE_INFINITY
          const max = field.max ?? Number.POSITIVE_INFINITY
          if (!Number.isInteger(number) || number < min || number > max) errors[field.key] = t('range')
        } else if (field.type === 'string' && field.allowEmpty !== true && String(value ?? '').trim().length === 0) {
          errors[field.key] = t('required')
        } else if (field.type === 'list') {
          if (splitListDraft(value).some(entry => entry.length === 0)) errors[field.key] = t('invalidList')
        } else if (field.type === 'json') {
          let parsed
          try {
            parsed = parseJsonDraft(value)
          } catch {
            errors[field.key] = t('invalidJson')
            continue
          }
          if (field.array === true && !Array.isArray(parsed)) {
            errors[field.key] = t('invalidArray')
          } else if (field.itemType === 'rule' && parsed.some(rule =>
            rule === null || typeof rule !== 'object' || Array.isArray(rule) ||
            typeof rule.id !== 'string' || rule.id.trim().length === 0 ||
            typeof rule.pattern !== 'string' || rule.pattern.length === 0,
          )) {
            errors[field.key] = t('invalidRule')
          }
        }
      }
      return { errors, ok: Object.keys(errors).length === 0 }
    }

    function note(t, text) {
      return h('p', { className: 'pg-note' }, text)
    }

    function empty(t, text) {
      return h('p', { className: 'pg-empty' }, text)
    }

    /** One field's localized label, with the raw key as a fallback. */
    function fieldLabel(t, field) {
      const key = `field_${field.key}`
      const value = t(key)
      return value === key ? field.key : value
    }

    /**
     * Compute where a hint bubble fits around its info button.
     *
     * The bubble is `position: fixed`, so the settings scroll pane can no
     * longer clip it; it is centred on the button and then clamped to the
     * viewport, flipping below the button when there is no room above. The
     * arrow offset keeps the pointer on the button after horizontal clamping.
     */
    function tipPlacement(anchor, size, viewport) {
      const width = Math.min(size.width, Math.max(0, viewport.width - TIP_MARGIN * 2))
      const left = Math.min(
        Math.max(TIP_MARGIN, anchor.left + anchor.width / 2 - width / 2),
        Math.max(TIP_MARGIN, viewport.width - width - TIP_MARGIN),
      )
      const above = anchor.top - size.height - TIP_GAP >= TIP_MARGIN
      const top = above ? anchor.top - size.height - TIP_GAP : anchor.bottom + TIP_GAP
      const maxTop = Math.max(TIP_MARGIN, viewport.height - size.height - TIP_MARGIN)
      const arrow = Math.min(Math.max(anchor.left + anchor.width / 2 - left, 14), Math.max(14, width - 14))
      return {
        left: Math.round(left),
        top: Math.round(Math.min(Math.max(TIP_MARGIN, top), maxTop)),
        placement: above ? 'above' : 'below',
        arrow: Math.round(arrow),
      }
    }

    /**
     * Reveal one hint bubble. The bubble is invisible while hidden but still
     * laid out, so its size can be measured before placement; measuring at the
     * viewport origin keeps the previous position out of that measurement.
     */
    function showTip(info) {
      if (!info || typeof info.querySelector !== 'function') return
      const tip = info.querySelector('.pg-tip')
      const view = info.ownerDocument?.defaultView
      if (tip === null || view === undefined || view === null) return
      hideTip(info)
      tip.style.maxWidth = ''
      tip.style.left = '0px'
      tip.style.top = '0px'
      const viewport = { width: view.innerWidth, height: view.innerHeight }
      let size = { width: tip.offsetWidth, height: tip.offsetHeight }
      const limit = Math.max(0, viewport.width - TIP_MARGIN * 2)
      if (size.width > limit) {
        tip.style.maxWidth = `${limit}px`
        size = { width: tip.offsetWidth, height: tip.offsetHeight }
      }
      const box = tipPlacement(info.getBoundingClientRect(), size, viewport)
      tip.style.left = `${box.left}px`
      tip.style.top = `${box.top}px`
      tip.style.setProperty('--pg-tip-arrow', `${box.arrow}px`)
      tip.dataset.placement = box.placement
      tip.dataset.open = 'true'
      info.setAttribute('aria-expanded', 'true')
      const onScroll = () => hideTip(info)
      TIP_SCROLL_HIDERS.set(info, onScroll)
      view.addEventListener('scroll', onScroll, true)
    }

    /**
     * Hide one hint bubble and release the scroll listener installed by
     * {@link showTip}.
     */
    function hideTip(info) {
      if (!info) return
      const tip = typeof info.querySelector === 'function' ? info.querySelector('.pg-tip') : null
      if (tip !== null) {
        delete tip.dataset.open
        delete tip.dataset.placement
        tip.style.left = ''
        tip.style.top = ''
        tip.style.maxWidth = ''
        tip.style.removeProperty('--pg-tip-arrow')
      }
      try {
        info.setAttribute('aria-expanded', 'false')
      } catch {
        // A detached node during teardown is not an error.
      }
      const onScroll = TIP_SCROLL_HIDERS.get(info)
      if (onScroll === undefined) return
      info.ownerDocument?.defaultView?.removeEventListener('scroll', onScroll, true)
      TIP_SCROLL_HIDERS.delete(info)
    }

    /**
     * Small focusable info affordance after a field label: hovering, focusing
     * or pressing it reveals the row hint in a viewport-clamped dark bubble.
     * The bubble carries the hint id, so the row's control and the button
     * itself are described by the same text for screen readers, and
     * `aria-expanded` reports whether the hint is currently shown.
     */
    function fieldInfo(text, id, label) {
      if (text === undefined || text === null || String(text).length === 0) return null
      return h(
        'button',
        {
          type: 'button',
          className: 'pg-info',
          'aria-label': label ?? text,
          'aria-describedby': id,
          'aria-expanded': 'false',
          onMouseEnter: event => showTip(event.currentTarget),
          onMouseLeave: event => hideTip(event.currentTarget),
          onFocus: event => showTip(event.currentTarget),
          onBlur: event => hideTip(event.currentTarget),
          onKeyDown: event => {
            if (event.key === 'Escape') {
              hideTip(event.currentTarget)
              event.currentTarget.blur?.()
            }
          },
        },
        h(
          'svg',
          { viewBox: '0 0 16 16', 'aria-hidden': 'true', focusable: 'false' },
          h('circle', { cx: 8, cy: 8, r: 6.4, fill: 'none', stroke: 'currentColor', strokeWidth: 1.3 }),
          h('circle', { cx: 8, cy: 5.1, r: 0.95, fill: 'currentColor' }),
          h('path', {
            d: 'M8 7.3v3.9',
            fill: 'none',
            stroke: 'currentColor',
            strokeWidth: 1.3,
            strokeLinecap: 'round',
          }),
        ),
        h('span', { className: 'pg-tip', id, role: 'tooltip' }, text),
      )
    }

    /** Localize a known enum value, falling back to the value itself. */
    function optionLabel(t, value) {
      const key = { global: 'option_global', project: 'option_project', session: 'option_session' }[value]
      return key === undefined ? String(value ?? '') : t(key)
    }

    function cardTitle(t, titleKey, hintKey) {
      return h(
        'div',
        { className: 'pg-card-title' },
        h('h3', { className: 'pg-card-heading' }, t(titleKey)),
        hintKey === undefined ? null : h('span', { className: 'pg-card-hint' }, t(hintKey)),
      )
    }

    /** Render a table with a header row, or the empty-state line. */
    function table(t, headers, rows, emptyKey) {
      if (rows.length === 0) return empty(t, t(emptyKey))
      return h(
        'div',
        { className: 'pg-table-wrap' },
        h(
          'table',
          { className: 'pg-table' },
          h(
            'thead',
            null,
            h(
              'tr',
              null,
              headers.map((header, index) => h('th', { key: `${index}-${header}`, scope: 'col' }, header)),
            ),
          ),
          h('tbody', null, rows),
        ),
      )
    }

    /** Plugin-manager row page: the Plugins page already shows the row title. */
    function RowConfigPage(props) {
      if (props.view !== undefined && props.view !== 'page') return null
      return h(SettingsPage, { ...props, showHeader: false })
    }

    function SettingsPage(props) {
      const t = translate(props)
      const [data, setData] = React.useState(null)
      const [status, setStatus] = React.useState('loading')
      const [error, setError] = React.useState('')
      const [draft, setDraft] = React.useState({})
      const [errors, setErrors] = React.useState({})
      const [cwd, setCwd] = React.useState(readCwd)
      // The input is a draft: only "Load" commits it, so typing a path does not
      // change which repository later config saves or allow actions resolve.
      const [cwdInput, setCwdInput] = React.useState(readCwd)
      const [busy, setBusy] = React.useState(false)
      const [toast, setToast] = React.useState(null)

      React.useEffect(() => {
        void load(cwd, { reseed: true })
      }, [])

      React.useEffect(() => {
        if (toast === null) return undefined
        const timer = setTimeout(() => setToast(null), 4200)
        return () => clearTimeout(timer)
      }, [toast])

      async function load(targetCwd, options) {
        const target = typeof targetCwd === 'string' ? targetCwd : cwd
        const query = target.length > 0 ? `?cwd=${encodeURIComponent(target)}` : ''
        try {
          const payload = await request(`${API}${query}`)
          publishSettingsEntryVisibility(payload)
          setData(payload)
          // A status refresh (a refresh button, an allow/revoke, loading a
          // project) must not throw away config edits the user has not saved.
          if (options?.reseed === true) {
            setDraft(readDraft(payload.fields))
            setErrors({})
          } else {
            // A refresh that preserves edits still has to pick up fields the
            // Host added since the page loaded; otherwise Save would post
            // `undefined` for them and the API would reject the request.
            setDraft(current => mergeMissingFields(current, payload.fields))
          }
          setStatus('ready')
          setError('')
          return true
        } catch (failure) {
          setStatus(current => (current === 'ready' ? 'ready' : 'error'))
          // A deployment that does not serve these routes gets an explanation
          // of that deployment, not a raw HTTP status.
          const message = isSettingsApiUnavailable(failure)
            ? t('apiUnavailable')
            : `${t('loadFailed')}${String(failure?.message ?? failure)}`
          setError(message)
          setToast({ kind: 'error', text: message })
          return false
        }
      }

      async function mutate(body, successKey, options) {
        if (busy) return
        setBusy(true)
        try {
          await request(API, { method: 'POST', body: JSON.stringify(body) })
          if (await load(cwd, { reseed: options?.reseed === true })) {
            setToast({ kind: 'success', text: t(successKey) })
          }
        } catch (failure) {
          if (isConflictFailure(failure)) {
            // Keep the user's draft, refresh the Host revision so the next save
            // is based on the current values, and ask them to confirm again.
            await load(cwd, { reseed: false })
            setToast({ kind: 'error', text: t('configConflict') })
          } else if (isSettingsApiUnavailable(failure)) {
            setToast({ kind: 'error', text: t('apiUnavailable') })
          } else {
            setToast({ kind: 'error', text: String(failure?.message ?? failure) })
          }
        } finally {
          setBusy(false)
        }
      }

      function update(key, value) {
        setDraft(current => ({ ...current, [key]: value }))
        setErrors(current => {
          if (!(key in current)) return current
          const next = { ...current }
          delete next[key]
          return next
        })
      }

      function save() {
        if (busy || data === null) return
        const check = validateDraft(data.fields, draft, t)
        setErrors(check.errors)
        if (!check.ok) {
          setToast({ kind: 'error', text: t('invalid') })
          const firstKey = Object.keys(check.errors)[0]
          if (firstKey !== undefined) {
            try {
              const element = globalThis.document?.getElementById?.(`privacy-guard-${firstKey}`)
              element?.focus?.()
              element?.scrollIntoView?.({ block: 'nearest' })
            } catch {
              // Focus is best effort; the inline error stays visible.
            }
          }
          return
        }
        const pristine = readDraft(data.fields)
        if (countDraftChanges(data.fields, draft, pristine) === 0) {
          setToast({ kind: 'info', text: t('noChanges') })
          return
        }
        // `base` is the revision this page rendered; the Host refuses the write
        // when another writer changed a field in the meantime.
        void mutate(
          { action: 'save-config', values: draftValues(data.fields, draft), base: baseValues(data.fields) },
          'savedConfig',
          { reseed: true },
        )
      }

      function resetDefaults() {
        if (busy) return
        const confirmed =
          typeof globalThis.confirm === 'function' ? globalThis.confirm(t('confirmResetConfig')) : false
        if (!confirmed) return
        void mutate({ action: 'reset-config' }, 'resetDone', { reseed: true })
      }

      function discard() {
        if (busy || data === null) return
        setDraft(readDraft(data.fields))
        setErrors({})
        setToast({ kind: 'info', text: t('discarded') })
      }

      function allow(identity, scope) {
        if (scope === 'project' && String(cwd).trim().length === 0) {
          setToast({ kind: 'error', text: t('loadProjectFirst') })
          return
        }
        void mutate({ action: 'allow', scope, target: identity, cwd }, scope === 'global' ? 'allowedGlobal' : 'allowedProject')
      }

      function revoke(scope, id) {
        void mutate({ action: 'revoke', scope, target: id, cwd }, 'revoked')
      }

      function clear(scope) {
        const confirmed =
          typeof globalThis.confirm === 'function'
            ? globalThis.confirm(scope === 'global' ? t('confirmClearGlobal') : t('confirmClearProject'))
            : false
        if (!confirmed) return
        void mutate(
          { action: 'clear', scope, cwd },
          scope === 'global' ? 'clearedGlobal' : 'clearedProject',
        )
      }

      function loadProject() {
        const next = String(cwdInput ?? '').trim()
        setCwd(next)
        writeCwd(next)
        void load(next, { reseed: false })
      }

      const showHeader = props.showHeader !== false
      const hero = h(
        'header',
        { className: 'pg-hero' },
        h(
          'div',
          null,
          h('h2', { className: 'pg-title' }, t('title')),
          h('p', { className: 'pg-subtitle' }, t('subtitle')),
        ),
        typeof data?.version === 'string' && data.version.length > 0
          ? h('span', { className: 'pg-badge' }, `v${data.version}`)
          : null,
      )

      const page = children =>
        h(
          'section',
          { className: 'pg-page', 'aria-busy': busy ? 'true' : undefined },
          h('style', null, CSS),
          showHeader ? hero : null,
          ...children,
          toast === null
            ? null
            : h(
                'div',
                {
                  className: `pg-toast pg-toast--${toast.kind}`,
                  role: toast.kind === 'error' ? 'alert' : 'status',
                },
                toast.text,
              ),
        )

      if (data === null) {
        // `error` already carries its own prefix (load failure or the
        // "settings API is not served here" explanation).
        const message = status === 'error' ? error : t('loading')
        return page([
          h(
            'section',
            { key: 'loading', className: 'pg-card pg-card--wide' },
            h('p', { className: 'pg-note' }, message),
            status === 'error'
              ? h(
                  'div',
                  { className: 'pg-toolbar' },
                  h(
                    'button',
                    { type: 'button', className: 'pg-button', onClick: () => void load(cwd, { reseed: true }) },
                    t('retry'),
                  ),
                )
              : null,
          ),
        ])
      }

      const fields = data.fields || []
      const config = data.config || {}
      const pending = data.pending || []
      const global = data.global || { entries: [] }
      const globalEntries = global.entries || []
      const project = data.project
      const projectEntries = project?.entries || []
      const pristine = readDraft(fields)
      const changedCount = countDraftChanges(fields, draft, pristine)
      const dirty = changedCount > 0
      // A field without a declared group is still rendered; hiding it would
      // make a future configuration field invisible after an upgrade.
      const groupOf = field => (GROUPS.includes(field.group) ? field.group : 'basic')

      const configCard = h(
        'section',
        { key: 'config', className: 'pg-card pg-card--wide' },
        cardTitle(t, 'configTitle', 'configHint'),
        fields.length === 0
          ? note(t, t('noFields'))
          : GROUPS.map(group => {
              const groupFields = fields.filter(field => groupOf(field) === group)
              if (groupFields.length === 0) return null
              return h(
                'div',
                { key: group, className: 'pg-group' },
                h('h4', { className: 'pg-group-title' }, t(`group_${group}`)),
                h('div', { className: 'pg-group-fields' }, ...groupFields.map(field => renderField(field))),
              )
            }),
        h(
          'div',
          { className: 'pg-toolbar' },
          h(
            'button',
            {
              type: 'button',
              className: 'pg-button pg-button--primary',
              disabled: busy || !dirty,
              onClick: save,
            },
            busy ? t('saving') : t('saveConfig'),
          ),
          h(
            'button',
            {
              type: 'button',
              className: 'pg-button',
              disabled: busy || !dirty,
              onClick: discard,
            },
            t('discard'),
          ),
          h(
            'button',
            {
              type: 'button',
              className: 'pg-button pg-button--danger',
              disabled: busy,
              onClick: resetDefaults,
            },
            t('resetConfig'),
          ),
          dirty
            ? h('span', { className: 'pg-pill' }, t('unsaved').replace('{count}', String(changedCount)))
            : null,
        ),
      )

      /**
     * DSH General Settings-style select. Native <select> popups are drawn by
     * the operating system and cannot adopt the DSH menu surface, so the trigger
     * is a button and the open panel is the host's shared Menu primitive.
     */
    function SelectControl({ id, value, options, disabled, onChange, ariaInvalid, ariaDescribedby }) {
      const [open, setOpen] = React.useState(false)
      React.useEffect(() => {
        if (disabled) setOpen(false)
      }, [disabled])
      const selected = options.find(option => option.id === value) ?? options[0]
      return h(
        Menu,
        {
          open,
          onClose: () => setOpen(false),
          portal: true,
          align: 'end',
          selectedId: value,
          items: options,
          onSelect: next => {
            setOpen(false)
            if (next !== value) onChange(next)
          },
          anchor: h(
            'button',
            {
              id,
              type: 'button',
              className: 'pg-select',
              disabled,
              'aria-haspopup': 'menu',
              'aria-expanded': open ? 'true' : 'false',
              'aria-invalid': ariaInvalid,
              'aria-describedby': ariaDescribedby,
              onClick: () => setOpen(current => !current),
            },
            h('span', { className: 'pg-select-label' }, selected?.label ?? String(value ?? '')),
            h(IconChevronDownOutlineRegular, { size: 14, className: 'pg-select-chevron', 'aria-hidden': 'true' }),
          ),
        },
      )
    }

      function renderField(field) {
        const id = `privacy-guard-${field.key}`
        const value = draft[field.key]
        const fieldError = errors[field.key]
        const hintKey = `field_${field.key}_hint`
        const hintText = field.hint === undefined ? undefined : t(hintKey)
        const fieldHint = hintText !== undefined && hintText !== hintKey && hintText.length > 0 ? hintText : undefined
        const hintId = fieldHint === undefined ? undefined : `${id}-hint`
        const errorId = fieldError === undefined ? undefined : `${id}-error`
        const describedBy = [hintId, errorId].filter(Boolean).join(' ') || undefined
        const wide = field.type === 'list' || field.type === 'json'
        let control
        if (field.type === 'boolean') {
          control = h('input', {
            id,
            type: 'checkbox',
            className: 'pg-check',
            checked: value === true,
            disabled: busy,
            'aria-invalid': fieldError === undefined ? undefined : 'true',
            'aria-describedby': describedBy,
            onChange: event => update(field.key, event.target.checked),
          })
        } else if (field.type === 'enum') {
          control = h(SelectControl, {
            id,
            value: value ?? '',
            options: (field.options || []).map(option => ({ id: option, label: t(`option_${option}`) })),
            disabled: busy,
            ariaInvalid: fieldError === undefined ? undefined : 'true',
            ariaDescribedby: describedBy,
            onChange: next => update(field.key, next),
          })
        } else if (field.type === 'number') {
          control = h('input', {
            id,
            type: 'number',
            className: 'pg-input pg-input--number',
            min: field.min,
            max: field.max,
            value: value ?? '',
            disabled: busy,
            'aria-invalid': fieldError === undefined ? undefined : 'true',
            'aria-describedby': describedBy,
            onChange: event => update(field.key, event.target.value),
          })
        } else if (field.type === 'list' || field.type === 'json') {
          control = h('textarea', {
            id,
            className: 'pg-input pg-textarea',
            rows: field.type === 'json' ? 7 : 4,
            value: value ?? '',
            disabled: busy,
            spellCheck: false,
            autoComplete: 'off',
            placeholder: field.type === 'json' ? '[]' : '',
            'aria-invalid': fieldError === undefined ? undefined : 'true',
            'aria-describedby': describedBy,
            onChange: event => update(field.key, event.target.value),
          })
        } else {
          control = h('input', {
            id,
            type: 'text',
            className: 'pg-input',
            value: value ?? '',
            disabled: busy,
            spellCheck: false,
            autoComplete: 'off',
            'aria-invalid': fieldError === undefined ? undefined : 'true',
            'aria-describedby': describedBy,
            onChange: event => update(field.key, event.target.value),
          })
        }
        const message =
          fieldError === undefined
            ? null
            : h('div', { className: 'pg-row-message' }, h('p', { id: errorId, className: 'pg-error' }, fieldError))
        return h(
          'div',
          { key: field.key, className: wide ? 'pg-row pg-row--wide' : 'pg-row' },
          h(
            'div',
            { className: 'pg-row-label' },
            h('label', { className: 'pg-row-label-text', htmlFor: id }, fieldLabel(t, field)),
            fieldInfo(fieldHint, hintId, t('fieldHelp')),
          ),
          h('div', { className: 'pg-row-control' }, control),
          message,
        )
      }

      const statusCard = h(
        'section',
        { key: 'status', className: 'pg-card pg-card--wide' },
        cardTitle(t, 'statusTitle', 'statusHint'),
        h(
          'dl',
          { className: 'pg-kv' },
          h('dt', null, t('statusPlugin')),
          h(
            'dd',
            null,
            h('span', { className: `pg-dot${config.enabled === false ? ' pg-dot--off' : ''}` }),
            config.enabled === false ? t('disabled') : t('enabled'),
          ),
          h('dt', null, t('statusChecks')),
          h('dd', null, t('statusChecksValue')),
          h('dt', null, t('statusApprovalScope')),
          h('dd', null, h('span', { className: 'pg-pill' }, optionLabel(t, config.approvalScope))),
          h('dt', null, t('statusGlobal')),
          h('dd', null, countText(t, globalEntries.length)),
          h(
            'dt',
            null,
            t('statusProject'),
          ),
          h(
            'dd',
            null,
            project === null || project === undefined
              ? t('noRepoSelected')
              : project.warning
                ? h(
                    'span',
                    { className: 'pg-warn' },
                    t('projectWarning').replace('{warning}', String(project.warning)),
                  )
                : `${project.file ?? project.root ?? ''} (${countText(t, projectEntries.length)})`,
          ),
          h('dt', null, t('statusPending')),
          h('dd', null, countText(t, pending.length)),
          h('dt', null, t('statusRuntime')),
          h('dd', { className: 'pg-path' }, String(data.paths?.whitelistFile ?? '')),
        ),
      )

      const pendingCard = h(
        'section',
        { key: 'pending', className: 'pg-card' },
        cardTitle(t, 'pendingTitle', 'pendingHint'),
        table(
          t,
          [t('colId'), t('colRule'), t('colMasked'), t('colFile'), t('colGrant')],
          pending.map(item =>
            h(
              'tr',
              { key: item.identity },
              h('td', { className: 'pg-mono' }, item.identity),
              h('td', null, item.ruleId),
              h('td', { className: 'pg-mono' }, item.masked ?? ''),
              h('td', { className: 'pg-path' }, item.file ?? ''),
              h(
                'td',
                null,
                h(
                  'button',
                  {
                    type: 'button',
                    className: 'pg-button pg-button--link',
                    disabled: busy,
                    'aria-label': `${t('allowGlobal')} ${item.identity}`,
                    onClick: () => allow(item.identity, 'global'),
                  },
                  t('allowGlobal'),
                ),
                h(
                  'button',
                  {
                    type: 'button',
                    className: 'pg-button pg-button--link',
                    disabled: busy,
                    'aria-label': `${t('allowProject')} ${item.identity}`,
                    onClick: () => allow(item.identity, 'project'),
                  },
                  t('allowProject'),
                ),
              ),
            ),
          ),
          'pendingEmpty',
        ),
        h(
          'div',
          { className: 'pg-toolbar' },
          h(
            'button',
            {
              type: 'button',
              className: 'pg-button',
              disabled: busy,
              onClick: () => void load(cwd, { reseed: false }),
            },
            t('refresh'),
          ),
        ),
      )

      const globalCard = h(
        'section',
        { key: 'global', className: 'pg-card' },
        cardTitle(t, 'globalTitle'),
        table(
          t,
          [t('colId'), t('colRule'), t('colMasked'), t('colFile'), t('colType'), ''],
          globalEntries.map(entry =>
            h(
              'tr',
              { key: entry.id },
              h('td', { className: 'pg-mono' }, entry.id),
              h('td', null, entry.rule),
              h('td', { className: 'pg-mono' }, entry.masked ?? ''),
              h('td', { className: 'pg-path' }, entry.firstFile ?? ''),
              h(
                'td',
                null,
                h(
                  'span',
                  { className: `pg-pill${entry.allowed === false ? ' pg-pill--danger' : ''}` },
                  entry.allowed === false ? t('typeRevoked') : t('typeAllowed'),
                ),
              ),
              h(
                'td',
                null,
                h(
                  'button',
                  {
                    type: 'button',
                    className: 'pg-button pg-button--link',
                    disabled: busy,
                    'aria-label': `${t('revoke')} ${entry.id}`,
                    onClick: () => revoke('global', entry.id),
                  },
                  t('revoke'),
                ),
              ),
            ),
          ),
          'globalEmpty',
        ),
        h(
          'div',
          { className: 'pg-toolbar' },
          h(
            'button',
            {
              type: 'button',
              className: 'pg-button pg-button--danger',
              disabled: busy,
              onClick: () => clear('global'),
            },
            t('clearGlobal'),
          ),
        ),
      )

      const projectCard = h(
        'section',
        { key: 'project', className: 'pg-card pg-card--wide' },
        cardTitle(t, 'projectTitle'),
        h(
          'div',
          { className: 'pg-toolbar' },
          h('input', {
            id: 'privacy-guard-project-path',
            type: 'text',
            className: 'pg-input',
            style: { flex: '1 1 220px', width: 'auto' },
            value: cwdInput,
            'aria-label': t('projectPathLabel'),
            placeholder: t('projectPathPlaceholder'),
            spellCheck: false,
            autoComplete: 'off',
            disabled: busy,
            onChange: event => setCwdInput(event.target.value),
            onKeyDown: event => {
              if (event.key === 'Enter') {
                event.preventDefault()
                loadProject()
              }
            },
          }),
          h(
            'button',
            { type: 'button', className: 'pg-button', disabled: busy, onClick: loadProject },
            t('projectLoad'),
          ),
        ),
        project === null || project === undefined
          ? empty(t, t('projectEmpty'))
          : table(
              t,
              [t('colId'), t('colRule'), t('colMasked'), t('colFile'), t('colType'), ''],
              projectEntries.map(entry =>
                h(
                  'tr',
                  { key: entry.id },
                  h('td', { className: 'pg-mono' }, entry.id),
                  h('td', null, entry.rule),
                  h('td', { className: 'pg-mono' }, entry.masked ?? ''),
                  h('td', { className: 'pg-path' }, entry.firstFile ?? ''),
                  h(
                    'td',
                    null,
                    h(
                      'span',
                      { className: `pg-pill${entry.allowed === false ? ' pg-pill--danger' : ''}` },
                      entry.allowed === false ? t('typeRevoked') : t('typeAllowed'),
                    ),
                  ),
                  h(
                    'td',
                    null,
                    h(
                      'button',
                      {
                        type: 'button',
                        className: 'pg-button pg-button--link',
                        disabled: busy,
                        'aria-label': `${t('revoke')} ${entry.id}`,
                        onClick: () => revoke('project', entry.id),
                      },
                      t('revoke'),
                    ),
                  ),
                ),
              ),
              'projectEmpty',
            ),
        h(
          'div',
          { className: 'pg-toolbar' },
          h(
            'button',
            {
              type: 'button',
              className: 'pg-button pg-button--danger',
              disabled: busy || project === null || project === undefined,
              onClick: () => clear('project'),
            },
            t('clearProject'),
          ),
        ),
      )

      const noticeCard = h(
        'section',
        { key: 'notice', className: 'pg-card pg-card--wide' },
        cardTitle(t, 'noticeTitle'),
        h(
          'div',
          { className: 'pg-notice' },
          h('div', null, `· ${t('notice1')}`),
          h('div', null, `· ${t('notice2')}`),
          h('div', null, `· ${t('notice3')}`),
        ),
      )

      const errorBanner =
        error === ''
          ? null
          : h(
              'section',
              { key: 'error', className: 'pg-card pg-card--wide' },
              h('p', { className: 'pg-error-note' }, error),
              h(
                'div',
                { className: 'pg-toolbar' },
                h(
                  'button',
                  { type: 'button', className: 'pg-button', onClick: () => void load(cwd, { reseed: false }) },
                  t('retry'),
                ),
              ),
            )

      return page([
        errorBanner,
        h('div', { key: 'grid', className: 'pg-grid' }, statusCard, configCard, pendingCard, globalCard, projectCard, noticeCard),
      ])
    }

    const inject = ['slots', 'locale']

    function apply(ctx) {
      const t = ctx.locale.bind(NS)
      ctx.effect(
        () => ctx.locale.register(NS, { zh, en }),
        'push-privacy-guard: settings dictionaries',
      )
      // The plugin-manager row page is always available from the Plugins page.
      ctx.effect(
        () =>
          ctx.slots.inject('plugins.row.config', () =>
            ctx.slots.register(
              {
                name: 'plugins.row.config',
                id: ROW_ID,
                key: `${PACKAGE_NAME}#${ROW_ID}`,
                order: 40,
                locale: NS,
                label: () => t('title'),
              },
              props => h(RowConfigPage, { ...props, t }),
            ),
          ),
        'push-privacy-guard: row configure page',
      )
      // The DSH Settings dialog entry is opt-in through `showInSettings`.
      const registerSettingsEntry = () => {
        // The shell renders the button/label and asks for this artwork with
        // `{ size, active }`; the id must equal the settings.section id.
        const offIcon = ctx.slots.inject('settings.section.icon', () =>
          ctx.slots.register(
            { name: 'settings.section.icon', id: ROW_ID },
            ({ size = 18, active = false } = {}) =>
              h('span', {
                'aria-hidden': 'true',
                style: {
                  display: 'inline-flex',
                  width: size,
                  height: size,
                },
                dangerouslySetInnerHTML: { __html: SECTION_ICON },
              }),
          ),
        )
        const offSection = ctx.slots.inject('settings.section', () =>
          ctx.slots.register(
            {
              name: 'settings.section',
              id: ROW_ID,
              // Settings nav slot: official pages use -10/0/10/20; the plugin
              // pages share 60/70/80 so their order stays stable.
              order: 80,
              label: () => t('label'),
            },
            () => h(SettingsPage, { t }),
          ),
        )
        return () => {
          if (typeof offSection === 'function') offSection()
          if (typeof offIcon === 'function') offIcon()
        }
      }
      let disposeEntry = null
      const sync = () => {
        if (showInSettingsEntry && disposeEntry === null) {
          disposeEntry = registerSettingsEntry()
        } else if (!showInSettingsEntry && disposeEntry !== null) {
          const dispose = disposeEntry
          disposeEntry = null
          dispose()
        }
      }
      syncSettingsEntry = sync
      ctx.effect(() => {
        sync()
        return () => {
          syncSettingsEntry = () => {}
          if (disposeEntry !== null) {
            const dispose = disposeEntry
            disposeEntry = null
            dispose()
          }
        }
      }, 'push-privacy-guard: settings entry visibility')
      // Discover the persisted opt-in value on startup. Settings changes made
      // through the page are published from load() after every save.
      if (typeof window !== 'undefined' && typeof window.fetch === 'function') {
        void request(API).then(publishSettingsEntryVisibility).catch(() => {})
      }
    }

    const exports = { apply, inject, NS }

    // Test surface: pure helpers and copy live here so the page can be exercised
    // without a DOM.
    exports.__settings = {
      readDraft,
      mergeMissingFields,
      countDraftChanges,
      validateDraft,
      request,
      baseValues,
      draftValues,
      isConflictFailure,
      isSettingsApiUnavailable,
      publishSettingsEntryVisibility,
      ROW_ID,
      PACKAGE_NAME,
      GROUPS,
      tipPlacement,
      zh,
      en,
    }

    return exports
  },
})
